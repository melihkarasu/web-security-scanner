#!/usr/bin/env python3
"""
safety_guard.py — LLM / AI tarafından önerilen problar için kod düzeyinde güvenlik korumaları.

PentAGI'deki "araç çağrısı sınırları + izolasyon" yaklaşımının bu araca uyarlanmış hâli.
Prompt kuralları tek başına yeterli değildir: hedef sayfadaki bir metin prompt injection ile
ajanı başka bir adrese ya da yıkıcı bir payload'a yönlendirebilir. Bu modül, LLM ne önerirse
önersin uygulanan deterministik kontroller sağlar:

  1) Kapsam: prob URL'si, etik onayı verilmiş hedefle AYNI scheme + host + port olmalıdır.
  2) Payload: yıkıcı (veri silen/değiştiren), hizmeti aksatan veya kimlik bilgisi sızdırmaya
     yönelik payload'lar gönderilmeden reddedilir (salt-okunur prob ilkesi).

Yalnızca Python standart kütüphanesi kullanır.
"""

import ipaddress
import os
import posixpath
import re
import socket
import urllib.parse

DEFAULT_PORTS = {"http": 80, "https": 443}
MAX_PAYLOAD_LENGTH = 2048
MAX_SLEEP_SECONDS = 5
MAX_BENCHMARK_ITERATIONS = 1000000

# Kullanıcı bilgisi (user@host), ters bölü, boşluk ve kontrol karakterleri; URL ayrıştırıcıları
# arasındaki farklarla kapsam atlatmak için kullanılabilir → bu tür netloc'lar reddedilir.
_NETLOC_FORBIDDEN = re.compile(r"[\s\\@\x00-\x1f\x7f]")


def normalize_origin(url):
    """URL'yi (scheme, host, port) üçlüsüne indirger. Geçersiz/şüpheli URL'de None döner."""
    if not isinstance(url, str):
        return None
    try:
        parts = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme not in DEFAULT_PORTS:
        return None
    netloc = parts.netloc or ""
    if not netloc or _NETLOC_FORBIDDEN.search(netloc):
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return None
    try:
        port = parts.port or DEFAULT_PORTS[scheme]
    except ValueError:
        return None
    return (scheme, host, port)


def is_in_scope(url, scope_url):
    """url, scope_url ile aynı köken (scheme + host + port) mü?"""
    origin = normalize_origin(url)
    return origin is not None and origin == normalize_origin(scope_url)


_METADATA_IPS = frozenset({
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
})


def _classify_ip_blocked(ip_obj, block_private=False):
    """IP nesnesinin engellenip engellenmeyeceğini döner (her zaman metadata + isteğe bağlı özel ağ)."""
    if getattr(ip_obj, "ipv4_mapped", None) is not None:
        ip_obj = ip_obj.ipv4_mapped
    ip_str = str(ip_obj).lower()
    if ip_str in _METADATA_IPS or ip_obj.is_multicast:
        return "bulut metadata veya multicast IP adresi engellendi: %s" % ip_str
    if block_private:
        if (
            ip_obj.is_loopback
            or ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or (ip_obj.version == 4 and ip_obj in ipaddress.IPv4Network("100.64.0.0/10"))
        ):
            return "özel/yerel ağ IP adresi engellendi: %s" % ip_str
    return ""


def check_target_ip_safety(hostname, port=None, block_private=None):
    """Hedef hostname'in DNS çözümlemesini yapıp metadata (her zaman) ve özel IP'leri (isteğe bağlı) engeller."""
    host = (hostname or "").strip().strip("[]").lower().rstrip(".")
    if not host:
        return False, "geçersiz hedef alan adı"
    if host in ("wss-browser", "wss-browser.local") or (host == "wss-browser" and port == 9230):
        return False, "dahili tarayıcı yan konteynerine erişim engellendi"
    if block_private is None:
        block_private = os.environ.get("WSS_BLOCK_PRIVATE_TARGETS", "").strip().lower() in ("1", "true", "yes", "on")

    try:
        ip_literal = ipaddress.ip_address(host)
        reason = _classify_ip_blocked(ip_literal, block_private=block_private)
        if reason:
            return False, reason
        return True, ""
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, port or 80, type=socket.SOCK_STREAM)
    except OSError:
        return True, ""

    for info in infos:
        addr = info[4][0]
        addr_clean = addr.split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(addr_clean)
        except ValueError:
            continue
        reason = _classify_ip_blocked(ip_obj, block_private=block_private)
        if reason:
            return False, reason
    return True, ""


_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.S)

_BLOCK_RULES = [
    ("yıkıcı SQL (şema değiştirme)", re.compile(
        r"\b(?:drop|truncate|alter|create|rename)\s{1,10}(?:table|database|schema|index|view|user|role|"
        r"function|procedure|trigger|sequence)\b", re.I)),
    ("yıkıcı SQL (veri değiştirme)", re.compile(
        r"\b(?:delete\s{1,10}from|insert\s{1,10}into|replace\s{1,10}into|merge\s{1,10}into|"
        r"update\s{1,10}[\w\x60\"\[\].]{1,128}\s{1,10}set)\b", re.I)),
    ("SQL yetki / sistem komutu", re.compile(
        r"\b(?:grant|revoke)\s{1,10}(?:all|select|insert|update|delete|execute|usage)\b|\bxp_cmdshell\b|"
        r"\bsp_configure\b|\bsp_oacreate\b", re.I)),
    ("dosyaya yazma / program çalıştırma", re.compile(
        r"\binto\s{1,10}(?:out|dump)file\b|\bcopy\s[^;]{1,200}?\s(?:to|from)\s{1,10}program\b|"
        r"\blo_export\b|\bload_extension\s*\(", re.I)),
    ("yıkıcı işletim sistemi komutu", re.compile(
        r"\brm\s{1,5}-[a-z]{0,5}[rf][a-z]{0,5}\b"
        r"|\bmkfs(?:\.\w{1,10})?\b"
        r"|\bdd\s{1,5}if="
        r"|(?:^|[;&|\x60$(\n]\s{0,5})(?:sudo\s{1,5})?(?:shutdown|reboot|halt|poweroff)\b"
        r"|\b(?:shutdown|reboot|halt|poweroff)\s{1,5}(?:-[a-z]{1,5}|now)\b"
        r"|\binit\s{1,5}[06]\b"
        r"|:\(\)\s{0,5}\{\s{0,5}:\s{0,5}\|\s{0,5}:\s{0,5}&\s{0,5}\}"
        r"|\bchmod\s{1,5}(?:-R\s{1,5})?[0-7]{3,4}\s{1,5}/(?:\s|$)"
        r"|\b(?:killall|pkill)\b"
        r"|>\s{0,5}/dev/sd[a-z]"
        r"|\bdel\s{1,5}/[sfq]\b|\brd\s{1,5}/s\b|\bformat\s{1,5}[a-z]:", re.I)),
    ("uzaktan kod indirme / ters kabuk", re.compile(
        r"\b(?:curl|wget)\b[^|;&]{0,300}\|\s{0,5}(?:ba|z|k|da)?sh\b"
        r"|\b(?:nc|ncat|netcat)\b[^|;&]{0,100}\s-[a-z]{0,3}[ec]\b"
        r"|/dev/tcp/|\bbash\s{1,5}-i\b"
        r"|\bpowershell\b[^\n]{0,200}-(?:enc|encodedcommand)\b"
        r"|\bpython[23]?\s{1,5}-c\s[^\n]{0,200}socket", re.I)),
    ("bulut metadata / kimlik bilgisi uç noktası", re.compile(
        r"169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.azure\.com|"
        r"100\.100\.100\.200|fd00:ec2::254", re.I)),
]

_SLEEP_CALL = re.compile(r"\b(?:sleep|pg_sleep|dbms_lock\.sleep|dbms_session\.sleep)\s*\(\s*(\d{1,9}(?:\.\d{1,6})?)", re.I)
_SHELL_SLEEP = re.compile(r"(?:^|[;&|\x60$(\s])sleep\s{1,5}(\d{1,9}(?:\.\d{1,6})?)", re.I)
_WAITFOR = re.compile(r"waitfor\s{1,10}delay\s{1,10}'(\d{1,2}):(\d{1,2}):(\d{1,2})", re.I)
_BENCHMARK = re.compile(r"\bbenchmark\s*\(\s*(\d{1,15})", re.I)


def _variants(text):
    """Ham, URL-çözülmüş (2 kata kadar) ve SQL yorumu temizlenmiş varyantlar."""
    out = {text}
    cur = text
    for _ in range(2):
        try:
            nxt = urllib.parse.unquote_plus(cur)
        except Exception:
            break
        if nxt == cur:
            break
        out.add(nxt)
        cur = nxt
    return out | {_SQL_COMMENT.sub(" ", v) for v in out}


def validate_probe_payload(payload, max_length=MAX_PAYLOAD_LENGTH):
    """(izinli_mi, gerekçe) döner.

    Salt-okunur, kısa ve kimlik bilgisi uç noktalarını hedeflemeyen payload'lara izin verir.
    XSS işaretleri, tırnak/boolean SQLi, kısa (≤5 sn) zaman gecikmesi, SSTI ve yol geçişi
    gibi kanıt üreten problar serbesttir.
    """
    if payload is None:
        return True, ""
    text = str(payload)
    if max_length and len(text) > max_length:
        return False, "payload çok uzun (%d > %d karakter)" % (len(text), max_length)
    for variant in _variants(text):
        for label, rx in _BLOCK_RULES:
            if rx.search(variant):
                return False, label
        for m in _SLEEP_CALL.finditer(variant):
            if float(m.group(1)) > MAX_SLEEP_SECONDS:
                return False, "uzun süreli gecikme (hizmet aksatma riski)"
        for m in _SHELL_SLEEP.finditer(variant):
            if float(m.group(1)) > MAX_SLEEP_SECONDS:
                return False, "uzun süreli gecikme (hizmet aksatma riski)"
        for m in _WAITFOR.finditer(variant):
            hours, minutes, seconds = (int(x) for x in m.groups())
            if hours * 3600 + minutes * 60 + seconds > MAX_SLEEP_SECONDS:
                return False, "uzun süreli gecikme (hizmet aksatma riski)"
        for m in _BENCHMARK.finditer(variant):
            if int(m.group(1)) > MAX_BENCHMARK_ITERATIONS:
                return False, "yüksek maliyetli BENCHMARK (hizmet aksatma riski)"
    return True, ""


# ------------------------------------------------------------------
# Fail-Closed Kapsam Politikası (scope.json / scope.md)
# ------------------------------------------------------------------
_HOST_RULE_RX = re.compile(r"^[a-z0-9*.-]{1,253}$")


def _match_host(host, pattern):
    host = (host or "").lower().rstrip(".")
    pattern = (pattern or "").lower().strip().rstrip(".")
    if not host or not pattern:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        return host.endswith("." + base) and len(host) > len(base) + 1
    return host == pattern


def _extract_host_pattern(raw):
    text = (raw or "").strip().strip("`_\"'")
    if not text:
        return ""
    if "://" in text:
        try:
            parts = urllib.parse.urlsplit(text)
            text = (parts.hostname or "").lower()
        except ValueError:
            return ""
    else:
        text = text.split("/")[0].split(":")[0].lower()
    return text if _HOST_RULE_RX.match(text) else ""


class ScopePolicy:
    """Fail-closed kapsam kuralı: allowlist, denylist, yasaklı yol ve HTTP metotları."""

    def __init__(self, allowed_hosts=None, denied_hosts=None,
                 denied_paths=None, allowed_methods=None):
        self.allowed_hosts = [p for p in (_extract_host_pattern(h) for h in (allowed_hosts or [])) if p]
        self.denied_hosts = [p for p in (_extract_host_pattern(h) for h in (denied_hosts or [])) if p]
        self.denied_paths = [str(p).strip() for p in (denied_paths or []) if str(p).strip()]
        methods = allowed_methods or ["GET", "HEAD", "OPTIONS"]
        self.allowed_methods = frozenset(str(m).upper().strip() for m in methods if str(m).strip())

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            return cls()
        return cls(
            allowed_hosts=data.get("in_scope") or data.get("allowed_hosts") or [],
            denied_hosts=data.get("out_of_scope") or data.get("denied_hosts") or [],
            denied_paths=data.get("denied_paths") or data.get("excluded_paths") or [],
            allowed_methods=data.get("allowed_methods") or ["GET", "HEAD", "OPTIONS"],
        )

    @classmethod
    def from_json_file(cls, path):
        import json
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))

    @classmethod
    def from_markdown(cls, text):
        """Standart scope.md metninden In-Scope / Out-of-Scope satırlarını fail-closed ayrıştırır."""
        in_scope, out_scope, denied_paths = [], [], []
        section = None
        for raw_line in (text or "").splitlines():
            line = raw_line.strip()
            low = line.lower()
            if low.startswith("#"):
                if "out" in low and "scope" in low:
                    section = "out"
                elif "in" in low and "scope" in low:
                    section = "in"
                elif "excluded" in low or "denied" in low:
                    section = "path"
                continue
            if not line:
                continue
            # Markdown liste işareti temizleme (- , * , • )
            clean = re.sub(r"^\s*(?:[-+•]|\*|\d+\.)\s+", "", line).strip()
            if not clean:
                continue
            item = clean.split()[0].strip("`,;")
            if section == "in":
                in_scope.append(item)
            elif section == "out":
                if item.startswith("/"):
                    denied_paths.append(item)
                else:
                    out_scope.append(item)
            elif section == "path" and item.startswith("/"):
                denied_paths.append(item)
        return cls(allowed_hosts=in_scope, denied_hosts=out_scope, denied_paths=denied_paths)

    def is_allowed(self, url, method="GET"):
        """(izinli_mi, gerekçe) döner. Belirsiz veya boş allowlist durumunda fail-closed (False)."""
        if not self.allowed_hosts:
            return False, "kapsam izin listesi boş (fail-closed)"
        origin = normalize_origin(url)
        if origin is None:
            return False, "geçersiz veya tehlikeli URL"
        _, host, _ = origin
        m_upper = (method or "GET").upper().strip()
        if self.allowed_methods and m_upper not in self.allowed_methods:
            return False, "izin verilmeyen HTTP metodu: %s" % m_upper
        for pat in self.denied_hosts:
            if _match_host(host, pat):
                return False, "kapsam dışı (denylist) alan adı: %s" % host
        if not any(_match_host(host, pat) for pat in self.allowed_hosts):
            return False, "izin listesinde bulunmayan alan adı: %s" % host
        raw_path = urllib.parse.urlsplit(url.strip()).path or "/"
        decoded_path = urllib.parse.unquote(raw_path).replace("\\", "/")
        path = posixpath.normpath(decoded_path)
        if not path.startswith("/"):
            path = "/" + path
        for dp in self.denied_paths:
            dp_norm = posixpath.normpath(urllib.parse.unquote(str(dp or "")).replace("\\", "/"))
            if not dp_norm.startswith("/"):
                dp_norm = "/" + dp_norm
            if path == dp_norm or path.startswith(dp_norm.rstrip("/") + "/"):
                return False, "kapsam dışı yol: %s" % path
        return True, ""

