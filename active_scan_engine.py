#!/usr/bin/env python3
"""
Web Security Scanner — Aktif Güvenlik Testi Motoru (Faz 3)
Etik onay geçidi + rate limiting ile kontrollü aktif testler:
SQL injection (error/boolean/time-based), XSS (reflected), CSRF, SSRF,
port taraması (temel TCP) ve derin başlık analizi.

İlkeler:
- Yalnızca OKUMA amaçlı (GET) veya zararsız payload'lar; INSERT/UPDATE/DELETE yok.
- Her istek arası minimum gecikme (rate limit) — hedefi yorma.
- İstek başına üst sınır; tarama başına toplam istek üst sınırı.
- Etik onay geçidi olmadan hiçbir aktif istek gönderilmez.
Yalnızca Python 3 standart kütüphanesi kullanır.
"""

import re
import json
import time
import socket
import urllib.request
import urllib.parse
import urllib.error

from safety_guard import check_target_ip_safety, is_in_scope, validate_probe_payload

# Faz 6F: İş Mantığı Test Motoru
from business_logic_engine import run_business_logic_scan

# Faz 6E: Tarayıcı simülasyon motoru (crawler + JS analizi + form enjeksiyonu + clickjacking + oturum)
from browser_sim_engine import run_browser_simulation

# =============================================================
# Güvenlik Duvarı Sabitleri
# =============================================================
RATE_LIMIT_SECONDS = 1.5       # istekler arası minimum süre
MAX_REQUESTS_PER_SCAN = 60     # tarama başına toplam istek üst sınırı
REQUEST_TIMEOUT = 8            # istek başına zaman aşımı
TIME_BASED_SLEEP = 2           # time-based SQLi testi için bekleme (kısa tutulur)
PORT_SCAN_TIMEOUT = 2.0        # port taraması soket zaman aşımı

# Yaygın portlar (temel TCP connect taraması)
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    465: "SMTPS", 587: "Submission", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 2375: "Docker API",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    9200: "Elasticsearch", 27017: "MongoDB"
}

# SQL hata imzaları (hedefin veritabanı motoru tespiti + error-based kanıt)
SQL_ERROR_SIGNATURES = [
    (r"you have an error in your sql syntax", "MySQL"),
    (r"warning[:;]\s*mysql", "MySQL"),
    (r"unclosed quotation mark after the character string", "MSSQL"),
    (r"microsoft sql server.*error", "MSSQL"),
    (r"quoted string not properly terminated", "Oracle"),
    (r"ora-\d{5}", "Oracle"),
    (r"postgresql.*error|pg_query\(|psql:", "PostgreSQL"),
    (r"sqlite3?\.(operational|programming)error", "SQLite"),
    (r"sqlite.*(error|warning)", "SQLite"),
    (r"\btraceback\b.*\bsqlalchemy", "SQLAlchemy"),
    (r"supplied argument is not a valid mysql", "PHP/MySQL"),
]

# Zayıf CSRF savunması tespiti için form token kalıpları
CSRF_TOKEN_FIELDS = re.compile(
    r'name=["\'](?:csrf[_-]?(?:token|middleware)|_csrf|authenticity[_-]?token|__requestverificationtoken|token)["\']',
    re.IGNORECASE
)

# URL parametre adı sezgileri
ID_PARAM_PATTERN = re.compile(r'(?:^|&)([^=&]*(?:id|uid|user|account|doc|file|page|ref|no)[^=&]*)=([^&]*)', re.IGNORECASE)
URLVAL_PARAM_PATTERN = re.compile(r'(?:^|&)([^=&]*(?:url|link|redirect|next|target|dest|goto|domain|host|site|page|callback|return|continue)[^=&]*)=([^&]*)', re.IGNORECASE)

# XSS yansıma marker'ı (zararsız benzersiz dize)
XSS_MARKER = "wzxqmk731"
XSS_BREAKOUT_TAG = "<wzxtag>"
XSS_BREAKOUT_SUFFIX = "'" + '"' + ">" + XSS_BREAKOUT_TAG  # zararsız: '\"><wzxtag>

# SSRF iç ağ hedefleri (yanıt farkı analizi için)
SSRF_PROBE_TARGET = "127.0.0.1"


# =============================================================
# Etik Onay Geçidi (session-bazlı)
# =============================================================
class EthicalGate:
    """Aktif test öncesi kullanıcı onayını kaydeder; onaysız istek reddedilir."""

    def __init__(self):
        self._confirmed = {}  # domain -> confirm timestamp

    def confirm(self, domain):
        self._confirmed[domain.lower()] = time.time()

    def is_confirmed(self, domain):
        return domain.lower() in self._confirmed

    def reset(self):
        self._confirmed = {}


ETHICAL_GATE = EthicalGate()


# =============================================================
# Rate-Limited HTTP İstemcisi
# =============================================================
class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Kapsam dışına (farklı scheme/host/port) giden yönlendirmeleri İZLEMEZ.

    3xx yanıtı olduğu gibi (Location başlığıyla) döner; bu aynı zamanda açık yönlendirme
    kanıtıdır. Kapsam içi yönlendirmeler normal şekilde izlenir.
    """

    def __init__(self, scope_url):
        super().__init__()
        self.scope_url = scope_url

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_in_scope(newurl, self.scope_url):
            raise urllib.error.HTTPError(newurl, code, "Kapsam dışı yönlendirme izlenmedi: %s" % newurl, headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class RateLimitedClient:
    """Tüm aktif istekler bu istemciden geçer: rate limit + sayaç + User-Agent.

    scope_url verilirse (AI probları) istemci yalnızca o kökene (scheme + host + port) istek
    atar ve kapsam dışına yönlendirmeleri izlemez. max_requests, istemci başına istek
    bütçesidir (varsayılan MAX_REQUESTS_PER_SCAN).
    """

    def __init__(self, scope_url=None, max_requests=None, adaptive_backoff_sleep=False):
        self.request_count = 0
        self.last_request_at = 0.0
        self.scope_url = scope_url
        self.max_requests = int(max_requests) if max_requests else MAX_REQUESTS_PER_SCAN
        self._opener = urllib.request.build_opener(_ScopedRedirectHandler(scope_url)) if scope_url else None
        self.adaptive_backoff_sleep = bool(adaptive_backoff_sleep)
        self._adaptive_delay = 0.0
        self.backoff_count = 0
        self.waf_events = []

    def _record_backpressure(self, status, headers, body, url):
        hdr_low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        body_low = (body or "")[:1200].lower()
        waf_sig = None
        if status in (429, 503):
            waf_sig = f"HTTP {status}"
        elif hdr_low.get("cf-mitigated") or "mod_security" in body_low or "attention required! | cloudflare" in body_low:
            waf_sig = "WAF block signature"
        if waf_sig:
            self.backoff_count += 1
            retry_after = 0.0
            try:
                retry_after = float(hdr_low.get("retry-after") or 0)
            except ValueError:
                retry_after = 0.0
            next_delay = max(retry_after, (self._adaptive_delay * 2.0) if self._adaptive_delay else 2.0)
            self._adaptive_delay = min(10.0, next_delay)
            self.waf_events.append({"url": str(url)[:120], "status": status, "signal": waf_sig, "delay_sec": self._adaptive_delay})
        elif status and status < 400 and self._adaptive_delay > 0:
            self._adaptive_delay = round(self._adaptive_delay * 0.5, 2)

    def adaptive_stats(self):
        return {
            "backoff_count": self.backoff_count,
            "current_delay_sec": self._adaptive_delay,
            "waf_events": list(self.waf_events[-10:]),
        }

    def request(self, url, method="GET", params=None, headers=None, data=None, timeout=REQUEST_TIMEOUT):
        """Rate-limited HTTP isteği (GET/POST/OPTIONS + özel başlık desteği + adaptif WAF backoff)."""
        if self.request_count >= self.max_requests:
            raise StopIteration("İstek üst sınırına ulaşıldı (%d)" % self.max_requests)

        # Kapsam koruması (AI probları): farklı scheme/host/port'a istek GÖNDERİLMEZ ve sayaca yazılmaz.
        if self.scope_url and not is_in_scope(url, self.scope_url):
            return {"status": None, "headers": {}, "body": "", "url": url,
                    "error": "KAPSAM_DISI", "blocked": "scope"}

        required_wait = RATE_LIMIT_SECONDS + (self._adaptive_delay if (RATE_LIMIT_SECONDS > 0 or self.adaptive_backoff_sleep) else 0.0)
        elapsed = time.time() - self.last_request_at
        if required_wait > 0 and elapsed < required_wait:
            time.sleep(required_wait - elapsed)

        if params:
            sep = "&" if "?" in url else "?"
            url = url + sep + urllib.parse.urlencode(params, doseq=True)

        req_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 WebSecurityScanner/1.0",
            "Accept": "text/html,application/xhtml+xml,application/xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "tr-TR,tr;q=0.9,en;q=0.8"
        }
        if headers:
            req_headers.update(headers)

        body_bytes = data.encode("utf-8") if isinstance(data, str) else data
        req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method)

        self.request_count += 1
        self.last_request_at = time.time()

        opener = self._opener.open if getattr(self, "_opener", None) else urllib.request.urlopen
        try:
            with opener(req, timeout=timeout) as resp:
                body = resp.read(256 * 1024).decode("utf-8", errors="replace")
                hdrs = dict(resp.headers)
                self._record_backpressure(resp.status, hdrs, body, url)
                return {"status": resp.status, "headers": hdrs, "body": body, "url": url, "error": None}
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read(256 * 1024).decode("utf-8", errors="replace")
            except Exception:
                pass
            hdrs = dict(e.headers or {})
            self._record_backpressure(e.code, hdrs, body, url)
            return {"status": e.code, "headers": hdrs, "body": body, "url": url, "error": None}
        except Exception as e:
            return {"status": None, "headers": {}, "body": "", "url": url, "error": str(e)}

    def get(self, url, params=None, timeout=REQUEST_TIMEOUT, headers=None):
        """Rate-limited GET. İstek üst sınırına ulaşınca StopIteration yükseltir."""
        return self.request(url, method="GET", params=params, headers=headers, timeout=timeout)


# =============================================================
# Test Modülleri
# =============================================================
def test_sqli(client, base_url):
    """SQL injection: error-based + boolean-based + time-based (kısa)."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    if not parsed.query:
        findings.append({
            "test": "SQL Injection", "severity": "BİLGİ", "title": "Test edilebilir sorgu parametresi yok",
            "evidence": "URL'de query string bulunamadı; form parametreleri manuel test gerektirir.",
            "cwe": "-", "fix": "Form içi girdileri de test etmek için parametreli URL kullanın."
        })
        return findings

    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    base_params = {k: v[0] for k, v in params.items()}

    for pname in list(params.keys())[:4]:  # ilk 4 parametre
        # --- Error-based: tek tırnak ---
        probe_params = dict(base_params)
        probe_params[pname] = base_params[pname] + "'"
        probe_url = _build_url(parsed, probe_params)
        resp = client.get(probe_url)
        if resp["error"]:
            continue
        for sig, engine in SQL_ERROR_SIGNATURES:
            if re.search(sig, resp["body"], re.IGNORECASE):
                findings.append({
                    "test": "SQL Injection", "severity": "KRİTİK",
                    "title": "Error-based SQL Injection (%s parametresi)" % pname,
                    "evidence": "%s → %s hata imzası: %s" % (probe_url, engine, _excerpt(resp["body"], sig)),
                    "cwe": "CWE-89",
                    "fix": "Parametreli sorgular kullanın; hata mesajlarını kullanıcıya göstermeyin."
                })
                break  # aynı parametre için tek bulgu yeter

        # --- Boolean-based: AND 1=1 vs AND 1=2 ---
        true_resp = client.get(_build_url(parsed, {**base_params, pname: base_params[pname] + " AND 1=1"}))
        false_resp = client.get(_build_url(parsed, {**base_params, pname: base_params[pname] + " AND 1=2"}))
        if not true_resp["error"] and not false_resp["error"]:
            t_len, f_len = len(true_resp["body"]), len(false_resp["body"])
            t_status, f_status = true_resp["status"], false_resp["status"]
            if (t_status == f_status and t_len > 0 and abs(t_len - f_len) > 0 and f_len != t_len
                    and _normal_similarity(true_resp["body"], false_resp["body"]) < 0.95):
                findings.append({
                    "test": "SQL Injection", "severity": "KRİTİK",
                    "title": "Boolean-based SQL Injection şüphesi (%s parametresi)" % pname,
                    "evidence": "AND 1=1 yanıt uzunluğu %d, AND 1=2 yanıt uzunluğu %d (fark: %d, durum: %s/%s)" % (t_len, f_len, abs(t_len - f_len), t_status, f_status),
                    "cwe": "CWE-89",
                    "fix": "Parametreli sorgular kullanın (prepared statements)."
                })

        # --- Time-based: SLEEP (yalnızca MySQL sözdizimi, kısa bekleme) ---
        t0 = time.time()
        resp = client.get(_build_url(parsed, {**base_params, pname: base_params[pname] + "' AND SLEEP(%d) AND '1'='1" % TIME_BASED_SLEEP}), timeout=TIME_BASED_SLEEP + REQUEST_TIMEOUT)
        elapsed = time.time() - t0
        if not resp["error"] and elapsed >= TIME_BASED_SLEEP:
            findings.append({
                "test": "SQL Injection", "severity": "KRİTİK",
                "title": "Time-based blind SQL Injection şüphesi (%s parametresi)" % pname,
                "evidence": "SLEEP(%d) payload'ı yanıt süresini %.1f sn'ye uzattı (normal: <%.1f sn)" % (TIME_BASED_SLEEP, elapsed, REQUEST_TIMEOUT),
                "cwe": "CWE-89",
                "fix": "Parametreli sorgular kullanın; girdiyi tip doğrulamasından geçirin."
            })

    return findings


def test_xss_reflected(client, base_url):
    """Reflected XSS: zararsız marker enjekte edip ham yansımayı arar."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    if not parsed.query:
        return findings

    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    base_params = {k: v[0] for k, v in params.items()}

    for pname in list(params.keys())[:4]:
        probe_params = dict(base_params)
        probe_params[pname] = XSS_MARKER
        resp = client.get(_build_url(parsed, probe_params))
        if resp["error"]:
            continue
        body = resp["body"]
        if XSS_MARKER not in body:
            continue
        # Harf-rakam marker'ın yansıması tek başına XSS kanıtı DEĞİLDİR: kodlamayı ölçemez
        # (eski sürüm güvenle kodlayan her arama sayfasını YÜKSEK XSS sayıyordu). İkinci, zararsız
        # prob: marker + HTML/tırnak kırma karakterleri. Bunlar ham dönerse XSS doğrulanır.
        probe_params[pname] = XSS_MARKER + XSS_BREAKOUT_SUFFIX
        resp2 = client.get(_build_url(parsed, probe_params))
        body2 = "" if resp2["error"] else (resp2["body"] or "")
        if XSS_BREAKOUT_TAG in body2 or (XSS_MARKER + "'" + '"') in body2:
            findings.append({
                "test": "XSS", "severity": "YÜKSEK",
                "title": "Reflected XSS — encode edilmemiş yansıma (%s parametresi)" % pname,
                "evidence": "...%s... (HTML/tırnak kırma karakterleri kodlanmadan yanıt gövdesine yansıdı)" % _excerpt(body2, XSS_MARKER),
                "cwe": "CWE-79",
                "fix": "Çıktıyı bağlama göre kodlayın (HTML: &lt; &gt; &quot;); textContent kullanın.",
                # Faz 5: gerçek tarayıcı kanıtı için prob konumu (geçmiş parmak izine girmez)
                "probe": {"url": _build_url(parsed, probe_params), "param": pname}
            })
            break  # bir kanıt yeter
        findings.append({
            "test": "XSS", "severity": "BİLGİ",
            "title": "Girdi yansıması var, özel karakterler kodlanıyor — XSS doğrulanmadı (%s parametresi)" % pname,
            "evidence": "Marker yanıta yansıdı; tek/çift tırnak ve HTML etiketi içeren ikinci prob ham dönmedi%s." % (
                " (ikinci prob yanıt vermedi)" if resp2["error"] else ""),
            "cwe": "CWE-79",
            "fix": "Kodlamayı tüm bağlamlarda (HTML gövdesi, öznitelik, JS dizgesi, URL) koruyun; CSP ile derinlemesine savunma ekleyin."
        })

    # DOM-based XSS: sayfa içi tehlikeli sink taraması (pasif okuma, payload yok)
    resp = client.get(base_url)
    if not resp["error"] and resp["body"]:
        dom_patterns = [
            (r"document\.write\(\s*.*(?:location\.(?:hash|search|href)|window\.name)", "document.write + konum kaynağı"),
            (r"\.innerHTML\s*=\s*.*(?:location\.(?:hash|search)|window\.name|document\.URL)", "innerHTML + konum kaynağı"),
            (r"eval\(\s*.*(?:location\.(?:hash|search)|window\.name)", "eval + konum kaynağı"),
        ]
        for rx, desc in dom_patterns:
            m = re.search(rx, resp["body"])
            if m:
                findings.append({
                    "test": "XSS", "severity": "ORTA",
                    "title": "DOM-based XSS riski (%s)" % desc,
                    "evidence": _excerpt(resp["body"], rx, 100),
                    "cwe": "CWE-79",
                    "fix": "Konum kaynaklarını (hash/search) DOM'a yazmadan önce sterilize edin."
                })
                break

    return findings


def test_csrf(client, base_url):
    """CSRF savunması: form token'ı + SameSite çerez kontrolü."""
    findings = []
    resp = client.get(base_url)
    if resp["error"]:
        return findings

    body = resp["body"]
    forms = re.findall(r"<form[^>]*>([\s\S]*?)</form>", body, re.IGNORECASE)
    state_changing = [f for f in forms if re.search(r'<form[^>]*method=["\'](?:post|get)["\']', body, re.IGNORECASE)]

    if not forms:
        findings.append({
            "test": "CSRF", "severity": "BİLGİ", "title": "Test edilebilir form yok",
            "evidence": "Sayfada <form> bulunamadı.", "cwe": "-", "fix": "-"
        })
        return findings

    # Form token kontrolü
    forms_without_token = []
    for i, form_html in enumerate(forms):
        if not CSRF_TOKEN_FIELDS.search(form_html):
            forms_without_token.append(i + 1)

    # SameSite çerez kontrolü
    set_cookies = []
    for hk, hv in resp["headers"].items():
        if hk.lower() == "set-cookie":
            set_cookies.append(hv)
    samesite_ok = any("samesite" in c.lower() and ("strict" in c.lower() or "lax" in c.lower()) for c in set_cookies)

    if forms_without_token and not samesite_ok:
        findings.append({
            "test": "CSRF", "severity": "YÜKSEK",
            "title": "CSRF koruması zayıf (%d/%d formda token yok, SameSite çerez yok)" % (len(forms_without_token), len(forms)),
            "evidence": "Token'sız form indeksleri: %s; Set-Cookie başlıklarında SameSite Strict/Lax bulunamadı." % forms_without_token[:5],
            "cwe": "CWE-352",
            "fix": "Formlara CSRF token ekleyin; oturum çerezlerine SameSite=Lax/Strict tanımlayın."
        })
    elif forms_without_token:
        findings.append({
            "test": "CSRF", "severity": "ORTA",
            "title": "Bazı formlarda CSRF token yok (SameSite çerez kısmi koruma sağlıyor)",
            "evidence": "Token'sız form indeksleri: %s" % forms_without_token[:5],
            "cwe": "CWE-352",
            "fix": "Tüm durum değiştiren formlara token ekleyin."
        })
    elif not samesite_ok:
        findings.append({
            "test": "CSRF", "severity": "ORTA",
            "title": "Oturum çerezinde SameSite bayrağı yok",
            "evidence": "Set-Cookie: %s" % (set_cookies[0][:80] if set_cookies else "(çerez yok)"),
            "cwe": "CWE-352",
            "fix": "Çerezlere SameSite=Lax ekleyin."
        })

    return findings


def test_ssrf(client, base_url):
    """SSRF şüphesi: URL-benzeri parametreleri iç ağ adresiyle deneyip yanıt farkı analiz eder."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    if not parsed.query:
        return findings

    # URL-benzeri parametre adları
    url_params = URLVAL_PARAM_PATTERN.findall(parsed.query)
    if not url_params:
        return findings

    baseline = client.get(base_url)
    if baseline["error"]:
        return findings

    for pname, pval in url_params[:3]:
        probe_params = dict(urllib.parse.parse_qs(parsed.query, keep_blank_values=True))
        probe_params = {k: v[0] for k, v in probe_params.items()}
        probe_params[pname] = SSRF_PROBE_TARGET
        resp = client.get(_build_url(parsed, probe_params))
        if resp["error"]:
            continue

        # Yanıt farkı: durum kodu değişimi veya hata mesajı iç ağ bağlantısını ele verir
        internal_signals = [
            r"connection refused", r"127\.0\.0\.1", r"localhost",
            r"curl error", r"failed to connect", r"bağlantı reddedildi"
        ]
        signal_hit = [s for s in internal_signals if re.search(s, resp["body"], re.IGNORECASE)]
        if resp["status"] != baseline["status"] or (signal_hit and not any(re.search(s, baseline["body"] or "", re.IGNORECASE) for s in internal_signals)):
            findings.append({
                "test": "SSRF", "severity": "YÜKSEK",
                "title": "SSRF şüphesi (%s parametresi iç ağ adresini işliyor)" % pname,
                "evidence": "127.0.0.1 değeri gönderildiğinde durum %s→%s; sinyal: %s" % (
                    baseline["status"], resp["status"], ", ".join(signal_hit) or "(yanıt farkı)"),
                "cwe": "CWE-918",
                "fix": "İstek öncesi DNS çözümlemesi ile özel IP aralıklarını reddedin (SSRF guard)."
            })
            break

    return findings


def test_port_scan(hostname):
    """Temel TCP connect taraması (24 yaygın port, paralel soket kontrolü ile ~3 sn'de tamamlanır)."""
    from concurrent.futures import ThreadPoolExecutor
    findings = []
    open_ports = []

    def _probe_port(item):
        port, service = item
        try:
            with socket.create_connection((hostname, port), timeout=1.2):
                return {"port": port, "service": service}
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None

    with ThreadPoolExecutor(max_workers=12) as ex:
        for res in ex.map(_probe_port, COMMON_PORTS.items()):
            if res:
                open_ports.append(res)
    open_ports.sort(key=lambda x: x["port"])

    risky = [p for p in open_ports if p["service"] in ("Docker API", "Redis", "MongoDB", "Elasticsearch", "VNC", "RDP", "MSSQL", "Oracle", "MySQL", "PostgreSQL")]
    if risky:
        findings.append({
            "test": "Port Taraması", "severity": "ORTA",
            "title": "Yayına açık veritabanı/altyapı portu tespit edildi",
            "evidence": ", ".join("%d/%s" % (p["port"], p["service"]) for p in risky),
            "cwe": "CWE-668",
            "fix": "Bu portları güvenlik duvarı ile kısıtlayın; yalnızca iç ağdan erişilebilir yapın."
        })

    # Bilgi bulgusu: tüm açık portlar listesi
    findings.append({
        "test": "Port Taraması", "severity": "BİLGİ",
        "title": "Açık portlar (%d/%d taranan)" % (len(open_ports), len(COMMON_PORTS)),
        "evidence": ", ".join("%d/%s" % (p["port"], p["service"]) for p in open_ports) or "(hiçbiri)",
        "cwe": "-", "fix": "-"
    })
    return findings, open_ports


def test_deep_headers(base_url):
    """Derin başlık analizi: CSP direktif detayları + CORS politika zafiyeti (tek istek, pasif)."""
    findings = []
    resp_headers, status = _fetch_headers_only(base_url)
    if resp_headers is None:
        findings.append({
            "test": "Derin Başlık", "severity": "BİLGİ", "title": "Başlıklar alınamadı",
            "evidence": str(status), "cwe": "-", "fix": "-"
        })
        return findings

    # Resmi PHP 21 Ekim 2026 Bülteni (https://www.php.net/archive/2026.php) — Yamasız PHP Sürümü Tespiti (CVE-2026-109618 / CVE-2026-109619)
    xpb = _get_header(resp_headers, "x-powered-by") or ""
    srv_hdr = _get_header(resp_headers, "server") or ""
    php_ver_match = re.search(r"\bPHP/([0-9]+\.[0-9]+\.[0-9]+)", xpb + " " + srv_hdr, re.IGNORECASE)
    if php_ver_match:
        pver = php_ver_match.group(1)
        parts = [int(x) for x in pver.split(".")]
        maj, min_v, pat_v = parts[0], parts[1], parts[2]
        is_vuln_php = False
        if maj < 8 or (maj == 8 and min_v <= 1):
            is_vuln_php = True
        elif maj == 8 and min_v == 2 and pat_v < 36:
            is_vuln_php = True
        elif maj == 8 and min_v == 3 and pat_v < 37:
            is_vuln_php = True
        elif maj == 8 and min_v == 4 and pat_v < 28:
            is_vuln_php = True
        elif maj == 8 and min_v == 5 and pat_v < 13:
            is_vuln_php = True
        if is_vuln_php:
            findings.append({
                "test": "Derin Başlık", "severity": "KRİTİK",
                "title": f"Yamasız PHP Sürümü ({pver}) — 19 Kasım 2026 Güvenlik Sürümü Gerekli (php2shell RCE, FPM smuggling, Session RCE — 17 CVE)",
                "evidence": f"HTTP Başlığı: PHP/{pver} (Yamalı sürümler: 8.5.13, 8.4.28, 8.3.37, 8.2.36 — 19 Kasım 2026)",
                "cwe": "CWE-1104",
                "fix": "Birincil Çözüm (https://www.php.net/archive/2026.php — 19 Kasım 2026): PHP'yi resmi paket kaynaklarından yamalı sürüme (8.5.13, 8.4.28, 8.3.37, 8.2.36) yükseltin ve tüm PHP işçilerini (systemctl restart php*-fpm / apache2 / httpd) tam yeniden başlatın. Bu sürüm 17 güvenlik açığını kapatır: php2shell (CVE-2026-109618/109619), CVE-2026-115560 (session serializer RCE), CVE-2026-129474/129182/129496/129481 (UAF RCE), CVE-2026-129289 (FPM request smuggling), CVE-2026-126714 (session dosya üzerine yazma RCE), CVE-2026-129291 (FPM epoll UAF yetki yükseltme), CVE-2026-128064/127960/128090 ve CVE-2026-129538/129292/129501/129506/15353/129438. Geçici önlemler: session.upload_progress.enabled = Off, fatal_error_backtraces = Off (8.5) ve post_max_size sınırlandırması."
            })

    # Resmi Node.js 21 Ekim 2026 Bülteni (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases) — Yamasız Node.js Sürümü Tespiti
    node_ver_match = re.search(r"\bNode(?:\.js)?[/\s]+v?([0-9]+\.[0-9]+\.[0-9]+)", xpb + " " + srv_hdr, re.IGNORECASE)
    if node_ver_match:
        nver = node_ver_match.group(1)
        nparts = [int(x) for x in nver.split(".")]
        nmaj, nmin, npat = nparts[0], nparts[1], nparts[2]
        is_vuln_node = False
        if nmaj < 22 or nmaj in (23, 25):
            is_vuln_node = True
        elif nmaj == 22 and (nmin < 23 or (nmin == 23 and npat < 4)):
            is_vuln_node = True
        elif nmaj == 24 and (nmin < 22 or (nmin == 22 and npat < 1)):
            is_vuln_node = True
        elif nmaj == 26 and (nmin < 12 or (nmin == 12 and npat < 1)):
            is_vuln_node = True
        if is_vuln_node:
            findings.append({
                "test": "Derin Başlık", "severity": "KRİTİK",
                "title": f"Yamasız Node.js Sürümü (v{nver}) — CVE-2026-111497 (Brotli RCE) & Ekim 2026 Güvenlik Bülteni",
                "evidence": f"HTTP Başlığı: Node.js v{nver} (Yamalı sürümler: v26.12.1, v24.22.1, v22.23.4)",
                "cwe": "CWE-787",
                "fix": "Birincil Çözüm (https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases): Node.js çalışma ortamını resmi yamalı sürüme (v26.12.1, v24.22.1 LTS veya v22.23.4 LTS) yükseltin ve tüm Node.js süreçlerini yeniden başlatın."
            })

    # Pasif OAuth2 Proxy sürüm başlığı kontrolü (CVE-2026-162896, GHSA-63jm-59jj-478j)
    www_auth_hdr = _get_header(resp_headers, "www-authenticate") or ""
    oauth2_proxy_match = re.search(r"\boauth2[-_]proxy[/\s]+v?([0-9]+\.[0-9]+\.[0-9]+)", xpb + " " + srv_hdr + " " + www_auth_hdr, re.IGNORECASE)
    if oauth2_proxy_match:
        op_ver = oauth2_proxy_match.group(1)
        op_parts = tuple(int(x) for x in op_ver.split("."))
        if (7, 5, 1) <= op_parts <= (7, 15, 4):
            findings.append({
                "test": "Derin Başlık", "severity": "KRİTİK",
                "title": f"Yamasız OAuth2 Proxy Sürümü (v{op_ver}) — CVE-2026-162896 (Skip-Auth Path Matching Auth Bypass, CVSS 9.3)",
                "evidence": f"HTTP Başlığı: OAuth2 Proxy v{op_ver} (Etkilenen: 7.5.1 - 7.15.4, Yamalı: >= 7.15.5)",
                "cwe": "CWE-180",
                "fix": "Birincil Çözüm (GHSA-63jm-59jj-478j / CVE-2026-162896): OAuth2 Proxy sürümünü v7.15.5 veya üzerine yükseltin ve --skip-auth-route / --skip-auth-regex muafiyetlerinin aşağı akış (downstream) sunucu yol normalizasyonuyla tutarlılığını doğrulayın."
            })

    # CSP direktif analizi
    csp = _get_header(resp_headers, "content-security-policy")
    if csp:
        if "unsafe-inline" in csp:
            findings.append({
                "test": "Derin Başlık", "severity": "ORTA",
                "title": "CSP: unsafe-inline izni",
                "evidence": _excerpt(csp, "unsafe-inline", 60),
                "cwe": "CWE-693",
                "fix": "script-src 'self' + nonce/hash kullanın; unsafe-inline'den kurtulun."
            })
        if "unsafe-eval" in csp:
            findings.append({
                "test": "Derin Başlık", "severity": "YÜKSEK",
                "title": "CSP: unsafe-eval izni",
                "evidence": _excerpt(csp, "unsafe-eval", 60),
                "cwe": "CWE-693",
                "fix": "eval gerektiren bağımlılıkları kaldırın; CSP'den unsafe-eval'i çıkarın."
            })
        if re.search(r"(?:script-src|default-src)[^;]*\*", csp):
            findings.append({
                "test": "Derin Başlık", "severity": "ORTA",
                "title": "CSP: script-src'de wildcard (*)",
                "evidence": _excerpt(csp, r"script-src", 60),
                "cwe": "CWE-693",
                "fix": "script-src'ı 'self' ve güvenilir alan adlarıyla sınırlandırın."
            })
        if "object-src" not in csp and "default-src" not in csp:
            findings.append({
                "test": "Derin Başlık", "severity": "DÜŞÜK",
                "title": "CSP: object-src/default-src tanımsız",
                "evidence": "object-src 'none' tanımlanmamış.",
                "cwe": "CWE-693",
                "fix": "object-src 'none' ekleyin (plugin içerik enjeksiyonunu engeller)."
            })

    # CORS politika analizi
    acao = _get_header(resp_headers, "access-control-allow-origin")
    acac = _get_header(resp_headers, "access-control-allow-credentials")
    if acao == "*" and acac and acac.lower() == "true":
        findings.append({
            "test": "Derin Başlık", "severity": "YÜKSEK",
            "title": "CORS: wildcard origin + credentials izni",
            "evidence": "Access-Control-Allow-Origin: * + Access-Control-Allow-Credentials: true",
            "cwe": "CWE-942",
            "fix": "Kimlik bilgileriyle wildcard origin kullanmayın; origin allow-list uygulayın."
        })
    elif acao == "*":
        findings.append({
            "test": "Derin Başlık", "severity": "DÜŞÜK",
            "title": "CORS: wildcard origin (geniş erişim)",
            "evidence": "Access-Control-Allow-Origin: *",
            "cwe": "CWE-942",
            "fix": "Hassas kaynaklar için origin'leri allow-list ile sınırlayın."
        })

    # Cache-Control eksikliği (hassas sayfalar için)
    cc = _get_header(resp_headers, "cache-control")
    if cc and re.search(r"no-store|no-cache|private", cc, re.IGNORECASE) is None:
        findings.append({
            "test": "Derin Başlık", "severity": "DÜŞÜK",
            "title": "Cache-Control: önbellek izni kısıtsız",
            "evidence": "Cache-Control: %s" % cc[:60],
            "cwe": "CWE-524",
            "fix": "Hassas yanıtlara Cache-Control: no-store ekleyin."
        })

    return findings


def test_idor_indicators(client, base_url):
    """IDOR göstergeleri: kimlik-benzeri parametreleri tespit edip manuel inceleme önerir (otomatik erişim değiştirmez)."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    if not parsed.query:
        return findings

    id_params = ID_PARAM_PATTERN.findall(parsed.query)
    if id_params:
        findings.append({
            "test": "IDOR", "severity": "ORTA",
            "title": "Kimlik-benzeri parametre tespit edildi (yetki kontrolü doğrulanmalı)",
            "evidence": ", ".join("%s=%s" % (p, v[:20]) for p, v in id_params[:5]),
            "cwe": "CWE-639",
            "fix": "Her istekte kaynağın sahibi sunucu tarafında doğrulanmalı (ownership check). İki farklı hesapla erişim testi yapın."
        })
    return findings


def test_nosqli(client, base_url):
    """NoSQL injection: $ne/$gt operatör prob'ları + Mongo/Redis hata imzaları."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    if not parsed.query:
        return findings

    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    base_params = {k: v[0] for k, v in params.items()}

    nosql_error_sigs = [
        (r"MongoError|MongoDB.*error|BSONError", "MongoDB"),
        (r"mongo:\s*.*\b(?:SyntaxError|TypeError)\b", "MongoDB"),
        (r"WRONGTYPE|Redis.*error", "Redis"),
        (r"CouchDB.*error|couch.*forbidden", "CouchDB"),
    ]

    for pname in list(params.keys())[:3]:
        # 1. $ne operatör probu (error-based + boolean karışımı)
        probe_params = dict(base_params)
        probe_params[pname] = "' || '1'=='1' || ''=='"
        resp = client.get(_build_url(parsed, probe_params))
        if resp["error"]:
            continue
        for sig, engine in nosql_error_sigs:
            if re.search(sig, resp["body"], re.IGNORECASE):
                findings.append({
                    "test": "NoSQL Injection", "severity": "KRİTİK",
                    "title": "NoSQL injection hata sızıntısı (%s parametresi, %s)" % (pname, engine),
                    "evidence": "%s → imza: %s" % (resp["url"][:90], _excerpt(resp["body"], sig)),
                    "cwe": "CWE-943",
                    "fix": "Girdiyi tip doğrulamasından geçirin; sorgu operatörlerini whitelist'le kısıtlayın."
                })
                break

        # 2. $ne boolean farkı: baseline vs $ne:true
        if not findings or findings[-1].get("title", "").find(pname) == -1:
            baseline = client.get(_build_url(parsed, base_params))
            probe2 = dict(base_params)
            probe2[pname + "[$ne]"] = "__nonexistent__"
            resp2 = client.get(_build_url(parsed, {k: v for k, v in probe2.items() if k != pname}))
            if not resp2["error"] and not baseline["error"]:
                if baseline["status"] == 200 and resp2["status"] == 200 and _normal_similarity(baseline["body"], resp2["body"]) < 0.9 and len(baseline["body"]) != len(resp2["body"]):
                    findings.append({
                        "test": "NoSQL Injection", "severity": "YÜKSEK",
                        "title": "NoSQL $ne operatör enjeksiyonu şüphesi (%s parametresi)" % pname,
                        "evidence": "$ne probu yanıt uzunluğunu %d → %d değiştirdi (benzerlik: %.2f)" % (len(baseline["body"]), len(resp2["body"]), _normal_similarity(baseline["body"], resp2["body"])),
                        "cwe": "CWE-943",
                        "fix": "Parametre adlarında operatör enjeksiyonunu engelleyin ($ ile başlayan anahtarları reddedin)."
                    })
    return findings


def test_ssti(client, base_url):
    """SSTI: zararsız matematik marker'ı ({{7*7}}, ${7*7}, <%= 7*7 %>) — 49 yansıması aranır."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    if not parsed.query:
        return findings

    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    base_params = {k: v[0] for k, v in params.items()}

    markers = [
        ("{{7*7}}", "Jinja2/Twig/Liquid"),
        ("${7*7}", "FreeMarker/Thymeleaf/JSP EL"),
        ("<%= 7*7 %>", "ERB/EJS"),
        ("#{7*7}", "Ruby ERB/Thymeleaf"),
        ("%{7*7}", "Mako"),
    ]

    for pname in list(params.keys())[:3]:
        for payload, engine in markers:
            probe_params = dict(base_params)
            probe_params[pname] = payload
            resp = client.get(_build_url(parsed, probe_params))
            if resp["error"]:
                continue
            # 7*7 = 49: marker'ın hesaplanıp hesaplanmadığına bakılır
            body = resp["body"]
            payload_rendered = ("49" in body) and (payload not in body)
            if payload_rendered:
                findings.append({
                    "test": "SSTI", "severity": "KRİTİK",
                    "title": "Server-Side Template Injection (%s parametresi, %s)" % (pname, engine),
                    "evidence": "Payload %r gönderildi; yanıt 49 içeriyor ve payload ham olarak dönmedi — şablon motoru ifadeyi değerlendirdi." % payload,
                    "cwe": "CWE-1336",
                    "fix": "Kullanıcı girdisini şablon olarak değerlendirmeyin; veri olarak geçirin (context/data parametresi)."
                })
                break  # ilk çalışan motor yeterli
    return findings


def test_open_redirect(client, base_url):
    """Open redirect: URL-benzeri parametrelere marker hedefi koyup Location başlığı kontrolü."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    if not parsed.query:
        return findings

    url_params = URLVAL_PARAM_PATTERN.findall(parsed.query)
    if not url_params:
        return findings

    MARKER_HOST = "wss-marker-redirect-test.example.org"
    for pname, pval in url_params[:3]:
        probe_params = dict(urllib.parse.parse_qs(parsed.query, keep_blank_values=True))
        probe_params = {k: v[0] for k, v in probe_params.items()}
        probe_params[pname] = "https://" + MARKER_HOST

        # Rate-limited client redirect takibi yapmadığından manuel kontrol: Location başlığına bak
        url = _build_url(parsed, probe_params)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 WebSecurityScanner/1.0"}, method="GET")
            # NoRedirect opener: 3xx yanıtı olduğu gibi yakalanır
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args, **kwargs):
                    return None
            opener = urllib.request.build_opener(NoRedirect)
            client.request_count += 1  # rate limit sayaçlarına dahil et
            client.last_request_at = time.time()
            try:
                resp = opener.open(req, timeout=REQUEST_TIMEOUT)
                location = resp.headers.get("Location") or ""
                status = resp.status
            except urllib.error.HTTPError as e:
                location = (e.headers or {}).get("Location") or ""
                status = e.code
        except Exception:
            continue

        if status in (301, 302, 303, 307, 308) and MARKER_HOST in location:
            findings.append({
                "test": "Open Redirect", "severity": "ORTA",
                "title": "Open redirect (%s parametresi)" % pname,
                "evidence": "https://%s değeri gönderildiğinde sunucu Location: %s başlığıyla döndü (HTTP %s)" % (MARKER_HOST, location[:90], status),
                "cwe": "CWE-601",
                "fix": "Yönlendirme hedeflerini allow-list ile doğrulayın; harici alan adlarına yönlendirmeyin."
            })
            break  # bir kanıt yeterli
    return findings


# =============================================================
# Faz 7 (Claude-Red Entegrasyonu):
# 1) Aktif CORS Origin Reflection & Null/Prefix Bypass (offensive-api-security)
# 2) Canlı JWT & OAuth 2.0 / OIDC Güvenlik Analizi (offensive-jwt & offensive-oauth)
# 3) Aktif GraphQL Introspection, Field Suggestion & Batching (offensive-graphql)
# 4) HTTP Parameter Pollution (HPP) & Web Cache Poisoning / Desync (offensive-parameter-pollution)
# =============================================================
def test_cors_active(client, base_url):
    """Aktif CORS testi: Keyfi Origin, null Origin ve prefix/suffix bypass denemeleri."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname or "example.com"
    scheme = parsed.scheme or "https"

    test_origins = [
        ("https://evil-cors-scanner.example.org", "Keyfi (Arbitrary) Origin Yansıması"),
        ("null", "Null Origin (Sandbox iframe bypass) İzni"),
        (f"{scheme}://{host}.evil-scanner.example.org", "Subdomain/Suffix Regex Bypass İzni"),
        (f"{scheme}://evil-{host}", "Prefix Regex Bypass İzni"),
    ]

    for origin_val, desc in test_origins:
        resp = client.get(base_url, headers={"Origin": origin_val})
        if resp["error"]:
            continue
        acao = _get_header(resp["headers"], "access-control-allow-origin") or ""
        acac = (_get_header(resp["headers"], "access-control-allow-credentials") or "").lower()
        if acao and (acao == origin_val or (origin_val == "null" and acao == "null")):
            if acac == "true":
                findings.append({
                    "test": "CORS Aktif", "severity": "KRİTİK",
                    "title": f"Aktif CORS Zafiyeti: {desc} + Credentials=true",
                    "evidence": f"Origin: {origin_val} → Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: true",
                    "cwe": "CWE-942",
                    "fix": "Origin başlığını doğrudan yansıtmayın; katı tam eşleşmeli (exact-match) allow-list kullanın ve null origin'i reddedin."
                })
                break
            else:
                findings.append({
                    "test": "CORS Aktif", "severity": "ORTA",
                    "title": f"Aktif CORS Origin Yansıması ({desc})",
                    "evidence": f"Origin: {origin_val} → Access-Control-Allow-Origin: {acao} (Credentials kapalı)",
                    "cwe": "CWE-942",
                    "fix": "Yalnızca güvenilir origin'lere izin verin; dinamik Origin yansımasını kaldırın."
                })
                break
    return findings


def _b64url_decode(data_str):
    import base64
    pad = "=" * ((4 - len(data_str) % 4) % 4)
    return base64.urlsafe_b64decode((data_str + pad).encode("ascii"))


def test_jwt_oauth(client, base_url):
    """Canlı JWT token analizi (alg:none, kid/jku/x5u, zayıf HMAC secret) ve OAuth 2.0 / OIDC akış denetimi."""
    import hmac
    import hashlib
    findings = []
    resp = client.get(base_url)
    if resp["error"]:
        return findings

    # 1. Yanıt başlıklarında (Set-Cookie, Authorization) ve gövdede JWT token ara
    raw_sources = []
    for hk, hv in resp["headers"].items():
        if hk.lower() in ("set-cookie", "authorization", "x-auth-token", "x-access-token"):
            raw_sources.append(hv)
    raw_sources.append((resp["body"] or "")[:30000])

    jwt_regex = re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)\b")
    found_jwts = []
    for src in raw_sources:
        for m in jwt_regex.finditer(src):
            tok = m.group(1)
            if tok not in found_jwts:
                found_jwts.append(tok)

    weak_secrets = [
        "secret", "password", "123456", "jwt_secret", "secretkey", "changeme",
        "admin", "key", "private", "default", "mysecret", "supersecret", "test"
    ]

    for tok in found_jwts[:3]:
        parts = tok.split(".")
        if len(parts) < 2:
            continue
        try:
            hdr = json.loads(_b64url_decode(parts[0]).decode("utf-8", errors="replace"))
            payload = json.loads(_b64url_decode(parts[1]).decode("utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(hdr, dict) or not isinstance(payload, dict):
            continue

        alg = str(hdr.get("alg", "")).strip()
        if alg.lower() == "none" or not parts[2]:
            findings.append({
                "test": "JWT & OAuth", "severity": "KRİTİK",
                "title": "JWT İmzasız Algoritma (alg: none) veya Boş İmza",
                "evidence": f"Header: {json.dumps(hdr)[:100]}",
                "cwe": "CWE-347",
                "fix": "JWT doğrulayıcıda 'none' algoritmasını açıkça reddedin ve algoritmayı sunucu tarafında sabitleyin."
            })

        for hdr_key in ("jku", "x5u"):
            if hdr_key in hdr:
                findings.append({
                    "test": "JWT & OAuth", "severity": "YÜKSEK",
                    "title": f"JWT Header '{hdr_key}' Harici Anahtar URL'si İçeriyor (SSRF / Key Spoofing Riski)",
                    "evidence": f"{hdr_key}: {str(hdr.get(hdr_key))[:100]}",
                    "cwe": "CWE-347",
                    "fix": "JWT doğrulamasında istemciden gelen jku/x5u başlıklarına güvenmeyin; yerel/sabit JWKS kullanın."
                })

        if "kid" in hdr:
            kid_val = str(hdr.get("kid", ""))
            if "/" in kid_val or ".." in kid_val or "'" in kid_val:
                findings.append({
                    "test": "JWT & OAuth", "severity": "YÜKSEK",
                    "title": "JWT 'kid' Başlığında Dosya Yolu / Enjeksiyon Kalıbı",
                    "evidence": f"kid={kid_val[:80]}",
                    "cwe": "CWE-22",
                    "fix": "kid parametresini yalnızca alfanümerik bir anahtar kimliği olarak doğrulayın; dosya sistemine veya SQL sorgusuna doğrudan geçirmeyin."
                })

        if "exp" not in payload:
            findings.append({
                "test": "JWT & OAuth", "severity": "ORTA",
                "title": "JWT Token'da Son Kullanma Tarihi (exp claim) Yok",
                "evidence": f"Payload anahtarları: {', '.join(list(payload.keys())[:8])}",
                "cwe": "CWE-613",
                "fix": "Tüm JWT token'larına kısa ömürlü 'exp' (expiration) alanı ekleyin."
            })

        # Zayıf HMAC secret offline testi (HS256)
        if alg.upper() == "HS256" and len(parts) == 3 and parts[2]:
            signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
            try:
                sig_bytes = _b64url_decode(parts[2])
                for sec in weak_secrets:
                    calc = hmac.new(sec.encode("utf-8"), signing_input, hashlib.sha256).digest()
                    if hmac.compare_digest(calc, sig_bytes):
                        findings.append({
                            "test": "JWT & OAuth", "severity": "KRİTİK",
                            "title": f"JWT Zayıf HMAC Secret Kırıldı ('{sec}')",
                            "evidence": f"HS256 imzası yaygın sözlük anahtarı '{sec}' ile doğrulandı.",
                            "cwe": "CWE-798",
                            "fix": "En az 256-bit kriptografik olarak rastgele bir JWT secret kullanın veya RS256/EdDSA asimetrik imzaya geçin."
                        })
                        break
            except Exception:
                pass

    # 2. OAuth 2.0 / OIDC Parametre ve Uç Nokta Denetimi
    parsed = urllib.parse.urlparse(base_url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    if any(k in qs for k in ("client_id", "redirect_uri", "response_type")):
        if "state" not in qs or not qs.get("state", [""])[0]:
            findings.append({
                "test": "JWT & OAuth", "severity": "YÜKSEK",
                "title": "OAuth 2.0 Yetkilendirme İsteğinde 'state' Parametresi Eksik (OAuth CSRF)",
                "evidence": f"URL: {base_url[:120]} (client_id/redirect_uri var ancak state yok)",
                "cwe": "CWE-352",
                "fix": "OAuth akışlarında oturuma bağlı, tahmin edilemez 'state' ve 'code_challenge' (PKCE S256) parametrelerini zorunlu kılın."
            })
        if qs.get("response_type", [""])[0] == "token":
            findings.append({
                "test": "JWT & OAuth", "severity": "ORTA",
                "title": "OAuth 2.0 Güvensiz Implicit Flow (response_type=token) Kullanımı",
                "evidence": "response_type=token (Access token URL fragment ve Referer üzerinden sızabilir)",
                "cwe": "CWE-522",
                "fix": "Implicit Flow yerine PKCE destekli Authorization Code Flow (response_type=code) kullanın."
            })

    # OIDC Discovery (.well-known/openid-configuration) kontrolü
    oidc_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/openid-configuration"
    oidc_resp = client.get(oidc_url)
    if not oidc_resp["error"] and oidc_resp["status"] == 200 and "authorization_endpoint" in (oidc_resp["body"] or ""):
        try:
            oidc_data = json.loads(oidc_resp["body"])
            methods = oidc_data.get("code_challenge_methods_supported") or []
            if "plain" in methods:
                findings.append({
                    "test": "JWT & OAuth", "severity": "ORTA",
                    "title": "OIDC Yapılandırması 'plain' PKCE Metoduna İzin Veriyor (PKCE Downgrade Riski)",
                    "evidence": f"code_challenge_methods_supported: {methods}",
                    "cwe": "CWE-326",
                    "fix": "PKCE için yalnızca 'S256' metoduna izin verin; 'plain' metodunu devre dışı bırakın."
                })
        except Exception:
            pass

    return findings


def test_graphql_active(client, base_url):
    """Aktif GraphQL testi: Introspection ifşası, Query Batching (brute-force/rate-limit bypass) ve Field Suggestion."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    origin_base = f"{parsed.scheme}://{parsed.netloc}"

    candidates = []
    if "graphql" in parsed.path.lower() or "gql" in parsed.path.lower():
        candidates.append(base_url)
    for p in ("/graphql", "/api/graphql"):
        u = origin_base + p
        if u not in candidates:
            candidates.append(u)

    for gql_url in candidates[:2]:
        # 1. Introspection sorgusu
        intro_payload = json.dumps({"query": "query{__schema{queryType{name}types{name}}}"})
        resp = client.request(gql_url, method="POST", headers={"Content-Type": "application/json"}, data=intro_payload)
        if resp["error"] or resp["status"] not in (200, 400):
            continue
        body = resp["body"] or ""
        if "__schema" in body and "queryType" in body:
            findings.append({
                "test": "GraphQL", "severity": "ORTA",
                "title": f"GraphQL Introspection Üretim Ortamında Açık ({gql_url})",
                "evidence": _excerpt(body, r"__schema|queryType", 90),
                "cwe": "CWE-200",
                "fix": "Üretim ortamında GraphQL introspection sorgularını kapatın ve sorgu derinlik sınırı (maxDepth) uygulayın."
            })

        # 2. Array Query Batching testi (Rate-limit / OTP brute-force bypass riski)
        batch_payload = json.dumps([{"query": "{__typename}"}, {"query": "{__typename}"}])
        b_resp = client.request(gql_url, method="POST", headers={"Content-Type": "application/json"}, data=batch_payload)
        if not b_resp["error"] and b_resp["status"] == 200:
            b_body = (b_resp["body"] or "").strip()
            if b_body.startswith("[") and b_body.count("__typename") >= 2:
                findings.append({
                    "test": "GraphQL", "severity": "ORTA",
                    "title": f"GraphQL Array Batching Aktif — Rate-Limit / Brute-Force Bypass Riski ({gql_url})",
                    "evidence": f"Tek HTTP POST içinde çoklu dizi sorgusu çalıştırıldı: {b_body[:100]}",
                    "cwe": "CWE-307",
                    "fix": "GraphQL sunucusunda dizi tabanlı batching'i kapatın veya batch başına işlem/maliyet sınırı uygulayın."
                })
        break
    return findings


def test_hpp_and_cache_poisoning(client, base_url):
    """HTTP Parameter Pollution (HPP) ve X-Forwarded-Host önbellek zehirleme / desync yansıma testi."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)

    # 1. X-Forwarded-Host / X-Forwarded-Scheme yansıma testi (Web Cache Poisoning / Password Reset Poisoning)
    canary_host = "wss-cache-canary.example.org"
    resp_hdr = client.get(base_url, headers={"X-Forwarded-Host": canary_host, "X-Forwarded-Server": canary_host})
    if not resp_hdr["error"]:
        body_hdr = resp_hdr["body"] or ""
        loc_hdr = _get_header(resp_hdr["headers"], "location") or ""
        if canary_host in body_hdr or canary_host in loc_hdr:
            findings.append({
                "test": "HPP & Header Poisoning", "severity": "YÜKSEK",
                "title": "X-Forwarded-Host Başlık Yansıması (Web Cache / Password Reset Poisoning)",
                "evidence": f"X-Forwarded-Host: {canary_host} değeri yanıt gövdesine veya Location başlığına yansıdı.",
                "cwe": "CWE-644",
                "fix": "Uygulamada mutlak URL üretirken X-Forwarded-Host başlığına güvenmeyin; sabit canonical host tanımı kullanın."
            })

    # 2. HTTP Parameter Pollution (HPP) — tekrarlı parametre ayrıştırma farkı
    if parsed.query:
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        for pname in list(params.keys())[:2]:
            orig_val = params[pname][0]
            hpp_marker = "wsshpp991"
            dup_query = parsed.query + f"&{urllib.parse.quote(pname)}={hpp_marker}"
            hpp_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, dup_query, ""))
            hpp_resp = client.get(hpp_url)
            if hpp_resp["error"]:
                continue
            if hpp_resp["status"] == 500:
                findings.append({
                    "test": "HPP & Header Poisoning", "severity": "ORTA",
                    "title": f"HTTP Parameter Pollution (HPP) Sunucu Hatası Tetikledi ({pname})",
                    "evidence": f"Tekrarlı parametre ({pname}={orig_val}&{pname}={hpp_marker}) HTTP 500 döndürdü (beklenmeyen dizi/string dönüşümü).",
                    "cwe": "CWE-235",
                    "fix": "Tekil beklenen sorgu parametrelerinin dizi (array) olarak gelmesi durumunu tip doğrulamasıyla engelleyin."
                })
                break
            elif orig_val in (hpp_resp["body"] or "") and hpp_marker in (hpp_resp["body"] or "") and f"{orig_val},{hpp_marker}" in (hpp_resp["body"] or ""):
                findings.append({
                    "test": "HPP & Header Poisoning", "severity": "DÜŞÜK",
                    "title": f"HTTP Parameter Pollution (HPP) Parametre Birleştirme Davranışı ({pname})",
                    "evidence": f"Tekrarlı parametreler virgülle birleştirilerek işlendi ({orig_val},{hpp_marker}) — WAF bypass riski.",
                    "cwe": "CWE-235",
                    "fix": "Ön-uç doğrulaması ile arka-uç yönlendiricisinin tekrarlı parametrelerde aynı öncelik kuralını kullandığından emin olun."
                })
                break

    # 3. Nuxt / Nitro Çift Slash (//) Middleware & Yetkilendirme Atlatma Testi (CVE-2026-128077 / GHSA-r99w-jh2x-3mg9)
    findings.extend(test_path_normalization_bypass(client, base_url))

    # 4. SvelteKit URIError & Proxy Crash Kontrolleri (Güvenli Mod / Non-Destructive - CVE-2026-128117 & CVE-2026-128123)
    findings.extend(test_sveltekit_urierror_probe(client, base_url))

    # 5. Bootstrap & Pre-Auth Uç Nokta Kontrolleri (CVE-2026-122247 Budibase, CVE-2026-114516 Etherpad, CVE-2026-58192 Appium)
    findings.extend(test_bootstrap_and_preauth_endpoints(client, base_url))

    # 6. Açık MCP Bridge & Boş Nesne ({}) Auth Bypass Kontrolleri (30 Kasım 2026 Radarı: CVE-2026-59726 & CVE-2026-133469)
    findings.extend(test_mcp_and_empty_object_auth(client, base_url))

    # 7. WebSocket/Engine.IO & Vue SSR/i18n Probları (7 Aralık 2026 Radarı: CVE-2026-144306/303/302 & CVE-2026-144408/406)
    findings.extend(test_ws_and_vue_i18n_probes(client, base_url))

    # 8. DNS Rebinding / Anonim Deployment Anahtarı ve OTP Rate-Limit Kontrolleri (14 Aralık 2026 Radarı)
    findings.extend(test_dev_server_dns_rebinding(client, base_url))
    findings.extend(test_verification_code_rate_limit(client, base_url))

    return findings


def test_path_normalization_bypass(client, base_url):
    """CVE-2026-128077 (Nuxt/Nitro) kapsamında 401/403 dönen uç noktaların // (çift eğik çizgi) önekiyle 200 OK dönüp dönmediğini denetler."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    candidate_paths = []
    cur_path = parsed.path if parsed.path and parsed.path != "/" else ""
    if cur_path:
        candidate_paths.append(cur_path)
    for p in ("/admin", "/api/admin", "/dashboard", "/internal"):
        if p not in candidate_paths:
            candidate_paths.append(p)

    not_found_body = None
    for path in candidate_paths[:4]:
        norm_url = f"{origin}{path}"
        base_resp = client.get(norm_url)
        if base_resp.get("error") or base_resp.get("status") not in (401, 403):
            continue
        clean_rel = path.lstrip("/")
        if not clean_rel:
            continue
        dbl_url = f"{origin}//{clean_rel}"
        dbl_resp = client.get(dbl_url)
        if not dbl_resp.get("error") and dbl_resp.get("status") == 200:
            body = dbl_resp.get("body") or ""
            if len(body.strip()) < 32:
                continue
            if not_found_body is None:
                nf_resp = client.get(f"{origin}/wss-nonexistent-404-probe-9182")
                not_found_body = (nf_resp.get("body") or "") if not nf_resp.get("error") else ""
            if not_found_body and _normal_similarity(body, not_found_body) > 0.90:
                continue
            findings.append({
                "test": "Path Normalization & Middleware Bypass",
                "severity": "YÜKSEK",
                "title": f"Çift Eğik Çizgi (//) ile Middleware / Yetkilendirme Atlatma (CVE-2026-128077): {path}",
                "url": dbl_url,
                "param": "URL Path (//)",
                "payload": f"//{clean_rel}",
                "evidence": (
                    f"Normal uç nokta ({norm_url}) HTTP {base_resp['status']} döndürürken, çift eğik çizgili "
                    f"istek ({dbl_url}) HTTP 200 OK ({len(body)} bayt) döndürdü."
                ),
                "cwe": "CWE-287",
                "fix": (
                    "Nuxt >= 3.21.2 sürümüne güncelleyin ve sunucu middleware katmanında yol eşleştirmeden önce "
                    r"çoklu eğik çizgileri normalize edin (path.replace(/^/+/, '/'))."
                ),
            })
            break
    return findings


def test_sveltekit_urierror_probe(client, base_url):
    """CVE-2026-128117 (@sveltejs/kit reroute URIError) ve CVE-2026-128123 (@sveltejs/adapter-node proxy DoS) güvenli mod anomalisi testi."""
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    probe_url = f"{origin}/%E0%A4%A"
    resp = client.get(probe_url)
    body = resp.get("body") or ""
    status = resp.get("status") or 0
    if status >= 500 and any(tok in body for tok in ("URIError", "URI malformed", "decodeURI", "decodeURIComponent", "@sveltejs/kit", "adapter-node")):
        findings.append({
            "test": "SvelteKit URIError & Proxy Crash Check",
            "severity": "ORTA",
            "title": "Bozuk Yüzdelik Kodlamada Yakalanamayan URIError / Sunucu Hatası (CVE-2026-128117)",
            "url": probe_url,
            "param": "URL Path (%E0%A4%A)",
            "payload": "/%E0%A4%A",
            "evidence": f"Bozuk UTF-8 yüzdelik kodlama isteğinde sunucu HTTP {status} ve URIError izi döndürdü: {_excerpt(body, 'URI', 140)}",
            "cwe": "CWE-248",
            "fix": "@sveltejs/kit >= 3.1.1 ve @sveltejs/adapter-node >= 5.5.8 sürümlerine güncelleyin; özel reroute kancalarında decodeURIComponent çağrılarını try/catch içine alın.",
        })
    return findings


def test_bootstrap_and_preauth_endpoints(client, base_url):
    """
    23 Kasım 2026 Upstream Radarı DAST Kontrolleri (salt-okunur güvenli GET parmak izi):
    - Budibase kimlik doğrulamasız global-admin/tenant kurulum (bootstrap) yüzeyi (CVE-2026-122247)
    - Etherpad Lite pre-auth dosya okuma eklenti yüzeyi (CVE-2026-114516)
    - Appium storage-plugin kimlik doğrulamasız depolama listeleme yüzeyi (CVE-2026-58192)
    Not: Hiçbir zaman yıkıcı DELETE veya hesap oluşturma (POST) isteği göndermez; yalnızca salt-okunur GET yapar.
    """
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    # 1) Low-code / Budibase açık admin/tenant kurulum durumu kontrolü (CVE-2026-122247)
    for ep in ("/api/system/status", "/api/global/users/init"):
        probe = f"{origin}{ep}"
        resp = client.get(probe)
        status = resp.get("status") or 0
        body = (resp.get("body") or "")[:4000]
        low_body = body.lower()
        if status == 200 and (
            ('"owner"' in low_body and '"initialized":false' in low_body.replace(" ", ""))
            or ("budibase" in low_body and any(k in low_body for k in ("selfhost", "tenant", "setup", "init")))
        ):
            findings.append({
                "test": "Bootstrap & Pre-Auth Endpoint Check",
                "severity": "KRİTİK",
                "title": "Kimlik Doğrulamasız Admin / Tenant Kurulum (Bootstrap) Yüzeyi Açık (CVE-2026-122247)",
                "url": probe,
                "param": ep,
                "payload": ep,
                "evidence": f"Salt-okunur GET {ep} isteği HTTP 200 ile açık kurulum/tenant durumu döndürdü: {body[:160]}",
                "cwe": "CWE-306",
                "fix": "Kurulum/tenant bootstrap uç noktalarını üretimde tamamen kapatın veya tek kullanımlık bootstrap belirteci + IP kısıtlaması arkasına alın (@budibase/server güvenlik bültenini takip edin).",
            })
            break

    # 2) Etherpad Lite eklenti parmak izi (CVE-2026-114516)
    ep_probe = f"{origin}/static/plugins/ep_etherpad-lite/static/js/pad.js"
    ep_resp = client.get(ep_probe)
    if (ep_resp.get("status") or 0) == 200 and len(ep_resp.get("body") or "") > 40:
        findings.append({
            "test": "Bootstrap & Pre-Auth Endpoint Check",
            "severity": "YÜKSEK",
            "title": "Etherpad Lite (ep_etherpad-lite) Yüzeyi Tespit Edildi — Sürüm Doğrulaması Gerekli (CVE-2026-114516)",
            "url": ep_probe,
            "param": "ep_etherpad-lite",
            "payload": "/static/plugins/ep_etherpad-lite/static/js/pad.js",
            "evidence": "Etherpad Lite statik eklenti yolu HTTP 200 döndürdü; ep_etherpad-lite < 3.3.3 sürümleri pre-auth keyfi dosya okuma (CVE-2026-114516) içerir.",
            "cwe": "CWE-22",
            "fix": "ep_etherpad-lite paketini >= 3.3.3 sürümüne güncelleyin ve statik dosya sunucularında katı yol doğrulaması uygulayın.",
        })

    # 3) Appium Storage Plugin kimlik doğrulamasız depolama uç noktası (CVE-2026-58192)
    st_probe = f"{origin}/storage/list"
    st_resp = client.get(st_probe)
    st_body = (st_resp.get("body") or "")[:2000]
    if (st_resp.get("status") or 0) == 200 and ("[" in st_body or "files" in st_body.lower() or "storage" in st_body.lower()):
        if "appium" in st_body.lower() or "storage" in (st_resp.get("headers") or {}).get("x-powered-by", "").lower() or st_body.strip().startswith("["):
            findings.append({
                "test": "Bootstrap & Pre-Auth Endpoint Check",
                "severity": "YÜKSEK",
                "title": "Kimlik Doğrulamasız Depolama Listeleme Yüzeyi — @appium/storage-plugin Riski (CVE-2026-58192)",
                "url": st_probe,
                "param": "/storage/list",
                "payload": "/storage/list",
                "evidence": f"GET /storage/list kimlik doğrulaması olmadan HTTP 200 döndürdü: {st_body[:140]}",
                "cwe": "CWE-22",
                "fix": "@appium/storage-plugin >= 1.1.6 sürümüne güncelleyin ve tüm dosya depolama/silme uç noktalarını güçlü kimlik doğrulaması ile koruyun.",
            })

    return findings


def test_mcp_and_empty_object_auth(client, base_url):
    """
    30 Kasım 2026 Upstream Radarı DAST Kontrolleri (güvenli / non-destructive):
    1. Kimlik doğrulamasız dışa açık MCP (Model Context Protocol) bridge SSE/JSON-RPC uç noktası (CVE-2026-59726 ruflo & Strix aa66dc2)
    2. JSON login/token uç noktalarında boş nesne ({}) tip zorlama auth bypass kontrolü (CVE-2026-133469 xo-server)
    """
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    # 1) Dışa açık kimlik doğrulamasız MCP Bridge / SSE uç noktası kontrolü (salt-okunur GET)
    for ep in ("/mcp", "/sse", "/mcp/sse", "/api/mcp"):
        probe = f"{origin}{ep}"
        resp = client.get(probe, headers={"Accept": "text/event-stream, application/json"})
        status = resp.get("status") or 0
        body = (resp.get("body") or "")[:2000]
        hdrs = {str(k).lower(): str(v).lower() for k, v in (resp.get("headers") or {}).items()}
        ct = hdrs.get("content-type", "")
        low_body = body.lower()
        if status == 200 and (
            "text/event-stream" in ct
            or ("jsonrpc" in low_body and any(k in low_body for k in ("tools/list", "mcp", "sessionid", "endpoint")))
            or ("event: endpoint" in low_body)
        ):
            findings.append({
                "test": "MCP Bridge & Auth Type-Confusion Check",
                "severity": "KRİTİK",
                "title": "Kimlik Doğrulamasız Dışa Açık MCP Bridge (SSE / JSON-RPC) Yüzeyi (CVE-2026-59726)",
                "url": probe,
                "param": ep,
                "payload": ep,
                "evidence": f"GET {ep} kimlik doğrulaması olmadan HTTP 200 (Content-Type: {ct or 'n/a'}) döndürdü: {body[:160]}",
                "cwe": "CWE-306",
                "fix": "MCP köprülerini ve yardımcı proxy'leri yalnızca 127.0.0.1 (loopback) adresine bağlayın, dış erişimde zorunlu Bearer/mTLS kimlik doğrulaması uygulayın ve ruflo >= 3.16.3 kullanın.",
            })
            break

    # 2) Boş Nesne ({}) Auth Bypass (Type Confusion) Kontrolü (CVE-2026-133469)
    if hasattr(client, "request"):
        payload_json = json.dumps({"token": {}, "username": "", "password": {}})
        for ep in ("/api/login", "/api/auth/login", "/auth/token"):
            probe = f"{origin}{ep}"
            resp = client.request(
                probe,
                method="POST",
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                data=payload_json.encode("utf-8"),
            )
            status = resp.get("status") or 0
            body = (resp.get("body") or "")[:2000]
            low_body = body.lower()
            hdrs = {str(k).lower(): str(v).lower() for k, v in (resp.get("headers") or {}).items()}
            has_session_grant = (
                "set-cookie" in hdrs
                or any(k in low_body for k in ('"authenticated":true', '"access_token"', '"jwt"', '"session"'))
            )
            if status == 200 and has_session_grant and "error" not in low_body:
                findings.append({
                    "test": "MCP Bridge & Auth Type-Confusion Check",
                    "severity": "KRİTİK",
                    "title": "Boş Nesne ({}) Login Token Doğrulama Atlatma (Empty-Object Auth Bypass — CVE-2026-133469)",
                    "url": probe,
                    "param": "token={}",
                    "payload": payload_json,
                    "evidence": f"POST {ep} boş nesne token ({{}}) ile HTTP 200 ve oturum/token yanıtı döndürdü: {body[:160]}",
                    "cwe": "CWE-287",
                    "fix": "Kimlik doğrulama middleware'inde katı string tip kontrolü (`typeof token === 'string' && token.length >= MIN_LEN` veya Zod/Valibot şema doğrulaması) uygulayın.",
                })
                break

    return findings


def test_ws_and_vue_i18n_probes(client, base_url):
    """
    7 Aralık 2026 Upstream Radarı DAST Kontrolleri (güvenli / non-destructive):
    1. Socket.IO / Engine.IO & WebSocket yükseltme yüzeyi parmak izi (CVE-2026-144306, CVE-2026-144303, CVE-2026-144302)
    2. Vue SSR / vue-i18n kapatılmamış attribute & parametre yansıma kontrolü (CVE-2026-144408, CVE-2026-144406)
    """
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    # 1) Engine.IO / Socket.IO polling handshake parmak izi (salt-okunur GET, flood/crash yok)
    eio_probe = f"{origin}/socket.io/?EIO=4&transport=polling"
    eio_resp = client.get(eio_probe)
    eio_body = (eio_resp.get("body") or "")[:1000]
    if (eio_resp.get("status") or 0) == 200 and '"sid"' in eio_body and '"upgrades"' in eio_body:
        findings.append({
            "test": "WebSocket & Vue i18n Probe",
            "severity": "ORTA",
            "title": "Açık Engine.IO / Socket.IO El Sıkışma Yüzeyi — Bellek DoS Sürüm Doğrulaması Gerekli (CVE-2026-144306 / CVE-2026-144303)",
            "url": eio_probe,
            "param": "EIO=4&transport=polling",
            "payload": "/socket.io/?EIO=4&transport=polling",
            "evidence": f"GET /socket.io/?EIO=4&transport=polling kimlik doğrulamasız HTTP 200 handshake döndürdü: {eio_body[:150]}",
            "cwe": "CWE-400",
            "fix": "engine.io >= 6.6.13 ve websocket-driver >= 0.8.3 sürümlerine yükseltin; maxHttpBufferSize ile bağlantı/hız kotalarını sıkılaştırın.",
        })

    # 2) Vue SSR / vue-i18n kapatılmamış attribute kanarya probu (non-destructive)
    canary = 'wzx"data-i18n-test=1'
    q_sep = "&" if parsed.query else "?"
    vue_probe = f"{base_url}{q_sep}locale={urllib.parse.quote(canary)}"
    vue_resp = client.get(vue_probe)
    vue_body = (vue_resp.get("body") or "")[:40000]
    if (vue_resp.get("status") or 0) == 200 and canary in vue_body and any(
        sig in vue_body for sig in ("__NUXT__", "data-v-", "vue-i18n", "data-server-rendered")
    ):
        findings.append({
            "test": "WebSocket & Vue i18n Probe",
            "severity": "YÜKSEK",
            "title": "Vue SSR / vue-i18n Sayfasında Kaçırılmamış HTML Attribute Yansıması (CVE-2026-144408 / CVE-2026-144406)",
            "url": vue_probe,
            "param": "locale",
            "payload": canary,
            "evidence": "Vue SSR yanıtında kapatılmamış tırnak/attribute kanaryası kaçırılmadan HTML çıktısına yansıdı.",
            "cwe": "CWE-79",
            "fix": "vue-i18n içinde v-html kullanımını kaldırın, escapeParameter: true tutun ve zorunlu HTML çıktılarını DOMPurify >= 3.5.0 ile temizleyin.",
        })

    return findings


def test_dev_server_dns_rebinding(client, base_url):
    """14 Aralık 2026 Radarı — convex GHSA-qw8j-4xj7-6f28 / GHSA-p8mc-r577-q897 için salt-okunur Host/Origin kontrolü."""
    findings = []
    base_resp = client.get(base_url)
    if base_resp.get("error"):
        return findings
    evil_host = "rebind-wss.invalid"
    evil_origin = "https://rebind-wss.invalid"
    resp = client.get(base_url, headers={"Host": evil_host, "Origin": evil_origin})
    if resp.get("error"):
        return findings
    status = resp.get("status") or 0
    body = (resp.get("body") or "")[:30000]
    low_body = body.lower()
    headers = {str(k).lower(): str(v).lower() for k, v in (resp.get("headers") or {}).items()}
    base_status = base_resp.get("status") or 0
    dev_markers = ("convex", "deployment key", "anonymous deployment", "local deployment", "dev server", "anonymous mode")
    has_dev_marker = any(m in low_body for m in dev_markers)
    has_sensitive_json = any(m in low_body for m in ('"deploymentkey"', '"deployment_key"', '"adminkey"', '"anonymouskey"'))
    cors_wildcard = headers.get("access-control-allow-origin") == "*" or evil_origin in headers.get("access-control-allow-origin", "")
    if status == 200 and (has_dev_marker or has_sensitive_json) and (base_status >= 400 or has_sensitive_json or cors_wildcard):
        findings.append({
            "test": "Dev Server DNS Rebinding & Key Exposure",
            "severity": "KRİTİK" if has_sensitive_json and cors_wildcard else "YÜKSEK",
            "title": "Geliştirici Servisi Host/Origin Doğrulaması Yapmıyor — DNS Rebinding RCE / Anonim Anahtar Sızıntısı Riski (GHSA-qw8j-4xj7-6f28 / GHSA-p8mc-r577-q897)",
            "url": base_url,
            "param": "Host / Origin",
            "payload": f"Host: {evil_host}; Origin: {evil_origin}",
            "evidence": f"Keyfi Host/Origin ile geliştirici/anonim dağıtım yanıtı HTTP {status} döndürdü; CORS wildcard={cors_wildcard}; hassas anahtar göstergesi={has_sensitive_json}.",
            "cwe": "CWE-350",
            "fix": "Yerel geliştirme ve anonim dağıtım servislerinde Host ve Origin için katı allowlist uygulayın, deployment anahtarlarını cross-origin isteklere açmayın ve convex >= 1.48.0 kullanın.",
        })
    return findings


def test_verification_code_rate_limit(client, base_url):
    """
    @convex-dev/auth GHSA-hmvv-g278-4x95 için OTP/doğrulama uç noktalarında rate-limit sinyali denetimi.
    Sadece tek geçersiz kanarya kodu kullanılır; brute-force, kullanıcı numarası veya gerçek kod denenmez.
    """
    findings = []
    if not hasattr(client, "request"):
        return findings
    parsed = urllib.parse.urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    payload = json.dumps({"code": "000000", "token": "wss-invalid-verification-canary"})
    endpoints = ("/api/auth/verify-code", "/api/auth/verify", "/api/verify-email", "/verify-code")
    for ep in endpoints:
        probe = f"{origin}{ep}"
        resp = client.request(probe, method="POST", headers={"Content-Type": "application/json"}, data=payload.encode("utf-8"))
        status = resp.get("status") or 0
        if status in (0, 404, 405):
            continue
        body = (resp.get("body") or "")[:3000].lower()
        headers = {str(k).lower(): str(v).lower() for k, v in (resp.get("headers") or {}).items()}
        has_throttle = (
            status in (423, 429)
            or any(k in headers for k in ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "ratelimit-limit"))
            or any(k in body for k in ("captcha", "too many", "rate limit", "locked", "try again later", "deneme sınırı"))
        )
        looks_like_verification = any(k in body for k in ("code", "verification", "otp", "token", "invalid", "expired", "doğrulama"))
        if status in (200, 400, 401, 403, 422) and looks_like_verification and not has_throttle:
            findings.append({
                "test": "Verification Code Rate-Limit Check",
                "severity": "ORTA",
                "title": "Doğrulama Kodu Uç Noktasında Rate-Limit / Kilitleme Sinyali Tespit Edilemedi — Brute-Force Doğrulaması Gerekli (GHSA-hmvv-g278-4x95)",
                "url": probe,
                "param": "code",
                "payload": "Tek geçersiz kanarya kodu (brute-force yapılmadı)",
                "evidence": f"POST {ep} geçersiz kod yanıtı HTTP {status}; 429/Retry-After/rate-limit veya CAPTCHA/lockout göstergesi yok. Bu bulgu eksikliğin kesin kanıtı değil, manuel doğrulama gerektirir.",
                "cwe": "CWE-307",
                "fix": "Doğrulama kodlarında IP+hesap bazlı rate-limit, 3-5 hatalı deneme sonrası kilitleme, kısa ömürlü tek kullanımlık kod ve CAPTCHA uygulayın; @convex-dev/auth >= 0.0.98 kullanın.",
                "verdict": "needs_validation",
            })
            break
    return findings


# =============================================================
# Faz 6A: Zincirleme Korelasyon Motoru
# Bulgular arası risk kombinasyonlarını tespit eder.
# =============================================================
def correlate_findings(findings):
    """Bulgular arası korelasyon: birleşik risk, parçaların toplamından büyüktür."""
    chains = []
    by_test = {}
    for f in findings:
        by_test.setdefault(f.get("test", ""), []).append(f)

    def _matching_findings(test):
        # Tam eşleşme + kısmi eşleşme (Form SQL Injection -> SQL Injection, DOM XSS -> XSS)
        result = list(by_test.get(test, []))
        for t, flist in by_test.items():
            if t != test and test in t:
                result.extend(flist)
        return result

    def _has(test):
        return len(_matching_findings(test)) > 0

    def _sev_of(test):
        sevs = {"KRİTİK": 0, "YÜKSEK": 1, "ORTA": 2, "DÜŞÜK": 3, "BİLGİ": 4}
        return min((sevs.get(f["severity"], 4) for f in _matching_findings(test)), default=4)

    # 1. SSRF + yaygın port/DB portu → iç ağ keşfi zinciri
    if _has("SSRF") and _has("Port Taraması"):
        port_finds = by_test["Port Taraması"]
        risky = [f for f in port_finds if any(x in f.get("evidence", "") for x in ("Redis", "MongoDB", "MSSQL", "MySQL", "PostgreSQL", "Docker", "Elasticsearch"))]
        if risky:
            chains.append({
                "title": "SSRF + açık veritabanı portu = iç ağ keşfi zinciri",
                "severity": "KRİTİK",
                "components": ["SSRF", "Port Taraması"],
                "description": "SSRF zafiyeti ile birlikte iç ağda açık veritabanı/altyapı portları tespit edildi. Saldırgan SSRF üzerinden bu servislere doğrudan erişebilir (veri sızıntısı / RCE zinciri).",
                "fix": "SSRF guard uygulayın ve iç servisleri ağ seviyesinde izole edin."
            })

    # 2. XSS + zayıf CSP → yükletilebilir XSS zinciri
    if _has("XSS") and _sev_of("Derin Başlık") <= 2:
        deep = by_test.get("Derin Başlık", [])
        weak_csp = [f for f in deep if "CSP" in f.get("title", "")]
        if weak_csp:
            chains.append({
                "title": "XSS + zayıf CSP = serbest script enjeksiyonu",
                "severity": "KRİTİK",
                "components": ["XSS", "Derin Başlık"],
                "description": "Yansıyan/DOM XSS tespit edildi ve CSP politikası zayıf (unsafe-inline/unsafe-eval/wildcard). Tarayıcı katmanı da koruma sağlamadığından saldırı zinciri tamamlanıyor.",
                "fix": "CSP'yi sıkılaştırın (unsafe-* kaldırın) ve XSS kaynağını kapatın."
            })

    # 3. SQLi (error-based) + verbose hata → veri sızıntısı zinciri
    sqli_err = [f for f in _matching_findings("SQL Injection") if "error-based" in f.get("title", "").lower()]
    if sqli_err:
        chains.append({
            "title": "Error-based SQLi + veritabanı hata sızıntısı",
            "severity": "KRİTİK",
            "components": ["SQL Injection"],
            "description": "SQL hata mesajı istemciye sızıyor; saldırgan sorgu yapısını öğrenerek blind/extraktion saldırılarına geçebilir.",
            "fix": "Hata mesajlarını gizleyin (genel hata sayfası) + parametreli sorgular."
        })

    # 4. CSRF yok + çerez SameSite yok → oturum devralma zinciri
    csrf_weak = [f for f in by_test.get("CSRF", []) if "yok" in f.get("title", "") or "zayıf" in f.get("title", "")]
    if csrf_weak and _sev_of("CSRF") <= 1:
        chains.append({
            "title": "CSRF korumasızlık + zayıf çerez = oturum devralma zinciri",
            "severity": "YÜKSEK",
            "components": ["CSRF"],
            "description": "Formlarda token yok ve oturum çerezi SameSite korumasız; tek bir dış bağlantıyla kullanıcı adına işlem yapılabilir.",
            "fix": "CSRF token + SameSite=Lax/Strict çerez uygulayın."
        })

    # 5. SSTI + teknoloji parmak izi → RCE zinciri (deep_scan verisi yoksa pas geç)
    if _has("SSTI"):
        chains.append({
            "title": "SSTI = doğrudan RCE riski",
            "severity": "KRİTİK",
            "components": ["SSTI"],
            "description": "Şablon motoru kullanıcı girdisini değerlendiriyor; çoğu motorda bu, sunucuda keyfi kod yürütme (RCE) anlamına gelir.",
            "fix": "Kullanıcı girdisini şablon olarak değerlendirmeyi derhal kaldırın."
        })

    # 6. Open Redirect + OAuth/JWT → OAuth Token Çalma Zinciri (Claude-Red offensive-oauth)
    if _has("Open Redirect") and _has("JWT & OAuth"):
        chains.append({
            "title": "Open Redirect + OAuth/JWT = Yetkilendirme Kodu / Token Çalma Zinciri",
            "severity": "KRİTİK",
            "components": ["Open Redirect", "JWT & OAuth"],
            "description": "Açık yönlendirme (Open Redirect) zafiyeti, OAuth redirect_uri doğrulamasını atlatarak authorization code veya access token'ların saldırgan sunucusuna sızdırılmasına yol açar.",
            "fix": "OAuth redirect_uri için tam URI eşleşmesi zorunlu kılın ve açık yönlendirmeleri kapatın."
        })

    # 7. Aktif CORS + CSRF/Oturum → Cross-Origin Veri Sızıntısı Zinciri
    if _has("CORS Aktif") and _sev_of("CORS Aktif") <= 1:
        chains.append({
            "title": "Aktif CORS Origin Yansıması + Credentials = Cross-Origin Hesap Ele Geçirme",
            "severity": "KRİTİK",
            "components": ["CORS Aktif"],
            "description": "Sunucu keyfi Origin başlığını kabul edip Access-Control-Allow-Credentials: true döndürüyor; saldırgan bir web sayfası üzerinden kurbanın oturum verilerini okuyabilir.",
            "fix": "Origin yansımasını kaldırın ve hassas uçlarda credentials ile dinamik CORS kullanmayın."
        })

    return chains


# =============================================================
# Yardımcılar
# =============================================================
def _build_url(parsed, params):
    query = urllib.parse.urlencode(params)
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, query, parsed.fragment))

def _normal_similarity(a, b):
    """İki gövdenin kaba benzerlik oranı (0-1). Boolean-based tespitte yanlış-pozitif azaltır."""
    if not a or not b:
        return 0.0
    import difflib
    return difflib.SequenceMatcher(None, a[:20000], b[:20000]).ratio()

def _excerpt(body, pattern, radius=80):
    """Regex'e uyan yerin etrafından kısa kanıt parçası çıkarır."""
    m = re.search(pattern, body or "", re.IGNORECASE)
    if not m:
        return "(kanıt çıkarılamadı)"
    start = max(0, m.start() - radius // 2)
    end = min(len(body), m.end() + radius // 2)
    return body[start:end].replace("\n", " ").strip()[:160]

def _get_header(headers, name):
    for k, v in headers.items():
        if k.lower() == name:
            return v
    return None

def _fetch_headers_only(url, scope_url=None):
    try:
        parsed = urllib.parse.urlparse(url)
        ok_ip, reason = check_target_ip_safety(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
        if not ok_ip:
            return None, reason
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 WebSecurityScanner/2.1"}, method="GET")
        opener = urllib.request.build_opener(_ScopedRedirectHandler(scope_url or url)).open
        with opener(req, timeout=REQUEST_TIMEOUT) as resp:
            return dict(resp.headers), resp.status
    except urllib.error.HTTPError as e:
        return dict(e.headers or {}), e.code
    except Exception as e:
        return None, str(e)


# =============================================================
# Ana Aktif Tarama Orkestratörü
# =============================================================
def run_custom_test(client, url, param, payload, headers=None):
    """
    AI orkestratörü tarafından çağrılan, spesifik bir parametreye
    özel payload (ve isteğe bağlı başlıklar) gönderen test fonksiyonu.

    Mevcut query parametreleri KORUNUR ve aynı addaki parametre payload ile
    DEĞİŞTİRİLİR (ikiz parametre oluşmaz — hedef ilk değeri okuduğu için
    aksi halde payload hiç işlenmezdi).

    Yanıt gövdesi ve başlıklar LLM bağlamına sığacak şekilde kırpılır
    (256 KB ham gövde → token patlaması → devre kesici; kanıt için ilk 3 KB yeter).
    """
    merged_url = url
    if param:
        try:
            parsed = urllib.parse.urlparse(url)
            existing = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
            existing[param] = payload
            merged_url = urllib.parse.urlunparse((
                parsed.scheme, parsed.netloc, parsed.path, parsed.params,
                urllib.parse.urlencode(existing), ""))
        except ValueError:
            merged_url = url
    # Kod düzeyinde payload koruması: LLM ne önerirse önersin yıkıcı / DoS / metadata payload'ı
    # (ve URL'ye gömülmüş benzerleri + özel başlıklar) hedefe GÖNDERİLMEZ.
    try:
        merged_query = urllib.parse.unquote_plus(urllib.parse.urlsplit(merged_url).query or "")
    except ValueError:
        merged_query = ""
    for candidate, limit in ((payload, 2048), (param, 256), (merged_query, 8192)):
        allowed, reason = validate_probe_payload(candidate, max_length=limit)
        if not allowed:
            return {"url": merged_url, "param": param, "payload": payload, "status": None,
                    "error": "PAYLOAD_REDDEDILDI", "blocked": "payload", "reason": reason,
                    "body": "", "body_length": 0, "headers": ""}

    safe_headers = None
    if isinstance(headers, dict) and headers:
        safe_headers = {}
        for hk, hv in list(headers.items())[:5]:
            hks = str(hk or "").strip()
            hvs = str(hv or "").strip()
            if not hks or not hvs or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", hks):
                return {"url": merged_url, "param": param, "payload": payload, "status": None,
                        "error": "PAYLOAD_REDDEDILDI", "blocked": "payload",
                        "reason": "Geçersiz özel prob başlık adı.", "body": "", "body_length": 0, "headers": ""}
            if hks.lower() in ("host", "cookie", "authorization", "proxy-authorization", "content-length", "transfer-encoding"):
                return {"url": merged_url, "param": param, "payload": payload, "status": None,
                        "error": "PAYLOAD_REDDEDILDI", "blocked": "payload",
                        "reason": f"Hassas başlık enjeksiyonu engellendi: {hks}", "body": "", "body_length": 0, "headers": ""}
            allowed_h, reason_h = validate_probe_payload(hvs, max_length=256)
            if not allowed_h:
                return {"url": merged_url, "param": param, "payload": payload, "status": None,
                        "error": "PAYLOAD_REDDEDILDI", "blocked": "payload", "reason": reason_h,
                        "body": "", "body_length": 0, "headers": ""}
            safe_headers[hks] = hvs

    try:
        resp = client.get(merged_url, headers=safe_headers) if safe_headers else client.get(merged_url)
        if resp.get("blocked") == "scope":
            return {"url": merged_url, "param": param, "payload": payload, "status": None,
                    "error": "KAPSAM_DISI", "blocked": "scope",
                    "reason": "Prob URL'si etik onaylı hedefle aynı köken (scheme + host + port) değil.",
                    "body": "", "body_length": 0, "headers": ""}
        body = resp.get("body", "") or ""
        headers = resp.get("headers", {}) or {}
        try:
            headers_s = json.dumps(headers)[:800]
        except Exception:
            headers_s = str(headers)[:800]
        return {
            "url": merged_url,
            "param": param,
            "payload": payload,
            "status": resp.get("status"),
            "body": body[:3000],
            "body_length": len(body),
            "headers": headers_s
        }
    except StopIteration as e:
        return {"url": merged_url, "param": param, "payload": payload, "status": None,
                "error": "istek limiti", "limit_reached": True, "reason": str(e)}
    except Exception as e:
        return {"error": str(e)}

def export_scan_state(base_url, site_map, sast_findings, forms=None, headers=None, tech=None):
    """
    Sistemin mevcut durumunu AI ajanlarının anlayacağı 
    kompakt bir JSON formatına dönüştürür.

    site_map: crawler sayfa listesi [{url, status, ...}]
    forms:    crawler form listesi [{action_url, method, inputs:[{name,type}], page_url}]
    headers:  hedefin HTTP yanıt başlıkları (dict)
    tech:     teknoloji parmak izi listesi
    """
    pages = []
    found_forms = []
    for p in (site_map or []):
        if isinstance(p, dict):
            if "url" in p:
                pages.append(p["url"])
            pf = p.get("forms", [])
            if isinstance(pf, list):  # crawler sayfalarında "forms" sayaç (int) olabilir
                found_forms.extend(pf)
        elif isinstance(p, str):
            pages.append(p)

    # Crawler'ın gerçek form şemasını LLM için sadeleştir
    compact_forms = []
    for f in (forms or [])[:15]:
        if not isinstance(f, dict):
            continue
        compact_forms.append({
            "page": (f.get("page_url") or "")[:120],
            "action": (f.get("action_url") or "")[:120],
            "method": f.get("method", "GET"),
            "fields": [i.get("name") for i in (f.get("inputs") or []) if isinstance(i, dict)][:10],
            "csrf_token_field": bool(f.get("token_field_found"))
        })
    for cf in compact_forms:
        if cf not in found_forms:
            found_forms.append(cf)

    return {
        "target": base_url,
        "attack_surface": {
            "pages": pages[:30],
            "forms": found_forms[:20]
        },
        "response_headers": {k: str(v)[:120] for k, v in (headers or {}).items()} if isinstance(headers, dict) else {},
        "technology_fingerprints": [t.get("value") if isinstance(t, dict) else str(t) for t in (tech or [])][:10],
        "static_findings": [
            {"test": f.get("test", "sast") if isinstance(f, dict) else str(f),
             "severity": f.get("severity", "info") if isinstance(f, dict) else "info",
             "title": f.get("title", "") if isinstance(f, dict) else ""}
            for f in (sast_findings or [])[:40]
        ]
    }

def verify_and_classify_active_findings(findings):
    """
    Cloudflare Security Audit Skill — Bağımsız Doğrulama Geçişi & 4-Durumlu Yaşam Döngüsü:
    - confirmed: Somut HTTP kanıtı (hata imzası, ham yansıma, 49 şablon değerlendirmesi, açık DB portu vb.)
    - needs_validation: İki hesaplı yetki testi veya ek çalışma zamanı teyidi gerektiren adaylar (IDOR, sezgisel iş mantığı, boolean/time farkı)
    - hardening_note: Derinlemesine savunma / bilgilendirme notları (BİLGİ / DÜŞÜK)
    - rejected: Yanlış pozitif olarak elenen adaylar
    """
    confirmed = []
    needs_validation = []
    hardening_notes = []
    rejected = []

    for idx, f in enumerate(findings, 1):
        f["candidate_id"] = "ACT-%03d" % idx
        test_name = (f.get("test") or "").lower()
        title_lower = (f.get("title") or "").lower()
        sev = f.get("severity") or "ORTA"

        if sev == "BİLGİ" or "test edilebilir" in title_lower or "açık portlar" in title_lower or "keşif tamamlandı" in title_lower:
            f["verdict"] = "hardening_note"
            f["verified"] = True
            f["trust_boundary"] = "reconnaissance -> surface_inventory"
            hardening_notes.append(f)
        elif test_name == "idor" or "şüphesi" in title_lower or "potansiyel" in title_lower or "bazı formlarda csrf" in title_lower:
            f["verdict"] = "needs_validation"
            f["verified"] = False
            f["trust_boundary"] = "caller_identity -> resource_authorization"
            f["validation_step"] = f.get("fix") or "İki ayrı kullanıcı oturumu veya kontrollü tekrar isteği ile sınır ihlalini doğrulayın."
            needs_validation.append(f)
        elif sev == "DÜŞÜK":
            f["verdict"] = "hardening_note"
            f["verified"] = True
            f["trust_boundary"] = "http_response -> defense_in_depth"
            hardening_notes.append(f)
        elif f.get("browser_not_executed"):
            # Faz 5: ham yansıma var ama gerçek tarayıcıda zararsız işaret çalışmadı (CSP / çıktı bağlamı)
            f["verdict"] = "needs_validation"
            f["verified"] = False
            f["trust_boundary"] = "untrusted_input -> browser_execution"
            f["validation_step"] = ("Gerçek tarayıcıda zararsız işaret çalışmadı; CSP ve çıktı bağlamını inceleyip "
                                    "sömürülebilirliği elle doğrulayın.")
            needs_validation.append(f)
        else:
            f["verdict"] = "confirmed"
            f["verified"] = True
            f["trust_boundary"] = "untrusted_input -> application_sink"
            confirmed.append(f)

    return {
        "confirmed": confirmed,
        "needs_validation": needs_validation,
        "hardening_notes": hardening_notes,
        "rejected": rejected,
    }


def build_active_coverage_ledger(scan_url, active_modules, module_stats, findings):
    """Cloudflare Security Audit Skill — Aktif Tarama Kapsam Defteri (Coverage Ledger)."""
    parsed = urllib.parse.urlparse(scan_url)
    has_query = bool(parsed.query)
    ledger = []
    MODULE_META = [
        ("sqli", "SQL Injection", "query_param -> db_driver", True),
        ("nosqli", "NoSQL Injection", "query_param -> nosql_engine", True),
        ("ssti", "Server-Side Template Injection", "query_param -> template_engine", True),
        ("open_redirect", "Open Redirect", "redirect_param -> http_location", True),
        ("xss", "Reflected & DOM XSS", "input_source -> html_dom_sink", False),
        ("csrf", "Cross-Site Request Forgery", "cross_origin -> state_changing_form", False),
        ("ssrf", "Server-Side Request Forgery", "url_param -> internal_network", True),
        ("idor", "Insecure Direct Object Reference", "object_id -> authorization_check", True),
        ("deep_headers", "Deep HTTP Security Headers & CORS", "origin_response -> browser_policy", False),
        ("cors_active", "Active CORS Origin Reflection & Bypass", "cross_origin_header -> acao_credentials", False),
        ("jwt_oauth", "Live JWT & OAuth 2.0 / OIDC Security Audit", "token_and_oauth_flow -> auth_verifier", False),
        ("graphql", "Active GraphQL Introspection & Batching", "graphql_endpoint -> schema_and_rate_limit", False),
        ("hpp", "HTTP Parameter Pollution & Header Poisoning", "duplicate_params_headers -> parser_and_cache", False),
        ("browser", "Browser Simulation (Crawler/JS/Forms)", "same_origin_crawl -> dom_and_forms", False),
        ("logic", "Business Logic & Race Conditions", "workflow_param -> state_machine", False),
        ("ports", "TCP Infrastructure Port Exposure", "external_network -> host_tcp_ports", False),
    ]
    for idx, (mkey, attack_cls, boundary, needs_query) in enumerate(MODULE_META, 1):
        cid = "DAST-COV-%03d" % idx
        if mkey not in active_modules:
            ledger.append({
                "coverage_id": cid, "surface": scan_url, "boundary": boundary,
                "subsystem": mkey, "attack_class": attack_cls,
                "status": "out_of_scope", "evidence": "-", "gap": "Modül seçilmedi"
            })
            continue
        st = module_stats.get(mkey) or {}
        if not st.get("ran"):
            ledger.append({
                "coverage_id": cid, "surface": scan_url, "boundary": boundary,
                "subsystem": mkey, "attack_class": attack_cls,
                "status": "deferred", "evidence": "-",
                "gap": st.get("skipped") or st.get("error") or "Çalıştırılamadı"
            })
            continue
        m_finds = [f for f in findings if mkey in (f.get("test") or "").lower() or attack_cls.split()[0].lower() in (f.get("test") or "").lower()]
        real_hits = [f for f in m_finds if f.get("verdict") in ("confirmed", "needs_validation")]
        gap = "URL'de query parametresi yok (yalnızca sayfa/form yüzeyi incelendi)" if (needs_query and not has_query and not real_hits) else ""
        ledger.append({
            "coverage_id": cid,
            "surface": scan_url,
            "boundary": boundary,
            "subsystem": mkey,
            "attack_class": attack_cls,
            "status": "candidate" if real_hits else "covered",
            "evidence": "%d bulgu / %d ms" % (len(real_hits), st.get("duration_ms", 0)),
            "gap": gap
        })
    return ledger


def _run_real_browser(scan_url, active_modules, findings, site_map, forms):
    """Faz 5: isteğe bağlı gerçek tarayıcı adımı (headless Chromium, bkz. headless_browser.py).

    - "browser" modülü seçiliyse sayfayı gerçek tarayıcıda çizer; JavaScript ile oluşan kapsam içi
      bağlantı ve formları site_map / forms listelerine (AI saldırı yüzeyi dahil) ekler.
    - Kodlanmadan yansıyan YÜKSEK XSS bulgularında (en fazla 2) zararsız bir işaretin tarayıcıda
      GERÇEKTEN çalıştığını kanıtlar ve ekran görüntüsü ekler; çalışmazsa bulgu doğrulama gerektirir.
    Tarayıcı trafiği kapsam kilitli vekilden geçer ve kendi istek bütçesini kullanır.
    """
    started = time.time()
    out = {"enabled": True, "available": True, "spa": None, "xss_checks": 0, "xss_confirmed": 0, "error": None}
    try:
        import headless_browser
    except Exception as e:
        out.update({"available": False, "error": "Gerçek tarayıcı modülü yüklenemedi: %s" % str(e)[:120]})
        return out
    try:
        with headless_browser.open_session(scan_url) as session:
            if "browser" in active_modules:
                rendered = session.render(scan_url)
                if rendered.get("ok"):
                    surface = headless_browser.extract_surface(rendered.get("dom"), scan_url)
                    known_pages = set(p.get("url") for p in site_map if isinstance(p, dict))
                    known_actions = set((f.get("action_url") or f.get("action") or "") for f in forms if isinstance(f, dict))
                    new_links = [u for u in surface["links"] if u not in known_pages]
                    for u in new_links[:30]:
                        site_map.append({"url": u, "status": None, "forms": 0, "links_found": 0, "depth": 1,
                                         "source": "real_browser"})
                    new_forms = [f for f in surface["forms"] if f["action"] not in known_actions]
                    for f in new_forms[:15]:
                        forms.append({
                            "page_url": scan_url, "action_url": f["action"], "action": f["action"],
                            "method": f["method"].upper(),
                            "inputs": [{"name": n, "type": "text", "value": ""} for n in f["inputs"]],
                            "token_field_found": any(re.search(r"csrf|_token|authenticity", n, re.I) for n in f["inputs"]),
                            "source": "real_browser"})
                    out["spa"] = {"links": len(surface["links"]), "new_links": len(new_links),
                                  "forms": len(surface["forms"]), "new_forms": len(new_forms)}
                else:
                    out["spa"] = {"error": rendered.get("error") or "Sayfa çizilemedi."}
            candidates = [f for f in findings if f.get("test") == "XSS" and f.get("severity") == "YÜKSEK"
                          and isinstance(f.get("probe"), dict)]
            for f in candidates[:2]:
                proof = session.confirm_xss(f["probe"].get("url") or scan_url, f["probe"].get("param") or "")
                out["xss_checks"] += 1
                f["browser_proof"] = {"executed": bool(proof.get("executed")), "nonce": proof.get("nonce"),
                                      "screenshot": proof.get("screenshot"), "error": proof.get("error")}
                if proof.get("executed"):
                    out["xss_confirmed"] += 1
                    f["evidence"] = (f.get("evidence") or "") + (
                        " | Gerçek tarayıcı kanıtı: zararsız işaret Chromium'da çalıştı (%s)." % proof.get("nonce"))
                elif not proof.get("error"):
                    f["browser_not_executed"] = True
                    f["evidence"] = (f.get("evidence") or "") + (
                        " | Gerçek tarayıcıda işaret çalışmadı (CSP veya çıktı bağlamı engelliyor olabilir).")
            out["stats"] = session.stats()
    except headless_browser.BrowserUnavailable as e:
        out.update({"available": False, "error": str(e)})
    except Exception as e:
        out["error"] = "Gerçek tarayıcı adımı başarısız: %s" % str(e)[:200]
    out["duration_ms"] = int((time.time() - started) * 1000)
    return out


def run_active_scan(base_url, modules=None, options=None):
    """Etik onay sonrası aktif taramayı orkestre eder. options: {"real_browser": bool} (Faz 5)."""
    parsed = urllib.parse.urlparse(base_url if "://" in base_url else "https://" + base_url)
    hostname = parsed.hostname
    normalized = "%s://%s%s" % (parsed.scheme, parsed.netloc, parsed.path or "/")

    if not ETHICAL_GATE.is_confirmed(hostname or ""):
        return {"success": False, "error": "ETIK_ONAY_YOK", "message": "Aktif test için etik onay gerekli."}

    all_modules = ["sqli", "nosqli", "ssti", "open_redirect", "xss", "csrf", "ssrf", "idor", "ports", "deep_headers", "cors_active", "jwt_oauth", "graphql", "hpp", "ai_app", "api_ws", "browser", "logic"]
    active_modules = modules if modules else all_modules

    scan_url = base_url if "://" in base_url else "https://" + base_url
    opts = options or {}
    client = RateLimitedClient(scope_url=scan_url)

    checkpoint_store = None
    checkpoint_scan_id = opts.get("checkpoint_scan_id") or opts.get("resume_scan_id")
    completed_set = set()
    findings = []
    if checkpoint_scan_id or opts.get("checkpoint_db"):
        import policy_checkpoint
        import uuid
        checkpoint_store = policy_checkpoint.ScanCheckpointStore(db_path=opts.get("checkpoint_db"))
        if opts.get("resume_scan_id"):
            checkpoint_scan_id = str(opts["resume_scan_id"])
            checkpoint_store.verify_resume_target(checkpoint_scan_id, scan_url)
            completed_set = checkpoint_store.completed_modules(checkpoint_scan_id)
            findings.extend(checkpoint_store.load_findings(checkpoint_scan_id))
        else:
            checkpoint_scan_id = str(checkpoint_scan_id or ("chk_" + uuid.uuid4().hex[:10]))

    module_stats = {}

    def _run(name, fn):
        if name in completed_set:
            module_stats[name] = {"ran": False, "resumed_from_checkpoint": True, "findings": 0}
            return []
        t0 = time.time()
        try:
            result = fn()
            count = len(result) if isinstance(result, (list, tuple)) else 0
            module_stats[name] = {"ran": True, "findings": count, "duration_ms": int((time.time() - t0) * 1000), "requests": client.request_count}
            if checkpoint_store and checkpoint_scan_id:
                checkpoint_store.mark_module(checkpoint_scan_id, scan_url, name, status="done", findings=list(result or []))
            return result
        except StopIteration:
            module_stats[name] = {"ran": False, "skipped": "istek limiti", "duration_ms": int((time.time() - t0) * 1000)}
            return []
        except Exception as e:
            module_stats[name] = {"ran": False, "error": str(e)[:100], "duration_ms": int((time.time() - t0) * 1000)}
            return []

    start = time.time()

    if "sqli" in active_modules:
        findings += _run("sqli", lambda: test_sqli(client, scan_url))
    if "nosqli" in active_modules:
        findings += _run("nosqli", lambda: test_nosqli(client, scan_url))
    if "ssti" in active_modules:
        findings += _run("ssti", lambda: test_ssti(client, scan_url))
    if "open_redirect" in active_modules:
        findings += _run("open_redirect", lambda: test_open_redirect(client, scan_url))
    if "xss" in active_modules:
        findings += _run("xss", lambda: test_xss_reflected(client, scan_url))
    if "csrf" in active_modules:
        findings += _run("csrf", lambda: test_csrf(client, scan_url))
    if "ssrf" in active_modules:
        findings += _run("ssrf", lambda: test_ssrf(client, scan_url))
    if "idor" in active_modules:
        findings += _run("idor", lambda: test_idor_indicators(client, scan_url))
    if "deep_headers" in active_modules:
        findings += _run("deep_headers", lambda: test_deep_headers(scan_url))
    if "cors_active" in active_modules:
        findings += _run("cors_active", lambda: test_cors_active(client, scan_url))
    if "jwt_oauth" in active_modules:
        findings += _run("jwt_oauth", lambda: test_jwt_oauth(client, scan_url))
    if "graphql" in active_modules:
        findings += _run("graphql", lambda: test_graphql_active(client, scan_url))
    if "hpp" in active_modules:
        findings += _run("hpp", lambda: test_hpp_and_cache_poisoning(client, scan_url))
    if "ai_app" in active_modules:
        import ai_app_security
        findings += _run("ai_app", lambda: ai_app_security.test_ai_app_security(client, scan_url))
    if "api_ws" in active_modules:
        import api_schema_ws
        findings += _run("api_ws", lambda: api_schema_ws.test_api_schema_and_ws(client, scan_url, schema_data=opts.get("schema_data")))

    # Faz 6E: Tarayıcı Simülasyonu (crawler + JS + form + clickjacking + oturum)
    browser_site_map = []
    browser_forms = []
    if "browser" in active_modules:
        sim_holder = {}
        def _browser():
            sim_holder["result"] = run_browser_simulation(scan_url, client)
            return sim_holder["result"].get("findings", [])
        findings += _run("browser", _browser)
        sim = sim_holder.get("result")
        if sim:
            crawl_stats = sim.get("stats", {}).get("crawl", {})
            if "browser" in module_stats:
                module_stats["browser"]["pages"] = crawl_stats.get("pages_visited", 0)
                module_stats["browser"]["forms_found"] = crawl_stats.get("forms_found", 0)
            browser_site_map = sim.get("site_map", [])
            browser_forms = sim.get("forms", [])

    # Faz 6F: İş Mantığı Testleri
    if "logic" in active_modules:
        def _logic():
            return run_business_logic_scan(scan_url, client)
        findings += _run("logic", _logic)

    if "ports" in active_modules:
        def _ports():
            f, _open = test_port_scan(hostname)
            return f
        findings += _run("ports", _ports)

    # Faz 5: İsteğe bağlı gerçek tarayıcı (headless Chromium): SPA keşfi + XSS'in tarayıcıda çalıştığının kanıtı
    real_browser = None
    if (options or {}).get("real_browser"):
        real_browser = _run_real_browser(scan_url, active_modules, findings, browser_site_map, browser_forms)

    # Cloudflare Audit Skill: Bağımsız doğrulama geçişi ve 4-durumlu yaşam döngüsü
    lifecycle = verify_and_classify_active_findings(findings)
    coverage_ledger = build_active_coverage_ledger(scan_url, active_modules, module_stats, findings)

    summary = {"KRİTİK": 0, "YÜKSEK": 0, "ORTA": 0, "DÜŞÜK": 0, "BİLGİ": 0}
    for f in findings:
        summary[f["severity"]] = summary.get(f["severity"], 0) + 1

    # Faz 6A: Zincirleme korelasyon analizi
    chains = correlate_findings(findings)
    for c in chains:
        summary[c["severity"]] = summary.get(c["severity"], 0) + 1

    return {
        "success": True,
        "url": scan_url,
        "modules": module_stats,
        "summary": summary,
        "findings": findings,
        "lifecycle": lifecycle,
        "coverage_ledger": coverage_ledger,
        "chains": chains,
        "site_map": browser_site_map,
        "forms": browser_forms,
        "real_browser": real_browser,
        "requests_sent": client.request_count,
        "rate_limit_seconds": RATE_LIMIT_SECONDS,
        "adaptive_stats": client.adaptive_stats(),
        "checkpoint_scan_id": checkpoint_scan_id,
        "duration_ms": int((time.time() - start) * 1000),
        "disclaimer": "Aktif testler yalnızca okuma amaçlı payload'larla, rate-limited olarak yürütülmüştür."
    }
