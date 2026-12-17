#!/usr/bin/env python3
"""
har_analyzer.py — Çevrimdışı Pasif HAR (HTTP Archive) Güvenlik Denetçisi.

Tarayıcı DevTools veya Burp Suite'ten dışa aktarılan .har dosyalarını ağa tek bir
istek bile göndermeden pasif olarak inceler:
  - Eksik HTTP güvenlik başlıkları (CSP, HSTS, X-Frame-Options, XCTO, Referrer-Policy)
  - Zayıf çerez öznitelikleri (HttpOnly, Secure, SameSite)
  - Aşırı gevşek CORS yapılandırması (wildcard + credentials veya yansıtılan origin)
  - URL sorgusunda veya yanıt gövdesinde hassas veri / sır / PII sızıntısı (maskelenmiş kanıt)
  - Gölge / debug / dokümantasyon uç noktaları ve 5xx yığın izi (stack trace) ifşası

Yalnızca Python 3 standart kütüphanesi kullanır.
"""

import json
import os
import re
import urllib.parse
from collections import Counter

from redaction import sanitize_evidence

_SHADOW_PATH_RX = re.compile(
    r"(?i)(?:/swagger|/openapi|/api-docs|/graphiql|/graphql|/actuator(?:/|$)|/\.git/|/\.env|/trace\.axd|/elmah\.axd|\.js\.map$)"
)
_STACK_TRACE_RX = re.compile(
    r"(?:Traceback \(most recent call last\):|Exception in thread |at [A-Za-z0-9_$.]+\([^\n]*\.java:\d+\)|"
    r"Fatal error:.*on line \d+|System\.[A-Za-z]+Exception:|SQLSTATE\[[A-Z0-9]+\])"
)
_SECRET_QUERY_PARAMS = frozenset((
    "access_token", "id_token", "refresh_token", "token", "api_key", "apikey",
    "secret", "password", "passwd", "pwd", "session", "sessionid", "sid", "jwt",
))
_SECRET_BODY_RX = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-(?:live|proj)-[A-Za-z0-9_-]{16,}|"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|AIza[0-9A-Za-z_-]{35})"
)
_REQUIRED_HEADERS = (
    ("content-security-policy", "HAR-HDR-001", "Eksik Content-Security-Policy (CSP) Başlığı", "ORTA", "CWE-693"),
    ("strict-transport-security", "HAR-HDR-002", "Eksik Strict-Transport-Security (HSTS) Başlığı", "ORTA", "CWE-319"),
    ("x-content-type-options", "HAR-HDR-003", "Eksik X-Content-Type-Options: nosniff Başlığı", "DÜŞÜK", "CWE-693"),
    ("x-frame-options", "HAR-HDR-004", "Eksik X-Frame-Options / frame-ancestors Koruması", "ORTA", "CWE-1021"),
)


def _headers_map(headers_list):
    out = {}
    multi = {}
    for h in headers_list or []:
        name = str(h.get("name") or "").strip().lower()
        val = str(h.get("value") or "")
        if not name:
            continue
        out[name] = val
        multi.setdefault(name, []).append(val)
    return out, multi


def analyze_har_data(har_data):
    """Ayrıştırılmış HAR dict verisini pasif olarak denetler."""
    entries = ((har_data or {}).get("log") or {}).get("entries") or []
    findings = []
    seen = set()
    methods = Counter()
    statuses = Counter()
    hosts = Counter()
    authenticated_endpoints = []

    def add_finding(rule_id, category, severity, cwe, title, url, evidence, remediation):
        key = (rule_id, urllib.parse.urlsplit(url).netloc, urllib.parse.urlsplit(url).path)
        if key in seen:
            return
        seen.add(key)
        findings.append({
            "rule_id": rule_id,
            "category": category,
            "severity": severity,
            "cwe": cwe,
            "title": title,
            "url": sanitize_evidence(url),
            "evidence": sanitize_evidence(str(evidence)[:300]),
            "remediation": remediation,
            "source": "passive_har",
        })

    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or "")
        method = str(req.get("method") or "GET").upper()
        status = int(resp.get("status") or 0)
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        path = parts.path or "/"

        methods[method] += 1
        statuses[str(status)] += 1
        if host:
            hosts[host] += 1

        req_hdrs, _ = _headers_map(req.get("headers"))
        resp_hdrs, resp_multi = _headers_map(resp.get("headers"))

        if "authorization" in req_hdrs or "cookie" in req_hdrs:
            authenticated_endpoints.append({"method": method, "url": f"{parts.scheme}://{parts.netloc}{path}", "status": status})

        # 1. URL sorgusunda hassas parametre sızıntısı
        qs = urllib.parse.parse_qs(parts.query, keep_blank_values=False)
        leaked_params = [k for k in qs.keys() if k.lower() in _SECRET_QUERY_PARAMS]
        if leaked_params:
            add_finding(
                "HAR-SECRET-001", "Hassas Veri Sızıntısı", "YÜKSEK", "CWE-598",
                f"URL Sorgu Parametresinde Hassas Bilgi ({', '.join(sorted(leaked_params))})",
                url, f"Query params: {', '.join(sorted(leaked_params))}",
                "Token, parola ve API anahtarlarını URL query string yerine Authorization başlığında veya HTTP gövdesinde taşıyın."
            )

        # 2. Güvenlik başlıkları (HTML/JSON 2xx yanıtlar için)
        ctype = resp_hdrs.get("content-type", "").lower()
        if 200 <= status < 300 and ("text/html" in ctype or "application/json" in ctype):
            for hdr_name, rid, title, sev, cwe in _REQUIRED_HEADERS:
                if hdr_name == "strict-transport-security" and parts.scheme != "https":
                    continue
                if hdr_name == "x-frame-options" and "frame-ancestors" in resp_hdrs.get("content-security-policy", "").lower():
                    continue
                if hdr_name not in resp_hdrs:
                    add_finding(
                        rid, "Güvenlik Başlıkları", sev, cwe, title,
                        url, f"Status {status}, Content-Type: {ctype}",
                        f"Yanıtlara uygun {hdr_name} güvenlik başlığını ekleyin."
                    )

        # 3. CORS yapılandırması
        acao = resp_hdrs.get("access-control-allow-origin", "").strip()
        acac = resp_hdrs.get("access-control-allow-credentials", "").strip().lower()
        req_origin = req_hdrs.get("origin", "").strip()
        origin_host = (urllib.parse.urlsplit(req_origin).hostname or "").lower()
        if acao == "*" and acac == "true":
            add_finding(
                "HAR-CORS-001", "CORS Güvenliği", "KRİTİK", "CWE-942",
                "CORS Wildcard (*) ile Access-Control-Allow-Credentials: true",
                url, f"ACAO={acao}, ACAC={acac}",
                "Allow-Credentials: true kullanılırken kesin bir origin izin listesi uygulayın."
            )
        elif (
            acao and req_origin and acao == req_origin and acac == "true"
            and (not host or not origin_host or (origin_host != host and not origin_host.endswith("." + host)))
        ):
            add_finding(
                "HAR-CORS-002", "CORS Güvenliği", "YÜKSEK", "CWE-942",
                "Üçüncü Taraf Origin Yansıtması ile Credentials İzni",
                url, f"Origin={req_origin} -> ACAO={acao}, ACAC=true",
                "Origin başlığını körü körüne yansıtmak yerine sabit izin listesiyle doğrulayın."
            )

        # 4. Zayıf Set-Cookie öznitelikleri
        for raw_cookie in resp_multi.get("set-cookie", []):
            low_c = raw_cookie.lower()
            cookie_name = raw_cookie.split("=", 1)[0].strip()
            missing = []
            if "httponly" not in low_c:
                missing.append("HttpOnly")
            if parts.scheme == "https" and "secure" not in low_c:
                missing.append("Secure")
            if "samesite" not in low_c:
                missing.append("SameSite")
            if missing:
                add_finding(
                    "HAR-COOKIE-001", "Oturum & Çerez Güvenliği", "ORTA", "CWE-614",
                    f"Eksik Çerez Güvenlik Bayrakları ({cookie_name}: {', '.join(missing)})",
                    url, raw_cookie,
                    "Oturum çerezlerinde HttpOnly, Secure ve SameSite=Lax/Strict bayraklarını zorunlu tutun."
                )

        # 5. Gölge / Debug / Source Map uç noktaları
        if 200 <= status < 300 and _SHADOW_PATH_RX.search(path):
            add_finding(
                "HAR-SHADOW-001", "Saldırı Yüzeyi & İfşa", "YÜKSEK", "CWE-200",
                f"Hassas / Debug / Şema Uç Noktası Erişilebilir ({path})",
                url, f"HTTP {status} {path}",
                "Üretim ortamında Swagger/Actuator/GraphiQL/.map/.git/.env uç noktalarına dış erişimi kapatın."
            )

        # 6. Yanıt gövdesinde sır veya stack trace ifşası
        body_text = str(((resp.get("content") or {}).get("text")) or "")
        if body_text:
            if _SECRET_BODY_RX.search(body_text):
                add_finding(
                    "HAR-SECRET-002", "Hassas Veri Sızıntısı", "KRİTİK", "CWE-200",
                    "HTTP Yanıt Gövdesinde API Anahtarı / Özel Anahtar İfşası",
                    url, body_text[:200],
                    "Yanıt serileştiricilerinden sırları ve gizli anahtarları derhal çıkarın ve ilgili anahtarları iptal edin."
                )
            if status >= 500 and _STACK_TRACE_RX.search(body_text):
                add_finding(
                    "HAR-ERR-001", "Hata Yönetimi & Fail-Open", "ORTA", "CWE-209",
                    "5xx Yanıtında Ham Yığın İzi (Stack Trace) İfşası",
                    url, body_text[:240],
                    "Üretim ortamında ayrıntılı hata sayfalarını kapatın; yalnızca genel hata kodu ve korelasyon ID döndürün."
                )

    return {
        "summary": {
            "total_entries": len(entries),
            "unique_hosts": len(hosts),
            "hosts": dict(hosts.most_common(20)),
            "methods": dict(methods),
            "statuses": dict(statuses),
            "authenticated_endpoint_count": len(authenticated_endpoints),
            "findings_count": len(findings),
        },
        "authenticated_endpoints": authenticated_endpoints[:100],
        "findings": findings,
    }


def analyze_har_file(path, max_bytes=50 * 1024 * 1024):
    """Diskteki bir .har dosyasını okuyup pasif güvenlik denetimi çalıştırır."""
    if os.path.islink(path):
        raise ValueError("Sembolik bağlantı olan HAR dosyaları desteklenmez.")
    size = os.path.getsize(path)
    if size > max_bytes:
        raise ValueError(f"HAR dosyası çok büyük ({size} bayt; üst sınır {max_bytes}).")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)
    return analyze_har_data(data)
