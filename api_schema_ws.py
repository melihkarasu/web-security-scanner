#!/usr/bin/env python3
"""
api_schema_ws.py — OpenAPI 3.1 / Swagger / Postman Sema Ayristirici, JS Bundle Cikarici
ve RFC 6455 WebSocket / SSE Denetim Motoru.

Sifir dis bagimlilikla (Python 3 stdlib socket/ssl/json/re):
  - OpenAPI 3.0/3.1, Swagger 2.0 ve Postman Collection v2.1 semalarini uc nokta +
    uretici-tuketici (POST -> id -> GET/PUT/DELETE) zincirine donusturur.
  - Frontend JS bundle'larindan gizli API/WebSocket/SSE uclarini cikarir.
  - RFC 6455 WebSocket el sikismasinda guvenilmeyen Origin kabulunu (CSWSH, CWE-346)
    ve SSE (text/event-stream) CORS/yetkisiz erisim zafiyetlerini test eder.
"""

import base64
import json
import os
import re
import socket
import ssl
import urllib.parse

from safety_guard import check_target_ip_safety

_JS_URL_PATTERNS = (
    re.compile(r"""(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?)\s*\(\s*['"`]((?:/|https?://)[^'"`\s)]{2,180})['"`]""", re.I),
    re.compile(r"""new\s+(?:WebSocket|EventSource)\s*\(\s*['"`]((?:wss?://|https?://|/)[^'"`\s)]{2,180})['"`]""", re.I),
    re.compile(r"""['"`](/(?:api|v[1-9]|graphql|ws|sse|admin|internal)/[A-Za-z0-9_./{}:-]{1,120})['"`]"""),
)
_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "options", "head"})


def _iter_postman_items(items, out):
    for item in items or []:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("item"), list):
            _iter_postman_items(item["item"], out)
            continue
        req = item.get("request")
        if not isinstance(req, dict):
            continue
        method = str(req.get("method") or "GET").upper()
        url_obj = req.get("url")
        raw_url = url_obj.get("raw", "") if isinstance(url_obj, dict) else str(url_obj or "")
        path = urllib.parse.urlparse(raw_url).path or raw_url
        params = [p.get("key") for p in (url_obj.get("query") or []) if isinstance(p, dict) and p.get("key")] if isinstance(url_obj, dict) else []
        out.append({
            "method": method, "path": path, "params": params,
            "body_fields": [], "auth_required": bool(req.get("auth")),
            "source": "postman",
        })


def parse_api_schema(schema_obj_or_text):
    """OpenAPI 3.x / Swagger 2.0 / Postman v2.1 semasindan uc noktalar ve uretici-tuketici zincirleri cikarir."""
    if isinstance(schema_obj_or_text, str):
        data = json.loads(schema_obj_or_text)
    else:
        data = schema_obj_or_text
    if not isinstance(data, dict):
        raise ValueError("Sema gecerli bir JSON nesnesi olmalidir.")

    endpoints = []
    if "paths" in data and isinstance(data["paths"], dict):
        default_auth = bool(data.get("security"))
        for path, ops in data["paths"].items():
            if not isinstance(ops, dict):
                continue
            for method, spec in ops.items():
                if method.lower() not in _HTTP_METHODS or not isinstance(spec, dict):
                    continue
                params = [p.get("name") for p in (spec.get("parameters") or []) if isinstance(p, dict) and p.get("name")]
                body_fields = []
                rb = ((spec.get("requestBody") or {}).get("content") or {}).get("application/json") or {}
                props = ((rb.get("schema") or {}).get("properties") or {}) if isinstance(rb, dict) else {}
                if isinstance(props, dict):
                    body_fields = list(props.keys())[:20]
                endpoints.append({
                    "method": method.upper(),
                    "path": path,
                    "params": params,
                    "body_fields": body_fields,
                    "auth_required": default_auth or bool(spec.get("security")),
                    "source": "openapi",
                })
    elif "item" in data:
        _iter_postman_items(data.get("item"), endpoints)

    # Uretici -> Tuketici zincirleri: POST /items -> GET|PUT|DELETE /items/{id}
    posts = {e["path"].rstrip("/"): e for e in endpoints if e["method"] == "POST"}
    chains = []
    for e in endpoints:
        if e["method"] in ("GET", "PUT", "PATCH", "DELETE") and "{" in e["path"]:
            base = re.sub(r"/\{[^}]+\}$", "", e["path"]).rstrip("/")
            if base in posts:
                chains.append({"producer": f"POST {base}", "consumer": f"{e['method']} {e['path']}"})

    return {
        "schema_type": "openapi" if "paths" in data else ("postman" if "item" in data else "unknown"),
        "endpoint_count": len(endpoints),
        "endpoints": endpoints[:200],
        "producer_consumer_chains": chains[:50],
    }


def extract_js_bundle_endpoints(js_text):
    """JS bundle icinden fetch/axios/WebSocket/EventSource/API yollarini cikarir."""
    found = []
    seen = set()
    for rx in _JS_URL_PATTERNS:
        for m in rx.findall(js_text or ""):
            val = m.strip()
            if val and val not in seen:
                seen.add(val)
                found.append(val)
    return found[:200]


def audit_websocket_origin(ws_url, untrusted_origin="https://evil-origin.invalid", timeout=5):
    """Stdlib RFC 6455 WebSocket el sikismasinda guvenilmeyen Origin kabulunu (CSWSH) test eder."""
    parsed = urllib.parse.urlparse(ws_url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("ws", "wss", "http", "https"):
        return {"tested": False, "error": "Gecersiz WebSocket semasi"}
    use_tls = scheme in ("wss", "https")
    host = parsed.hostname
    port = parsed.port or (443 if use_tls else 80)
    if not host:
        return {"tested": False, "error": "Gecersiz host"}

    safe, reason = check_target_ip_safety(host, port)
    if not safe:
        return {"tested": False, "blocked": True, "reason": reason}

    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
    raw_req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Origin: {untrusted_origin}\r\n"
        f"Sec-WebSocket-Key: {sec_key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("utf-8")

    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if use_tls:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
        with sock:
            sock.settimeout(timeout)
            sock.sendall(raw_req)
            resp = sock.recv(2048).decode("utf-8", errors="replace")
        status_line = resp.splitlines()[0] if resp else ""
        accepted = "101" in status_line
        return {
            "tested": True,
            "url": ws_url,
            "status_line": status_line,
            "cswsh_vulnerable": accepted,
        }
    except Exception as e:
        return {"tested": False, "url": ws_url, "error": str(e)[:160]}


def audit_sse_endpoint(client, sse_url):
    """SSE (Server-Sent Events) uc noktasinda CORS wildcard + yetkisiz akis acigini denetler."""
    resp = client.get(sse_url, headers={"Accept": "text/event-stream"})
    if resp.get("error") or resp.get("status") != 200:
        return []
    hdrs = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
    ct = hdrs.get("content-type", "").lower()
    if "text/event-stream" not in ct:
        return []
    findings = []
    if hdrs.get("access-control-allow-origin") == "*" or hdrs.get("access-control-allow-credentials", "").lower() == "true":
        findings.append({
            "test": "API & WebSocket/SSE",
            "severity": "YÜKSEK",
            "cwe": "CWE-942",
            "url": sse_url,
            "title": f"SSE Akışı Aşırı Gevşek CORS ile Sunuluyor ({sse_url})",
            "evidence": f"Content-Type: {ct}, ACAO={hdrs.get('access-control-allow-origin')}",
            "fix": "SSE akışlarında katı Origin beyaz listesi ve oturum doğrulaması uygulayın.",
        })
    return findings


def test_api_schema_and_ws(client, base_url, schema_data=None):
    """Aktif tarama modulu ('api_ws'): OpenAPI kesfi + SSE + WebSocket CSWSH kontrolu."""
    findings = []
    parsed = urllib.parse.urlparse(base_url if "://" in base_url else "https://" + base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    for spath in ("/openapi.json", "/swagger.json", "/v3/api-docs"):
        r = client.get(origin + spath)
        if r.get("status") == 200 and '"paths"' in (r.get("body") or ""):
            try:
                parsed_schema = parse_api_schema(r["body"])
                findings.append({
                    "test": "API & WebSocket/SSE",
                    "severity": "BİLGİ",
                    "cwe": "CWE-200",
                    "url": origin + spath,
                    "title": f"Açık API Şeması Tespit Edildi: {spath} ({parsed_schema['endpoint_count']} uç)",
                    "evidence": f"Tür={parsed_schema['schema_type']}, zincir sayısı={len(parsed_schema['producer_consumer_chains'])}",
                    "fix": "Üretim ortamında dahili OpenAPI/Swagger belgelerini kimlik doğrulaması arkasına alın.",
                })
                break
            except Exception:
                pass

    if schema_data:
        try:
            ps = parse_api_schema(schema_data)
            for ep in ps["endpoints"][:5]:
                if ep["method"] == "GET" and "{" not in ep["path"]:
                    findings.extend(audit_sse_endpoint(client, origin + ep["path"]))
        except Exception:
            pass

    for sse_path in ("/sse", "/events", "/api/events"):
        findings.extend(audit_sse_endpoint(client, origin + sse_path))

    ws_scheme = "wss" if parsed.scheme == "https" else "ws"
    for ws_path in ("/ws", "/socket"):
        res = audit_websocket_origin(f"{ws_scheme}://{parsed.netloc}{ws_path}", timeout=3)
        if res.get("cswsh_vulnerable"):
            findings.append({
                "test": "API & WebSocket/SSE",
                "severity": "YÜKSEK",
                "cwe": "CWE-346",
                "url": f"{ws_scheme}://{parsed.netloc}{ws_path}",
                "title": f"Cross-Site WebSocket Hijacking (CSWSH): Güvenilmeyen Origin Kabul Edildi ({ws_path})",
                "evidence": f"Origin: https://evil-origin.invalid -> {res.get('status_line')}",
                "fix": "WebSocket Upgrade isteğinde Origin başlığını izin verilen alan adlarıyla doğrulayın.",
            })

    return findings
