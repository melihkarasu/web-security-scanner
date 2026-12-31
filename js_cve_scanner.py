#!/usr/bin/env python3
"""
js_cve_scanner.py — Resmi JavaScript & Node.js CVE / Yama / Zafiyet Denetim Motoru.

Kaynaklar:
  1) Retire.js Resmi Veri Tabanı (jsrepository-v4.json) + çevrimdışı yerleşik katalog:
     package.json olmasa bile .html/.php/.ejs/.vue/.js dosyalarındaki <script src="...">
     CDN bağlantılarını ve yerel JS kütüphane başlık yorumlarını (jQuery, Bootstrap, Lodash,
     Moment.js, DOMPurify, Handlebars, AngularJS, Chart.js, Axios, SweetAlert2, Marked vb.)
     tarayarak bilinen CVE kodlarını ve minimum yamalı sürümü (patched_version) raporlar.
  2) Node.js Official Security WG (nodejs/security-wg vuln/core/index.json) + çevrimdışı taban:
     Dockerfile, .nvmrc ve package.json (engines.node) içindeki Node.js sürümlerini resmi
     Node.js güvenlik bültenleriyle karşılaştırır.
"""
import json
import os
import re
import threading
import time
import urllib.request

RETIREJS_URL = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json"
NODEJS_SEC_WG_URL = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"
NODE_OPENVEX_URL = "https://raw.githubusercontent.com/nodejs/security-wg/main/tools/vex/node.openvex.json"
NODE_OPENVEX_SYNC_COMMIT = "451e6e3"
FEED_TTL_SECONDS = 12 * 3600

_FEED_LOCK = threading.Lock()
_RETIRE_CACHE = {"at": 0.0, "data": None}
_NODE_WG_CACHE = {"at": 0.0, "data": None}
_NODE_OPENVEX_CACHE = {"at": 0.0, "data": None}

# Çevrimdışı / hızlı deterministik taban (Retire.js + GHSA npm resmi bültenlerinden derlenmiş)
BASELINE_JS_VULNS = {
    "jquery": [
        {"below": "1.9.0", "patched": "3.7.1", "severity": "YÜKSEK", "cwe": "CWE-79", "cvss": 7.2,
         "cves": ["CVE-2012-6708", "CVE-2015-9251"], "summary": "jQuery < 1.9.0 seçici tabanlı DOM XSS zafiyeti"},
        {"below": "3.0.0", "patched": "3.7.1", "severity": "ORTA", "cwe": "CWE-79", "cvss": 6.1,
         "cves": ["CVE-2015-9251"], "summary": "jQuery < 3.0.0 cross-domain Ajax text/javascript otomatik çalıştırma XSS açığı"},
        {"below": "3.4.0", "patched": "3.7.1", "severity": "ORTA", "cwe": "CWE-1321", "cvss": 6.1,
         "cves": ["CVE-2019-11358"], "summary": "jQuery < 3.4.0 jQuery.extend(true, ...) Object.prototype pollution zafiyeti"},
        {"below": "3.5.0", "patched": "3.7.1", "severity": "ORTA", "cwe": "CWE-79", "cvss": 6.9,
         "cves": ["CVE-2020-11022", "CVE-2020-11023"], "summary": "jQuery < 3.5.0 jQuery.htmlPrefilter üzerinden DOM XSS zafiyeti"},
    ],
    "jquery-ui": [
        {"below": "1.13.0", "patched": "1.13.2", "severity": "ORTA", "cwe": "CWE-79", "cvss": 6.5,
         "cves": ["CVE-2021-41182", "CVE-2021-41183", "CVE-2021-41184"], "summary": "jQuery UI < 1.13.0 Datepicker / Position DOM XSS zafiyetleri"},
        {"below": "1.13.2", "patched": "1.13.2", "severity": "ORTA", "cwe": "CWE-79", "cvss": 6.1,
         "cves": ["CVE-2022-31160"], "summary": "jQuery UI < 1.13.2 Checkboxradio etiket yenileme XSS zafiyeti"},
    ],
    "bootstrap": [
        {"below": "3.4.1", "patched": "3.4.1 / 5.3.3", "severity": "ORTA", "cwe": "CWE-79", "cvss": 6.1,
         "cves": ["CVE-2018-14040", "CVE-2018-14042", "CVE-2019-8331"], "summary": "Bootstrap < 3.4.1 data-target / tooltip / popover DOM XSS zafiyeti"},
        {"at_or_above": "4.0.0", "below": "4.3.1", "patched": "4.6.2 / 5.3.3", "severity": "ORTA", "cwe": "CWE-79", "cvss": 6.1,
         "cves": ["CVE-2019-8331"], "summary": "Bootstrap 4.x < 4.3.1 tooltip/popover data-template XSS zafiyeti"},
        {"at_or_above": "6.0.0-alpha.0", "below": "6.0.0-alpha.2", "patched": "6.0.0-alpha.2 / 5.3.3", "severity": "ORTA", "cwe": "CWE-79", "cvss": 6.1,
         "cves": ["CVE-2026-141416", "GHSA-hhp5-vh47-5858"],
         "summary": "Bootstrap 6.0.0-alpha.1 Datepicker data-bs-vcp-options özniteliği üzerinden XSS (RetireJS 6f15a3f)"},
    ],
    "lodash": [
        {"below": "4.17.21", "patched": "4.17.21", "severity": "YÜKSEK", "cwe": "CWE-94", "cvss": 7.5,
         "cves": ["CVE-2021-23337", "CVE-2020-8203"], "summary": "Lodash < 4.17.21 template komut enjeksiyonu ve Prototype Pollution zafiyeti"},
    ],
    "moment": [
        {"below": "2.29.4", "patched": "2.29.4", "severity": "YÜKSEK", "cwe": "CWE-22", "cvss": 7.5,
         "cves": ["CVE-2022-24785", "CVE-2022-31129"], "summary": "Moment.js < 2.29.4 yerel ayar (locale) dizin geçişi ve ReDoS zafiyeti"},
    ],
    "dompurify": [
        {"below": "2.4.1", "patched": "3.1.6", "severity": "YÜKSEK", "cwe": "CWE-79", "cvss": 7.5,
         "cves": ["CVE-2022-25887", "CVE-2024-45801"], "summary": "DOMPurify eski sürümde mXSS / derin yuvalama sanitizer bypass zafiyeti"},
        {"at_or_above": "3.0.0", "below": "3.1.3", "patched": "3.5.0", "severity": "YÜKSEK", "cwe": "CWE-79", "cvss": 7.3,
         "cves": ["CVE-2024-45801", "CVE-2024-47875"], "summary": "DOMPurify < 3.1.3 DOM Clobbering / mXSS bypass zafiyeti"},
        {"below": "3.4.18", "patched": "3.5.0", "severity": "ORTA", "cwe": "CWE-1336", "cvss": 6.1,
         "cves": ["CVE-2026-140391", "GHSA-qm7q-q8h9-jg8q"],
         "summary": "DOMPurify < 3.4.18 SAFE_FOR_TEMPLATES iç içe <form> / yetim kapanış etiketi ile şablon ifadesi yeniden birleşimi (XSS — RetireJS 6f15a3f)"},
        {"below": "3.5.0", "patched": "3.5.0", "severity": "YÜKSEK", "cwe": "CWE-1336", "cvss": 7.5,
         "cves": ["CVE-2026-144292", "GHSA-hrxw-jjj6-2g2j"],
         "summary": "DOMPurify < 3.5.0 SAFE_FOR_TEMPLATES bypass: iç içe <form> çıktının yeniden ayrıştırılmasında canlı şablon ifadesi oluşturur (XSS — RetireJS 6f15a3f)"},
    ],
    "handlebars": [
        {"below": "4.7.7", "patched": "4.7.8", "severity": "KRİTİK", "cwe": "CWE-94", "cvss": 9.8,
         "cves": ["CVE-2021-23369", "CVE-2021-23383"], "summary": "Handlebars < 4.7.7 uzaktan kod çalıştırma (RCE) ve Prototype Pollution zafiyeti"},
    ],
    "angular": [
        {"below": "1.8.0", "patched": "Angular (modern) / >=1.8.3", "severity": "ORTA", "cwe": "CWE-79", "cvss": 6.1,
         "cves": ["CVE-2020-7676", "CVE-2022-25869"], "summary": "AngularJS 1.x (EOL) JQLite DOM XSS ve ReDoS zafiyetleri"},
    ],
    "axios": [
        {"below": "1.6.0", "patched": "1.7.4", "severity": "ORTA", "cwe": "CWE-352", "cvss": 6.5,
         "cves": ["CVE-2023-45857", "CVE-2024-39338"], "summary": "Axios < 1.6.0 XSRF-TOKEN sızıntısı ve SSRF zafiyeti"},
        {"below": "1.7.4", "patched": "1.7.4", "severity": "YÜKSEK", "cwe": "CWE-918", "cvss": 7.5,
         "cves": ["CVE-2024-39338"], "summary": "Axios < 1.7.4 sunucu tarafı yol-göreli URL SSRF zafiyeti"},
    ],
    "marked": [
        {"below": "4.0.10", "patched": "4.0.10", "severity": "YÜKSEK", "cwe": "CWE-1333", "cvss": 7.5,
         "cves": ["CVE-2022-21680", "CVE-2022-21681"], "summary": "Marked < 4.0.10 düzenli ifade servis dışı bırakma (ReDoS) zafiyeti"},
    ],
    "underscore": [
        {"below": "1.13.6", "patched": "1.13.6", "severity": "KRİTİK", "cwe": "CWE-94", "cvss": 9.8,
         "cves": ["CVE-2021-23358"], "summary": "Underscore < 1.13.6 template değişkeni üzerinden rastgele kod çalıştırma zafiyeti"},
    ],
    "sweetalert2": [
        {"below": "11.4.8", "patched": "11.6.14", "severity": "ORTA", "cwe": "CWE-79", "cvss": 6.1,
         "cves": ["CVE-2022-25898"], "summary": "SweetAlert2 eski sürümlerde güvenlik/bütünlük riskleri"},
    ],
    "chart.js": [
        {"below": "2.9.4", "patched": "2.9.4 / 4.4.4", "severity": "YÜKSEK", "cwe": "CWE-1321", "cvss": 7.5,
         "cves": ["CVE-2020-7746"], "summary": "Chart.js < 2.9.4 seçenek birleştirmede Prototype Pollution zafiyeti"},
    ],
    "filecoin-pin": [
        {"below": "1.1.1", "patched": "1.1.1", "severity": "ORTA", "cwe": "CWE-400", "cvss": 6.5,
         "cves": ["CVE-2026-62300", "GHSA-m5ph-mmg5-6w5h"],
         "summary": "filecoin-pin < 1.1.1 sınırsız DAG sabitleme (Unbounded DAG pinning) nedeniyle sunucu kaynak tükenmesi / DoS"},
    ],
    "zod": [
        {"below": "3.22.3", "patched": "3.23.8", "severity": "ORTA", "cwe": "CWE-400", "cvss": 5.3,
         "cves": ["CVE-2023-4316"],
         "summary": "zod < 3.22.3 karmaşık şema/e-posta doğrulamalarında kaynak tüketimi (DoS) riski; RetireJS standartlarıyla uyumlu olarak güncel yama sürümünde tutulmalıdır"},
    ],
    "protobufjs": [
        {"below": "7.6.6", "patched": "7.6.6", "severity": "ORTA", "cwe": "CWE-674", "cvss": 5.3,
         "cves": ["CVE-2026-137193", "CVE-2026-137194", "GHSA-85hq-9rm8-3w8q", "GHSA-vr58-973w-rrxh"],
         "summary": "protobufjs 7.x < 7.6.6 malformed protobuf sınır ayrıştırma ve Any.fromObject sınırsız özyineleme zafiyetleri (RetireJS 4325385)"},
        {"at_or_above": "8.0.0", "below": "8.8.0", "patched": "8.8.0", "severity": "ORTA", "cwe": "CWE-400", "cvss": 5.3,
         "cves": ["CVE-2026-137192", "CVE-2026-137193", "CVE-2026-137194", "GHSA-v773-3wx6-qc35"],
         "summary": "protobufjs 8.x < 8.8.0 oversized integer literal DoS, malformed protobuf sınır ayrıştırma ve Any.fromObject sınırsız özyineleme zafiyetleri (RetireJS 4325385)"},
    ],
    "i18next": [
        {"below": "26.3.4", "patched": "26.3.4", "severity": "ORTA", "cwe": "CWE-1321", "cvss": 5.3,
         "cves": ["CVE-2026-63402", "GHSA-6jcc-5g8w-32mx"],
         "summary": "i18next < 26.3.4 deepExtend fonksiyonunun kalıtımsal yerleşik nesnelere (inherited built-ins) özyinelemeli girmesiyle paylaşılan nesne bozulması (DoS)"},
    ],
    "@waline/client": [
        {"below": "999.0.0", "patched": "Yama bekleniyor (vendor advisory)", "severity": "KRİTİK", "cwe": "CWE-79", "cvss": 9.0,
         "cves": ["CVE-2026-64670", "GHSA-crj3-q72p-ggqm"],
         "summary": "@waline/client yorum düzenleme önizlemelerinde (edit preview) sterilize edilmemiş içerik nedeniyle Stored XSS zafiyeti"},
    ],
}

SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)
LIB_EXTRACT_PATTERNS = [
    ("jquery-ui", re.compile(r"jquery[.-]ui(?:[.-]custom)?[.-]v?(\d+\.\d+\.\d+)", re.I)),
    ("jquery-ui", re.compile(r"jqueryui/(\d+\.\d+\.\d+)/", re.I)),
    ("jquery", re.compile(r"(?<![a-z0-9-])jquery(?:\.slim)?[.-]v?(\d+\.\d+\.\d+)(?:\.min)?\.js", re.I)),
    ("jquery", re.compile(r"/jquery(?:@|/)v?(\d+\.\d+\.\d+)(?:/|\.min|\.js)", re.I)),
    ("bootstrap", re.compile(r"bootstrap(?:\.bundle)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)[.-]?\d+)?)", re.I)),
    ("lodash", re.compile(r"lodash(?:\.min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("moment", re.compile(r"moment(?:\.min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("dompurify", re.compile(r"(?:dompurify|purify)(?:\.min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("handlebars", re.compile(r"handlebars(?:\.runtime)?(?:\.min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("angular", re.compile(r"angular(?:\.min)?(?:[.-]|@|/)v?(1\.\d+\.\d+)", re.I)),
    ("axios", re.compile(r"axios(?:\.min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("marked", re.compile(r"marked(?:\.min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("underscore", re.compile(r"underscore(?:[.-]min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("sweetalert2", re.compile(r"sweetalert2(?:\.all)?(?:\.min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("chart.js", re.compile(r"chart(?:\.js)?(?:\.bundle)?(?:\.min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("zod", re.compile(r"\bzod(?:\.min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("i18next", re.compile(r"\bi18next(?:\.min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("@waline/client", re.compile(r"@waline/client(?:@|/)v?(\d+\.\d+\.\d+)", re.I)),
    ("protobufjs", re.compile(r"protobufjs(?:\.min)?(?:[.-]|@|/)v?(\d+\.\d+\.\d+)", re.I)),
]

BANNER_PATTERNS = [
    ("jquery-ui", re.compile(r"jQuery UI\s*-?\s*v?(\d+\.\d+\.\d+)", re.I)),
    ("jquery", re.compile(r"jQuery\s+JavaScript\s+Library\s+v?(\d+\.\d+\.\d+)|/\*!\s*jQuery\s+v(\d+\.\d+\.\d+)", re.I)),
    ("bootstrap", re.compile(r"Bootstrap\s+v(\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)[.-]?\d+)?)", re.I)),
    ("lodash", re.compile(r"lodash\s+(\d+\.\d+\.\d+)|VERSION\s*=\s*['\"](\d+\.\d+\.\d+)['\"].*lodash", re.I)),
    ("i18next", re.compile(r"i18next\s+v?(\d+\.\d+\.\d+)", re.I)),
    ("@waline/client", re.compile(r"@waline/client\s+v?(\d+\.\d+\.\d+)", re.I)),
    ("protobufjs", re.compile(r"protobuf(?:\.js|js)\s+v?(\d+\.\d+\.\d+)", re.I)),
    ("moment", re.compile(r"moment\.js[\s\S]{0,120}?version\s*:\s*(\d+\.\d+\.\d+)", re.I)),
    ("dompurify", re.compile(r"DOMPurify\s+(\d+\.\d+\.\d+)", re.I)),
    ("handlebars", re.compile(r"handlebars\s+v(\d+\.\d+\.\d+)", re.I)),
    ("angular", re.compile(r"AngularJS\s+v(1\.\d+\.\d+)", re.I)),
    ("underscore", re.compile(r"Underscore\.js\s+(\d+\.\d+\.\d+)", re.I)),
]


_PRE_STAGE_ORDER = {"alpha": 0, "a": 0, "beta": 1, "b": 1, "rc": 2}


def _parse_ver(v):
    nums = re.findall(r"\d+", str(v or ""))
    return tuple(int(x) for x in nums[:4]) if nums else ()


def _parse_semver_key(v):
    s = str(v or "").strip()
    m = re.match(r"^v?(\d+(?:\.\d+){0,3})(?:-([A-Za-z0-9.-]+))?", s)
    if not m:
        return ()
    core = tuple(int(x) for x in m.group(1).split("."))
    while len(core) < 3:
        core += (0,)
    pre_raw = m.group(2)
    if not pre_raw:
        return (core, 1, ())
    pre_parts = []
    for tok in re.split(r"[.-]", pre_raw.lower()):
        if tok.isdigit():
            pre_parts.append((0, int(tok)))
        elif tok in _PRE_STAGE_ORDER:
            pre_parts.append((1, _PRE_STAGE_ORDER[tok]))
        else:
            pre_parts.append((2, tok))
    return (core, 0, tuple(pre_parts))


def _ver_lt(v1, v2):
    p1, p2 = _parse_semver_key(v1), _parse_semver_key(v2)
    if not p1 or not p2:
        return False
    return p1 < p2


def _ver_gte(v1, v2):
    p1, p2 = _parse_semver_key(v1), _parse_semver_key(v2)
    if not p1 or not p2:
        return False
    return p1 >= p2


def fetch_retirejs_db(allow_network=True):
    """Canlı Retire.js jsrepository-v4.json verisini çeker (önbellekli); hata durumunda boş dict döner."""
    if not allow_network or os.environ.get("WSS_NO_NETWORK_FEEDS") == "1":
        return {}
    now = time.time()
    with _FEED_LOCK:
        if _RETIRE_CACHE["data"] is not None and (now - _RETIRE_CACHE["at"] < FEED_TTL_SECONDS):
            return _RETIRE_CACHE["data"]
    try:
        req = urllib.request.Request(RETIREJS_URL, headers={"User-Agent": "WebSecurityScanner-JSCVE/2.0"})
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        with _FEED_LOCK:
            _RETIRE_CACHE["at"] = now
            _RETIRE_CACHE["data"] = data if isinstance(data, dict) else {}
        return _RETIRE_CACHE["data"]
    except Exception:
        return {}


def fetch_node_openvex(allow_network=True):
    """Node.js Security WG OpenVEX (tools/vex/node.openvex.json) belgesini önbellekli getirir."""
    if not allow_network or os.environ.get("WSS_NO_NETWORK_FEEDS") == "1":
        return {}
    now = time.time()
    with _FEED_LOCK:
        if _NODE_OPENVEX_CACHE["data"] is not None and now - _NODE_OPENVEX_CACHE["at"] < FEED_TTL_SECONDS:
            return _NODE_OPENVEX_CACHE["data"]
    try:
        req = urllib.request.Request(NODE_OPENVEX_URL, headers={"User-Agent": "WebSecurityScanner-OpenVEX/1.0"})
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        with _FEED_LOCK:
            _NODE_OPENVEX_CACHE["at"] = now
            _NODE_OPENVEX_CACHE["data"] = data if isinstance(data, dict) else {}
        return _NODE_OPENVEX_CACHE["data"]
    except Exception:
        return {}


def evaluate_node_openvex(cve_id, node_version, allow_network=False, document=None):
    """
    Node.js Security WG 451e6e3 OpenVEX eşlemesi:
    Verilen CVE ve Node.js sürümü için fixed/not_fixed/affected/under_investigation durumlarını döndürür.
    OpenVEX ürün kimliklerindeki pkg:generic/nodejs/node@v<version> alanlarıyla eşleştirir.
    """
    doc = document if isinstance(document, dict) else fetch_node_openvex(allow_network=allow_network)
    wanted_cve = str(cve_id or "").upper()
    ver = str(node_version or "").strip().lstrip("vV")
    matches = []
    for stmt in doc.get("statements") or []:
        vuln = stmt.get("vulnerability") or {}
        if wanted_cve not in (str(vuln.get("name") or "").upper(), str(vuln.get("@id") or "").upper()):
            continue
        for prod in stmt.get("products") or []:
            pid = str((prod or {}).get("@id") or "")
            if "pkg:generic/nodejs/node@" not in pid:
                continue
            prod_ver = pid.rsplit("@v", 1)[-1].lstrip("vV")
            if prod_ver == ver:
                matches.append({
                    "cve": vuln.get("name") or wanted_cve,
                    "product": pid,
                    "status": stmt.get("status") or "unknown",
                    "action_statement": stmt.get("action_statement") or stmt.get("actionStatement") or "",
                })
    return {
        "cve": wanted_cve,
        "node_version": ver,
        "matches": matches,
        "source": NODE_OPENVEX_URL,
        "sync_commit": NODE_OPENVEX_SYNC_COMMIT,
        "document_timestamp": doc.get("timestamp"),
    }


def evaluate_js_library(lib, version, allow_network=False):
    """Verilen JS kütüphanesi ve sürümü için eşleşen CVE ve yama önerilerini döner."""
    lib_key = (lib or "").lower().strip()
    matches = []
    seen_cves = set()

    for rule in BASELINE_JS_VULNS.get(lib_key, []):
        if rule.get("at_or_above") and not _ver_gte(version, rule["at_or_above"]):
            continue
        if _ver_lt(version, rule["below"]):
            matches.append(dict(rule))
            seen_cves.update(rule.get("cves") or [])

    # İsteğe bağlı canlı Retire.js zenginleştirmesi
    retire_db = fetch_retirejs_db(allow_network=allow_network)
    lib_entry = retire_db.get(lib_key) if isinstance(retire_db, dict) else None
    if isinstance(lib_entry, dict):
        for v in (lib_entry.get("vulnerabilities") or []):
            if not isinstance(v, dict):
                continue
            below = v.get("below")
            at_or_above = v.get("atOrAbove")
            if not below:
                continue
            if at_or_above and not _ver_gte(version, at_or_above):
                continue
            if _ver_lt(version, below):
                ids = (v.get("identifiers") or {})
                cves = list(ids.get("CVE") or ids.get("githubID") or [])
                new_cves = [c for c in cves if c not in seen_cves]
                if new_cves or not matches:
                    seen_cves.update(cves)
                    sev_raw = str(v.get("severity") or "medium").lower()
                    sev_map = {"critical": "KRİTİK", "high": "YÜKSEK", "medium": "ORTA", "low": "DÜŞÜK"}
                    matches.append({
                        "below": below,
                        "patched": below,
                        "severity": sev_map.get(sev_raw, "ORTA"),
                        "cwe": (v.get("cwe") or ["CWE-1104"])[0] if isinstance(v.get("cwe"), list) and v.get("cwe") else "CWE-1104",
                        "cvss": 8.0 if sev_raw in ("critical", "high") else 6.1,
                        "cves": cves[:5],
                        "summary": str(ids.get("summary") or ("%s < %s bilinen güvenlik açığı" % (lib_key, below))),
                    })
    return matches


def scan_file_for_js_cves(rel_path, content, allow_network=False):
    """Tek bir kaynak dosyadaki (<script src> veya JS banner) zafiyetli JS kütüphanelerini bulur."""
    findings = []
    low_path = rel_path.lower()
    lines = content.splitlines()

    # 1) HTML / PHP / Şablon dosyalarında <script src="..."> taraması
    if low_path.endswith((".html", ".htm", ".php", ".ejs", ".vue", ".jsx", ".tsx", ".twig", ".hbs")):
        for idx, line in enumerate(lines, start=1):
            if "<script" not in line.lower():
                continue
            for m_src in SCRIPT_SRC_RE.finditer(line):
                src_val = m_src.group(1)
                for lib, rx in LIB_EXTRACT_PATTERNS:
                    mm = rx.search(src_val)
                    if mm:
                        ver = next((g for g in mm.groups() if g), "")
                        vulns = evaluate_js_library(lib, ver, allow_network=allow_network)
                        if vulns:
                            top = vulns[0]
                            all_cves = []
                            for vv in vulns:
                                for c in (vv.get("cves") or []):
                                    if c not in all_cves:
                                        all_cves.append(c)
                            cve_str = ", ".join(all_cves[:5]) if all_cves else "Retire.js Advisory"
                            patched = top.get("patched") or top.get("below")
                            findings.append({
                                "rule_id": "JS-CVE-001",
                                "category": "JavaScript Kütüphane CVE (Retire.js)",
                                "severity": top["severity"],
                                "cwe": top.get("cwe", "CWE-1104"),
                                "cvss": top.get("cvss", 6.5),
                                "title": f"Zafiyetli JavaScript Kütüphanesi: {lib} v{ver} ({cve_str})",
                                "file": rel_path,
                                "line": idx,
                                "match": src_val[:120],
                                "description": f"{top['summary']}. Tespit edilen sürüm: {lib} {ver} ({cve_str}).",
                                "fix": f"{lib} kütüphanesini en az {patched} (yamalı) sürümüne yükseltin.",
                                "analyzer": "retirejs",
                                "verified": True,
                            })
                        break

    # 2) .js dosyalarının ilk 25 satırındaki sürüm başlığı (banner) veya dosya adı taraması
    if low_path.endswith(".js"):
        base_name = os.path.basename(rel_path)
        detected = None
        for lib, rx in LIB_EXTRACT_PATTERNS:
            mm = rx.search(base_name)
            if mm:
                ver = next((g for g in mm.groups() if g), "")
                detected = (lib, ver, 1, base_name)
                break
        if not detected:
            head_text = "\n".join(lines[:25])
            for lib, rx in BANNER_PATTERNS:
                mm = rx.search(head_text)
                if mm:
                    ver = next((g for g in mm.groups() if g), "")
                    line_no = head_text[:mm.start()].count("\n") + 1
                    detected = (lib, ver, line_no, mm.group(0)[:100])
                    break
        if detected:
            lib, ver, line_no, match_txt = detected
            vulns = evaluate_js_library(lib, ver, allow_network=allow_network)
            if vulns:
                top = vulns[0]
                all_cves = []
                for vv in vulns:
                    for c in (vv.get("cves") or []):
                        if c not in all_cves:
                            all_cves.append(c)
                cve_str = ", ".join(all_cves[:5]) if all_cves else "Retire.js Advisory"
                patched = top.get("patched") or top.get("below")
                findings.append({
                    "rule_id": "JS-CVE-001",
                    "category": "JavaScript Kütüphane CVE (Retire.js)",
                    "severity": top["severity"],
                    "cwe": top.get("cwe", "CWE-1104"),
                    "cvss": top.get("cvss", 6.5),
                    "title": f"Zafiyetli Yerel JS Kütüphanesi: {lib} v{ver} ({cve_str})",
                    "file": rel_path,
                    "line": line_no,
                    "match": match_txt,
                    "description": f"{top['summary']}. Tespit edilen sürüm: {lib} {ver} ({cve_str}).",
                    "fix": f"{lib} dosyasını en az {patched} (yamalı) sürümüyle güncelleyin.",
                    "analyzer": "retirejs",
                    "verified": True,
                })
    findings.extend(scan_nextjs_advisories_in_file(rel_path, content))
    findings.extend(scan_npm_sca_advisories_in_file(rel_path, content))
    return findings

# ==========================================================================
# Next.js Resmi Güvenlik Bültenleri (Kasım + 15 Aralık 2026: v16.5.2 / v15.5.31 + CVE-2025-29927)
# Kaynaklar:
#   https://nextjs.org/blog/november-2026-security-release
#   https://nextjs.org/blog/december-2026-security-release
# ==========================================================================
NEXTJS_NOV_2026_ADVISORIES = (
    "GHSA-mfr8-8qww-v76h",  # Cross-tenant cache disclosure (unstable_cache + use cache) [High]
    "GHSA-vc7v-qv4w-wrv8",  # Cross-root-parameter disclosure in nested use cache [Medium]
    "GHSA-rhh4-g77r-r9qj",  # Cross-user cache disclosure/poisoning via binary use cache args [Medium]
    "GHSA-pc58-hwjq-p385",  # Cross-client response injection via stale compressed Response framing [Medium]
    "GHSA-f3mh-rxg3-f5g2",  # Cookie exposure via x-middleware-set-cookie in Edge routes [Medium]
    "GHSA-7qx7-33qx-rqx2",  # SVG rejection bypass in Image Optimization [Medium]
)

NEXTJS_DEC_2026_ADVISORIES = (
    "GHSA-4f2j-f7g9-g3gf",  # Platform credential disclosure via Server Action redirect chains [High]
    "GHSA-rq6j-fh97-5944",  # Unsafe distDir exposing private build artifacts & keys [High]
    "GHSA-88fg-wmqf-r2vf",  # Unauthenticated HEAD streaming Route Handler DoS [High]
    "GHSA-v7pf-f7p7-pj9g",  # Cross-origin Link prefetch XSS [High]
    "GHSA-8887-pcm3-cj28",  # Image Optimization TIFF DoS [High]
    "GHSA-7v27-pfr2-q832",  # Image Optimization extreme-aspect PNG DoS [High]
    "GHSA-v3w4-h9c5-whmh",  # Middleware auth bypass via duplicate query params [Medium]
    "GHSA-ccxq-p9j9-rxm5",  # Turbopack font fetching CA trust issue [Medium]
)

def evaluate_nextjs_version(ver_raw):
    """package.json / package-lock.json içindeki next sürümünü resmi Next.js bültenleriyle karşılaştırır."""
    m = re.search(r"(\d+\.\d+\.\d+)", str(ver_raw or ""))
    if not m:
        return []
    ver = m.group(1)
    t = _parse_ver(ver)
    if not t:
        return []
    major = t[0]
    out = []
    # 1) CVE-2025-29927 (Kritik Middleware Yetki Atlama: <14.2.25 veya 15.0.0..<15.2.3)
    if (major < 14) or (major == 14 and _ver_lt(ver, "14.2.25")) or (major == 15 and _ver_lt(ver, "15.2.3")):
        out.append({
            "rule_id": "NEXT-ADV-001",
            "severity": "KRİTİK",
            "cwe": "CWE-287",
            "cvss": 9.1,
            "patched": "15.5.29 / 16.4.5",
            "cves": ["CVE-2025-29927"],
            "summary": "Next.js x-middleware-subrequest başlığı ile Middleware yetkilendirme atlama zafiyeti",
        })
    # 2) Kasım 2026 Güvenlik Bülteni (v15 < 15.5.29 veya v16 < 16.4.5 veya <=14.x)
    if (major <= 15 and _ver_lt(ver, "15.5.29")) or (major == 16 and _ver_lt(ver, "16.4.5")):
        patched_target = "16.4.5" if major >= 16 else "15.5.29"
        out.append({
            "rule_id": "NEXT-ADV-001",
            "severity": "YÜKSEK",
            "cwe": "CWE-200",
            "cvss": 7.8,
            "patched": patched_target,
            "cves": list(NEXTJS_NOV_2026_ADVISORIES),
            "summary": (
                "Next.js Kasım 2026 Güvenlik Bülteni (https://nextjs.org/blog/november-2026-security-release): "
                "Cross-tenant cache ifşası (GHSA-mfr8-8qww-v76h, GHSA-vc7v-qv4w-wrv8), binary 'use cache' önbellek "
                "zehirlenmesi (GHSA-rhh4-g77r-r9qj), self-hosted shared shell cache poisoning, sıkıştırılmış Response "
                "çerçeveleme enjeksiyonu (GHSA-pc58-hwjq-p385), Edge route x-middleware-set-cookie çerez sızıntısı "
                "(GHSA-f3mh-rxg3-f5g2) ve Image Optimization SVG bypass (GHSA-7qx7-33qx-rqx2)"
            ),
        })
    # 3) 15 Aralık 2026 Güvenlik Bülteni (v15 < 15.5.31 veya v16 < 16.5.2 veya <=14.x)
    if (major <= 15 and _ver_lt(ver, "15.5.31")) or (major == 16 and _ver_lt(ver, "16.5.2")):
        patched_dec = "16.5.2" if major >= 16 else "15.5.31"
        out.append({
            "rule_id": "NEXT-ADV-007",
            "severity": "YÜKSEK",
            "cwe": "CWE-200",
            "cvss": 8.2,
            "patched": patched_dec,
            "cves": list(NEXTJS_DEC_2026_ADVISORIES),
            "summary": (
                "Next.js 15 Aralık 2026 Güvenlik Bülteni (6 High, 2 Medium): Server Action yönlendirme zincirinde "
                "platform kimlik sızıntısı (GHSA-4f2j-f7g9-g3gf), güvensiz distDir ile Server Action anahtar ifşası "
                "(GHSA-rq6j-fh97-5944), HEAD akış DoS (GHSA-88fg-wmqf-r2vf), cross-origin prefetch XSS "
                "(GHSA-v7pf-f7p7-pj9g), Image Optimizer TIFF/PNG DoS (GHSA-8887-pcm3-cj28, GHSA-7v27-pfr2-q832)"
            ),
        })
    return out


def scan_nextjs_advisories_in_file(rel_path, content):
    """Next.js Kasım/Aralık 2026 bültenlerindeki zafiyetli kod desenlerini, distDir'i ve pnpm/next sürümünü denetler."""
    findings = []
    low_path = rel_path.lower().replace("\\", "/")
    base_name = os.path.basename(low_path)
    lines = content.splitlines()

    # A) package.json içinde next ve pnpm bağımlılık/packageManager sürüm kontrolü
    if base_name == "package.json":
        try:
            pkg = json.loads(content)
            deps = {}
            for sec in ("dependencies", "devDependencies"):
                if isinstance(pkg.get(sec), dict):
                    deps.update(pkg[sec])
            if "next" in deps:
                raw_v = str(deps["next"])
                line_no = 1
                for idx, ln in enumerate(lines, start=1):
                    if '"next"' in ln:
                        line_no = idx
                        break
                for adv in evaluate_nextjs_version(raw_v):
                    cve_str = ", ".join(adv["cves"][:4])
                    cat = (
                        "Next.js Güvenliği (Aralık 2026 Bülteni)"
                        if adv["rule_id"] == "NEXT-ADV-007"
                        else "Next.js Güvenliği (Kasım 2026 Bülteni)"
                    )
                    findings.append({
                        "rule_id": adv["rule_id"],
                        "category": cat,
                        "severity": adv["severity"],
                        "cwe": adv["cwe"],
                        "cvss": adv["cvss"],
                        "title": f"Zafiyetli Next.js Sürümü: next@{raw_v} ({cve_str})",
                        "file": rel_path,
                        "line": line_no,
                        "match": f'"next": "{raw_v}"',
                        "description": adv["summary"],
                        "fix": f"Next.js bağımlılığını yamalı sürüme yükseltin: npm install next@{adv['patched']}",
                        "analyzer": "nextjs_advisory",
                        "verified": True,
                    })

            # pnpm CVE-2026-145650 (12.0.0 <= v < 12.10.0, CVSS 10.0 Path Traversal / RCE)
            pnpm_candidates = []
            pm = pkg.get("packageManager")
            if isinstance(pm, str):
                pm_m = re.match(r"^pnpm@(\d+\.\d+\.\d+)", pm.strip())
                if pm_m:
                    pnpm_candidates.append((pm, pm_m.group(1), '"packageManager"'))
            if "pnpm" in deps:
                dep_m = re.search(r"(\d+\.\d+\.\d+)", str(deps["pnpm"]))
                if dep_m:
                    pnpm_candidates.append((str(deps["pnpm"]), dep_m.group(1), '"pnpm"'))
            for raw_p, ver_p, marker_p in pnpm_candidates:
                if _ver_gte(ver_p, "12.0.0") and _ver_lt(ver_p, "12.10.0"):
                    line_p = next((i for i, l in enumerate(lines, 1) if marker_p in l), 1)
                    findings.append({
                        "rule_id": "PNPM-CVE-2026-145650",
                        "category": "Tedarik Zinciri (pnpm CVE-2026-145650)",
                        "severity": "KRİTİK",
                        "cwe": "CWE-22",
                        "cvss": 10.0,
                        "title": f"CVE-2026-145650 (CVSS 10.0 Kritik): Zafiyetli pnpm Sürümü pnpm@{raw_p} (< 12.10.0)",
                        "file": rel_path,
                        "line": line_p,
                        "match": raw_p,
                        "description": (
                            "Aralık 2026 Kritik Bülteni (CVE-2026-145650, CVSS 10.0): pnpm 12.0.0–12.9.x sürümlerinde "
                            "enable-global-virtual-store=true açıkken paket version dizisindeki path traversal (../) "
                            "ile depo dışına keyfi dosya yazma ve RCE tetiklenebilir."
                        ),
                        "fix": "pnpm sürümünü 12.10.0 veya üzerine güncelleyin: corepack use pnpm@12.10.0",
                        "analyzer": "nextjs_advisory",
                        "verified": True,
                    })
        except Exception:
            pass

    # B) Kaynak kod (.js/.ts/.jsx/.tsx) üzerinde Kasım 2026 Next.js bülteni desen kontrolleri
    if low_path.endswith((".js", ".ts", ".jsx", ".tsx", ".mjs")):
        has_use_cache = bool(re.search(r"['\"]use cache['\"]", content))
        has_unstable_cache = "unstable_cache" in content
        if has_use_cache and has_unstable_cache:
            line_no = next((i for i, l in enumerate(lines, 1) if "unstable_cache" in l or "use cache" in l), 1)
            findings.append({
                "rule_id": "NEXT-ADV-002",
                "category": "Next.js Güvenliği (Kasım 2026 Bülteni)",
                "severity": "YÜKSEK",
                "cwe": "CWE-200",
                "cvss": 7.8,
                "title": "GHSA-mfr8-8qww-v76h: 'use cache' ve 'unstable_cache' Birlikte Kullanımı (Cross-Tenant Cache Disclosure)",
                "file": rel_path,
                "line": line_no,
                "match": "unstable_cache + 'use cache'",
                "description": "Next.js Kasım 2026 Bülteni (GHSA-mfr8-8qww-v76h): Aynı 'use cache' fonksiyonunun hem doğrudan hem de 'unstable_cache' içinden çağrılması kiracılar (tenant) arası önbellek verisi sızıntısına yol açabilir.",
                "fix": "Next.js sürümünü v16.4.5 veya v15.5.29'a yükseltin ve 'unstable_cache' ile 'use cache' çağrılarını aynı kök parametreli fonksiyonda birleştirmeyin.",
                "analyzer": "nextjs_advisory",
                "verified": True,
            })

        if has_use_cache and re.search(r"\b(Uint8Array|ArrayBuffer|Buffer\.from)\b", content):
            line_no = next((i for i, l in enumerate(lines, 1) if re.search(r"(Uint8Array|ArrayBuffer|Buffer\.from)", l)), 1)
            findings.append({
                "rule_id": "NEXT-ADV-003",
                "category": "Next.js Güvenliği (Kasım 2026 Bülteni)",
                "severity": "ORTA",
                "cwe": "CWE-345",
                "cvss": 6.5,
                "title": "GHSA-rhh4-g77r-r9qj: 'use cache' Fonksiyonunda Binary Argüman Kullanımı (Cache Poisoning/Disclosure)",
                "file": rel_path,
                "line": line_no,
                "match": "use cache + binary argument (Buffer/Uint8Array)",
                "description": "Next.js Kasım 2026 Bülteni (GHSA-rhh4-g77r-r9qj): 'use cache' fonksiyonlarına geçirilen farklı binary argümanlar aynı önbellek anahtarını üreterek kullanıcılar arası veri karışmasına yol açabilir.",
                "fix": "Next.js v16.4.5 / v15.5.29 sürümüne güncelleyin ve önbellek anahtarı olarak binary argüman yerine açık string/hash kimlikler kullanın.",
                "analyzer": "nextjs_advisory",
                "verified": True,
            })

        is_edge = bool(re.search(r"runtime\s*=\s*['\"]edge['\"]", content))
        if is_edge and re.search(r"\.cookies\.set\s*\(", content):
            line_no = next((i for i, l in enumerate(lines, 1) if ".cookies.set" in l), 1)
            findings.append({
                "rule_id": "NEXT-ADV-004",
                "category": "Next.js Güvenliği (Kasım 2026 Bülteni)",
                "severity": "ORTA",
                "cwe": "CWE-200",
                "cvss": 6.5,
                "title": "GHSA-f3mh-rxg3-f5g2: Edge Route İçinde NextResponse.cookies.set() ile Çerez Sızıntısı",
                "file": rel_path,
                "line": line_no,
                "match": "runtime='edge' + .cookies.set()",
                "description": "Next.js Kasım 2026 Bülteni (GHSA-f3mh-rxg3-f5g2): Edge Route Handler'larda NextResponse.cookies.set() kullanımı, HttpOnly çerezleri bile 'x-middleware-set-cookie' iç başlığıyla aynı kökendeki JS'e sızdırabilir.",
                "fix": "Next.js v16.4.5 / v15.5.29'a güncelleyin veya çerezleri next/headers içindeki cookies().set() ile tanımlayın.",
                "analyzer": "nextjs_advisory",
                "verified": True,
            })

        for idx, ln in enumerate(lines, start=1):
            if re.search(r"\breturn\s+(?:await\s+)?fetch\s*\(", ln):
                findings.append({
                    "rule_id": "NEXT-ADV-005",
                    "category": "Next.js Güvenliği (Kasım 2026 Bülteni)",
                    "severity": "ORTA",
                    "cwe": "CWE-444",
                    "cvss": 6.5,
                    "title": "GHSA-pc58-hwjq-p385: Ham fetch() Response Nesnesinin Doğrudan Döndürülmesi (Response Framing Injection)",
                    "file": rel_path,
                    "line": idx,
                    "match": ln.strip()[:100],
                    "description": "Next.js Kasım 2026 Bülteni (GHSA-pc58-hwjq-p385): Dışarıdan alınan sıkıştırılmış bir fetch() Response nesnesinin değiştirilmeden döndürülmesi, HTTP/1.1 ters vekil (reverse proxy) arkasında istemciler arası yanıt karışmasına yol açabilir.",
                    "fix": "Next.js v16.4.5 / v15.5.29'a yükseltin ve dış Response döndürürken yeni bir Response/NextResponse oluşturup Content-Encoding/Content-Length başlıklarını temizleyin.",
                    "analyzer": "nextjs_advisory",
                    "verified": True,
                })
        if base_name.startswith("next.config.") and re.search(r"\b(cacheComponents|dynamicIO)\s*:\s*true\b", content):
            line_no = next((i for i, l in enumerate(lines, 1) if "cacheComponents" in l or "dynamicIO" in l), 1)
            findings.append({
                "rule_id": "NEXT-ADV-006",
                "category": "Next.js Güvenliği (Kasım 2026 Bülteni)",
                "severity": "ORTA",
                "cwe": "CWE-444",
                "cvss": 6.5,
                "title": "Next.js Self-Hosted Shared Shell Cache Poisoning Riski (cacheComponents: true)",
                "file": rel_path,
                "line": line_no,
                "match": "cacheComponents / dynamicIO: true",
                "description": "Next.js Kasım 2026 Bülteni: Self-hosted (next start) uygulamalarda Cache Components açık ve Partial Prefetching kapalı/tanımsız olduğunda paylaşılan sayfa kabuğu (shared shell) önbelleği zehirlenebilir.",
                "fix": "Next.js sürümünü v16.4.5 veya v15.5.29'a yükseltin ve Partial Prefetching ayarını etkinleştirin.",
                "analyzer": "nextjs_advisory",
                "verified": True,
            })
        if base_name.startswith("next.config."):
            m_dist = re.search(r"""\bdistDir\s*:\s*(['"])(?:\./)?(public(?:/[^'"]*)?|\.?/?)\1""", content, re.I)
            if m_dist:
                line_no = next((i for i, l in enumerate(lines, 1) if "distDir" in l), 1)
                findings.append({
                    "rule_id": "NEXT-ADV-008",
                    "category": "Next.js Güvenliği (Aralık 2026 Bülteni)",
                    "severity": "YÜKSEK",
                    "cwe": "CWE-538",
                    "cvss": 8.1,
                    "title": "GHSA-rq6j-fh97-5944: Güvensiz next.config distDir İçinde Özel Derleme/Anahtar İfşası Riski",
                    "file": rel_path,
                    "line": line_no,
                    "match": m_dist.group(0)[:100],
                    "description": (
                        "Next.js 15 Aralık 2026 Bülteni (GHSA-rq6j-fh97-5944): Statik olarak sunulan bir dizinle "
                        "(ör. public/ veya proje kökü) çakışan özel distDir ayarı, Server Action şifreleme "
                        "anahtarları dahil özel sunucu derleme artefaktlarını internete sızdırabilir."
                    ),
                    "fix": "distDir değerini statik olarak sunulmayan özel bir dizine (varsayılan .next) taşıyın ve Next.js v16.5.2 / v15.5.31'e yükseltin.",
                    "analyzer": "nextjs_advisory",
                    "verified": True,
                })
    return findings


# ==========================================================================
# NPM SCA & Web3/Pinning Güvenlik Bültenleri (CVE-2026-62300 / GHSA-m5ph-mmg5-6w5h & zod)
# ==========================================================================
NPM_SCA_PACKAGE_RULES = {
    "filecoin-pin": {
        "rule_id": "SCA-ADV-001",
        "below": "1.1.1",
        "patched": "1.1.1",
        "severity": "ORTA",
        "cwe": "CWE-400",
        "cvss": 6.5,
        "cves": ["CVE-2026-62300", "GHSA-m5ph-mmg5-6w5h"],
        "summary": (
            "filecoin-pin < 1.1.1 paketinde sınırsız DAG sabitleme (Unbounded DAG pinning) "
            "nedeniyle sunucu bellek/disk kaynaklarının tüketilmesi (DoS) zafiyeti (CVE-2026-62300 / GHSA-m5ph-mmg5-6w5h)."
        ),
    },
    "zod": {
        "rule_id": "SCA-ADV-002",
        "below": "3.22.3",
        "patched": "3.23.8",
        "severity": "ORTA",
        "cwe": "CWE-400",
        "cvss": 5.3,
        "cves": ["CVE-2023-4316"],
        "summary": (
            "zod < 3.22.3 şema doğrulama kütüphanesinde DoS / ReDoS zafiyeti (CVE-2023-4316). "
            "RetireJS ve WSS şema doğrulama standartları gereği en güncel yama sürümünde tutulmalıdır."
        ),
    },
    "ag-psd": {
        "rule_id": "SCA-ADV-004",
        "below": "31.0.0",
        "patched": "31.0.0",
        "severity": "YÜKSEK",
        "cwe": "CWE-400",
        "cvss": 7.5,
        "cves": ["CVE-2026-62297", "GHSA-qfx6-q44v-9qqw"],
        "summary": (
            "ag-psd < 31.0.0 paketinde özel hazırlanmış PSD dosya başlık boyutları (width/height) "
            "ayrıştırılırken sınırsız bellek tahsisi nedeniyle bellek tükenmesi (OOM / DoS) zafiyeti."
        ),
    },
    "nuxt": {
        "rule_id": "SCA-ADV-005",
        "below": "3.21.2",
        "patched": "3.21.2",
        "severity": "YÜKSEK",
        "cwe": "CWE-287",
        "cvss": 8.2,
        "cves": ["CVE-2026-128077", "GHSA-r99w-jh2x-3mg9"],
        "summary": (
            "nuxt < 3.21.2 sürümlerinde istek yolunun (path) başında çift eğik çizgi (//) kullanımıyla "
            "server/middleware yol ve yetkilendirme kontrollerinin atlatılması (Auth/Middleware Bypass)."
        ),
    },
    "@sveltejs/kit": {
        "rule_id": "SCA-ADV-006",
        "below": "3.1.1",
        "patched": "3.1.1",
        "severity": "ORTA",
        "cwe": "CWE-248",
        "cvss": 6.5,
        "cves": ["CVE-2026-128117", "GHSA-mw6w-2fmv-pvw3"],
        "summary": (
            "@sveltejs/kit < 3.1.1 sürümlerinde reroute kancası hatalı biçimlendirilmiş yol adlarını "
            "yeniden yazdığında adapter-node üzerinde yakalanamayan URIError ile sunucu çökmesi (DoS)."
        ),
    },
    "@sveltejs/adapter-vercel": {
        "rule_id": "SCA-ADV-007",
        "below": "6.3.5",
        "patched": "6.3.5",
        "severity": "ORTA",
        "cwe": "CWE-74",
        "cvss": 5.3,
        "cves": ["CVE-2026-128121", "GHSA-jf9x-2fg2-hx4w"],
        "summary": (
            "@sveltejs/adapter-vercel < 6.3.5 sürümlerinde prerender edilen yolların Vercel yönlendirme "
            "yapılandırmasında Regex olarak yorumlanması (Route/Config Injection)."
        ),
    },
    "@sveltejs/adapter-cloudflare": {
        "rule_id": "SCA-ADV-008",
        "below": "7.2.10",
        "patched": "7.2.10",
        "severity": "ORTA",
        "cwe": "CWE-93",
        "cvss": 5.3,
        "cves": ["CVE-2026-128122", "GHSA-5wg4-q3ww-283h"],
        "summary": (
            "@sveltejs/adapter-cloudflare < 7.2.10 sürümlerinde prerender yönlendirme yolları üzerinden "
            "üretilen _redirects dosyasına keyfi kural enjeksiyonu (Redirect/Rule Injection)."
        ),
    },
    "@sveltejs/adapter-node": {
        "rule_id": "SCA-ADV-009",
        "below": "5.5.8",
        "patched": "5.5.8",
        "severity": "ORTA",
        "cwe": "CWE-400",
        "cvss": 6.5,
        "cves": ["CVE-2026-128123", "GHSA-rqw3-x7hx-mm3p"],
        "summary": (
            "@sveltejs/adapter-node < 5.5.8 sürümlerinde belirli isteklerin fetch üzerinden proxy'lenmesi "
            "sırasında sunucu çökmesi (DoS) zafiyeti."
        ),
    },
    "@opentelemetry/instrumentation-http": {
        "rule_id": "SCA-ADV-010",
        "below": "0.222.0",
        "patched": "0.222.0",
        "severity": "ORTA",
        "cwe": "CWE-532",
        "cvss": 5.3,
        "cves": ["CVE-2026-128080", "GHSA-3v2p-hm54-8qcq"],
        "summary": (
            "@opentelemetry/instrumentation-http < 0.222.0 sürümlerinde hassas HTTP başlık/sorgu "
            "bilgilerinin log ve izleme (trace) kayıtlarına sızması (CWE-532 / Bilgi İfşası)."
        ),
    },
    "astro": {
        "rule_id": "SCA-ADV-011",
        "below": "7.4.5",
        "patched": "7.4.5",
        "severity": "DÜŞÜK",
        "cwe": "CWE-79",
        "cvss": 3.7,
        "cves": ["CVE-2026-126361", "GHSA-mh32-jxcr-mh9f"],
        "summary": (
            "astro < 7.4.5 sürümlerinde dinamik etiket adlarında (dynamic tag names) öznitelik "
            "enjeksiyonu yoluyla XSS zafiyeti."
        ),
    },
    # --- 23 Kasım 2026 Upstream Güvenlik Radarı NPM CVE Bültenleri ---
    "ep_etherpad-lite": {
        "rule_id": "SCA-ADV-015",
        "below": "3.3.3",
        "patched": "3.3.3",
        "severity": "KRİTİK",
        "cwe": "CWE-22",
        "cvss": 9.8,
        "cves": ["CVE-2026-114516", "GHSA-mc8w-wjhw-45x5"],
        "summary": (
            "ep_etherpad-lite < 3.3.3 sürümlerinde kimlik doğrulama öncesi (pre-auth) keyfi dosya okuma "
            "(Arbitrary File Read) zafiyeti."
        ),
    },
    "@budibase/server": {
        "rule_id": "SCA-ADV-016",
        "below": "999.0.0",
        "patched": "Yama bekleniyor (vendor advisory)",
        "severity": "YÜKSEK",
        "cwe": "CWE-306",
        "cvss": 8.8,
        "cves": ["CVE-2026-122247", "GHSA-25qc-m4pw-2w8r", "CVE-2026-122244", "GHSA-r2q3-7m4h-63qg"],
        "summary": (
            "@budibase/server paketinde tenant/kurulum akışı üzerinden kimlik doğrulamasız global-admin ve "
            "veritabanı oluşturma (CVE-2026-122247) ile yetki sınırlarını aşan kalıcı XSS (CVE-2026-122244) zafiyetleri."
        ),
    },
    "@appium/storage-plugin": {
        "rule_id": "SCA-ADV-017",
        "below": "1.1.6",
        "patched": "1.1.6",
        "severity": "YÜKSEK",
        "cwe": "CWE-22",
        "cvss": 8.6,
        "cves": ["CVE-2026-58192", "GHSA-jwgx-mp9m-jwcr"],
        "summary": (
            "@appium/storage-plugin < 1.1.6 sürümlerinde kimlik doğrulamasız keyfi dosya ve dizin silme "
            "(Arbitrary File/Directory Deletion) zafiyeti."
        ),
    },
    "codewhale-tui": {
        "rule_id": "SCA-ADV-018",
        "below": "0.9.0",
        "patched": "0.9.0",
        "severity": "YÜKSEK",
        "cwe": "CWE-78",
        "cvss": 8.4,
        "cves": ["CVE-2026-83816", "GHSA-3mgh-93r5-r7jf"],
        "summary": (
            "codewhale-tui < 0.9.0 sürümlerinde AI kodlama aracı exec_shell parallel-readonly sınıflandırıcısının "
            "tehlikeli kabuk komutlarını otomatik onaylaması (RCE) zafiyeti."
        ),
    },
    "aedes": {
        "rule_id": "SCA-ADV-019",
        "below": "1.1.1",
        "patched": "1.1.1",
        "severity": "YÜKSEK",
        "cwe": "CWE-400",
        "cvss": 7.5,
        "cves": ["CVE-2026-63341", "GHSA-xxqp-5qx8-gj5q"],
        "summary": (
            "aedes < 1.1.1 sürümlerinde yakalanmayan istisna (Uncaught Exception) ve kontrolsüz kaynak tüketimi "
            "(DoS) zafiyeti."
        ),
    },
    "storyblok-backup": {
        "rule_id": "SCA-ADV-020",
        "below": "0.7.1",
        "patched": "0.7.1",
        "severity": "ORTA",
        "cwe": "CWE-22",
        "cvss": 6.5,
        "cves": ["CVE-2026-115565", "GHSA-vcx7-pfrh-mcfg"],
        "summary": (
            "storyblok-backup < 0.7.1 sürümlerinde temizlenmemiş Storyblok bileşen adı üzerinden kalıcı dizin "
            "geçişi (Stored Path Traversal) zafiyeti."
        ),
    },
    "js-toml": {
        "rule_id": "SCA-ADV-021",
        "below": "1.1.3",
        "patched": "1.1.3",
        "severity": "ORTA",
        "cwe": "CWE-674",
        "cvss": 5.3,
        "cves": ["CVE-2026-63386", "GHSA-3g82-77xr-68x5"],
        "summary": (
            "js-toml < 1.1.3 sürümlerinde load() fonksiyonunda kontrolsüz özyineleme (Uncontrolled Recursion / "
            "Stack Exhaustion DoS) zafiyeti."
        ),
    },
    # --- 30 Kasım 2026 Upstream Güvenlik Radarı NPM CVE Bültenleri ---
    "@waline/client": {
        "rule_id": "SCA-ADV-026",
        "below": "999.0.0",
        "patched": "Yama bekleniyor (vendor advisory)",
        "severity": "KRİTİK",
        "cwe": "CWE-79",
        "cvss": 9.0,
        "cves": ["CVE-2026-64670", "GHSA-crj3-q72p-ggqm"],
        "summary": (
            "@waline/client yorum düzenleme önizlemelerinde (edit preview) sterilize edilmemiş içerik nedeniyle "
            "kalıcı XSS (Stored XSS) zafiyeti."
        ),
    },
    "ruflo": {
        "rule_id": "SCA-ADV-027",
        "below": "3.16.3",
        "patched": "3.16.3",
        "severity": "KRİTİK",
        "cwe": "CWE-306",
        "cvss": 9.8,
        "cves": ["CVE-2026-59726", "GHSA-c4hm-4h84-2cf3"],
        "summary": (
            "ruflo < 3.16.3 varsayılan Docker Compose kurulumlarında MCP köprüsü üzerinden kimlik doğrulamasız "
            "uzaktan kod çalıştırma (Unauthenticated RCE) zafiyeti."
        ),
    },
    "xo-server": {
        "rule_id": "SCA-ADV-028",
        "below": "999.0.0",
        "patched": "Yama bekleniyor (vendor advisory)",
        "severity": "KRİTİK",
        "cwe": "CWE-287",
        "cvss": 9.8,
        "cves": ["CVE-2026-133469", "GHSA-2r3w-c2vx-fv5g"],
        "summary": (
            "xo-server (Xen Orchestra) içinde boş nesne ({} / empty-object) login token doğrulama atlatma "
            "(Authentication Bypass) zafiyeti."
        ),
    },
    "i18next": {
        "rule_id": "SCA-ADV-029",
        "below": "26.3.4",
        "patched": "26.3.4",
        "severity": "ORTA",
        "cwe": "CWE-1321",
        "cvss": 5.3,
        "cves": ["CVE-2026-63402", "GHSA-6jcc-5g8w-32mx"],
        "summary": (
            "i18next < 26.3.4 sürümlerinde deepExtend fonksiyonunun kalıtımsal yerleşik nesnelere (inherited built-ins) "
            "özyinelemeli girmesi sonucu paylaşılan nesne bozulması (DoS) zafiyeti."
        ),
    },
    "isomorphic-git": {
        "rule_id": "SCA-ADV-030",
        "below": "1.38.6",
        "patched": "1.38.6",
        "severity": "ORTA",
        "cwe": "CWE-789",
        "cvss": 5.3,
        "cves": ["CVE-2026-63476", "GHSA-9x82-4j54-863h"],
        "summary": (
            "isomorphic-git < 1.38.6 sürümlerinde saldırgan kontrolündeki delta hedef boyutu üzerinden "
            "sınırsız bellek tahsisi (OOM DoS) zafiyeti."
        ),
    },
    # --- 7 Aralık 2026 Upstream Güvenlik Radarı NPM CVE Bültenleri ---
    "tar": {
        "rule_id": "SCA-ADV-035",
        "below": "8.0.0",
        "patched": "8.0.0",
        "severity": "YÜKSEK",
        "cwe": "CWE-409",
        "cvss": 7.5,
        "cves": ["CVE-2026-140229"],
        "summary": (
            "tar < 8.0.0 sürümlerinde maxDecompressionRatio sınırı atlatılarak bellek tükenmesine "
            "(Tar-bomb DoS) yol açan zafiyet."
        ),
    },
    "vue-i18n": {
        "rule_id": "SCA-ADV-036",
        "below": "999.0.0",
        "patched": "Yama bekleniyor (vendor advisory)",
        "severity": "YÜKSEK",
        "cwe": "CWE-79",
        "cvss": 7.5,
        "cves": ["CVE-2026-144408", "CVE-2026-144406"],
        "summary": (
            "vue-i18n içinde sanitizeTranslatedHtml fonksiyonunun kapatılmamış attribute değerleriyle atlatılması "
            "(CVE-2026-144408 XSS) ve SSR sayfalarında escapeParameter HTML parse bozulması (CVE-2026-144406)."
        ),
    },
    "websocket-driver": {
        "rule_id": "SCA-ADV-037",
        "below": "0.8.3",
        "patched": "0.8.3",
        "severity": "YÜKSEK",
        "cwe": "CWE-400",
        "cvss": 7.5,
        "cves": ["CVE-2026-144303", "CVE-2026-144302"],
        "summary": (
            "websocket-driver < 0.8.3 sürümlerinde ilk TCP paketinde başlıklarla birlikte erken veri gönderilerek "
            "sunucu çökmesi (CVE-2026-144303) ve close frame sonrası veri akışıyla bellek tüketimi (CVE-2026-144302)."
        ),
    },
    "engine.io": {
        "rule_id": "SCA-ADV-038",
        "below": "6.6.13",
        "patched": "6.6.13",
        "severity": "YÜKSEK",
        "cwe": "CWE-400",
        "cvss": 7.5,
        "cves": ["CVE-2026-144306"],
        "summary": (
            "engine.io < 6.6.13 (Socket.IO altyapısı) sürümlerinde yetersiz bellek yönetimi kaynaklı DoS zafiyeti."
        ),
    },
    "glob": {
        "rule_id": "SCA-ADV-039",
        "below": "14.0.6",
        "patched": "14.0.6",
        "severity": "ORTA",
        "cwe": "CWE-185",
        "cvss": 5.3,
        "cves": ["CVE-2026-144291"],
        "summary": (
            "glob < 14.0.6 sürümlerinde kök dizin veya çalışma yolunda (cwd) süslü parantez {} bulunduğunda "
            "ignore kurallarının sessizce atlatılması zafiyeti."
        ),
    },
    "minimatch": {
        "rule_id": "SCA-ADV-040",
        "below": "11.0.10",
        "patched": "11.0.10",
        "severity": "DÜŞÜK",
        "cwe": "CWE-1321",
        "cvss": 3.7,
        "cves": ["CVE-2026-141514"],
        "summary": (
            "minimatch < 11.0.10 sürümlerinde __proto__ anahtarı üzerinden paylaşımlı önbellek (cache) "
            "ağırlıklarının atlatılması zafiyeti."
        ),
    },
    # --- 14 Aralık 2026 Upstream Güvenlik Radarı NPM CVE Bültenleri ---
    "@convex-dev/auth": {
        "rule_id": "SCA-ADV-044",
        "below": "0.0.98",
        "patched": "0.0.98",
        "severity": "KRİTİK",
        "cwe": "CWE-307",
        "cvss": 9.8,
        "cves": ["GHSA-hmvv-g278-4x95"],
        "summary": (
            "@convex-dev/auth < 0.0.98 sürümlerinde e-posta/SMS doğrulama kodlarında rate-limit ve deneme "
            "sınırı eksikliği nedeniyle brute-force ile hesap ele geçirme zafiyeti."
        ),
    },
    "convex": {
        "rule_id": "SCA-ADV-045",
        "below": "1.48.0",
        "patched": "1.48.0",
        "severity": "YÜKSEK",
        "cwe": "CWE-350",
        "cvss": 8.8,
        "cves": ["GHSA-qw8j-4xj7-6f28", "GHSA-p8mc-r577-q897"],
        "summary": (
            "convex < 1.48.0 sürümlerinde geliştirici makinesindeki yerel servisin Host başlığı doğrulaması "
            "olmaması nedeniyle DNS rebinding ile RCE (GHSA-qw8j-4xj7-6f28); < 1.41.0 sürümlerinde anonim "
            "deployment anahtarlarının cross-origin sızıntısıyla kod çalıştırma (GHSA-p8mc-r577-q897) zafiyetleri."
        ),
    },
    "@wbce-d9/api": {
        "rule_id": "SCA-ADV-046",
        "below": "12.9.2",
        "patched": "12.9.2",
        "severity": "YÜKSEK",
        "cwe": "CWE-1321",
        "cvss": 7.5,
        "cves": ["GHSA-3422-566c-6jgv", "GHSA-mf59-3w52-vvfv", "GHSA-j4r8-p2w5-vqg7", "GHSA-xgcf-vwwf-555c"],
        "summary": (
            "@wbce-d9/api < 12.9.2 sürümlerinde deep sorgu parametresinde prototype pollution DoS, e-posta "
            "şablonunda path traversal, update/delete filtrelerinde yetkisiz veri varlığı oracle sızıntısı ve "
            "GraphQL field duplication DoS zafiyetleri."
        ),
    },
    "convex-helpers": {
        "rule_id": "SCA-ADV-047",
        "below": "0.1.132",
        "patched": "0.1.132",
        "severity": "ORTA",
        "cwe": "CWE-862",
        "cvss": 5.3,
        "cves": ["GHSA-wpxp-gqx6-4p5w"],
        "summary": (
            "convex-helpers < 0.1.132 sürümlerinde sadece ID içeren veritabanı sorgularında default-deny RLS "
            "kurallarının atlatılması zafiyeti."
        ),
    },
    "protobufjs": {
        "rule_id": "SCA-ADV-048",
        "below": "8.8.0",
        "patched": "7.6.6 / 8.8.0",
        "patched_by_major": {"7": "7.6.6", "8": "8.8.0"},
        "severity": "ORTA",
        "cwe": "CWE-674",
        "cvss": 5.3,
        "cves": ["CVE-2026-137192", "CVE-2026-137193", "CVE-2026-137194"],
        "summary": (
            "protobufjs < 7.6.6 / 8.8.0 sürümlerinde malformed protobuf sınır ayrıştırma, Any.fromObject "
            "sınırsız özyineleme ve oversized integer literal kaynaklı DoS zafiyetleri (RetireJS 4325385)."
        ),
    },
}

# --- 31 Aralık 2026 / 1 Ocak 2027 Upstream Güvenlik Radarı Çoklu-Dal NPM CVE Kuralları ---
NPM_RANGE_PACKAGE_RULES = {
    "ws": {
        "rule_id": "SCA-ADV-051",
        "branches": [
            ("0.0.0", "5.2.10", "5.2.10"),
            ("6.0.0", "6.2.9", "6.2.9"),
            ("7.0.0", "7.5.16", "7.5.16"),
            ("8.0.0", "8.23.4", "8.23.4"),
        ],
        "severity": "YÜKSEK",
        "cwe": "CWE-409",
        "cvss": 7.5,
        "cves": [
            "CVE-2026-162250", "CVE-2026-162251", "CVE-2026-162252", "CVE-2026-162253",
            "GHSA-8862-65x6-997w", "GHSA-25qv-j4h4-x525", "GHSA-w7p6-25gg-jppr", "GHSA-rx28-c24h-x234",
        ],
        "summary": (
            "ws paketinde payload sınırı sonrası durdurulmayan sıkıştırma açma DoS (CVE-2026-162250), "
            "event loop bloklama (CVE-2026-162251), yakalanmayan TypeError (CVE-2026-162252) ve "
            "tutulan backing buffer bellek tükenmesi (CVE-2026-162253)."
        ),
    },
    "minimatch": {
        "rule_id": "SCA-ADV-052",
        "branches": [
            ("11.0.0", "11.0.23", "11.0.23"),
        ],
        "severity": "ORTA",
        "cwe": "CWE-770",
        "cvss": 5.9,
        "cves": ["CVE-2026-162208", "CVE-2026-162209", "GHSA-69rp-mmxg-f33g", "GHSA-x3pc-7mcg-p4r2"],
        "summary": (
            "minimatch 11.0.0–11.0.22 sürümlerinde DFA önbellek tahliye bypass'ı ve optimizationLevel:2 "
            "satır genişletmesi ağırlık hatası nedeniyle aşırı bellek tüketimi (RetireJS 46c1053: >= 11.0.23 / 11.0.31)."
        ),
    },
    "@isaacs/nonrecursive-glob-match": {
        "rule_id": "SCA-ADV-053",
        "branches": [
            ("1.0.1", "1.1.11", "1.1.11"),
        ],
        "severity": "ORTA",
        "cwe": "CWE-770",
        "cvss": 5.9,
        "cves": ["CVE-2026-162208", "GHSA-69rp-mmxg-f33g"],
        "summary": (
            "@isaacs/nonrecursive-glob-match 1.0.1–1.1.10 sürümlerinde DFA önbellek tahliye bypass'ı "
            "nedeniyle aşırı bellek tutma zafiyeti (yamalı sürüm: >= 1.1.11)."
        ),
    },
    "glob": {
        "rule_id": "SCA-ADV-054",
        "branches": [
            ("9.2.0", "15.0.14", "15.0.14"),
        ],
        "severity": "ORTA",
        "cwe": "CWE-707",
        "cvss": 5.3,
        "cves": ["CVE-2026-162270", "CVE-2026-162268", "GHSA-ph72-6qx5-m2gq", "GHSA-w4g8-mp59-hhc3"],
        "summary": (
            "glob 9.2.0–15.0.13 sürümlerinde includeChildMatches:false kaçışsız dizin ignore sızıntısı "
            "(CVE-2026-162270, yama: >= 15.0.5) ve literal yol öneklerinde childrenIgnored() bypass'ı "
            "(CVE-2026-162268, yama: >= 15.0.14)."
        ),
    },
}

UNBOUNDED_PINNING_CALL_RE = re.compile(
    r"""(?:ipfs|helia|pinning|filecoinPin|pinService|blockstore|dag)\s*\.\s*(?:pin\s*\.\s*add|addAll|dag\s*\.\s*(?:get|Import|export)|importCar)|\bpinning\.pinByHash\s*\(""",
    re.I,
)
PINNING_BOUND_GUARD_RE = re.compile(
    r"""\b(?:maxDepth|maxNodes|maxSize|maxBytes|maxBlocks|quota|timeout|AbortSignal|signal)\b""",
    re.I,
)


def _extract_npm_manifest_versions(base_name, content):
    """package.json, package-lock.json ve pnpm-lock.yaml içinden (paket, sürüm, satır, eşleşme) listesi döner."""
    all_rule_pkgs = set(NPM_SCA_PACKAGE_RULES) | set(NPM_RANGE_PACKAGE_RULES)
    extracted = []
    lines = content.splitlines()
    if base_name == "package.json":
        try:
            pkg = json.loads(content)
            for sec in ("dependencies", "devDependencies", "optionalDependencies"):
                sec_dict = pkg.get(sec)
                if isinstance(sec_dict, dict):
                    for name, raw_v in sec_dict.items():
                        if name in all_rule_pkgs and isinstance(raw_v, str):
                            line_no = next((i for i, l in enumerate(lines, 1) if f'"{name}"' in l), 1)
                            extracted.append((name, raw_v, line_no, f'"{name}": "{raw_v}"'))
        except Exception:
            pass
    elif base_name == "package-lock.json":
        try:
            lock = json.loads(content)
            pkgs = lock.get("packages")
            if isinstance(pkgs, dict):
                for key, meta in pkgs.items():
                    if not isinstance(meta, dict):
                        continue
                    name = key.split("node_modules/")[-1] if "node_modules/" in key else key
                    ver = meta.get("version")
                    if name in all_rule_pkgs and isinstance(ver, str):
                        line_no = next((i for i, l in enumerate(lines, 1) if f'"{key}"' in l or f'"{name}"' in l), 1)
                        extracted.append((name, ver, line_no, f'{key}@{ver}'))
            deps_v1 = lock.get("dependencies")
            if isinstance(deps_v1, dict):
                for name, meta in deps_v1.items():
                    ver = meta.get("version") if isinstance(meta, dict) else None
                    if name in all_rule_pkgs and isinstance(ver, str):
                        line_no = next((i for i, l in enumerate(lines, 1) if f'"{name}"' in l), 1)
                        extracted.append((name, ver, line_no, f'"{name}": "{ver}"'))
        except Exception:
            pass
    elif base_name == "pnpm-lock.yaml":
        for pkg_name in all_rule_pkgs:
            # pnpm v6/v9 formatları: /filecoin-pin@1.1.0: veya 'filecoin-pin@1.1.0': veya filecoin-pin: version: 1.1.0
            rx_inline = re.compile(rf"""['"/@]?{re.escape(pkg_name)}@(\d+\.\d+\.\d+)""")
            for idx, line in enumerate(lines, 1):
                m = rx_inline.search(line)
                if m:
                    extracted.append((pkg_name, m.group(1), idx, line.strip()[:120]))
            rx_block = re.compile(rf"""^\s*['"]?{re.escape(pkg_name)}['"]?\s*:\s*$""")
            for idx, line in enumerate(lines, 1):
                if rx_block.match(line):
                    for look_ahead in range(idx, min(idx + 5, len(lines))):
                        vm = re.search(r"""(?:version|specifier)\s*:\s*['"]?[~^]?(\d+\.\d+\.\d+)""", lines[look_ahead])
                        if vm:
                            extracted.append((pkg_name, vm.group(1), look_ahead + 1, lines[look_ahead].strip()[:120]))
                            break
    return extracted


def _match_npm_range_branch(raw_v, branches):
    clean_v = str(raw_v or "").strip().lstrip("vV^~= ")
    for lo, hi, patched in branches:
        if not _ver_lt(clean_v, lo) and _ver_lt(clean_v, hi):
            return patched
    return None


def scan_npm_sca_advisories_in_file(rel_path, content):
    """package.json, package-lock.json, pnpm-lock.yaml ve Web3/IPFS kaynak kodlarında CVE-2026-62300 / zod denetimi yapar."""
    findings = []
    low_path = rel_path.lower().replace("\\", "/")
    base_name = os.path.basename(low_path)
    lines = content.splitlines()

    if base_name in ("package.json", "package-lock.json", "pnpm-lock.yaml"):
        seen = set()
        for pkg_name, raw_v, line_no, match_str in _extract_npm_manifest_versions(base_name, content):
            rule = NPM_SCA_PACKAGE_RULES.get(pkg_name)
            if rule:
                patched_by_major = rule.get("patched_by_major") or {}
                major = str(raw_v).lstrip("^~>=<vV ").split(".", 1)[0]
                in_patched_major = major in patched_by_major and not _ver_lt(raw_v, patched_by_major[major])
                if not in_patched_major and _ver_lt(raw_v, rule["below"]):
                    dedup_key = (rule["rule_id"], pkg_name, raw_v)
                    if dedup_key not in seen:
                        seen.add(dedup_key)
                        cve_str = ", ".join(rule["cves"])
                        findings.append({
                            "rule_id": rule["rule_id"],
                            "category": "Bağımlılık & SCA Güvenliği",
                            "severity": rule["severity"],
                            "cwe": rule["cwe"],
                            "cvss": rule["cvss"],
                            "title": f"Zafiyetli NPM Paketi: {pkg_name}@{raw_v} ({cve_str})",
                            "file": rel_path,
                            "line": line_no,
                            "match": match_str,
                            "description": rule["summary"],
                            "fix": f"{pkg_name} bağımlılığını yamalı sürüme yükseltin: npm install {pkg_name}@>={rule['patched']}",
                            "analyzer": "npm_sca_advisory",
                            "verified": True,
                        })

            range_rule = NPM_RANGE_PACKAGE_RULES.get(pkg_name)
            if range_rule:
                patched = _match_npm_range_branch(raw_v, range_rule["branches"])
                if patched:
                    dedup_key = (range_rule["rule_id"], pkg_name, raw_v)
                    if dedup_key not in seen:
                        seen.add(dedup_key)
                        cve_str = ", ".join(range_rule["cves"][:4])
                        findings.append({
                            "rule_id": range_rule["rule_id"],
                            "category": "Bağımlılık & SCA Güvenliği",
                            "severity": range_rule["severity"],
                            "cwe": range_rule["cwe"],
                            "cvss": range_rule["cvss"],
                            "title": f"Zafiyetli NPM Paketi: {pkg_name}@{raw_v} ({cve_str})",
                            "file": rel_path,
                            "line": line_no,
                            "match": match_str,
                            "description": range_rule["summary"],
                            "fix": f"{pkg_name} bağımlılığını yamalı sürüme yükseltin: npm install {pkg_name}@>={patched}",
                            "analyzer": "npm_sca_advisory",
                            "verified": True,
                        })

    if low_path.endswith((".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")):
        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith(("//", "#", "*", "/*")):
                continue
            if UNBOUNDED_PINNING_CALL_RE.search(line):
                window_start = max(0, idx - 6)
                window_end = min(len(lines), idx + 8)
                context_window = "\n".join(lines[window_start:window_end])
                if not PINNING_BOUND_GUARD_RE.search(context_window):
                    findings.append({
                        "rule_id": "WEB3-PIN-001",
                        "category": "Kaynak Tüketimi & DoS (Web3/DAG)",
                        "severity": "ORTA",
                        "cwe": "CWE-400",
                        "cvss": 6.5,
                        "title": "Sınırsız DAG / IPFS Sabitleme Çağrısı (Unbounded DAG Pinning — CVE-2026-62300)",
                        "file": rel_path,
                        "line": idx,
                        "match": stripped[:140],
                        "description": (
                            "IPFS/Filecoin/DAG sabitleme veya geçiş çağrısında maxDepth, maxNodes, maxSize/quota "
                            "veya timeout/AbortSignal sınırı tespit edilmedi (CVE-2026-62300 / GHSA-m5ph-mmg5-6w5h DoS vektörü)."
                        ),
                        "fix": (
                            "DAG/CID sabitleme ve derinlik analizi işlemlerinde açık maxDepth, maksimum düğüm sayısı (maxNodes), "
                            "toplam boyut kotası (maxBytes/quota) ve AbortSignal.timeout() zorunlu tutun."
                        ),
                        "analyzer": "npm_sca_advisory",
                        "verified": True,
                    })

        # 3) Nuxt / Nitro server/middleware çift slash (//) bypass kontrolü (CVE-2026-128077)
        if ("server/middleware" in low_path or "middleware" in low_path) and re.search(
            r"""(?:event\.path|url\.pathname|req\.url)\s*\.\s*startsWith\s*\(\s*['"]\/[a-zA-Z0-9_-]+""",
            content,
        ):
            if not re.search(r"""replace\s*\(\s*\/\^\\\/\+|\bnormalizeURL\b|\bcleanDoubleSlashes\b""", content):
                for idx, ln in enumerate(lines, start=1):
                    if ".startsWith(" in ln and any(k in ln for k in ("event.path", "url.pathname", "req.url")):
                        findings.append({
                            "rule_id": "SCA-ADV-012",
                            "category": "Yönlendirme ve Yetkilendirme Güvenliği (CVE-2026-128077)",
                            "severity": "YÜKSEK",
                            "cwe": "CWE-287",
                            "cvss": 8.2,
                            "title": "Nuxt/Nitro Middleware Çift Slash (//) Yol Normalizasyon Eksikliği (CVE-2026-128077)",
                            "file": rel_path,
                            "line": idx,
                            "match": ln.strip()[:120],
                            "description": (
                                "Middleware içinde yol kontrolü (startsWith('/admin') vb.) yapılırken baştaki çoklu eğik çizgiler "
                                "(//admin) normalize edilmiyor. Saldırganlar // önekiyle yetkilendirme kontrolünü atlatabilir."
                            ),
                            "fix": "Yol kontrolünden önce path = path.replace(/^\\/+/, '/') veya ufo.cleanDoubleSlashes(path) uygulayın ve Nuxt >= 3.21.2 kullanın.",
                            "analyzer": "npm_sca_advisory",
                            "verified": True,
                        })
                        break

        # 4) İkili (Binary) PSD / Görsel Ayrıştırıcılarında Boyut & Piksel Sınırı Eksikliği (CVE-2026-62297)
        if re.search(r"""\breadPsd\s*\(""", content) and not re.search(
            r"""\b(?:maxWidth|maxHeight|MAX_DIMENSION|MAX_PIXELS|byteLength|skipLayerImageData|skipCompositeImageData)\b""",
            content,
        ):
            for idx, ln in enumerate(lines, start=1):
                if "readPsd" in ln:
                    findings.append({
                        "rule_id": "SCA-ADV-013",
                        "category": "Dosya İşleme & DoS Güvenliği (CVE-2026-62297)",
                        "severity": "YÜKSEK",
                        "cwe": "CWE-400",
                        "cvss": 7.5,
                        "title": "ag-psd readPsd() Çağrısında Boyut/Piksel Sınırı Eksikliği (CVE-2026-62297)",
                        "file": rel_path,
                        "line": idx,
                        "match": ln.strip()[:120],
                        "description": (
                            "ag-psd readPsd() çağrılmadan önce dosya boyutu ve PSD başlık piksel boyutları (maxWidth/maxHeight) "
                            "doğrulanmıyor; özel hazırlanmış PSD dosyaları bellek tükenmesine (OOM DoS) yol açabilir."
                        ),
                        "fix": "ag-psd >= 31.0.0 sürümüne güncelleyin ve ayrıştırma öncesi maksimum dosya boyutu ile başlık piksel sınırlarını doğrulayın.",
                        "analyzer": "npm_sca_advisory",
                        "verified": True,
                    })
                    break

    # 5) Astro dinamik etiket (Dynamic Tag) enjeksiyon kontrolü (.astro dosyaları - CVE-2026-126361)
    if low_path.endswith(".astro"):
        if re.search(r"""Astro\.(?:props|url\.searchParams)""", content) and re.search(r"""<[A-Z][A-Za-z0-9_]*\b""", content):
            if re.search(r"""const\s+[A-Z][A-Za-z0-9_]*\s*=\s*(?:Astro\.props|Astro\.url)""", content) and not re.search(
                r"""ALLOWED_TAGS|VALID_TAGS|whitelist|allowlist|includes\s*\(""", content, re.I
            ):
                findings.append({
                    "rule_id": "SCA-ADV-014",
                    "category": "Astro Bileşen Güvenliği (CVE-2026-126361)",
                    "severity": "ORTA",
                    "cwe": "CWE-79",
                    "cvss": 5.4,
                    "title": "Astro Dinamik Etiket Adına Doğrudan Kullanıcı Girdisi Bağlanması (CVE-2026-126361)",
                    "file": rel_path,
                    "line": 1,
                    "match": "Dinamik Astro etiketi (<Element />)",
                    "description": (
                        "Astro bileşeninde dinamik etiket adı doğrudan kullanıcı/prop girdisinden alınıyor. "
                        "astro < 7.4.5 sürümlerinde öznitelik enjeksiyonu ile XSS oluşabilir."
                    ),
                    "fix": "astro >= 7.4.5 kullanın ve dinamik etiket adını yalnızca sabit bir beyaz listeden (ALLOWED_TAGS) seçin.",
                    "analyzer": "npm_sca_advisory",
                    "verified": True,
                })

    # 6) AI Ajan Kabuk Otomatik Onay / Parallel-Readonly Sınıflandırıcı Güvenliği (CVE-2026-83816)
    if low_path.endswith((".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".py")):
        if re.search(r"""\b(?:parallel[_-]?readonly|isReadOnlyCommand|autoApprove(?:Shell|Command)?|exec_shell)\b""", content, re.I) and re.search(
            r"""\b(?:exec|execSync|spawn|exec_shell|subprocess)\b""", content, re.I
        ):
            if not re.search(r"""(?:\b(?:reject(?:Shell)?(?:Operators|Metachars)|hasShellOperators|isCommandInjection|checkMetacharacters|validateShellCommand|sanitizeShell|SHELL_METACHARS|shellOperators)\b|["'][;&|`$><]|\.includes\s*\(\s*["'][;&|`$]|\bshlex\.quote\b)""", content, re.I):
                lines = content.splitlines()
                line_no = next(
                    (i for i, l in enumerate(lines, 1) if re.search(r"""parallel[_-]?readonly|isReadOnlyCommand|autoApprove|exec_shell""", l, re.I)),
                    1,
                )
                findings.append({
                    "rule_id": "SCA-ADV-023",
                    "category": "AI Ajan Kabuk Güvenliği (CVE-2026-83816)",
                    "severity": "YÜKSEK",
                    "cwe": "CWE-78",
                    "cvss": 8.4,
                    "title": "AI Ajan Readonly/Otomatik Onay Kabuk Sınıflandırıcısında Operatör Koruması Eksik (CVE-2026-83816)",
                    "file": rel_path,
                    "line": line_no,
                    "match": lines[line_no - 1].strip()[:120] if lines else "exec_shell auto-approval",
                    "description": (
                        "AI ajanında salt-okunur (readonly/parallel-readonly) veya otomatik onaylı kabuk komut sınıflandırıcısı "
                        "tespit edildi; ancak kabuk zincirleme/yönlendirme operatörlerini (&&, ||, ;, |, $(), >) reddeden koruma bulunamadı "
                        "(codewhale-tui CVE-2026-83816 vektörü)."
                    ),
                    "fix": "Otomatik onay öncesi komutları shell=False ile dizi (argv) olarak ayrıştırın, tüm kabuk metakarakterlerini (&&, ||, ;, |, `, $(), >, <) reddedin ve codewhale-tui >= 0.9.0 kullanın.",
                    "analyzer": "npm_sca_advisory",
                    "verified": True,
                })

        # 7) CMS Bileşen Adı ile Doğrudan Dosya Yolu Birleştirme — Stored Path Traversal (CVE-2026-115565)
        if re.search(r"\b(?:storyblok|component|block\.component)\b", content, re.I) and re.search(
            r"(?:path\.join|path\.resolve|fs\.(?:writeFile|writeFileSync|promises\.writeFile))\s*\([^;)]*component", content, re.I
        ):
            if not re.search(r"\b(?:path\.basename|sanitizeFilename)\b|startsWith\s*\(\s*path\.resolve", content):
                lines = content.splitlines()
                line_no = next(
                    (i for i, l in enumerate(lines, 1) if re.search(r"path\.join|writeFile", l)),
                    1,
                )
                findings.append({
                    "rule_id": "SCA-ADV-024",
                    "category": "CMS & Dosya Yolu Güvenliği (CVE-2026-115565)",
                    "severity": "ORTA",
                    "cwe": "CWE-22",
                    "cvss": 6.5,
                    "title": "Harici CMS/Storyblok Bileşen Adı ile Doğrudan Dosya Yolu Oluşturma (CVE-2026-115565)",
                    "file": rel_path,
                    "line": line_no,
                    "match": lines[line_no - 1].strip()[:120] if lines else "component path.join",
                    "description": (
                        "Harici CMS/Storyblok bileşen adı path.basename() veya kanonik kök dizin doğrulaması olmadan "
                        "dosya yoluna ekleniyor; kötü amaçlı bileşen adları kalıcı dizin geçişine (Stored Path Traversal) yol açabilir."
                    ),
                    "fix": "Dosya adı olarak kullanılan harici bileşen adlarını [a-zA-Z0-9_-] beyaz listesiyle doğrulayın, path.basename() uygulayın ve çözümlenen yolun hedef dizin içinde kaldığını doğrulayın (storyblok-backup >= 0.7.1).",
                    "analyzer": "npm_sca_advisory",
                    "verified": True,
                })

        # 8) js-toml Kontrolsüz Özyineleme (CVE-2026-63386) & aedes Global Error Dinleyici Eksikliği (CVE-2026-63341)
        if re.search(r"""from\s+["']js-toml["']|require\s*\(\s*["']js-toml["']\s*\)""", content) and re.search(r"""\bload\s*\(""", content):
            if not re.search(r"""maxDepth|MAX_TOML|byteLength|length\s*[><=]""", content):
                lines = content.splitlines()
                line_no = next((i for i, l in enumerate(lines, 1) if "load(" in l or "js-toml" in l), 1)
                findings.append({
                    "rule_id": "SCA-ADV-025",
                    "category": "Ayrıştırıcı & Broker DoS Güvenliği (CVE-2026-63386)",
                    "severity": "ORTA",
                    "cwe": "CWE-674",
                    "cvss": 5.3,
                    "title": "js-toml load() Çağrısında Boyut/Derinlik Sınırı Eksikliği (CVE-2026-63386)",
                    "file": rel_path,
                    "line": line_no,
                    "match": lines[line_no - 1].strip()[:120] if lines else "js-toml load()",
                    "description": (
                        "js-toml load() çağrısı öncesi girdi boyutu veya iç içe geçme derinliği sınırlandırılmamış. "
                        "js-toml < 1.1.3 sürümlerinde özel TOML girdileri yığın taşmasına (Stack Exhaustion DoS) yol açabilir."
                    ),
                    "fix": "js-toml >= 1.1.3 sürümüne güncelleyin ve ayrıştırma öncesi girdi uzunluğu/derinlik sınırı uygulayın.",
                    "analyzer": "npm_sca_advisory",
                    "verified": True,
                })

        if re.search(r"""from\s+["']aedes["']|require\s*\(\s*["']aedes["']\s*\)""", content):
            if not re.search(r"""\.on\s*\(\s*["'](?:error|clientError)["']""", content):
                lines = content.splitlines()
                line_no = next((i for i, l in enumerate(lines, 1) if "aedes" in l), 1)
                findings.append({
                    "rule_id": "SCA-ADV-025",
                    "category": "Ayrıştırıcı & Broker DoS Güvenliği (CVE-2026-63341)",
                    "severity": "YÜKSEK",
                    "cwe": "CWE-400",
                    "cvss": 7.5,
                    "title": "Aedes MQTT Broker Global error/clientError Dinleyicisi Eksik (CVE-2026-63341)",
                    "file": rel_path,
                    "line": line_no,
                    "match": lines[line_no - 1].strip()[:120] if lines else "aedes",
                    "description": (
                        "aedes MQTT broker örneğinde 'error'/'clientError' olay dinleyicisi tespit edilmedi. "
                        "aedes < 1.1.1 sürümlerinde yakalanmayan istisnalar ve kontrolsüz kaynak tüketimi sunucuyu çökertebilir."
                    ),
                    "fix": "aedes >= 1.1.1 sürümüne yükseltin, broker.on('clientError', ...) ile global hata dinleyicisi ve bağlantı kotası ekleyin.",
                    "analyzer": "npm_sca_advisory",
                    "verified": True,
                })

        # 10) MCP Bridge / Yardımcı Proxy Dış Ağ (0.0.0.0) Bağlama Riski (CVE-2026-59726 & Strix aa66dc2)
        if re.search(r"""\b(?:mcp[_-]?bridge|ruflo|ncat|ModelContextProtocol|McpServer)\b""", content, re.I) and re.search(
            r"""(?:0\.0\.0\.0|::(?!1\b)|INADDR_ANY)""", content
        ):
            lines = content.splitlines()
            line_no = next((i for i, l in enumerate(lines, 1) if "0.0.0.0" in l or re.search(r"mcp|ruflo|ncat", l, re.I)), 1)
            findings.append({
                "rule_id": "SCA-ADV-031",
                "category": "AI Ajan & MCP Bridge İzolasyonu (CVE-2026-59726 / Strix aa66dc2)",
                "severity": "KRİTİK",
                "cwe": "CWE-306",
                "cvss": 9.8,
                "title": "MCP Bridge veya Yardımcı Proxy 0.0.0.0 (Dış Ağ) Üzerinden Dinliyor (CVE-2026-59726)",
                "file": rel_path,
                "line": line_no,
                "match": lines[line_no - 1].strip()[:120] if lines else "0.0.0.0 MCP/proxy bind",
                "description": (
                    "MCP köprüsü (ruflo/McpServer) veya ncat yardımcı proxy'si yalnızca 127.0.0.1 yerine 0.0.0.0 "
                    "üzerinde dinleyecek şekilde yapılandırılmış; kimlik doğrulamasız uzaktan kod yürütme (RCE) riski taşır."
                ),
                "fix": "MCP köprülerini ve yardımcı proxy'leri yalnızca loopback (127.0.0.1) adresine bağlayın, dış erişim gerekiyorsa Bearer/mTLS kimlik doğrulaması zorunlu tutun ve ruflo >= 3.16.3 kullanın.",
                "analyzer": "npm_sca_advisory",
                "verified": True,
            })

        # 11) Güvensiz Deep Merge / deepExtend — Object.hasOwn() Eksikliği (CVE-2026-63402)
        if re.search(r"""\bfunction\s+(?:deepExtend|deepMerge|mergeDeep)\b|\b(?:const|let|var)\s+(?:deepExtend|deepMerge|mergeDeep)\s*=""", content) and re.search(
            r"""for\s*\(\s*(?:const|let|var)\s+\w+\s+in\s+""", content
        ):
            if not re.search(r"""Object\.hasOwn\s*\(|hasOwnProperty\.call\s*\(""", content):
                lines = content.splitlines()
                line_no = next((i for i, l in enumerate(lines, 1) if re.search(r"deepExtend|deepMerge|mergeDeep", l)), 1)
                findings.append({
                    "rule_id": "SCA-ADV-032",
                    "category": "Prototype Pollution & Deep Merge Güvenliği (CVE-2026-63402)",
                    "severity": "ORTA",
                    "cwe": "CWE-1321",
                    "cvss": 5.3,
                    "title": "Özyinelemeli deepExtend/deepMerge İçinde Object.hasOwn() Kontrolü Eksik (CVE-2026-63402)",
                    "file": rel_path,
                    "line": line_no,
                    "match": lines[line_no - 1].strip()[:120] if lines else "deepExtend/deepMerge",
                    "description": (
                        "Özyinelemeli nesne birleştirme fonksiyonu for..in döngüsünde Object.hasOwn() kontrolü yapmadan "
                        "kalıtımsal yerleşik özellikleri (inherited built-ins) işliyor (i18next CVE-2026-63402 vektörü)."
                    ),
                    "fix": "Tüm özyinelemeli kopyalama/birleştirme döngülerinde Object.hasOwn(src, key) zorunlu tutun, '__proto__'/'constructor'/'prototype' anahtarlarını reddedin, Object.create(null) kullanın ve i18next >= 26.3.4 sürümüne geçin.",
                    "analyzer": "npm_sca_advisory",
                    "verified": True,
                })

        # 12) Gevşek Auth Token Kontrolü — Boş Nesne ({}) Auth Bypass Riski (CVE-2026-133469)
        if re.search(r"""if\s*\(\s*(?:req\.(?:body|query|headers)\.(?:token|authToken|sessionToken)|(?:login|auth|session)?[Tt]oken)\s*\)""", content):
            if not re.search(r"""typeof\s+[^;=\n]*(?:token|Token)\s*===?\s*["']string["']|z\.string\s*\(|v\.string\s*\(""", content):
                lines = content.splitlines()
                line_no = next(
                    (i for i, l in enumerate(lines, 1) if re.search(r"if\s*\([^)]*[Tt]oken\s*\)", l)),
                    1,
                )
                findings.append({
                    "rule_id": "SCA-ADV-033",
                    "category": "Kimlik Doğrulama Şema Güvenliği (CVE-2026-133469)",
                    "severity": "YÜKSEK",
                    "cwe": "CWE-287",
                    "cvss": 8.6,
                    "title": "Kimlik Doğrulama Token Kontrolünde Katı String Tip Doğrulaması Eksik — Boş Nesne {} Bypass Riski (CVE-2026-133469)",
                    "file": rel_path,
                    "line": line_no,
                    "match": lines[line_no - 1].strip()[:120] if lines else "if (token)",
                    "description": (
                        "Kimlik doğrulama akışında token yalnızca truthy kontrolüyle (if (token)) doğrulanıyor. "
                        "JavaScript'te boş nesne ({}) truthy olduğu için JSON isteklerinde tip zorlamasıyla auth bypass oluşabilir (xo-server CVE-2026-133469)."
                    ),
                    "fix": "Token doğrulamasında her zaman `typeof token === 'string' && token.length >= MIN_LEN` veya Zod/Valibot katı string şeması kullanın.",
                    "analyzer": "npm_sca_advisory",
                    "verified": True,
                })

        # 13) Canlı Önizleme (Edit Preview) Bileşenlerinde Sanitize Edilmemiş DOM XSS (CVE-2026-64670)
        if re.search(r"""\b(?:commentPreview|editPreview|markdownPreview|previewHtml|renderPreview)\b""", content, re.I) and re.search(
            r"""(?:innerHTML\s*=|dangerouslySetInnerHTML|v-html)""", content
        ):
            if not re.search(r"""DOMPurify\.sanitize|vibeSetHTML|\.setHTML\s*\(|sanitizeHtml""", content):
                lines = content.splitlines()
                line_no = next((i for i, l in enumerate(lines, 1) if re.search(r"innerHTML|dangerouslySetInnerHTML|v-html", l)), 1)
                findings.append({
                    "rule_id": "SCA-ADV-034",
                    "category": "Önizleme Bileşeni DOM XSS Güvenliği (CVE-2026-64670)",
                    "severity": "KRİTİK",
                    "cwe": "CWE-79",
                    "cvss": 9.0,
                    "title": "Canlı Düzenleme Önizlemesinde (Edit Preview) Sanitize Edilmemiş HTML Enjeksiyonu (CVE-2026-64670)",
                    "file": rel_path,
                    "line": line_no,
                    "match": lines[line_no - 1].strip()[:120] if lines else "preview innerHTML",
                    "description": (
                        "Yorum veya Markdown düzenleme önizleme bileşeni sterilize edilmeden DOM'a (innerHTML/v-html/dangerouslySetInnerHTML) "
                        "yazılıyor (@waline/client CVE-2026-64670 Stored XSS vektörü)."
                    ),
                    "fix": "Yalnızca kalıcı görünümlerde değil, tüm canlı önizleme (edit preview) bileşenlerinde de çıktıyı DOMPurify.sanitize() veya native element.setHTML() ile temizleyin.",
                    "analyzer": "npm_sca_advisory",
                    "verified": True,
                })

        # 14) tar.extract / tar.x Arşiv Açma Sıkıştırma Oranı & Boyut Sınırı Eksikliği (CVE-2026-140229)
        if re.search(r"""\btar\.(?:x|extract)\s*\(""", content) and not re.search(
            r"""\b(?:maxDecompressionRatio|maxSize|maxBytes|maxEntries|MAX_ARCHIVE|filter\s*:)\b""", content
        ):
            lines = content.splitlines()
            line_no = next((i for i, l in enumerate(lines, 1) if re.search(r"\btar\.(?:x|extract)\s*\(", l)), 1)
            findings.append({
                "rule_id": "SCA-ADV-042",
                "category": "Arşiv & Tar-Bomb DoS Güvenliği (CVE-2026-140229)",
                "severity": "YÜKSEK",
                "cwe": "CWE-409",
                "cvss": 7.5,
                "title": "tar.extract() Çağrısında Sıkıştırma Oranı / Boyut Koruması Eksik (CVE-2026-140229)",
                "file": rel_path,
                "line": line_no,
                "match": lines[line_no - 1].strip()[:120] if lines else "tar.extract()",
                "description": (
                    "tar.extract()/tar.x() çağrısında maxDecompressionRatio veya toplam boyut/girdi sınırı tespit edilmedi; "
                    "tar < 8.0.0 sürümlerinde tar-bomb arşivleri bellek/disk tükenmesine (DoS) yol açabilir."
                ),
                "fix": "tar >= 8.0.0 sürümüne yükseltin ve arşiv açma öncesi maxDecompressionRatio, toplam bayt ile giriş sayısı sınırlarını uygulayın.",
                "analyzer": "npm_sca_advisory",
                "verified": True,
            })

        # 15) glob() Dinamik cwd + ignore Süslü Parantez {} Bypass Riski (CVE-2026-144291)
        if re.search(r"""\bglob(?:Sync)?\s*\([^)]*ignore\s*:""", content, re.S) and re.search(r"""\bcwd\s*:""", content):
            if not re.search(r"""replace\s*\([^)]*[{}]|\bescapeGlob\b|hasMagic""", content):
                lines = content.splitlines()
                line_no = next((i for i, l in enumerate(lines, 1) if re.search(r"\bglob(?:Sync)?\s*\(", l)), 1)
                findings.append({
                    "rule_id": "SCA-ADV-043",
                    "category": "Dosya Yol Filtreleme Güvenliği (CVE-2026-144291)",
                    "severity": "ORTA",
                    "cwe": "CWE-185",
                    "cvss": 5.3,
                    "title": "glob() cwd + ignore Kullanımında Süslü Parantez ({}) Bypass Riski (CVE-2026-144291)",
                    "file": rel_path,
                    "line": line_no,
                    "match": lines[line_no - 1].strip()[:120] if lines else "glob({ cwd, ignore })",
                    "description": (
                        "glob() çağrısında cwd ve ignore seçenekleri birlikte kullanılıyor. glob < 14.0.6 sürümlerinde "
                        "çalışma dizini yolunda {} karakterleri varsa ignore kuralları sessizce atlatılabilir."
                    ),
                    "fix": "glob >= 14.0.6 (ve minimatch >= 11.0.10) sürümüne güncelleyin; dinamik cwd yollarında glob özel karakterlerini ({}) doğrulayın/kaçırın.",
                    "analyzer": "npm_sca_advisory",
                    "verified": True,
                })

        # 15b) glob includeChildMatches:false + dinamik ignore kaçışsız dizin adı riski (CVE-2026-162270)
        if re.search(r"""\bincludeChildMatches\s*:\s*false\b""", content) and re.search(
            r"""\bignore\s*:\s*(?:\[?\s*`[^`]*\$\{|\[?\s*[A-Za-z_$][A-Za-z0-9_$.]*\s*(?:\+|,|\]))""",
            content,
        ):
            if not re.search(r"""\b(?:escape|globEscape|escapeGlob|minimatch\.escape)\s*\(""", content):
                line_no = next((i for i, l in enumerate(lines, 1) if "includeChildMatches" in l), 1)
                findings.append({
                    "rule_id": "SCA-ADV-055",
                    "category": "Dosya Yol Filtreleme Güvenliği (CVE-2026-162270)",
                    "severity": "ORTA",
                    "cwe": "CWE-707",
                    "cvss": 5.3,
                    "title": "glob includeChildMatches:false Dinamik ignore Deseninde Kaçış Eksikliği (CVE-2026-162270)",
                    "file": rel_path,
                    "line": line_no,
                    "match": lines[line_no - 1].strip()[:120] if lines else "includeChildMatches: false",
                    "description": (
                        "includeChildMatches: false ile dinamik dizin adı ignore desenine kaçışsız ekleniyor. "
                        "glob <= 15.0.4 sürümlerinde özel karakter içeren dizin adları alt dizin sızıntısına ve kardeş dizin bastırmasına yol açabilir."
                    ),
                    "fix": "glob >= 15.0.14 sürümüne yükseltin ve dinamik dizin adlarını ignore desenine eklemeden önce minimatch.escape() / glob escape ile kaçırın.",
                    "analyzer": "npm_sca_advisory",
                    "verified": True,
                })

    # 16) vue-i18n v-html="$t(...)" / sanitizeTranslatedHtml / escapeParameter: false Kontrolü (CVE-2026-144408 / CVE-2026-144406)
    if low_path.endswith((".vue", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")):
        # 17) deep/filter/sort sorgularında prototype pollution koruması eksikliği (GHSA-3422-566c-6jgv)
        if re.search(r"""\b(?:deep|filter|sort)\b""", content) and re.search(
            r"""(?:qs\.parse|querystring\.parse|Object\.assign|\.merge\s*\(|\.deepMerge\s*\(|\[\s*["']__proto__["']\s*\])""", content
        ) and not re.search(r"""__proto__|prototype|constructor|Object\.create\s*\(\s*null\s*\)|Object\.hasOwn""", content):
            lines = content.splitlines()
            line_no = next((i for i, l in enumerate(lines, 1) if re.search(r"deep|filter|sort|qs\.parse|\.merge", l, re.I)), 1)
            findings.append({
                "rule_id": "SCA-ADV-049",
                "category": "Sorgu Çözümleme & Prototype Pollution (GHSA-3422-566c-6jgv)",
                "severity": "YÜKSEK",
                "cwe": "CWE-1321",
                "cvss": 7.5,
                "title": "deep/filter/sort Sorgu Çözümlemede Prototype Pollution Anahtar Koruması Eksik (GHSA-3422-566c-6jgv)",
                "file": rel_path,
                "line": line_no,
                "match": lines[line_no - 1].strip()[:120] if lines else "deep query merge",
                "description": (
                    "deep/filter/sort parametreleri nesneye dönüştürülürken __proto__, prototype ve constructor "
                    "anahtarları reddedilmiyor; kimlik doğrulamasız kalıcı prototype pollution DoS riski oluşur."
                ),
                "fix": "Sorgu parametrelerini Object.create(null) haritalarına alın, tüm recursive merge işlemlerinde Object.hasOwn() ve yasak anahtar kontrolü uygulayın ve @wbce-d9/api >= 12.9.2 kullanın.",
                "analyzer": "npm_sca_advisory",
                "verified": True,
            })

        # 18) Şablon adı ile dinamik dosya yolu/render (GHSA-mf59-3w52-vvfv Template Path Traversal)
        if re.search(r"""(?:nodemailer|handlebars|ejs|template)""", content, re.I) and re.search(
            r"""(?:path\.join|path\.resolve|renderFile|renderTemplate|compileTemplate)\s*\([^;\n]*(?:templateName|template|name|req\.)""", content, re.I
        ) and not re.search(r"""path\.basename|ALLOWED_TEMPLATES|TEMPLATE_ALLOWLIST|startsWith\s*\(\s*path\.resolve""", content):
            lines = content.splitlines()
            line_no = next((i for i, l in enumerate(lines, 1) if re.search(r"path\.join|renderFile|renderTemplate", l)), 1)
            findings.append({
                "rule_id": "SCA-ADV-050",
                "category": "Şablon & Path Traversal Güvenliği (GHSA-mf59-3w52-vvfv)",
                "severity": "ORTA",
                "cwe": "CWE-22",
                "cvss": 5.3,
                "title": "Şablon Adı Dinamik Dosya Yolunda Kullanılıyor — Template Path Traversal Riski (GHSA-mf59-3w52-vvfv)",
                "file": rel_path,
                "line": line_no,
                "match": lines[line_no - 1].strip()[:120] if lines else "template path",
                "description": (
                    "Şablon adı path.basename() veya allowlist/kök dizin doğrulaması olmadan dosya yoluna ekleniyor; "
                    "saldırgan template dizini dışındaki dosyaları render ettirebilir."
                ),
                "fix": "Şablonları dinamik yol yerine sabit enum/allowlist anahtarlarıyla seçin; zorunlu dinamik kullanımda path.basename() ve çözümlenen yolun şablon kökü içinde kaldığını doğrulayın.",
                "analyzer": "npm_sca_advisory",
                "verified": True,
            })

    # 16) vue-i18n v-html="$t(...)" / sanitizeTranslatedHtml / escapeParameter: false Kontrolü (CVE-2026-144408 / CVE-2026-144406)
    if low_path.endswith((".vue", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")):
        if re.search(r"""v-html\s*=\s*["'][^"']*(?:\$t|t)\s*\(|\bsanitizeTranslatedHtml\b|\bescapeParameter\s*:\s*false\b""", content):
            if not re.search(r"""DOMPurify\.sanitize|vibeSetHTML|\.setHTML\s*\(""", content):
                lines = content.splitlines()
                line_no = next(
                    (i for i, l in enumerate(lines, 1) if re.search(r"""v-html|\bsanitizeTranslatedHtml\b|escapeParameter""", l)),
                    1,
                )
                findings.append({
                    "rule_id": "SCA-ADV-041",
                    "category": "Vue i18n & SSR XSS Güvenliği (CVE-2026-144408 / CVE-2026-144406)",
                    "severity": "YÜKSEK",
                    "cwe": "CWE-79",
                    "cvss": 7.5,
                    "title": "vue-i18n Güvensiz HTML/Çeviri Render veya escapeParameter Devre Dışı (CVE-2026-144408 / CVE-2026-144406)",
                    "file": rel_path,
                    "line": line_no,
                    "match": lines[line_no - 1].strip()[:120] if lines else "vue-i18n v-html",
                    "description": (
                        "Vue i18n çeviri çıktısı doğrudan v-html ile DOM'a basılıyor, sanitizeTranslatedHtml'e tek başına güveniliyor "
                        "veya escapeParameter: false ayarlanmış. Kapatılmamış attribute değerleri XSS (CVE-2026-144408) ve SSR parse bozulmasına (CVE-2026-144406) yol açar."
                    ),
                    "fix": "Çeviri metinlerini v-html yerine düz metin ({{ $t(...) }}) veya <i18n-t> bileşeniyle render edin; HTML zorunluysa DOMPurify >= 3.5.0 ile sterilize edin ve escapeParameter: true tutun.",
                    "analyzer": "npm_sca_advisory",
                    "verified": True,
                })

    # 9) Agent Skill YAML Frontmatter Doğrulaması (SnailSploit/Claude-Red PR #67)
    if base_name == "skill.md":
        fm_finding = validate_skill_frontmatter(rel_path, content)
        if fm_finding:
            findings.append(fm_finding)

    return findings


def validate_skill_frontmatter(rel_path, content):
    """SKILL.md dosyalarında ajan yükleyicileri için zorunlu YAML frontmatter (name, description) varlığını doğrular."""
    text = (content or "").lstrip("\ufeff")
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        return {
            "rule_id": "SKILL-FM-001",
            "category": "AI Ajan Skill Bütünlüğü (Claude-Red PR #67)",
            "severity": "DÜŞÜK",
            "cwe": "CWE-1059",
            "cvss": 3.1,
            "title": "SKILL.md Dosyasında YAML Frontmatter Eksik (Claude-Red PR #67)",
            "file": rel_path,
            "line": 1,
            "match": text.splitlines()[0][:120] if text.splitlines() else "(boş dosya)",
            "description": (
                "SKILL.md dosyası geçerli bir YAML frontmatter bloğu (--- ... ---) ile başlamıyor. "
                "Eksik frontmatter üst verileri otonom ajan skill yükleyicilerinin dosyayı atlamasına neden olur."
            ),
            "fix": "Dosyanın başına zorunlu 'name' ve 'description' alanlarını içeren geçerli bir YAML frontmatter bloğu ekleyin.",
            "analyzer": "skill_integrity",
            "verified": True,
        }
    end_idx = text.find("\n---", 3)
    if end_idx == -1:
        return {
            "rule_id": "SKILL-FM-001",
            "category": "AI Ajan Skill Bütünlüğü (Claude-Red PR #67)",
            "severity": "DÜŞÜK",
            "cwe": "CWE-1059",
            "cvss": 3.1,
            "title": "SKILL.md YAML Frontmatter Bloğu Kapatılmamış (Claude-Red PR #67)",
            "file": rel_path,
            "line": 1,
            "match": "---",
            "description": "SKILL.md başındaki YAML frontmatter bloğunun kapanış '---' ayırıcısı eksik.",
            "fix": "YAML frontmatter bloğunu '---' satırıyla kapatın ve 'name' ile 'description' alanlarını ekleyin.",
            "analyzer": "skill_integrity",
            "verified": True,
        }
    header = text[3:end_idx]
    missing = [k for k in ("name", "description") if not re.search(rf"(?m)^\s*{k}\s*:\s*\S+", header)]
    if missing:
        return {
            "rule_id": "SKILL-FM-001",
            "category": "AI Ajan Skill Bütünlüğü (Claude-Red PR #67)",
            "severity": "DÜŞÜK",
            "cwe": "CWE-1059",
            "cvss": 3.1,
            "title": f"SKILL.md YAML Frontmatter Zorunlu Alan Eksik ({', '.join(missing)})",
            "file": rel_path,
            "line": 1,
            "match": f"missing: {', '.join(missing)}",
            "description": f"SKILL.md frontmatter bloğunda şu zorunlu alan(lar) eksik: {', '.join(missing)}.",
            "fix": f"YAML frontmatter içine eksik {', '.join(missing)} alan(lar)ını ekleyin.",
            "analyzer": "skill_integrity",
            "verified": True,
        }
    return None
