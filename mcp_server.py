#!/usr/bin/env python3
"""
mcp_server.py — Web Security Scanner Yerel Defansif MCP Sunucusu (JSON-RPC 2.0 / stdio).

Claude Code, OpenClaw, Cursor ve PhpStorm/VS Code MCP istemcilerinin yerel kaynak kod
denetimi (SAST), bağımlılık CVE taraması, pasif HAR analizi, tarama geçmişi / regresyon
sorgulama ve VibeCoding Security Rules arama araçlarını doğrudan çağırmasını sağlar.

Sıfır dış bağımlılık (yalnızca Python 3 standart kütüphanesi).
Yalnızca yerel, salt-okunur ve defansif analiz araçları sunar.
"""

import json
import os
import sys

import auto_remediation
import har_analyzer
import iac_cicd_auditor
import policy_checkpoint
import reachability_engine
import report_exporter
import sast_engine
import scan_history

SERVER_INFO = {"name": "web-security-scanner", "version": "2.2.0"}
PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "wss_sast_scan",
        "description": "Yerel bir proje dizininde SAST + Python AST + JS Taint + IaC/AI/Framework statik güvenlik taraması çalıştırır.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Taranacak yerel dizin yolu"},
                "profile": {"type": "string", "enum": ["quick", "standard", "deep"], "default": "standard"},
                "scope_mode": {"type": "string", "enum": ["full", "git_diff"], "default": "full"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "wss_cve_check",
        "description": "Yerel proje bağımlılıklarını (npm, pip, Go, Cargo, Composer, Maven, NuGet, Gem) OSV CVE veritabanına göre denetler.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Proje kök dizini"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "wss_analyze_har",
        "description": "Tarayıcı veya proxy'den dışa aktarılan .har dosyasını ağa istek atmadan pasif olarak denetler.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "har_path": {"type": "string", "description": "Yerel .har dosya yolu"},
            },
            "required": ["har_path"],
        },
    },
    {
        "name": "wss_scan_history",
        "description": "SQLite tarama geçmişini listeler veya iki tarama arasındaki yeni/kapanan/regresyon bulgularını getirir.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Opsiyonel hedef filtresi"},
                "diff_scan_id": {"type": "string", "description": "Fark/regresyon alınacak scan_id"},
                "limit": {"type": "integer", "default": 20},
            },
        },
    },
    {
        "name": "wss_triage_and_report",
        "description": "Verilen bulguları 7-Soru Triage Kapısından geçirir, risk zincirlerini çıkarır ve VRT veya Yönetici Markdown raporu üretir.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "findings": {"type": "array", "items": {"type": "object"}},
                "format": {"type": "string", "enum": ["vrt", "executive"], "default": "vrt"},
            },
            "required": ["target", "findings"],
        },
    },
    {
        "name": "wss_rules_lookup",
        "description": "VibeCoding Security Rules ana dosyası ve references/*.md modüler kılavuzları içinde konu/anahtar kelime arar.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Aranacak kural, CWE veya konu (örn. nextjs, rag, saml, cors)"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "wss_reachability",
        "description": "SAST bulgularını kaynak koddaki HTTP rotalarıyla (Flask/FastAPI/Django/Express/Next.js/Laravel/Spring) korele eder.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Taranacak yerel proje dizini"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "wss_iac_audit",
        "description": "Dockerfile, docker-compose, Kubernetes YAML ve GitHub Actions / GitLab CI dosyalarını denetler.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Taranacak yerel proje dizini"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "wss_verify_remediation",
        "description": "Belirli bir SAST bulgusu için deterministik yama üretir, sözdizimi/SAST kapanışını doğrular ve SARIF fixes nesnesi döner.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "finding": {"type": "object"},
                "source_code": {"type": "string"},
                "file_path": {"type": "string"},
            },
            "required": ["finding", "source_code", "file_path"],
        },
    },
    {
        "name": "wss_policy_evaluate",
        "description": "wss-policy.toml eşikleri ve wss-baseline.json istisnalarına göre bulgular için CI/CD kapı kararını hesaplar.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "findings": {"type": "array", "items": {"type": "object"}},
                "policy_toml": {"type": "string"},
                "baseline": {"type": "object"},
                "kev_ids": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["findings"],
        },
    },
]


def _rules_root():
    override = os.environ.get("WSS_RULES_ROOT", "").strip()
    if override:
        return os.path.normpath(override)
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.normpath(os.path.join(here, "..", "vibecoding-security-rules"))


def _check_workspace_path(raw_path, expect_dir=True):
    target_path = os.path.abspath(str(raw_path or ""))
    ws_root = os.environ.get("WSS_WORKSPACE_ROOT", "").strip()
    if ws_root and os.environ.get("WSS_ALLOW_ANY_PATH", "").strip() != "1":
        root_real = os.path.realpath(ws_root)
        target_real = os.path.realpath(target_path)
        if os.path.commonpath([root_real, target_real]) != root_real:
            raise ValueError(f"Erişim reddedildi: yol WSS_WORKSPACE_ROOT ({ws_root}) dışında.")
    if expect_dir and not os.path.isdir(target_path):
        raise ValueError(f"Dizin bulunamadı: {target_path}")
    if not expect_dir and not os.path.isfile(target_path):
        raise ValueError(f"Dosya bulunamadı: {target_path}")
    return target_path


def _lookup_rules(query):
    root = _rules_root()
    q = (query or "").strip().lower()
    hits = []
    if not q or not os.path.isdir(root):
        return {"query": query, "matches": []}
    candidates = [os.path.join(root, "SKILL.md")]
    ref_dir = os.path.join(root, "references")
    if os.path.isdir(ref_dir):
        for fn in sorted(os.listdir(ref_dir)):
            if fn.endswith(".md"):
                candidates.append(os.path.join(ref_dir, fn))
    for fp in candidates:
        if not os.path.isfile(fp):
            continue
        with open(fp, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                if q in line.lower():
                    hits.append({
                        "file": os.path.relpath(fp, root),
                        "line": lineno,
                        "excerpt": line.strip()[:220],
                    })
                    if len(hits) >= 40:
                        return {"query": query, "matches": hits}
    return {"query": query, "matches": hits}


def dispatch_tool(name, args):
    args = args or {}
    if name == "wss_sast_scan":
        target_path = _check_workspace_path(args.get("path"), expect_dir=True)
        res = sast_engine.sast_scan_directory(
            target_path,
            profile=args.get("profile", "standard"),
            scope_mode=args.get("scope_mode", "full"),
        )
        return {
            "summary": res.get("summary", {}),
            "findings_count": len(res.get("findings", [])),
            "findings": res.get("findings", [])[:100],
        }
    if name == "wss_cve_check":
        target_path = _check_workspace_path(args.get("path"), expect_dir=True)
        return sast_engine.check_dependencies_osv(target_path)
    if name == "wss_analyze_har":
        har_path = _check_workspace_path(args.get("har_path"), expect_dir=False)
        return har_analyzer.analyze_har_file(har_path)
    if name == "wss_scan_history":
        if args.get("diff_scan_id"):
            return scan_history.diff_scans(args["diff_scan_id"]) or {"error": "scan_id bulunamadı"}
        return {"scans": scan_history.list_scans(target=args.get("target"), limit=int(args.get("limit", 20)))}
    if name == "wss_triage_and_report":
        fmt = args.get("format", "vrt")
        target = args.get("target", "target")
        findings = args.get("findings") or []
        md = (report_exporter.export_executive_markdown(target, findings)
              if fmt == "executive"
              else report_exporter.export_vrt_markdown(target, findings))
        return {"format": fmt, "markdown": md}
    if name == "wss_rules_lookup":
        return _lookup_rules(args.get("query", ""))
    if name == "wss_reachability":
        target_path = _check_workspace_path(args.get("path"), expect_dir=True)
        sres = sast_engine.sast_scan_directory(target_path)
        return reachability_engine.correlate_reachability(target_path, sres.get("findings") or [])
    if name == "wss_iac_audit":
        target_path = _check_workspace_path(args.get("path"), expect_dir=True)
        return iac_cicd_auditor.audit_iac_directory(target_path)
    if name == "wss_verify_remediation":
        return auto_remediation.generate_and_verify_patch(
            args.get("finding") or {},
            args.get("source_code") or "",
            file_path=args.get("file_path") or "app.py",
        )
    if name == "wss_policy_evaluate":
        return policy_checkpoint.evaluate_policy(
            args.get("findings") or [],
            policy_toml_str=args.get("policy_toml"),
            baseline_data=args.get("baseline"),
            kev_ids=args.get("kev_ids"),
        )
    raise ValueError(f"Bilinmeyen araç: {name}")


def handle_request(req):
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            payload = dispatch_tool(params.get("name"), params.get("arguments"))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2, default=str)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main():
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
        else:
            resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
