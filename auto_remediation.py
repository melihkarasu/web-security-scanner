#!/usr/bin/env python3
"""
auto_remediation.py — Dogrulanmis Otomatik Yama Uretimi ve Kapanis Kaniti Dongusu.

Bulgu + kaynak kod uzerinden minimum kapsamli bir unified diff uretir; ardindan:
  1) Strix patch-review güvenlik kapısı (sır sızıntısı ve tehlikeli sink regresyonu yok),
  2) Bellek ici uygulama + dil sözdizimi / Python AST dogrulamasi,
  3) Gecici izole dizinde SAST yeniden taramasi ile ayni kuralin kapandigini kanitlama
adimlarindan gecirir. Yalnizca dogrulanmis yamalar SARIF 2.1.0 'fixes' alaniyla doner.
"""

import ast
import difflib
import json
import os
import re
import tempfile

import sast_engine
from strix_engine import validate_remediation_patch


def _deterministic_patch_line(line_text, rule_id):
    """Sik gorulen ve deterministik olarak guvenle duzeltilebilen kalıplari onarir."""
    if re.search(r"verify\s*=\s*False\b", line_text):
        return re.sub(r"verify\s*=\s*False\b", "verify=True", line_text), "requests TLS doğrulaması açıldı (verify=True)"
    if re.search(r"\byaml\.load\s*\(", line_text) and "SafeLoader" not in line_text:
        return re.sub(r"\byaml\.load\s*\(", "yaml.safe_load(", line_text), "yaml.load yerine yaml.safe_load kullanıldı"
    if re.search(r"rejectUnauthorized\s*:\s*false\b", line_text):
        return re.sub(r"rejectUnauthorized\s*:\s*false\b", "rejectUnauthorized: true", line_text), "TLS sertifika doğrulaması açıldı"
    if re.search(r"enable-global-virtual-store\s*=\s*true\b", line_text, re.I):
        return re.sub(r"enable-global-virtual-store\s*=\s*true\b", "enable-global-virtual-store=false", line_text, flags=re.I), "pnpm küresel sanal depo kapatıldı (CVE-2026-145650)"
    if re.search(r"(?i)^FROM\s+node:26\.(?:[0-9]|1[0-4])(?:\.\d+)?", line_text):
        return re.sub(r"(?i)(^FROM\s+node:)26\.(?:[0-9]|1[0-4])(?:\.\d+)?", r"\g<1>26.15.0", line_text), "Node.js imajı 26.15.0'a yükseltildi"
    oauth2_proxy_re = r"(?i)(oauth2[-_]proxy(?:[-_/][^\s:\"']*)?(?:\s+|[:=@])\s*v?)7\.(?:5\.[1-9]\d*|[6-9]\.\d+|1[0-4]\.\d+|15\.[0-4])(?![0-9.])"
    if re.search(oauth2_proxy_re, line_text):
        return re.sub(oauth2_proxy_re, r"\g<1>7.15.5", line_text), "OAuth2 Proxy sürümü yamalı 7.15.5 sürümüne yükseltildi (CVE-2026-162896)"
    ws_pkg_m = re.search(r'("ws"\s*:\s*")([\^~>=<]*)(\d+)\.(\d+)\.(\d+)(")', line_text)
    if ws_pkg_m:
        maj, minor, patch = int(ws_pkg_m.group(3)), int(ws_pkg_m.group(4)), int(ws_pkg_m.group(5))
        ws_targets = {5: (5, 2, 10), 6: (6, 2, 9), 7: (7, 5, 16), 8: (8, 23, 4)}
        if maj in ws_targets and (maj, minor, patch) < ws_targets[maj]:
            tgt = ".".join(map(str, ws_targets[maj]))
            return re.sub(r'("ws"\s*:\s*"[\^~>=<]*)\d+\.\d+\.\d+(")', rf"\g<1>{tgt}\g<2>", line_text), f"ws sürümü {tgt} olarak yükseltildi (CVE-2026-162250..53)"
    mm_m = re.search(r'("minimatch"\s*:\s*"[\^~>=<]*)(11\.0\.(?:[0-9]|1[0-9]|2[0-2]))(")', line_text)
    if mm_m:
        return re.sub(r'("minimatch"\s*:\s*"[\^~>=<]*)11\.0\.(?:[0-9]|1[0-9]|2[0-2])(")', r"\g<1>11.0.23\g<2>", line_text), "minimatch sürümü 11.0.23 olarak yükseltildi (CVE-2026-162208..09)"
    ngm_m = re.search(r'("@isaacs/nonrecursive-glob-match"\s*:\s*"[\^~>=<]*)(1\.(?:0\.[1-9]\d*|1\.(?:[0-9]|10)))(")', line_text)
    if ngm_m:
        return re.sub(r'("@isaacs/nonrecursive-glob-match"\s*:\s*"[\^~>=<]*)1\.(?:0\.[1-9]\d*|1\.(?:[0-9]|10))(")', r"\g<1>1.1.11\g<2>", line_text), "@isaacs/nonrecursive-glob-match sürümü 1.1.11 olarak yükseltildi (CVE-2026-162208)"
    glob_m = re.search(r'("glob"\s*:\s*"[\^~>=<]*)(\d+)\.(\d+)\.(\d+)(")', line_text)
    if glob_m:
        gt = (int(glob_m.group(2)), int(glob_m.group(3)), int(glob_m.group(4)))
        if (9, 2, 0) <= gt < (15, 0, 14):
            return re.sub(r'("glob"\s*:\s*"[\^~>=<]*)\d+\.\d+\.\d+(")', r"\g<1>15.0.14\g<2>", line_text), "glob sürümü 15.0.14 olarak yükseltildi (CVE-2026-162268/70)"
    if rule_id == "WS-SEC-002" or re.search(r"new\s+(?:ws\.)?WebSocket(?:\.Server|Server)\s*\(\s*\{", line_text):
        if "maxPayload" not in line_text and "perMessageDeflate" not in line_text:
            patched = re.sub(
                r"(new\s+(?:ws\.)?WebSocket(?:\.Server|Server)\s*\(\s*\{)",
                r"\g<1> maxPayload: 1048576, perMessageDeflate: false,",
                line_text,
                count=1,
            )
            if patched != line_text:
                return patched, "WebSocketServer maxPayload ve perMessageDeflate: false sınırları eklendi (CVE-2026-162250..53)"
    if "shell=True" in line_text:
        return line_text.replace("shell=True", "shell=False"), "subprocess shell=False yapıldı"
    return None, None


def _apply_single_line_replacement(lines, lineno, new_line):
    out = list(lines)
    out[lineno - 1] = new_line
    return out


def _syntax_ok(rel_path, content):
    low = (rel_path or "").lower()
    if low.endswith(".py"):
        try:
            ast.parse(content)
            return True, ""
        except SyntaxError as e:
            return False, f"Python sözdizimi hatası: {e}"
    if low.endswith(".json"):
        try:
            json.loads(content)
            return True, ""
        except ValueError as e:
            return False, f"JSON sözdizimi hatası: {e}"
    return True, ""


def generate_and_verify_patch(finding, source_code, file_path="app.py", llm_connector=None):
    """Belirli bir bulgu icin yama uretir, guvenlik/sozdizimi/SAST kapanis testlerinden gecirir."""
    finding = dict(finding or {})
    rule_id = str(finding.get("rule_id") or "").strip()
    lines = (source_code or "").splitlines()
    if not lines:
        return {"verified": False, "verified_closed": False, "syntax_ok": False,
                "patch_diff": "", "issues": ["Boş kaynak kod."], "sarif_fix": None}

    lineno = int(finding.get("line") or 1)
    lineno = max(1, min(len(lines), lineno))
    orig_line = lines[lineno - 1]
    patched_line, desc = _deterministic_patch_line(orig_line, rule_id)
    new_lines = None

    if patched_line is not None and patched_line != orig_line:
        new_lines = _apply_single_line_replacement(lines, lineno, patched_line)
    elif llm_connector is not None:
        prompt = (
            f"Fix finding {rule_id} ({finding.get('title', '')}) on line {lineno} of `{file_path}`.\n"
            f"Original line:\n{orig_line}\n"
            'Return ONLY valid JSON: {"replacement_line": "<fixed single line>", "description": "<short reason>"}'
        )
        res = llm_connector.chat_json(prompt, want="object") if hasattr(llm_connector, "chat_json") else {}
        data = res.get("data") if isinstance(res, dict) else None
        if isinstance(data, dict) and isinstance(data.get("replacement_line"), str):
            cand = data["replacement_line"].splitlines()[0]
            desc = str(data.get("description") or "LLM yama önerisi")[:160]
            patched_line = cand
            new_lines = _apply_single_line_replacement(lines, lineno, cand)

    if new_lines is None:
        return {
            "verified": False, "verified_closed": False, "syntax_ok": False,
            "patch_diff": "", "issues": ["Bu bulgu türü için deterministik veya LLM yaması üretilemedi."],
            "sarif_fix": None,
        }

    patch_diff = "\n".join(difflib.unified_diff(
        lines, new_lines, fromfile=f"a/{os.path.basename(file_path)}", tofile=f"b/{os.path.basename(file_path)}", lineterm=""
    ))

    review = validate_remediation_patch(finding, patch_diff)
    if not review["valid"]:
        return {
            "verified": False, "verified_closed": False, "syntax_ok": False,
            "patch_diff": patch_diff, "issues": review["issues"], "sarif_fix": None,
        }

    patched_content = "\n".join(new_lines) + ("\n" if (source_code or "").endswith("\n") else "")
    syn_ok, syn_err = _syntax_ok(file_path, patched_content)
    if not syn_ok:
        return {
            "verified": False, "verified_closed": False, "syntax_ok": False,
            "patch_diff": patch_diff, "issues": [syn_err], "sarif_fix": None,
        }

    # Gecici izole dizinde SAST yeniden taramasi: ayni rule_id ayni satirda kapanmis olmali
    verified_closed = True
    with tempfile.TemporaryDirectory() as tmp:
        safe_name = os.path.basename(file_path) or "patched.py"
        with open(os.path.join(tmp, safe_name), "w", encoding="utf-8") as fh:
            fh.write(patched_content)
        rescan = sast_engine.sast_scan_directory(tmp)
        remaining = [
            f for f in (rescan.get("findings") or [])
            if f.get("rule_id") == rule_id and int(f.get("line") or 0) == lineno
        ]
        if remaining:
            verified_closed = False

    if not verified_closed:
        return {
            "verified": False, "verified_closed": False, "syntax_ok": True,
            "patch_diff": patch_diff,
            "issues": [f"Yama sonrası {rule_id} bulgusu yeniden taramada hâlâ tetikleniyor."],
            "sarif_fix": None,
        }

    sarif_fix = {
        "description": {"text": desc or f"Remediate {rule_id}"},
        "artifactChanges": [{
            "artifactLocation": {"uri": file_path},
            "replacements": [{
                "deletedRegion": {
                    "startLine": lineno,
                    "startColumn": 1,
                    "endLine": lineno,
                    "endColumn": len(orig_line) + 1,
                },
                "insertedContent": {"text": patched_line},
            }],
        }],
    }
    return {
        "verified": True,
        "verified_closed": True,
        "syntax_ok": True,
        "description": desc,
        "patched_line": lineno,
        "replacement_text": patched_line,
        "patch_diff": patch_diff,
        "issues": [],
        "sarif_fix": sarif_fix,
    }
