#!/usr/bin/env python3
"""
Web Security Scanner — Strix Entegrasyon Motoru (%100 Tam Parite)
=================================================================
Strix (açık kaynak otonom AI pentest aracı, https://github.com/usestrix/strix)
CLI'sını gerçek bir subprocess olarak yönetir ve üretilen tüm artefaktları okur:

- Kurulum/uygunluk tespiti (binary, docker sandbox imajı, sürüm, özellikler)
- Tarama başlatma: tüm CLI bayrakları (--target, --target-list, --resume,
  --scan-mode, --scope-mode, --diff-base, --fail-on, --max-turns, --max-budget,
  --instruction-file, --workspace-file, --config, --mcp-config, --mcp-server,
  --mcp-exclude) ve tüm ortam değişkenleri (POSTMAN_API_KEY, PERPLEXITY_API_KEY,
  EXA_API_KEY, STRIX_REASONING_EFFORT, STRIX_DEDUPE_MODEL, STRIX_SANDBOX_* vb.)
- Canlı durum & Tam Artefakt Okuyucu:
  * run.json (durum, hedefler, LLM kullanım/maliyet istatistikleri)
  * vulnerabilities.json (tüm 25+ Strix bulgu alanı: CVSS breakdown, PoC,
    fix_pr_body, fix_verification, assumptions, counterevidence, code_locations,
    http_exchange_ids, dependency_metadata, agent_id/name)
  * .state/agents.json + .state/agents.db (alt-ajan ağacı, durumları, hataları ve olay sayısı)
  * coverage.json (agent_reported kapsam defteri + machine_observed + boşluklar/gaps)
  * penetration_test_report.md (Strix yerel yönetici raporu)
  * findings.sarif (OASIS SARIF 2.1.0 çıktısı)
  * vulnerabilities.csv (CSV dışa aktarma)
- İptal + CLI güncelleme (--update) + geçmiş tarama inceleme.
"""

import json
import hashlib
import os
import redaction
import re
import shutil
import signal
import sqlite3
import subprocess
import threading
import time
import uuid

STRIX_MIN_VERSION = "1.0.0"

SEVERITY_MAP = {
    "critical": "KRİTİK",
    "high": "YÜKSEK",
    "medium": "ORTA",
    "low": "DÜŞÜK",
    "info": "BİLGİ",
}

SCAN_MODES = ("quick", "standard", "deep")

# Strix 4719329 Uyarlaması: Bundled Caido Proxy HTTPQL Katı Gramer Kuralları
CAIDO_HTTPQL_GRAMMAR_PROMPT = (
    "CAIDO HTTPQL GRAMMAR RULES (Strict):\n"
    "- A clause is namespace.field.operator:value with NO whitespace inside the clause.\n"
    "- Combine clauses with AND / OR (case-insensitive) and parentheses. There is NO NOT, &&, or ||; "
    "negate with ne, ncont, nlike, nregex.\n"
    "- Valid fields ONLY:\n"
    "  * req: method, host, path, query, ext, raw (string); port, len (integer); created_at (date); tls (boolean).\n"
    "  * resp: code, len, roundtrip (integer); raw (string).\n"
    "  * row.id (integer).\n"
    "  * No other field exists (req.url, resp.status, req.header, req.body are INVALID; match headers/body via req.raw / resp.raw).\n"
    "- Operators & values:\n"
    "  * Integer (port, len, code, roundtrip, row.id): eq, ne, gt, gte, lt, lte with a BARE number (e.g., resp.code.eq:200, NEVER resp.code.eq:\"200\").\n"
    "  * String (method, host, path, query, ext, raw): eq, ne, cont, ncont, like, nlike, regex, nregex with a DOUBLE-QUOTED string (e.g., req.method.eq:\"POST\", NEVER unquoted or single-quoted).\n"
    "  * Boolean (req.tls): eq, ne with bare true or false.\n"
    "FINDING-FIRST & PATCH-REVIEW WORKFLOW (Strix b1dfe05 / cce6892 / a1ccf77):\n"
    "- Record and finalize every confirmed vulnerability finding first before generating any remediation diff.\n"
    "- Delegate remediation by concrete task context (file, CWE, reproduction proof) rather than hardcoded agent roles.\n"
    "- Validate every generated remediation patch (no secret leakage, no dangerous sink regressions) before attaching it to the recorded finding.\n"
    "AUXILIARY PROXY & MCP BRIDGE ISOLATION (Strix aa66dc2 / CVE-2026-59726):\n"
    "- Keep any ncat fallback proxy, local helper listener, or MCP bridge strictly loopback-only (127.0.0.1 / ::1); NEVER bind to 0.0.0.0 or expose unauthenticated SSE/JSON-RPC ports.\n"
    "RESUME MOUNT GUARD & READ-ONLY RUN RECORDS (Strix 0477eb6 / #1888):\n"
    "- Revalidate restored repository paths, working directories, and mounts from run.json before resuming a scan; reject forbidden system trees (/etc, /proc, /sys, /dev, /run, /var/run, /root, /boot) and mount strix_runs/ records strictly read-only (ro).\n"
)

_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}

FORBIDDEN_RESUME_MOUNT_TREES = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/run",
    "/root",
    "/boot",
)
_WINDOWS_FORBIDDEN_TREES = ("c:\\windows\\system32",)


def _is_under_tree(raw_path: str, real_path: str, tree: str) -> bool:
    raw_norm = str(raw_path or "").replace("\\", "/").rstrip("/")
    tree_norm = str(tree or "").replace("\\", "/").rstrip("/")
    if raw_norm == tree_norm or raw_norm.startswith(tree_norm + "/"):
        return True
    real_norm = str(real_path or "").replace("\\", "/").rstrip("/")
    if real_norm == tree_norm or real_norm.startswith(tree_norm + "/"):
        return True
    return False


def _is_forbidden_mount_path(path_str: str) -> bool:
    raw = str(path_str or "").strip()
    if not raw:
        return False
    low_raw = raw.lower()
    real_low = os.path.realpath(raw).lower()
    for tree in FORBIDDEN_RESUME_MOUNT_TREES:
        if _is_under_tree(low_raw, real_low, tree):
            return True
    for wtree in _WINDOWS_FORBIDDEN_TREES:
        if real_low == wtree or real_low.startswith(wtree + "\\"):
            return True
    return False


def _is_inside_strix_runs(path_str: str) -> bool:
    norm = os.path.realpath(str(path_str or "")).replace("\\", "/").lower()
    raw_norm = str(path_str or "").replace("\\", "/").lower()
    return ("/strix_runs/" in norm or norm.endswith("/strix_runs")
            or "/strix_runs/" in raw_norm or raw_norm.endswith("/strix_runs"))


def resolve_strix_mount_mode(source_path: str, requested_mode: str = "rw") -> str:
    """Strix 0477eb6 (#1888): strix_runs/ içindeki kaynakları zorunlu olarak salt-okunur (ro) bağlar."""
    raw = str(source_path or "").strip()
    if not raw or any(ord(ch) < 32 for ch in raw):
        raise ValueError("Geçersiz mount kaynak yolu.")
    if _is_forbidden_mount_path(raw):
        raise ValueError(f"Yasaklı sistem dizini mount edilemez: {raw}")
    if _is_inside_strix_runs(raw):
        return "ro"
    mode = str(requested_mode or "rw").strip().lower()
    return "ro" if mode == "ro" else "rw"


def validate_strix_resume_mount_guard(run_dir: str, runs_base: str) -> dict:
    """Strix 0477eb6 (#1888) uyarlaması: --resume öncesi run.json içindeki yolları ve mount'ları yeniden doğrular."""
    if not run_dir or not runs_base:
        return {"valid": False, "reason": "run_dir veya runs_base eksik.", "readonly_run_records_required": True}
    real_base = os.path.realpath(runs_base)
    real_run = os.path.realpath(run_dir)
    try:
        if os.path.commonpath([real_base, real_run]) != real_base or real_run == real_base:
            return {"valid": False, "reason": "Resume dizini STRIX_WORKSPACE dışına çıkıyor.", "readonly_run_records_required": True}
    except ValueError:
        return {"valid": False, "reason": "Resume dizini geçersiz veya farklı sürücüde.", "readonly_run_records_required": True}

    rel_parts = os.path.relpath(real_run, real_base).replace("\\", "/").split("/")
    if len(rel_parts) != 3 or rel_parts[1] != "strix_runs" or ".." in rel_parts:
        return {"valid": False, "reason": "Resume dizin yapısı <scan_id>/strix_runs/<run_name> olmalıdır.", "readonly_run_records_required": True}

    workspace_dir = os.path.dirname(os.path.dirname(real_run))
    real_workspace = os.path.realpath(workspace_dir)
    rec = _read_json_file(os.path.join(real_run, "run.json"), {})
    if not isinstance(rec, dict):
        return {"valid": False, "reason": "run.json geçerli bir JSON nesnesi değil.", "readonly_run_records_required": True}

    readonly_required = False

    def _is_local_ref(val: str) -> bool:
        s = val.strip()
        if not s or "://" in s or s.startswith("git@"):
            return False
        return (s.startswith(("/", "./", "../", "~/", "\\"))
                or bool(re.match(r"^[A-Za-z]:[\\/]", s)))

    # 1) targets_info ve working_directory kontrolü
    for ti in (rec.get("targets_info") or []):
        if not isinstance(ti, dict):
            continue
        for k in ("original", "path", "local_path"):
            val = ti.get(k)
            if not isinstance(val, str) or not val.strip():
                continue
            if any(ord(ch) < 32 for ch in val):
                return {"valid": False, "reason": "run.json hedef yolunda kontrol karakteri tespit edildi.", "readonly_run_records_required": True}
            if _is_local_ref(val):
                if _is_forbidden_mount_path(val):
                    return {"valid": False, "reason": f"Yasaklı sistem yolu resume hedefinde reddedildi: {val}", "readonly_run_records_required": True}
                if _is_inside_strix_runs(val):
                    readonly_required = True

    wd = rec.get("working_directory")
    if isinstance(wd, str) and wd.strip():
        if any(ord(ch) < 32 for ch in wd) or _is_forbidden_mount_path(wd):
            return {"valid": False, "reason": f"Yasaklı working_directory resume sırasında reddedildi: {wd}", "readonly_run_records_required": True}
        if _is_inside_strix_runs(wd):
            readonly_required = True

    # 2) repo_path / clone_path: yalnızca kendi workspace/clones dizini altında olabilir
    for k in ("repo_path", "clone_path"):
        val = rec.get(k)
        if isinstance(val, str) and val.strip():
            if any(ord(ch) < 32 for ch in val) or _is_forbidden_mount_path(val):
                return {"valid": False, "reason": f"Yasaklı {k} resume sırasında reddedildi: {val}", "readonly_run_records_required": True}
            real_val = os.path.realpath(val)
            try:
                if os.path.commonpath([real_workspace, real_val]) != real_workspace:
                    return {"valid": False, "reason": f"Restored {k} tarama workspace dizini dışına çıkıyor.", "readonly_run_records_required": True}
            except ValueError:
                return {"valid": False, "reason": f"Restored {k} geçersiz.", "readonly_run_records_required": True}

    # 3) mounts: yasaklı ağaçlar engellenir, strix_runs/ için rw reddedilir
    mounts = rec.get("mounts")
    mount_items = mounts if isinstance(mounts, list) else ([mounts] if isinstance(mounts, dict) else [])
    for m in mount_items:
        src, mode = "", "rw"
        if isinstance(m, dict):
            src = str(m.get("source") or m.get("src") or "").strip()
            mode = str(m.get("mode") or ("ro" if m.get("read_only") is True else "rw")).strip().lower()
        elif isinstance(m, str):
            parts = m.split(":")
            src = parts[0].strip() if parts else ""
            if len(parts) >= 3:
                mode = parts[2].strip().lower()
        if not src:
            continue
        if any(ord(ch) < 32 for ch in src) or _is_forbidden_mount_path(src):
            return {"valid": False, "reason": f"Yasaklı mount kaynağı reddedildi: {src}", "readonly_run_records_required": True}
        if _is_inside_strix_runs(src):
            if mode != "ro":
                return {"valid": False, "reason": "strix_runs/ kayıt dizini resume sırasında yazılabilir (rw) bağlanamaz; ro zorunludur.", "readonly_run_records_required": True}
            readonly_required = True

    return {
        "valid": True,
        "reason": "Resume mount doğrulaması geçti.",
        "workspace_dir": real_workspace,
        "readonly_run_records_required": True if readonly_required else False,
    }


def validate_loopback_bind(bind_addr: str) -> dict:
    """
    Strix aa66dc2 & CVE-2026-59726 (ruflo) uyarlaması:
    Yardımcı proxy (ncat fallback) veya MCP köprüsü bağlama adresinin yalnızca loopback olmasını doğrular.
    """
    raw = (bind_addr or "").strip()
    if not raw:
        return {"valid": False, "host": "", "reason": "Bağlama adresi boş; açıkça 127.0.0.1 belirtilmelidir."}
    host = raw
    if "://" in host:
        host = host.split("://", 1)[1].split("/", 1)[0]
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    host_low = host.lower()
    if host_low in _LOOPBACK_HOSTS or host_low.startswith("127."):
        return {"valid": True, "host": host_low, "reason": "Loopback-only bağlama doğrulandı."}
    return {
        "valid": False,
        "host": host_low,
        "reason": f"Güvensiz dış ağ bağlaması ({host_low}); yardımcı proxy ve MCP köprüleri yalnızca 127.0.0.1 / ::1 üzerinde dinlemelidir.",
    }

_PATCH_DANGEROUS_SINKS_RE = re.compile(
    r"""(?i)(?:^\+.*(?:\beval\s*\(|\bshell\s*=\s*True\b|\.innerHTML\s*=|rejectUnauthorized\s*:\s*false|verify\s*=\s*False\b|dangerouslySetInnerHTML))""",
    re.M,
)


def record_finding_first(finding: dict) -> dict:
    """
    Strix b1dfe05 uyarlaması: Bulgu nesnesini düzeltme (remediation) adımından ÖNCE kesinleştirir.
    Değişmez bir finding_id ve başlangıç patch_review durumu atar.
    """
    rec = dict(finding or {})
    if not rec.get("finding_id"):
        seed = f"{rec.get('rule_id', '')}|{rec.get('title', '')}|{rec.get('file', rec.get('url', ''))}|{rec.get('line', '')}"
        rec["finding_id"] = "FND-" + hashlib.sha256(seed.encode("utf-8", errors="ignore")).hexdigest()[:12]
    rec["workflow_state"] = "recorded"
    rec.setdefault("recorded_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    rec.setdefault("patch_review", {"status": "pending", "issues": [], "patch_diff": None})
    return rec


def build_patch_task_spec(recorded_finding: dict) -> dict:
    """
    Strix a1ccf77 uyarlaması: Yama görevlerini sabit ajan tipine göre değil,
    doğrudan görev bağlamına (dosya, CWE, önem, kanıt) göre delege edilebilir task nesnesine dönüştürür.
    """
    rec = record_finding_first(recorded_finding)
    return {
        "task_kind": "remediation_patch",
        "finding_id": rec["finding_id"],
        "target_file": rec.get("file") or rec.get("url") or "",
        "line": rec.get("line"),
        "cwe": rec.get("cwe") or "CWE-UNKNOWN",
        "severity": rec.get("severity") or "ORTA",
        "objective": f"Remediate {rec.get('title', 'security finding')} without introducing new sinks or secrets.",
        "evidence": str(rec.get("evidence") or rec.get("match") or "")[:300],
        "require_review_before_attach": True,
    }


def validate_remediation_patch(recorded_finding: dict, patch_diff: str) -> dict:
    """
    Strix cce6892 uyarlaması: Teslim edilen yama diff'ini bulguya eklemeden önce deterministik
    olarak doğrular (boş diff, sır sızıntısı ve yeni tehlikeli sink girişi kontrolü).
    """
    issues = []
    diff_text = (patch_diff or "").strip()
    if not diff_text:
        return {"valid": False, "status": "rejected", "issues": ["Boş yama (patch_diff) teslim edildi."]}

    if len(diff_text) < 10:
        issues.append("Yama içeriği geçerli bir kod düzeltmesi için çok kısa.")

    # Eklenen (+) satırlarda tehlikeli sink regresyonu kontrolü
    if _PATCH_DANGEROUS_SINKS_RE.search(diff_text):
        issues.append("Yama yeni bir tehlikeli sink ekliyor (eval/shell=True/innerHTML/TLS verify=False).")

    # Sır sızıntısı kontrolü (redaction.redact_text farkı)
    if redaction.redact_text(diff_text) != diff_text:
        issues.append("Yama içinde maskelenmemiş gizli anahtar/token tespit edildi.")

    target_file = (recorded_finding or {}).get("file") or ""
    if target_file and ("--- " in diff_text or "+++ " in diff_text):
        base = os.path.basename(target_file)
        if base and base not in diff_text:
            issues.append(f"Diff başlığı hedef dosya ({base}) ile eşleşmiyor.")

    valid = len(issues) == 0
    return {
        "valid": valid,
        "status": "approved" if valid else "rejected",
        "issues": issues,
        "reviewed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def attach_reviewed_patch(recorded_finding: dict, patch_diff: str) -> dict:
    """
    Strix b1dfe05 / cce6892 uyarlaması: Önce bulguyu kesinleştirir, yamayı doğrular ve
    yalnızca onaylanan yamayı bulguya ekler.
    """
    rec = record_finding_first(recorded_finding)
    review = validate_remediation_patch(rec, patch_diff)
    rec["patch_review"] = {
        "status": review["status"],
        "issues": review["issues"],
        "reviewed_at": review["reviewed_at"],
        "patch_diff": patch_diff.strip() if review["valid"] else None,
    }
    if review["valid"]:
        rec["workflow_state"] = "patched_and_verified"
    else:
        rec["workflow_state"] = "patch_rejected"
    return rec


class ScopedTestResourceTracker:
    """
    vxcontrol/pentagi bfe9bf1 uyarlaması:
    Her kurulum/tarama çağrısı için bağımsız bir kapsam (bound) tutar ve oturum bitiminde
    YALNIZCA bu test oturumu tarafından oluşturulan geçici dosya/dizin/kayıtları temizler
    ('factory reset of only what the test creates').
    """

    def __init__(self, base_dir: str):
        self.base_dir = os.path.realpath(base_dir)
        self._created_paths = []
        self._callbacks = []

    def track_path(self, path: str) -> str:
        real = os.path.realpath(path)
        if not (real == self.base_dir or real.startswith(self.base_dir + os.sep)):
            raise ValueError(f"İzole kapsam dışı yol takip edilemez: {path}")
        if real != self.base_dir and real not in self._created_paths:
            self._created_paths.append(real)
        return real

    def track_cleanup(self, fn):
        if callable(fn):
            self._callbacks.append(fn)

    def reset_created(self) -> dict:
        removed, errors = [], []
        for fn in reversed(self._callbacks):
            try:
                fn()
            except Exception as exc:
                errors.append(str(exc)[:160])
        self._callbacks.clear()
        for p in sorted(self._created_paths, key=len, reverse=True):
            try:
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p, ignore_errors=False)
                    removed.append(p)
                elif os.path.exists(p) or os.path.islink(p):
                    os.unlink(p)
                    removed.append(p)
            except Exception as exc:
                errors.append(f"{p}: {str(exc)[:120]}")
        self._created_paths.clear()
        return {"removed": removed, "errors": errors, "clean": len(errors) == 0}

_HTTPQL_VALID_FIELDS = {
    "req.method": "str", "req.host": "str", "req.path": "str", "req.query": "str",
    "req.ext": "str", "req.raw": "str", "req.port": "int", "req.len": "int",
    "req.created_at": "date", "req.tls": "bool",
    "resp.code": "int", "resp.len": "int", "resp.roundtrip": "int", "resp.raw": "str",
    "row.id": "int",
}


def validate_caido_httpql(query: str) -> dict:
    """Caido HTTPQL sorgusunu Strix 4719329 gramerine göre doğrular ve yaygın LLM hatalarını raporlar."""
    q = (query or "").strip()
    if not q:
        return {"valid": True, "query": "", "errors": []}
    errors = []
    if re.search(r"(?:^|\s)NOT(?:\s|\()", q, re.I) or "&&" in q or "||" in q:
        errors.append("HTTPQL içinde NOT, && veya || kullanılamaz; ne, ncont, nlike, nregex veya AND/OR kullanın.")
    for m in re.finditer(r"\b(req|resp|row)\.([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+):([^\s\)]+)", q):
        ns_field = f"{m.group(1)}.{m.group(2)}"
        op = m.group(3).lower()
        val = m.group(4)
        ftype = _HTTPQL_VALID_FIELDS.get(ns_field)
        if not ftype:
            errors.append(f"Geçersiz HTTPQL alanı: '{ns_field}' (başlık/gövde için req.raw veya resp.raw kullanın).")
            continue
        if ftype == "int":
            if op not in ("eq", "ne", "gt", "gte", "lt", "lte"):
                errors.append(f"Tam sayı alanı '{ns_field}' için geçersiz operatör: '{op}'.")
            if val.startswith(('"', "'")) or not re.fullmatch(r"\d+", val):
                errors.append(f"Tam sayı alanı '{ns_field}' tırnaksız sayı olmalıdır (ör. {ns_field}.{op}:200).")
        elif ftype == "str":
            if op not in ("eq", "ne", "cont", "ncont", "like", "nlike", "regex", "nregex"):
                errors.append(f"Metin alanı '{ns_field}' için geçersiz operatör: '{op}'.")
            if not (val.startswith('"') and val.endswith('"')):
                errors.append(f"Metin alanı '{ns_field}' çift tırnak içinde olmalıdır (ör. {ns_field}.{op}:\"...\").")
        elif ftype == "bool":
            if op not in ("eq", "ne") or val not in ("true", "false"):
                errors.append("req.tls alanı yalnızca eq/ne ve tırnaksız true/false kabul eder.")
    return {"valid": len(errors) == 0, "query": q, "errors": errors}

PROVIDER_MODEL_PREFIX = {
    "openai": "openai/",
    "openai_compatible": "openai/",
    "custom": "openai/",
    "nvidia": "nvidia_nim/",
    "nvidia_nim": "nvidia_nim/",
    "nim": "nvidia_nim/",
    "build_nvidia": "nvidia_nim/",
    "gemini": "gemini/",
    "gemini_api": "gemini/",
    "google": "gemini/",
    "openrouter": "openrouter/",
    "ollama": "ollama_chat/",
    "vertex": "vertex_ai/",
    "anthropic": "anthropic/",
    "azure": "azure/",
    "azure_openai": "azure/",
    "bedrock": "bedrock/",
    "aws_bedrock": "bedrock/",
}


def _which_strix():
    """Strix binary'sini çözümle: STRIX_BIN → PATH → repo-yerel/dev venv yedekleri."""
    env_bin = (os.environ.get("STRIX_BIN") or "").strip()
    if env_bin and os.path.isfile(env_bin) and os.access(env_bin, os.X_OK):
        return env_bin
    found = shutil.which("strix")
    if found:
        return found
    here = os.path.dirname(os.path.abspath(__file__))
    for candidate in (
        os.path.join(here, ".venv-strix", "bin", "strix"),
        os.path.join(here, "..", "..", ".venv-strix", "bin", "strix"),
        os.path.expanduser("~/.venv-strix/bin/strix"),
    ):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return os.path.abspath(candidate)
    return None


def docker_mode():
    """Strix sandbox'larının hangi Docker daemon'ında çalışacağını ve güvenlik etkisini açıklar (Faz 5)."""
    host = os.environ.get("DOCKER_HOST", "").strip()
    tls = os.environ.get("DOCKER_TLS_VERIFY", "").strip().lower() not in ("", "0", "false", "no")
    in_container = os.path.exists("/.dockerenv")
    if host.startswith(("tcp://", "https://")):
        if tls:
            return {"mode": "dind-tls", "label": "İzole Docker (dind, TLS)", "secure": True,
                    "note": "Strix sandbox'ları ayrı bir dind daemon'ında çalışır; host Docker soketi bağlı değil."}
        return {"mode": "remote-tcp-insecure", "label": "Uzak Docker (TLS yok)", "secure": False,
                "note": "DOCKER_HOST TLS'siz bir TCP adresine işaret ediyor; DOCKER_TLS_VERIFY=1 ve istemci sertifikası kullanın."}
    if host.startswith("unix://") or os.path.exists("/var/run/docker.sock"):
        if in_container:
            return {"mode": "host-socket", "label": "Host Docker soketi (konteynere bağlı)", "secure": False,
                    "note": ("Scanner konteynerini ele geçiren host'ta root olur; Strix sandbox'ı beyaz kutu kaynak yolunu "
                             "host'tan doğrudan bağlar (scanner'daki :ro koruması geçerli değildir). "
                             "docker-compose.strix-dind.yml (izole TLS dind) önerilir.")}
        return {"mode": "host-socket", "label": "Yerel Docker daemon'ı", "secure": False,
                "note": "Strix sandbox'ları bu makinenin Docker daemon'ında çalışır."}
    if host:
        return {"mode": "other", "label": host, "secure": False, "note": ""}
    return {"mode": "none", "label": "Docker yok", "secure": False, "note": "Docker daemon'ına erişim bulunamadı."}


def strix_capabilities():
    """Kurulum durumu + sürüm + docker sandbox imajı + desteklenen özellikler."""
    binary = _which_strix()
    caps = {
        "installed": binary is not None,
        "binary": binary,
        "version": None,
        "docker_available": False,
        "sandbox_image": None,
        "modes": list(SCAN_MODES),
        "features": [],
        "install_hint": "pip install strix-agent  (veya: pipx install strix-agent)",
        "docker_mode": docker_mode(),
    }
    if not binary:
        return caps

    try:
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=15)
        caps["version"] = (out.stdout or out.stderr).strip().splitlines()[0][-20:] if (out.stdout or out.stderr) else None
    except Exception:
        pass

    try:
        docker = shutil.which("docker")
        if docker:
            out = subprocess.run([docker, "images", "--format", "{{.Repository}}:{{.Tag}}"],
                                 capture_output=True, text=True, timeout=15)
            if out.returncode == 0:
                caps["docker_available"] = True
                for line in out.stdout.splitlines():
                    if "strix-sandbox" in line:
                        caps["sandbox_image"] = line.strip()
                        break
    except Exception:
        pass

    if caps["docker_available"] and caps["sandbox_image"]:
        caps["features"] = [
            "Otonom çoklu-ajan pentest (Scout/Exploit/Analyst topolojisi + canlı ajan ağacı)",
            "Docker izole sandbox içinde gerçek istismar doğrulaması (PoC)",
            "OWASP Top 10 + iş mantığı zafiyetleri (IDOR, auth, race condition)",
            "Tam şema: CVSS 3.1 breakdown, CWE/CVE, PoC, PR Fix Body, varsayımlar & karşı-kanıt",
            "Kapsam defteri (coverage.json), SARIF 2.1.0 (findings.sarif), CSV & Yönetici Markdown raporu",
            "Postman canlı koleksiyon (postman://) ve otonom web araması (Perplexity/Exa) entegrasyonu",
            "Hızlı/standart/derin tarama modları + kesilen taramaları devam ettirme (--resume)",
        ]
    elif caps["docker_available"]:
        pull = ("docker compose exec web-security-scanner docker pull ghcr.io/usestrix/strix-sandbox:1.3.0 "
                "(izole dind deposuna, ~6 GB)") if caps["docker_mode"].get("mode") == "dind-tls" else \
            "docker pull ghcr.io/usestrix/strix-sandbox:1.3.0"
        caps["features"] = ["Sandbox imajı henüz çekilmemiş: " + pull]
    return caps


def _validate_cli_arg(value, field_name, allow_leading_dash=False):
    text = str(value or "").strip()
    if not text:
        return ""
    if any(ch in text for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"Geçersiz kontrol karakteri: {field_name}")
    if not allow_leading_dash and text.startswith("-"):
        raise ValueError(f"Güvenlik nedeniyle '-' ile başlayan değer reddedildi: {field_name}")
    return text


def build_strix_env(ai_config: dict, strix_env_opts: dict = None,
                    allow_file_path: bool = True, cleanup_files: list = None) -> dict:
    """UI'daki AI ve Strix ortam yapılandırmasını Strix'in ortam değişkenlerine çevirir."""
    env = dict(os.environ)
    env["STRIX_TELEMETRY"] = "0"

    provider = (ai_config.get("provider") or "openai").lower().strip()
    model = (ai_config.get("model") or "").strip()
    auth = ai_config.get("auth") if isinstance(ai_config.get("auth"), dict) else {}
    key = (ai_config.get("api_key") or auth.get("value") or "").strip()
    base_url = (ai_config.get("base_url") or "").strip()
    prefix = PROVIDER_MODEL_PREFIX.get(provider, "openai/")

    if not model:
        raise ValueError("Strix için model adı gereklidir (örn: gpt-4o, gemini-3.1-pro, openrouter modeli).")

    if model.startswith(prefix):
        env["STRIX_LLM"] = model
    else:
        env["STRIX_LLM"] = prefix + model

    if provider == "ollama":
        env["LLM_API_BASE"] = base_url or "http://localhost:11434"
        env["OLLAMA_API_BASE"] = env["LLM_API_BASE"]
        env["LLM_API_KEY"] = key or "ollama"
    elif provider == "vertex":
        auth_type = (auth.get("type") or "api_key").lower()
        sa_path = None
        sa_info = None
        if auth_type == "service_account" and key:
            # 'key' ya bir dosya YOLU ya da doğrudan Service Account JSON içeriği olabilir.
            if allow_file_path and not key.lstrip().startswith("{") and os.path.exists(key):
                sa_path = key
                try:
                    with open(key, "r", encoding="utf-8") as f:
                        sa_info = json.load(f)
                except Exception:
                    sa_info = None
            else:
                try:
                    sa_info = json.loads(key)
                except Exception:
                    sa_info = None
                if not isinstance(sa_info, dict):
                    raise ValueError("Vertex Service Account değeri geçerli bir JSON nesnesi olmalıdır.")
                import tempfile
                fd, sa_path = tempfile.mkstemp(prefix="strix_sa_", suffix=".json")
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(key)
                try:
                    os.chmod(sa_path, 0o600)
                except OSError:
                    pass
                if isinstance(cleanup_files, list):
                    cleanup_files.append(sa_path)
        elif auth_type == "service_account" and env.get("GOOGLE_APPLICATION_CREDENTIALS"):
            # Anahtar verilmedi ama konteynere bağlı gcloud Service Account / ADC mevcut.
            sa_path = env["GOOGLE_APPLICATION_CREDENTIALS"]
            try:
                with open(sa_path, "r", encoding="utf-8") as f:
                    sa_info = json.load(f)
            except Exception:
                sa_info = None
        elif key:
            # API anahtarı ile (Service Account değil)
            env["GOOGLE_API_KEY"] = key
            env["LLM_API_KEY"] = key

        if sa_path:
            # litellm/Strix, vertex_ai için GOOGLE_APPLICATION_CREDENTIALS (geçerli SA JSON) + proje + konum bekler.
            env["GOOGLE_APPLICATION_CREDENTIALS"] = sa_path
            proj = ((ai_config.get("project_id") or "").strip()
                    or (sa_info.get("project_id") if isinstance(sa_info, dict) else "")
                    or env.get("VERTEX_PROJECT", "") or env.get("GOOGLE_CLOUD_PROJECT", ""))
            if proj:
                for var in ("VERTEXAI_PROJECT", "VERTEX_PROJECT", "GCLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT"):
                    env[var] = proj
            loc = ((ai_config.get("region") or "").strip().lower()
                   or env.get("VERTEX_LOCATION", "") or "global")
            env["VERTEXAI_LOCATION"] = loc
            env["VERTEX_LOCATION"] = loc
        env["LLM_API_KEY"] = env.get("LLM_API_KEY", "") or key
    elif provider == "anthropic":
        if not key:
            raise ValueError("Strix taraması için Anthropic API anahtarı gereklidir.")
        env["LLM_API_KEY"] = key
        env["ANTHROPIC_API_KEY"] = key
        if base_url:
            env["LLM_API_BASE"] = base_url
    elif provider in ("azure", "azure_openai"):
        if not key or not base_url:
            raise ValueError("Strix + Azure OpenAI için API anahtarı ve kaynak endpoint adresi (Base URL) gereklidir.")
        env["LLM_API_KEY"] = key
        env["AZURE_API_KEY"] = key
        env["LLM_API_BASE"] = base_url
        env["AZURE_API_BASE"] = base_url
        env["AZURE_API_VERSION"] = (ai_config.get("api_version") or "2024-10-21").strip()
    elif provider in ("bedrock", "aws_bedrock"):
        from ai_connector import _with_bedrock_credentials
        creds = _with_bedrock_credentials(ai_config)
        if not (creds.get("access_key") and creds.get("secret_key")):
            raise ValueError("Strix + AWS Bedrock için ERİŞİM_ANAHTARI:GİZLİ_ANAHTAR[:OTURUM_TOKENI] biçiminde kimlik bilgisi gereklidir.")
        env["AWS_ACCESS_KEY_ID"] = creds["access_key"]
        env["AWS_SECRET_ACCESS_KEY"] = creds["secret_key"]
        if creds.get("session_token"):
            env["AWS_SESSION_TOKEN"] = creds["session_token"]
        region = (ai_config.get("region") or "us-east-1").strip()
        if not region or region == "global":
            region = "us-east-1"
        env["AWS_REGION_NAME"] = region
        env["AWS_DEFAULT_REGION"] = region
    elif provider in ("nvidia", "nvidia_nim", "nim", "build_nvidia"):
        if not key:
            raise ValueError("Strix taraması için NVIDIA NIM (build.nvidia.com) API anahtarı (nvapi-...) gereklidir.")
        api_base = base_url or "https://integrate.api.nvidia.com/v1"
        env["LLM_API_KEY"] = key
        env["NVIDIA_NIM_API_KEY"] = key
        env["NVIDIA_API_KEY"] = key
        env["LLM_API_BASE"] = api_base
        env["NVIDIA_NIM_API_BASE"] = api_base
    else:
        if not key:
            raise ValueError("Strix taraması için API anahtarı gereklidir (%s sağlayıcısı)." % provider)
        env["LLM_API_KEY"] = key
        env["OPENAI_API_KEY"] = key
        if provider in ("openai", "openai_compatible", "custom") and base_url:
            env["LLM_API_BASE"] = base_url
            env["OPENAI_BASE_URL"] = base_url

    opts = strix_env_opts if isinstance(strix_env_opts, dict) else {}
    # Faz 5+: Bazı sağlayıcılar (ör. Vertex "global" uç noktası litellm async yolunda) ilk bağlantıda
    # dalgalı yanıt verir; Strix'in tek seferlik LLM önkontrolü (LLM_PREFLIGHT_TIMEOUT) ve çağrı zaman
    # aşımı cömert tutulur ki dalgalı pencereyi retry ile geçsin (ajan döngüsünün kendi tur-retry'si de var).
    def _opt(name, default):
        return str((opts.get(name) if isinstance(strix_env_opts, dict) else None) or ai_config.get(name) or default)
    env.setdefault("LLM_PREFLIGHT_TIMEOUT", _opt("llm_preflight_timeout", "150"))
    env.setdefault("LITELLM_REQUEST_TIMEOUT", _opt("llm_request_timeout", "120"))
    env.setdefault("LITELLM_NUM_RETRIES", _opt("llm_num_retries", "4"))

    # Strix gelişmiş ortam değişkenleri (%100 özellik paritesi)
    for opt_key, env_name in (
        ("postman_api_key", "POSTMAN_API_KEY"),
        ("perplexity_api_key", "PERPLEXITY_API_KEY"),
        ("exa_api_key", "EXA_API_KEY"),
        ("web_search_provider", "STRIX_WEB_SEARCH_PROVIDER"),
        ("reasoning_effort", "STRIX_REASONING_EFFORT"),
        ("dedupe_model", "STRIX_DEDUPE_MODEL"),
        ("dedupe_api_key", "DEDUPE_LLM_API_KEY"),
        ("sandbox_network", "STRIX_DOCKER_SANDBOX_NETWORK"),
        ("sandbox_cpus", "STRIX_SANDBOX_CPUS"),
        ("sandbox_mem_limit", "STRIX_SANDBOX_MEM_LIMIT"),
    ):
        val = (opts.get(opt_key) or ai_config.get(opt_key) or "").strip()
        if val:
            if opt_key == "sandbox_network":
                if val.lower() == "host" or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", val):
                    raise ValueError("Geçersiz sandbox_network değeri: %s" % val)
            elif opt_key == "sandbox_cpus":
                try:
                    cpus = float(val)
                except ValueError:
                    raise ValueError("Geçersiz sandbox_cpus değeri.")
                val = str(max(0.25, min(16.0, cpus)))
            elif opt_key == "sandbox_mem_limit":
                if not re.fullmatch(r"\d{1,6}[mMgG]", val):
                    raise ValueError("Geçersiz sandbox_mem_limit değeri (ör. 2g, 1024m).")
            env[env_name] = val

    extra_headers = opts.get("llm_extra_headers") or ai_config.get("llm_extra_headers")
    if isinstance(extra_headers, dict) and extra_headers:
        env["LLM_EXTRA_HEADERS"] = json.dumps(extra_headers)
    elif isinstance(extra_headers, str) and extra_headers.strip().startswith("{"):
        env["LLM_EXTRA_HEADERS"] = extra_headers.strip()

    return env


def _read_json_file(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _read_text_file(path, limit=262144):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except Exception:
        return ""


def map_strix_vulnerabilities(vulns):
    """vulnerabilities.json listesini 25+ alanın tamamıyla uygulama şemasına dönüştürür."""
    findings = []
    if not isinstance(vulns, list):
        return findings
    for v in vulns:
        if not isinstance(v, dict):
            continue
        sev_raw = str(v.get("severity") or "info").lower().strip()
        evidence_parts = []
        for k in ("evidence", "poc_description", "technical_analysis"):
            if v.get(k):
                evidence_parts.append(str(v[k])[:800])
        fix = v.get("remediation_steps") or "-"
        findings.append({
            "id": v.get("id") or "",
            "timestamp": v.get("timestamp") or "",
            "test": "Strix AI Pentest",
            "severity": SEVERITY_MAP.get(sev_raw, "ORTA" if sev_raw not in SEVERITY_MAP else "BİLGİ"),
            "severity_raw": sev_raw,
            "title": "[STRIX] %s" % (v.get("title") or "(başlıksız bulgu)"),
            "evidence": " || ".join(evidence_parts)[:1600] or "(kanıt kaydı yok)",
            "raw_evidence": v.get("evidence") or "",
            "technical_analysis": v.get("technical_analysis") or "",
            "poc_description": v.get("poc_description") or "",
            "poc": v.get("poc_script_code") or "",
            "cwe": v.get("cwe") or "-",
            "cve": v.get("cve") or "",
            "cvss": v.get("cvss"),
            "cvss_breakdown": v.get("cvss_breakdown") if isinstance(v.get("cvss_breakdown"), dict) else {},
            "endpoint": v.get("endpoint") or v.get("target") or "",
            "target": v.get("target") or "",
            "method": v.get("method") or "",
            "finding_class": v.get("finding_class") or "dynamic",
            "confidence": v.get("confidence") or "",
            "confidence_rationale": v.get("confidence_rationale") or "",
            "assumptions": v.get("assumptions") or "",
            "counterevidence": v.get("counterevidence") or "",
            "severity_change_conditions": v.get("severity_change_conditions") or "",
            "fix": fix,
            "fix_effort": v.get("fix_effort") or "",
            "fix_verification": v.get("fix_verification") or "",
            "fix_pr_body": v.get("fix_pr_body") or "",
            "code_locations": v.get("code_locations") if isinstance(v.get("code_locations"), list) else [],
            "http_exchange_ids": v.get("http_exchange_ids") if isinstance(v.get("http_exchange_ids"), list) else [],
            "dependency_metadata": v.get("dependency_metadata") if isinstance(v.get("dependency_metadata"), dict) else {},
            "agent_id": v.get("agent_id") or "",
            "agent_name": v.get("agent_name") or "",
            "description": (v.get("description") or "")[:1200],
            "impact": (v.get("impact") or "")[:800],
        })
    return findings


def extract_run_artifacts(run_dir):
    """Bir Strix run dizinindeki tüm artefaktları (ajan ağacı, kapsam, SARIF, MD, CSV, HTTP) okur."""
    if not run_dir or not os.path.isdir(run_dir):
        return {
            "agents": [],
            "coverage": {},
            "markdown_report": "",
            "sarif": None,
            "csv_report": "",
            "http_exchanges": [],
        }

    # 1) Alt-ajan topolojisi (.state/agents.json + .state/agents.db)
    state_dir = os.path.join(run_dir, ".state")
    agents_json = _read_json_file(os.path.join(state_dir, "agents.json"), {})
    statuses = agents_json.get("statuses") if isinstance(agents_json, dict) else {}
    names = agents_json.get("names") if isinstance(agents_json, dict) else {}
    parent_of = agents_json.get("parent_of") if isinstance(agents_json, dict) else {}
    errors = agents_json.get("errors") if isinstance(agents_json, dict) else {}
    skills_of = agents_json.get("skills") if isinstance(agents_json, dict) else {}
    tasks_of = agents_json.get("tasks") if isinstance(agents_json, dict) else {}

    # SQLite .state/agents.db içinden ajan başına mesaj/olay sayısını oku (varsa)
    msg_counts = {}
    db_path = os.path.join(state_dir, "agents.db")
    if os.path.isfile(db_path):
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3)
            cur = conn.cursor()
            tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            for tbl in tables:
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(tbl or "")):
                    continue
                cols = [c[1] for c in cur.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
                for col in ("agent_id", "session_id"):
                    if col in cols:
                        for aid, cnt in cur.execute(f'SELECT "{col}", COUNT(*) FROM "{tbl}" GROUP BY "{col}"').fetchall():
                            if aid:
                                msg_counts[str(aid)] = msg_counts.get(str(aid), 0) + int(cnt)
                        break
            conn.close()
        except Exception:
            pass

    agents_list = []
    if isinstance(statuses, dict):
        for aid, st in statuses.items():
            agents_list.append({
                "id": aid,
                "name": (names or {}).get(aid) or aid,
                "status": st or "unknown",
                "parent_id": (parent_of or {}).get(aid),
                "error": (errors or {}).get(aid) or "",
                "skills": (skills_of or {}).get(aid) or [],
                "task": str((tasks_of or {}).get(aid) or "")[:300],
                "events_count": msg_counts.get(aid, 0),
            })

    # 2) Kapsam defteri (coverage.json)
    coverage = _read_json_file(os.path.join(run_dir, "coverage.json"), {})

    # 3) Yönetici Markdown raporu (penetration_test_report.md)
    md_report = _read_text_file(os.path.join(run_dir, "penetration_test_report.md"), limit=150000)

    # 4) SARIF 2.1.0 (findings.sarif)
    sarif_data = _read_json_file(os.path.join(run_dir, "findings.sarif"), None)

    # 5) CSV Raporu (vulnerabilities.csv)
    csv_report = _read_text_file(os.path.join(run_dir, "vulnerabilities.csv"), limit=100000)

    # 6) HTTP exchange kayıtları (varsa)
    http_exchanges = []
    for candidate in (
        os.path.join(run_dir, "http_exchanges.json"),
        os.path.join(state_dir, "http_exchanges.json"),
    ):
        if os.path.isfile(candidate):
            data = _read_json_file(candidate, [])
            if isinstance(data, list):
                http_exchanges = data[:100]
                break

    return {
        "agents": agents_list,
        "coverage": coverage if isinstance(coverage, dict) else {},
        "markdown_report": md_report,
        "sarif": sarif_data,
        "csv_report": csv_report,
        "http_exchanges": http_exchanges,
    }


def terminate_owned_process_tree(proc, grace_seconds=3.0):
    """
    Strix 6fd105f uyarlaması: Yalnızca WSS/Strix'in kendi başlattığı alt süreç ağacını sonlandırır.
    Paylaşımlı sunuculara veya komut adına göre global pkill uygulanmaz; SIGTERM sonrası gerekiyorsa
    aynı sahipli process group'a SIGKILL gönderilir ve süreç wait() ile toplanır.
    """
    if proc is None:
        return {"success": True, "status": "not_started", "terminated": False}
    if proc.poll() is not None:
        return {"success": True, "status": "already_exited", "exit_code": proc.returncode, "terminated": False}

    try:
        pgid = os.getpgid(proc.pid) if hasattr(os, "getpgid") else None
    except Exception:
        pgid = None

    def _signal(sig_name):
        # Sadece bizim start_new_session ile oluşturduğumuz process group varsa grup sinyali gönder.
        sig = getattr(signal, sig_name, None)
        if pgid == proc.pid and hasattr(os, "killpg") and sig is not None:
            os.killpg(pgid, sig)
        else:
            # Paylaşımlı grup varsa veya Windows'ta yalnızca sahip olduğumuz ana sürece dokun.
            if sig_name == "SIGTERM":
                proc.terminate()
            else:
                proc.kill()

    try:
        _signal("SIGTERM")
    except ProcessLookupError:
        return {"success": True, "status": "already_exited", "terminated": False}

    try:
        proc.wait(timeout=max(0.1, float(grace_seconds)))
        return {"success": True, "status": "terminated_gracefully", "exit_code": proc.returncode, "terminated": True}
    except subprocess.TimeoutExpired:
        try:
            _signal("SIGKILL")
        except ProcessLookupError:
            pass
        proc.wait(timeout=2)
        return {"success": True, "status": "killed_after_grace", "exit_code": proc.returncode, "terminated": True}


class StrixScan:
    """Tek bir Strix tarama sürecini ve çıktılarını yönetir."""

    def __init__(self, scan_id, target, mode, workspace_dir, proc, cmd, log_path, cleanup_files=None):
        self.scan_id = scan_id
        self.target = target
        self.mode = mode
        self.workspace_dir = workspace_dir
        self.proc = proc
        self.cmd = cmd
        self.log_path = log_path
        self.cleanup_files = list(cleanup_files or [])
        self.started_at = time.time()
        self.finished = False
        self.exit_code = None

    def _cleanup_temp_files(self):
        for path in self.cleanup_files:
            try:
                if path and os.path.isfile(path):
                    os.remove(path)
            except OSError:
                pass
        self.cleanup_files = []

    def _runs_base(self):
        return os.path.join(self.workspace_dir, "strix_runs")

    def _latest_run_dir(self):
        base = self._runs_base()
        if not os.path.isdir(base):
            return None
        candidates = []
        for name in os.listdir(base):
            rj = os.path.join(base, name, "run.json")
            if os.path.isfile(rj):
                try:
                    candidates.append((os.path.getmtime(rj), os.path.join(base, name)))
                except OSError:
                    pass
        return max(candidates)[1] if candidates else None

    def _tail_log(self, limit=3500):
        try:
            with open(self.log_path, "rb") as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - limit))
                return redaction.redact_text(f.read().decode("utf-8", errors="replace"))
        except Exception:
            return ""

    def is_alive(self):
        if self.proc and self.proc.poll() is None:
            return True
        if not self.finished and self.proc is not None:
            self.finished = True
            self.exit_code = self.proc.returncode
            self._cleanup_temp_files()
        return False

    def live_findings(self):
        run_dir = self._latest_run_dir()
        if not run_dir:
            return []
        vulns = _read_json_file(os.path.join(run_dir, "vulnerabilities.json"), [])
        return map_strix_vulnerabilities(vulns)

    def status(self):
        alive = self.is_alive()
        run_dir = self._latest_run_dir()
        record = _read_json_file(os.path.join(run_dir, "run.json"), {}) if run_dir else {}
        findings = self.live_findings()
        artifacts = extract_run_artifacts(run_dir) if run_dir else {}
        sev_summary = {}
        for f in findings:
            sev_summary[f["severity"]] = sev_summary.get(f["severity"], 0) + 1
        return {
            "success": True,
            "scan_id": self.scan_id,
            "target": self.target,
            "mode": self.mode,
            "running": alive,
            "finished": (not alive) and self.finished,
            "exit_code": self.exit_code,
            "elapsed_sec": round(time.time() - self.started_at, 1),
            "run_status": record.get("status") or ("running" if alive else "unknown"),
            "run_name": os.path.basename(run_dir) if run_dir else None,
            "start_time": record.get("start_time"),
            "end_time": record.get("end_time"),
            "finding_count": len(findings),
            "severity_summary": sev_summary,
            "agents_count": len(artifacts.get("agents") or []),
            "agents": artifacts.get("agents") or [],
            "llm_cost_usd": record.get("total_llm_cost") or record.get("llm_cost_usd"),
            "llm_usage": record.get("llm_usage") or record.get("total_llm_usage") or {},
            "log_tail": self._tail_log(),
        }

    def report(self):
        st = self.status()
        run_dir = self._latest_run_dir()
        artifacts = extract_run_artifacts(run_dir) if run_dir else {}
        return {
            "success": True,
            "scan": st,
            "findings": self.live_findings(),
            "run_dir": run_dir,
            "raw_record": _read_json_file(os.path.join(run_dir, "run.json"), {}) if run_dir else {},
            "artifacts": artifacts,
        }

    def cancel(self):
        result = terminate_owned_process_tree(self.proc)
        self.finished = True
        self.exit_code = self.proc.returncode if self.proc else self.exit_code
        self._cleanup_temp_files()
        result["scan_id"] = self.scan_id
        return result


class StrixManager:
    """Tek-örnek tarama yöneticisi (eşzamanlı tarama sınırı: 1)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._scans = {}

    def _runs_base(self):
        return os.environ.get("STRIX_WORKSPACE", os.path.join(os.getcwd(), "strix_scans"))

    def _find_run_dir(self, run_name):
        base = self._runs_base()
        if not os.path.isdir(base) or not run_name:
            return None
        safe_name = os.path.basename(run_name.strip())
        for scan_id in os.listdir(base):
            cand = os.path.join(base, scan_id, "strix_runs", safe_name)
            if os.path.isdir(cand):
                return cand
        return None

    def get_run_info(self, run_name):
        run_dir = self._find_run_dir(run_name)
        if not run_dir:
            return None
        rec = _read_json_file(os.path.join(run_dir, "run.json"), {})
        ti = rec.get("targets_info") or []
        target = str(ti[0].get("original", "")) if ti and isinstance(ti[0], dict) else ""
        return {"run_name": run_name, "run_dir": run_dir, "target": target,
                "status": rec.get("status") or "unknown"}

    def get_report_by_run_name(self, run_name):
        """Geçmiş veya tamamlanmış bir taramanın tüm bulgu ve artefaktlarını döndürür."""
        run_dir = self._find_run_dir(run_name)
        if not run_dir:
            return None
        rec = _read_json_file(os.path.join(run_dir, "run.json"), {})
        vulns = _read_json_file(os.path.join(run_dir, "vulnerabilities.json"), [])
        findings = map_strix_vulnerabilities(vulns)
        artifacts = extract_run_artifacts(run_dir)
        sev_summary = {}
        for f in findings:
            sev_summary[f["severity"]] = sev_summary.get(f["severity"], 0) + 1
        ti = rec.get("targets_info") or []
        target = str(ti[0].get("original", "")) if ti and isinstance(ti[0], dict) else ""
        return {
            "success": True,
            "scan": {
                "scan_id": os.path.basename(os.path.dirname(os.path.dirname(run_dir))),
                "run_name": os.path.basename(run_dir),
                "target": target,
                "mode": rec.get("scan_mode") or "standard",
                "running": False,
                "finished": True,
                "run_status": rec.get("status") or "completed",
                "start_time": rec.get("start_time"),
                "end_time": rec.get("end_time"),
                "finding_count": len(findings),
                "severity_summary": sev_summary,
                "agents_count": len(artifacts.get("agents") or []),
                "agents": artifacts.get("agents") or [],
                "llm_cost_usd": rec.get("total_llm_cost") or rec.get("llm_cost_usd"),
            },
            "findings": findings,
            "run_dir": run_dir,
            "raw_record": rec,
            "artifacts": artifacts,
        }

    def list_all_runs(self):
        """Diskteki tüm Strix taramalarını özetler (resume + geçmiş artefakt inceleme)."""
        base = self._runs_base()
        runs = []
        if not os.path.isdir(base):
            return runs
        for scan_id in os.listdir(base):
            runs_dir = os.path.join(base, scan_id, "strix_runs")
            if not os.path.isdir(runs_dir):
                continue
            for name in os.listdir(runs_dir):
                run_dir = os.path.join(runs_dir, name)
                rj = os.path.join(run_dir, "run.json")
                if not os.path.isfile(rj):
                    continue
                rec = _read_json_file(rj, {})
                vulns = _read_json_file(os.path.join(run_dir, "vulnerabilities.json"), [])
                n = len(vulns) if isinstance(vulns, list) else 0
                ti = rec.get("targets_info") or []
                target = str(ti[0].get("original", "")) if ti and isinstance(ti[0], dict) else ""
                runs.append({
                    "run_name": name,
                    "scan_id": scan_id,
                    "target": target,
                    "mode": rec.get("scan_mode") or "standard",
                    "status": rec.get("status") or "unknown",
                    "start_time": rec.get("start_time"),
                    "end_time": rec.get("end_time"),
                    "findings": n,
                    "resumable": os.path.isfile(os.path.join(run_dir, ".state", "agents.json")),
                    "has_sarif": os.path.isfile(os.path.join(run_dir, "findings.sarif")),
                    "has_coverage": os.path.isfile(os.path.join(run_dir, "coverage.json")),
                    "has_markdown": os.path.isfile(os.path.join(run_dir, "penetration_test_report.md")),
                })
        runs.sort(key=lambda r: str(r.get("start_time") or ""), reverse=True)
        return runs[:100]

    def update_strix(self):
        binary = _which_strix()
        if not binary:
            return {"success": False, "error": "STRIX_KURULU_DEĞİL", "message": "Strix bulunamadı."}
        try:
            out = subprocess.run([binary, "--update"], capture_output=True, text=True, timeout=300)
            return {"success": out.returncode == 0,
                    "output": ((out.stdout or "") + (out.stderr or ""))[-2000:]}
        except Exception as e:
            return {"success": False, "error": str(e)[:200]}

    def start(self, target, ai_config, mode="standard", instruction="",
              max_turns=120, max_budget=None, fail_on=None, extra_targets=None,
              scope_mode=None, diff_base=None, config=None, mcp_config=None,
              mcp_servers=None, mcp_exclude=None, target_list=None,
              workspace_files=None, resume=None, strix_env_opts=None,
              allow_local_sa_path=True):
        if mode not in SCAN_MODES:
            mode = "standard"
        if isinstance(mcp_config, dict) and mcp_config and os.environ.get("WSS_ALLOW_STRIX_MCP_CONFIG", "").strip() != "1":
            return {"success": False,
                    "error": "STRIX_MCP_CONFIG_KAPALI",
                    "message": "İstemci kaynaklı mcp_config varsayılan olarak kapalıdır (WSS_ALLOW_STRIX_MCP_CONFIG=1 ile açılabilir)."}
        binary = _which_strix()
        if not binary:
            return {"success": False,
                    "error": "STRIX_KURULU_DEĞİL",
                    "message": "Strix bulunamadı. Kurulum: pip install strix-agent — veya STRIX_BIN ortam değişkeni ile binary yolunu gösterin.",
                    "capabilities": strix_capabilities()}

        with self._lock:
            for s in self._scans.values():
                if s.is_alive():
                    return {"success": False,
                            "error": "STRIX_MEŞGUL",
                            "message": "Zaten çalışan bir Strix taraması var: %s (hedef: %s)" % (s.scan_id, s.target),
                            "active_scan_id": s.scan_id}

            run_name = (resume or "").strip()
            if run_name:
                try:
                    run_name = _validate_cli_arg(run_name, "resume")
                except ValueError as e:
                    return {"success": False, "error": "STRIX_YAPILANDIRMA", "message": str(e)}
                info = self.get_run_info(run_name)
                if not info:
                    return {"success": False, "error": "STRIX_RUN_BULUNAMADI",
                            "message": "Önceki tarama bulunamadı: %s" % run_name}
                guard = validate_strix_resume_mount_guard(info["run_dir"], self._runs_base())
                if not guard.get("valid"):
                    return {"success": False, "error": "STRIX_RESUME_MOUNT_ENGELLENDİ",
                            "message": guard.get("reason") or "Resume mount doğrulaması başarısız."}
                workspace_dir = os.path.dirname(os.path.dirname(os.path.abspath(info["run_dir"])))
                target = target or info.get("target") or "(resume)"
                scan_id = os.path.basename(workspace_dir) or ("strix_%s" % uuid.uuid4().hex[:10])
            else:
                if not target:
                    return {"success": False, "error": "EKSİK_HEDEF",
                            "message": "Yeni tarama için url, resume için run adı gereklidir."}
                scan_id = "strix_%s" % uuid.uuid4().hex[:10]
                workspace_dir = os.path.join(self._runs_base(), scan_id)
                os.makedirs(workspace_dir, exist_ok=True)

            log_path = os.path.join(workspace_dir, "strix_output.log")
            cleanup_files = []

            try:
                env = build_strix_env(
                    ai_config or {}, strix_env_opts or {},
                    allow_file_path=allow_local_sa_path, cleanup_files=cleanup_files
                )
            except ValueError as e:
                for cf in cleanup_files:
                    try:
                        os.remove(cf)
                    except OSError:
                        pass
                return {"success": False, "error": "STRIX_YAPILANDIRMA", "message": str(e)}

            def _write(rel, content, limit=262144):
                path = os.path.join(workspace_dir, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(str(content)[:limit])
                return path

            try:
                cmd = [binary, "--non-interactive", "--scan-mode", mode,
                       "--max-turns", str(max(1, min(1000, int(max_turns))))]

                if run_name:
                    cmd += ["--resume", run_name]
                else:
                    cmd += ["--target", _validate_cli_arg(target, "target")]
                    for t in (extra_targets or [])[:5]:
                        if isinstance(t, str) and t.strip():
                            cmd += ["--target", _validate_cli_arg(t, "extra_targets")]
                    tl = [_validate_cli_arg(t, "target_list") for t in (target_list or []) if str(t).strip()][:50]
                    if tl:
                        cmd += ["--target-list", _write("targets.txt", "\n".join(tl))]

                if max_budget:
                    cmd += ["--max-budget", str(max(0.01, float(max_budget)))]
                if fail_on in ("critical", "high", "medium", "low", "info"):
                    cmd += ["--fail-on", fail_on]
                merged_instruction = (
                    f"{instruction.strip()}\n\n{CAIDO_HTTPQL_GRAMMAR_PROMPT}"
                    if instruction and instruction.strip()
                    else CAIDO_HTTPQL_GRAMMAR_PROMPT
                )
                cmd += ["--instruction-file", _write("instruction.txt", merged_instruction, 12000)]
                if scope_mode in ("auto", "diff", "full"):
                    cmd += ["--scope-mode", scope_mode]
                    if scope_mode == "diff" and diff_base:
                        cmd += ["--diff-base", _validate_cli_arg(str(diff_base)[:200], "diff_base")]
                if isinstance(config, dict) and config:
                    cmd += ["--config", _write("cli-config.json", json.dumps(config))]
                if isinstance(mcp_config, dict) and mcp_config:
                    cmd += ["--mcp-config", _write("mcp-servers.json", json.dumps(mcp_config))]
                for name in (mcp_servers or [])[:10]:
                    if isinstance(name, str) and name.strip():
                        cmd += ["--mcp-server", _validate_cli_arg(name, "mcp_servers")]
                for name in (mcp_exclude or [])[:10]:
                    if isinstance(name, str) and name.strip():
                        cmd += ["--mcp-exclude", _validate_cli_arg(name, "mcp_exclude")]
                for wf in (workspace_files or [])[:5]:
                    if not isinstance(wf, dict):
                        continue
                    name = os.path.basename(str(wf.get("name") or "")).strip()
                    if not name or name.startswith("."):
                        continue
                    path = _write("workspace_files/%s" % name, wf.get("content") or "")
                    dest = _validate_cli_arg(str(wf.get("dest") or "").strip(), "workspace_files.dest")
                    if dest and (dest.startswith("/") or "\\" in dest or ".." in dest.split("/")):
                        raise ValueError("Geçersiz workspace_files.dest yolu.")
                    cmd += ["--workspace-file", path + (":" + dest if dest else "")]
            except ValueError as e:
                for cf in cleanup_files:
                    try:
                        os.remove(cf)
                    except OSError:
                        pass
                return {"success": False, "error": "STRIX_YAPILANDIRMA", "message": str(e)}

            logf = None
            try:
                logf = open(log_path, "ab", buffering=0)
                popen_kw = {
                    "cwd": workspace_dir,
                    "env": env,
                    "stdout": logf,
                    "stderr": subprocess.STDOUT,
                }
                if os.name != "nt":
                    popen_kw["start_new_session"] = True
                proc = subprocess.Popen(cmd, **popen_kw)
            except Exception as e:
                for cf in cleanup_files:
                    try:
                        os.remove(cf)
                    except OSError:
                        pass
                return {"success": False, "error": "STRIX_BAŞLATMA_HATASI", "message": str(e)[:300]}
            finally:
                if logf is not None:
                    try:
                        logf.close()
                    except OSError:
                        pass

            scan = StrixScan(scan_id, target, mode, workspace_dir, proc, cmd, log_path, cleanup_files=cleanup_files)
            self._scans[scan_id] = scan
            done = [k for k, v in self._scans.items() if v.finished and k != scan_id]
            for k in done[-20:]:
                del self._scans[k]

            return {"success": True, "scan_id": scan_id, "target": target, "mode": mode,
                    "resumed_run": run_name or None,
                    "command": " ".join(cmd[:6]) + " …", "message": "Strix taraması başlatıldı."}

    def get(self, scan_id):
        with self._lock:
            return self._scans.get(scan_id)

    def list_runs(self):
        out = []
        with self._lock:
            for s in self._scans.values():
                out.append({
                    "scan_id": s.scan_id, "target": s.target, "mode": s.mode,
                    "running": s.is_alive(), "started": time.strftime(
                        "%Y-%m-%d %H:%M:%S", time.localtime(s.started_at)),
                })
        return out


STRIX_MANAGER = StrixManager()
