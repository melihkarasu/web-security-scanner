#!/usr/bin/env python3
"""
policy_checkpoint.py — SQLite WAL Tarama Kontrol Noktalari (Checkpoint/Resume)
ve Policy-as-Code (wss-policy.toml + wss-baseline.json) CI/CD Kapisi.

Sifir dis bagimlilik (Python 3.12+ stdlib tomllib + sqlite3 WAL).
"""

import json
import os
import sqlite3
import time
import tomllib
import urllib.parse

from scan_history import finding_fingerprint

APP_DIR = os.path.dirname(os.path.abspath(__file__))


def _default_checkpoint_db():
    custom = os.environ.get("WSS_CHECKPOINT_DB", "").strip()
    return custom or os.path.join(APP_DIR, "data", "scan_checkpoints.sqlite3")


def _normalize_target(target):
    raw = str(target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        p = urllib.parse.urlparse(raw)
        path = (p.path or "").rstrip("/")
        return f"{p.scheme.lower()}://{p.netloc.lower()}{path}"
    return raw.rstrip("/")


class ScanCheckpointStore:
    """SQLite WAL uzerinde modul bazli tarama durumunu saklayarak kesintiden kurtarma saglar."""

    def __init__(self, db_path=None):
        self.db_path = db_path or _default_checkpoint_db()

    def _connect(self):
        d = os.path.dirname(self.db_path) or "."
        if not os.path.isdir(d):
            os.makedirs(d, mode=0o700, exist_ok=True)
        if os.name != "nt" and not os.path.exists(self.db_path):
            fd = os.open(self.db_path, os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd)
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS scan_checkpoints ("
            " scan_id TEXT NOT NULL,"
            " target TEXT NOT NULL,"
            " module TEXT NOT NULL,"
            " status TEXT NOT NULL,"
            " findings_json TEXT NOT NULL,"
            " updated_at INTEGER NOT NULL,"
            " PRIMARY KEY (scan_id, module))"
        )
        conn.commit()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass
        return conn

    def _connect_ro(self):
        abs_path = os.path.abspath(self.db_path).replace("\\", "/")
        uri_path = urllib.parse.quote(abs_path, safe="/:")
        conn = sqlite3.connect(f"file:{uri_path}?mode=ro", uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def verify_resume_target(self, scan_id, expected_target):
        """Resume edilen scan_id kaydinin beklenen hedefle eslestigini salt-okunur dogrular."""
        if not os.path.isfile(self.db_path):
            return True
        norm_expected = _normalize_target(expected_target)
        conn = self._connect_ro()
        try:
            rows = conn.execute(
                "SELECT DISTINCT target FROM scan_checkpoints WHERE scan_id = ?",
                (str(scan_id),),
            ).fetchall()
        except sqlite3.OperationalError:
            return True
        finally:
            conn.close()
        for r in rows:
            rec_target = _normalize_target(r["target"])
            if rec_target and norm_expected and rec_target != norm_expected:
                raise ValueError(
                    f"Checkpoint hedef uyusmazligi (scan_id={scan_id}): beklenen={norm_expected}, kayitli={rec_target}"
                )
        return True

    def mark_module(self, scan_id, target, module, status="done", findings=None, allow_overwrite=False):
        conn = self._connect()
        try:
            norm_target = _normalize_target(target)
            existing = conn.execute(
                "SELECT DISTINCT target FROM scan_checkpoints WHERE scan_id = ?",
                (str(scan_id),),
            ).fetchall()
            for r in existing:
                rec_target = _normalize_target(r["target"])
                if rec_target and norm_target and rec_target != norm_target:
                    raise ValueError(
                        f"Checkpoint hedef degistirilemez (scan_id={scan_id}): kayitli={rec_target}, yeni={norm_target}"
                    )
            if allow_overwrite:
                conn.execute(
                    "INSERT INTO scan_checkpoints (scan_id, target, module, status, findings_json, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(scan_id, module) DO UPDATE SET "
                    "status=excluded.status, findings_json=excluded.findings_json, updated_at=excluded.updated_at",
                    (str(scan_id), str(target), str(module), str(status),
                     json.dumps(findings or [], ensure_ascii=False), int(time.time())),
                )
            else:
                conn.execute(
                    "INSERT INTO scan_checkpoints (scan_id, target, module, status, findings_json, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(scan_id, module) DO UPDATE SET "
                    "status=excluded.status, findings_json=excluded.findings_json, updated_at=excluded.updated_at "
                    "WHERE scan_checkpoints.status != 'done'",
                    (str(scan_id), str(target), str(module), str(status),
                     json.dumps(findings or [], ensure_ascii=False), int(time.time())),
                )
            conn.commit()
        finally:
            conn.close()

    def completed_modules(self, scan_id):
        if not os.path.isfile(self.db_path):
            return set()
        conn = self._connect_ro()
        try:
            rows = conn.execute(
                "SELECT module FROM scan_checkpoints WHERE scan_id = ? AND status = 'done'",
                (str(scan_id),),
            ).fetchall()
            return {r["module"] for r in rows}
        except sqlite3.OperationalError:
            return set()
        finally:
            conn.close()

    def load_findings(self, scan_id):
        if not os.path.isfile(self.db_path):
            return []
        conn = self._connect_ro()
        try:
            rows = conn.execute(
                "SELECT findings_json FROM scan_checkpoints WHERE scan_id = ? AND status = 'done'",
                (str(scan_id),),
            ).fetchall()
            out = []
            for r in rows:
                try:
                    items = json.loads(r["findings_json"])
                    if isinstance(items, list):
                        out.extend(items)
                except ValueError:
                    pass
            return out
        except sqlite3.OperationalError:
            return []
        finally:
            conn.close()

    def list_scans(self, limit=20):
        if not os.path.isfile(self.db_path):
            return []
        conn = self._connect_ro()
        try:
            rows = conn.execute(
                "SELECT scan_id, target, COUNT(*) AS modules_done, MAX(updated_at) AS updated_at "
                "FROM scan_checkpoints WHERE status = 'done' "
                "GROUP BY scan_id, target ORDER BY updated_at DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.OperationalError:
            return []
        finally:
            conn.close()

    def delete_scan(self, scan_id):
        if not os.path.isfile(self.db_path):
            return 0
        conn = self._connect()
        try:
            cur = conn.execute("DELETE FROM scan_checkpoints WHERE scan_id = ?", (str(scan_id),))
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()


def _sev_key(sev):
    s = str(sev or "").upper()
    if s in ("KRİTİK", "KRITIK", "CRITICAL"):
        return "critical"
    if s in ("YÜKSEK", "YUKSEK", "HIGH"):
        return "high"
    if s in ("ORTA", "MEDIUM"):
        return "medium"
    if s in ("DÜŞÜK", "DUSUK", "LOW"):
        return "low"
    return "info"


def evaluate_policy(findings, policy_toml_str=None, policy_path=None,
                    baseline_data=None, baseline_path=None, kev_ids=None):
    """wss-policy.toml ve wss-baseline.json'a gore CI/CD kapisini degerlendirir (exit_code 0 veya 1)."""
    policy = {}
    if policy_toml_str:
        policy = tomllib.loads(policy_toml_str)
    elif policy_path and os.path.isfile(policy_path):
        with open(policy_path, "rb") as fh:
            policy = tomllib.load(fh)

    suppressed_fps = set()
    bdata = baseline_data
    if bdata is None and baseline_path and os.path.isfile(baseline_path):
        with open(baseline_path, "r", encoding="utf-8") as fh:
            bdata = json.load(fh)
    if isinstance(bdata, dict):
        suppressed_fps = {str(x) for x in (bdata.get("fingerprints") or []) if x}
    elif isinstance(bdata, list):
        suppressed_fps = {str(x) for x in bdata if x}

    kev_set = {str(x).upper() for x in (kev_ids or []) if x}
    thresholds = policy.get("thresholds") if isinstance(policy.get("thresholds"), dict) else {}
    require_confirmed = bool(thresholds.get("require_confirmed", False))
    fail_on_kev = bool(thresholds.get("fail_on_kev", True))
    blocked_cwes = {str(x).upper() for x in (thresholds.get("blocked_cwes") or [])}
    blocked_rules = {str(x).upper() for x in (thresholds.get("blocked_rules") or [])}

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    suppressed_count = 0
    evaluated = []
    kev_hits = []
    violations = []

    for f in (findings or []):
        fp = finding_fingerprint(f)
        if fp in suppressed_fps:
            suppressed_count += 1
            continue
        if require_confirmed:
            verdict = str((f.get("triage") or {}).get("verdict") or f.get("verdict") or "").lower()
            if verdict and verdict != "confirmed" and f.get("verified") is not True:
                continue
        evaluated.append(f)
        sk = _sev_key(f.get("severity"))
        counts[sk] += 1

        rule_up = str(f.get("rule_id") or "").upper()
        cwe_up = str(f.get("cwe") or "").upper()
        if rule_up and rule_up in blocked_rules:
            violations.append(f"Yasaklı kural tetiklendi: {rule_up}")
        if cwe_up and cwe_up in blocked_cwes:
            violations.append(f"Yasaklı CWE tespit edildi: {cwe_up}")
        blob = " ".join(str(f.get(k) or "") for k in ("title", "rule_id", "evidence", "cve")).upper()
        for kid in kev_set:
            if kid in blob and kid not in kev_hits:
                kev_hits.append(kid)

    for sk, limit_key in (("critical", "max_critical"), ("high", "max_high"), ("medium", "max_medium")):
        if limit_key in thresholds and counts[sk] > int(thresholds[limit_key]):
            violations.append(f"{sk.upper()} eşiği aşıldı: {counts[sk]} > {int(thresholds[limit_key])}")
    if fail_on_kev and kev_hits:
        violations.append(f"CISA KEV aktif istismar eşleşmesi: {', '.join(kev_hits)}")

    passed = len(violations) == 0
    return {
        "passed": passed,
        "exit_code": 0 if passed else 1,
        "counts": counts,
        "evaluated_count": len(evaluated),
        "suppressed_count": suppressed_count,
        "kev_hits": kev_hits,
        "violations": violations,
    }
