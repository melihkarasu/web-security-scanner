"""31 Aralik 2026 / 1 Ocak 2027 Upstream Radar guvenlik guncellemesi birim testleri."""
import json
import os
import tempfile
import unittest
import urllib.error

import auto_remediation
import deep_sast_engine
import js_cve_scanner
import policy_checkpoint
import sast_engine
import strix_engine


class TestRadarJan2027Updates(unittest.TestCase):
    def test_osv_local_npm_advisories_offline_and_online_dedup(self):
        orig_osv = sast_engine._osv_query
        try:
            def fail_osv(name, ecosystem, version):
                raise urllib.error.URLError("offline")

            sast_engine._osv_query = fail_osv
            vuln_cases = {
                "ws": [
                    ("5.2.9", {"CVE-2026-162250", "CVE-2026-162251"}),
                    ("6.2.8", {"CVE-2026-162250", "CVE-2026-162251"}),
                    ("7.5.15", {"CVE-2026-162250", "CVE-2026-162251"}),
                    ("8.23.3", {"CVE-2026-162250", "CVE-2026-162251"}),
                    ("8.23.1", {"CVE-2026-162250", "CVE-2026-162251", "CVE-2026-162252", "CVE-2026-162253"}),
                ],
                "minimatch": [
                    ("11.0.10", {"CVE-2026-162208", "CVE-2026-162209"}),
                    ("11.0.22", {"CVE-2026-162208"}),
                ],
                "@isaacs/nonrecursive-glob-match": [
                    ("1.1.10", {"CVE-2026-162208"}),
                ],
                "glob": [
                    ("14.0.6", {"CVE-2026-162270", "CVE-2026-162268"}),
                    ("15.0.13", {"CVE-2026-162268"}),
                ],
            }
            for pkg, cases in vuln_cases.items():
                for ver, expected_cves in cases:
                    with tempfile.TemporaryDirectory() as tmp:
                        with open(os.path.join(tmp, "package.json"), "w", encoding="utf-8") as fh:
                            json.dump({"dependencies": {pkg: ver}}, fh)
                        res = sast_engine.check_dependencies_osv(tmp)
                        self.assertEqual(len(res["vulnerable"]), 1, f"{pkg}@{ver}")
                        got_ids = {v["id"] for v in res["vulnerable"][0]["vulns"]}
                        for ec in expected_cves:
                            self.assertIn(ec, got_ids, f"{pkg}@{ver} missing {ec}")

            clean_cases = {
                "ws": ["5.2.10", "6.2.9", "7.5.16", "8.23.4"],
                "minimatch": ["10.4.5", "11.0.23"],
                "@isaacs/nonrecursive-glob-match": ["1.1.11"],
                "glob": ["8.1.0", "15.0.14"],
            }
            for pkg, vers in clean_cases.items():
                for ver in vers:
                    with tempfile.TemporaryDirectory() as tmp:
                        with open(os.path.join(tmp, "package.json"), "w", encoding="utf-8") as fh:
                            json.dump({"dependencies": {pkg: ver}}, fh)
                        res = sast_engine.check_dependencies_osv(tmp)
                        self.assertEqual(res["vulnerable"], [], f"{pkg}@{ver} should be clean")

            # Online deduplication via GHSA alias
            sast_engine._osv_query = lambda n, e, v: {
                "vulns": [
                    {"id": "GHSA-8862-65x6-997w", "aliases": ["CVE-2026-162250"], "summary": "dup"},
                ]
            }
            with tempfile.TemporaryDirectory() as tmp:
                with open(os.path.join(tmp, "package.json"), "w", encoding="utf-8") as fh:
                    json.dump({"dependencies": {"ws": "8.23.3"}}, fh)
                res = sast_engine.check_dependencies_osv(tmp)
                ids = [v["id"] for v in res["vulnerable"][0]["vulns"]]
                self.assertEqual(ids.count("CVE-2026-162250"), 1)
                self.assertNotIn("GHSA-8862-65x6-997w", ids)
        finally:
            sast_engine._osv_query = orig_osv

    def test_js_cve_scanner_manifests_and_code_sast(self):
        pkg_json = json.dumps({
            "dependencies": {
                "ws": "8.23.3",
                "minimatch": "11.0.22",
                "@isaacs/nonrecursive-glob-match": "1.1.10",
                "glob": "15.0.13",
            }
        })
        f_pkg = js_cve_scanner.scan_file_for_js_cves("package.json", pkg_json, allow_network=False)
        self.assertEqual({f["rule_id"] for f in f_pkg}, {"SCA-ADV-051", "SCA-ADV-052", "SCA-ADV-053", "SCA-ADV-054"})

        lock_json = json.dumps({
            "packages": {
                "node_modules/ws": {"version": "7.5.15"},
                "node_modules/minimatch": {"version": "11.0.18"},
                "node_modules/glob": {"version": "15.0.4"},
            }
        })
        f_lock = js_cve_scanner.scan_file_for_js_cves("package-lock.json", lock_json, allow_network=False)
        self.assertTrue({"SCA-ADV-051", "SCA-ADV-052", "SCA-ADV-054"}.issubset({f["rule_id"] for f in f_lock}))

        pnpm_lock = (
            "packages:\n"
            "  /ws@6.2.8:\n"
            "    resolution: {integrity: sha512-abc}\n"
            "  /minimatch@11.0.18:\n"
            "    resolution: {integrity: sha512-def}\n"
            "  /glob@15.0.4:\n"
            "    resolution: {integrity: sha512-ghi}\n"
        )
        f_pnpm = js_cve_scanner.scan_file_for_js_cves("pnpm-lock.yaml", pnpm_lock, allow_network=False)
        self.assertTrue({"SCA-ADV-051", "SCA-ADV-052", "SCA-ADV-054"}.issubset({f["rule_id"] for f in f_pnpm}))

        bad_glob_js = 'glob("**/*", { includeChildMatches: false, ignore: [`${dir}/**`] });'
        f_code = js_cve_scanner.scan_file_for_js_cves("src/scan.js", bad_glob_js, allow_network=False)
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-055" for f in f_code))

        safe_glob_js = 'glob("**/*", { includeChildMatches: false, ignore: [`${minimatch.escape(dir)}/**`] });'
        f_safe = js_cve_scanner.scan_file_for_js_cves("src/scan.js", safe_glob_js, allow_network=False)
        self.assertFalse(any(f["rule_id"] == "SCA-ADV-055" for f in f_safe))

    def test_ws_sec_002_and_auto_remediation(self):
        vuln_ws = 'const wss = new WebSocketServer({ port: 8080 });\n'
        safe_ws = 'const wss = new WebSocketServer({ port: 8080, maxPayload: 1048576, perMessageDeflate: false });\n'

        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "ws_server.js"), "w", encoding="utf-8") as fh:
                fh.write(vuln_ws)
            res = sast_engine.sast_scan_directory(tmp)
            ws_hits = [f for f in res["findings"] if f["rule_id"] == "WS-SEC-002"]
            self.assertEqual(len(ws_hits), 1)
            patch = auto_remediation.generate_and_verify_patch(ws_hits[0], vuln_ws, file_path="ws_server.js")
            self.assertTrue(patch["verified"], patch)
            self.assertTrue(patch["verified_closed"], patch)
            self.assertIn("maxPayload: 1048576", patch["replacement_text"])

        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "ws_server.js"), "w", encoding="utf-8") as fh:
                fh.write(safe_ws)
            res = sast_engine.sast_scan_directory(tmp)
            self.assertFalse(any(f["rule_id"] == "WS-SEC-002" for f in res["findings"]))

        pkg_src = '{\n  "dependencies": {\n    "ws": "^8.23.3",\n    "minimatch": "11.0.18",\n    "glob": "15.0.13"\n  }\n}\n'
        for line_no, rule_id, expected in (
            (3, "SCA-ADV-051", "8.23.4"),
            (4, "SCA-ADV-052", "11.0.23"),
            (5, "SCA-ADV-054", "15.0.14"),
        ):
            patch = auto_remediation.generate_and_verify_patch(
                {"rule_id": rule_id, "title": rule_id, "file": "package.json", "line": line_no, "severity": "YÜKSEK"},
                pkg_src,
                file_path="package.json",
            )
            self.assertTrue(patch["verified"], patch)
            self.assertTrue(patch["verified_closed"], patch)
            self.assertIn(expected, patch["replacement_text"])

    def test_strix_resume_mount_guard_and_readonly_records(self):
        with tempfile.TemporaryDirectory() as base:
            run_dir = os.path.join(base, "strix_abc", "strix_runs", "run_1")
            clone_dir = os.path.join(base, "strix_abc", "clones", "repo")
            os.makedirs(run_dir, exist_ok=True)
            os.makedirs(clone_dir, exist_ok=True)

            def _write_run(payload):
                with open(os.path.join(run_dir, "run.json"), "w", encoding="utf-8") as fh:
                    json.dump(payload, fh)

            _write_run({"targets_info": [{"original": "https://example.com"}], "repo_path": clone_dir})
            ok = strix_engine.validate_strix_resume_mount_guard(run_dir, base)
            self.assertTrue(ok["valid"], ok)

            _write_run({"targets_info": [{"original": "/run/secrets"}], "repo_path": clone_dir})
            bad_run = strix_engine.validate_strix_resume_mount_guard(run_dir, base)
            self.assertFalse(bad_run["valid"])

            _write_run({"working_directory": "/etc"})
            bad_etc = strix_engine.validate_strix_resume_mount_guard(run_dir, base)
            self.assertFalse(bad_etc["valid"])

            _write_run({"repo_path": os.path.dirname(base)})
            bad_escape = strix_engine.validate_strix_resume_mount_guard(run_dir, base)
            self.assertFalse(bad_escape["valid"])

            _write_run({"mounts": [{"source": run_dir, "mode": "rw"}]})
            bad_rw = strix_engine.validate_strix_resume_mount_guard(run_dir, base)
            self.assertFalse(bad_rw["valid"])

            _write_run({"mounts": [{"source": run_dir, "mode": "ro"}]})
            ok_ro = strix_engine.validate_strix_resume_mount_guard(run_dir, base)
            self.assertTrue(ok_ro["valid"], ok_ro)
            self.assertTrue(ok_ro["readonly_run_records_required"])

            self.assertEqual(strix_engine.resolve_strix_mount_mode(run_dir, "rw"), "ro")
            with self.assertRaises(ValueError):
                strix_engine.resolve_strix_mount_mode("/run/docker.sock", "ro")

    def test_checkpoint_store_readonly_resume_and_immutable_done(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "chk.sqlite3")
            store = policy_checkpoint.ScanCheckpointStore(db_path=db)
            store.mark_module("scan_1", "https://example.com/", "sqli", status="done", findings=[{"title": "SQLi-1"}])

            # Same normalized target passes
            self.assertTrue(store.verify_resume_target("scan_1", "https://EXAMPLE.COM"))
            # Different target blocked
            with self.assertRaises(ValueError):
                store.verify_resume_target("scan_1", "https://other.example")
            with self.assertRaises(ValueError):
                store.mark_module("scan_1", "https://other.example", "xss", status="done", findings=[])

            # Immutable finalized record preserved when allow_overwrite=False
            store.mark_module("scan_1", "https://example.com", "sqli", status="done", findings=[{"title": "TAMPERED"}])
            self.assertEqual(store.load_findings("scan_1"), [{"title": "SQLi-1"}])

            # Explicit allow_overwrite=True updates record
            store.mark_module(
                "scan_1", "https://example.com", "sqli", status="done",
                findings=[{"title": "UPDATED"}], allow_overwrite=True,
            )
            self.assertEqual(store.load_findings("scan_1"), [{"title": "UPDATED"}])


if __name__ == "__main__":
    unittest.main()
