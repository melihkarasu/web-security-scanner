"""CVE-2026-162896 (OAuth2 Proxy 7.5.1 - 7.15.4 skip-auth bypass) birim ve entegrasyon testleri."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import tempfile
import threading
import unittest
import urllib.error

import active_scan_engine as ase
import auto_remediation
import iac_cicd_auditor
import sast_engine
import threat_intel as ti


class TestCVE2026162896(unittest.TestCase):
    def test_sast_flags_vulnerable_versions_and_skip_auth_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "go.mod"), "w", encoding="utf-8") as fh:
                fh.write(
                    "module example.com/gateway\n\n"
                    "require (\n"
                    "\tgithub.com/oauth2-proxy/oauth2-proxy/v7 v7.15.4\n"
                    ")\n"
                )
            with open(os.path.join(tmp, "docker-compose.yml"), "w", encoding="utf-8") as fh:
                fh.write(
                    "services:\n"
                    "  auth:\n"
                    "    image: quay.io/oauth2-proxy/oauth2-proxy:v7.14.2\n"
                    "    command:\n"
                    "      - --skip-auth-regex=^/public\n"
                )
            with open(os.path.join(tmp, "oauth2-proxy.cfg"), "w", encoding="utf-8") as fh:
                fh.write('skip_auth_routes = ["^/healthz"]\n')

            res = sast_engine.sast_scan_directory(tmp)
            by_file = {}
            for f in res["findings"]:
                by_file.setdefault(f["file"], set()).add(f["rule_id"])

            self.assertIn("OAUTH-003", by_file.get("go.mod", set()))
            self.assertIn("OAUTH-003", by_file.get("docker-compose.yml", set()))
            self.assertIn("OAUTH-004", by_file.get("docker-compose.yml", set()))
            self.assertIn("OAUTH-004", by_file.get("oauth2-proxy.cfg", set()))

    def test_sast_does_not_flag_patched_or_earlier_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "go.mod"), "w", encoding="utf-8") as fh:
                fh.write(
                    "module example.com/gateway\n\n"
                    "require (\n"
                    "\tgithub.com/oauth2-proxy/oauth2-proxy/v7 v7.15.5\n"
                    ")\n"
                )
            with open(os.path.join(tmp, "docker-compose.yml"), "w", encoding="utf-8") as fh:
                fh.write(
                    "services:\n"
                    "  auth-ok1:\n"
                    "    image: quay.io/oauth2-proxy/oauth2-proxy:v7.15.6\n"
                    "  auth-ok2:\n"
                    "    image: quay.io/oauth2-proxy/oauth2-proxy:v7.5.0\n"
                )

            res = sast_engine.sast_scan_directory(tmp)
            oauth3 = [f for f in res["findings"] if f["rule_id"] == "OAUTH-003"]
            self.assertEqual(oauth3, [])

    def test_check_dependencies_osv_local_go_advisory_offline_and_online(self):
        orig_osv = sast_engine._osv_query
        try:
            # 1) Offline / network failure still flags v7.5.1 and v7.15.4 via local Go advisory
            def fail_osv(name, ecosystem, version):
                raise urllib.error.URLError("offline")

            sast_engine._osv_query = fail_osv
            for vuln_ver in ("v7.5.1", "v7.15.4"):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, "go.mod"), "w", encoding="utf-8") as fh:
                        fh.write(
                            "module example.com/app\n"
                            f"require github.com/oauth2-proxy/oauth2-proxy/v7 {vuln_ver}\n"
                        )
                    res = sast_engine.check_dependencies_osv(tmp)
                    self.assertTrue(res["analyzed"])
                    self.assertEqual(res["checked"], 1)
                    self.assertEqual(len(res["vulnerable"]), 1)
                    vuln_ids = [v["id"] for v in res["vulnerable"][0]["vulns"]]
                    self.assertIn("CVE-2026-162896", vuln_ids)

            # 2) Online empty OSV response still flags v7.15.4; deduplicates when OSV includes alias
            sast_engine._osv_query = lambda n, e, v: {
                "vulns": [{"id": "GHSA-63jm-59jj-478j", "aliases": ["CVE-2026-162896"], "summary": "dup"}]
            }
            with tempfile.TemporaryDirectory() as tmp:
                with open(os.path.join(tmp, "go.mod"), "w", encoding="utf-8") as fh:
                    fh.write("module example.com/app\nrequire github.com/oauth2-proxy/oauth2-proxy/v7 v7.15.4\n")
                res_dedup = sast_engine.check_dependencies_osv(tmp)
                vuln_ids = [v["id"] for v in res_dedup["vulnerable"][0]["vulns"]]
                self.assertEqual(vuln_ids, ["CVE-2026-162896"])

            sast_engine._osv_query = lambda n, e, v: {"vulns": []}
            with tempfile.TemporaryDirectory() as tmp:
                with open(os.path.join(tmp, "go.mod"), "w", encoding="utf-8") as fh:
                    fh.write("module example.com/app\nrequire github.com/oauth2-proxy/oauth2-proxy/v7 v7.15.4\n")
                res_empty = sast_engine.check_dependencies_osv(tmp)
                vuln_ids = [v["id"] for v in res_empty["vulnerable"][0]["vulns"]]
                self.assertIn("CVE-2026-162896", vuln_ids)

            # 3) Patched v7.15.5 is not flagged
            with tempfile.TemporaryDirectory() as tmp:
                with open(os.path.join(tmp, "go.mod"), "w", encoding="utf-8") as fh:
                    fh.write("module example.com/app\nrequire github.com/oauth2-proxy/oauth2-proxy/v7 v7.15.5\n")
                res_ok = sast_engine.check_dependencies_osv(tmp)
                self.assertEqual(res_ok["vulnerable"], [])
        finally:
            sast_engine._osv_query = orig_osv

    def test_iac_cicd_auditor_detects_compose_and_k8s_without_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "docker-compose.yml"), "w", encoding="utf-8") as fh:
                fh.write(
                    "services:\n"
                    "  oauth2-proxy:\n"
                    "    image: quay.io/oauth2-proxy/oauth2-proxy:v7.15.4\n"
                    "    command: ['--skip-auth-route=^/healthz']\n"
                )
            with open(os.path.join(tmp, "deploy.yaml"), "w", encoding="utf-8") as fh:
                fh.write(
                    "apiVersion: apps/v1\n"
                    "kind: Deployment\n"
                    "spec:\n"
                    "  template:\n"
                    "    spec:\n"
                    "      containers:\n"
                    "        - name: proxy\n"
                    "          image: quay.io/oauth2-proxy/oauth2-proxy:v7.15.4\n"
                )
            with open(os.path.join(tmp, "deploy-patched.yaml"), "w", encoding="utf-8") as fh:
                fh.write(
                    "apiVersion: apps/v1\n"
                    "kind: Deployment\n"
                    "spec:\n"
                    "  template:\n"
                    "    spec:\n"
                    "      containers:\n"
                    "        - name: proxy\n"
                    "          image: quay.io/oauth2-proxy/oauth2-proxy:v7.15.5\n"
                )

            res = iac_cicd_auditor.audit_iac_directory(tmp)
            proxy_hits = [f for f in res["findings"] if f["rule_id"] == "IAC-PROXY-001"]
            self.assertEqual(len(proxy_hits), 2)
            by_file = {f["file"]: f for f in proxy_hits}
            self.assertIn("docker-compose.yml", by_file)
            self.assertIn("[skip-auth aktif]", by_file["docker-compose.yml"]["title"])
            self.assertEqual(by_file["docker-compose.yml"]["severity"], "KRİTİK")
            self.assertIn("deploy.yaml", by_file)
            self.assertNotIn("deploy-patched.yaml", by_file)

    def test_threat_intel_extracts_and_flags_oauth2_proxy(self):
        orig_env = dict(os.environ)
        orig_http = ti._http_json
        orig_spacing = ti.NVD_SPACING_NO_KEY
        try:
            os.environ["WSS_HISTORY_DB"] = os.path.join(tempfile.mkdtemp(prefix="wss-ti-op-"), "c.sqlite3")
            ti.NVD_SPACING_NO_KEY = 0
            ti._http_json = lambda url, data=None, headers=None, timeout=20: {"vulnerabilities": []}

            comps_hdr = ti.extract_components({"Server": "oauth2-proxy/7.15.4"}, "")
            self.assertEqual(len(comps_hdr), 1)
            self.assertEqual(comps_hdr[0]["key"], "oauth2-proxy")
            self.assertEqual(comps_hdr[0]["local_vulns"][0]["id"], "CVE-2026-162896")

            comps_html = ti.extract_components({}, "<footer>OAuth2 Proxy version v7.12.0</footer>")
            self.assertEqual(len(comps_html), 1)
            self.assertEqual(comps_html[0]["key"], "oauth2-proxy")
            self.assertEqual(comps_html[0]["version"], "7.12.0")

            comps_ok = ti.extract_components({"Server": "oauth2-proxy/7.15.5"}, "")
            self.assertEqual(len(comps_ok), 1)
            self.assertNotIn("local_vulns", comps_ok[0])

            findings, _summary = ti.run_threat_intel({"Server": "oauth2-proxy/7.15.4"}, "")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["severity"], "KRİTİK")
            self.assertIn("CVE-2026-162896", findings[0]["evidence"])
        finally:
            ti._http_json = orig_http
            ti.NVD_SPACING_NO_KEY = orig_spacing
            os.environ.clear()
            os.environ.update(orig_env)

    def test_passive_deep_headers_flags_vulnerable_oauth2_proxy(self):
        current_server = ["oauth2-proxy/v7.15.4"]

        class _HdrHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def version_string(self):
                return current_server[0]

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ok")

            def do_HEAD(self):
                self.send_response(200)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _HdrHandler)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            f_vuln = ase.test_deep_headers(base)
            self.assertTrue(any("CVE-2026-162896" in f.get("title", "") for f in f_vuln))

            current_server[0] = "oauth2-proxy/v7.15.5"
            f_ok = ase.test_deep_headers(base)
            self.assertFalse(any("CVE-2026-162896" in f.get("title", "") for f in f_ok))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_auto_remediation_upgrades_oauth2_proxy_and_verifies_closed(self):
        src = (
            "services:\n"
            "  auth:\n"
            "    image: quay.io/oauth2-proxy/oauth2-proxy:v7.15.4-alpine\n"
        )
        finding = {
            "rule_id": "OAUTH-003",
            "title": "CVE-2026-162896",
            "file": "docker-compose.yml",
            "line": 3,
            "severity": "KRİTİK",
            "cwe": "CWE-180",
        }
        patch = auto_remediation.generate_and_verify_patch(finding, src, file_path="docker-compose.yml")
        self.assertTrue(patch["verified"], patch)
        self.assertTrue(patch["verified_closed"], patch)
        self.assertIn("v7.15.5-alpine", patch["replacement_text"])

        go_src = (
            "module example.com/gateway\n"
            "require github.com/oauth2-proxy/oauth2-proxy/v7 v7.15.4\n"
        )
        go_finding = {
            "rule_id": "OAUTH-003",
            "title": "CVE-2026-162896",
            "file": "go.mod",
            "line": 2,
            "severity": "KRİTİK",
            "cwe": "CWE-180",
        }
        go_patch = auto_remediation.generate_and_verify_patch(go_finding, go_src, file_path="go.mod")
        self.assertTrue(go_patch["verified"], go_patch)
        self.assertTrue(go_patch["verified_closed"], go_patch)
        self.assertIn("v7.15.5", go_patch["replacement_text"])


if __name__ == "__main__":
    unittest.main()
