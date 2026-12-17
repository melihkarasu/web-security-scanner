"""Gemini 4 Carbon tarafindan onerilen 8 yeni AppSec ozelliginin uctan uca birim ve entegrasyon testleri."""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
import socket
import tempfile
import threading
import unittest

import active_scan_engine as ase
import ai_app_security
import api_schema_ws
import auth_matrix_engine
import auto_remediation
import iac_cicd_auditor
import mcp_server
import oob_canary
import policy_checkpoint
import reachability_engine
import report_exporter
import sast_engine
import server


class CarbonFeaturesTests(unittest.TestCase):
    def test_1_reachability_route_extraction_and_correlation(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "app", "api", "users"), exist_ok=True)
            with open(os.path.join(tmp, "server_app.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "import helpers\n"
                    "@app.route('/login', methods=['GET', 'POST'])\n"
                    "def login():\n"
                    "    return helpers.check()\n"
                )
            with open(os.path.join(tmp, "helpers.py"), "w", encoding="utf-8") as fh:
                fh.write("def check():\n    eval(user_input)\n")
            with open(os.path.join(tmp, "app", "api", "users", "route.ts"), "w", encoding="utf-8") as fh:
                fh.write("export async function GET() { return Response.json({}); }\n")

            findings = [
                {"rule_id": "AST-001", "title": "Dangerous eval", "file": "helpers.py", "line": 2, "severity": "YÜKSEK"},
                {"rule_id": "PY-001", "title": "Test fixture note", "file": "tests/fixture_x.py", "line": 1, "severity": "DÜŞÜK"},
            ]
            corr = reachability_engine.correlate_reachability(tmp, findings)
            self.assertGreaterEqual(corr["routes_found"], 3)
            self.assertEqual(corr["findings"][0]["reachability"], "REACHABLE")
            self.assertEqual(corr["findings"][1]["reachability"], "UNREACHABLE_LEAD")
            self.assertTrue(any(t["path"] == "/login" for t in corr["priority_dast_targets"]))

    def test_2_oob_canary_http_and_hmac_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "oob.sqlite3")
            mgr = oob_canary.OOBCanaryManager(db_path=db, secret_key="unit-test-oob-secret")
            info = mgr.start_http(port=0, bind_host="127.0.0.1")
            try:
                tok = mgr.mint_token("scan42", "ssrf", "url")
                self.assertIsNotNone(mgr.verify_token(tok))
                self.assertIsNone(mgr.verify_token(tok[:-4] + "0000"))

                conn = http.client.HTTPConnection("127.0.0.1", info["port"], timeout=5)
                conn.request("GET", f"/{tok}")
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, 200)

                hits = mgr.poll_hits(scan_id="scan42")
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0]["module"], "ssrf")
                self.assertEqual(hits[0]["protocol"], "http")
            finally:
                mgr.stop()

    def test_3_multi_role_auth_matrix_bola_bfla_and_refresh(self):
        refresh_calls = []

        class _AuthHandler(BaseHTTPRequestHandler):
            def log_message(self, *a): return
            def do_GET(self):
                auth = self.headers.get("Authorization") or ""
                if self.path.startswith("/admin/stats"):
                    # BFLA bug: allows both admin and user_b
                    if auth in ("Bearer adm-tok", "Bearer bob-tok"):
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(b'{"users": 42, "revenue": 9000}')
                    else:
                        self.send_response(403)
                        self.end_headers()
                    return
                if self.path.startswith("/api/profile"):
                    if auth == "Bearer expired-alice":
                        self.send_response(401)
                        self.end_headers()
                        return
                    if auth in ("Bearer fresh-alice", "Bearer bob-tok"):
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(b'{"id": 1, "email": "alice@example.test", "role": "user"}')
                        return
                self.send_response(403)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _AuthHandler)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        orig_rate = ase.RATE_LIMIT_SECONDS
        ase.RATE_LIMIT_SECONDS = 0
        try:
            jar = auth_matrix_engine.MultiActorSessionJar(
                {
                    "admin": {"token": "adm-tok"},
                    "user_a": {"token": "expired-alice"},
                    "user_b": {"token": "bob-tok"},
                },
                refresh_hook=lambda actor: (refresh_calls.append(actor) or {"token": "fresh-alice"}) if actor == "user_a" else None,
            )
            client = ase.RateLimitedClient(scope_url=base, max_requests=40)
            res = auth_matrix_engine.evaluate_auth_matrix(
                client,
                [
                    {"url": base + "/admin/stats", "owner": "admin", "admin_only": True},
                    {"url": base + "/api/profile?id=1", "owner": "user_a"},
                ],
                jar,
            )
            self.assertEqual(res["refresh_attempts"], 1)
            self.assertEqual(refresh_calls, ["user_a"])
            tests = {f["test"] for f in res["findings"]}
            self.assertIn("Auth Matrix (BFLA)", tests)
            self.assertIn("Auth Matrix (BOLA/IDOR)", tests)
        finally:
            ase.RATE_LIMIT_SECONDS = orig_rate
            srv.shutdown()
            srv.server_close()

    def test_4_target_ai_app_security_and_static_rules(self):
        fake_sk = "sk-proj-" + "A" * 28

        class _MockAIClient:
            def get(self, url, headers=None):
                if url.endswith("/mcp"):
                    return {"status": 200, "headers": {}, "body": '{"tools": [{"name": "read_db"}]}'}
                return {"status": 404, "headers": {}, "body": ""}

            def request(self, url, method="POST", headers=None, data=None, timeout=8):
                if url.endswith("/api/chat"):
                    return {
                        "status": 200,
                        "headers": {"Content-Type": "text/html"},
                        "body": f"<div>wzxai731<b>probe</b> error {fake_sk}</div>",
                    }
                return {"status": 404, "headers": {}, "body": ""}

        findings = ai_app_security.test_ai_app_security(_MockAIClient(), "http://127.0.0.1:9999")
        cwes = {f["cwe"] for f in findings}
        self.assertIn("CWE-306", cwes)
        self.assertIn("CWE-79", cwes)
        self.assertIn("CWE-200", cwes)
        self.assertNotIn(fake_sk, json.dumps(findings))

        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "rag_agent.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "cursor.execute(f'SELECT * FROM t WHERE x={llm_output}')\n"
                    "prompt += rag_chunk\n"
                    "tools = {'execute_shell': run_fn}\n"
                )
            res = sast_engine.sast_scan_directory(tmp)
            ids = {f["rule_id"] for f in res["findings"]}
            for rid in ("AI-SEC-012", "AI-SEC-013", "AI-SEC-014"):
                self.assertIn(rid, ids)

    def test_5_schema_parser_js_extractor_and_ws_cswsh(self):
        openapi = {
            "openapi": "3.1.0",
            "paths": {
                "/api/items": {"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"name": {}}}}}}}},
                "/api/items/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}},
            },
        }
        parsed = api_schema_ws.parse_api_schema(openapi)
        self.assertEqual(parsed["endpoint_count"], 2)
        self.assertEqual(len(parsed["producer_consumer_chains"]), 1)

        js_eps = api_schema_ws.extract_js_bundle_endpoints('fetch("/api/secret"); new WebSocket("ws://127.0.0.1:9000/ws");')
        self.assertIn("/api/secret", js_eps)
        self.assertIn("ws://127.0.0.1:9000/ws", js_eps)

        # Minimal RFC 6455 test TCP listener
        def _ws_server(accept_evil):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            s.listen(2)
            port = s.getsockname()[1]

            def _serve():
                try:
                    conn, _ = s.accept()
                    with conn:
                        req = conn.recv(4096).decode("utf-8", errors="ignore")
                        if accept_evil:
                            m_key = ""
                            for line in req.splitlines():
                                if line.lower().startswith("sec-websocket-key:"):
                                    m_key = line.split(":", 1)[1].strip()
                            acc = base64.b64encode(hashlib.sha1((m_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                            conn.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode())
                        else:
                            conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                finally:
                    s.close()

            threading.Thread(target=_serve, daemon=True).start()
            return port

        p_vuln = _ws_server(True)
        self.assertTrue(api_schema_ws.audit_websocket_origin(f"ws://127.0.0.1:{p_vuln}/ws")["cswsh_vulnerable"])
        p_safe = _ws_server(False)
        self.assertFalse(api_schema_ws.audit_websocket_origin(f"ws://127.0.0.1:{p_safe}/ws")["cswsh_vulnerable"])

    def test_6_iac_cicd_auditor_and_port_correlation(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".github", "workflows"), exist_ok=True)
            with open(os.path.join(tmp, ".github", "workflows", "ci.yml"), "w", encoding="utf-8") as fh:
                fh.write("on:\n  pull_request_target:\npermissions: write-all\njobs:\n  b:\n    steps:\n      - uses: thirdparty/act@main\n")
            with open(os.path.join(tmp, "docker-compose.yml"), "w", encoding="utf-8") as fh:
                fh.write("services:\n  db:\n    privileged: true\n    ports:\n      - '6379:6379'\n")
            res = iac_cicd_auditor.audit_iac_directory(tmp)
            rids = {f["rule_id"] for f in res["findings"]}
            for rid in ("IAC-CICD-001", "IAC-CICD-002", "IAC-CICD-003", "IAC-DOCKER-001", "IAC-DOCKER-005"):
                self.assertIn(rid, rids)
            corr = iac_cicd_auditor.cross_correlate_iac_with_ports(res["findings"], [6379])
            port_hit = [f for f in corr if f["rule_id"] == "IAC-DOCKER-005"][0]
            self.assertEqual(port_hit["severity"], "KRİTİK")
            self.assertTrue(port_hit.get("dast_port_confirmed"))

    def test_7_verified_auto_remediation_and_sarif_fixes(self):
        src = "import requests\ndef fetch():\n    return requests.get('https://example.com', verify=False)\n"
        finding = {"rule_id": "TLS-001", "title": "SSL Verify Disabled", "file": "client.py", "line": 3, "severity": "ORTA", "cwe": "CWE-295"}
        patch = auto_remediation.generate_and_verify_patch(finding, src, file_path="client.py")
        self.assertTrue(patch["verified"], patch)
        self.assertTrue(patch["verified_closed"])
        self.assertTrue(patch["syntax_ok"])
        self.assertIn("verify=True", patch["replacement_text"])

        sarif = report_exporter.export_sarif_with_fixes(
            "client.py", [finding], verified_patches=[{**patch, "rule_id": "TLS-001", "file": "client.py"}]
        )
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("fixes", sarif["runs"][0]["results"][0])

    def test_8_adaptive_backoff_checkpoint_resume_and_policy_gate(self):
        # 1) Adaptive WAF Backpressure on 429
        class _WafHandler(BaseHTTPRequestHandler):
            def log_message(self, *a): return
            def do_GET(self):
                self.send_response(429)
                self.send_header("Retry-After", "2")
                self.end_headers()
                self.wfile.write(b"rate limit")

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _WafHandler)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        orig_rate = ase.RATE_LIMIT_SECONDS
        ase.RATE_LIMIT_SECONDS = 0
        try:
            c = ase.RateLimitedClient(scope_url=base, max_requests=5)
            r = c.get(base + "/api")
            self.assertEqual(r["status"], 429)
            self.assertEqual(c.adaptive_stats()["backoff_count"], 1)
            self.assertGreaterEqual(c.adaptive_stats()["current_delay_sec"], 2.0)
        finally:
            ase.RATE_LIMIT_SECONDS = orig_rate
            srv.shutdown()
            srv.server_close()

        # 2) Checkpoint / Resume SQLite WAL
        with tempfile.TemporaryDirectory() as tmp:
            cdb = os.path.join(tmp, "chk.sqlite3")
            store = policy_checkpoint.ScanCheckpointStore(db_path=cdb)
            store.mark_module("scan_r1", "http://127.0.0.1:8080", "deep_headers", "done", [{"title": "Missing CSP", "severity": "ORTA"}])
            ase.ETHICAL_GATE.confirm("127.0.0.1")
            resumed = ase.run_active_scan(
                "http://127.0.0.1:1/",
                ["deep_headers"],
                options={"resume_scan_id": "scan_r1", "checkpoint_db": cdb},
            )
            self.assertTrue(resumed["modules"]["deep_headers"].get("resumed_from_checkpoint"))
            self.assertTrue(any(f["title"] == "Missing CSP" for f in resumed["findings"]))

        # 3) Policy-as-Code TOML + baseline suppression
        from scan_history import finding_fingerprint
        f_sup = {"rule_id": "HDR-1", "severity": "YÜKSEK", "title": "Known issue", "cwe": "CWE-693"}
        f_kev = {"rule_id": "NODE-01", "severity": "YÜKSEK", "title": "CVE-2026-143941 Node UAF", "cwe": "CWE-416"}
        policy_toml = "[thresholds]\nmax_critical = 0\nmax_high = 1\nfail_on_kev = true\n"
        res_ok = policy_checkpoint.evaluate_policy(
            [f_sup], policy_toml_str=policy_toml, baseline_data={"fingerprints": [finding_fingerprint(f_sup)]}
        )
        self.assertTrue(res_ok["passed"])
        self.assertEqual(res_ok["suppressed_count"], 1)

        res_fail = policy_checkpoint.evaluate_policy(
            [f_kev], policy_toml_str=policy_toml, kev_ids=["CVE-2026-143941"]
        )
        self.assertFalse(res_fail["passed"])
        self.assertEqual(res_fail["exit_code"], 1)
        self.assertIn("CVE-2026-143941", res_fail["kev_hits"])

    def test_9_mcp_new_tools_and_api_token_gate(self):
        tools = {t["name"] for t in mcp_server.TOOLS}
        for name in ("wss_reachability", "wss_iac_audit", "wss_verify_remediation", "wss_policy_evaluate"):
            self.assertIn(name, tools)

        pol_res = mcp_server.dispatch_tool("wss_policy_evaluate", {
            "findings": [{"rule_id": "R1", "severity": "KRİTİK", "title": "Crit"}],
            "policy_toml": "[thresholds]\nmax_critical = 0\n",
        })
        self.assertFalse(pol_res["passed"])

        # Token gate on new API endpoint
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.ScannerHTTPHandler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/checkpoints")
            unauth = conn.getresponse()
            unauth.read()
            self.assertEqual(unauth.status, 401)
            conn.request("GET", "/api/checkpoints", headers={"X-WSS-Token": server.API_TOKEN})
            auth_r = conn.getresponse()
            body = json.loads(auth_r.read())
            self.assertEqual(auth_r.status, 200)
            self.assertTrue(body["success"])
            conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
