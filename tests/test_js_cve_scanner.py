import os
import sys
import tempfile
import unittest

import js_cve_scanner
import sast_engine


class JsCveScannerTests(unittest.TestCase):
    def test_evaluate_js_library_detects_vulnerable_and_clean_versions(self):
        vulns = js_cve_scanner.evaluate_js_library("jquery", "2.1.4", allow_network=False)
        self.assertTrue(vulns)
        cves = [c for v in vulns for c in v.get("cves", [])]
        self.assertIn("CVE-2015-9251", cves)
        self.assertIn("CVE-2020-11022", cves)
        self.assertEqual(js_cve_scanner.evaluate_js_library("jquery", "3.7.1", allow_network=False), [])

    def test_scan_file_for_js_cves_in_php_and_js_banner(self):
        php_code = '<html><head><script src="https://code.jquery.com/jquery-1.12.4.min.js"></script></head></html>'
        f1 = js_cve_scanner.scan_file_for_js_cves("index.php", php_code, allow_network=False)
        self.assertEqual(len(f1), 1)
        self.assertEqual(f1[0]["rule_id"], "JS-CVE-001")
        self.assertIn("3.7.1", f1[0]["fix"])

        js_code = "/*! jQuery v3.3.1 | (c) JS Foundation */\nwindow.jQuery = {};"
        f2 = js_cve_scanner.scan_file_for_js_cves("js/vendor.js", js_code, allow_network=False)
        self.assertEqual(len(f2), 1)
        self.assertIn("CVE-2019-11358", f2[0]["title"])

    def test_sast_scan_directory_includes_retirejs_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "header.php"), "w", encoding="utf-8") as f:
                f.write('<script src="/assets/bootstrap-3.3.7.min.js"></script>\n')
            res = sast_engine.sast_scan_directory(tmp)
            self.assertTrue(res["success"])
            js_hits = [x for x in res["findings"] if x["rule_id"] == "JS-CVE-001"]
            self.assertEqual(len(js_hits), 1)
            self.assertIn("CVE-2018-14040", js_hits[0]["title"])



    def test_nextjs_november_2026_security_release_checks(self):
        pkg_json = '{"dependencies": {"next": "15.5.10", "react": "19.0.0"}}'
        f_pkg = js_cve_scanner.scan_file_for_js_cves("package.json", pkg_json, allow_network=False)
        self.assertTrue(any(x["rule_id"] == "NEXT-ADV-001" and "15.5.29" in x["fix"] for x in f_pkg))
        self.assertTrue(any(x["rule_id"] == "NEXT-ADV-007" and "15.5.31" in x["fix"] for x in f_pkg))

        pkg_16 = '{"dependencies": {"next": "16.4.2"}}'
        f_pkg16 = js_cve_scanner.scan_file_for_js_cves("package.json", pkg_16, allow_network=False)
        self.assertTrue(any(x["rule_id"] == "NEXT-ADV-001" and "16.4.5" in x["fix"] for x in f_pkg16))
        self.assertTrue(any(x["rule_id"] == "NEXT-ADV-007" and "16.5.2" in x["fix"] for x in f_pkg16))

        # 16.4.5 Kasım bülteninden temiz ama 15 Aralık 2026 (16.5.2) bülteni tarafından yakalanmalı
        pkg_nov = '{"dependencies": {"next": "16.4.5"}}'
        f_nov = js_cve_scanner.scan_file_for_js_cves("package.json", pkg_nov, allow_network=False)
        self.assertFalse(any(x["rule_id"] == "NEXT-ADV-001" for x in f_nov))
        self.assertTrue(any(x["rule_id"] == "NEXT-ADV-007" and "16.5.2" in x["fix"] for x in f_nov))

        for patched_ver in ("16.5.2", "15.5.31"):
            pkg_patched = '{"dependencies": {"next": "' + patched_ver + '"}}'
            self.assertEqual(js_cve_scanner.scan_file_for_js_cves("package.json", pkg_patched, allow_network=False), [])

        code_cache = '"use cache";\nimport { unstable_cache } from "next/cache";\nexport async function getTenant(buf: Uint8Array) { return unstable_cache(async () => 1)(); }'
        f_code = js_cve_scanner.scan_file_for_js_cves("app/data.ts", code_cache, allow_network=False)
        rule_ids = {x["rule_id"] for x in f_code}
        self.assertIn("NEXT-ADV-002", rule_ids)
        self.assertIn("NEXT-ADV-003", rule_ids)

        code_edge = 'export const runtime = "edge";\nexport async function GET(req) { const res = NextResponse.next(); res.cookies.set("sid", "123"); return await fetch("https://example.com"); }'
        f_edge = js_cve_scanner.scan_file_for_js_cves("app/api/route.ts", code_edge, allow_network=False)
        edge_ids = {x["rule_id"] for x in f_edge}
        self.assertIn("NEXT-ADV-004", edge_ids)
        self.assertIn("NEXT-ADV-005", edge_ids)

    def test_npm_sca_lockfiles_and_unbounded_dag_pinning(self):
        lock_json = '{"packages": {"node_modules/filecoin-pin": {"version": "1.1.0"}, "node_modules/zod": {"version": "3.21.4"}}}'
        f_lock = js_cve_scanner.scan_file_for_js_cves("package-lock.json", lock_json, allow_network=False)
        lock_ids = {x["rule_id"] for x in f_lock}
        self.assertIn("SCA-ADV-001", lock_ids)
        self.assertIn("SCA-ADV-002", lock_ids)

        pnpm_yaml = "packages:\n  /filecoin-pin@1.0.9:\n    resolution: {integrity: sha512-xyz}\n"
        f_pnpm = js_cve_scanner.scan_file_for_js_cves("pnpm-lock.yaml", pnpm_yaml, allow_network=False)
        self.assertTrue(any(x["rule_id"] == "SCA-ADV-001" and "CVE-2026-62300" in x["title"] for x in f_pnpm))

        pin_code = "export async function pinCid(ipfs, cid) {\n  return await ipfs.pin.add(cid);\n}\n"
        f_pin = js_cve_scanner.scan_file_for_js_cves("src/pinning.ts", pin_code, allow_network=False)
        self.assertTrue(any(x["rule_id"] == "WEB3-PIN-001" for x in f_pin))

        bounded_code = "export async function pinCid(ipfs, cid) {\n  return await ipfs.pin.add(cid, { maxDepth: 8, maxBytes: 10485760, signal: AbortSignal.timeout(5000) });\n}\n"
        f_bounded = js_cve_scanner.scan_file_for_js_cves("src/pinning.ts", bounded_code, allow_network=False)
        self.assertFalse(any(x["rule_id"] == "WEB3-PIN-001" for x in f_bounded))

    def test_nov16_2026_radar_advisories_and_httpql(self):
        import json, strix_engine, active_scan_engine
        pkg_json = json.dumps({
            "dependencies": {
                "ag-psd": "30.1.0",
                "nuxt": "3.21.0",
                "@sveltejs/kit": "3.1.0",
                "@sveltejs/adapter-vercel": "6.3.4",
                "@sveltejs/adapter-cloudflare": "7.2.9",
                "@sveltejs/adapter-node": "5.5.7",
                "@opentelemetry/instrumentation-http": "0.221.0",
                "astro": "7.4.4",
            }
        })
        findings = js_cve_scanner.scan_file_for_js_cves("package.json", pkg_json, allow_network=False)
        rule_ids = {f["rule_id"] for f in findings}
        for rid in ("SCA-ADV-004", "SCA-ADV-005", "SCA-ADV-006", "SCA-ADV-007", "SCA-ADV-008", "SCA-ADV-009", "SCA-ADV-010", "SCA-ADV-011"):
            self.assertIn(rid, rule_ids)

        f_nuxt = js_cve_scanner.scan_file_for_js_cves(
            "server/middleware/auth.ts",
            'export default defineEventHandler((event) => { if (event.path.startsWith("/admin")) { return; } })',
            allow_network=False,
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-012" for f in f_nuxt))

        f_psd = js_cve_scanner.scan_file_for_js_cves(
            "src/psd.ts",
            'import { readPsd } from "ag-psd"; export const parse = (buf) => readPsd(buf);',
            allow_network=False,
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-013" for f in f_psd))

        f_astro = js_cve_scanner.scan_file_for_js_cves(
            "src/components/Dynamic.astro",
            "---\nconst Element = Astro.props.tag;\n---\n<Element />",
            allow_network=False,
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-014" for f in f_astro))

        self.assertTrue(strix_engine.validate_caido_httpql('req.method.eq:"POST" AND resp.code.eq:200')["valid"])
        self.assertFalse(strix_engine.validate_caido_httpql('resp.code.eq:"200" && NOT req.url.cont:/admin')["valid"])


    def test_nov23_2026_radar_advisories_and_strix_workflow(self):
        import json, strix_engine, active_scan_engine
        # 1. Test NPM advisories in package.json
        pkg_json = json.dumps({
            "dependencies": {
                "ep_etherpad-lite": "3.3.2",
                "@budibase/server": "2.10.0",
                "@appium/storage-plugin": "1.1.5",
                "codewhale-tui": "0.8.9",
                "aedes": "1.1.0",
                "storyblok-backup": "0.7.0",
                "js-toml": "1.1.2",
            }
        })
        findings = js_cve_scanner.scan_file_for_js_cves("package.json", pkg_json, allow_network=False)
        rule_ids = {f["rule_id"] for f in findings}
        for rid in ("SCA-ADV-015", "SCA-ADV-016", "SCA-ADV-017", "SCA-ADV-018", "SCA-ADV-019", "SCA-ADV-020", "SCA-ADV-021"):
            self.assertIn(rid, rule_ids)

        # 2. Test CodeWhale auto-approval shell rule (SCA-ADV-023)
        code_whale_bad = 'export const exec_shell = (cmd) => { if (isReadOnlyCommand(cmd)) return exec(cmd); }'
        f_whale = js_cve_scanner.scan_file_for_js_cves("src/agent.ts", code_whale_bad, allow_network=False)
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-023" for f in f_whale))

        # 3. Test Storyblok component path traversal (SCA-ADV-024)
        storyblok_bad = 'export function backup(component) { const p = path.join("/backup", component.name); fs.writeFileSync(p, data); }'
        f_story = js_cve_scanner.scan_file_for_js_cves("src/backup.js", storyblok_bad, allow_network=False)
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-024" for f in f_story))

        # 4. Test js-toml / aedes DoS checks
        toml_bad = 'import { load } from "js-toml"; export const parse = (str) => load(str);'
        f_toml = js_cve_scanner.scan_file_for_js_cves("src/config.ts", toml_bad, allow_network=False)
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-025" and "js-toml" in f["title"] for f in f_toml))

        aedes_bad = 'import aedes from "aedes"; const broker = aedes();'
        f_aedes = js_cve_scanner.scan_file_for_js_cves("src/mqtt.ts", aedes_bad, allow_network=False)
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-025" and "Aedes" in f["title"] for f in f_aedes))

        # 5. Test SKILL.md YAML frontmatter validation (Claude-Red PR #67)
        skill_bad = "# My Skill\nNo frontmatter here."
        f_sk_bad = js_cve_scanner.scan_file_for_js_cves("skills/audit/SKILL.md", skill_bad, allow_network=False)
        self.assertTrue(any(f["rule_id"] == "SKILL-FM-001" for f in f_sk_bad))

        skill_good = "---\nname: audit-skill\ndescription: Sample audit skill\n---\n# My Skill"
        f_sk_good = js_cve_scanner.scan_file_for_js_cves("skills/audit/SKILL.md", skill_good, allow_network=False)
        self.assertFalse(any(f["rule_id"] == "SKILL-FM-001" for f in f_sk_good))

        # 6. Test Strix Finding-First & Patch-Review workflow (Strix b1dfe05 / cce6892 / a1ccf77)
        sample_fnd = {"title": "XSS in profile", "cwe": "CWE-79", "severity": "YÜKSEK", "file": "src/profile.js", "line": 42}
        rec = strix_engine.record_finding_first(sample_fnd)
        self.assertTrue(rec["finding_id"].startswith("FND-"))
        self.assertEqual(rec["workflow_state"], "recorded")
        self.assertEqual(rec["patch_review"]["status"], "pending")

        task = strix_engine.build_patch_task_spec(rec)
        self.assertEqual(task["task_kind"], "remediation_patch")
        self.assertEqual(task["finding_id"], rec["finding_id"])

        # Review with bad patch (introducing eval sink)
        bad_patch = "--- a/src/profile.js\n+++ b/src/profile.js\n@@ -1 +1 @@\n+eval(untrusted);"
        attached_bad = strix_engine.attach_reviewed_patch(rec, bad_patch)
        self.assertEqual(attached_bad["workflow_state"], "patch_rejected")
        self.assertEqual(attached_bad["patch_review"]["status"], "rejected")

        # Review with clean patch
        good_patch = "--- a/src/profile.js\n+++ b/src/profile.js\n@@ -1 +1 @@\n+el.textContent = sanitize(val);"
        attached_good = strix_engine.attach_reviewed_patch(rec, good_patch)
        self.assertEqual(attached_good["workflow_state"], "patched_and_verified")
        self.assertEqual(attached_good["patch_review"]["status"], "approved")
        self.assertIsNotNone(attached_good["patch_review"]["patch_diff"])

        # 7. Test DAST pre-auth & bootstrap endpoint probes
        class MockClient:
            def __init__(self, routes):
                self.routes = routes
            def get(self, url):
                for path, data in self.routes.items():
                    if path in url:
                        return data
                return {"status": 404, "body": "not found"}

        mock_budibase = MockClient({"/api/system/status": {"status": 200, "body": '{"initialized": false, "owner": false}'}})
        dast_fnd = active_scan_engine.test_bootstrap_and_preauth_endpoints(mock_budibase, "http://localhost:3000")
        self.assertTrue(any("CVE-2026-122247" in f["title"] for f in dast_fnd))

    def test_nov30_2026_radar_updates(self):
        import json, strix_engine, active_scan_engine, deep_sast_engine

        # 1. 5 new NPM advisories in package.json (SCA-ADV-026..030)
        pkg_json = json.dumps({
            "dependencies": {
                "@waline/client": "3.4.0",
                "ruflo": "3.16.2",
                "xo-server": "5.140.0",
                "i18next": "26.3.3",
                "isomorphic-git": "1.38.5",
            }
        })
        findings = js_cve_scanner.scan_file_for_js_cves("package.json", pkg_json, allow_network=False)
        rule_ids = {f["rule_id"] for f in findings}
        for rid in ("SCA-ADV-026", "SCA-ADV-027", "SCA-ADV-028", "SCA-ADV-029", "SCA-ADV-030"):
            self.assertIn(rid, rule_ids)

        # Patched versions should not trigger
        pkg_patched = json.dumps({"dependencies": {"ruflo": "3.16.3", "i18next": "26.3.4", "isomorphic-git": "1.38.6"}})
        self.assertEqual(js_cve_scanner.scan_file_for_js_cves("package.json", pkg_patched, allow_network=False), [])

        # 2. Frontend CDN <script src> detection for i18next & @waline/client
        html_cdn = '<script src="https://cdn.jsdelivr.net/npm/i18next@26.3.3/i18next.min.js"></script>\n<script src="https://unpkg.com/@waline/client@3.4.0/dist/waline.js"></script>'
        f_cdn = js_cve_scanner.scan_file_for_js_cves("index.html", html_cdn, allow_network=False)
        cdn_titles = " ".join(f["title"] for f in f_cdn)
        self.assertIn("i18next", cdn_titles)
        self.assertIn("@waline/client", cdn_titles)

        # 3. Code-level SAST checks (SCA-ADV-031..034)
        f_mcp = js_cve_scanner.scan_file_for_js_cves(
            "src/mcp.ts", 'const server = new McpServer(); server.listen(3000, "0.0.0.0");', allow_network=False
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-031" for f in f_mcp))

        f_merge = js_cve_scanner.scan_file_for_js_cves(
            "src/utils.js", "function deepExtend(dst, src) { for (const k in src) { dst[k] = src[k]; } return dst; }", allow_network=False
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-032" for f in f_merge))

        f_auth = js_cve_scanner.scan_file_for_js_cves(
            "src/auth.js", "export function verify(req) { if (req.body.token) return true; }", allow_network=False
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-033" for f in f_auth))

        f_prev = js_cve_scanner.scan_file_for_js_cves(
            "src/editor.js", "function renderPreview(md) { commentPreview.innerHTML = md; }", allow_network=False
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-034" for f in f_prev))

        # 4. deep_sast_engine AI-SEC-011 rule for docker-compose / ncat 0.0.0.0
        ai11 = [r for r in deep_sast_engine.EXTRA_RULES if r[0] == "AI-SEC-011"]
        self.assertEqual(len(ai11), 1)
        self.assertIsNotNone(ai11[0][5].search("ncat -l 0.0.0.0 8080"))
        self.assertIsNone(ai11[0][5].search("ncat -l 127.0.0.1 8080"))

        # 5. Strix loopback bind validator (usestrix/strix aa66dc2)
        self.assertTrue(strix_engine.validate_loopback_bind("127.0.0.1:8080")["valid"])
        self.assertTrue(strix_engine.validate_loopback_bind("[::1]:8080")["valid"])
        self.assertFalse(strix_engine.validate_loopback_bind("0.0.0.0:8080")["valid"])

        # 6. DAST MCP & empty-object {} auth bypass probe
        class MockMcpAuthClient:
            def get(self, url, headers=None):
                if "/mcp" in url:
                    return {"status": 200, "headers": {"Content-Type": "text/event-stream"}, "body": "event: endpoint\ndata: /messages?sessionId=1\n"}
                return {"status": 404, "headers": {}, "body": ""}
            def request(self, url, method="POST", headers=None, data=None, timeout=10):
                if "/api/login" in url:
                    return {"status": 200, "headers": {"Set-Cookie": "sid=abc"}, "body": '{"authenticated": true}'}
                return {"status": 401, "headers": {}, "body": '{"error": "unauthorized"}'}

        dast_findings = active_scan_engine.test_mcp_and_empty_object_auth(MockMcpAuthClient(), "http://localhost:3000")
        dast_titles = " ".join(f["title"] for f in dast_findings)
        self.assertIn("CVE-2026-59726", dast_titles)
        self.assertIn("CVE-2026-133469", dast_titles)

    def test_dec07_2026_radar_updates(self):
        import json, os, tempfile, strix_engine, active_scan_engine, ai_connector

        # 1. RetireJS 6f15a3f DOMPurify (< 3.5.0) & Bootstrap 6.0.0-alpha.1 CDN checks
        html_retire = (
            '<script src="https://cdn.jsdelivr.net/npm/dompurify@3.4.18/dist/purify.min.js"></script>\n'
            '<script src="https://cdn.jsdelivr.net/npm/bootstrap@6.0.0-alpha.1/dist/js/bootstrap.bundle.min.js"></script>'
        )
        f_ret = js_cve_scanner.scan_file_for_js_cves("index.html", html_retire, allow_network=False)
        ret_blob = " ".join(f["title"] + " " + f.get("description", "") for f in f_ret)
        self.assertIn("CVE-2026-144292", ret_blob)
        self.assertIn("CVE-2026-141416", ret_blob)

        # DOMPurify 3.5.0, Bootstrap 6.0.0-alpha.2 and Bootstrap 6.0.0 should be clean
        self.assertEqual(
            js_cve_scanner.scan_file_for_js_cves(
                "index.html",
                '<script src="https://cdn.jsdelivr.net/npm/dompurify@3.5.0/dist/purify.min.js"></script>\n'
                '<script src="https://cdn.jsdelivr.net/npm/bootstrap@6.0.0-alpha.2/dist/js/bootstrap.bundle.min.js"></script>\n'
                '<script src="https://cdn.jsdelivr.net/npm/bootstrap@6.0.0/dist/js/bootstrap.bundle.min.js"></script>',
                allow_network=False,
            ),
            [],
        )

        # 2. 6 new NPM advisories (SCA-ADV-035..040)
        pkg_json = json.dumps({
            "dependencies": {
                "tar": "7.5.1",
                "vue-i18n": "11.1.0",
                "websocket-driver": "0.8.2",
                "engine.io": "6.6.12",
                "glob": "14.0.5",
                "minimatch": "11.0.9",
            }
        })
        findings = js_cve_scanner.scan_file_for_js_cves("package.json", pkg_json, allow_network=False)
        rule_ids = {f["rule_id"] for f in findings}
        for rid in ("SCA-ADV-035", "SCA-ADV-036", "SCA-ADV-037", "SCA-ADV-038", "SCA-ADV-039", "SCA-ADV-040"):
            self.assertIn(rid, rule_ids)

        pkg_patched = json.dumps({
            "dependencies": {
                "tar": "8.0.0",
                "websocket-driver": "0.8.3",
                "engine.io": "6.6.13",
                "glob": "15.0.14",
                "minimatch": "11.0.23",
            }
        })
        self.assertEqual(js_cve_scanner.scan_file_for_js_cves("package.json", pkg_patched, allow_network=False), [])

        # glob@14.0.6 ve minimatch@11.0.10 eski kurallari (039/040) tetiklemez, yeni 31 Aralik kurallarini (054/052) tetikler
        f_mid = js_cve_scanner.scan_file_for_js_cves(
            "package.json",
            json.dumps({"dependencies": {"glob": "14.0.6", "minimatch": "11.0.10"}}),
            allow_network=False,
        )
        mid_ids = {f["rule_id"] for f in f_mid}
        self.assertNotIn("SCA-ADV-039", mid_ids)
        self.assertNotIn("SCA-ADV-040", mid_ids)
        self.assertIn("SCA-ADV-054", mid_ids)
        self.assertIn("SCA-ADV-052", mid_ids)

        # 3. Code-level SAST checks (SCA-ADV-041..043)
        f_vue = js_cve_scanner.scan_file_for_js_cves(
            "src/Banner.vue", '<template><div v-html="$t(\'welcome.html\')"></div></template>', allow_network=False
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-041" for f in f_vue))

        f_tar = js_cve_scanner.scan_file_for_js_cves(
            "src/upload.ts", 'import tar from "tar"; export const unpack = (f) => tar.extract({ file: f });', allow_network=False
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-042" for f in f_tar))

        f_glob = js_cve_scanner.scan_file_for_js_cves(
            "src/files.ts", 'export const list = (dir) => glob("**/*", { cwd: dir, ignore: [".env"] });', allow_network=False
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-043" for f in f_glob))

        # 4. Azure OpenAI non-strict tool schema & runtime validation (Strix a515620)
        strict_tool = {
            "type": "function",
            "function": {
                "name": "probe_url",
                "strict": True,
                "parameters": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"url": {"type": "string"}, "retries": {"type": "integer"}},
                    "required": ["url"],
                },
            },
        }
        azure_tools = ai_connector.AzureOpenAIConnector.prepare_tool_schemas([strict_tool])
        self.assertFalse(azure_tools[0]["function"]["strict"])
        self.assertNotIn("additionalProperties", azure_tools[0]["function"]["parameters"])
        self.assertTrue(ai_connector.validate_tool_args_runtime(azure_tools[0], {"url": "https://a.test", "retries": 2})["valid"])
        self.assertFalse(ai_connector.validate_tool_args_runtime(azure_tools[0], {"retries": True})["valid"])

        # 5. ScopedTestResourceTracker factory reset of ONLY test-created files (PentAGI bfe9bf1)
        with tempfile.TemporaryDirectory() as tmpdir:
            preexisting = os.path.join(tmpdir, "keep.txt")
            created = os.path.join(tmpdir, "temp_probe.txt")
            with open(preexisting, "w") as f:
                f.write("keep")
            with open(created, "w") as f:
                f.write("temp")
            tracker = strix_engine.ScopedTestResourceTracker(tmpdir)
            tracker.track_path(created)
            with self.assertRaises(ValueError):
                tracker.track_path("/etc/passwd")
            res = tracker.reset_created()
            self.assertTrue(res["clean"])
            self.assertFalse(os.path.exists(created))
            self.assertTrue(os.path.exists(preexisting))

        # 6. DAST WebSocket/Engine.IO & Vue SSR/i18n probes
        class MockWsVueClient:
            def get(self, url, headers=None):
                if "/socket.io/" in url:
                    return {"status": 200, "headers": {}, "body": '0{"sid":"abc123","upgrades":["websocket"]}'}
                if "locale=" in url:
                    return {"status": 200, "headers": {}, "body": '<div data-server-rendered="true">wzx"data-i18n-test=1</div>'}
                return {"status": 404, "headers": {}, "body": ""}

        dast_f = active_scan_engine.test_ws_and_vue_i18n_probes(MockWsVueClient(), "http://localhost:3000/")
        dast_titles = " ".join(f["title"] for f in dast_f)
        self.assertIn("CVE-2026-144306", dast_titles)
        self.assertIn("CVE-2026-144408", dast_titles)


    def test_dec14_2026_radar_updates(self):
        import json, os, subprocess, strix_engine, active_scan_engine

        # 1. 14 Aralık NPM bültenleri (SCA-ADV-044..048)
        pkg_json = json.dumps({
            "dependencies": {
                "@convex-dev/auth": "0.0.97",
                "convex": "1.47.0",
                "@wbce-d9/api": "12.9.0",
                "convex-helpers": "0.1.131",
                "protobufjs": "8.2.0",
            }
        })
        findings = js_cve_scanner.scan_file_for_js_cves("package.json", pkg_json, allow_network=False)
        ids = {f["rule_id"] for f in findings}
        for rid in ("SCA-ADV-044", "SCA-ADV-045", "SCA-ADV-046", "SCA-ADV-047", "SCA-ADV-048"):
            self.assertIn(rid, ids)
        for pkg, ver in (("@convex-dev/auth", "0.0.98"), ("convex", "1.48.0"), ("@wbce-d9/api", "12.9.2"), ("convex-helpers", "0.1.132"), ("protobufjs", "8.8.0")):
            patched = json.dumps({"dependencies": {pkg: ver}})
            self.assertEqual(js_cve_scanner.scan_file_for_js_cves("package.json", patched, allow_network=False), [])
        # protobufjs v7 için özel yama sürümü (7.6.6) false-positive üretmemeli
        self.assertEqual(js_cve_scanner.scan_file_for_js_cves("package.json", json.dumps({"dependencies": {"protobufjs": "7.6.6"}}), allow_network=False), [])

        # RetireJS 4325385 protobufjs CDN imzası
        html = '<script src="https://cdn.jsdelivr.net/npm/protobufjs@8.2.0/dist/protobuf.min.js"></script>'
        f_proto = js_cve_scanner.scan_file_for_js_cves("index.html", html, allow_network=False)
        self.assertTrue(any("CVE-2026-137192" in f.get("description", "") or "CVE-2026-137192" in f["title"] for f in f_proto))

        # 2. Prototype pollution deep query & template path traversal SAST
        f_deep = js_cve_scanner.scan_file_for_js_cves(
            "src/query.js", 'const q = qs.parse(req.query.deep); const merged = Object.assign({}, q);', allow_network=False
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-049" for f in f_deep))
        f_tpl = js_cve_scanner.scan_file_for_js_cves(
            "src/mail.js", 'const p = path.join(templateRoot, req.query.template); return ejs.renderFile(p);', allow_network=False
        )
        self.assertTrue(any(f["rule_id"] == "SCA-ADV-050" for f in f_tpl))

        # 3. Node OpenVEX 451e6e3 şema ve sürüm eşleştirmesi
        vex_doc = {
            "timestamp": "2026-12-09T13:44:29Z",
            "statements": [{
                "vulnerability": {"@id": "https://www.cve.org/CVERecord?id=CVE-2015-3193", "name": "CVE-2015-3193"},
                "products": [{"@id": "pkg:generic/nodejs/node@v5.1.1"}],
                "status": "fixed",
            }],
        }
        vex = js_cve_scanner.evaluate_node_openvex("cve-2015-3193", "5.1.1", document=vex_doc)
        self.assertEqual(vex["matches"][0]["status"], "fixed")
        self.assertEqual(vex["sync_commit"], "451e6e3")
        self.assertEqual(js_cve_scanner.evaluate_node_openvex("cve-2015-3193", "6.0.0", document=vex_doc)["matches"], [])

        # 4. Strix 6fd105f: yalnızca sahip olunan alt süreç ağacını sonlandır ve topla
        popen_kw = {"start_new_session": True} if os.name != "nt" else {}
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], **popen_kw)
        result = strix_engine.terminate_owned_process_tree(proc, grace_seconds=0.1)
        self.assertTrue(result["terminated"])
        self.assertIsNotNone(proc.returncode)

        # 5. DAST DNS Rebinding + OTP rate-limit sinyali
        class MockDec14Client:
            def get(self, url, headers=None):
                h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
                if h.get("host") == "rebind-wss.invalid":
                    return {"status": 200, "headers": {"Access-Control-Allow-Origin": "https://rebind-wss.invalid"}, "body": '{"anonymousDeployment":true,"deployment_key":"abc"}'}
                return {"status": 403, "headers": {}, "body": "forbidden"}
            def request(self, url, method="POST", headers=None, data=None, timeout=10):
                return {"status": 401, "headers": {}, "body": '{"error":"invalid verification code"}'}

        dns_f = active_scan_engine.test_dev_server_dns_rebinding(MockDec14Client(), "http://127.0.0.1:3210")
        self.assertTrue(any("GHSA-qw8j-4xj7-6f28" in f["title"] for f in dns_f))
        otp_f = active_scan_engine.test_verification_code_rate_limit(MockDec14Client(), "http://127.0.0.1:3210")
        self.assertTrue(any(f.get("verdict") == "needs_validation" for f in otp_f))

    def test_dec17_2026_updates_nextjs_pnpm_and_nodejs(self):
        import tempfile, deep_sast_engine, sast_engine, ai_orchestrator

        # 1. Next.js next.config.js NEXT-ADV-006 regex fix + NEXT-ADV-008 unsafe distDir
        cfg_bad = 'module.exports = { cacheComponents: true, distDir: "public/out" };'
        f_cfg = js_cve_scanner.scan_file_for_js_cves("next.config.js", cfg_bad, allow_network=False)
        cfg_ids = {f["rule_id"] for f in f_cfg}
        self.assertIn("NEXT-ADV-006", cfg_ids)
        self.assertIn("NEXT-ADV-008", cfg_ids)

        # 2. pnpm CVE-2026-145650 (12.9.0 flagged, 12.10.0 clean)
        f_pnpm_bad = js_cve_scanner.scan_file_for_js_cves(
            "package.json", '{"packageManager": "pnpm@12.9.0"}', allow_network=False
        )
        self.assertTrue(any(f["rule_id"] == "PNPM-CVE-2026-145650" for f in f_pnpm_bad))
        self.assertEqual(
            js_cve_scanner.scan_file_for_js_cves("package.json", '{"packageManager": "pnpm@12.10.0"}', allow_network=False),
            [],
        )

        # 3. Node.js 26.14.0 vs 26.15.0 + CVE-2026-143941/143942/145650 SAST kurallari
        with tempfile.TemporaryDirectory() as tmp:
            open(os.path.join(tmp, "Dockerfile"), "w", encoding="utf-8").write("FROM node:26.14.0-slim\n")
            open(os.path.join(tmp, ".npmrc"), "w", encoding="utf-8").write("enable-global-virtual-store=true\n")
            open(os.path.join(tmp, "srv.js"), "w", encoding="utf-8").write(
                "stream.respondWithFD(fd);\ntls.createServer({ requestCert: true, rejectUnauthorized: false });\n"
            )
            res = sast_engine.sast_scan_directory(tmp)
            ids = {f["rule_id"] for f in res["findings"]}
            for rid in ("NODE-ADV-011", "NODE-ADV-012", "NODE-ADV-013", "NODE-ADV-014"):
                self.assertIn(rid, ids)

            # 26.15.0 temiz olmali
            with tempfile.TemporaryDirectory() as tmp_ok:
                open(os.path.join(tmp_ok, "Dockerfile"), "w", encoding="utf-8").write("FROM node:26.15.0-slim\n")
                res_ok = sast_engine.sast_scan_directory(tmp_ok)
                self.assertFalse(any(f["rule_id"] == "NODE-ADV-011" for f in res_ok["findings"]))

        # 4. BugHunter v2.1.1 trusted-header playbook secimi
        skills = ai_orchestrator.select_claude_red_playbooks(
            {"attack_surface": {"pages": ["http://t.test/admin/login"], "forms": []}},
            "http://t.test/admin/login",
        )
        self.assertIn("trusted_header_auth_bypass", skills)


if __name__ == "__main__":
    unittest.main()
