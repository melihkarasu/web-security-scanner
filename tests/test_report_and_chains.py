#!/usr/bin/env python3
import unittest
from ai_orchestrator import evaluate_triage_gate, correlate_security_chains
from report_exporter import map_finding_to_vrt, export_vrt_markdown, export_executive_markdown
from safety_guard import ScopePolicy

class TestReportAndChains(unittest.TestCase):
    def test_triage_gate_and_vrt_mapping(self):
        finding = {
            "rule_id": "SQLI-001",
            "title": "SQL Injection in Search Endpoint",
            "severity": "KRİTİK",
            "category": "SQL Injection",
            "cwe": "CWE-89",
            "url": "https://example.com/search?q=1",
            "evidence": "syntax error near SELECT",
        }
        policy = ScopePolicy(allowed_hosts=["example.com"])
        triage = evaluate_triage_gate(finding, scope_policy=policy)
        self.assertEqual(triage["verdict"], "confirmed")
        self.assertEqual(triage["score"], "7/7")

        vrt = map_finding_to_vrt(finding)
        self.assertEqual(vrt["vrt_priority"], "P1")
        self.assertIn("SQL Injection", vrt["vrt_category"])

    def test_cve_2026_134481_ultimate_member_detection(self):
        from deep_sast_engine import EXTRA_RULES
        rule = next((r for r in EXTRA_RULES if r[0] == "PHP-ADV-035"), None)
        self.assertIsNotNone(rule)
        rx = rule[5]
        vulnerable_code = '$user_data = unserialize($_POST["um_account"]);'
        self.assertTrue(bool(rx.search(vulnerable_code)))

    def test_compound_risk_chain_detection(self):
        findings = [
            {"rule_id": "REDIR-001", "title": "Open Redirect", "severity": "ORTA", "category": "Redirect", "url": "https://example.com/redir"},
            {"rule_id": "OAUTH-002", "title": "Wildcard redirect_uri in OAuth", "severity": "YÜKSEK", "category": "OAuth", "url": "https://example.com/oauth/callback"}
        ]
        chains = correlate_security_chains(findings)
        self.assertTrue(any(c["chain_id"] == "CHAIN-ATO-OAUTH" for c in chains))

    def test_markdown_exports(self):
        findings = [
            {"rule_id": "NEXT-001", "title": "Next.js Image Optimizer SSRF", "severity": "YÜKSEK", "category": "Framework", "file": "next.config.js", "line": 12}
        ]
        vrt_md = export_vrt_markdown("https://example.com", findings)
        exec_md = export_executive_markdown("https://example.com", findings)
        self.assertIn("Güvenlik Denetim & VRT Raporu", vrt_md)
        self.assertIn("Yönetici Güvenlik Özeti", exec_md)
        self.assertIn("P2", exec_md)

    def test_vrt_cwe_boundary_no_substring_misclassification(self):
        cors_vrt = map_finding_to_vrt({"rule_id": "CORS-001", "title": "Origin Bypass", "cwe": "CWE-942", "severity": "YÜKSEK"})
        self.assertEqual(cors_vrt["vrt_priority"], "P2")
        self.assertIn("CORS", cors_vrt["vrt_category"])

        secret_vrt = map_finding_to_vrt({"rule_id": "SEC-001", "title": "Token Leak", "cwe": "CWE-798", "severity": "YÜKSEK"})
        self.assertEqual(secret_vrt["vrt_priority"], "P2")
        self.assertIn("Credentials", secret_vrt["vrt_category"])

if __name__ == "__main__":
    unittest.main()
