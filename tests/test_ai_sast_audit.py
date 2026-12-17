"""4-asamali AI kaynak kod denetimi (run_ai_sast_audit) uctan uca testi."""
import json
import os
import tempfile
import unittest

import ai_connector
import sast_engine
from ai_connector import AIConnector


class _MockSastAuditLLM(AIConnector):
    def __init__(self):
        self.prompts = []
        self.model = "mock-nvidia-nim"

    def _chat_impl(self, prompt, system_prompt="", json_mode=False):
        text = (system_prompt or "") + "\n" + (prompt or "")
        self.prompts.append(text)
        if "Phase 1 (RECON)" in text:
            return "RECON özeti: app.py ve helper.py içinde kimlik doğrulama sınırı tespit edildi."
        if "Phase 2 (HUNT)" in text:
            return json.dumps([
                {
                    "id": "AI-CAND-1",
                    "file": "helper.py",
                    "line": 4,
                    "category": "AuthZ",
                    "severity": "YÜKSEK",
                    "cwe": "CWE-639",
                    "title": "IDOR riski: sahiplik kontrolü eksik",
                    "entry_point": "/account",
                    "sink": "get_account",
                    "evidence": "user_id doğrudan sorgulanıyor",
                    "fix": "Oturum sahibi ile eşleştirme yapın.",
                }
            ])
        if "Phase 3 (ADVERSARIAL VERIFIER)" in text:
            return json.dumps([
                {
                    "id": "AI-CAND-1",
                    "verdict": "confirmed",
                    "rationale": "Kodda sahiplik doğrulaması bulunmuyor.",
                    "validation_step": "İki farklı kullanıcı ile doğrula.",
                }
            ])
        if "Phase 4 (REPORT)" in text:
            return "### Mimari & Güvenlik Sınırları\nÖrnek rapor."
        return "{}"


class AISastAuditTests(unittest.TestCase):
    def test_four_phase_audit_redacts_secrets_keeps_files_and_logs_dep_errors(self):
        mock = _MockSastAuditLLM()
        orig_raw = ai_connector.AIProviderFactory._create_raw_connector
        orig_osv = sast_engine.check_dependencies_osv
        fake_secret = "nvapi-" + "X" * 32

        ai_connector.AIProviderFactory._create_raw_connector = staticmethod(lambda cfg: mock)
        sast_engine.check_dependencies_osv = lambda root: {
            "analyzed": True,
            "ecosystems": [{"ecosystem": "PyPI", "total": 1, "checked": 0, "vulnerable_count": 0}],
            "checked": 0,
            "vulnerable": [],
            "supply_chain_issues": [],
            "errors": ["requests: OSV timeout"],
        }
        try:
            with tempfile.TemporaryDirectory() as tmp:
                # 0 statik kural bulgusu verecek sade bir dosya + gizli anahtar içermesi test edilen yorum/ayar
                with open(os.path.join(tmp, "helper.py"), "w", encoding="utf-8") as fh:
                    fh.write(
                        "def get_account(user_id):\n"
                        "    return {'id': user_id}\n"
                        f"NVIDIA_TOKEN = '{fake_secret}'\n"
                    )
                with open(os.path.join(tmp, "utils.py"), "w", encoding="utf-8") as fh:
                    fh.write("def ping():\n    return 'pong'\n")

                res = sast_engine.run_ai_sast_audit(
                    tmp,
                    {"provider": "nvidia", "api_key": fake_secret, "model": "meta/llama-3.3-70b-instruct"},
                )
        finally:
            ai_connector.AIProviderFactory._create_raw_connector = orig_raw
            sast_engine.check_dependencies_osv = orig_osv

        self.assertTrue(res.get("success"), res)
        self.assertEqual([p["phase"] for p in res["phases"]], ["RECON", "HUNT", "VERIFY", "REPORT"])
        self.assertEqual(len(res["ai_confirmed"]), 1)
        self.assertGreaterEqual(len(res["telemetry"]), 4)

        # LLM'e gerçekten kod kesitleri gönderildi ve nvapi anahtarı maskelendi
        joined = "\n".join(mock.prompts)
        self.assertIn("get_account", joined)
        self.assertIn("ping", joined)
        self.assertNotIn(fake_secret, joined)
        self.assertIn("[REDACTED", joined)

        # _build_security_check_artifacts gerçek taranan dosyaları ve bağımlılık hatalarını korur
        cov_md = res["security_check"]["coverage_ledger_md"]
        self.assertIn("utils.py", cov_md)
        self.assertIn("Dependency Check Gaps / Errors", cov_md)
        self.assertIn("requests: OSV timeout", cov_md)


if __name__ == "__main__":
    unittest.main()
