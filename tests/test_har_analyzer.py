#!/usr/bin/env python3
import unittest
from har_analyzer import analyze_har_data

class TestHarAnalyzer(unittest.TestCase):
    def test_har_missing_security_headers_and_cookie(self):
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://example.com/login?token=sensitive_jwt_token",
                            "headers": [{"name": "User-Agent", "value": "Test"}]
                        },
                        "response": {
                            "status": 200,
                            "headers": [
                                {"name": "Content-Type", "value": "text/html; charset=utf-8"},
                                {"name": "Set-Cookie", "value": "session_id=abc123; Path=/"}
                            ],
                            "content": {"text": "<html>Welcome</html>"}
                        }
                    }
                ]
            }
        }
        res = analyze_har_data(har)
        findings = res["findings"]
        rule_ids = {f["rule_id"] for f in findings}
        self.assertIn("HAR-SECRET-001", rule_ids)
        self.assertIn("HAR-COOKIE-001", rule_ids)
        self.assertIn("HAR-HDR-001", rule_ids)  # CSP
        self.assertIn("HAR-HDR-002", rule_ids)  # HSTS

    def test_har_cors_and_shadow_api(self):
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "OPTIONS",
                            "url": "https://api.example.com/swagger/index.html",
                            "headers": [{"name": "Origin", "value": "https://evil.com"}]
                        },
                        "response": {
                            "status": 200,
                            "headers": [
                                {"name": "Access-Control-Allow-Origin", "value": "*"},
                                {"name": "Access-Control-Allow-Credentials", "value": "true"},
                                {"name": "Content-Type", "value": "application/json"}
                            ],
                            "content": {"text": '{"docs": true}'}
                        }
                    }
                ]
            }
        }
        res = analyze_har_data(har)
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("HAR-CORS-001", rule_ids)
        self.assertIn("HAR-SHADOW-001", rule_ids)

    def test_har_cors_suffix_bypass_detected(self):
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://example.com/api/me",
                            "headers": [{"name": "Origin", "value": "https://evilexample.com"}]
                        },
                        "response": {
                            "status": 200,
                            "headers": [
                                {"name": "Access-Control-Allow-Origin", "value": "https://evilexample.com"},
                                {"name": "Access-Control-Allow-Credentials", "value": "true"},
                                {"name": "Content-Type", "value": "application/json"}
                            ],
                            "content": {"text": '{"ok": true}'}
                        }
                    }
                ]
            }
        }
        res = analyze_har_data(har)
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("HAR-CORS-002", rule_ids)

if __name__ == "__main__":
    unittest.main()
