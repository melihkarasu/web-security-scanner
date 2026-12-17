#!/usr/bin/env python3
import unittest
from safety_guard import ScopePolicy

class TestScopePolicy(unittest.TestCase):
    def test_empty_policy_fails_closed(self):
        policy = ScopePolicy()
        allowed, reason = policy.is_allowed("https://example.com/api")
        self.assertFalse(allowed)
        self.assertIn("fail-closed", reason)

    def test_allowlist_exact_and_wildcard(self):
        policy = ScopePolicy(allowed_hosts=["example.com", "*.sub.example.com"])
        self.assertTrue(policy.is_allowed("https://example.com/login")[0])
        self.assertTrue(policy.is_allowed("https://api.sub.example.com/data")[0])
        self.assertFalse(policy.is_allowed("https://evil.com/login")[0])
        self.assertFalse(policy.is_allowed("https://sub.example.com/login")[0])

    def test_denylist_overrides_allowlist(self):
        policy = ScopePolicy(allowed_hosts=["*.example.com"], denied_hosts=["admin.example.com"])
        self.assertTrue(policy.is_allowed("https://app.example.com/")[0])
        allowed, reason = policy.is_allowed("https://admin.example.com/")
        self.assertFalse(allowed)
        self.assertIn("denylist", reason)

    def test_denied_paths_and_methods(self):
        policy = ScopePolicy(
            allowed_hosts=["example.com"],
            denied_paths=["/logout", "/delete-account"],
            allowed_methods=["GET", "POST"]
        )
        self.assertTrue(policy.is_allowed("https://example.com/profile", method="GET")[0])
        self.assertFalse(policy.is_allowed("https://example.com/logout", method="GET")[0])
        self.assertFalse(policy.is_allowed("https://example.com/profile", method="DELETE")[0])

    def test_parse_markdown_scope(self):
        md = """
# Target Scope
## In Scope
- https://api.target.com/v1
- *.target.com

## Out of Scope
- payment.target.com
- /admin/internal
"""
        policy = ScopePolicy.from_markdown(md)
        self.assertTrue(policy.is_allowed("https://api.target.com/users")[0])
        self.assertTrue(policy.is_allowed("https://auth.target.com/login")[0])
        self.assertFalse(policy.is_allowed("https://payment.target.com/pay")[0])
        self.assertFalse(policy.is_allowed("https://api.target.com/admin/internal")[0])
        self.assertFalse(policy.is_allowed("https://api.target.com/%61dmin/internal")[0])
        self.assertFalse(policy.is_allowed("https://api.target.com/public/../admin/internal")[0])

if __name__ == "__main__":
    unittest.main()
