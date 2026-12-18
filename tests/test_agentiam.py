import unittest
from agentiam.core import audit_policy, narrow_scopes, token_exchange_plan
class T(unittest.TestCase):
    def test_clean(self):
        r=audit_policy({"agents":[{"name":"a","audience":"api","scopes":["read:docs"],"expires_minutes":30}]})
        self.assertEqual(r["score"],100)
    def test_wildcard_critical(self):
        r=audit_policy({"agents":[{"name":"a","audience":"api","scopes":["*"],"expires_minutes":30}]})
        self.assertTrue(any(f["severity"]=="critical" for f in r["findings"]))
    def test_no_audience(self):
        r=audit_policy({"agents":[{"name":"a","scopes":[],"expires_minutes":30}]})
        self.assertTrue(any("audience" in f["detail"] for f in r["findings"]))
    def test_delegate(self):
        r=audit_policy({"agents":[{"name":"a","audience":"x","scopes":[],"expires_minutes":30,"can_delegate":True}]})
        self.assertTrue(any("delegate" in f["detail"] for f in r["findings"]))
    def test_narrow(self): self.assertEqual(narrow_scopes(["a","b","c"],["b"]),["b"])
    def test_exchange_caps_expiry(self):
        p=token_exchange_plan({"name":"a","audience":"x","scopes":["read:docs"],"expires_minutes":9999},"y",["read:docs"])
        self.assertEqual(p["expires_minutes"],60)
if __name__=="__main__": unittest.main()
