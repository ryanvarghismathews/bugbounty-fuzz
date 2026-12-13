"""Upgrade 4: spend tokens where money is."""
import unittest

from tests import helpers as H
from scanner import value


def fx(kind, **checks):
    return {"kind": kind, "checks": checks}


class ValueTier(unittest.TestCase):
    def test_high_value_ci(self):
        self.assertEqual(value.value_tier(H.F(rule="ci.pwn-request"), fx("ci", parsed=True))[0], "high")

    def test_unlisted_class_low(self):
        t, why = value.value_tier(H.F(rule="py.weak-hash"), fx("other"))
        self.assertEqual(t, "low")
        self.assertIn("not on the high-value list", why)

    def test_unverified_secret_low(self):
        self.assertEqual(value.value_tier(H.F(rule="secret.generic"), fx("secret", verified_live=False))[0], "low")

    def test_verified_secret_high(self):
        self.assertEqual(value.value_tier(H.F(rule="secret.aws"), fx("secret", verified_live=True))[0], "high")

    def test_local_deserialization_low(self):
        f = H.F(rule="py.unsafe-deserialization", repo="facebook/x")
        self.assertEqual(value.value_tier(f, fx("deserial", network_source=False))[0], "low")

    def test_network_deserialization_high(self):
        f = H.F(rule="py.unsafe-deserialization", repo="meta-llama/x")
        self.assertEqual(value.value_tier(f, fx("deserial", network_source=True))[0], "high")

    def test_unprivileged_expression_injection_low(self):
        f = H.F(rule="ci.expression-injection")
        c = fx("ci", parsed=True, privileged_trigger=False, secrets_or_write_token=False)
        self.assertEqual(value.value_tier(f, c)[0], "low")

    def test_research_org_code_bug_low_but_ci_high(self):
        self.assertEqual(value.value_tier(H.F(rule="py.ssrf", repo="facebookresearch/demo"), fx("other"))[0], "low")
        self.assertEqual(value.value_tier(H.F(rule="ci.pwn-request", repo="facebookresearch/demo"),
                                          fx("ci", parsed=True))[0], "high")

    def test_prefix_and_dash_matching(self):
        self.assertEqual(value.value_tier(H.F(rule="depconfusion.npm"), fx("dep"))[0], "high")
        self.assertEqual(value.value_tier(H.F(rule="ai.deepread"), fx("other"))[0], "high")
        self.assertEqual(value.value_tier(H.F(rule="py.ssrf-requests", repo="facebook/x"), fx("other"))[0], "high")
        self.assertEqual(value.value_tier(H.F(rule="ci.pwn-request-v2"), fx("ci"))[0], "high")
        self.assertEqual(value.value_tier(H.F(rule="cix.pwn"), fx("other"))[0], "low")

    def test_config_override(self):
        cfg = {"high_value_rules": ["py.weak-hash"], "low_value_orgs_for_code_bugs": []}
        self.assertEqual(value.value_tier(H.F(rule="py.weak-hash", repo="facebookresearch/x"), fx("other"), cfg)[0], "high")
        self.assertEqual(value.value_tier(H.F(rule="ci.pwn-request"), fx("ci"), cfg)[0], "low")

    def test_no_facts(self):
        self.assertEqual(value.value_tier(H.F(rule="ci.pwn-request"), None)[0], "high")


if __name__ == "__main__":
    unittest.main()
