"""Upgrade 8: token budget guard (and deepread's use of it)."""
import io
import json
import unittest
import urllib.error
from unittest import mock

from tests import helpers as H
from scanner import budget, deepread


class Budget(unittest.TestCase):
    def B(self, state=None, pool="code-scan", **cfg):
        return budget.TokenBudget(state if state is not None else {}, cfg, pool, today="2026-12-13")

    def test_shares_and_cap(self):
        self.assertEqual(self.B().cap, 70000)
        self.assertEqual(self.B(pool="eval").cap, 30000)
        self.assertEqual(self.B(pool="unknown-pool").cap, 30000)   # default_share 0.15

    def test_low_priority_cannot_use_reserve(self):
        b = self.B()
        b.record("groq", 34000)
        self.assertTrue(b.can_spend("groq", 5000, "high"))
        self.assertFalse(b.can_spend("groq", 5000, "low"))      # 39000 > 35000
        self.assertTrue(b.can_spend("groq", 1000, "low"))

    def test_high_stops_at_cap_and_counts_denials(self):
        b = self.B()
        b.record("groq", 69000)
        self.assertFalse(b.can_spend("groq", 2000, "high"))
        self.assertEqual(b.summary()["denied"], 1)

    def test_per_provider_keys_are_separate(self):
        b = self.B()
        b.record("groq", 70000)
        self.assertFalse(b.can_spend("groq", 10, "high"))
        self.assertTrue(b.can_spend("groq2", 10, "high"))

    def test_provider_daily_override(self):
        b = self.B(provider_daily={"cerebras": 1000000})
        self.assertEqual(b.cap_for("cerebras"), 350000)
        self.assertEqual(b.remaining("groq"), 70000)

    def test_dry_blocks_everything(self):
        b = self.B()
        b.mark_dry("groq")
        b.mark_dry("groq")
        self.assertFalse(b.can_spend("groq", 1, "high"))
        self.assertEqual(b.summary()["dry"], ["groq"])

    def test_ledger_persists_and_resets_daily(self):
        st = {}
        b = self.B(st)
        b.record("groq", 500)
        again = budget.TokenBudget(st, {}, "code-scan", today="2026-12-13")
        self.assertEqual(again.used("groq"), 500)
        nextday = budget.TokenBudget(st, {}, "code-scan", today="2026-12-14")
        self.assertEqual(nextday.used("groq"), 0)
        self.assertEqual(st["token_ledger"]["date"], "2026-12-14")

    def test_negative_record_ignored(self):
        b = self.B()
        b.record("groq", -50)
        self.assertEqual(b.used("groq"), 0)

    def test_estimate(self):
        self.assertEqual(budget.estimate_tokens("", max_out=0), 0)
        self.assertEqual(budget.estimate_tokens("a" * 350, max_out=100), 200)


def _resp(obj):
    r = mock.MagicMock()
    r.read.return_value = json.dumps(obj).encode()
    r.__enter__.return_value = r
    return r


def _reader(state):
    cfg = {"enabled": True, "seconds_between_calls": 0,
           "providers": [{"name": "groq", "endpoint": "https://example.invalid/v1", "model": "m",
                          "key_env": "TEST_KEY_A"},
                         {"name": "groq2", "endpoint": "https://example.invalid/v1", "model": "m",
                          "key_env": "TEST_KEY_B"}]}
    with mock.patch.dict("os.environ", {"TEST_KEY_A": "k", "TEST_KEY_B": "k"}):
        dr = deepread.DeepReader(cfg)
    dr.budget = budget.TokenBudget(state, {}, "code-scan", today="2026-12-13")
    return dr


VERDICT = {"choices": [{"message": {"content": json.dumps(
    {"verdict": "yes", "confidence": 0.9, "outsider_triggerable": True, "reason": "r"})}}],
    "usage": {"total_tokens": 1234}}


class DeepReadBudget(unittest.TestCase):
    def test_tokens_recorded_from_usage(self):
        st = {}
        dr = _reader(st)
        with mock.patch("urllib.request.urlopen", return_value=_resp(VERDICT)):
            v = dr.judge(H.F(), "code", {"checks": {"fork_can_trigger": True}})
        self.assertEqual(v["verdict"], "yes")
        self.assertEqual(dr.tokens_used, 1234)
        self.assertEqual(st["token_ledger"]["used"]["groq"], 1234)

    def test_facts_block_sent_in_prompt(self):
        dr = _reader({})
        seen = {}

        def cap(req, timeout=30):
            seen["body"] = json.loads(req.data)
            return _resp(VERDICT)
        with mock.patch("urllib.request.urlopen", side_effect=cap):
            dr.judge(H.F(), "code", {"checks": {"token_persisted": False}})
        user = seen["body"]["messages"][1]["content"]
        self.assertIn("Verified facts", user)
        self.assertIn("token_persisted: False", user)
        self.assertIn("Verified facts", seen["body"]["messages"][0]["content"])

    def test_missing_usage_falls_back_to_estimate(self):
        dr = _reader({})
        body = dict(VERDICT)
        body.pop("usage")
        with mock.patch("urllib.request.urlopen", return_value=_resp(body)):
            dr.judge(H.F(), "x" * 3500)
        self.assertGreater(dr.tokens_used, 1000)

    def test_budget_full_skips_to_next_key_then_defers(self):
        st = {}
        dr = _reader(st)
        dr.budget.record("groq", 70000)
        with mock.patch("urllib.request.urlopen", return_value=_resp(VERDICT)) as u:
            self.assertIsNotNone(dr.judge(H.F(), "code"))
        self.assertEqual(st["token_ledger"]["used"]["groq2"], 1234)
        dr.budget.record("groq2", 70000)
        with mock.patch("urllib.request.urlopen", return_value=_resp(VERDICT)) as u:
            self.assertIsNone(dr.judge(H.F(), "code"))      # deferred, no HTTP call
            u.assert_not_called()

    def test_daily_429_marks_dry_and_fails_over(self):
        st = {}
        dr = _reader(st)
        err = urllib.error.HTTPError("u", 429, "limit", {}, io.BytesIO(b"Rate limit reached: tokens per day (TPD)"))
        with mock.patch("urllib.request.urlopen", side_effect=[err, _resp(VERDICT)]):
            v = dr.judge(H.F(), "code")
        self.assertEqual(v["verdict"], "yes")
        self.assertIn("groq", st["token_ledger"]["dry"])

    def test_low_priority_writeup_respects_reserve(self):
        dr = _reader({})
        dr.budget.record("groq", 35000)
        dr.budget.record("groq2", 35000)
        with mock.patch("urllib.request.urlopen") as u:
            self.assertIsNone(dr.write_report(H.F(), "code", "low"))
            u.assert_not_called()

    def test_bad_verdict_normalised(self):
        dr = _reader({})
        body = {"choices": [{"message": {"content": '{"verdict": "maybe", "confidence": "x"}'}}]}
        with mock.patch("urllib.request.urlopen", return_value=_resp(body)):
            v = dr.judge(H.F(), "code")
        self.assertEqual(v["verdict"], "needs-check")
        self.assertEqual(v["confidence"], 0.0)

    def test_old_call_signature_still_works(self):   # provider_check.judge_selftest uses judge(f, code)
        dr = _reader({})
        with mock.patch("urllib.request.urlopen", return_value=_resp(VERDICT)):
            self.assertEqual(dr.judge(H.F(), "code")["verdict"], "yes")
        self.assertIsNotNone(dr._current())


if __name__ == "__main__":
    unittest.main()
