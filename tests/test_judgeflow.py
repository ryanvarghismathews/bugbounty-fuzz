"""Facts + value + judge + known-bug wired together (scanner/judgeflow.py)."""
import unittest
from unittest import mock

from tests import helpers as H
from scanner import judgeflow


class FakeJudge:
    enabled = True
    max_bytes = 20000

    def __init__(self, verdicts=None, dry=False):
        self.verdicts, self.dry, self.calls = verdicts or {}, dry, []

    def judge(self, f, code, facts=None, priority="high"):
        self.calls.append((f.rule, len(code), facts, priority))
        if self.dry:
            return None
        return self.verdicts.get(f.rule, {"verdict": "yes", "confidence": 0.9,
                                          "outsider_triggerable": True, "reason": "ok"})


CFG = {"judge": {}, "value": {}, "knownbug": {"enabled": True}}


def setup():
    pwn = H.wf_finding(H.PWN_REQUEST, "npm install", "ci.pwn-request", {"loot": ["secrets: NPM_TOKEN"]},
                       path=".github/workflows/pwn.yml", repo="o/r", score=85)
    inline = H.wf_finding(H.TOKEN_INLINE_WR, "git push", "ci.token-in-git-url",
                          {"loot": ["secrets: RELEASE_PAT"]}, path=".github/workflows/commit.yml", repo="o/r", score=81)
    weak = H.F(rule="py.weak-hash", path="src/a.py", repo="o/r", score=75)
    ssrf = H.F(rule="py.ssrf", path="srv/api.py", repo="o/r", score=70)
    texts = {("o/r", pwn.path): H.PWN_REQUEST, ("o/r", inline.path): H.TOKEN_INLINE_WR,
             ("o/r", ssrf.path): "import requests\nrequests.get(url)\n"}
    return pwn, inline, weak, ssrf, texts


class Flow(unittest.TestCase):
    def run_flow(self, reported, texts, dr, offline=True, known_fps=frozenset(), **kw):
        watch, meta = [], {}
        out = judgeflow.run(list(reported), watch, set(known_fps), dr, texts, CFG, meta, offline=offline,
                            lookup=None, **kw)
        return out, watch, meta

    def test_routing_and_no_ai_for_rejects(self):
        pwn, inline, weak, ssrf, texts = setup()
        dr = FakeJudge()
        out, watch, meta = self.run_flow([weak, inline, ssrf, pwn], texts, dr)
        self.assertEqual([f.rule for f in out], ["ci.pwn-request", "py.ssrf"])
        self.assertEqual({f.rule for f in watch}, {"ci.token-in-git-url", "py.weak-hash"})
        self.assertEqual([c[0] for c in dr.calls], ["ci.pwn-request", "py.ssrf"])   # supply chain first
        self.assertEqual(meta["judge_stage"]["facts_rejected"], 1)
        self.assertEqual(meta["judge_stage"]["low_value"], 1)
        self.assertIn("facts", inline.evidence)
        self.assertTrue(any("facts:" in n for n in inline.score_notes))
        self.assertIsNotNone(dr.calls[0][2])   # facts passed to the judge

    def test_judge_reject_and_tiers(self):
        pwn, _i, _w, ssrf, texts = setup()
        dr = FakeJudge({"py.ssrf": {"verdict": "no", "confidence": 0.8, "outsider_triggerable": False,
                                    "reason": "internal"}})
        out, watch, meta = self.run_flow([pwn, ssrf], texts, dr)
        self.assertEqual([f.rule for f in out], ["ci.pwn-request"])
        self.assertEqual(pwn.evidence["tier"], "high")
        self.assertEqual(meta["judge_stage"]["judge_rejected"], 1)

    def test_low_confidence_no_is_kept_and_tiers_sorted(self):
        pwn, _i, _w, ssrf, texts = setup()
        dr = FakeJudge({"py.ssrf": {"verdict": "no", "confidence": 0.4, "outsider_triggerable": False, "reason": ""},
                        "ci.pwn-request": {"verdict": "needs-check", "confidence": 0.5,
                                           "outsider_triggerable": True, "reason": ""}})
        out, _w2, _m = self.run_flow([pwn, ssrf], texts, dr)
        self.assertEqual([f.evidence["tier"] for f in out], ["medium", "low"])

    def test_budget_dry_defers(self):
        pwn, _i, _w, _s, texts = setup()
        out, watch, meta = self.run_flow([pwn], texts, FakeJudge(dry=True))
        self.assertEqual(out, [])
        self.assertEqual(pwn.evidence["judge"], "deferred")
        self.assertEqual(meta["judge_stage"]["deferred"], 1)

    def test_already_alerted_passes_untouched(self):
        pwn, inline, _w, _s, texts = setup()
        dr = FakeJudge()
        out, watch, _m = self.run_flow([inline], texts, dr, known_fps={inline.fingerprint})
        self.assertEqual(out, [inline])
        self.assertEqual(dr.calls, [])

    def test_judge_disabled_keeps_high_value(self):
        pwn, inline, weak, _s, texts = setup()
        out, watch, _m = self.run_flow([pwn, inline, weak], texts, None)
        self.assertEqual([f.rule for f in out], ["ci.pwn-request"])

    def test_known_bug_demotes(self):
        pwn, _i, _w, _s, texts = setup()
        kb = {"checked": True, "known": True, "matches": [{"id": "GHSA-1"}], "related": [], "errors": []}
        with mock.patch("scanner.knownbug.check", return_value=kb):
            out, watch, meta = self.run_flow([pwn], texts, FakeJudge(), offline=False)
        self.assertEqual(out, [])
        self.assertEqual(meta["judge_stage"]["known"], 1)
        self.assertIn("GHSA-1", pwn.score_notes[-1])

    def test_known_bug_error_does_not_block(self):
        pwn, _i, _w, _s, texts = setup()
        with mock.patch("scanner.knownbug.check", side_effect=RuntimeError("boom")):
            out, _w2, _m = self.run_flow([pwn], texts, FakeJudge(), offline=False)
        self.assertEqual(out, [pwn])
        self.assertIn("boom", pwn.evidence["known_bug"]["errors"][0])

    def test_facts_crash_does_not_kill_run(self):
        pwn, _i, _w, _s, texts = setup()
        with mock.patch("scanner.facts.gather", side_effect=ValueError("bad")):
            out, _w2, _m = self.run_flow([pwn], texts, FakeJudge())
        self.assertEqual(out, [pwn])
        self.assertIn("bad", pwn.evidence["facts"]["error"])

    def test_big_file_trimmed_for_judge(self):
        f = H.F(rule="py.ssrf", path="srv/big.py", repo="o/r", line=1500)
        texts = {("o/r", f.path): "\n".join("x = 1" for _ in range(5000))}
        dr = FakeJudge()
        self.run_flow([f], texts, dr)
        self.assertLessEqual(dr.calls[0][1], 16000)

    def test_switches_off(self):
        _p, inline, weak, _s, texts = setup()
        watch, meta = [], {}
        cfg = {"judge": {"facts_reject": False, "skip_low_value": False}, "value": {}, "knownbug": {}}
        out = judgeflow.run([inline, weak], watch, set(), None, texts, cfg, meta, offline=True, lookup=None)
        self.assertEqual(len(out), 2)

    def test_empty(self):
        self.assertEqual(self.run_flow([], {}, FakeJudge())[0], [])


if __name__ == "__main__":
    unittest.main()
