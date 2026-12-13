"""Upgrade 2: judge test set runner."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import helpers as H
from scanner import judge_eval


def case(cid, label, f, code="", wfs=None, registry=None):
    d = f.to_dict()
    c = {"id": cid, "label": label, "finding": d, "code": code}
    if wfs is not None:
        c["workflows"] = wfs
    if registry is not None:
        c["registry"] = registry
    return c


def cases():
    inline = H.wf_finding(H.TOKEN_INLINE_WR, "git push", "ci.token-in-git-url", {"loot": ["secrets: X"]})
    py = H.F(rule="dep.confusion", path="requirements.txt", evidence={"registry": "PyPI", "package": "python"})
    unclaimed = H.F(rule="dep.confusion", path="requirements.txt",
                    evidence={"registry": "PyPI", "package": "acme-private-lib"})
    pwn = H.wf_finding(H.PWN_REQUEST, "npm install", "ci.pwn-request", {"loot": ["secrets: NPM_TOKEN"]})
    return [case("fp-inline", "fp", inline, H.TOKEN_INLINE_WR),
            case("fp-python", "fp", py),
            case("tp-unclaimed", "tp", unclaimed, registry={"pypi:acme-private-lib": False}),
            case("tp-pwn", "tp", pwn, H.PWN_REQUEST)]


class FakeDR:
    enabled = True

    def __init__(self, verdict):
        self.verdict, self.tokens_used, self.n = verdict, 0, 0

    def _current(self, *a):
        return type("P", (), {"name": "groq", "model": "m"})()

    def judge(self, f, code, facts=None, priority="high"):
        self.n += 1
        self.tokens_used += 100
        return self.verdict


class Eval(unittest.TestCase):
    def test_offline_metrics(self):
        r = judge_eval.evaluate(cases(), {}, offline=True)
        self.assertEqual((r["fp_stopped"], r["fp_cases"]), (2, 2))
        self.assertEqual((r["tp_kept"], r["tp_cases"]), (2, 2))
        self.assertEqual((r["fp_stop_rate"], r["tp_keep_rate"]), (1.0, 1.0))
        self.assertEqual(r["tokens"], 0)

    def test_live_cache_saves_tokens(self):
        dr = FakeDR({"verdict": "yes", "confidence": 0.9, "outsider_triggerable": True, "reason": ""})
        cache = {}
        judge_eval.evaluate(cases(), {}, offline=False, dr=dr, cache=cache)
        self.assertEqual(dr.n, 2)            # only the two that pass facts+value reach the judge
        r2 = judge_eval.evaluate(cases(), {}, offline=False, dr=dr, cache=cache)
        self.assertEqual(dr.n, 2)            # cached
        self.assertEqual(r2["tokens"], 0)

    def test_prompt_change_busts_cache(self):
        dr = FakeDR({"verdict": "yes", "confidence": 0.9, "outsider_triggerable": True, "reason": ""})
        cache = {}
        judge_eval.evaluate(cases(), {}, offline=False, dr=dr, cache=cache)
        with mock.patch("scanner.deepread.SYSTEM_JUDGE", "changed prompt"):
            judge_eval.evaluate(cases(), {}, offline=False, dr=dr, cache=cache)
        self.assertEqual(dr.n, 4)

    def test_judge_losing_tp_is_regression(self):
        base = judge_eval.evaluate(cases(), {}, offline=False,
                                   dr=FakeDR({"verdict": "yes", "confidence": .9, "outsider_triggerable": True, "reason": ""}))
        bad = judge_eval.evaluate(cases(), {}, offline=False,
                                  dr=FakeDR({"verdict": "no", "confidence": .9, "outsider_triggerable": False, "reason": "x"}))
        self.assertEqual(bad["tp_keep_rate"], 0.0)
        reg, why = judge_eval.compare(bad, base)
        self.assertTrue(reg)
        self.assertIn("tp-unclaimed", why)
        self.assertFalse(judge_eval.compare(base, base)[0])

    def test_mode_mismatch_and_no_baseline(self):
        r = judge_eval.evaluate(cases(), {}, offline=True)
        self.assertFalse(judge_eval.compare(r, None)[0])
        self.assertFalse(judge_eval.compare(r, {"mode": "live", "tp_keep_rate": 1.0})[0])

    def test_not_judged_when_dry(self):
        r = judge_eval.evaluate(cases(), {}, offline=False, dr=FakeDR(None))
        self.assertEqual(r["not_judged"], 2)
        self.assertIsNone(r["tp_keep_rate"])

    def test_bad_lines_skipped_and_main_writes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "cases.jsonl"
            lines = [json.dumps(c) for c in cases()] + ["# comment", "{bad json", json.dumps({"label": "x"})]
            p.write_text("\n".join(lines))
            self.assertEqual(len(judge_eval.load_cases(p)), 4)
            rc = judge_eval.main(["--offline", "--cases", str(p), "--out", d, "--set-baseline"])
            self.assertEqual(rc, 0)
            res = json.loads((Path(d) / "LAST_RESULT.json").read_text())
            self.assertFalse(res["regression"])
            self.assertTrue((Path(d) / "BASELINE.json").exists())
            self.assertIn("| fp-python | fp | ok | facts |", (Path(d) / "LAST_RESULT.md").read_text())
            self.assertEqual(judge_eval.main(["--offline", "--cases", str(Path(d) / "none.jsonl"), "--out", d]), 0)

    def test_partial_run_never_becomes_baseline(self):
        # a live run that ran out of tokens part way must not set the bar for later runs
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "cases.jsonl"
            p.write_text("\n".join(json.dumps(c) for c in cases()))
            with mock.patch("scanner.deepread.DeepReader", return_value=FakeDR(None)):
                rc = judge_eval.main(["--cases", str(p), "--out", d, "--set-baseline"])
            self.assertEqual(rc, 0)
            self.assertFalse((Path(d) / "BASELINE.json").exists())
            md = (Path(d) / "LAST_RESULT.md").read_text()
            self.assertIn("Real bugs kept: 0 of 0 judged (2 cases", md)
            # a complete run is saved
            with mock.patch("scanner.deepread.DeepReader",
                            return_value=FakeDR({"verdict": "yes", "confidence": 0.9,
                                                 "outsider_triggerable": True, "reason": "r"})):
                judge_eval.main(["--cases", str(p), "--out", d, "--set-baseline"])
            self.assertTrue((Path(d) / "BASELINE.json").exists())

    def test_baseline_ok_rules(self):
        self.assertTrue(judge_eval.baseline_ok({"errors": 0, "not_judged": 0})[0])
        self.assertFalse(judge_eval.baseline_ok({"errors": 0, "not_judged": 3})[0])
        self.assertFalse(judge_eval.baseline_ok({"errors": 1, "not_judged": 0})[0])

    def test_crashing_case_counts_as_error(self):
        c = cases()[:1]
        with mock.patch("scanner.facts.gather", side_effect=RuntimeError("x")):
            r = judge_eval.evaluate(c, {}, offline=True)
        self.assertEqual(r["errors"], 1)
        self.assertTrue(judge_eval.compare(r, None)[0])


if __name__ == "__main__":
    unittest.main()
