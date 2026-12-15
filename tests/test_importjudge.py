"""Private-side judging, maybe list, weekly re-check and noisy-rule switch (scanner/importjudge.py)."""
import datetime as dt
import tempfile
import unittest
from pathlib import Path

from tests import helpers as H
from scanner import importjudge as ij
from scanner.import_drops import _finding_from

NOW = dt.datetime(2026, 12, 14, 12, 0, tzinfo=dt.timezone.utc)
CFG = {"judge": {}, "value": {}, "knownbug": {"enabled": True},
       "checklist": {"enabled": True, "recheck_days": 7, "maybe_expire_weeks": 8},
       "noisy": {"enabled": True, "window_days": 30, "min_false": 3, "keep_on": []}}
YES = {"verdict": "yes", "confidence": 0.9, "outsider_triggerable": True, "reason": "ok"}
NO = {"verdict": "no", "confidence": 0.9, "outsider_triggerable": False, "reason": "localhost only"}


class FakeDR:
    enabled = True
    max_bytes = 20000

    def __init__(self, verdict=None, dry=False):
        self.verdict, self.dry, self.calls = verdict or YES, dry, 0

    def judge(self, f, code, facts=None, priority="high"):
        self.calls += 1
        return None if self.dry else dict(self.verdict)


class FakeGH:
    """GitHub advisories: none. file_text: returns the given text."""
    offline = False

    def __init__(self, text=None, status=200):
        self.text, self.last_status = text, status

    def paginate(self, *a, **k):
        return []

    def get(self, *a, **k):
        return []

    def repo_advisories(self, repo):
        return []

    def file_text(self, repo, path, ref=None):
        return self.text


def pwn():
    return H.wf_finding(H.PWN_REQUEST, "npm install", "ci.pwn-request", {"loot": ["secrets: NPM_TOKEN"]},
                        path=".github/workflows/pwn.yml", repo="facebook/r", score=85)


def no_osv(url, body):
    return {"vulns": []}


class JudgeLead(unittest.TestCase):
    def test_unjudged_lead_is_judged_and_passes(self):
        f = pwn()
        st, _ = ij.judge_lead(f, H.PWN_REQUEST, FakeDR(), CFG, gh=FakeGH(), post=no_osv, lookup=None)
        self.assertEqual(st, "judged")
        self.assertEqual(f.ai["judge"]["verdict"], "yes")
        self.assertEqual(ij.decide(f, CFG)["result"], "pass")

    def test_scan_deferred_mark_is_cleared_and_rejudged(self):
        f = pwn()
        f.evidence["judge"] = "deferred"
        dr = FakeDR()
        st, _ = ij.judge_lead(f, H.PWN_REQUEST, dr, CFG, gh=FakeGH(), post=no_osv, lookup=None)
        self.assertEqual((st, dr.calls), ("judged", 1))
        self.assertNotEqual(f.evidence.get("judge"), "deferred")

    def test_no_tokens_defers(self):
        f = pwn()
        st, why = ij.judge_lead(f, H.PWN_REQUEST, FakeDR(dry=True), CFG, gh=FakeGH(), post=no_osv, lookup=None)
        self.assertEqual(st, "deferred")
        self.assertIn("tokens", why)

    def test_no_key_defers(self):
        self.assertEqual(ij.judge_lead(pwn(), "", None, CFG)[0], "deferred")
        off = FakeDR()
        off.enabled = False
        self.assertEqual(ij.judge_lead(pwn(), "", off, CFG)[0], "deferred")

    def test_judge_no_is_rejected(self):
        st, why = ij.judge_lead(pwn(), H.PWN_REQUEST, FakeDR(NO), CFG, gh=FakeGH(), post=no_osv, lookup=None)
        self.assertEqual(st, "rejected")
        self.assertIn("not exploitable", why)

    def test_already_judged_skips_ai_but_checks_advisories(self):
        f = pwn()
        f.ai = {"judge": dict(YES)}
        dr = FakeDR()
        st, _ = ij.judge_lead(f, "", dr, CFG, gh=FakeGH(), post=no_osv)
        self.assertEqual((st, dr.calls), ("judged", 0))
        self.assertTrue(f.evidence["known_bug"]["checked"])

    def test_already_judged_but_public_advisory_rejected(self):
        f = pwn()
        f.ai = {"judge": dict(YES)}
        adv = {"vulns": [{"id": "OSV-1", "summary": "bug in pwn.yml workflow",
                          "details": "pull_request_target pwn.yml", "references": [{"url": "https://github.com/o/r"}],
                          "database_specific": {"cwe_ids": ["CWE-94"]}}]}
        f.commit = "a" * 40
        st, why = ij.judge_lead(f, "", FakeDR(), CFG, gh=FakeGH(), post=lambda u, b: adv)
        self.assertEqual(st, "rejected")
        self.assertIn("OSV-1", why)

    def test_judge_crash_defers(self):
        class Boom(FakeDR):
            def judge(self, *a, **k):
                raise RuntimeError("boom")
        st, _ = ij.judge_lead(pwn(), H.PWN_REQUEST, Boom(), CFG, gh=FakeGH(), post=no_osv, lookup=None)
        self.assertEqual(st, "deferred")

    def test_code_for_prefers_saved_file(self):
        f = pwn()
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "attachments").mkdir()
            (Path(d) / "attachments" / "vulnerable_pwn.yml").write_text("SAVED")
            self.assertEqual(ij.code_for(Path(d), f), "SAVED")
            self.assertEqual(ij.code_for(None, f), f.snippet)
            self.assertEqual(ij.code_for(Path(d) / "missing", f), f.snippet)


class MaybeList(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())

    def add(self, state, f, since=NOW):
        ans = ij.decide(f, CFG)
        ij.add_maybe(state, f, "reports/imported/F01_x", ans, since)
        return ans

    def test_add_maybe_once_in_digest(self):
        st = {}
        f = H.F(rule="py.ssrf", repo="o/r", path="a.py")
        self.add(st, f)
        self.add(st, f)
        self.assertEqual(len(st["maybe"]), 1)
        self.assertEqual(len(st["digest_maybe"]), 1)

    def test_recheck_due(self):
        st = {}
        self.assertFalse(ij.recheck_due(st, CFG, NOW))           # nothing to re-check
        st["maybe"] = {"x": {}}
        self.assertTrue(ij.recheck_due(st, CFG, NOW))
        st["maybe_recheck_last"] = "2026-12-10T00:00:00Z"
        self.assertFalse(ij.recheck_due(st, CFG, NOW))
        st["maybe_recheck_last"] = "2026-12-01T00:00:00Z"
        self.assertTrue(ij.recheck_due(st, CFG, NOW))
        self.assertFalse(ij.recheck_due(st, dict(CFG, checklist={"enabled": False}), NOW))

    def test_recheck_promotes_when_judge_now_says_yes(self):
        st = {}
        f = pwn()
        self.assertEqual(self.add(st, f)["result"], "maybe")
        res = ij.recheck_maybes(st, CFG, FakeDR(), FakeGH(), self.root, _finding_from, now=NOW,
                                post=no_osv, lookup=None)
        self.assertEqual(len(res["promote"]), 1)
        self.assertEqual(st["maybe"], {})

    def test_recheck_drops_on_no(self):
        st = {}
        self.add(st, pwn())
        res = ij.recheck_maybes(st, CFG, FakeDR(NO), FakeGH(), self.root, _finding_from, now=NOW,
                                post=no_osv, lookup=None)
        self.assertEqual((len(res["dropped"]), st["maybe"]), (1, {}))

    def test_recheck_keeps_then_expires_without_tokens(self):
        st = {}
        self.add(st, pwn(), NOW - dt.timedelta(days=10))
        res = ij.recheck_maybes(st, CFG, FakeDR(dry=True), FakeGH(), self.root, _finding_from, now=NOW,
                                post=no_osv, lookup=None)
        self.assertEqual(res["kept"], 1)
        res = ij.recheck_maybes(st, CFG, FakeDR(dry=True), FakeGH(), self.root, _finding_from,
                                now=NOW + dt.timedelta(weeks=8), post=no_osv, lookup=None)
        self.assertEqual((len(res["expired"]), st["maybe"]), (1, {}))

    def test_recheck_drops_when_fixed_upstream(self):
        st = {}
        self.add(st, pwn())
        res = ij.recheck_maybes(st, CFG, FakeDR(), FakeGH(), self.root, _finding_from, now=NOW,
                                still_there=lambda f, folder: False, post=no_osv, lookup=None)
        self.assertEqual(len(res["dropped"]), 1)
        self.assertIn("fixed upstream", res["dropped"][0])

    def test_recheck_survives_still_there_error(self):
        st = {}
        self.add(st, pwn())

        def boom(f, folder):
            raise OSError("net down")
        res = ij.recheck_maybes(st, CFG, FakeDR(), FakeGH(), self.root, _finding_from, now=NOW,
                                still_there=boom, post=no_osv, lookup=None)
        self.assertEqual(len(res["promote"]), 1)

    def test_still_there(self):
        f = pwn()
        old = H.PWN_REQUEST
        self.assertTrue(ij.still_there(FakeGH(H.PWN_REQUEST), f, old))
        self.assertFalse(ij.still_there(FakeGH("name: ci\n"), f, old))
        self.assertTrue(ij.still_there(FakeGH(None, 500), f, old))      # unknown -> keep
        self.assertFalse(ij.still_there(FakeGH(None, 404), f, old))     # file gone

    def test_unjudged_queue_dedupes(self):
        st = {}
        fd = pwn().to_dict()
        ij.queue_unjudged(st, fd, "r", "no tokens", NOW)
        ij.queue_unjudged(st, fd, "r", "no tokens", NOW)
        self.assertEqual(len(st["unjudged"]), 1)


def issue(rule, state="closed", labels=(), closed_days=5, reason="", state_reason="not_planned", created_days=40):
    body = f"x\n<!-- fp:{'ab' * 8} rule:{rule} -->"
    labs = [{"name": l} for l in labels] + ([{"name": f"why:{reason}"}] if reason else [])
    return {"number": 1, "body": body, "title": "t - o/r", "labels": labs, "state": state,
            "state_reason": state_reason,
            "closed_at": (NOW - dt.timedelta(days=closed_days)).isoformat() if state == "closed" else None,
            "created_at": (NOW - dt.timedelta(days=created_days)).isoformat()}


class Noisy(unittest.TestCase):
    def test_three_false_alarms_switch_off_once(self):
        st = {}
        iss = [issue("py.weak", labels=["false-positive"]) for _ in range(3)]
        self.assertEqual(ij.update_noisy(iss, st, CFG, NOW), ["py.weak"])
        self.assertEqual(ij.update_noisy(iss, st, CFG, NOW), [])       # no second digest line
        self.assertTrue(ij.is_noisy({"rule": "py.weak"}, st, CFG))
        self.assertFalse(ij.is_noisy({"rule": "py.other"}, st, CFG))
        self.assertEqual(len(st["digest_noisy"]), 1)

    def test_two_is_not_enough(self):
        st = {}
        self.assertEqual(ij.update_noisy([issue("r", labels=["false-positive"])] * 2, st, CFG, NOW), [])

    def test_one_submitted_keeps_rule_on(self):
        iss = [issue("r", reason="test-code")] * 3 + [issue("r", state="open", labels=["submitted"])]
        self.assertEqual(ij.update_noisy(iss, {}, CFG, NOW), [])

    def test_recent_open_lead_keeps_rule_on(self):
        iss = [issue("r", labels=["false-positive"])] * 3 + [issue("r", state="open", created_days=2)]
        self.assertEqual(ij.update_noisy(iss, {}, CFG, NOW), [])

    def test_old_closes_outside_window_ignored(self):
        iss = [issue("r", labels=["false-positive"], closed_days=45)] * 3
        self.assertEqual(ij.update_noisy(iss, {}, CFG, NOW), [])

    def test_closed_completed_without_reason_counts_as_kept(self):
        iss = [issue("r", labels=["false-positive"])] * 3 + [issue("r", state_reason="completed")]
        self.assertEqual(ij.update_noisy(iss, {}, CFG, NOW), [])

    def test_keep_on_wins_and_clears(self):
        st = {"noisy_off": {"r": {"since": "x"}}}
        cfg = dict(CFG, noisy=dict(CFG["noisy"], keep_on=["r"]))
        self.assertEqual(ij.update_noisy([issue("r", labels=["false-positive"])] * 3, st, cfg, NOW), [])
        self.assertNotIn("r", st["noisy_off"])
        self.assertFalse(ij.is_noisy({"rule": "r"}, {"noisy_off": {"r": {}}}, cfg))

    def test_disabled_and_junk_input(self):
        self.assertEqual(ij.update_noisy([issue("r", labels=["false-positive"])] * 3, {},
                                         dict(CFG, noisy={"enabled": False}), NOW), [])
        self.assertEqual(ij.update_noisy([{}, {"body": None}, issue("")], {}, CFG, NOW), [])
        self.assertEqual(ij.update_noisy(None, {}, CFG, NOW), [])


if __name__ == "__main__":
    unittest.main()
