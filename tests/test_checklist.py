"""The 3-question checklist (scanner/checklist.py): only all-yes opens an Issue."""
import unittest

from tests.helpers import F
from scanner import checklist


def judge(verdict="yes", outsider=True, conf=0.9, reason="r"):
    return {"verdict": verdict, "outsider_triggerable": outsider, "confidence": conf, "reason": reason}


def lead(kind="ci", checks=None, j=None, known=None, oos=False, dup=False, **kw):
    ev = {"facts": {"kind": kind, "checks": dict(checks or {})}}
    if known is not None:
        ev["known_bug"] = known
    if oos:
        ev["out_of_scope_cap"] = 60
    f = F(evidence=ev, **kw)
    if j:
        f.ai = {"judge": j}
    if dup:
        f.dup = {"likely": True, "matches": ["https://example.invalid/adv"]}
    return f


CHECKED = {"checked": True, "known": False, "matches": []}


class ChecklistTests(unittest.TestCase):
    def test_all_yes_passes(self):
        a = checklist.answer(lead(checks={"fork_can_trigger": True, "attacker_code_executes": True,
                                          "secrets_or_write_token": True}, j=judge(), known=CHECKED))
        self.assertEqual(a["result"], "pass")
        self.assertEqual([a[k]["answer"] for k in ("q1", "q2", "q3")], ["yes"] * 3)

    def test_fork_cannot_trigger_fails(self):
        a = checklist.answer(lead(checks={"fork_can_trigger": False}, j=judge(), known=CHECKED))
        self.assertEqual(a["q1"]["answer"], "no")
        self.assertEqual(a["result"], "fail")

    def test_guarded_job_fails(self):
        for c in ({"job_guard": "author check"}, {"environment_gate": True}, {"fork_approval": "approval-required"}):
            a = checklist.answer(lead(checks=dict(c, fork_can_trigger=True), j=judge(), known=CHECKED))
            self.assertEqual(a["q1"]["answer"], "no", c)

    def test_not_judged_is_maybe(self):
        a = checklist.answer(lead(checks={}, known=CHECKED))
        self.assertEqual(a["result"], "maybe")
        self.assertTrue(checklist.unsure_only_for_judge(a))

    def test_judge_no_confident_fails(self):
        a = checklist.answer(lead(j=judge("no", None, 0.8), known=CHECKED))
        self.assertEqual(a["q2"]["answer"], "no")
        self.assertEqual(a["result"], "fail")

    def test_judge_no_low_confidence_is_unsure(self):
        a = checklist.answer(lead(j=judge("no", None, 0.3), known=CHECKED))
        self.assertEqual(a["q2"]["answer"], "unsure")

    def test_judge_needs_check_is_maybe(self):
        a = checklist.answer(lead(j=judge("needs-check", None, 0.5), known=CHECKED))
        self.assertEqual(a["result"], "maybe")
        self.assertFalse(checklist.unsure_only_for_judge(a))

    def test_judge_outsider_false_fails(self):
        a = checklist.answer(lead(kind="other", j=judge("yes", False), known=CHECKED))
        self.assertEqual(a["q1"]["answer"], "no")

    def test_known_advisory_fails(self):
        a = checklist.answer(lead(j=judge(), known={"checked": True, "known": True,
                                                    "matches": [{"id": "GHSA-x"}]}))
        self.assertEqual(a["q3"]["answer"], "no")
        self.assertIn("GHSA-x", a["q3"]["why"])

    def test_advisories_unchecked_is_unsure(self):
        a = checklist.answer(lead(checks={"fork_can_trigger": True, "attacker_code_executes": True},
                                  j=judge(), known={"checked": False, "known": False}))
        self.assertEqual(a["q3"]["answer"], "unsure")
        self.assertEqual(a["result"], "maybe")

    def test_out_of_scope_and_duplicate_fail(self):
        self.assertEqual(checklist.answer(lead(j=judge(), known=CHECKED, oos=True))["q3"]["answer"], "no")
        self.assertEqual(checklist.answer(lead(j=judge(), known=CHECKED, dup=True))["q3"]["answer"], "no")

    def test_dependency_unclaimed_from_facts_alone(self):
        a = checklist.answer(lead(kind="dep", rule="dep.confusion",
                                  checks={"claimed_now": False, "ci_installs_manifest": True,
                                          "package": "pkg", "registry": "PyPI"}, known=CHECKED))
        self.assertEqual((a["q1"]["answer"], a["q2"]["answer"]), ("yes", "yes"))
        self.assertEqual(a["result"], "pass")

    def test_dependency_claimed_fails(self):
        a = checklist.answer(lead(kind="dep", checks={"claimed_now": True}, j=judge(), known=CHECKED))
        self.assertEqual(a["q1"]["answer"], "no")

    def test_secret_verified_live(self):
        a = checklist.answer(lead(kind="secret", rule="secret.x", checks={"verified_live": True}, known=CHECKED))
        self.assertEqual(a["result"], "pass")

    def test_works_on_dicts(self):
        f = lead(checks={"fork_can_trigger": True, "attacker_code_executes": True,
                         "secrets_or_write_token": True}, j=judge(), known=CHECKED)
        self.assertEqual(checklist.answer(f.to_dict())["result"], "pass")

    def test_empty_and_odd_input_never_crash(self):
        for x in ({}, {"evidence": None, "ai": None}, {"ai": {"judge": "deferred"}},
                  {"ai": {"judge": {"verdict": "yes", "confidence": None}}}):
            self.assertIn(checklist.answer(x)["result"], ("pass", "fail", "maybe"))

    def test_markdown_and_one_line(self):
        a = checklist.answer(lead(known=CHECKED))
        md = checklist.as_markdown(a)
        self.assertIn("| Question | Answer | Why |", md)
        self.assertIn("Your step", md)
        self.assertIn("unsure", checklist.one_line(a))
        b = checklist.answer(lead(checks={"fork_can_trigger": True, "attacker_code_executes": True,
                                          "secrets_or_write_token": True}, j=judge(), known=CHECKED))
        self.assertEqual(checklist.one_line(b), "all three yes")

    def test_pipe_in_reason_does_not_break_table(self):
        a = checklist.answer(lead(j=judge(reason="a | b"), known=CHECKED))
        self.assertNotIn("a | b", checklist.as_markdown(a))


if __name__ == "__main__":
    unittest.main()
