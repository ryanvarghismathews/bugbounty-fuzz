"""Ready-to-paste report (report.write_submit_file / issue_body) and the digest's new sections."""
import datetime as dt
import shutil
import tempfile
import unittest
from pathlib import Path

from tests import helpers as H
from tests.test_digest import FakeGH
from scanner import checklist, digest, report

NOW = dt.datetime(2026, 12, 14, 3, 20, tzinfo=dt.timezone.utc)
DCFG = {"enabled": True, "hour_utc": 3, "post_when_empty": False}


def judged():
    f = H.wf_finding(H.PWN_REQUEST, "npm install", "ci.pwn-request", {"loot": ["secrets: NPM_TOKEN"]},
                     path=".github/workflows/pwn.yml", repo="o/r", score=85)
    f.ai = {"judge": {"verdict": "yes", "confidence": 0.9, "outsider_triggerable": True, "reason": "x"},
            "title": "Fork code runs with secrets", "impact": "Secret theft", "repro_steps": ["one", "two"]}
    f.evidence["known_bug"] = {"checked": True, "known": False}
    f.evidence["facts"] = {"kind": "ci", "checks": {"fork_can_trigger": True, "attacker_code_executes": True,
                                                    "secrets_or_write_token": True}}
    return f


class SubmitFile(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_folder_has_submit_file_in_meta_order(self):
        f = judged()
        f.evidence["checklist"] = checklist.answer(f)
        folder = report.write_folder(self.d, 1, f, H.PWN_REQUEST)
        text = (folder / "SUBMIT_TO_META.md").read_text()
        order = [text.index(h) for h in ("### Is it worth sending?", "## Title", "## Description", "## Impact",
                                         "## Mobile app version", "## Setup steps", "## Reproduction steps",
                                         "## Proof")]
        self.assertEqual(order, sorted(order))
        self.assertIn("Fork code runs with secrets", text)
        self.assertIn("**Yes**", text)
        self.assertIn("Your step", text)
        self.assertIn("Nothing here has been sent to Meta", text)

    def test_not_judged_says_so(self):
        f = H.F(rule="py.ssrf", path="a.py", repo="o/r")
        folder = report.write_folder(self.d, 2, f, "x = 1\n")
        self.assertIn("Checklist not answered yet", (folder / "SUBMIT_TO_META.md").read_text())

    def test_rewrite_after_import_updates_checklist(self):
        f = judged()
        folder = report.write_folder(self.d, 3, f, H.PWN_REQUEST)
        self.assertIn("not answered", (folder / "SUBMIT_TO_META.md").read_text())
        report.write_submit_file(folder, f, checklist.answer(f))
        self.assertNotIn("not answered", (folder / "SUBMIT_TO_META.md").read_text())

    def test_issue_body_carries_checklist_only_when_answered(self):
        f = judged()
        folder = report.write_folder(self.d, 4, f, H.PWN_REQUEST)
        self.assertNotIn("Is it worth sending?", report.issue_body(f, str(folder), None))
        f.evidence["checklist"] = checklist.answer(f)
        body = report.issue_body(f, str(folder), None)
        self.assertIn("Is it worth sending?", body)
        self.assertIn("SUBMIT_TO_META.md", body)
        self.assertIn(f"fp:{f.fingerprint}", body)       # learner's marker still there

    def test_missing_folder_files_do_not_crash(self):
        f = judged()
        (self.d / "empty").mkdir()
        out = report.write_submit_file(self.d / "empty", f)
        self.assertTrue(out.exists())


class DigestSections(unittest.TestCase):
    def test_maybe_noisy_and_waiting_lines(self):
        st = {"digest_maybe": [{"repo": "o/r", "path": "a.py", "line": 3, "cls": "SSRF",
                                "gaps": "is it new and in scope: unsure"}],
              "digest_noisy": [{"rule": "py.weak", "false_alarms": 4, "days": 30}],
              "unjudged": {"a": {}, "b": {}}}
        _, body = digest.render(st, NOW)
        self.assertIn("### Maybe (no Issue)", body)
        self.assertIn("is it new and in scope: unsure", body)
        self.assertIn("`py.weak`", body)
        self.assertIn("keep_on", body)
        self.assertIn("**2** leads", body)

    def test_posts_when_only_maybes_then_clears(self):
        st = {"digest_maybe": [{"repo": "o/r", "path": "a", "line": 1, "cls": "c", "gaps": "g"}]}
        gh = FakeGH()
        self.assertTrue(digest.maybe_post(gh, "me/r", st, DCFG, NOW).startswith("https://"))
        self.assertEqual((st["digest_maybe"], st["digest_noisy"]), ([], []))

    def test_nothing_new_skips(self):
        st = {}
        self.assertEqual(digest.maybe_post(FakeGH(), "me/r", st, DCFG, NOW), "skipped")

    def test_failed_post_keeps_maybes(self):
        st = {"digest_maybe": [{"repo": "o/r", "path": "a", "line": 1, "cls": "c", "gaps": "g"}]}
        self.assertEqual(digest.maybe_post(FakeGH(fail=True), "me/r", st, DCFG, NOW), "")
        self.assertEqual(len(st["digest_maybe"]), 1)

    def test_long_maybe_list_is_capped(self):
        st = {"digest_maybe": [{"repo": "o/r", "path": str(i), "line": 1, "cls": "c", "gaps": "g"}
                               for i in range(25)]}
        _, body = digest.render(st, NOW)
        self.assertIn("and 5 more", body)

    def test_new_stat_lines(self):
        st = {}
        digest.add_stats(st, {"checklist_no": 2, "noisy": 1})
        _, body = digest.render(st, NOW)
        self.assertIn("a checklist answer was no: 2", body)
        self.assertIn("switched-off noisy rule: 1", body)


if __name__ == "__main__":
    unittest.main()
