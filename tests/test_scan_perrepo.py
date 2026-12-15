"""Per-repo post-scan pipeline (scan.make_ctx / scan.finalize): each repo's leads are filtered, judged,
written to their own report folder and findings file as soon as that repo is scanned."""
import argparse
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import helpers as H
import scan
from scanner.common import load_toml

CFG = load_toml("config.toml")
CHECKED = {"checked": True, "known": False, "matches": []}


class FakeDR:
    enabled = True
    max_bytes = 20000
    budget = None

    def __init__(self, dry=False):
        self.dry, self.judged, self.written = dry, 0, 0

    def judge(self, f, code, facts=None, priority="high"):
        self.judged += 1
        return None if self.dry else {"verdict": "yes", "confidence": 0.9, "outsider_triggerable": True,
                                      "reason": "fake", "verify_step": "v"}

    def write_report(self, f, code, priority="high"):
        self.written += 1
        return {"title": "T", "reasoning": "r", "impact": "i", "repro_steps": ["a"]}

    def status(self):
        return "fake"

    def provider_health(self):
        return {}


class FakeOwn:
    def __init__(self):
        self.issues = []

    def create_issue(self, repo, title, body, labels):
        self.issues.append({"title": title, "body": body, "labels": labels})
        return {"html_url": f"https://example.invalid/{len(self.issues)}", "number": len(self.issues)}

    def dispatch_workflow(self, *a, **k):
        return None


def lead(repo):
    f = H.wf_finding(H.PWN_REQUEST, "npm install", "ci.pwn-request", {"loot": ["secrets: NPM_TOKEN"]},
                     path=".github/workflows/pwn.yml", repo=repo, score=90)
    f.evidence["known_bug"] = dict(CHECKED)
    return f


class PerRepo(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.p1 = mock.patch.object(scan, "ROOT", self.tmp)
        self.p2 = mock.patch.object(scan, "STATE_FILE", self.tmp / "state.json")
        # never touch the repo's own ledger (reports/ALL_BUGS.md) from a test
        self.p3 = mock.patch.object(scan.ledger, "LEDGER_MD", self.tmp / "ALL_BUGS.md")
        for p in (self.p1, self.p2, self.p3):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def ctx(self, dr=None, no_issues=True, own=None, own_repo=None):
        args = argparse.Namespace(date="2026-12-14", no_issues=no_issues, offline=True, ai="none")
        state, meta = {}, {"errors": [], "new_repos": []}
        self.texts = {}
        c = scan.make_ctx(args, CFG, state, meta, scan.GitHub(token="x", offline=True), own, own_repo, dr or FakeDR(), self.texts,
                          {}, [], {})
        return c

    def run_repo(self, c, repo):
        f = lead(repo)
        self.texts[(repo, f.path)] = H.PWN_REQUEST
        return scan.finalize([f], c)

    def day(self):
        return self.tmp / "reports" / "2026-12-14"

    def test_each_repo_writes_its_folder_and_findings_file_at_once(self):
        c = self.ctx()
        self.run_repo(c, "meta-llama/aaa")
        # a batch killed now still has repo aaa's lead ready for the drop
        self.assertEqual(len(list(self.day().glob("F01_*"))), 1)
        self.assertTrue((self.day() / "findings.json").exists())
        self.run_repo(c, "meta-llama/bbb")
        folders = sorted(p.name for p in self.day().glob("F*_*"))
        self.assertEqual([n[:3] for n in folders], ["F01", "F02"])
        files = sorted(self.day().glob("findings*.json"))
        self.assertEqual(len(files), 2)
        repos = [json.loads(p.read_text())["reported"][0]["repo"] for p in files]
        self.assertEqual(sorted(repos), ["meta-llama/aaa", "meta-llama/bbb"])

    def test_killed_after_first_repo_keeps_it(self):
        c = self.ctx()
        self.run_repo(c, "meta-llama/aaa")
        # nothing more runs (the batch is killed here): the drop-ready files are already on disk
        self.assertTrue(any(self.day().glob("F01_*/SUBMIT_TO_META.md")))
        data = json.loads((self.day() / "findings.json").read_text())
        self.assertEqual(len(data["reported"]), 1)

    def test_no_tokens_lead_still_goes_into_the_drop_marked_deferred(self):
        dr = FakeDR(dry=True)
        c = self.ctx(dr)
        out = self.run_repo(c, "meta-llama/aaa")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].evidence.get("judge"), "deferred")
        self.assertEqual(dr.written, 0)               # no write-up tokens spent on an unjudged lead
        self.assertTrue(any(self.day().glob("F01_*")))

    def test_issue_mode_only_all_yes_opens_an_issue(self):
        own = FakeOwn()
        c = self.ctx(no_issues=False, own=own, own_repo="me/private")
        c.can_issue = True
        self.run_repo(c, "facebookincubator/aaa")      # judge yes + advisories checked + listed org: pass
        self.assertEqual(len(own.issues), 1)
        self.assertIn("Is it worth sending?", own.issues[0]["body"])
        f = lead("meta-llama/bbb")
        f.evidence["known_bug"] = {"checked": False}  # advisories not checked: maybe, no Issue
        self.texts[("meta-llama/bbb", f.path)] = H.PWN_REQUEST
        scan.finalize([f], c)
        self.assertEqual(len(own.issues), 1)
        self.assertTrue(any("maybe" in x for x in c.meta.get("checklist", [])))
        self.run_repo(c, "meta-llama/ccc")             # all else yes, but not on Meta's scope page
        self.assertEqual(len(own.issues), 1)

    def test_issue_mode_no_tokens_waits_on_watch(self):
        own = FakeOwn()
        c = self.ctx(FakeDR(dry=True), no_issues=False, own=own, own_repo="me/private")
        c.can_issue = True
        out = self.run_repo(c, "meta-llama/aaa")
        self.assertEqual((out, own.issues), ([], []))

    def test_final_call_writes_summary_and_state_even_with_nothing(self):
        c = self.ctx()
        scan.finalize([], c)                         # empty repo: no file
        self.assertFalse((self.day() / "findings.json").exists())
        scan.finalize([], c, final=True)
        self.assertTrue((self.day() / "SUMMARY.md").exists())
        self.assertTrue((self.day() / "findings.json").exists())
        self.assertTrue((self.tmp / "state.json").exists())

    def test_meta_counts_add_up_without_double_counting(self):
        c = self.ctx()
        self.run_repo(c, "meta-llama/aaa")
        self.run_repo(c, "meta-llama/bbb")
        scan.finalize([], c, final=True)
        self.assertEqual(c.meta["judge_stage"]["judged"], 2)
        per_file = [json.loads(p.read_text())["meta"].get("judge_stage", {}).get("judged", 0)
                    for p in self.day().glob("findings*.json")]
        self.assertEqual(sum(per_file), 2)

    def test_numbering_resumes_after_existing_folders(self):
        (self.day() / "F07_old_rule_abcdef").mkdir(parents=True)
        c = self.ctx()
        self.run_repo(c, "meta-llama/aaa")
        self.assertTrue(any(self.day().glob("F08_*")))

    def test_same_lead_twice_is_reported_once(self):
        c = self.ctx()
        self.run_repo(c, "meta-llama/aaa")
        out = self.run_repo(c, "meta-llama/aaa")
        self.assertEqual(len(list(self.day().glob("F*_*"))), 1)
        self.assertTrue(all(f.fingerprint in c.known_fps for f in out))


if __name__ == "__main__":
    unittest.main()
