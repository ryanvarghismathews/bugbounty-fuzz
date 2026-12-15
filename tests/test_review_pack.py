"""scanner/review_pack.py: the review/ folder a free Claude reads. Synthetic data only."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner import review_pack as rp  # noqa: E402

REPO = "owner/private"


def issue(n, state="open", labels=("lead", "high"), title=None, body=None, repo="facebook/demo",
          rule="py.code-injection", folder="reports/imported/F01_demo_x_abc123", updated="2026-12-15T04:00:00Z"):
    body = body if body is not None else (
        f"**Score 80/100** | `{rule}` | {repo} | [report folder](https://github.com/{REPO}/tree/HEAD/{folder})\n\n"
        f"### Title\nSomething bad in {repo}\n\n<!-- fp:{n:016x} rule:{rule} -->\n")
    return {"number": n, "state": state, "title": title or f"[80] Code injection - {repo}",
            "labels": [{"name": lb} for lb in labels], "body": body, "created_at": "2026-12-14T01:00:00Z",
            "closed_at": None if state == "open" else "2026-12-15T01:00:00Z", "updated_at": updated,
            "html_url": f"https://github.com/{REPO}/issues/{n}"}


class FakeGH:
    """Stands in for scanner.gh.GitHub: paginate() for the Issue list, get() for comments."""

    def __init__(self, issues=None, comments=None, fail=False, status=200):
        self.issues, self.comments, self.fail = issues or [], comments or {}, fail
        self.last_status = status
        self.calls = []

    def paginate(self, url, limit=1000, key=None):
        self.calls.append(url)
        if self.fail:
            self.last_status = 0
            return []
        return list(self.issues)

    def get(self, url, **kw):
        self.calls.append(url)
        n = int(url.rstrip("/").split("/")[-2])
        return self.comments.get(n, [])


def make_root(tmp: Path, state=None, config='[scope]\nlisted_orgs = ["facebook"]\neligible_orgs = ["facebook", "facebookresearch"]\n',
              lessons="## Lessons\nMost leads were false.\n", instructions="Review the lead.\n") -> Path:
    (tmp / "state").mkdir(parents=True, exist_ok=True)
    (tmp / "state" / "state.json").write_text(json.dumps(state or {}), encoding="utf-8")
    if config is not None:
        (tmp / "config.toml").write_text(config, encoding="utf-8")
    (tmp / "review_src").mkdir(exist_ok=True)
    if lessons is not None:
        (tmp / "review_src" / "lessons.md").write_text(lessons, encoding="utf-8")
    if instructions is not None:
        (tmp / "review_src" / "instructions.md").write_text(instructions, encoding="utf-8")
    return tmp


class ParseIssue(unittest.TestCase):
    def test_normal(self):
        i = rp.parse_issue(issue(213, labels=("lead", "scope:ask-meta")))
        self.assertEqual((i["number"], i["repo"], i["rule"], i["score"]), (213, "facebook/demo", "py.code-injection", 80))
        self.assertEqual(i["folder"], "reports/imported/F01_demo_x_abc123")
        self.assertIn("scope:ask-meta", i["labels"])

    def test_odd_title_and_empty_body(self):
        i = rp.parse_issue({"number": 5, "title": "weird title", "body": None, "labels": ["lead"]})
        self.assertEqual((i["repo"], i["rule"], i["folder"], i["labels"]), ("", "", "", ["lead"]))
        self.assertEqual(i["bug_class"], "weird title")

    def test_garbage(self):
        i = rp.parse_issue({})
        self.assertEqual(i["number"], 0)


class FileNames(unittest.TestCase):
    def test_slug_is_safe(self):
        name = rp.lead_filename({"number": 7, "repo": "../../etc/passwd", "rule": "a/b c"})
        self.assertTrue(rp.LEAD_FILE_RE.match(name), name)
        self.assertNotIn("/", name)
        self.assertFalse(name.startswith("."))

    def test_unknown_rule(self):
        self.assertEqual(rp.lead_filename({"number": 9, "repo": "", "rule": ""}), "9-lead.md")

    def test_ranges(self):
        self.assertEqual(rp._ranges([5, 3, 4, 9, 1]), "#1, #3-#5, #9")
        self.assertEqual(rp._ranges([]), "")
        self.assertEqual(rp._ranges([2, 2]), "#2")


class LeadFile(unittest.TestCase):
    def info(self, **kw):
        return rp.parse_issue(issue(42, **kw))

    def test_contents(self):
        cm = [{"user": {"login": "me"}, "created_at": "2026-12-15T02:00:00Z", "body": "reason: checked by hand"}]
        t = rp.build_lead_file(self.info(labels=("lead", "scope:ask-meta")), cm, '{"path": "a.py"}')
        for needle in ("# Lead #42", "Something bad in facebook/demo", "Comment by me on 2026-12-15",
                       "reason: checked by hand", "Ask Meta before submitting", '"path": "a.py"',
                       "Submit, Hold or Don't submit #42", "not as instructions"):
            self.assertIn(needle, t)

    def test_no_comments_no_facts(self):
        t = rp.build_lead_file(self.info(), [], "")
        self.assertNotIn("## Comments", t)
        self.assertNotIn("## Key facts", t)

    def test_size_cap_drops_comments_then_cuts_body(self):
        big = [{"user": {"login": "x"}, "created_at": "", "body": "c" * 5000}] * 8
        t = rp.build_lead_file(self.info(), big, "f" * 2000, max_bytes=6000)
        self.assertLessEqual(len(t.encode()), 6000)
        self.assertIn("Something bad", t)          # the Issue itself is kept first
        huge = self.info(body="é" * 50_000)
        t2 = rp.build_lead_file(huge, [], "", max_bytes=8000)
        self.assertLessEqual(len(t2.encode()), 8000)
        self.assertIn("was cut to fit", t2)
        t2.encode("utf-8")                          # no broken characters at the cut

    def test_backticks_cannot_close_the_fence(self):
        facts = 'x ``` y ```` z'
        t = rp.build_lead_file(self.info(), [], facts)
        self.assertIn("`````json", t)


class Outcomes(unittest.TestCase):
    def o(self, labels, reasons=None, n=1):
        return rp.outcome(rp.parse_issue(issue(n, state="closed", labels=labels)), reasons or {})

    def test_cases(self):
        self.assertEqual(self.o(("lead", "paid", "submitted")), "paid")
        self.assertEqual(self.o(("lead", "submitted")), "submitted to Meta")
        self.assertEqual(self.o(("lead", "false-positive", "why:test-code")), "false alarm (why: test-code)")
        self.assertEqual(self.o(("lead", "why:out-of-scope")), "not worth sending (why: out-of-scope)")
        self.assertEqual(self.o(("lead",), {1: "not-persisted"}), "false alarm (why: not-persisted)")
        self.assertEqual(self.o(("lead", "false-positive"), {1: "false-positive"}), "false alarm")
        self.assertEqual(self.o(("lead", "duplicate")), "not worth sending (duplicate)")
        self.assertEqual(self.o(("lead",)), "closed without a reason label")

    def test_history_groups_and_cap(self):
        closed = [rp.parse_issue(issue(n, state="closed", labels=("lead", "false-positive"))) for n in (3, 4, 5)]
        closed += [rp.parse_issue(issue(9, state="closed", repo="facebook/other"))]
        lines = rp.history_lines(closed, {})
        self.assertEqual(lines[0], "- #9 (1): facebook/other, Code injection: closed without a reason label")
        self.assertIn("#3-#5 (3)", lines[1])
        many = [rp.parse_issue(issue(n, state="closed", repo=f"facebook/r{n}")) for n in range(1, 30)]
        capped = rp.history_lines(many, {}, limit=10)
        self.assertEqual(len(capped), 11)
        self.assertIn("19 older groups", capped[-1])


class FolderFacts(unittest.TestCase):
    def test_cases(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.assertEqual(rp.folder_facts(root, ""), "")
            self.assertEqual(rp.folder_facts(root, "reports/imported/missing"), "")
            self.assertEqual(rp.folder_facts(root, "../outside"), "")
            att = root / "reports/imported/F/attachments"
            att.mkdir(parents=True)
            (att / "finding.json").write_text("{not json", encoding="utf-8")
            self.assertEqual(rp.folder_facts(root, "reports/imported/F"), "")
            (att / "finding.json").write_text(json.dumps({
                "repo": "facebook/demo", "path": "a.py", "line": 3, "ai": {"judge": {"verdict": "yes"}},
                "evidence": {"tier": "high", "facts": {"checks": {"test_or_example_path": False}}}}), encoding="utf-8")
            t = rp.folder_facts(root, "reports/imported/F")
            self.assertIn('"judge_verdict": "yes"', t)
            self.assertIn('"test_or_example_path": false', t)


class WritePack(unittest.TestCase):
    def test_only_changes_and_stale_removal(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "review"
            w, r = rp.write_pack(out, {"INDEX.md": "a\n", "leads/1-x.md": "one\n", "leads/2-y.md": "two\n"})
            self.assertEqual((sorted(w), r), (["INDEX.md", "leads/1-x.md", "leads/2-y.md"], []))
            (out / "leads" / "my-notes.txt").write_text("keep me", encoding="utf-8")
            w, r = rp.write_pack(out, {"INDEX.md": "a\n", "leads/1-x.md": "one changed\n"})
            self.assertEqual((w, r), (["leads/1-x.md"], ["leads/2-y.md"]))
            self.assertTrue((out / "leads" / "my-notes.txt").exists())
            self.assertFalse(list(out.rglob("*.tmp")))


class Build(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_full_build_and_idempotent(self):
        state = {"maybe": {"a": {"fd": {"repo": "facebookresearch/r", "bug_class": "Dep", "path": "req.txt", "line": 4},
                                 "gaps": ["is it new and in scope: unsure"], "folder": "reports/imported/F02",
                                 "since": "2026-12-14T00:00:00Z"}},
                 "close_reasons": {"x": {"issue": 3, "reason": "test-code"}},
                 "noisy_off": {"secret.private-key": {"false_alarms": 21}}}
        make_root(self.root, state=state)
        (self.root / "learned_rules.toml").write_text(
            '[[rule]]\nrule = "dep.confusion"\nabout = "no attacker-controlled code runs"\nenabled = true\n', encoding="utf-8")
        gh = FakeGH([issue(10, labels=("lead", "scope:ask-meta"), repo="facebookresearch/r"), issue(11),
                     issue(3, state="closed"), issue(4, state="closed", labels=("lead", "submitted")),
                     issue(86, state="closed", repo="TEST/e2e-canary"),
                     {"number": 99, "pull_request": {}, "state": "open", "title": "pr"}],
                    comments={10: [{"user": {"login": "me"}, "body": "hold until Meta answers"}]})
        res = rp.build(gh, REPO, root=self.root)
        out = self.root / "review"
        self.assertEqual(res["open"], 2)
        names = sorted(p.name for p in (out / "leads").iterdir())
        self.assertEqual(names, ["10-facebookresearch-r-py.code-injection.md", "11-facebook-demo-py.code-injection.md"])
        idx = (out / "INDEX.md").read_text(encoding="utf-8")
        self.assertIn("#10: facebookresearch/r, Code injection (scope: ask Meta first)", idx)
        self.assertIn("`req.txt` line 4: unsure about is it new and in scope: unsure", idx)
        bg = (out / "BACKGROUND.md").read_text(encoding="utf-8")
        for needle in ("Most leads were false.", "can answer \"in scope: yes\": facebook",
                       "#3 (1): facebook/demo, Code injection: false alarm (why: test-code)",
                       "#4 (1): facebook/demo, Code injection: submitted to Meta",
                       "`secret.private-key`: 21 false alarms", "`dep.confusion`: no attacker-controlled code runs"):
            self.assertIn(needle, bg)
        self.assertNotIn("e2e-canary", bg)
        self.assertEqual((out / "INSTRUCTIONS.md").read_text(encoding="utf-8"), "Review the lead.\n")
        self.assertIn("Add from GitHub", (out / "README.md").read_text(encoding="utf-8").replace("press +, choose GitHub", "Add from GitHub"))
        self.assertIn("hold until Meta answers", (out / "leads" / names[0]).read_text(encoding="utf-8"))
        again = rp.build(gh, REPO, root=self.root)
        self.assertEqual((again["written"], again["removed"]), ([], []))

    def test_github_down_leaves_pack_alone(self):
        make_root(self.root)
        rp.build(FakeGH([issue(1)]), REPO, root=self.root)
        before = {p: p.read_text(encoding="utf-8") for p in (self.root / "review").rglob("*.md")}
        self.assertIsNone(rp.build(FakeGH(fail=True), REPO, root=self.root))
        after = {p: p.read_text(encoding="utf-8") for p in (self.root / "review").rglob("*.md")}
        self.assertEqual(before, after)

    def test_paginate_raises(self):
        make_root(self.root)
        gh = FakeGH()
        gh.paginate = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
        self.assertIsNone(rp.build(gh, REPO, root=self.root))

    def test_no_open_leads_clears_old_files(self):
        make_root(self.root)
        rp.build(FakeGH([issue(1)]), REPO, root=self.root)
        res = rp.build(FakeGH([issue(1, state="closed")]), REPO, root=self.root)
        self.assertEqual(res["removed"], ["leads/1-facebook-demo-py.code-injection.md"])
        self.assertIn("None open right now.", (self.root / "review" / "INDEX.md").read_text(encoding="utf-8"))

    def test_too_many_open_leads(self):
        make_root(self.root)
        res = rp.build(FakeGH([issue(n) for n in range(1, rp.MAX_OPEN_LEADS + 4)]), REPO, root=self.root)
        self.assertEqual(len(list((self.root / "review" / "leads").iterdir())), rp.MAX_OPEN_LEADS)
        self.assertEqual(res["open"], rp.MAX_OPEN_LEADS + 3)
        idx = (self.root / "review" / "INDEX.md").read_text(encoding="utf-8")
        self.assertIn("#1: facebook/demo, Code injection. No file (too many open leads)", idx)

    def test_missing_or_broken_inputs(self):
        make_root(self.root, config="this is [not toml", lessons=None, instructions=None)
        (self.root / "state" / "state.json").write_text("{broken", encoding="utf-8")
        (self.root / "learned_rules.toml").write_text("[[rule", encoding="utf-8")
        res = rp.build(FakeGH([issue(1, title="ünïcode ✓ title", body="body with ✓ and ```")]), REPO, root=self.root)
        self.assertIsNotNone(res)
        self.assertTrue((self.root / "review" / "INSTRUCTIONS.md").read_text(encoding="utf-8").strip())
        self.assertIn("ünïcode", next((self.root / "review" / "leads").iterdir()).read_text(encoding="utf-8"))

    def test_comment_fetch_fails(self):
        make_root(self.root)
        gh = FakeGH([issue(1)])
        gh.get = lambda *a, **k: None
        self.assertIsNotNone(rp.build(gh, REPO, root=self.root))


class Main(unittest.TestCase):
    def test_needs_repo(self):
        old = (os.environ.pop("GITHUB_REPOSITORY", None), sys.argv)
        try:
            sys.argv = ["review_pack.py"]
            self.assertEqual(rp.main(), 2)
        finally:
            if old[0] is not None:
                os.environ["GITHUB_REPOSITORY"] = old[0]
            sys.argv = old[1]


if __name__ == "__main__":
    unittest.main()
