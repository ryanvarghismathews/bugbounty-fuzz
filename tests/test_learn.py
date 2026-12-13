"""Upgrade 3: learn from closes."""
import tempfile
import unittest
from pathlib import Path

from scanner import learn


def issue(n, fp, rule="ci.token-in-git-url", repo="example-org/demo", path=".github/workflows/a.yml",
          labels=("lead", "false-positive"), state="closed", comments=0, title=None):
    body = (f"- File: `{path}` line 9\n| `x` | {repo} |\n<!-- fp:{fp} rule:{rule} -->")
    return {"number": n, "state": state, "body": body, "labels": [{"name": l} for l in labels],
            "comments": comments, "closed_at": "2026-12-01T00:00:00Z", "title": title or f"[70] x - {repo}"}


class FakeGH:
    def __init__(self, issues, comments=None):
        self.issues, self.comments, self.labels = issues, comments or {}, []

    def labeled_issues(self, repo, label):
        return self.issues

    def paginate(self, url, limit=30):
        n = int(url.split("/issues/")[1].split("/")[0])
        return self.comments.get(n, [])

    def ensure_label(self, repo, name, color):
        self.labels.append(name)


def fp(i):
    return f"{i:016x}"


class Collect(unittest.TestCase):
    def test_label_reason(self):
        st = {}
        n = learn.collect(FakeGH([issue(1, fp(1), labels=("lead", "why:not-persisted"))]), "me/r", st)
        self.assertEqual(n, 1)
        self.assertEqual(st["close_reasons"][fp(1)]["reason"], "not-persisted")
        self.assertEqual(st["close_reasons"][fp(1)]["repo"], "example-org/demo")

    def test_comment_reason(self):
        gh = FakeGH([issue(2, fp(2), labels=("lead",), comments=1)],
                    {2: [{"body": "Reason: Dev-only script, never runs in CI\nmore"}]})
        st = {}
        learn.collect(gh, "me/r", st)
        r = st["close_reasons"][fp(2)]
        self.assertEqual(r["reason"], "dev-only-script-never-runs-in-ci")
        self.assertEqual(r["reason_source"], "comment")

    def test_fp_label_without_why(self):
        st = {}
        learn.collect(FakeGH([issue(3, fp(3))]), "me/r", st)
        self.assertEqual(st["close_reasons"][fp(3)]["reason"], "false-positive")

    def test_closed_without_reason_or_open_skipped(self):
        st = {}
        gh = FakeGH([issue(4, fp(4), labels=("lead",)), issue(5, fp(5), state="open",
                                                             labels=("lead", "why:test-code"))])
        self.assertEqual(learn.collect(gh, "me/r", st), 0)
        self.assertEqual(st["close_reasons"], {})

    def test_no_marker_skipped(self):
        st = {}
        it = issue(6, fp(6))
        it["body"] = "no marker"
        learn.collect(FakeGH([it]), "me/r", st)
        self.assertEqual(st["close_reasons"], {})

    def test_reason_change_updates(self):
        st = {}
        learn.collect(FakeGH([issue(7, fp(7))]), "me/r", st)
        n = learn.collect(FakeGH([issue(7, fp(7), labels=("lead", "why:guarded"))]), "me/r", st)
        self.assertEqual(n, 1)
        self.assertEqual(st["close_reasons"][fp(7)]["reason"], "guarded")

    def test_seed_without_github(self):
        st = {}
        n = learn.collect(None, "", st, {fp(8): {"rule": "dep.confusion", "reason": "Not a package"}})
        self.assertEqual(n, 1)
        self.assertEqual(st["close_reasons"][fp(8)]["reason"], "not-a-package")


class Derive(unittest.TestCase):
    def st(self, recs):
        return {"close_reasons": {fp(i): r for i, r in enumerate(recs)}}

    def test_fact_rule_after_three(self):
        recs = [{"rule": "ci.token-in-git-url", "reason": "not-persisted", "repo": f"o/r{i}"} for i in range(3)]
        rules = learn.derive(self.st(recs))
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["kind"], "fact")
        self.assertEqual(learn.derive(self.st(recs[:2])), [])

    def test_scope_rule_same_repo_folder(self):
        recs = [{"rule": "py.ssrf", "reason": "dev-only", "repo": "o/r", "path": f"scripts/dev/t{i}.py"}
                for i in range(3)]
        r = learn.derive(self.st(recs))[0]
        self.assertEqual((r["kind"], r["repo"], r["path_prefix"]), ("scope", "o/r", "scripts/dev/"))

    def test_scope_rule_same_org(self):
        recs = [{"rule": "py.ssrf", "reason": "out-of-scope", "repo": f"o/r{i}", "path": "a.py"} for i in range(3)]
        r = learn.derive(self.st(recs))[0]
        self.assertEqual(r.get("org"), "o")
        self.assertNotIn("repo", r)

    def test_free_text_across_orgs_skipped_low_value_class_wide(self):
        recs = [{"rule": "py.ssrf", "reason": "dev-only", "repo": f"o{i}/r", "path": "a.py"} for i in range(3)]
        self.assertEqual(learn.derive(self.st(recs)), [])
        recs = [{"rule": "py.ssrf", "reason": "low-value", "repo": f"o{i}/r", "path": "a.py"} for i in range(3)]
        r = learn.derive(self.st(recs))[0]
        self.assertFalse(r.get("repo") or r.get("org"))
        self.assertTrue(learn.match({"rule": "py.ssrf", "repo": "z/z", "path": "q.py"}, [r]))

    def test_bare_fp_same_org_other_repos_skipped(self):
        recs = [{"rule": "py.ssrf", "reason": "false-positive", "repo": f"o/r{i}", "path": "a.py"} for i in range(3)]
        self.assertEqual(learn.derive(self.st(recs)), [])

    def test_bare_false_positive_across_orgs_never_class_wide(self):
        recs = [{"rule": "py.ssrf", "reason": "false-positive", "repo": f"o{i}/r", "path": "a.py"} for i in range(5)]
        self.assertEqual(learn.derive(self.st(recs)), [])


class Match(unittest.TestCase):
    def test_fact_rule_matches_only_with_fact(self):
        rules = [{"id": "x", "rule": "ci.token-in-git-url", "reason": "not-persisted", "kind": "fact", "enabled": True}]
        hit = {"rule": "ci.token-in-git-url", "evidence": {"facts": {"checks": {"token_persisted": False}}}}
        miss = {"rule": "ci.token-in-git-url", "evidence": {"facts": {"checks": {"token_persisted": True}}}}
        nofacts = {"rule": "ci.token-in-git-url", "evidence": {}}
        self.assertTrue(learn.match(hit, rules))
        self.assertEqual(learn.match(miss, rules), "")
        self.assertEqual(learn.match(nofacts, rules), "")

    def test_scope_rule(self):
        rules = [{"id": "y", "rule": "py.ssrf", "reason": "dev-only", "kind": "scope", "repo": "o/r",
                  "path_prefix": "scripts/", "enabled": True}]
        self.assertTrue(learn.match({"rule": "py.ssrf", "repo": "o/r", "path": "scripts/a.py"}, rules))
        self.assertEqual(learn.match({"rule": "py.ssrf", "repo": "o/r", "path": "src/a.py"}, rules), "")
        self.assertEqual(learn.match({"rule": "py.ssrf", "repo": "o/x", "path": "scripts/a.py"}, rules), "")
        self.assertEqual(learn.match({"rule": "py.xss", "repo": "o/r", "path": "scripts/a.py"}, rules), "")

    def test_disabled_rule_ignored(self):
        rules = [{"id": "y", "rule": "py.ssrf", "reason": "d", "kind": "scope", "repo": "o/r", "enabled": False}]
        self.assertEqual(learn.match({"rule": "py.ssrf", "repo": "o/r", "path": "a"}, rules), "")

    def test_test_code_reason(self):
        rules = [{"id": "t", "rule": "py.ssrf", "reason": "test-code", "kind": "fact", "enabled": True}]
        self.assertTrue(learn.match({"rule": "py.ssrf", "path": "tests/x.py"}, rules))
        self.assertEqual(learn.match({"rule": "py.ssrf", "path": "src/x.py"}, rules), "")


class File(unittest.TestCase):
    def test_write_keeps_user_disable_and_manual(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "learned_rules.toml"
            p.write_text('[[rule]]\nid = "a|b"\nenabled = false\n\n[[rule]]\nid = "mine"\nrule = "py.x"\n'
                         'kind = "scope"\nrepo = "o/r"\nmanual = true\nenabled = true\n')
            out = learn.merge_and_write([{"id": "a|b", "rule": "a", "reason": "b", "kind": "scope",
                                          "repo": 'o/"r', "count": 3, "enabled": True}], p)
            self.assertFalse([r for r in out if r["id"] == "a|b"][0]["enabled"])
            loaded = learn.load_rules(p)
            self.assertEqual({r["id"] for r in loaded}, {"a|b", "mine"})
            self.assertFalse([r for r in loaded if r["id"] == "a|b"][0]["enabled"])

    def test_corrupt_file_loads_empty(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.toml"
            p.write_text("[[rule]\nbroken")
            self.assertEqual(learn.load_rules(p), [])
            self.assertEqual(learn.load_rules(Path(d) / "missing.toml"), [])

    def test_labels_created(self):
        gh = FakeGH([])
        learn.ensure_labels(gh, "me/r")
        self.assertIn("why:not-persisted", gh.labels)
        self.assertIn("why:out-of-scope", gh.labels)


if __name__ == "__main__":
    unittest.main()
