"""Duplicate check's issue/PR search (Dec 25): GitHub's /search/issues now refuses (HTTP 422) a
query without is:issue or is:pull-request, and an OR of the two finds nothing."""
import os
import re
import unittest
from unittest import mock

from scanner import dupcheck
from scanner.common import Finding


def F(**kw):
    base = dict(repo="meta/astryx", rule="dep.confusion", bug_class="Dependency confusion",
                path="src/redact.test.mjs", line=3, message="m")
    base.update(kw)
    return Finding(**base)


class FakeGH:
    """Answers like GitHub does now: 422 (no results) unless the query names exactly one kind."""

    def __init__(self, issues=(), prs=()):
        self.offline, self.disabled_reason = False, ""
        self.queries, self.issues, self.prs = [], list(issues), list(prs)

    def search_issues(self, q, limit=20):
        self.queries.append(q)
        has_i, has_p = " is:issue " in f" {q} ", " is:pull-request " in f" {q} " or " is:pr " in f" {q} "
        if has_i == has_p or " OR " in q:
            return []                       # GitHub: 422, or the OR form that matches nothing
        return self.issues if has_i else self.prs

    def repo_advisories(self, repo):
        return []


class IssueSearch(unittest.TestCase):
    def run_check(self, gh, f=None):
        with mock.patch.object(dupcheck.time, "sleep"):
            return dupcheck.check(gh, f or F(), {})

    def test_every_query_names_one_kind(self):
        gh = FakeGH()
        self.run_check(gh)
        self.assertTrue(gh.queries)
        for q in gh.queries:
            kinds = len(re.findall(r"\bis:(issue|pull-request|pr)\b", q))
            self.assertEqual(kinds, 1, q)
            self.assertNotIn(" OR ", q)

    def test_finds_a_prior_security_issue(self):
        gh = FakeGH(issues=[{"title": "Security: secret leak in redact.test.mjs", "html_url": "https://x/1"}])
        res = self.run_check(gh)
        self.assertTrue(res["likely"])
        self.assertEqual(res["matches"], ["https://x/1"])

    def test_finds_a_fix_pull_request(self):
        gh = FakeGH(prs=[{"title": "Fix token leak", "body": "touches redact.test.mjs", "html_url": "https://x/pr/2"}])
        res = self.run_check(gh)
        self.assertEqual(res["matches"], ["https://x/pr/2"])

    def test_ignores_matches_without_security_words(self):
        gh = FakeGH(issues=[{"title": "Typo in redact.test.mjs", "html_url": "https://x/3"}],
                    prs=[{"title": "Refactor redact.test.mjs", "html_url": "https://x/4"}])
        self.assertFalse(self.run_check(gh)["likely"])

    def test_ignores_security_text_about_another_file(self):
        gh = FakeGH(issues=[{"title": "Security issue in other.js", "html_url": "https://x/5"}])
        self.assertFalse(self.run_check(gh)["likely"])

    def test_ci_rules_also_search_workflow_security_both_kinds(self):
        gh = FakeGH()
        self.run_check(gh, F(rule="ci.fork-code-exec", path=".github/workflows/ci.yml"))
        ws = [q for q in gh.queries if "workflow security" in q]
        self.assertEqual(len(ws), 2)
        self.assertTrue(any("is:issue" in q for q in ws) and any("is:pull-request" in q for q in ws))

    def test_same_match_twice_counted_once(self):
        hit = {"title": "security fix redact.test.mjs", "html_url": "https://x/6"}
        gh = FakeGH(issues=[hit], prs=[hit])
        self.assertEqual(self.run_check(gh)["matches"], ["https://x/6"])

    def test_offline_skips_search(self):
        gh = FakeGH()
        gh.offline = True
        self.assertTrue(self.run_check(gh).get("skipped"))
        self.assertEqual(gh.queries, [])


@unittest.skipUnless(os.environ.get("LIVE_GH_TOKEN"), "live GitHub check only on request")
class LiveSearch(unittest.TestCase):
    def test_github_accepts_the_new_queries(self):
        from scanner.gh import GitHub
        gh = GitHub(token=os.environ["LIVE_GH_TOKEN"])
        for kind in ("is:issue", "is:pull-request"):
            items = list(gh.search_issues(f'repo:ryanvarghismathews/bugbounty {kind} "Scanner test alert"', limit=5))
            if kind == "is:issue":
                self.assertTrue(items, "expected the closed test-alert Issues")
