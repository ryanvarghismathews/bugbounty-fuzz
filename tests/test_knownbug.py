"""Upgrade 6: known-bug check (GitHub Advisory DB + OSV), with fake network."""
import unittest

from scanner import knownbug


class FakeGH:
    offline = False

    def __init__(self, repo_adv=None, global_adv=None, fail=False):
        self.repo_adv = repo_adv or []
        self.global_adv = global_adv or []
        self.fail = fail
        self.calls = 0

    def repo_advisories(self, repo):
        self.calls += 1
        if self.fail:
            raise OSError("403")
        return self.repo_adv

    def get(self, url):
        self.calls += 1
        return self.global_adv if "affects=" in url else []


def osv(vulns=None, fail=False):
    calls = []

    def post(url, body):
        calls.append(body)
        if fail:
            raise OSError("blocked")
        return {"vulns": vulns or []}
    post.calls = calls
    return post


CVE = {"ghsa_id": "GHSA-xxxx", "html_url": "https://github.com/advisories/GHSA-xxxx",
       "summary": "Unsafe pickle deserialization in parallel_utils.py",
       "description": "recv_pyobj on a zmq socket", "cwes": [{"cwe_id": "CWE-502"}]}


class KnownBug(unittest.TestCase):
    def test_same_file_is_known(self):
        r = knownbug.check("meta-llama/llama-stack", "py.unsafe-deserialization", "", "x/parallel_utils.py",
                           gh=FakeGH([CVE]), post=osv())
        self.assertTrue(r["checked"])
        self.assertTrue(r["known"])
        self.assertEqual(r["matches"][0]["id"], "GHSA-xxxx")

    def test_same_class_other_file_is_related_only(self):
        r = knownbug.check("meta-llama/llama-stack", "py.unsafe-deserialization", "", "x/server_io.py",
                           gh=FakeGH([CVE]), post=osv())
        self.assertFalse(r["known"])
        self.assertEqual(r["related"][0]["id"], "GHSA-xxxx")

    def test_unrelated_advisory_ignored(self):
        adv = dict(CVE, summary="XSS in docs site", description="html", cwes=[{"cwe_id": "CWE-79"}])
        r = knownbug.check("o/r", "py.unsafe-deserialization", "", "a/loader_x.py", gh=FakeGH([adv]), post=osv())
        self.assertEqual((r["known"], r["related"]), (False, []))

    def test_generic_stem_does_not_block(self):
        adv = dict(CVE, summary="Issue in the release process", description="", cwes=[])
        r = knownbug.check("o/r", "ci.pwn-request", "", ".github/workflows/release.yml",
                           gh=FakeGH([adv]), post=osv())
        self.assertFalse(r["known"])

    def test_global_advisory_other_project_filtered(self):
        adv = dict(CVE, source_code_location="https://github.com/someone-else/llama-stack")
        r = knownbug.check("meta-llama/llama-stack", "py.unsafe-deserialization", "", "parallel_utils.py",
                           gh=FakeGH([], [adv]), post=osv())
        self.assertFalse(r["known"])
        adv2 = dict(CVE, source_code_location="https://github.com/meta-llama/llama-stack")
        r2 = knownbug.check("meta-llama/llama-stack", "py.unsafe-deserialization", "", "parallel_utils.py",
                            gh=FakeGH([], [adv2]), post=osv())
        self.assertTrue(r2["known"])

    def test_osv_commit_hit(self):
        v = {"id": "PYSEC-2024-1", "summary": "deserialization in parallel_utils.py", "details": "",
             "references": []}
        p = osv([v])
        r = knownbug.check("o/r", "py.unsafe-deserialization", "", "parallel_utils.py", commit="a" * 40,
                           gh=None, post=p)
        self.assertTrue(r["known"])
        self.assertIn({"commit": "a" * 40}, p.calls)

    def test_osv_package_hit_needs_repo_reference(self):
        v = {"id": "OSV-1", "summary": "bug in parallel_utils.py", "references": [{"url": "https://github.com/x/y"}]}
        r = knownbug.check("o/r", "py.unsafe-deserialization", "", "parallel_utils.py", gh=None, post=osv([v]))
        self.assertFalse(r["known"])

    def test_bad_commit_not_sent(self):
        p = osv()
        knownbug.check("o/r", "ci.pwn-request", "", "a.yml", commit="not-a-sha", gh=None, post=p)
        self.assertFalse(any("commit" in b for b in p.calls))

    def test_network_errors_never_raise(self):
        r = knownbug.check("o/r", "ci.pwn-request", "", "a.yml", gh=FakeGH(fail=True), post=osv(fail=True))
        self.assertFalse(r["known"])
        self.assertFalse(r["checked"])
        self.assertEqual(len(r["errors"]), 2)

    def test_cache_reused(self):
        gh, cache = FakeGH([CVE]), {}
        knownbug.check("o/r", "py.unsafe-deserialization", "", "parallel_utils.py", gh=gh, post=osv(), cache=cache)
        n = gh.calls
        knownbug.check("o/r", "py.unsafe-deserialization", "", "other.py", gh=gh, post=osv(), cache=cache)
        self.assertEqual(gh.calls, n)

    def test_offline_gh_skipped(self):
        gh = FakeGH([CVE])
        gh.offline = True
        r = knownbug.check("o/r", "py.unsafe-deserialization", "", "parallel_utils.py", gh=gh, post=osv())
        self.assertFalse(r["known"])
        self.assertEqual(gh.calls, 0)


if __name__ == "__main__":
    unittest.main()
