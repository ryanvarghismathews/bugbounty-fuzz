"""Dec 28: rescans check only what changed (the last scanned commit is fetched), unfinished first
deep-reads carry on, and CodeQL runs only for languages whose files changed."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scan
from scanner import tools

G = ["git", "-c", "user.name=t", "-c", "user.email=t@t"]


def repo_with_two_commits():
    d = Path(tempfile.mkdtemp())
    subprocess.run(["git", "init", "-q"], cwd=d, check=True)
    (d / "a.py").write_text("x = 1\n")
    (d / "web.js").write_text("var a = 1;\n")
    (d / "README.md").write_text("hi\n")
    subprocess.run(G + ["add", "-A"], cwd=d, check=True)
    subprocess.run(G + ["commit", "-qm", "1"], cwd=d, check=True)
    old = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d, capture_output=True, text=True).stdout.strip()
    (d / "a.py").write_text("x = 2\n")
    (d / "README.md").write_text("hello\n")
    subprocess.run(G + ["commit", "-qam", "2"], cwd=d, check=True)
    return d, old


class Rescan(unittest.TestCase):
    def run_scan(self, d, state, fetch=True, dr=None):
        seen = {}
        meta = {"scanned": 0, "workflows": 0, "new_repos": [], "changed_workflows": [], "errors": [], "_offline": True}

        def codeql(full, path, head, changed=None):
            seen["codeql"] = changed
            return []
        dr_calls = []

        def deepread(full, path, files, head, reader, texts, st, use_cursor):
            dr_calls.append((sorted(files), use_cursor))
            return [], (dr(len(dr_calls)) if dr else True)
        with mock.patch.object(tools, "run_semgrep", side_effect=lambda r, p, h, files: (seen.setdefault("semgrep", files), [])[1]), \
                mock.patch.object(tools, "run_codeql", side_effect=codeql), \
                mock.patch.object(tools, "run_gitleaks", side_effect=lambda r, p, h, old: (seen.setdefault("gitleaks", old), [])[1]), \
                mock.patch.object(tools, "run_trufflehog", return_value=[]), mock.patch.object(tools, "run_osv", return_value=[]), \
                mock.patch.object(tools, "run_zizmor", return_value=[]), \
                mock.patch.object(scan, "_fetch_commit", return_value=fetch) as fc, \
                mock.patch.object(scan, "_deepread_files", side_effect=deepread):
            scan.scan_checkout("o/r", d, state, False, meta, {}, None)
        return seen, dr_calls, fc

    def test_old_commit_present_means_incremental(self):
        d, old = repo_with_two_commits()
        seen, dr, fc = self.run_scan(d, {"heads": {"o/r": old}, "deepread_done": ["o/r"], "depconf_done": ["o/r"]})
        self.assertEqual(seen["semgrep"], ["README.md", "a.py"])
        self.assertEqual(seen["gitleaks"], old)
        self.assertEqual(sorted(seen["codeql"]), ["README.md", "a.py"])
        fc.assert_not_called()                        # already there: nothing fetched
        self.assertEqual(dr, [(["README.md", "a.py"], False)])

    def test_old_commit_missing_is_fetched_first(self):
        d, old = repo_with_two_commits()
        missing = "f" * 40
        seen, dr, fc = self.run_scan(d, {"heads": {"o/r": missing}, "deepread_done": ["o/r"]}, fetch=False)
        fc.assert_called_once()
        self.assertEqual(fc.call_args[0][1], missing)
        self.assertIsNone(seen["semgrep"])            # could not fetch: first-scan as before
        self.assertIsNone(seen["codeql"])

    def test_first_scan_unchanged(self):
        d, old = repo_with_two_commits()
        seen, dr, fc = self.run_scan(d, {"heads": {}})
        fc.assert_not_called()
        self.assertIsNone(seen["semgrep"])
        self.assertIsNone(seen["codeql"])
        self.assertEqual(dr[0][1], True)               # cursor over every file

    def test_unfinished_deep_read_carries_on_over_every_file(self):
        d, old = repo_with_two_commits()
        state = {"heads": {"o/r": old}, "deepread_done": []}
        seen, dr, fc = self.run_scan(d, state, dr=lambda n: n == 1)   # changed files done, the rest not
        self.assertEqual(dr, [(["README.md", "a.py"], False), (["web.js"], True)])   # no file read twice
        self.assertNotIn("o/r", state["deepread_done"])

    def test_deep_read_marked_done_when_the_full_pass_finishes(self):
        d, old = repo_with_two_commits()
        state = {"heads": {"o/r": old}, "deepread_done": []}
        self.run_scan(d, state)
        self.assertIn("o/r", state["deepread_done"])

    def test_deleted_file_counts_for_codeql(self):
        d, old = repo_with_two_commits()
        subprocess.run(G + ["rm", "-q", "web.js"], cwd=d, check=True)
        subprocess.run(G + ["commit", "-qm", "3"], cwd=d, check=True)
        seen, dr, fc = self.run_scan(d, {"heads": {"o/r": old}, "deepread_done": ["o/r"]})
        self.assertIn("web.js", seen["codeql"])
        self.assertNotIn("web.js", seen["semgrep"])

    def test_heads_updated(self):
        d, old = repo_with_two_commits()
        state = {"heads": {"o/r": old}, "deepread_done": ["o/r"]}
        self.run_scan(d, state)
        self.assertNotEqual(state["heads"]["o/r"], old)


class DeepReadCursor(unittest.TestCase):
    class Reader:
        enabled = detect = True
        max_files, max_bytes = 2, 10_000

        def __init__(self):
            self.files_done, self.read = 0, []

        def exhausted(self):
            return False

        def scan_file(self, full, rel, text, head):
            self.files_done += 1
            self.read.append(rel)
            return []

    def files(self, names):
        d = Path(tempfile.mkdtemp())
        for n in names:
            (d / n).write_text("x = 1\n")
        return d

    def go(self, d, names, head, state):
        r = self.Reader()
        out, done = scan._deepread_files("o/r", d, names, head, r, {}, state, use_cursor=True)
        return r.read, done

    def test_keeps_place_across_new_commits(self):
        names = [f"m{i}.py" for i in range(5)]
        d = self.files(names)
        state = {}
        self.assertEqual(self.go(d, names, "h1", state), (["m0.py", "m1.py"], False))
        self.assertEqual(self.go(d, names, "h2", state), (["m2.py", "m3.py"], False))   # new head, same place
        self.assertEqual(self.go(d, names, "h3", state), (["m4.py"], True))
        self.assertNotIn("o/r", state["dr_cursor"])

    def test_removed_file_before_cursor_skips_nothing(self):
        names = [f"m{i}.py" for i in range(5)]
        d = self.files(names)
        state = {}
        self.go(d, names, "h1", state)                                    # read m0, m1
        rest = [n for n in names if n != "m0.py"]
        self.assertEqual(self.go(d, rest, "h2", state)[0], ["m2.py", "m3.py"])

    def test_old_cursor_format_still_works(self):
        names = [f"m{i}.py" for i in range(5)]
        d = self.files(names)
        state = {"dr_cursor": {"o/r": {"head": "h1", "n": 2}}}
        self.assertEqual(self.go(d, names, "h1", state)[0], ["m2.py", "m3.py"])
        state = {"dr_cursor": {"o/r": {"head": "h0", "n": 2}}}
        self.assertEqual(self.go(d, names, "h1", state)[0], ["m0.py", "m1.py"])


class FetchCommit(unittest.TestCase):
    def test_bad_sha_or_no_origin(self):
        d = Path(tempfile.mkdtemp())
        subprocess.run(["git", "init", "-q"], cwd=d, check=True)
        self.assertFalse(scan._fetch_commit(d, "not-a-sha"))
        self.assertFalse(scan._fetch_commit(d, "--upload-pack=x" + "a" * 26))
        self.assertFalse(scan._fetch_commit(d, "a" * 40))          # no origin

    def test_fetch_command(self):
        cmds = []
        with mock.patch.object(scan, "run", side_effect=lambda c, **k: cmds.append(c) or mock.Mock(
                returncode=0, stdout="origin\n", stderr="")):
            self.assertTrue(scan._fetch_commit(Path("/x"), "a" * 40))
        fetch = cmds[-1]
        self.assertIn("--depth=1", fetch)
        self.assertEqual(fetch[-2:], ["origin", "a" * 40])
        self.assertIn("core.hooksPath=/dev/null", fetch)

    @unittest.skipUnless(os.environ.get("LIVE_GIT") == "1", "needs github.com (LIVE_GIT=1)")
    def test_live(self):
        d = Path(tempfile.mkdtemp()) / "x"
        subprocess.run(["git", "clone", "-q", "--depth", "1", "https://github.com/facebookresearch/hydra.git", str(d)], check=True)
        head = subprocess.run(["git", "rev-parse", "HEAD~0"], cwd=d, capture_output=True, text=True).stdout.strip()
        # the parent of HEAD is not in a --depth 1 copy; fetching it by id works
        parent = subprocess.run(["git", "ls-remote", "origin", "HEAD"], cwd=d, capture_output=True, text=True).stdout.split()[0]
        self.assertEqual(parent, head)
        subprocess.run(["git", "fetch", "-q", "--depth", "2", "origin", head], cwd=d, check=True)
        prev = subprocess.run(["git", "rev-parse", "HEAD~1"], cwd=d, capture_output=True, text=True).stdout.strip()
        d2 = Path(tempfile.mkdtemp()) / "y"
        subprocess.run(["git", "clone", "-q", "--depth", "1", "https://github.com/facebookresearch/hydra.git", str(d2)], check=True)
        self.assertNotEqual(subprocess.run(["git", "cat-file", "-e", prev + "^{commit}"], cwd=d2).returncode, 0)
        self.assertTrue(scan._fetch_commit(d2, prev))
        self.assertEqual(subprocess.run(["git", "cat-file", "-e", prev + "^{commit}"], cwd=d2).returncode, 0)


class CodeqlChangedLanguages(unittest.TestCase):
    def langs(self, files, changed):
        d = Path(tempfile.mkdtemp())
        for f in files:
            (d / f).parent.mkdir(parents=True, exist_ok=True)
            (d / f).write_text("x")
        ran = []

        def fake(c, **k):
            if "create" in c:
                ran.append(next(a for a in c if a.startswith("--language=")).split("=")[1])
            return mock.Mock(returncode=1, stderr="")
        with mock.patch.dict(os.environ, {"CODEQL_ENABLED": "1", "CODEQL_HEAP_CAP_MB": ""}), \
                mock.patch.object(tools, "have", return_value=True), mock.patch.object(tools, "run", side_effect=fake):
            tools.run_codeql("o/r", d, "c", changed)
        return ran

    def test_first_scan_runs_all(self):
        self.assertEqual(self.langs(["a.py", "b.js"], None), ["javascript", "python"])

    def test_only_changed_language(self):
        self.assertEqual(self.langs(["a.py", "b.js"], ["a.py"]), ["python"])
        self.assertEqual(self.langs(["a.py", "b.js"], ["src/b.ts"]), ["javascript"])

    def test_nothing_code_changed(self):
        self.assertEqual(self.langs(["a.py", "b.js"], ["README.md", "docs/x.rst"]), [])

    def test_files_codeql_also_reads(self):
        self.assertEqual(self.langs(["a.py", "b.js"], ["templates/page.html"]), ["javascript"])
        self.assertEqual(self.langs(["a.py", "b.js"], ["package.json"]), ["javascript"])
        self.assertEqual(self.langs(["a.rb"], ["Gemfile"]), ["ruby"])
        self.assertEqual(self.langs(["main.go"], ["go.mod"]), ["go"])
        self.assertEqual(self.langs(["a.py"], ["A.PY"]), ["python"])

    def test_two_language_limit_kept(self):
        # the same two languages as a first scan would pick; a third never runs
        self.assertEqual(self.langs(["a.py", "b.js", "c.go"], None), ["go", "javascript"])
        self.assertEqual(self.langs(["a.py", "b.js", "c.go"], ["c.go", "a.py"]), ["go"])
        self.assertEqual(self.langs(["a.py", "b.js", "c.go"], ["a.py"]), [])
        self.assertEqual(self.langs(["a.rb", "c.go"], ["c.go"]), ["go"])


if __name__ == "__main__":
    unittest.main()


class SkipUnchanged(unittest.TestCase):
    class DR:
        enabled = detect = True
        max_files = 10

        def __init__(self, done=0, out=False):
            self.files_done, self.out = done, out

        def exhausted(self):
            return self.out

    def go(self, state, dr, remote="a" * 40):
        with mock.patch.object(scan, "remote_head", return_value=remote) as rh:
            res = scan.nothing_to_do_without_download("o/r", state, dr)
        return res, rh.called

    def base(self):
        return {"heads": {"o/r": "a" * 40}, "depconf_done": ["o/r"]}

    def test_skipped_when_unchanged_and_no_budget(self):
        self.assertEqual(self.go(self.base(), self.DR(done=10)), (True, True))
        self.assertEqual(self.go(self.base(), self.DR(out=True)), (True, True))
        self.assertEqual(self.go(self.base(), None), (True, True))

    def test_downloaded_when_budget_left(self):
        self.assertEqual(self.go(self.base(), self.DR(done=3)), (False, False))   # no network call either

    def test_downloaded_when_changed_or_unknown(self):
        self.assertEqual(self.go(self.base(), self.DR(done=10), remote="b" * 40)[0], False)
        self.assertEqual(self.go(self.base(), self.DR(done=10), remote=None)[0], False)

    def test_downloaded_when_never_scanned_or_deps_not_done(self):
        self.assertEqual(self.go({"heads": {}, "depconf_done": ["o/r"]}, None), (False, False))
        self.assertEqual(self.go({"heads": {"o/r": "a" * 40}, "depconf_done": []}, None), (False, False))

    def test_remote_head_parsing(self):
        with mock.patch.object(scan, "run", return_value=mock.Mock(returncode=0, stdout="c" * 40 + "\tHEAD\n")):
            self.assertEqual(scan.remote_head("o/r"), "c" * 40)
        for out, rc in (("", 0), ("garbage\tHEAD", 0), ("c" * 40 + "\tHEAD", 128)):
            with mock.patch.object(scan, "run", return_value=mock.Mock(returncode=rc, stdout=out)):
                self.assertIsNone(scan.remote_head("o/r"))

    @unittest.skipUnless(os.environ.get("LIVE_GIT") == "1", "needs github.com (LIVE_GIT=1)")
    def test_remote_head_live(self):
        self.assertRegex(scan.remote_head("facebookresearch/hydra") or "", r"^[0-9a-f]{40}$")

    def test_wired_into_backlog(self):
        src = Path(scan.__file__).read_text()
        self.assertIn("nothing_to_do_without_download(full, state, deepreader)", src)


class RetryCounted(unittest.TestCase):
    def test_cap_retry_lands_in_repo_row(self):
        from scanner import common
        common.repo_usage_start()
        d = Path(tempfile.mkdtemp())
        (d / "a.py").write_text("x")
        n = {"a": 0}

        def fake(c, **k):
            if "create" in c:
                Path(c[3]).mkdir(parents=True, exist_ok=True)
                return mock.Mock(returncode=0, stderr="")
            n["a"] += 1
            return mock.Mock(returncode=1, stderr="oom")
        with mock.patch.dict(os.environ, {"CODEQL_ENABLED": "1", "CODEQL_HEAP_CAP_MB": "800"}), \
                mock.patch.object(tools, "have", return_value=True), mock.patch.object(tools, "run", side_effect=fake):
            tools.run_codeql("o/r", d, "c")
        scan.LAST_CLONE_MODE = "full"
        state = {}
        scan.log_repo_usage(state, "o/r", __import__("time").time(), {})
        self.assertEqual(state["usage_repos"][-1]["cq_retry"], 1)
