"""Dec 28: scope first, then size. Big repos in Meta's listed scope get a code-only download;
others that are too big get their dependency files checked straight from GitHub."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scan


def ok(rc=0, err=""):
    return mock.Mock(returncode=rc, stderr=err, stdout="")


class Scope(unittest.TestCase):
    def test_listed_orgs_in_scope(self):
        for r in ("facebook/react", "facebookincubator/x", "meta/relay", "Meta/Relay"):
            self.assertTrue(scan.repo_in_scope(r), r)

    def test_unlisted_orgs_out_of_scope(self):
        for r in ("facebookresearch/project_superdex", "meta-llama/llama", "someone/meta"):
            self.assertFalse(scan.repo_in_scope(r), r)


class CodeOnlyPatterns(unittest.TestCase):
    """The patterns on a real git repo: code, CI, build and dependency files stay; assets go."""

    KEEP = ["src/a.py", "web/app.ts", "native/x.cpp", "native/x.h", ".github/workflows/ci.yml",
            ".github/CODEOWNERS", "requirements.txt", "sub/requirements-dev.txt", "Dockerfile", "docker/Dockerfile.gpu",
            "Makefile", "package.json", "pyproject.toml", "go.mod", "Cargo.toml", "Gemfile", "CMakeLists.txt",
            "config/app.yaml", ".env.example", "keys/dev.pem", "x.gemspec"]
    DROP = ["assets/a.png", "models/w.h5", "Content/m.uasset", "mesh/a.glb", "README.md", "data/big.bin",
            "docs/guide.rst", "cad/part.stp", "notes.txt", "video.mp4"]

    def test_keep_and_drop(self):
        d = Path(tempfile.mkdtemp())
        for n in self.KEEP + self.DROP:
            (d / n).parent.mkdir(parents=True, exist_ok=True)
            (d / n).write_text("x")
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(["git", "init", "-q"], cwd=d, check=True)
        subprocess.run(g + ["add", "-A"], cwd=d, check=True)
        subprocess.run(g + ["commit", "-qm", "i"], cwd=d, check=True)
        for n in self.KEEP + self.DROP:
            (d / n).unlink()
        (d / ".git" / "index").unlink()
        (d / ".git" / "info").mkdir(exist_ok=True)
        (d / ".git" / "info" / "sparse-checkout").write_text("".join(x + "\n" for x in scan.CODE_ONLY_PATTERNS))
        subprocess.run(["git", "config", "core.sparseCheckout", "true"], cwd=d, check=True)
        subprocess.run(["git", "config", "core.sparseCheckoutCone", "false"], cwd=d, check=True)
        subprocess.run(["git", "read-tree", "-mu", "HEAD"], cwd=d, check=True)
        for n in self.KEEP:
            self.assertTrue((d / n).exists(), f"kept: {n}")
        for n in self.DROP:
            self.assertFalse((d / n).exists(), f"left out: {n}")


class Routing(unittest.TestCase):
    def setUp(self):
        self.dest = Path(tempfile.mkdtemp()) / "x"

    def env(self, **kw):
        base = {"MAX_REPO_MB": "1000", "CLONE_SLIM_RETRY": "1", "CLONE_TIMEOUT_S": "", "BIG_REPO_MB": "3000",
                "MIN_FREE_GB_BIG": "0", "MIN_FREE_GB_CLONE": "0"}
        base.update(kw)
        return mock.patch.dict(os.environ, base)

    def go(self, full, size_mb=None, checkout_mb=1500, clone_rc=0, **kw):
        with self.env(**kw), mock.patch.object(scan, "_repo_size_mb", return_value=size_mb), \
                mock.patch.object(scan, "run", side_effect=lambda c, **k: self.dest.mkdir(parents=True, exist_ok=True)
                                  or ok(clone_rc)), \
                mock.patch.object(scan, "_dir_mb", return_value=checkout_mb), \
                mock.patch.object(scan, "clone_slim", return_value=(True, 2)) as slim, \
                mock.patch.object(scan, "clone_without_assets", return_value=True) as code:
            res = scan.clone_repo(full, self.dest, in_scope=scan.repo_in_scope(full))
        return res, slim, code

    def go2(self, full, size_mb=None, checkout_mb=1500, clone_rc=0, assets_ok=True, **kw):
        calls = []

        def assets(*a, **k):
            calls.append("assets")
            if assets_ok is True:
                return True
            return scan._clone_fail("without media is 3500 MB, over the 3000 MB big-repo limit"
                                    if assets_ok is False else assets_ok)
        with self.env(**kw), mock.patch.object(scan, "_repo_size_mb", return_value=size_mb), \
                mock.patch.object(scan, "run", side_effect=lambda c, **k: calls.append("full") or
                                  self.dest.mkdir(parents=True, exist_ok=True) or ok(clone_rc)), \
                mock.patch.object(scan, "_dir_mb", return_value=checkout_mb), \
                mock.patch.object(scan, "clone_without_assets", side_effect=assets), \
                mock.patch.object(scan, "clone_code_only", side_effect=lambda *a, **k: calls.append("code") or True):
            res = scan.clone_repo(full, self.dest, in_scope=scan.repo_in_scope(full))
        return res, calls

    def test_in_scope_big_checkout_gets_code_only(self):
        res, slim, code = self.go("meta/relay")
        self.assertTrue(res)
        code.assert_called_once()
        self.assertEqual(code.call_args[0][3], 3000.0)
        slim.assert_not_called()

    def test_in_scope_huge_on_github_goes_straight_to_code_only(self):
        res, slim, code = self.go("facebook/big", size_mb=9000)
        code.assert_called_once()
        slim.assert_not_called()

    def test_in_scope_slow_download_gets_code_only(self):
        res, slim, code = self.go("facebookincubator/x", clone_rc=124)
        code.assert_called_once()

    def test_out_of_scope_big_also_gets_code_only(self):
        res, slim, code = self.go("facebookresearch/project_superdex")
        self.assertTrue(res)
        code.assert_called_once()
        slim.assert_not_called()

    def test_out_of_scope_big_without_setting_gets_slim_then_fails_as_too_big(self):
        res, slim, code = self.go("facebookresearch/project_superdex", BIG_REPO_MB="")
        self.assertFalse(res)
        slim.assert_called_once()
        code.assert_not_called()
        self.assertEqual(scan.LAST_CLONE_ERR, "still over the size limit without big files")
        self.assertTrue(scan.LAST_CLONE_TOO_BIG)

    def test_big_on_github_skips_the_full_download(self):
        res, calls = self.go2("facebookresearch/project_superdex", size_mb=1798)
        self.assertTrue(res)
        self.assertEqual(calls, ["assets"])                      # no full download first

    def test_unknown_size_still_tries_full_first(self):
        res, calls = self.go2("meta/relay", size_mb=None)
        self.assertEqual(calls, ["full", "assets"])

    def test_small_on_github_full_download_only(self):
        res, calls = self.go2("meta/small", size_mb=300, checkout_mb=200)
        self.assertEqual((res, calls), (True, ["full"]))

    def test_assets_out_too_big_falls_back_to_code_only(self):
        res, calls = self.go2("meta/relay", size_mb=5000, assets_ok=False)
        self.assertEqual((res, calls), (True, ["assets", "code"]))

    def test_assets_out_other_failure_no_code_only(self):
        res, calls = self.go2("meta/relay", size_mb=5000, assets_ok="filtered download failed: took too long")
        self.assertFalse(res)
        self.assertEqual(calls, ["assets"])
        self.assertTrue(scan.LAST_CLONE_TOO_BIG)                  # still gets the GitHub-only dependency check

    def test_code_only_too_big_counts_as_too_big(self):
        def code_fail(*a, **k):
            return scan._clone_fail("code alone is 3500 MB, over the 3000 MB big-repo limit")
        with self.env(), mock.patch.object(scan, "_repo_size_mb", return_value=9000), \
                mock.patch.object(scan, "clone_without_assets", side_effect=code_fail), \
                mock.patch.object(scan, "clone_code_only", side_effect=code_fail):
            self.assertFalse(scan.clone_repo("facebookresearch/huge", self.dest))
        self.assertTrue(scan.LAST_CLONE_TOO_BIG)

    def test_small_repo_untouched(self):
        res, slim, code = self.go("meta/small", checkout_mb=50)
        self.assertTrue(res)
        slim.assert_not_called()
        code.assert_not_called()
        self.assertFalse(scan.LAST_CLONE_TOO_BIG)

    def test_big_setting_off_means_old_behaviour(self):
        res, slim, code = self.go("meta/relay", BIG_REPO_MB="")
        code.assert_not_called()
        slim.assert_called_once()

    def test_low_disk_for_big_repo(self):
        with mock.patch.object(scan, "_disk_ok", side_effect=lambda d, need, f: need < 5):
            res, slim, code = self.go("meta/relay", MIN_FREE_GB_BIG="6")
        self.assertFalse(res)
        code.assert_not_called()
        self.assertIn("not enough free disk for a big repo", scan.LAST_CLONE_ERR)
        self.assertTrue(scan.LAST_CLONE_TOO_BIG)

    def test_other_failure_is_not_too_big(self):
        with self.env(CLONE_SLIM_RETRY="", BIG_REPO_MB=""), mock.patch.object(scan, "_repo_size_mb", return_value=10), \
                mock.patch.object(scan, "run", return_value=ok(128, "fatal: repository not found")):
            self.assertFalse(scan.clone_repo("facebookresearch/gone", self.dest))
        self.assertFalse(scan.LAST_CLONE_TOO_BIG)


class AssetsOutPatterns(unittest.TestCase):
    def test_keep_docs_drop_media(self):
        d = Path(tempfile.mkdtemp())
        keep = ["README.md", "docs/guide.rst", "notes.txt", "src/a.py", "data/archive.zip", "x.svg", "a.ipynb"]
        drop = ["assets/a.png", "A.PNG", "models/w.h5", "Content/m.uasset", "mesh/a.glb", "v.mp4", "cad/p.stp",
                "w.safetensors", "font.ttf"]
        for n in keep + drop:
            (d / n).parent.mkdir(parents=True, exist_ok=True)
            (d / n).write_text("x")
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(["git", "init", "-q"], cwd=d, check=True)
        subprocess.run(g + ["add", "-A"], cwd=d, check=True)
        subprocess.run(g + ["commit", "-qm", "i"], cwd=d, check=True)
        for n in keep + drop:
            (d / n).unlink()
        (d / ".git" / "index").unlink()
        (d / ".git" / "info").mkdir(exist_ok=True)
        (d / ".git" / "info" / "sparse-checkout").write_text("".join(x + "\n" for x in scan.ASSETS_OUT_PATTERNS))
        subprocess.run(["git", "config", "core.sparseCheckout", "true"], cwd=d, check=True)
        subprocess.run(["git", "config", "core.sparseCheckoutCone", "false"], cwd=d, check=True)
        subprocess.run(["git", "read-tree", "-mu", "HEAD"], cwd=d, check=True)
        for n in keep:
            self.assertTrue((d / n).exists(), n)
        for n in drop:
            self.assertFalse((d / n).exists(), n)


class CodeOnlyClone(unittest.TestCase):
    def setUp(self):
        self.dest = Path(tempfile.mkdtemp()) / "x"

    def test_commands_and_remote_removed(self):
        cmds = []

        def fake(c, **k):
            cmds.append(c)
            if c[-2:] == ["--no-checkout", str(self.dest)] or "clone" in c:
                (self.dest / ".git").mkdir(parents=True, exist_ok=True)
            return ok()
        with mock.patch.object(scan, "run", side_effect=fake), mock.patch.object(scan, "_dir_mb", return_value=170):
            self.assertTrue(scan.clone_code_only("meta/x", self.dest, 900, 3000))
        clone = next(c for c in cmds if "clone" in c)
        self.assertIn("--filter=blob:none", clone)
        self.assertIn("--depth", clone)
        self.assertIn(["git", "remote", "remove", "origin"], cmds)
        self.assertLess(cmds.index(next(c for c in cmds if "read-tree" in c)), cmds.index(["git", "remote", "remove", "origin"]))
        self.assertIn("*.py\n", (self.dest / ".git" / "info" / "sparse-checkout").read_text())

    def test_over_big_limit_deleted(self):
        def fake(c, **k):
            (self.dest / ".git").mkdir(parents=True, exist_ok=True)
            return ok()
        with mock.patch.object(scan, "run", side_effect=fake), mock.patch.object(scan, "_dir_mb", return_value=3500):
            self.assertFalse(scan.clone_code_only("meta/x", self.dest, 900, 3000))
        self.assertFalse(self.dest.exists())
        self.assertIn("code and config only is 3500 MB", scan.LAST_CLONE_ERR)

    def test_failed_download(self):
        with mock.patch.object(scan, "run", return_value=ok(124)):
            self.assertFalse(scan.clone_code_only("meta/x", self.dest, 900, 3000))
        self.assertIn("took too long", scan.LAST_CLONE_ERR)


class FakeAPI:
    def __init__(self, tree, branch="main", sha="abc123"):
        self.tree, self.branch, self.sha, self.calls = tree, branch, sha, []

    def repo(self, full):
        self.calls.append("repo")
        return {"default_branch": self.branch} if self.branch else None

    def get(self, url):
        self.calls.append(url)
        if "/commits/" in url:
            return {"sha": self.sha}
        if "/git/trees/" in url:
            return {"tree": self.tree}
        return None


class RemoteDeps(unittest.TestCase):
    FILES = {
        "requirements.txt": "numpy==1.26\nacmecorp-telemetry-client-7f3k==0.1\n",
        "node_modules/x/package.json": '{"dependencies": {"zzz-unclaimed-q9": "1.0"}}',
        "tools/pyproject.toml": '[project]\nname = "tools"\ndependencies = ["requests"]\n',
        "assets/big.png": "x",
    }

    def tree(self, big=False):
        t = [{"path": p, "type": "blob", "size": 10} for p in self.FILES]
        t.append({"path": "assets", "type": "tree"})
        if big:
            t.append({"path": "huge/requirements.txt", "type": "blob", "size": 5_000_000})
        t.append({"path": "../evil/requirements.txt", "type": "blob", "size": 5})
        return t

    def run_check(self, api, state=None, exists=None):
        state = state if state is not None else {}
        fetched = []

        def raw(full, sha, path):
            fetched.append(path)
            return self.FILES.get(path)
        known = exists or {"numpy": True, "requests": True}
        with mock.patch.object(scan, "_fetch_raw", side_effect=raw), \
                mock.patch.object(scan.depconf, "pypi_exists", side_effect=lambda n: known.get(n, False)), \
                mock.patch.object(scan.depconf, "npm_exists", side_effect=lambda n: known.get(n, False)), \
                mock.patch.object(scan.depconf.time, "sleep"):
            out = scan.remote_dep_check(api, "facebookresearch/big", state, {"_offline": True}, {})
        return out, fetched, state

    def test_finds_unclaimed_package_without_clone(self):
        out, fetched, state = self.run_check(FakeAPI(self.tree(big=True)))
        names = [f.message for f in out]
        self.assertTrue(any("acmecorp-telemetry-client-7f3k" in m for m in names), names)
        self.assertFalse(any("numpy" in m for m in names))
        self.assertNotIn("node_modules/x/package.json", fetched)     # vendored: never read
        self.assertNotIn("assets/big.png", fetched)
        self.assertNotIn("huge/requirements.txt", fetched)          # over 1 MB
        self.assertNotIn("../evil/requirements.txt", fetched)       # outside the repo
        self.assertEqual(state["remote_deps_done"]["facebookresearch/big"], "abc123")
        self.assertEqual(out[0].commit, "abc123")

    def test_same_commit_not_checked_twice(self):
        api = FakeAPI(self.tree())
        state = {"remote_deps_done": {"facebookresearch/big": "abc123"}}
        out, fetched, _ = self.run_check(api, state)
        self.assertEqual((out, fetched), ([], []))
        self.assertFalse(any("/git/trees/" in c for c in api.calls))

    def test_no_branch_or_no_tree(self):
        self.assertEqual(self.run_check(FakeAPI(self.tree(), branch=None))[0], [])
        api = FakeAPI(self.tree())
        api.get = lambda url: {"sha": "s"} if "/commits/" in url else {"message": "truncated"}
        self.assertEqual(self.run_check(api)[0], [])

    def test_no_dependency_files(self):
        out, fetched, state = self.run_check(FakeAPI([{"path": "a.png", "type": "blob", "size": 3}]))
        self.assertEqual((out, fetched), ([], []))
        self.assertEqual(state["remote_deps_done"]["facebookresearch/big"], "abc123")

    def test_file_cap(self):
        tree = [{"path": f"p{i}/requirements.txt", "type": "blob", "size": 5} for i in range(200)]
        _, fetched, _ = self.run_check(FakeAPI(tree))
        self.assertEqual(len(fetched), scan.REMOTE_DEP_MAX_FILES)

    def test_dep_file_names(self):
        for p in ("requirements.txt", "a/requirements-dev.in", "pyproject.toml", "web/package.json", "go.mod",
                  "Cargo.toml", "Gemfile", "x.gemspec", "setup.py"):
            self.assertTrue(scan._is_dep_file(p), p)
        for p in ("README.md", "node_modules/a/package.json", "third_party/x/requirements.txt", "src/vendor/go.mod",
                  "requirements.py"):
            self.assertFalse(scan._is_dep_file(p), p)


class Wiring(unittest.TestCase):
    def test_scan_loops_use_scope_and_github_only_check(self):
        src = Path(scan.__file__).read_text()
        self.assertEqual(src.count("clone_repo(full, dest, in_scope=repo_in_scope(full))"), 2)
        self.assertEqual(src.count("remote_dep_check(api, full, state, meta, file_texts)"), 2)

    def test_laptop_settings(self):
        p = Path(scan.__file__).resolve().parent / "laptop" / "runner.sh"
        if not p.exists():
            self.skipTest("laptop folder is in the public repo only")
        t = p.read_text()
        self.assertIn('BIG_REPO_MB="${BIG_REPO_MB:-3000}"', t)
        self.assertIn('MIN_FREE_GB_BIG="${MIN_FREE_GB_BIG:-6}"', t)


@unittest.skipUnless(os.environ.get("LIVE_GIT") == "1", "needs github.com (LIVE_GIT=1)")
class CodeOnlyLive(unittest.TestCase):
    def test_public_repo(self):
        dest = Path(tempfile.mkdtemp()) / "x"
        self.assertTrue(scan.clone_code_only("facebookresearch/hydra", dest, 600, 3000), scan.LAST_CLONE_ERR)
        self.assertTrue((dest / "setup.py").exists())
        self.assertFalse(list(dest.rglob("*.png")))
        self.assertEqual(subprocess.run(["git", "remote"], cwd=dest, capture_output=True, text=True).stdout, "")


if __name__ == "__main__":
    unittest.main()
