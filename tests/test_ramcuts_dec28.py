"""Dec 28: CodeQL memory cap (with one uncapped retry) on every CodeQL Java process."""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scanner import tools

ROOT = Path(__file__).resolve().parent.parent

SARIF = {"runs": [{"tool": {"driver": {"rules": []}}, "results": []}]}


class CodeqlCap(unittest.TestCase):
    def go(self, env, fail=(), src_mb=0.001, langs=("a.py",)):
        d = Path(tempfile.mkdtemp())
        for n in langs:
            (d / n).write_text("x" * max(1, int(src_mb * 2**20)))
        calls = []

        def fake(c, **k):
            step = "create" if "create" in c else "analyze"
            n = len(calls)
            calls.append((step, k.get("env_add")))
            bad = (step, len([x for x in calls if x[0] == step])) in fail
            if step == "create":
                if not bad:
                    Path(c[3]).mkdir(parents=True, exist_ok=True)
                return mock.Mock(returncode=1 if bad else 0, stderr="java.lang.OutOfMemoryError" if bad else "")
            out = next(a for a in c if a.startswith("--output=")).split("=", 1)[1]
            if not bad:
                Path(out).write_text(json.dumps(SARIF))
            return mock.Mock(returncode=1 if bad else 0, stderr="")
        base = {"CODEQL_ENABLED": "1", "CODEQL_JAVA_OPTS": "-XX:TieredStopAtLevel=1", "JAVA_TOOL_OPTIONS": "",
                "_JAVA_OPTIONS": "", "CODEQL_HEAP_CAP_MB": "", "CODEQL_HEAP_CAP_MAX_SRC_MB": ""}
        base.update(env)
        tools.HEALTH.pop("codeql_uncapped_retry", None)
        with mock.patch.dict(os.environ, base), mock.patch.object(tools, "have", return_value=True), \
                mock.patch.object(tools, "run", side_effect=fake):
            res = tools.run_codeql("o/r", d, "c")
        shutil.rmtree(d, ignore_errors=True)
        return res, calls

    def test_capped_first_and_only_try_when_it_works(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "800"})
        self.assertEqual([c[0] for c in calls], ["create", "analyze"])
        for _, env in calls:
            self.assertEqual(env["_JAVA_OPTIONS"], "-Xmx800m")
            self.assertEqual(env["JAVA_TOOL_OPTIONS"], "-XX:TieredStopAtLevel=1")   # lighter settings kept
        self.assertNotIn("codeql_uncapped_retry", tools.HEALTH)

    def test_analyze_failing_under_cap_retries_uncapped(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "800"}, fail={("analyze", 1)})
        self.assertEqual([c[0] for c in calls], ["create", "analyze", "create", "analyze"])
        self.assertIn("_JAVA_OPTIONS", calls[1][1])
        self.assertNotIn("_JAVA_OPTIONS", calls[2][1] or {})
        self.assertNotIn("_JAVA_OPTIONS", calls[3][1] or {})
        self.assertEqual(tools.HEALTH["codeql_uncapped_retry"], 1)

    def test_create_failing_under_cap_retries_uncapped(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "800"}, fail={("create", 1)})
        self.assertEqual([c[0] for c in calls], ["create", "create", "analyze"])

    def test_both_failing_stops_after_one_retry(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "800"}, fail={("analyze", 1), ("analyze", 2)})
        self.assertEqual(len(calls), 4)
        self.assertEqual(res, [])

    def test_no_cap_set_no_retry(self):
        res, calls = self.go({}, fail={("analyze", 1)})
        self.assertEqual(len(calls), 2)
        self.assertNotIn("_JAVA_OPTIONS", calls[0][1] or {})

    def test_big_source_runs_uncapped(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "800", "CODEQL_HEAP_CAP_MAX_SRC_MB": "1"}, src_mb=2)
        self.assertNotIn("_JAVA_OPTIONS", calls[0][1] or {})

    def test_existing_java_options_kept(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "700", "_JAVA_OPTIONS": "-Dx=1"})
        self.assertEqual(calls[0][1]["_JAVA_OPTIONS"], "-Dx=1 -Xmx700m")

    def test_each_language_gets_its_own_tries(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "800"}, langs=("a.py", "b.js"), fail={("analyze", 1)})
        self.assertEqual([c[0] for c in calls], ["create", "analyze", "create", "analyze", "create", "analyze"])
        self.assertIn("_JAVA_OPTIONS", calls[4][1])          # second language starts capped again

    def test_small_repo_gets_small_cap(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "800", "CODEQL_HEAP_CAP_SMALL_MB": "500"}, src_mb=0.3)
        self.assertEqual(calls[0][1]["_JAVA_OPTIONS"], "-Xmx500m")

    def test_bigger_repo_keeps_main_cap(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "800", "CODEQL_HEAP_CAP_SMALL_MB": "500"}, src_mb=1.2)
        self.assertEqual(calls[0][1]["_JAVA_OPTIONS"], "-Xmx800m")

    def test_small_limit_counts_all_languages_together(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "800", "CODEQL_HEAP_CAP_SMALL_MB": "500"}, src_mb=0.6,
                             langs=("a.py", "b.js"))
        self.assertEqual(calls[0][1]["_JAVA_OPTIONS"], "-Xmx800m")         # 1.2 MB in all

    def test_small_cap_needs_main_cap(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_SMALL_MB": "500"}, src_mb=0.3)
        self.assertNotIn("_JAVA_OPTIONS", calls[0][1] or {})

    def test_small_cap_retries_uncapped(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "800", "CODEQL_HEAP_CAP_SMALL_MB": "500"}, src_mb=0.3,
                             fail={("analyze", 1)})
        self.assertEqual(len(calls), 4)
        self.assertNotIn("_JAVA_OPTIONS", calls[2][1] or {})

    def test_small_never_raises_the_cap(self):
        res, calls = self.go({"CODEQL_HEAP_CAP_MB": "400", "CODEQL_HEAP_CAP_SMALL_MB": "500"}, src_mb=0.3)
        self.assertEqual(calls[0][1]["_JAVA_OPTIONS"], "-Xmx400m")

    def test_laptop_small_default(self):
        p = ROOT / "laptop" / "runner.sh"
        if not p.exists():
            self.skipTest("laptop folder is in the public repo only")
        self.assertIn('CODEQL_HEAP_CAP_SMALL_MB="${CODEQL_HEAP_CAP_SMALL_MB:-500}"', p.read_text())

    def test_laptop_default(self):
        p = ROOT / "laptop" / "runner.sh"
        if not p.exists():
            self.skipTest("laptop folder is in the public repo only")
        self.assertIn('CODEQL_HEAP_CAP_MB="${CODEQL_HEAP_CAP_MB:-800}"', p.read_text())

    @unittest.skipUnless(shutil.which("codeql") and (ROOT / "laptop" / "drill" / "target").exists(), "needs CodeQL")
    def test_real_codeql_same_results_capped(self):
        t = ROOT / "laptop" / "drill" / "target"
        got = {}
        for cap in ("", "800"):
            with mock.patch.dict(os.environ, {"CODEQL_ENABLED": "1", "CODEQL_HEAP_CAP_MB": cap, "JAVA_TOOL_OPTIONS": "",
                                              "CODEQL_JAVA_OPTS": ""}):
                got[cap] = sorted((f.rule, f.path, f.line) for f in tools.run_codeql("local/drill", t, "c"))
        self.assertTrue(got[""])
        self.assertEqual(got[""], got["800"])


if __name__ == "__main__":
    unittest.main()


class RepoUsage(unittest.TestCase):
    def test_counts_one_repo(self):
        from scanner import common
        common.repo_usage_start()
        common.note_usage("git-clone", 50, 1.0, 9.0)
        common.note_usage("semgrep", 300, 10.0, 8.0)
        common.note_usage("codeql-analyze", 620, 30.0, 15.0)
        common.note_usage("git-fetch", 20, 0.1, 1.0)
        u = common.repo_usage_end()
        self.assertEqual((u["mb"], u["tool"], u["cpu_s"], u["dl_s"]), (620, "codeql-analyze", 41.1, 10.0))
        common.note_usage("semgrep", 999, 1, 1)                     # outside a repo: not counted anywhere
        self.assertIsNone(common.REPO_USAGE)

    def test_saved_rows_and_limit(self):
        import scan
        from scanner import common
        state = {"usage_repos": [{"r": f"o/{i}"} for i in range(scan.REPO_USAGE_KEEP)]}
        common.repo_usage_start()
        common.note_usage("codeql-analyze", 600, 20.0, 10.0)
        scan.LAST_CLONE_MODE = "full"
        meta = {"_scan_kind": "rescan", "_scan_files": 3}
        scan.log_repo_usage(state, "meta/x", __import__("time").time() - 5, meta)
        rows = state["usage_repos"]
        self.assertEqual(len(rows), scan.REPO_USAGE_KEEP)
        last = rows[-1]
        self.assertEqual((last["r"], last["mb"], last["tool"], last["kind"], last["files"], last["how"]),
                         ("meta/x", 600, "codeql-analyze", "rescan", 3, "full"))
        self.assertGreaterEqual(last["s"], 5)
        self.assertNotIn("_scan_kind", meta)                          # cleared for the next repo

    def test_wiring(self):
        src = (ROOT / "scan.py").read_text()
        self.assertIn("_cm.repo_usage_start()", src)
        self.assertIn("log_repo_usage(state, full, t_repo, meta)", src)

    def test_viewer(self):
        p = ROOT / "laptop" / "usage.py"
        if not p.exists():
            self.skipTest("laptop folder is in the public repo only")
        import importlib.util
        spec = importlib.util.spec_from_file_location("usage", p)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        rows = [{"r": "a/b", "mb": 600, "tool": "codeql-analyze", "cpu": 30, "s": 40, "dl": 5, "kind": "rescan", "how": "full"},
                {"r": "a/c", "mb": 900, "tool": "codeql-analyze", "cpu": 60, "s": 80, "dl": 9, "kind": "first", "how": "full"},
                {"r": "a/d", "mb": 200, "tool": "semgrep", "cpu": 3, "s": 9, "dl": 2, "kind": "rescan", "how": "full"}]
        text = "\n".join(m.per_repo(rows))
        self.assertIn("rescan scans (2): 600 MB RAM", text)
        self.assertIn("first scans (1): 900 MB RAM", text)
        self.assertIn("a/c: 900 MB (codeql-analyze)", text)
        self.assertEqual(m.per_repo([]), [])
        self.assertNotIn("ran again", text)
        rows[0]["cq_retry"] = 1
        self.assertIn("CodeQL ran again without its memory cap on 1 repos", "\n".join(m.per_repo(rows)))
