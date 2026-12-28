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
