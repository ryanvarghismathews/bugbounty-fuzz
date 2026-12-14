"""A scan run died on Dec 14 with "No space left on device". Clones now check free space first,
each batch gets its own temp dir that is emptied afterwards, and the workflows clear unused
preinstalled toolchains before scanning."""
import os
import sys
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import scan  # noqa: E402

Usage = namedtuple("Usage", "total used free")
GB = 2**30


def _usage(free_gb):
    return lambda p: Usage(100 * GB, 0, int(free_gb * GB))


class DiskGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.dest = self.tmp / "clones" / "o__r"     # does not exist yet, like a real clone target
        for k in ("MIN_FREE_GB_CLONE", "MIN_FREE_GB_FULLCLONE"):
            os.environ.pop(k, None)

    def _clone(self, fn, free_gb):
        calls = []
        fake = mock.Mock(returncode=0, stderr="")
        with mock.patch.object(scan.shutil, "disk_usage", _usage(free_gb)), \
             mock.patch.object(scan, "run", lambda cmd, **kw: calls.append(cmd) or fake):
            ok = fn("o/r", self.dest)
        return ok, calls

    def test_shallow_clone_skipped_when_disk_low(self):
        ok, calls = self._clone(scan.clone_repo, 2.5)
        self.assertFalse(ok)
        self.assertEqual(calls, [])                 # git never ran

    def test_shallow_clone_runs_with_room(self):
        ok, calls = self._clone(scan.clone_repo, 3.5)
        self.assertTrue(ok)
        self.assertEqual(len(calls), 1)
        self.assertIn("--depth", calls[0])

    def test_full_clone_needs_more_room(self):
        self.assertFalse(self._clone(scan.clone_repo_full, 7)[0])
        ok, calls = self._clone(scan.clone_repo_full, 9)
        self.assertTrue(ok)
        self.assertNotIn("--depth", calls[0])

    def test_exact_threshold_allows(self):
        self.assertTrue(self._clone(scan.clone_repo, 3)[0])

    def test_env_overrides_threshold(self):
        os.environ["MIN_FREE_GB_CLONE"] = "10"
        try:
            self.assertFalse(self._clone(scan.clone_repo, 5)[0])
        finally:
            os.environ.pop("MIN_FREE_GB_CLONE")

    def test_unreadable_disk_does_not_block(self):
        def boom(p):
            raise OSError("no")
        with mock.patch.object(scan.shutil, "disk_usage", boom):
            self.assertTrue(scan._disk_ok(self.dest, 3, "o/r"))

    def test_checks_nearest_existing_parent(self):
        seen = []
        with mock.patch.object(scan.shutil, "disk_usage", lambda p: seen.append(Path(p)) or Usage(1, 0, 50 * GB)):
            scan._disk_ok(self.dest, 3, "o/r")
        self.assertEqual(seen, [self.tmp])

    def test_real_disk_has_room(self):
        self.assertTrue(scan._disk_ok(self.dest, 0.001, "o/r"))

    def test_low_disk_logs_reason(self):
        logs = []
        with mock.patch.object(scan.shutil, "disk_usage", _usage(1)), \
             mock.patch.object(scan, "log", logs.append):
            scan._disk_ok(self.dest, 3, "o/r")
        self.assertTrue(any("low disk" in m and "o/r" in m for m in logs))


WFS = [ROOT / ".github/workflows/code-scan.yml", ROOT / ".github/workflows/code-scan-facebook.yml"]


@unittest.skipUnless(all(f.exists() for f in WFS), "only the public repo has the scan workflows")
class Wiring(unittest.TestCase):
    def test_room_made_before_installs_and_never_fatal(self):
        import yaml
        for f in WFS:
            w = yaml.safe_load(f.read_text())
            steps = w["jobs"][next(iter(w["jobs"]))]["steps"]
            names = [s.get("name", s.get("uses", "")) for s in steps]
            i = names.index("Make room on the disk")
            self.assertLess(i, names.index("Install tools"), f.name)
            st = steps[i]
            self.assertTrue(st.get("continue-on-error"), f.name)
            self.assertLessEqual(st.get("timeout-minutes", 99), 10, f.name)
            self.assertIn("/usr/share/dotnet", st["run"])
            self.assertIn("|| true", st["run"])
            # never touches the checkout or the tools the scan installs
            for bad in ("$HOME", "/home/runner", "/opt/hostedtoolcache/Python", "/usr/local/bin"):
                self.assertNotIn(bad, st["run"], f.name)

    def test_batches_use_their_own_temp_dir(self):
        import yaml
        for f in WFS:
            w = yaml.safe_load(f.read_text())
            loop = next(s for s in w["jobs"][next(iter(w["jobs"]))]["steps"] if s.get("id") == "loop")["run"]
            self.assertIn('TMPDIR="$BT" timeout --kill-after=60 2400 python scan.py', loop)
            self.assertEqual(loop.count('rm -rf "$BT" .work'), 2, f.name)   # before and after each batch


if __name__ == "__main__":
    unittest.main()
