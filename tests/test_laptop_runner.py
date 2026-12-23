"""Laptop runner (Dec 23): start / freeze / resume / stop, a full pass (scan -> drop -> import ->
push) and progress backup, with stub scanner scripts in throwaway git repos. Linux only."""
import os
import shutil
import subprocess
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent / "laptop"
NEEDED = ("setsid", "git", "nice", "ionice", "timeout", "md5sum")


def sh(*cmd, cwd=None, env=None, check=True):
    return subprocess.run(list(cmd), cwd=cwd, env=env, check=check, capture_output=True, text=True)


def stub(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(body))


@unittest.skipUnless(HERE.is_dir() and all(shutil.which(c) for c in NEEDED) and Path("/proc").exists(),
                     "needs the laptop/ folder (public repo) and Linux tools")
class Runner(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.bb = self.root / "bb"
        self.bb.mkdir()
        git_env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                   "GIT_COMMITTER_EMAIL": "t@t"}
        self.git_env = git_env
        for name in ("scan", "priv"):
            bare = self.root / f"{name}.git"
            sh("git", "init", "-q", "--bare", "-b", "main", str(bare))
            work = self.root / f"{name}-seed"
            sh("git", "clone", "-q", str(bare), str(work))
            if name == "scan":
                stub(work / "scan.py", """
                    import os, sys, time, pathlib, json
                    d = sys.argv[sys.argv.index("--date") + 1]
                    time.sleep(float(os.environ.get("STUB_SLEEP", "0.2")))
                    if os.environ.get("STUB_FAIL"):
                        sys.exit(3)
                    sf = pathlib.Path("state") / os.environ["STATE_FILE"]
                    n = json.loads(sf.read_text())["n"] + 1 if sf.exists() else 1
                    sf.write_text(json.dumps({"n": n, "orgs": os.environ["ORGS"],
                                              "skip_orgs": "--skip-orgs" in sys.argv,
                                              "token": os.environ.get("GITHUB_TOKEN", "")}))
                    f = pathlib.Path("reports") / d / "F1"
                    f.mkdir(parents=True)
                    (f / "x.md").write_text("lead")
                    print("stub scan done")
                    """)
                stub(work / "scanner/encrypt_out.py", """
                    import sys, pathlib, time
                    out = pathlib.Path(sys.argv[3]); out.mkdir(parents=True, exist_ok=True)
                    (out / f"drop-{time.time_ns()}.age").write_text(pathlib.Path(sys.argv[2]).read_text())
                    """)
                stub(work / "scanner/write_progress.py", "print('progress ok')\n")
                (work / "state").mkdir()
                (work / "state/.keep").write_text("")
            else:
                stub(work / "scanner/import_drops.py", """
                    import os, sys, pathlib
                    assert os.environ["AGE_PRIVATE_KEY"].startswith("AGE-SECRET-KEY"), "key not passed"
                    assert os.environ["GITHUB_TOKEN"] == "tok", "token not passed"
                    drops = sorted(p.name for p in (pathlib.Path(sys.argv[1]) / "drops").glob("*.age"))
                    out = pathlib.Path("reports/imported"); out.mkdir(parents=True, exist_ok=True)
                    (out / "seen.txt").write_text("\\n".join(drops))
                    """)
                stub(work / "scanner/progress_note.py", "pass\n")
                stub(work / "scanner/review_pack.py", """
                    import pathlib; p = pathlib.Path("review"); p.mkdir(exist_ok=True); (p / "INDEX.md").write_text("ok")
                    """)
            sh("git", "add", "-A", cwd=work, env=git_env)
            sh("git", "commit", "-qm", "seed", cwd=work, env=git_env)
            sh("git", "push", "-q", "origin", "HEAD:main", cwd=work, env=git_env)
            sh("git", "clone", "-q", str(bare), str(self.bb / name))
            sh("git", "config", "user.name", "t", cwd=self.bb / name)
            sh("git", "config", "user.email", "t@t", cwd=self.bb / name)
        (self.bb / "env").write_text("export GH_TOKEN=tok\nexport SCAN_PAT=tok\n")
        (self.bb / "age.key").write_text("AGE-SECRET-KEY-1TEST\n")
        (self.bb / "age.pub").write_text("age1test\n")
        self.env = {**os.environ, "BB": str(self.bb), "PY": shutil.which("python3"), "PASS_SLEEP": "1",
                    "IDLE_SLEEP": "1", "BATCH_SECONDS": "30", "STUB_SLEEP": "0.2"}

    def tearDown(self):
        self.ctl("stop")
        shutil.rmtree(self.root, ignore_errors=True)

    def ctl(self, *args, env=None):
        return sh("bash", str(HERE / "ctl.sh"), *args, env=env or self.env, check=False).stdout.strip()

    def log(self) -> str:
        p = self.bb / "runner.log"
        return p.read_text() if p.exists() else ""

    def wait_for(self, cond, secs=30):
        end = time.time() + secs
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.2)
        return False

    def group_states(self) -> set:
        pid = int((self.bb / "runner.pid").read_text())
        out = set()
        for d in Path("/proc").iterdir():
            if d.name.isdigit():
                try:
                    f = (d / "stat").read_text().rsplit(")", 1)[1].split()
                except OSError:
                    continue
                if int(f[2]) == pid:          # pgrp
                    out.add(f[0])
        return out

    def test_full_pass_freeze_resume_stop(self):
        self.assertEqual(self.ctl("status"), "stopped")
        self.assertIn(self.ctl("start"), ("running", "frozen"))
        self.assertEqual(self.ctl("status"), "running")
        bare = self.root / "priv.git"
        pushed = lambda: "laptop import" in sh("git", "log", "--oneline", "main", cwd=bare, check=False).stdout
        self.assertTrue(self.wait_for(pushed), self.log())
        # the pass: both pipelines scanned with their own state, drops made, import saw them, progress backed up
        st = (self.bb / "scan/state/state.json").read_text()
        self.assertIn("facebookincubator", st)
        self.assertIn('"token": ""', st)                       # scan never gets the Issue token
        self.assertIn("facebookresearch", (self.bb / "scan/state/state_fb.json").read_text())
        self.assertTrue(list((self.bb / "drops").glob("*.age")))
        files = sh("git", "ls-tree", "-r", "--name-only", "main", cwd=bare).stdout
        self.assertIn("state/laptop/state.json", files)
        self.assertIn("reports/imported/seen.txt", files)
        self.assertIn("review/INDEX.md", files)
        self.assertFalse((self.bb / "scan/reports").exists())  # no plaintext left behind

        # freeze: every process in the group stops, nothing moves
        self.env["STUB_SLEEP"] = "1"
        self.assertEqual(self.ctl("freeze"), "frozen")
        self.assertEqual(self.ctl("status"), "frozen")
        self.assertEqual(self.group_states(), {"T"})
        before = self.log()
        time.sleep(2.5)
        self.assertEqual(self.log(), before)

        # resume: carries on
        self.assertEqual(self.ctl("resume"), "running")
        self.assertNotIn("T", self.group_states())
        self.assertTrue(self.wait_for(lambda: len(self.log()) > len(before)))

        # stop: whole group gone, pid file removed, Stop remembered for the next login
        pid = int((self.bb / "runner.pid").read_text())
        self.assertEqual(self.ctl("stop"), "stopped")
        self.assertFalse(Path(f"/proc/{pid}").exists())
        self.assertFalse((self.bb / "runner.pid").exists())
        self.assertTrue((self.bb / "STOPPED").exists())
        self.assertEqual(self.ctl("autostart"), "stopped")
        self.assertEqual(self.ctl("status"), "stopped")

    def test_freeze_while_stopped_holds_on_next_start(self):
        self.ctl("freeze")
        self.assertEqual(self.ctl("status"), "stopped")
        self.ctl("start")
        self.assertEqual(self.ctl("status"), "frozen")
        time.sleep(2)
        self.assertIn("runner started", self.log())
        self.assertNotIn("scan main start", self.log())
        self.ctl("resume")
        self.assertTrue(self.wait_for(lambda: "scan main start" in self.log()))

    def test_scan_failure_keeps_running(self):
        self.env["STUB_FAIL"] = "1"
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: self.log().count("import start") >= 2), self.log())
        self.assertEqual(self.ctl("status"), "running")
        self.assertFalse(list((self.bb / "drops").glob("*.age")))

    def test_org_crawl_once_a_day(self):
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: self.log().count("import start") >= 2), self.log())
        self.ctl("stop")
        self.assertIn('"skip_orgs": true', (self.bb / "scan/state/state.json").read_text())
        self.assertEqual(self.log().count("scan main start\n"), 1)

    def test_double_start_and_unknown_command(self):
        self.ctl("start")
        self.assertEqual(self.ctl("start"), "already running")
        r = sh("bash", str(HERE / "ctl.sh"), "bogus", env=self.env, check=False)
        self.assertEqual(r.returncode, 2)


@unittest.skipUnless(HERE.is_dir(), "needs the laptop/ folder (public repo)")
class WslConfigMerge(unittest.TestCase):
    """bootstrap.sh's .wslconfig edit keeps the owner's other settings."""

    def merge(self, before: str | None) -> str:
        src = (HERE / "bootstrap.sh").read_text()
        code = src.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        d = Path(tempfile.mkdtemp())
        p = d / ".wslconfig"
        if before is not None:
            p.write_text(before)
        sh("python3", "-c", code, str(p))
        return p.read_text().replace("\r\n", "\n")

    def test_new_file(self):
        out = self.merge(None)
        self.assertIn("[wsl2]\n# BugBountyScanner", out)
        self.assertIn("memory=2GB\nprocessors=2", out)

    def test_keeps_other_settings_and_replaces_old_limits(self):
        out = self.merge("[wsl2]\nmemory=6GB\nswap=0\n[experimental]\nautoMemoryReclaim=gradual\n")
        self.assertNotIn("6GB", out)
        self.assertIn("swap=0", out)
        self.assertIn("[experimental]\nautoMemoryReclaim=gradual", out)
        self.assertEqual(out.count("memory=2GB"), 1)

    def test_running_twice_is_stable(self):
        once = self.merge("[wsl2]\nswap=0\n")
        d = Path(tempfile.mkdtemp()) / ".wslconfig"
        d.write_text(once)
        src = (HERE / "bootstrap.sh").read_text()
        code = src.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        sh("python3", "-c", code, str(d))
        self.assertEqual(d.read_text().replace("\r\n", "\n"), once)


if __name__ == "__main__":
    unittest.main()
