"""Laptop runner (Dec 23): start / freeze / resume / stop, a full pass (scan -> drop -> import ->
push) and progress backup, with stub scanner scripts in throwaway git repos. Linux only."""
import json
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
                    if os.environ.get("STUB_401"):
                        print("[scan] AI HTTP 401: invalid_api_key", file=sys.stderr)
                    sf = pathlib.Path("state") / os.environ["STATE_FILE"]
                    if os.environ.get("STUB_IDLE") and sf.exists():   # nothing to scan: only the timestamps move
                        st = json.loads(sf.read_text())
                        st["last_run"] = str(time.time()); st["health"] = {"time": str(time.time())}
                        sf.write_text(json.dumps(st))
                        with open(pathlib.Path("state") / "calls.jsonl", "a") as c:
                            c.write(json.dumps({"light": "--light-recheck" in sys.argv,
                                                "skip_orgs": "--skip-orgs" in sys.argv}) + "\\n")
                        sys.exit(0)
                    n = json.loads(sf.read_text())["n"] + 1 if sf.exists() else 1
                    sf.write_text(json.dumps({"n": n, "orgs": os.environ["ORGS"],
                                              "skip_orgs": "--skip-orgs" in sys.argv,
                                              "token": os.environ.get("GITHUB_TOKEN", ""),
                                              "budget": os.environ.get("BATCH_SECONDS", "")}))
                    with open(pathlib.Path("state") / "calls.jsonl", "a") as c:
                        c.write(json.dumps({k: os.environ.get(k, "") for k in (
                            "STATE_FILE", "BATCH_SECONDS", "HISTORY_LATEST_START_S", "CODEQL_MAX_SOURCE_MB",
                            "CODEQL_TIMEOUT_S", "CODEQL_JAVA_OPTS", "SEMGREP_PACKS_BY_LANG", "MALLOC_ARENA_MAX",
                            "CODEQL_HEAP_CAP_MB", "BIG_REPO_MB", "CODEQL_HEAP_CAP_SMALL_MB")}
                            | {"skip_orgs": "--skip-orgs" in sys.argv}) + "\\n")
                    f = pathlib.Path("reports") / d / "F1"
                    f.mkdir(parents=True)
                    (f / "x.md").write_text("lead")
                    print("stub scan done")
                    """)
                stub(work / "scanner/encrypt_out.py", """
                    import os, sys, pathlib, time
                    if os.environ.get("STUB_ENC_FAIL"):
                        sys.exit(1)
                    out = pathlib.Path(sys.argv[3]); out.mkdir(parents=True, exist_ok=True)
                    (out / f"drop-{time.time_ns()}.age").write_text(pathlib.Path(sys.argv[2]).read_text())
                    """)
                stub(work / "scanner/write_progress.py", "print('progress ok')\n")
                # Dec 28 run-once rounds: the first pass counts as done only when the test says so
                stub(work / "laptop/round.py", """
                    import os, sys, pathlib
                    bb = pathlib.Path(os.environ.get("BB") or pathlib.Path.home() / ".bugbounty")
                    with open(bb / "round_calls.txt", "a") as f:
                        f.write(" ".join(sys.argv[1:]) + "\\n")
                    if sys.argv[1] == "firstpass":
                        sys.exit(0 if (bb / "STUB_FIRSTPASS").exists() else 1)
                    if sys.argv[1] == "finish":
                        print("sent #7")
                    """)
                (work / "state").mkdir()
                (work / "state/.keep").write_text("")
            else:
                stub(work / "scanner/import_drops.py", """
                    import os, sys, pathlib
                    assert os.environ["AGE_PRIVATE_KEY"].startswith("AGE-SECRET-KEY"), "key not passed"
                    assert os.environ["GITHUB_TOKEN"] == "tok", "token not passed"
                    if os.environ.get("STUB_IMPORT_401"):
                        print("[scan] GitHub API POST /issues -> HTTP 401")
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
                    "IDLE_SLEEP": "1", "BATCH_LIMIT": "30", "STUB_SLEEP": "0.2"}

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

    def test_one_time_tests_run_once_and_reach_the_private_repo(self):
        # Dec 26: the before/after test and the drill run once per id in laptop/drill/RUN_ONCE
        lap = self.bb / "scan" / "laptop"
        (lap / "drill").mkdir(parents=True)
        (lap / "drill" / "RUN_ONCE").write_text("id-1\n")
        stub(lap / "benchmark.py", "import os; print('bench ok', os.environ.get('MALLOC_ARENA_MAX'))\n")
        stub(lap / "drill.py", """
            import sys, pathlib
            out = sys.argv[sys.argv.index("--out") + 1]
            pathlib.Path(out).write_text("Test drill:\\n  caught 5 of 5\\n")
            print("Test drill:\\n  caught 5 of 5 planted bugs")
            """)
        self.ctl("start")
        bare = self.root / "priv.git"
        pushed = lambda: "state/laptop/drill.txt" in sh("git", "ls-tree", "-r", "--name-only", "main", cwd=bare,
                                                       check=False).stdout
        self.assertTrue(self.wait_for(pushed, 40), self.log())
        self.assertIn("bench ok 2", sh("git", "show", "main:state/laptop/benchmark.txt", cwd=bare).stdout)
        self.assertIn("caught 5 of 5", sh("git", "show", "main:state/laptop/drill.txt", cwd=bare).stdout)
        self.assertEqual((self.bb / ".tests_done").read_text().strip(), "id-1")
        self.assertIn("one-time tests finished (benchmark drill)", self.log())
        # a later pass with the same id does not run them again
        self.assertTrue(self.wait_for(lambda: self.log().count("scan main start") >= 2, 40), self.log())
        self.assertEqual(self.log().count("one-time tests start"), 1)

    def events(self) -> str:
        p = self.bb / "events.log"
        return p.read_text() if p.exists() else ""

    def test_events_record_why_it_stopped(self):
        # Dec 26: the laptop stopped saving while the owner was out and nothing said why
        self.env["STUB_SLEEP"] = "2"
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "scan main start" in self.log()), self.log())
        self.assertEqual(self.ctl("freeze", "on-battery"), "frozen")
        time.sleep(1)
        self.ctl("resume", "back-on-power-or-wifi")
        self.ctl("freeze")
        self.ctl("resume")
        self.assertEqual(self.ctl("stop"), "stopped")
        ev = self.events()
        for want in ("start", "runner started", "freeze (on-battery)", "resume (back-on-power-or-wifi)",
                     "freeze (pressed Freeze)", "resume (pressed Resume)", "stop (pressed Stop)", "runner ended cleanly"):
            self.assertIn(want, ev)
        self.assertNotIn("gap:", ev)                    # a freeze is not a sleep
        self.assertFalse((self.bb / ".alive").exists())
        self.assertIn("runner ended cleanly", self.ctl("events", "5"))

    def test_sleep_gap_is_recorded(self):
        self.env["STUB_SLEEP"] = "3"
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "scan main start" in self.log()), self.log())
        (self.bb / ".alive").write_text(str(int(time.time()) - 1200))    # as if the laptop slept 20 minutes
        self.assertTrue(self.wait_for(lambda: "gap: no running time for 20 min" in self.events(), 20), self.events())

    def test_unclean_end_is_recorded_on_next_start(self):
        (self.bb / ".alive").write_text(str(int(time.time()) - 600))
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "previous run ended without a clean stop" in self.events()),
                        self.events())

    def test_events_saved_to_private_repo(self):
        self.ctl("start")
        bare = self.root / "priv.git"
        saved = lambda: "state/laptop/events.txt" in sh("git", "ls-tree", "-r", "--name-only", "main", cwd=bare,
                                                        check=False).stdout
        self.assertTrue(self.wait_for(saved, 40), self.log())
        self.assertIn("runner started", sh("git", "show", "main:state/laptop/events.txt", cwd=bare).stdout)

    def test_one_time_benchmark_only(self):
        lap = self.bb / "scan" / "laptop"
        (lap / "drill").mkdir(parents=True)
        (lap / "drill" / "RUN_ONCE").write_text("id-2 benchmark\n")
        stub(lap / "benchmark.py", "print('bench only')\n")
        stub(lap / "drill.py", "raise SystemExit('drill must not run')\n")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "one-time tests finished (benchmark)" in self.log(), 40), self.log())
        self.assertFalse((self.bb / "priv" / "state" / "laptop" / "drill.txt").exists())
        self.assertIn("bench only", (self.bb / "priv" / "state" / "laptop" / "benchmark.txt").read_text())
        self.assertEqual((self.bb / ".tests_done").read_text().strip(), "id-2")

    def calls(self):
        p = self.bb / "scan" / "state" / "calls.jsonl"
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []

    def test_new_settings_reach_the_scan(self):
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: self.calls()), self.log())
        c = self.calls()[0]
        self.assertIn("TieredStopAtLevel=1", c["CODEQL_JAVA_OPTS"])
        self.assertEqual((c["SEMGREP_PACKS_BY_LANG"], c["MALLOC_ARENA_MAX"]), ("1", "2"))
        self.assertEqual((c["CODEQL_HEAP_CAP_MB"], c["BIG_REPO_MB"], c["CODEQL_HEAP_CAP_SMALL_MB"]), ("800", "3000", "500"))

    def test_trial_with_different_findings_switches_its_setting_off(self):
        lap = self.bb / "scan" / "laptop"
        (lap / "drill").mkdir(parents=True)
        (lap / "drill" / "RUN_ONCE").write_text("id-3 codeqltrial semgreptrial\n")
        stub(lap / "codeql_trial.py", "import sys; print('CodeQL results DIFFERENT'); sys.exit(1)\n")
        stub(lap / "semgrep_trial.py", "print('findings: exactly the same')\n")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: len(self.calls()) >= 1 and "one-time tests finished" in self.log(), 40),
                        self.log())
        self.assertTrue((self.bb / ".codeql_java_off").exists())
        self.assertFalse((self.bb / ".semgrep_by_lang_off").exists())
        self.assertIn("CodeQL trial found different results", self.events())
        c = self.calls()[-1]
        self.assertEqual(c["CODEQL_JAVA_OPTS"], "")               # switched off for the scans after it
        self.assertEqual(c["CODEQL_HEAP_CAP_MB"], "")
        self.assertEqual(c["SEMGREP_PACKS_BY_LANG"], "1")
        self.assertIn("DIFFERENT", (self.bb / "priv" / "state" / "laptop" / "codeql_trial.txt").read_text())

    def test_switched_off_setting_stays_off_after_restart(self):
        (self.bb / ".semgrep_by_lang_off").write_text("")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: self.calls()), self.log())
        self.assertEqual(self.calls()[0]["SEMGREP_PACKS_BY_LANG"], "0")

    def test_pass_with_nothing_to_scan_rests(self):
        env = {**self.env, "IDLE_SLEEP": "600"}
        self.ctl("start", env=env)
        self.assertTrue(self.wait_for(lambda: len(self.calls()) >= 2), self.log())    # first pass scans
        (self.bb / "scan" / "state" / "calls.jsonl").unlink()
        self.ctl("stop")
        self.ctl("start", env={**env, "STUB_IDLE": "1"})
        self.assertTrue(self.wait_for(lambda: "nothing new to scan; resting" in self.log()), self.log())
        time.sleep(4)
        self.assertEqual(len(self.calls()), 2, self.log())          # one empty batch per pipeline, then rests

    def test_runner_restarts_itself_on_new_code(self):
        lap = self.root / "laptop"
        shutil.copytree(HERE, lap)
        env = {**self.env, "PULL_EVERY": "0", "CODEQL_JAVA_OPTS_KEEP": "x"}
        r = sh("bash", str(lap / "ctl.sh"), "start", env=env, check=False)
        self.assertIn("running", r.stdout)
        self.assertTrue(self.wait_for(lambda: len(self.calls()) >= 2), self.log())
        pid = (self.bb / "runner.pid").read_text().strip()
        text = (lap / "runner.sh").read_text().replace(
            'export SEMGREP_PACKS_BY_LANG="${SEMGREP_PACKS_BY_LANG:-1}"',
            'export SEMGREP_PACKS_BY_LANG="${SEMGREP_PACKS_BY_LANG:-7}"')
        self.assertNotEqual(text, (lap / "runner.sh").read_text())
        (lap / "runner.sh").write_text(text)
        self.assertTrue(self.wait_for(lambda: "runner restarted to use new scanner code" in self.events(), 40),
                        self.log())
        n = len(self.calls())
        self.assertTrue(self.wait_for(lambda: len(self.calls()) > n and self.calls()[-1].get("SEMGREP_PACKS_BY_LANG") == "7", 40),
                        self.log())                                  # the new file's default, not the old export
        self.assertEqual((self.bb / "runner.pid").read_text().strip(), pid)   # same process: the tray keeps it
        ev = self.events()
        self.assertNotIn("without a clean stop", ev)
        self.assertEqual(ev.count("runner started"), 1)
        self.assertEqual(ev.count("runner restarted"), 1)            # once, not on every pass
        self.assertEqual(self.calls()[-1]["MALLOC_ARENA_MAX"], "2")
        sh("bash", str(lap / "ctl.sh"), "stop", env=env, check=False)
        self.assertTrue(self.wait_for(lambda: "runner ended cleanly" in self.events(), 15))

    def test_start_fetches_new_code_first(self):
        (self.bb / ".last_pull").write_text(str(int(time.time()) - 3600))   # pulled an hour ago: not due yet
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: self.calls()), self.log())
        self.assertGreaterEqual(int((self.bb / ".last_pull").read_text()), int(time.time()) - 120)

    def test_stop_button_named_as_the_reason(self):
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: self.calls()), self.log())
        self.ctl("stop")
        self.assertTrue(self.wait_for(lambda: "runner ended cleanly: Stop was pressed" in self.events(), 15), self.events())
        self.assertIn("stopping (Stop was pressed)", self.log())

    def outside_signal(self, sig):
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: self.calls()), self.log())
        pid = int((self.bb / "runner.pid").read_text())
        os.kill(pid, sig)
        self.assertTrue(self.wait_for(lambda: "runner ended cleanly: stopped from outside" in self.events(), 15),
                        self.events() + self.log())
        # the trap writes the event line first, then removes the pid file
        self.assertTrue(self.wait_for(lambda: not (self.bb / "runner.pid").exists(), 10))
        return self.events()

    def test_outside_term_named_as_the_reason(self):
        import signal
        ev = self.outside_signal(signal.SIGTERM)
        self.assertIn("(TERM:", ev)
        self.assertIn("Linux init:", ev)
        self.assertEqual(self.ctl("status"), "lost")            # the tray starts it again

    # ---- run-once rounds (Dec 28)
    def round_calls(self) -> str:
        p = self.bb / "round_calls.txt"
        return p.read_text() if p.exists() else ""

    def test_round_ends_with_a_note_and_stops_itself(self):
        (self.bb / "STUB_FIRSTPASS").write_text("")
        (self.bb / ".orgs-main").write_text(time.strftime("%Y-%m-%d", time.gmtime()))
        self.env["STUB_IDLE"] = "1"
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "runner stopped by itself" in self.events(), 60),
                        self.events() + self.log())
        self.assertIn("round finished, note to your phone: sent #7", self.events())
        self.assertTrue(self.wait_for(lambda: self.ctl("status") == "stopped", 10), self.ctl("status"))
        self.assertTrue((self.bb / "STOPPED").exists())
        self.assertFalse((self.bb / "WANTED").exists())
        self.assertFalse((self.bb / ".in_round").exists())
        rc = self.round_calls()
        self.assertTrue(rc.startswith("begin\n"), rc)
        self.assertIn("finish", rc)
        c = self.calls()
        self.assertFalse(c[0]["skip_orgs"], c)                  # a round looks at every repo's latest version
        self.assertEqual([x.get("light") for x in c].count(True), 2, c)   # weekly recheck, both pipelines
        self.assertTrue((self.bb / ".light_ran").exists())

    def test_round_skips_light_recheck_when_not_due(self):
        (self.bb / "STUB_FIRSTPASS").write_text("")
        (self.bb / ".light_ran").write_text("")
        self.env["STUB_IDLE"] = "1"
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "runner stopped by itself" in self.events(), 60), self.log())
        self.assertNotIn(True, [x.get("light") for x in self.calls()])

    def test_first_pass_not_done_keeps_going(self):
        self.env["STUB_IDLE"] = "1"
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: len(self.calls()) >= 4, 40), self.log())
        self.assertEqual(self.ctl("status"), "running")
        self.assertNotIn("round finished", self.events())
        self.assertNotIn(True, [x.get("light") for x in self.calls()])

    def test_round_counts_leads(self):
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "lead 1" in self.round_calls(), 40), self.round_calls() + self.log())

    def test_rounds_off_keeps_old_behaviour(self):
        (self.bb / "STUB_FIRSTPASS").write_text("")
        self.env["STUB_IDLE"] = "1"
        self.env["ROUNDS"] = "0"
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: len(self.calls()) >= 4, 40), self.log())
        self.assertEqual(self.ctl("status"), "running")
        self.assertNotIn("round finished", self.events())

    def test_stop_means_stopped_not_lost(self):
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: self.calls()), self.log())
        self.ctl("stop")
        self.assertEqual(self.ctl("status"), "stopped")
        self.assertFalse((self.bb / "WANTED").exists())

    def test_never_started_is_stopped(self):
        self.assertEqual(self.ctl("status"), "stopped")

    def test_restart_reason_recorded(self):
        import signal
        self.outside_signal(signal.SIGTERM)
        self.ctl("start", "restarted-after-an-outside-stop")
        self.assertTrue(self.wait_for(lambda: self.ctl("status") == "running"), self.log())
        self.assertIn("start (restarted-after-an-outside-stop)", self.events())

    def test_outside_hup_named_as_the_reason(self):
        import signal
        self.assertIn("(HUP:", self.outside_signal(signal.SIGHUP))

    def test_one_time_results_saved_before_the_scans(self):
        lap = self.bb / "scan" / "laptop"
        (lap / "drill").mkdir(parents=True)
        (lap / "drill" / "RUN_ONCE").write_text("id-9 codeqltrial\n")
        stub(lap / "codeql_trial.py", "print('trial result 42')\n")
        self.ctl("start", env={**self.env, "STUB_SLEEP": "30"})          # the scan after it is slow
        bare = self.root / "priv.git"
        got = lambda: sh("git", f"--git-dir={bare}", "show", "main:state/laptop/codeql_trial.txt", check=False).stdout
        self.assertTrue(self.wait_for(lambda: "trial result 42" in got(), 25), self.log())
        self.assertLess(len(self.calls()), 2, "saved before the first scan round finished")

    def test_no_one_time_tests_without_an_id(self):
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "scan main start" in self.log()), self.log())
        self.assertNotIn("one-time tests", self.log())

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
        self.assertEqual(self.ctl("status"), "stopped")
        r = sh("bash", str(HERE / "ctl.sh"), "autostart", env=self.env, check=False)
        self.assertEqual(r.returncode, 2)          # there is no auto-start any more
        self.assertEqual(self.ctl("status"), "stopped")

    def test_start_after_a_freeze_scans_right_away(self):
        # frozen, then the laptop restarted: nothing runs until Start, and Start means scan now
        self.ctl("freeze")
        self.assertEqual(self.ctl("status"), "stopped")
        time.sleep(1)
        self.assertNotIn("runner started", self.log())
        self.ctl("start")
        self.assertEqual(self.ctl("status"), "running")
        self.assertTrue(self.wait_for(lambda: "scan main start" in self.log()))

    def test_tray_never_starts_a_scan_by_itself(self):
        # Start-Runner may only run from a click: Start, or Run big scan now (Dec 25)
        import re
        tray = (HERE / "tray.ps1").read_text()
        owner, where = None, {}
        for line in tray.splitlines():
            m = re.match(r"\$(\w+)\.Add_Click\(\{", line)
            if m:
                owner = m.group(1)
            elif line.startswith(("function ", "})", "}")) or not line.startswith((" ", "\t")):
                if not line.startswith(" "):
                    owner = None if not m else owner
            if "Start-Runner" in line and not line.strip().startswith(("#", "function")):
                where.setdefault(owner, 0)
                where[owner] += 1
            if m and line.rstrip().endswith("})"):
                owner = None
        # Dec 28: the one other caller starts it again after an outside stop, and only when the
        # restart decision says so (it needs this icon to have seen it running after a Start)
        self.assertEqual(sorted(map(str, where)), ["ItemBig", "ItemStart", "None"], where)
        self.assertEqual(where[None], 1, where)
        lines = tray.splitlines()
        i = next(n for n, l in enumerate(lines) if "Start-Runner" in l and "restarted-after-an-outside-stop" in l)
        self.assertIn('(Get-RestartDecision $s $script:SawRunning $script:Restarts.Count) -eq "restart"', lines[i - 2])
        self.assertIn('if ($state -eq "lost" -and $sawRunning -and $recent -lt 5) { return "restart" }', tray)
        self.assertNotIn("autostart", tray)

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
        starts = [l for l in self.log().splitlines() if "scan main start" in l]
        self.assertEqual(len([l for l in starts if "backlog only" not in l]), 1, starts)

    def test_scan_gets_20_minute_budget(self):
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "import start" in self.log()), self.log())
        self.ctl("stop")
        normal = [c for c in self.calls() if c["BATCH_SECONDS"] != "3600"]
        self.assertTrue(normal and all(c["BATCH_SECONDS"] == "1200" for c in normal), self.calls())
        self.assertIn('BATCH_LIMIT="${BATCH_LIMIT:-$((SCAN_BUDGET + 3600))}"', (HERE / "runner.sh").read_text())

    def calls(self):
        import json
        p = self.bb / "scan/state/calls.jsonl"
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []

    DEEP = ("3600", "1800", "60", "1500")     # BATCH_SECONDS, history, CodeQL MB, CodeQL seconds

    def kind(self, c):
        return "deep" if (c["BATCH_SECONDS"], c["HISTORY_LATEST_START_S"], c["CODEQL_MAX_SOURCE_MB"],
                          c["CODEQL_TIMEOUT_S"]) == self.DEEP else "normal"

    def test_no_big_scan_unless_asked(self):
        # manual only (owner's choice, Dec 25): even the first batch of a new day is normal
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: len(self.calls()) >= 6, 90), self.log())
        self.ctl("stop")
        self.assertEqual({self.kind(c) for c in self.calls()}, {"normal"}, self.calls())
        self.assertNotIn("(deep batch)", self.log())

    def test_big_scan_while_stopped(self):
        self.assertEqual(self.ctl("bigscan"), "big scan queued: starting")
        self.assertEqual(self.ctl("bigscan", "status"), "queued")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: len(self.calls()) >= 4, 90), self.log())
        self.ctl("stop")
        calls = self.calls()
        self.assertEqual([(c["STATE_FILE"], self.kind(c)) for c in calls[:2]],
                         [("state.json", "deep"), ("state_fb.json", "deep")], calls)
        self.assertTrue(all(not c["skip_orgs"] for c in calls[:2]))     # the history scan needs the org crawl
        self.assertEqual({self.kind(c) for c in calls[2:]}, {"normal"}, calls)
        self.assertFalse((self.bb / "DEEP_NOW").exists())
        self.assertEqual(self.ctl("bigscan", "status"), "")
        self.assertEqual(self.log().count("(deep batch)"), 2)
        self.assertIn("big scan finished", self.log())

    def test_big_scan_while_running_waits_for_the_batch(self):
        self.env.update(STUB_SLEEP="3")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "scan main start" in self.log(), 30), self.log())
        self.assertEqual(self.ctl("bigscan"), "big scan queued: it starts after the current batch")
        self.assertTrue(self.wait_for(lambda: "big scan finished" in self.log(), 90), self.log())
        self.ctl("stop")
        kinds = [(c["STATE_FILE"], self.kind(c)) for c in self.calls()]
        self.assertEqual(kinds[0], ("state.json", "normal"))         # the running batch was not cut off
        self.assertEqual(sorted(k for k in kinds if k[1] == "deep"),
                         [("state.json", "deep"), ("state_fb.json", "deep")], kinds)

    def test_second_click_does_not_queue_twice(self):
        self.ctl("bigscan")
        self.assertEqual(self.ctl("bigscan"), "big scan already queued")
        self.assertEqual((self.bb / "DEEP_NOW").read_text().split(), ["main", "fb"])

    def test_big_scan_when_frozen(self):
        self.ctl("freeze")
        self.ctl("start")
        self.ctl("freeze")
        self.assertEqual(self.ctl("bigscan"), "big scan queued: press Resume to begin")

    def test_stop_during_big_scan_keeps_it_queued(self):
        self.env.update(STUB_SLEEP="30")
        self.ctl("bigscan")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "(deep batch)" in self.log(), 30), self.log())
        self.ctl("stop")
        self.assertEqual((self.bb / "DEEP_NOW").read_text().split(), ["main", "fb"])
        self.env.update(STUB_SLEEP="0")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "big scan finished" in self.log(), 60), self.log())
        self.ctl("stop")

    def test_repo_may_run_past_the_20_minutes(self):
        # budget (stop starting new repos) is tiny, but the hard limit is budget + 60 min, so a
        # batch still busy after the budget is not cut off
        self.env.update(SCAN_BUDGET="2", STUB_SLEEP="8")
        self.env.pop("BATCH_LIMIT", None)
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "scan fb start" in self.log(), 60), self.log())
        self.assertNotIn("batch limit reached", self.log())

    def test_deep_batch_has_its_own_cap(self):
        self.env.update(DEEP_LIMIT="5", STUB_SLEEP="40", BATCH_LIMIT="5")
        self.ctl("bigscan")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "batch limit reached" in self.log(), 40), self.log())
        self.assertIn("(deep batch)", self.log())

    def test_limit_ends_a_batch_that_runs_too_long(self):
        self.env.update(BATCH_LIMIT="5", DEEP_LIMIT="5", STUB_SLEEP="60")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "batch limit reached" in self.log(), 40), self.log())
        self.assertTrue(self.wait_for(lambda: "scan fb start" in self.log(), 40), self.log())  # carries on
        self.assertEqual(self.ctl("status"), "running")
        # the ended batch left nothing behind: only the current (fb) scan runs in the group
        pid = int((self.bb / "runner.pid").read_text())
        scans = []
        for d in Path("/proc").iterdir():
            if d.name.isdigit():
                try:
                    pgrp = int((d / "stat").read_text().rsplit(")", 1)[1].split()[2])
                    cmd = (d / "cmdline").read_bytes().replace(b"\0", b" ").decode()
                except (OSError, IndexError, ValueError):
                    continue
                if pgrp == pid and " scan.py " in cmd and "bash -c" not in cmd:
                    scans.append(cmd)
        self.assertEqual(len(scans), 1, scans)

    def test_frozen_time_does_not_count(self):
        # a batch needs ~6 s of running time and has a 15 s limit; a 25 s freeze in the middle
        # must not end it (it would have with a wall-clock limit)
        self.env.update(BATCH_LIMIT="15", STUB_SLEEP="6")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "scan main start" in self.log()))
        time.sleep(2)
        self.ctl("freeze")
        time.sleep(25)
        self.ctl("resume")
        self.assertTrue(self.wait_for(lambda: "scan fb start" in self.log(), 40), self.log())
        self.assertNotIn("batch limit reached", self.log())
        self.assertIn('"n": 1', (self.bb / "scan/state/state.json").read_text())

    def alert(self) -> str:
        return self.ctl("alert")

    def test_push_failure_raises_and_clears_alert(self):
        good = sh("git", "remote", "get-url", "origin", cwd=self.bb / "priv").stdout.strip()
        sh("git", "remote", "set-url", "origin", str(self.root / "missing.git"), cwd=self.bb / "priv")
        self.env.update(ALERT_AFTER="2")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "save results to GitHub" in self.alert(), 120), self.log())
        self.assertTrue(self.wait_for(lambda: self.log().count("ALERT: Can't save") >= 2, 120))
        self.assertEqual(len(self.alert().splitlines()), 1)      # repeated, but listed once
        sh("git", "remote", "set-url", "origin", good, cwd=self.bb / "priv")
        self.assertTrue(self.wait_for(lambda: self.alert() == "", 120), self.log())
        self.assertFalse((self.bb / "ALERT").exists())

    def _no_git_identity(self):
        # like a fresh WSL: no global git config, no name or email anywhere (the Dec 26 bug)
        home = self.root / "home-noident"
        home.mkdir(exist_ok=True)
        # git takes the name from the account's full name, which is empty on WSL ("empty ident name");
        # an empty GIT_*_NAME gives git the same empty name here, where the account has one
        for k in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
            self.env[k] = ""
        self.env.pop("EMAIL", None)
        self.env.update(HOME=str(home), GIT_CONFIG_GLOBAL=str(home / "none"), GIT_CONFIG_NOSYSTEM="1")

    def _remote_moves_on(self):
        # someone else (Claude, or the other clone) pushed meanwhile, so the laptop's push needs a rebase
        other = self.root / "other"
        sh("git", "clone", "-q", str(self.root / "priv.git"), str(other))
        (other / "elsewhere.txt").write_text("x")
        sh("git", "add", "-A", cwd=other, env=self.git_env)
        sh("git", "commit", "-qm", "someone else", cwd=other, env=self.git_env)
        sh("git", "push", "-q", "origin", "HEAD:main", cwd=other, env=self.git_env)

    def test_saves_without_a_git_identity_when_a_rebase_is_needed(self):
        self._no_git_identity()
        self._remote_moves_on()
        self.ctl("start")
        bare = self.root / "priv.git"
        self.assertTrue(self.wait_for(lambda: "laptop import" in sh(
            "git", "log", "--format=%s", "main", cwd=bare).stdout, 90), self.log())
        self.ctl("stop")
        msgs = sh("git", "log", "--format=%s|%an", "main", cwd=bare).stdout
        self.assertIn("someone else", msgs)                       # rebased, nothing lost
        self.assertIn("laptop-runner", msgs)
        self.assertNotIn("empty ident", self.log())
        self.assertEqual(self.alert(), "")

    def test_push_failure_that_is_not_the_token_says_so(self):
        good = sh("git", "remote", "get-url", "origin", cwd=self.bb / "priv").stdout.strip()
        sh("git", "remote", "set-url", "origin", str(self.root / "missing.git"), cwd=self.bb / "priv")
        self.env.update(ALERT_AFTER="2")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "the token is fine" in self.alert(), 120), self.log())
        self.assertNotIn("may have expired", self.alert())
        sh("git", "remote", "set-url", "origin", good, cwd=self.bb / "priv")
        self.assertTrue(self.wait_for(lambda: self.alert() == "", 120), self.log())

    def test_refused_login_is_named_as_the_token(self):
        # a fake git in front of the real one: every push answers like GitHub does to a dead token
        shim = self.root / "bin-git401"
        shim.mkdir()
        real = shutil.which("git")
        (shim / "git").write_text('#!/bin/sh\nfor a; do [ "$a" = push ] && { echo "remote: Invalid username or token." >&2; '
                                  'echo "fatal: Authentication failed for \'https://github.com/x/y.git/\'" >&2; exit 128; }; done\n'
                                  f'exec {real} "$@"\n')
        (shim / "git").chmod(0o755)
        self.env.update(ALERT_AFTER="2", PATH=f"{shim}:{self.env['PATH']}")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "may have expired" in self.alert(), 120), self.log())
        self.assertNotIn("the token is fine", self.alert())

    # ---- cleanup (Dec 26): used result files, setup cache, a capped log with errors kept apart
    def _mark_saved(self, names, bad=()):
        st = self.bb / "priv/state/state.json"
        st.parent.mkdir(parents=True, exist_ok=True)
        st.write_text(json.dumps({"imported_drops": list(names), "bad_drops": list(bad)}))

    def test_saved_result_files_are_deleted_after_a_save(self):
        drops = self.bb / "drops"
        drops.mkdir(exist_ok=True)
        for n in ("old-a.age", "old-b.age", "waiting.age"):
            (drops / n).write_text("x")
        self._mark_saved(["old-a.age"], bad=["old-b.age"])
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "result file(s) already saved" in self.log(), 60), self.log())
        self.ctl("stop")
        left = sorted(p.name for p in drops.glob("*.age"))
        self.assertNotIn("old-a.age", left)
        self.assertNotIn("old-b.age", left)
        self.assertIn("waiting.age", left)                 # not imported yet: kept

    def test_nothing_deleted_when_the_save_fails(self):
        drops = self.bb / "drops"
        drops.mkdir(exist_ok=True)
        (drops / "old-a.age").write_text("x")
        self._mark_saved(["old-a.age"])
        sh("git", "remote", "set-url", "origin", str(self.root / "missing.git"), cwd=self.bb / "priv")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "push failed 3 times" in self.log(), 90), self.log())
        self.ctl("stop")
        self.assertTrue((drops / "old-a.age").exists())

    def test_no_import_record_deletes_nothing(self):
        drops = self.bb / "drops"
        drops.mkdir(exist_ok=True)
        (drops / "old-a.age").write_text("x")
        (self.bb / "priv/state/state.json").unlink(missing_ok=True)
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: self.log().count("import start") >= 2, 90), self.log())
        self.ctl("stop")
        self.assertTrue((drops / "old-a.age").exists())

    def test_pip_cache_cleared_once(self):
        cache = self.root / "pipcache"
        (cache / "http").mkdir(parents=True)
        (cache / "http/big").write_text("x" * 1000)
        self.env.update(PIP_CACHE_DIR=str(cache))
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "cleared Python" in self.log(), 30), self.log())
        self.ctl("stop")
        self.assertFalse(cache.exists())
        (cache / "http").mkdir(parents=True)               # a later reinstall made a new one
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: self.log().count("runner started") >= 2, 30))
        time.sleep(2)
        self.ctl("stop")
        self.assertEqual(self.log().count("cleared Python"), 1)
        self.assertTrue(cache.exists())                    # only once: never touches it again

    def test_log_capped_and_errors_kept(self):
        self.env.update(LOG_MAX="2000", STUB_401="1", ALERT_AFTER="1")   # tiny cap; every batch writes an error line
        (self.bb / "runner.log").write_text("x" * 5000 + "\n")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: (self.bb / "runner.log.1").exists(), 60), self.log())
        self.assertTrue(self.wait_for(lambda: "AI HTTP 401" in self.ctl("errors"), 90), self.ctl("errors"))
        self.ctl("stop")
        sizes = [p.stat().st_size for p in (self.bb / "runner.log", self.bb / "runner.log.1") if p.exists()]
        self.assertLessEqual(len(sizes), 2)                # never a third copy
        self.assertFalse((self.bb / "runner.log.2").exists())
        errs = self.ctl("errors", "100")
        self.assertIn("ALERT", errs)                        # the Groq alert line was kept
        self.assertNotIn("progress ok", errs)               # only error lines
        self.assertTrue(self.ctl("log", "5"))               # the normal log still works
        self.assertTrue(self.ctl("alert"))

    def test_error_lines_not_copied_twice(self):
        self.env.update(STUB_401="1")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: self.log().count("import start") >= 2, 90), self.log())
        self.ctl("stop")
        lines = [l.split("] ", 1)[1] for l in (self.bb / "errors.log").read_text().splitlines()]
        self.assertEqual(lines.count(lines[0]), self.log().count(lines[0]), lines[:5])

    def test_errors_command_when_none(self):
        self.assertEqual(self.ctl("errors"), "")

    def test_one_failure_is_not_an_alert(self):
        self.env.update(ALERT_AFTER="3")
        (self.bb / ".fail-push").write_text("1")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "import start" in self.log()))
        self.assertTrue(self.wait_for(lambda: not (self.bb / ".fail-push").exists(), 30))
        self.assertEqual(self.alert(), "")

    def test_import_refused_alert(self):
        self.env.update(STUB_IMPORT_401="1")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "open lead Issues" in self.alert(), 120), self.log())

    def test_groq_refused_alert(self):
        self.env.update(STUB_401="1")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "Groq keeps refusing" in self.alert(), 120), self.log())
        self.assertNotIn("save results", self.alert())     # one alert per problem

    def test_encrypt_failure_undoes_only_this_batch(self):
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "import start" in self.log()))
        self.ctl("stop")
        before = (self.bb / "scan/state/state.json").read_text()
        self.env.update(STUB_ENC_FAIL="1")
        self.ctl("start")
        self.assertTrue(self.wait_for(lambda: "encrypt failed" in self.log()), self.log())
        self.ctl("stop")
        self.assertEqual((self.bb / "scan/state/state.json").read_text(), before)

    def test_double_start_and_unknown_command(self):
        self.ctl("start")
        self.assertEqual(self.ctl("start"), "already running")
        r = sh("bash", str(HERE / "ctl.sh"), "bogus", env=self.env, check=False)
        self.assertEqual(r.returncode, 2)


@unittest.skipUnless(HERE.is_dir(), "needs the laptop/ folder (public repo)")
class WslConfigMerge(unittest.TestCase):
    """The .wslconfig edit (laptop/wslconfig.py, used by bootstrap.sh) keeps the owner's other settings."""

    def merge(self, before: str | None) -> str:
        d = Path(tempfile.mkdtemp())
        p = d / ".wslconfig"
        if before is not None:
            p.write_text(before)
        sh("python3", str(HERE / "wslconfig.py"), str(p))
        return p.read_text().replace("\r\n", "\n")

    def test_new_file(self):
        out = self.merge(None)
        self.assertIn("[wsl2]\n# BugBountyScanner", out)
        self.assertIn("memory=2GB\nprocessors=2", out)

    def test_keeps_other_settings_and_replaces_old_limits(self):
        out = self.merge("[wsl2]\nmemory=6GB\nswap=0\n[experimental]\nautoMemoryReclaim=gradual\n")
        self.assertNotIn("6GB", out)
        self.assertIn("swap=0", out)
        # Dec 26: the scanner now sets this one itself (memory goes back to Windows when idle)
        self.assertIn("[experimental]\n# BugBountyScanner: limits for the scanner\nautoMemoryReclaim=dropcache", out)
        self.assertNotIn("gradual", out)
        self.assertEqual(out.count("memory=2GB"), 1)

    def test_running_twice_is_stable(self):
        once = self.merge("[wsl2]\nswap=0\n")
        d = Path(tempfile.mkdtemp()) / ".wslconfig"
        d.write_text(once)
        sh("python3", str(HERE / "wslconfig.py"), str(d))
        self.assertEqual(d.read_text().replace("\r\n", "\n"), once)


if __name__ == "__main__":
    unittest.main()


class _FakeAPI:
    """Local stand-in for Groq's /models and GitHub's /issues: 'good' tokens pass."""

    def __init__(self):
        import http.server
        import threading

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                auth = self.headers.get("Authorization", "")
                if self.path.startswith("/groq"):
                    code = 200 if auth == "Bearer gk-good" else 429 if auth == "Bearer gk-busy" else 401
                elif self.path.endswith("/issues?per_page=1"):
                    code = 200 if auth == "Bearer tok-good" else 403
                else:
                    code = 404
                self.send_response(code)
                self.end_headers()
                self.wfile.write(b"[]")

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


@unittest.skipUnless(HERE.is_dir() and shutil.which("git") and shutil.which("curl"), "needs laptop/, git, curl")
class SelfCheck(unittest.TestCase):
    def setUp(self):
        self.api = _FakeAPI()
        self.root = Path(tempfile.mkdtemp())
        self.bb = self.root / "bb"
        (self.bb / "bin").mkdir(parents=True)
        bare = self.root / "priv.git"
        sh("git", "init", "-q", "--bare", "-b", "main", str(bare))
        seed = self.root / "seed"
        sh("git", "clone", "-q", str(bare), str(seed))
        (seed / "a").write_text("x")
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        sh("git", "add", "a", cwd=seed)
        sh("git", "commit", "-qm", "seed", cwd=seed, env=env)
        sh("git", "push", "-q", "origin", "HEAD:main", cwd=seed)
        sh("git", "clone", "-q", str(bare), str(self.bb / "priv"))
        self.bare = bare
        for t in ("age", "gitleaks", "osv-scanner"):
            p = self.bb / "bin" / t
            p.write_text("#!/bin/sh\nexit 0\n")
            p.chmod(0o755)
        (self.bb / "age.key").write_text("AGE-SECRET-KEY-1X\n")
        (self.bb / "age.pub").write_text("age1x\n")
        self.write_env(gh="tok-good", keys=["gk-good", "", "gk-busy", ""])

    def tearDown(self):
        self.api.close()
        shutil.rmtree(self.root, ignore_errors=True)

    def write_env(self, gh="tok-good", keys=("gk-good", "", "", ""), mode=0o600):
        lines = [f"export GH_TOKEN={gh}"] + [f"export GROQ_API_KEY{'' if i == 0 else i + 1}={k}"
                                              for i, k in enumerate(keys)]
        p = self.bb / "env"
        p.write_text("\n".join(lines) + "\n")
        p.chmod(mode)

    def run_check(self):
        env = {**os.environ, "BB": str(self.bb), "GROQ_URL": f"http://127.0.0.1:{self.api.port}/groq",
               "GH_API": f"http://127.0.0.1:{self.api.port}", "PATH": f"{self.bb / 'bin'}:/usr/bin:/bin",
               "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
        r = sh("bash", str(HERE / "selfcheck.sh"), env=env, check=False)
        return r.returncode, r.stdout

    def test_all_good(self):
        code, out = self.run_check()
        self.assertEqual(code, 0, out)
        for want in ("PASS  keys file is private", "PASS  GitHub token can read your private repo",
                     "PASS  test push worked", "PASS  GitHub token can read Issues", "PASS  Groq key 1 works",
                     "PASS  Groq key 3 works (busy right now)", "PASS  age installed", "All needed checks passed."):
            self.assertIn(want, out)
        self.assertNotIn("laptop-selfcheck", sh("git", "branch", "-a", cwd=self.bare).stdout)

    def test_bad_groq_key(self):
        self.write_env(keys=["gk-good", "gk-revoked", "", ""])
        code, out = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("FAIL  Groq key 2 is refused", out)

    def test_no_groq_keys(self):
        self.write_env(keys=["", "", "", ""])
        code, out = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("FAIL  no Groq keys saved", out)

    def test_keys_file_readable_by_others(self):
        self.write_env(mode=0o644)
        code, out = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("FAIL  keys file can be read by others", out)

    def test_issues_refused(self):
        self.write_env(gh="tok-no-issues")
        code, out = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("FAIL  GitHub token can't use Issues (HTTP 403)", out)

    def test_repo_unreachable(self):
        sh("git", "remote", "set-url", "origin", str(self.root / "gone.git"), cwd=self.bb / "priv")
        code, out = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("FAIL  GitHub token can't read your private repo", out)

    def test_missing_required_tool_fails_optional_warns(self):
        (self.bb / "bin" / "gitleaks").unlink()
        code, out = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("FAIL  gitleaks missing", out)
        if not shutil.which("codeql"):
            self.assertIn("WARN  codeql missing", out)

    def test_ctl_check_runs_it(self):
        env = {**os.environ, "BB": str(self.bb), "GROQ_URL": f"http://127.0.0.1:{self.api.port}/groq",
               "GH_API": f"http://127.0.0.1:{self.api.port}", "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
        r = sh("bash", str(HERE / "ctl.sh"), "check", env=env, check=False)
        self.assertIn("PASS  keys file is private", r.stdout)


class _FakeIssues:
    """Local stand-in for GitHub's Issues API: records each call; 'tok-good' may open and close."""

    def __init__(self, open_code=201, close_code=200):
        import http.server
        import threading
        calls = self.calls = []
        outer = self
        outer.open_code, outer.close_code = open_code, close_code

        class H(http.server.BaseHTTPRequestHandler):
            def _reply(self, code, body=b"{}"):
                self.send_response(code)
                self.end_headers()
                self.wfile.write(body)

            def _read(self):
                n = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(n) or b"{}")

            def do_POST(self):
                calls.append(("POST", self.path, self._read(), self.headers.get("Authorization")))
                if self.headers.get("Content-Type") != "application/json":
                    return self._reply(415)           # GitHub wants JSON (found in the live run)
                if self.headers.get("Authorization") != "Bearer tok-good":
                    return self._reply(401)
                if outer.open_code != 201:
                    return self._reply(outer.open_code)
                self._reply(201, json.dumps({"number": 321, "html_url": "x"}).encode())

            def do_PATCH(self):
                calls.append(("PATCH", self.path, self._read(), self.headers.get("Authorization")))
                if self.headers.get("Content-Type") != "application/json":
                    return self._reply(415)
                self._reply(outer.close_code if self.headers.get("Authorization") == "Bearer tok-good" else 401)

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


@unittest.skipUnless(HERE.is_dir() and shutil.which("git") and shutil.which("curl"), "needs laptop/, git, curl")
class TestAlert(unittest.TestCase):
    def setUp(self):
        self.api = _FakeIssues()
        self.root = Path(tempfile.mkdtemp())
        self.bb = self.root / "bb"
        self.bb.mkdir()
        sh("git", "init", "-q", str(self.bb / "priv"))
        sh("git", "remote", "add", "origin", "https://github.com/someone/bugbounty.git", cwd=self.bb / "priv")
        self.set_token("tok-good")

    def tearDown(self):
        self.api.close()
        shutil.rmtree(self.root, ignore_errors=True)

    def set_token(self, tok):
        (self.bb / "env").write_text(f"export GH_TOKEN={tok}\n" if tok else "export GROQ_API_KEY=x\n")

    def run_it(self, *args, api=None, via_ctl=False, extra=None):
        env = {**os.environ, "BB": str(self.bb), "GH_API": api or f"http://127.0.0.1:{self.api.port}",
               "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1", **(extra or {})}
        env.pop("GH_TOKEN", None)
        cmd = ["bash", str(HERE / "ctl.sh"), "testalert", *args] if via_ctl else ["bash", str(HERE / "testalert.sh"), *args]
        r = sh(*cmd, env=env, check=False)
        return r.returncode, r.stdout.strip()

    def test_send_opens_a_marked_test_issue(self):
        code, out = self.run_it("send")
        self.assertEqual((code, out), (0, "sent #321"))
        method, path, body, auth = self.api.calls[0]
        self.assertEqual((method, path, auth), ("POST", "/repos/someone/bugbounty/issues", "Bearer tok-good"))
        self.assertTrue(body["title"].startswith("[TEST] Scanner test alert"))
        self.assertIn("not a real bug", body["body"])
        self.assertIn("cc @someone", body["body"])
        self.assertNotIn("labels", body)            # never looks like a real lead to the import
        self.assertIn("test alert: opened #321", (self.bb / "runner.log").read_text())

    def test_repo_from_a_remote_with_a_token_in_it(self):
        sh("git", "remote", "set-url", "origin", "https://x-access-token:abc@github.com/me2/priv-repo", cwd=self.bb / "priv")
        self.assertEqual(self.run_it("send")[0], 0)
        self.assertEqual(self.api.calls[0][1], "/repos/me2/priv-repo/issues")

    def test_unknown_repo_fails_cleanly(self):
        sh("git", "remote", "set-url", "origin", "/some/local/path.git", cwd=self.bb / "priv")
        code, out = self.run_it("send")
        self.assertEqual(code, 1)
        self.assertIn("can't tell which repo", out)
        self.assertEqual(self.api.calls, [])

    def test_alert_repo_override(self):
        self.assertEqual(self.run_it("send", extra={"ALERT_REPO": "x/y"})[0], 0)
        self.assertEqual(self.api.calls[0][1], "/repos/x/y/issues")

    def test_refused_token(self):
        self.set_token("tok-expired")
        code, out = self.run_it("send")
        self.assertEqual(code, 1)
        self.assertIn("refused the token", out)

    def test_token_without_issue_rights(self):
        self.api.open_code = 403
        code, out = self.run_it("send")
        self.assertEqual(code, 1)
        self.assertIn("Issues read and write", out)

    def test_no_token_saved(self):
        self.set_token("")
        code, out = self.run_it("send")
        self.assertEqual(code, 1)
        self.assertIn("no GitHub token saved", out)
        self.assertEqual(self.api.calls, [])

    def test_no_internet(self):
        code, out = self.run_it("send", api="http://127.0.0.1:9")
        self.assertEqual(code, 1)
        self.assertIn("can't reach GitHub", out)

    def test_close_after_the_wait(self):
        t0 = time.time()
        code, out = self.run_it("close", "321", "1")
        self.assertGreaterEqual(time.time() - t0, 1)
        self.assertEqual((code, out), (0, "closed #321"))
        method, path, body, _ = self.api.calls[0]
        self.assertEqual((method, path, body["state"]), ("PATCH", "/repos/someone/bugbounty/issues/321", "closed"))

    def test_close_failure_says_what_to_do(self):
        self.api.close_code = 404
        code, out = self.run_it("close", "321", "0")
        self.assertEqual(code, 1)
        self.assertIn("close it on GitHub", out)

    def test_close_rejects_bad_numbers(self):
        for args in (("close",), ("close", "12;rm"), ("close", "5", "1m")):
            self.assertEqual(self.run_it(*args)[0], 2, args)
        self.assertEqual(self.api.calls, [])

    def test_bad_command(self):
        self.assertEqual(self.run_it("blah")[0], 2)

    def test_through_ctl_while_scanner_is_stopped(self):
        code, out = self.run_it("send", via_ctl=True)
        self.assertEqual((code, out), (0, "sent #321"))
        self.assertFalse((self.bb / "runner.pid").exists())   # it never starts the scanner

    def test_tray_has_the_menu_item(self):
        tray = (HERE / "tray.ps1").read_text()
        self.assertIn('$Menu.Items.Add("Send test alert")', tray)
        self.assertIn('Invoke-Ctl "testalert send"', tray)
        self.assertIn("testalert close $n 60", tray)


@unittest.skipUnless(HERE.is_dir() and shutil.which("git"), "needs laptop/")
class TraySync(unittest.TestCase):
    """ctl.sh sync-tray copies a changed tray.ps1 to Windows; Start-Process gets one quoted string."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.appdata = self.root / "AppData"
        (self.bin / "cmd.exe").write_text(f'#!/bin/sh\necho "{self.appdata}\\r"\n')
        (self.bin / "wslpath").write_text('#!/bin/sh\necho "$1"\n')
        for f in ("cmd.exe", "wslpath"):
            (self.bin / f).chmod(0o755)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def sync(self, with_cmd=True):
        path = f"{self.bin}:/usr/bin:/bin" if with_cmd else "/usr/bin:/bin"
        r = sh("bash", str(HERE / "ctl.sh"), "sync-tray", env={**os.environ, "PATH": path}, check=False)
        return r.returncode, r.stdout.strip()

    def test_not_installed(self):
        code, out = self.sync()
        self.assertEqual(code, 1)
        self.assertIn("tray not installed", out)

    def test_copies_when_changed_then_up_to_date(self):
        d = self.appdata / "BugBountyScanner"
        d.mkdir(parents=True)
        (d / "tray.ps1").write_text("old")
        self.assertIn("tray updated", self.sync()[1])
        self.assertEqual((d / "tray.ps1").read_text(), (HERE / "tray.ps1").read_text())
        self.assertEqual(self.sync(), (0, "tray up to date"))

    def test_off_windows_is_a_no_op(self):
        self.assertEqual(self.sync(with_cmd=False), (0, "not on Windows"))

    def test_runner_syncs_after_pulling_code(self):
        body = (HERE / "runner.sh").read_text().split("update_code() {", 1)[1].split("\n}", 1)[0]
        self.assertIn('"$SCAN/laptop/ctl.sh" sync-tray', body)

    def test_no_start_process_gets_an_array(self):
        tray = (HERE / "tray.ps1").read_text()
        lines = [l for l in tray.splitlines() if "Start-Process" in l and not l.strip().startswith("#")]
        self.assertEqual(len(lines), 3, lines)          # Start, the test-alert close, the drill/test window
        for l in lines:
            self.assertNotIn("-ArgumentList @(", l)
        self.assertTrue(any('bash -lc `"$Ctl $how`"' in l for l in lines))

    def test_stay_awake_wiring(self):
        tray = (HERE / "tray.ps1").read_text()
        view = tray.split("function Update-View {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("Set-Awake $s", view)                       # follows every state change
        quit_block = tray.split("$ItemQuit.Add_Click({", 1)[1].split("\n})", 1)[0]
        self.assertIn('Set-Awake "stopped"', quit_block)         # closing the icon lets it sleep
        self.assertIn("[uint32]2147483649", tray)                 # ES_CONTINUOUS | ES_SYSTEM_REQUIRED
        self.assertIn("[uint32]2147483648", tray)                 # ES_CONTINUOUS only (release)
        self.assertNotIn("2147483651", tray)                      # never ES_DISPLAY_REQUIRED: the screen may go off

    def test_big_scan_menu_item(self):
        tray = (HERE / "tray.ps1").read_text()
        self.assertIn('$Menu.Items.Add("Run big scan now (up to 3 hours)")', tray)
        body = tray.split("$ItemBig.Add_Click({", 1)[1].split("\n})", 1)[0]
        self.assertIn('Invoke-Ctl "bigscan"', body)
        self.assertIn('if ($out -match "starting$")', body)        # only starts when it was stopped
        self.assertIn('(Invoke-Ctl "bigscan status") -eq "queued"', tray)  # label shows "(big scan)"

    def test_show_errors_menu_item(self):
        tray = (HERE / "tray.ps1").read_text()
        self.assertIn('$Menu.Items.Add("Show errors")', tray)
        body = tray.split("$ItemErr.Add_Click({", 1)[1].split("\n})", 1)[0]
        self.assertIn('"$Ctl errors 40"', body)

    def test_close_command_is_one_quoted_string(self):
        tray = (HERE / "tray.ps1").read_text()
        line = [l for l in tray.splitlines() if "testalert close" in l and "Start-Process" in l][0]
        self.assertNotIn("@(", line)   # an array would be joined with bare spaces and split the command
        self.assertIn('bash -lc `"$Ctl testalert close $n 60`"', line)
