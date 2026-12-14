"""The public scan loop (code-scan workflows) survives a hung scan or screenshot, a push that
conflicts, and quiet batches, and still reaches "start the next run". The loop's real shell is
pulled out of the workflow, its time limits shrunk to seconds, and run against stub tools and a
local git remote."""
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WFS = [ROOT / ".github/workflows/code-scan.yml", ROOT / ".github/workflows/code-scan-facebook.yml"]

STUB = r"""#!/bin/bash
case "$1" in
  scan.py)
    D=$(date -u +%F)
    echo "$TMPDIR" >> "$TMPDIR_LOG"; mkdir -p .work/clones; echo j > .work/clones/x
    [ -n "$TMPDIR" ] && echo junk > "$TMPDIR/left-$RANDOM"
    case "$SCAN_MODE" in
      hang) trap '' TERM; mkdir -p reports/$D/F01/attachments; echo x > reports/$D/F01/attachments/proof_link.txt
            echo "{\"n\": \"$RANDOM$RANDOM\"}" > state/state.json; sleep 30 ;;
      find) mkdir -p reports/$D/F01/attachments; echo x > reports/$D/F01/attachments/proof_link.txt
            echo "{\"n\": \"$RANDOM$RANDOM\"}" > state/state.json ;;
      none) : ;;
    esac ;;
  -c) exit 0 ;;
  scanner/shoot.py) trap '' TERM; sleep 30 ;;
  scanner/encrypt_out.py) mkdir -p drops; echo e > drops/d-$(date +%s%N).age ;;
  scanner/write_progress.py) date +%s%N > "$PROGRESS_FILE" ;;
  scanner/scan_kick.py) echo "$2" >> "$KICK_LOG" ;;
  scanner/import_kick.py) echo "$2 $3 repo=$IMPORT_REPO tok=[$GITHUB_TOKEN]" >> "$KICK_LOG"
                          if [ "$IMPORT_MODE" = hang ]; then trap '' TERM; sleep 30; fi
                          if [ "$IMPORT_MODE" = fail ]; then exit 3; fi ;;
  *) exit 1 ;;
esac
"""


def _wf(path):
    import yaml
    w = yaml.safe_load(path.read_text())
    return w, w["jobs"][next(iter(w["jobs"]))]["steps"]


def _loop_script(path, end_s):
    _, steps = _wf(path)
    s = next(x for x in steps if x.get("id") == "loop")["run"]
    for a, b in (("timeout --kill-after=60 2400", "timeout --kill-after=1 3"),
                 ("timeout --kill-after=30 600", "timeout --kill-after=1 3"),
                 ("timeout 600", "timeout 3"), ("timeout 120", "timeout 5"),
                 ("+ 18300", f"+ {end_s}"), ("+ 2700", "+ 4"),
                 ("sleep 300", "sleep 0"), ("sleep 5", "sleep 0"),
                 ("${{ github.token }}", "faketoken"),
                 ("${{ secrets.IMPORT_KICK_TOKEN }}", ""),   # unset secret
                 ("timeout 90 python scanner/import_kick.py", "timeout --kill-after=1 2 python scanner/import_kick.py")):   # Actions fills this in before bash runs
        s = s.replace(a, b)
    return "set -e\n" + s     # GitHub runs steps with bash -e


HAVE = all(f.exists() for f in WFS)    # only the public repo has the scan workflows


@unittest.skipUnless(HAVE and shutil.which("git") and shutil.which("bash") and shutil.which("timeout"),
                     "needs the scan workflows, git, bash, timeout")
class ScanLoop(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        (self.d / "bin").mkdir()
        py = self.d / "bin/python"
        py.write_text(STUB)
        py.chmod(0o755)
        self.g = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="a@b", GIT_COMMITTER_NAME="t",
                      GIT_COMMITTER_EMAIL="a@b", GIT_TERMINAL_PROMPT="0")
        self._git("init", "-q", "--bare", "-b", "main", str(self.d / "remote.git"))
        self._git("clone", "-q", str(self.d / "remote.git"), str(self.d / "work"))
        w = self.d / "work"
        (w / "state").mkdir()
        (w / "drops").mkdir()
        (w / "state/state.json").write_text("{}")
        for f in ("drops/.keep", "heartbeat.txt", "backlog_progress.txt"):
            (w / f).write_text("")
        self._git("-C", str(w), "add", "-A")
        self._git("-C", str(w), "commit", "-qm", "init")
        self._git("-C", str(w), "push", "-q", "origin", "main")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def _git(self, *a):
        return subprocess.run(["git", *a], env=self.g, capture_output=True, text=True, timeout=60)

    def _run(self, mode, end_s, wf=WFS[0], import_mode=""):
        sh = self.d / "loop.sh"
        sh.write_text(_loop_script(wf, end_s))
        env = dict(self.g, PATH=f"{self.d / 'bin'}:{os.environ['PATH']}", GITHUB_ENV=os.devnull,
                   GITHUB_REF_NAME="main", STATE_FILE="state.json", PROGRESS_FILE="backlog_progress.txt",
                   SCAN_MODE=mode, KICK_LOG=str(self.d / "kick.log"), IMPORT_MODE=import_mode,
                   RUNNER_TEMP=str(self.d / "rt"), TMPDIR_LOG=str(self.d / "tmpdirs.log"))
        (self.d / "rt").mkdir(exist_ok=True)
        t = time.time()
        p = subprocess.run(["bash", str(sh)], cwd=self.d / "work", env=env, capture_output=True, text=True,
                           timeout=120)
        return p, time.time() - t

    def _remote_log(self):
        return self._git("--git-dir", str(self.d / "remote.git"), "log", "--format=%s").stdout.split("\n")

    def test_hung_scan_and_screenshot_are_cut_off_and_batches_still_saved(self):
        p, took = self._run("hang", 14)
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertLess(took, 40)                       # each hang (30s) was cut to ~3s
        self.assertTrue(any(s.startswith("scan ") for s in self._remote_log()))

    def test_quiet_batches_push_heartbeats(self):
        p, _ = self._run("none", 8)
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertTrue(any(s.startswith("heartbeat ") for s in self._remote_log()))
        self.assertIn("code-scan-facebook.yml", (self.d / "kick.log").read_text())   # checked the other pipeline

    def test_each_batch_checks_private_import_with_only_its_token(self):
        p, _ = self._run("none", 8)
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        log = (self.d / "kick.log").read_text()
        self.assertIn("kick 2 repo=ryanvarghismathews/bugbounty tok=[]", log)
        self.assertNotIn("tok=[faketoken]", log)      # never handed the scanner's own token

    def test_hung_or_failing_import_kick_never_stops_the_loop(self):
        for mode in ("hang", "fail"):
            p, took = self._run("find", 8, import_mode=mode)
            self.assertEqual(p.returncode, 0, (mode, p.stderr[-500:]))
            self.assertLess(took, 40, mode)
            self.assertTrue(any(s.startswith("scan ") for s in self._remote_log()), mode)

    def test_batch_temp_files_and_work_dir_are_cleared(self):
        for mode in ("find", "hang"):        # hang = scan.py killed mid-batch, can't clean up itself
            p, _ = self._run(mode, 8)
            self.assertEqual(p.returncode, 0, (mode, p.stderr[-500:]))
            dirs = set((self.d / "tmpdirs.log").read_text().split())
            self.assertEqual(dirs, {str(self.d / "rt/scanbatch")}, mode)
            self.assertFalse((self.d / "rt/scanbatch").exists(), mode)
            self.assertFalse((self.d / "work/.work").exists(), mode)
            self.assertNotIn(".work", self._git("--git-dir", str(self.d / "remote.git"), "log", "--all",
                                                "--name-only", "--format=").stdout, mode)

    def _remote_change(self, content):
        other = self.d / "other"
        if not other.exists():
            self._git("clone", "-q", str(self.d / "remote.git"), str(other))
        else:
            self._git("-C", str(other), "pull", "-q")
        (other / "state/state.json").write_text(content)
        self._git("-C", str(other), "commit", "-qam", "other")
        self._git("-C", str(other), "push", "-q", "origin", "main")

    def _not_stuck(self):
        g = self.d / "work/.git"
        self.assertFalse((g / "rebase-merge").exists() or (g / "rebase-apply").exists())

    def test_stale_checkout_catches_up_before_the_first_batch(self):
        # Dec 13: a run queued for 1.5h checked out old state, then every save clashed with the
        # commits made meanwhile and the loop spun stuck mid-rebase. Now it pulls first.
        self._remote_change('{"saved_by_last_run": 1}')
        p, _ = self._run("find", 9)
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertNotIn("push failed", p.stdout)
        self.assertTrue(any(s.startswith("scan ") for s in self._remote_log()))
        self._not_stuck()

    def test_clash_in_own_files_keeps_this_runs_copy_and_saves(self):
        # a change lands on the remote after this run's first pull: the batch's save clashes
        p_first = self._git("-C", str(self.d / "work"), "log", "-1")
        self.assertEqual(p_first.returncode, 0)
        # simulate: local run committed its state on an old base, remote moved on
        w = self.d / "work"
        (w / "state/state.json").write_text('{"local": 1}')
        self._git("-C", str(w), "commit", "-qam", "scan local")
        self._remote_change('{"remote": 1}')
        p, _ = self._run("find", 9)
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertNotIn("push failed", p.stdout)
        self._not_stuck()
        log = self._remote_log()
        self.assertIn("other", log)
        self.assertTrue(any(s.startswith("scan ") for s in log))

    def test_facebook_loop_same_behaviour(self):
        p, took = self._run("hang", 10, WFS[1])
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertLess(took, 35)


@unittest.skipUnless(HAVE, "only the public repo has the scan workflows")
class Wiring(unittest.TestCase):
    def test_limits_and_chain_condition(self):
        for f in WFS:
            w, steps = _wf(f)
            job_limit = w["jobs"][next(iter(w["jobs"]))]["timeout-minutes"]
            loop = next(x for x in steps if x.get("id") == "loop")
            self.assertLess(loop["timeout-minutes"], job_limit, f.name)
            # the loop's END (no batch starts that could run past it) plus ~10 min for the last
            # batch's commit/push and kicks fits in the step limit, so a normal run never hits it
            import re
            end_s = int(re.search(r"END=\$\(\( \$\(date \+%s\) \+ (\d+) \)\)", loop["run"]).group(1))
            self.assertLessEqual(end_s + 600, loop["timeout-minutes"] * 60, f.name)
            # and the step limit leaves room for setup inside the job limit
            self.assertGreaterEqual((job_limit - loop["timeout-minutes"]) * 60, 600, f.name)
            chain = next(x for x in steps if x.get("name", "").startswith("Start the next run"))
            cond = chain["if"]
            self.assertIn("!cancelled()", cond)
            self.assertIn("steps.loop.outcome == 'failure'", cond)
            self.assertIn('-lt 1800', chain["run"])       # a fast failure still never chains
            co = next(x for x in steps if str(x.get("uses", "")).startswith("actions/checkout"))
            self.assertEqual(co.get("with", {}).get("ref"), "${{ github.ref_name }}", f.name)
            for cmd in ("timeout --kill-after=60 2400 python scan.py", "timeout --kill-after=30 600 python scanner/shoot.py",
                        "git rebase --abort", "git pull --rebase -X theirs"):
                self.assertIn(cmd, loop["run"], f.name)


if __name__ == "__main__":
    unittest.main()
