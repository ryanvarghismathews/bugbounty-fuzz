"""The public scan loop (code-scan workflows) survives a hung scan or screenshot, a push that
conflicts, and quiet batches, and ends on time without starting any other run. The loop's real shell is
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
                 ("+ 5100", f"+ {end_s}"), ("+ 2700", "+ 4"),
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

    def test_loop_never_starts_another_run(self):
        # GitHub turned Actions off on Dec 15 over nonstop chained runs: a batch must not restart the
        # other pipeline, the private import or the health check
        for mode in ("none", "find"):
            p, _ = self._run(mode, 8)
            self.assertEqual(p.returncode, 0, (mode, p.stderr[-500:]))
            self.assertFalse((self.d / "kick.log").exists(), mode)

    def test_loop_stops_at_its_end_time(self):
        p, took = self._run("none", 6)
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertLess(took, 30)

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
    def test_limits(self):
        import re
        for f in WFS:
            w, steps = _wf(f)
            job_limit = w["jobs"][next(iter(w["jobs"]))]["timeout-minutes"]
            loop = next(x for x in steps if x.get("id") == "loop")
            self.assertLess(loop["timeout-minutes"], job_limit, f.name)
            end_s = int(re.search(r"END=\$\(\( \$\(date \+%s\) \+ (\d+) \)\)", loop["run"]).group(1))
            # no batch starts that could run past END; the last batch's save fits in the step limit
            self.assertLessEqual(end_s + 600, loop["timeout-minutes"] * 60, f.name)
            self.assertGreaterEqual((job_limit - loop["timeout-minutes"]) * 60, 600, f.name)
            self.assertLessEqual(job_limit, 120, f.name)       # a run is short, never hours
            co = next(x for x in steps if str(x.get("uses", "")).startswith("actions/checkout"))
            self.assertEqual(co.get("with", {}).get("ref"), "${{ github.ref_name }}", f.name)
            for cmd in ("timeout --kill-after=60 2400 python scan.py", "timeout --kill-after=30 600 python scanner/shoot.py",
                        "git rebase --abort", "git pull --rebase -X theirs"):
                self.assertIn(cmd, loop["run"], f.name)

    def test_no_chaining_and_few_runs_a_day(self):
        # what the GitHub Support ticket promised: a few scheduled runs a day, nothing starts another run
        hours = {}
        for f in WFS:
            w, steps = _wf(f)
            text = f.read_text()
            for bad in ("dispatches", "scan_kick", "import_kick", "Start the next run", "workflow_run"):
                self.assertNotIn(bad, text, (f.name, bad))
            perms = w.get("permissions") or {}
            self.assertNotIn("actions", perms, f.name)
            on = w.get("on") or w.get(True)
            crons = [c["cron"] for c in on["schedule"]]
            self.assertEqual(len(crons), 1, f.name)
            minute, hour = crons[0].split()[:2]
            self.assertTrue(minute.isdigit() and all(h.isdigit() for h in hour.split(",")), crons[0])
            hours[f.name] = [int(h) * 60 + int(minute) for h in hour.split(",")]
            self.assertLessEqual(len(hours[f.name]), 3, f.name)
        # starts of all scan runs are at least 2h apart, so two pipelines never overlap (runs <= 115 min)
        starts = sorted(m for v in hours.values() for m in v)
        gaps = [(b - a) for a, b in zip(starts, starts[1:])] + [starts[0] + 1440 - starts[-1]]
        self.assertGreaterEqual(min(gaps), 120, starts)


if __name__ == "__main__":
    unittest.main()
