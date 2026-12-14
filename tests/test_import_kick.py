"""scanner/import_kick.py: the backup import slot skips when an import just ran, and health
starts a missed import. Unit cases on the decisions, then the real script end to end against a
local fake GitHub (runs list + dispatch endpoint), as the workflows call it."""
import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from scanner import import_kick as K

ROOT = Path(__file__).resolve().parent.parent
NOW = dt.datetime(2026, 12, 13, 22, 0, tzinfo=dt.timezone.utc)


def run(minutes_ago, status="completed", rid=1):
    t = NOW - dt.timedelta(minutes=minutes_ago)
    return {"id": rid, "status": status, "created_at": t.strftime("%Y-%m-%dT%H:%M:%SZ")}


class Gate(unittest.TestCase):
    def test_recent_import_skips(self):
        self.assertFalse(K.gate([run(30)], 45, NOW)[0])

    def test_old_import_runs(self):
        self.assertTrue(K.gate([run(90)], 45, NOW)[0])

    def test_exact_boundary_runs(self):
        self.assertTrue(K.gate([run(45)], 45, NOW)[0])

    def test_busy_import_skips_even_if_old(self):
        self.assertFalse(K.gate([run(300, "in_progress")], 45, NOW)[0])
        self.assertFalse(K.gate([run(300, "queued")], 45, NOW)[0])

    def test_unknown_runs_runs(self):
        self.assertTrue(K.gate(None, 45, NOW)[0])

    def test_no_runs_runs(self):
        self.assertTrue(K.gate([], 45, NOW)[0])

    def test_newest_of_several_decides(self):
        self.assertFalse(K.gate([run(500), run(10, rid=2), run(200, rid=3)], 45, NOW)[0])

    def test_bad_timestamps_ignored(self):
        self.assertTrue(K.gate([{"id": 1, "status": "completed", "created_at": "garbage"}], 45, NOW)[0])


class Kick(unittest.TestCase):
    def test_stale_kicks(self):
        self.assertTrue(K.needs_kick([run(7 * 60)], 4, NOW)[0])

    def test_fresh_no_kick(self):
        self.assertFalse(K.needs_kick([run(60)], 4, NOW)[0])

    def test_never_ran_kicks(self):
        self.assertTrue(K.needs_kick([], 4, NOW)[0])

    def test_unknown_no_kick(self):
        self.assertFalse(K.needs_kick(None, 4, NOW)[0])

    def test_running_no_kick(self):
        self.assertFalse(K.needs_kick([run(600, "queued")], 4, NOW)[0])


class FakeGH:
    gets = []
    runs = []
    dispatches = []
    dispatch_code = 204
    runs_code = 200


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj=None):
        raw = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        FakeGH.gets.append(self.path)
        if "/actions/workflows/import-drops.yml/runs" in self.path or "/actions/workflows/health.yml/runs" in self.path:
            if FakeGH.runs_code != 200:
                return self._send(FakeGH.runs_code, {"message": "nope"})
            return self._send(200, {"workflow_runs": FakeGH.runs})
        self._send(404, {})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path.endswith(("/actions/workflows/import-drops.yml/dispatches", "/actions/workflows/health.yml/dispatches")):
            FakeGH.dispatches.append((self.path, body, self.headers.get("Authorization")))
            return self._send(FakeGH.dispatch_code, None if FakeGH.dispatch_code == 204 else {"message": "x"})
        self._send(404, {})


class Script(unittest.TestCase):
    """The real script, run as the workflows run it."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        FakeGH.runs, FakeGH.dispatches, FakeGH.gets = [], [], []
        FakeGH.dispatch_code, FakeGH.runs_code = 204, 200

    def go(self, *args, run_id="999", **extra):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "out"
            out.write_text("")
            env = dict(os.environ, GITHUB_API_URL=f"http://127.0.0.1:{self.srv.server_port}",
                       GITHUB_TOKEN="tok", GITHUB_REPOSITORY="o/priv", GITHUB_RUN_ID=run_id,
                       GITHUB_REF_NAME="main", GITHUB_OUTPUT=str(out))
            env.pop("GH_TOKEN", None)
            env.pop("IMPORT_REPO", None)
            env.pop("IMPORT_REF", None)
            env.update(extra)
            p = subprocess.run([sys.executable, "scanner/import_kick.py", *args], cwd=ROOT, env=env,
                               capture_output=True, text=True, timeout=60)
            return p, out.read_text()

    def _now_run(self, minutes_ago, status="completed", rid=1):
        t = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=minutes_ago)
        return {"id": rid, "status": status, "created_at": t.strftime("%Y-%m-%dT%H:%M:%SZ")}

    def test_gate_skips_after_recent_import(self):
        FakeGH.runs = [self._now_run(20)]
        p, out = self.go("gate", "45")
        self.assertEqual(p.returncode, 0)
        self.assertIn("run=false", out)

    def test_gate_ignores_its_own_run(self):
        FakeGH.runs = [self._now_run(0, "in_progress", rid=999), self._now_run(180, rid=5)]
        p, out = self.go("gate", "45", run_id="999")
        self.assertIn("run=true", out)

    def test_gate_runs_when_api_fails(self):
        FakeGH.runs_code = 500
        p, out = self.go("gate", "45")
        self.assertEqual(p.returncode, 0)
        self.assertIn("run=true", out)

    def test_kick_dispatches_when_stale(self):
        FakeGH.runs = [self._now_run(7 * 60)]
        p, out = self.go("kick", "4")
        self.assertEqual(p.returncode, 0)
        self.assertIn("kicked=true", out)
        self.assertEqual(len(FakeGH.dispatches), 1)
        path, body, auth = FakeGH.dispatches[0]
        self.assertEqual(path, "/repos/o/priv/actions/workflows/import-drops.yml/dispatches")
        self.assertEqual(body["ref"], "main")
        self.assertEqual(auth, "Bearer tok")

    def test_kick_does_nothing_when_fresh(self):
        FakeGH.runs = [self._now_run(30)]
        p, out = self.go("kick", "4")
        self.assertIn("kicked=false", out)
        self.assertEqual(FakeGH.dispatches, [])

    def test_kick_refused_stays_green(self):
        FakeGH.runs = [self._now_run(9 * 60)]
        FakeGH.dispatch_code = 403
        p, out = self.go("kick", "4")
        self.assertEqual(p.returncode, 0)
        self.assertIn("kicked=false", out)
        self.assertIn("fallback", p.stdout + p.stderr)

    def test_kick_no_dispatch_when_api_fails(self):
        FakeGH.runs_code = 500
        p, out = self.go("kick", "4")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(FakeGH.dispatches, [])

    # --- health check started the same way (GitHub skipped all its scheduled runs on Dec 13-14) ---
    def test_health_kick_dispatches_when_stale(self):
        FakeGH.runs = [self._now_run(13 * 60)]
        p, out = self.go("kick", "12", "health.yml")
        self.assertEqual(p.returncode, 0)
        self.assertIn("kicked=true", out)
        self.assertEqual([d[0] for d in FakeGH.dispatches], ["/repos/o/priv/actions/workflows/health.yml/dispatches"])
        self.assertTrue(all("/health.yml/runs" in g for g in FakeGH.gets))
        self.assertIn("health kick:", p.stdout + p.stderr)

    def test_health_kick_fresh_or_running_does_nothing(self):
        for runs in ([self._now_run(5 * 60)], [self._now_run(20 * 60, "in_progress")]):
            FakeGH.runs, FakeGH.dispatches = runs, []
            p, out = self.go("kick", "12", "health.yml")
            self.assertIn("kicked=false", out)
            self.assertEqual(FakeGH.dispatches, [])

    def test_health_kick_never_ran(self):
        p, out = self.go("kick", "12", "health.yml")
        self.assertIn("kicked=true", out)
        self.assertIn("no health has ever run", p.stdout + p.stderr)

    def test_health_kick_cross_repo_from_public(self):
        FakeGH.runs = [self._now_run(24 * 60)]
        p, out = self.go("kick", "12", "health.yml", GITHUB_REPOSITORY="o/pub", IMPORT_REPO="o/priv")
        self.assertIn("kicked=true", out)
        path, body, auth = FakeGH.dispatches[0]
        self.assertEqual(path, "/repos/o/priv/actions/workflows/health.yml/dispatches")
        self.assertEqual(body["ref"], "main")

    def test_health_kick_without_token_is_quiet(self):
        p, out = self.go("kick", "12", "health.yml", GITHUB_REPOSITORY="o/pub", IMPORT_REPO="o/priv", GITHUB_TOKEN="")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(FakeGH.gets, [])
        self.assertEqual(FakeGH.dispatches, [])

    def test_only_listed_workflows_can_be_started(self):
        for wf in ("code-scan.yml", "../import-drops.yml", "poc-pwn.yml", "health.yml/../x"):
            FakeGH.runs = [self._now_run(99 * 60)]
            p, out = self.go("kick", "1", wf)
            self.assertEqual(p.returncode, 0, wf)
            self.assertIn("kicked=false", out)
        self.assertEqual(FakeGH.dispatches, [])
        self.assertEqual(FakeGH.gets, [])

    def test_gate_ignores_extra_arg(self):
        FakeGH.runs = [self._now_run(20)]
        p, out = self.go("gate", "45", "health.yml")
        self.assertIn("run=false", out)
        self.assertTrue(all("/import-drops.yml/runs" in g for g in FakeGH.gets))

    def test_bad_args_never_fail(self):
        for args in ((), ("gate",), ("gate", "x"), ("nope", "4")):
            p, out = self.go(*args)
            self.assertEqual(p.returncode, 0, args)


    # --- the manual check workflow's shell, run for real against the fake GitHub ---
    def _check(self, secret, hours="0"):
        f = ROOT / ".github/workflows/import-kick-check.yml"
        if not f.exists():
            self.skipTest("not the public repo")
        import yaml
        step = yaml.safe_load(f.read_text())["jobs"]["check"]["steps"][-1]["run"]
        step = step.replace("${{ secrets.IMPORT_KICK_TOKEN }}", secret)
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, GITHUB_API_URL=f"http://127.0.0.1:{self.srv.server_port}",
                       GITHUB_REPOSITORY="o/pub", RUNNER_TEMP=d, HOURS=hours, GITHUB_REF_NAME="main")
            for k in ("GH_TOKEN", "GITHUB_TOKEN", "IMPORT_REPO", "IMPORT_REF", "GITHUB_OUTPUT"):
                env.pop(k, None)
            return subprocess.run(["bash", "-e", "-c", step], cwd=ROOT, env=env, capture_output=True,
                                  text=True, timeout=120)

    def test_check_passes_and_starts_import(self):
        FakeGH.runs = [self._now_run(5)]
        p = self._check("pat")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("token works", p.stdout)
        self.assertEqual(FakeGH.dispatches[0][0], "/repos/ryanvarghismathews/bugbounty/actions/workflows/import-drops.yml/dispatches")
        self.assertEqual(FakeGH.dispatches[0][2], "Bearer pat")
        self.assertNotIn("pat", p.stdout.replace("path", ""))     # token never printed

    def test_check_fails_without_secret(self):
        p = self._check("")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("not set", p.stdout)
        self.assertEqual(FakeGH.dispatches, [])

    def test_check_fails_without_access(self):
        FakeGH.runs_code = 404
        p = self._check("pat")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("can't read", p.stdout)

    def test_check_fails_when_start_refused(self):
        FakeGH.dispatch_code = 403
        p = self._check("pat")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("couldn't start", p.stdout)

    def test_check_with_hours_only_reads(self):
        FakeGH.runs = [self._now_run(5)]
        p = self._check("pat", hours="2")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(FakeGH.dispatches, [])

    def test_check_bad_hours_input_means_now(self):
        p = self._check("pat", hours="1; rm -rf /")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(len(FakeGH.dispatches), 1)

    # --- started from the public scan repo with the optional IMPORT_KICK_TOKEN ---
    def test_cross_repo_kick_targets_private_main(self):
        FakeGH.runs = [self._now_run(3 * 60)]
        p, out = self.go("kick", "2", GITHUB_REPOSITORY="o/pub", GITHUB_REF_NAME="feature",
                         IMPORT_REPO="o/priv", GITHUB_TOKEN="pat")
        self.assertEqual(p.returncode, 0)
        self.assertIn("kicked=true", out)
        path, body, auth = FakeGH.dispatches[0]
        self.assertEqual(path, "/repos/o/priv/actions/workflows/import-drops.yml/dispatches")
        self.assertEqual(body["ref"], "main")          # the private repo's branch, not the scanner's
        self.assertEqual(auth, "Bearer pat")
        self.assertIn("access=ok", out)

    def test_cross_repo_ref_override(self):
        FakeGH.runs = [self._now_run(3 * 60)]
        self.go("kick", "2", GITHUB_REPOSITORY="o/pub", IMPORT_REPO="o/priv", IMPORT_REF="dev")
        self.assertEqual(FakeGH.dispatches[0][1]["ref"], "dev")

    def test_cross_repo_fresh_import_no_kick(self):
        FakeGH.runs = [self._now_run(50)]
        p, out = self.go("kick", "2", GITHUB_REPOSITORY="o/pub", IMPORT_REPO="o/priv")
        self.assertIn("kicked=false", out)
        self.assertEqual(FakeGH.dispatches, [])

    def test_cross_repo_busy_import_no_kick(self):
        FakeGH.runs = [self._now_run(300, "queued")]
        p, out = self.go("kick", "2", GITHUB_REPOSITORY="o/pub", IMPORT_REPO="o/priv")
        self.assertEqual(FakeGH.dispatches, [])

    def test_cross_repo_counts_a_run_with_our_run_id(self):
        # a private run that happens to share our public run id must still count
        FakeGH.runs = [self._now_run(10, rid=999)]
        p, out = self.go("kick", "2", run_id="999", GITHUB_REPOSITORY="o/pub", IMPORT_REPO="o/priv")
        self.assertIn("kicked=false", out)

    def test_no_secret_skips_quietly(self):
        # an unset secret reaches the step as an empty string
        FakeGH.runs = [self._now_run(9 * 60)]
        p, out = self.go("kick", "2", GITHUB_REPOSITORY="o/pub", IMPORT_REPO="o/priv", GITHUB_TOKEN="")
        self.assertEqual(p.returncode, 0)
        self.assertIn("kicked=false", out)
        self.assertIn("no token", p.stdout + p.stderr)
        self.assertEqual(FakeGH.dispatches, [])

    def test_bad_import_repo_skips(self):
        FakeGH.runs = [self._now_run(9 * 60)]
        for bad in ("priv", "a/b/c", "o /priv"):
            p, out = self.go("kick", "2", GITHUB_REPOSITORY="o/pub", IMPORT_REPO=bad)
            self.assertEqual(p.returncode, 0, bad)
            self.assertIn("kicked=false", out, bad)
        self.assertEqual(FakeGH.dispatches, [])

    def test_token_without_access_stays_green(self):
        FakeGH.runs_code = 404           # fine-grained token not granted on the private repo
        p, out = self.go("kick", "2", GITHUB_REPOSITORY="o/pub", IMPORT_REPO="o/priv")
        self.assertEqual(p.returncode, 0)
        self.assertIn("access=no", out)
        self.assertEqual(FakeGH.dispatches, [])

    def test_wrong_scope_dispatch_stays_green(self):
        FakeGH.runs = [self._now_run(9 * 60)]
        FakeGH.dispatch_code = 403       # token can read but not start runs
        p, out = self.go("kick", "2", GITHUB_REPOSITORY="o/pub", IMPORT_REPO="o/priv")
        self.assertEqual(p.returncode, 0)
        self.assertIn("kicked=false", out)

    def test_same_repo_unchanged_with_import_repo_equal(self):
        FakeGH.runs = [self._now_run(9 * 60)]
        p, out = self.go("kick", "4", IMPORT_REPO="o/priv", GITHUB_REF_NAME="main")
        self.assertEqual(FakeGH.dispatches[0][0], "/repos/o/priv/actions/workflows/import-drops.yml/dispatches")


class CheckWorkflow(unittest.TestCase):
    """The manual check runs the real script with the secret and fails loudly when it can't start the import."""

    def test_check_workflow(self):
        f = ROOT / ".github/workflows/import-kick-check.yml"
        if not f.exists():
            self.skipTest("not the public repo")
        import yaml
        w = yaml.safe_load(f.read_text())
        self.assertIn("workflow_dispatch", w[True])
        self.assertNotIn("schedule", w[True])
        self.assertNotIn("push", w[True])
        job = w["jobs"]["check"]
        self.assertLessEqual(job["timeout-minutes"], 5)
        self.assertEqual(w.get("permissions"), {"contents": "read"})
        run = "\n".join(s.get("run", "") for s in job["steps"])
        self.assertIn('GITHUB_TOKEN="${{ secrets.IMPORT_KICK_TOKEN }}"', run)
        self.assertIn("IMPORT_REPO=ryanvarghismathews/bugbounty", run.replace('"', ""))
        self.assertIn("access=ok", run)
        self.assertNotIn("echo $GITHUB_TOKEN", run)
        self.assertNotIn("set -x", run)


class PublicWiring(unittest.TestCase):
    """Each scan loop starts the private import with the optional secret, scoped to that one call."""

    def test_scan_loops_kick_private_import(self):
        wfs = [ROOT / ".github/workflows/code-scan.yml", ROOT / ".github/workflows/code-scan-facebook.yml"]
        if not all(f.exists() for f in wfs):
            self.skipTest("not the public repo")
        import yaml
        for f in wfs:
            w = yaml.safe_load(f.read_text())
            steps = w["jobs"][next(iter(w["jobs"]))]["steps"]
            loop = next(x for x in steps if x.get("id") == "loop")
            run = loop["run"].replace("\\\n", " ")     # join bash line continuations
            lines = [" ".join(l.split()) for l in run.splitlines()
                     if "import_kick.py" in l and not l.strip().startswith("#")]
            self.assertEqual(len(lines), 2, f.name)
            self.assertTrue(lines[0].endswith("import_kick.py kick 2 || true"), f.name)
            self.assertTrue(lines[1].endswith("import_kick.py kick 12 health.yml || true"), f.name)
            # the import kick reports a refused token on the public repo, with this run's own token
            self.assertIn('ALERT_REPO="${GITHUB_REPOSITORY}" ALERT_TOKEN="${{ github.token }}"', lines[0])
            for ln in lines:
                self.assertTrue(ln.startswith('GITHUB_TOKEN="${{ secrets.IMPORT_KICK_TOKEN }}"'), f.name)
                self.assertIn('IMPORT_REPO="ryanvarghismathews/bugbounty"', ln)
                self.assertTrue(ln.endswith("|| true"), f.name)
                self.assertIn("timeout 90", ln)
            # the secret never sits in the step or job env, where scan.py would see it
            self.assertNotIn("IMPORT_KICK_TOKEN", str(loop.get("env", {})))
            self.assertNotIn("IMPORT_KICK_TOKEN", str(w["jobs"][next(iter(w["jobs"]))].get("env", {})))
            self.assertNotIn("IMPORT_KICK_TOKEN", str(w.get("env", {})))


class Workflows(unittest.TestCase):
    """The private workflows wire the script up as intended (only checked where they exist)."""

    def test_import_backup_slot_is_gated(self):
        f = ROOT / ".github/workflows/import-drops.yml"
        if not f.exists() or "import_kick" not in f.read_text():
            self.skipTest("not the private repo")
        import yaml
        w = yaml.safe_load(f.read_text())
        crons = [c["cron"] for c in w[True]["schedule"]]
        self.assertIn("20 * * * *", crons)
        self.assertIn("50 */2 * * *", crons)
        self.assertIn("50 */2 * * *", f.read_text().split("Backup slot")[1].split("Check key")[0])
        self.assertEqual(w["permissions"].get("actions"), "write")   # gate reads, health kick writes
        co = w["jobs"]["import"]["steps"][0]
        self.assertEqual(co.get("with", {}).get("ref"), "${{ github.ref_name }}")
        # at most 36 slots a day: keeps worst-case minutes well under the free 2000/month
        per_day = sum(24 if c.split()[1] == "*" else 12 for c in crons)
        self.assertLessEqual(per_day, 36)

    def test_import_starts_health(self):
        f = ROOT / ".github/workflows/import-drops.yml"
        if not f.exists() or "import_kick" not in f.read_text():
            self.skipTest("not the private repo")
        import yaml
        steps = yaml.safe_load(f.read_text())["jobs"]["import"]["steps"]
        st = next(s for s in steps if "kick 12 health.yml" in s.get("run", ""))
        self.assertIn("|| true", st["run"])
        self.assertEqual(st["env"]["GITHUB_TOKEN"], "${{ github.token }}")
        self.assertIn("stop.outputs.run", st["if"])
        names = [s.get("name", "") for s in steps]
        self.assertLess(names.index(st["name"]), names.index("Commit imported reports + state"))

    def test_health_kicks_import(self):
        f = ROOT / ".github/workflows/health.yml"
        if not f.exists() or "import_kick" not in f.read_text():
            self.skipTest("not the private repo")
        import yaml
        w = yaml.safe_load(f.read_text())
        self.assertEqual(w["permissions"].get("actions"), "write")
        self.assertIn("import_kick.py kick 4", f.read_text())


if __name__ == "__main__":
    unittest.main()
