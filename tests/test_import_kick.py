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
        if "/actions/workflows/import-drops.yml/runs" in self.path:
            if FakeGH.runs_code != 200:
                return self._send(FakeGH.runs_code, {"message": "nope"})
            return self._send(200, {"workflow_runs": FakeGH.runs})
        self._send(404, {})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path.endswith("/actions/workflows/import-drops.yml/dispatches"):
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
        FakeGH.runs, FakeGH.dispatches = [], []
        FakeGH.dispatch_code, FakeGH.runs_code = 204, 200

    def go(self, *args, run_id="999"):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "out"
            out.write_text("")
            env = dict(os.environ, GITHUB_API_URL=f"http://127.0.0.1:{self.srv.server_port}",
                       GITHUB_TOKEN="tok", GITHUB_REPOSITORY="o/priv", GITHUB_RUN_ID=run_id,
                       GITHUB_REF_NAME="main", GITHUB_OUTPUT=str(out))
            env.pop("GH_TOKEN", None)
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

    def test_bad_args_never_fail(self):
        for args in ((), ("gate",), ("gate", "x"), ("nope", "4")):
            p, out = self.go(*args)
            self.assertEqual(p.returncode, 0, args)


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
        self.assertEqual(w["permissions"].get("actions"), "read")
        co = w["jobs"]["import"]["steps"][0]
        self.assertEqual(co.get("with", {}).get("ref"), "${{ github.ref_name }}")
        # at most 36 slots a day: keeps worst-case minutes well under the free 2000/month
        per_day = sum(24 if c.split()[1] == "*" else 12 for c in crons)
        self.assertLessEqual(per_day, 36)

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
