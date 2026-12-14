"""scanner/scan_kick.py: each scan pipeline restarts the other when its run died. Decision cases,
then the real script against a local fake GitHub, then the workflow wiring."""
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

from scanner import scan_kick as K

ROOT = Path(__file__).resolve().parent.parent
NOW = dt.datetime(2026, 12, 14, 1, 30, tzinfo=dt.timezone.utc)


def run(ended_min_ago, status="completed", conclusion="failure"):
    t = (NOW - dt.timedelta(minutes=ended_min_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"status": status, "conclusion": conclusion, "created_at": "2026-12-13T22:42:57Z", "updated_at": t}


class Decide(unittest.TestCase):
    def test_dead_run_long_ago_restarts(self):
        self.assertTrue(K.decide([run(15)], 10, NOW)[0])

    def test_just_finished_waits_for_its_own_chain(self):
        self.assertFalse(K.decide([run(3, conclusion="success")], 10, NOW)[0])

    def test_running_left_alone(self):
        self.assertFalse(K.decide([run(0, "in_progress", None)], 10, NOW)[0])

    def test_queued_left_alone(self):
        self.assertFalse(K.decide([run(0, "queued", None), run(400)], 10, NOW)[0])

    def test_never_ran_starts(self):
        self.assertTrue(K.decide([], 10, NOW)[0])

    def test_api_unknown_does_nothing(self):
        self.assertFalse(K.decide(None, 10, NOW)[0])

    def test_newest_end_decides(self):
        self.assertFalse(K.decide([run(300), run(2)], 10, NOW)[0])

    def test_missing_updated_at_uses_created_at(self):
        self.assertTrue(K.decide([{"status": "completed", "created_at": "2026-12-13T10:00:00Z"}], 10, NOW)[0])


class G:
    runs, dispatches, runs_code = [], [], 200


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
        if "/actions/workflows/code-scan-facebook.yml/runs" in self.path:
            return self._send(G.runs_code, {"workflow_runs": G.runs} if G.runs_code == 200 else {"message": "x"})
        self._send(404, {})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        G.dispatches.append((self.path, json.loads(self.rfile.read(n) or b"{}"), self.headers.get("Authorization")))
        self._send(204)


class Script(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        G.runs, G.dispatches, G.runs_code = [], [], 200

    def go(self, *args, stop=False):
        with tempfile.TemporaryDirectory() as d:
            if stop:
                Path(d, "STOP").write_text("")
            env = dict(os.environ, GITHUB_API_URL=f"http://127.0.0.1:{self.srv.server_port}",
                       GITHUB_TOKEN="tok", GITHUB_REPOSITORY="o/pub", GITHUB_REF_NAME="main")
            env.pop("GH_TOKEN", None)
            return subprocess.run([sys.executable, str(ROOT / "scanner/scan_kick.py"), *args], cwd=d, env=env,
                                  capture_output=True, text=True, timeout=60)

    def _ended(self, minutes, status="completed"):
        t = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"status": status, "created_at": t, "updated_at": t}

    def test_restarts_dead_pipeline(self):
        G.runs = [self._ended(70)]
        p = self.go("code-scan-facebook.yml", "10")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(len(G.dispatches), 1)
        path, body, auth = G.dispatches[0]
        self.assertEqual(path, "/repos/o/pub/actions/workflows/code-scan-facebook.yml/dispatches")
        self.assertEqual(body["ref"], "main")
        self.assertEqual(auth, "Bearer tok")

    def test_leaves_running_pipeline(self):
        G.runs = [self._ended(0, "in_progress")]
        self.go("code-scan-facebook.yml")
        self.assertEqual(G.dispatches, [])

    def test_stop_file_blocks(self):
        G.runs = [self._ended(70)]
        p = self.go("code-scan-facebook.yml", stop=True)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(G.dispatches, [])

    def test_api_error_does_nothing_and_stays_green(self):
        G.runs_code = 500
        p = self.go("code-scan-facebook.yml")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(G.dispatches, [])

    def test_bad_args_never_fail(self):
        for a in ((), ("../evil.yml",), ("notyaml",), ("code-scan-facebook.yml", "x")):
            G.runs = []
            self.assertEqual(self.go(*a).returncode, 0, a)


class Wiring(unittest.TestCase):
    def test_each_pipeline_kicks_the_other(self):
        pairs = {"code-scan.yml": "code-scan-facebook.yml", "code-scan-facebook.yml": "code-scan.yml"}
        for me, other in pairs.items():
            f = ROOT / ".github/workflows" / me
            if not f.exists():
                self.skipTest("scan workflows live in the public repo")
            txt = f.read_text()
            self.assertIn(f"scan_kick.py {other} 10 || true", txt, me)
            self.assertNotIn(f"scan_kick.py {me}", txt, me)
            import yaml
            w = yaml.safe_load(txt)
            self.assertEqual(w["permissions"].get("actions"), "write")
            loop = next(s for s in w["jobs"][next(iter(w["jobs"]))]["steps"] if s.get("id") == "loop")
            self.assertNotIn("GITHUB_TOKEN", loop.get("env", {}), "token must not reach scan.py's tools")


if __name__ == "__main__":
    unittest.main()
