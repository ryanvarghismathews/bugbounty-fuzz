"""Dec 26: RAM/CPU logging, memory settings, slim downloads, local-only Hold, ZeroMQ pickle check,
the test drill and the before/after test."""
import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import helpers as H
from scanner import checklist, codechecks, common, facts, judgeflow, scoring, tools

ROOT = Path(__file__).resolve().parent.parent
LAPTOP = ROOT / "laptop"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    try:
        spec.loader.exec_module(m)
    finally:
        sys.path.pop(0)
    return m


import scan  # noqa: E402

HAS_LAPTOP = (LAPTOP / "drill.py").exists()      # the laptop folder is only in the public repo
needs_laptop = unittest.skipUnless(HAS_LAPTOP, "laptop/ is only in the public repo")
if HAS_LAPTOP:
    wslconfig = load("wslconfig", LAPTOP / "wslconfig.py")
    usage = load("usage", LAPTOP / "usage.py")
    drill = load("drill", LAPTOP / "drill.py")
    bench = load("benchmark", LAPTOP / "benchmark.py")


class MeasuredRun(unittest.TestCase):
    def setUp(self):
        common.PEAKS.clear()

    def test_output_exit_code_and_peak(self):
        r = common.run([sys.executable, "-c", "import sys;x=bytearray(60*2**20);print('out');"
                        "print('err',file=sys.stderr);sys.exit(3)"], peak="t")
        self.assertEqual((r.returncode, r.stdout.strip(), r.stderr.strip()), (3, "out", "err"))
        self.assertGreaterEqual(common.PEAKS["t"]["mb"], 60)
        self.assertEqual(common.PEAKS["t"]["calls"], 1)

    def test_cpu_is_counted(self):
        common.run([sys.executable, "-c", "s=0\nfor i in range(4_000_000): s+=i"], peak="cpu")
        self.assertGreater(common.PEAKS["cpu"]["cpu_s"], 0.05)
        self.assertGreater(common.PEAKS["cpu"]["cores"], 0.1)

    def test_timeout_gives_124(self):
        r = common.run(["sleep", "5"], timeout=1, peak="slow")
        self.assertEqual(r.returncode, 124)
        self.assertEqual(r.stderr, "timeout")

    def test_missing_program_gives_127(self):
        self.assertEqual(common.run(["no-such-program-xyz"], peak="x").returncode, 127)

    def test_big_output_and_bad_bytes(self):
        r = common.run([sys.executable, "-c", "import sys;sys.stdout.buffer.write(b'a'*3_000_000+b'\\xff\\n')"],
                       peak="big")
        self.assertEqual(len(r.stdout), 3_000_002)

    def test_tokens_still_kept_from_tools(self):
        with mock.patch.dict(os.environ, {"GH_TOKEN": "secret1", "GROQ_API_KEY2": "secret2"}):
            r = common.run([sys.executable, "-c", "import os;print(os.environ.get('GH_TOKEN'),"
                            "os.environ.get('GROQ_API_KEY2'))"], peak="env")
        self.assertEqual(r.stdout.strip(), "None None")

    def test_same_results_as_plain_run(self):
        cmd = [sys.executable, "-c", "print('same')"]
        a, b = common.run(cmd), common.run(cmd, peak="p")
        self.assertEqual((a.returncode, a.stdout), (b.returncode, b.stdout))

    def test_summary_keeps_highest_peak_and_totals(self):
        common.note_usage("semgrep", 300, 10.0, 20.0)
        common.note_usage("semgrep", 500, 4.0, 4.0)
        r = common.PEAKS["semgrep"]
        self.assertEqual((r["mb"], r["cpu_s"], r["wall_s"], r["cores"], r["calls"]), (500, 14.0, 24.0, 1.0, 2))
        self.assertIn("semgrep 500 MB", common.usage_summary())


class BatchUsage(unittest.TestCase):
    def test_saved_and_max_kept(self):
        common.PEAKS.clear()
        st = {"usage_max": {"semgrep": {"mb": 900, "cores": 1.9}}}
        common.note_usage("semgrep", 400, 1, 1)
        common.note_usage("codeql-create", 1100, 50, 40)
        scan.record_usage(st)
        self.assertEqual(st["usage_last"]["tools"]["codeql-create"]["mb"], 1100)
        self.assertIn("scan.py", st["usage_last"]["tools"])
        self.assertEqual(st["usage_max"]["semgrep"]["mb"], 900)      # old higher peak kept
        self.assertEqual(st["usage_max"]["codeql-create"]["mb"], 1100)
        json.dumps(st)

    @needs_laptop
    def test_usage_command_text(self):
        st = {"usage_last": {"t": "T", "tools": {"semgrep": {"mb": 412, "cpu_s": 80, "wall_s": 60, "cores": 1.3}}},
              "usage_max": {"semgrep": {"mb": 700, "cores": 1.9}}}
        text = "\n".join(usage.describe(st))
        self.assertIn("semgrep: 412 MB RAM, 80 s CPU in 60 s", text)
        self.assertIn("semgrep: 700 MB RAM, up to 1.9 cores", text)
        self.assertIn("no numbers yet", usage.describe({})[0])

    @needs_laptop
    def test_usage_command_reads_both_pipelines(self):
        d = Path(tempfile.mkdtemp())
        (d / "state.json").write_text(json.dumps({"usage_last": {"tools": {"git-clone": {"mb": 30}}}}))
        (d / "state_fb.json").write_text("not json")
        r = subprocess.run([sys.executable, str(LAPTOP / "usage.py"), str(d)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("git-clone: 30 MB", r.stdout)
        self.assertIn("research pipeline:\n  no numbers yet", r.stdout)


class ToolsTagged(unittest.TestCase):
    def test_every_heavy_tool_is_measured(self):
        src = (ROOT / "scanner" / "tools.py").read_text()
        for t in ("semgrep", "codeql-create", "codeql-analyze", "osv-scanner", "zizmor", "trufflehog",
                  "trufflehog-history", "gitleaks"):
            self.assertIn(f'peak="{t}"', src)
        self.assertIn('peak="git-clone"', (ROOT / "scan.py").read_text())

    def test_semgrep_memory_cap_and_jobs_from_env(self):
        d = Path(tempfile.mkdtemp())
        (d / "a.py").write_text("x = 1\n")
        seen = []

        def fake(cmd, **kw):
            seen.append(cmd)
            return mock.Mock(returncode=1, stderr="", stdout="")
        with mock.patch.object(tools, "have", return_value=True), mock.patch.object(tools, "run", side_effect=fake), \
                mock.patch.dict(os.environ, {"SEMGREP_MAX_MEMORY_MB": "1000", "SEMGREP_JOBS": "1"}):
            tools.run_semgrep("o/r", d, "c", None)
        self.assertTrue(seen)
        self.assertIn("--max-memory", seen[0])
        self.assertEqual(seen[0][seen[0].index("--max-memory") + 1], "1000")
        self.assertEqual(seen[0][seen[0].index("--jobs") + 1], "1")

    def test_semgrep_unchanged_without_env(self):
        d = Path(tempfile.mkdtemp())
        (d / "a.py").write_text("x = 1\n")
        seen = []
        env = {k: v for k, v in os.environ.items() if k not in ("SEMGREP_MAX_MEMORY_MB", "SEMGREP_JOBS")}
        with mock.patch.object(tools, "have", return_value=True), \
                mock.patch.object(tools, "run", side_effect=lambda c, **k: seen.append(c) or mock.Mock(
                    returncode=1, stderr="", stdout="")), mock.patch.dict(os.environ, env, clear=True):
            tools.run_semgrep("o/r", d, "c", None)
        self.assertNotIn("--max-memory", seen[0])
        self.assertNotIn("--jobs", seen[0])


class CodeqlOneWalk(unittest.TestCase):
    def repo(self, files):
        d = Path(tempfile.mkdtemp())
        for k, v in files.items():
            (d / k).parent.mkdir(parents=True, exist_ok=True)
            (d / k).write_text(v)
        return d

    def calls(self, d, env):
        seen = []
        with mock.patch.dict(os.environ, dict(env, CODEQL_ENABLED="1")), \
                mock.patch.object(tools, "have", return_value=True), \
                mock.patch.object(tools, "run", side_effect=lambda c, **k: seen.append(c) or mock.Mock(
                    returncode=1, stderr="", stdout="")):
            tools.run_codeql("o/r", d, "c")
        return [c[c.index("database") + 2] for c in seen if "create" in c]

    def test_languages_found(self):
        d = self.repo({"a/b.py": "x=1", "web/x.tsx": "x", "README.md": "", ".git/hooks/h.rb": "x"})
        langs = {c.split("/")[-1] for c in self.calls(d, {})}
        self.assertEqual(len(self.calls(d, {})), 2)          # python + javascript; .git is not counted

    def test_no_source_no_run(self):
        self.assertEqual(self.calls(self.repo({"a.txt": "x"}), {}), [])

    def test_size_limit_per_language(self):
        d = self.repo({"a.py": "x = 1\n" * 4000, "b.js": "x"})
        made = self.calls(d, {"CODEQL_MAX_SOURCE_MB": "0.01"})
        self.assertEqual(len(made), 1)                        # python too big, javascript runs

    def test_symlink_not_counted(self):
        d = self.repo({"real.txt": "x"})
        os.symlink("/etc/hostname", d / "link.py")
        self.assertEqual(self.calls(d, {}), [])


@needs_laptop
class WslConfig(unittest.TestCase):
    def test_empty_file(self):
        t = wslconfig.rewrite("")
        self.assertIn("[wsl2]\r\n" + wslconfig.MARK + "\r\nmemory=2GB\r\nprocessors=2", t)
        self.assertIn("[experimental]\r\n" + wslconfig.MARK + "\r\nautoMemoryReclaim=dropcache", t)

    def test_keeps_other_lines_and_replaces_ours(self):
        old = "[wsl2]\nmemory=8GB\nswap=0\nguiApplications=false\n[experimental]\nsparseVhd=true\n" \
              "autoMemoryReclaim=gradual\n[user]\ndefault=me\n"
        t = wslconfig.rewrite(old)
        for keep in ("swap=0", "guiApplications=false", "sparseVhd=true", "[user]", "default=me"):
            self.assertIn(keep, t)
        self.assertNotIn("memory=8GB", t)
        self.assertNotIn("gradual", t)
        self.assertEqual(t.count("autoMemoryReclaim"), 1)
        self.assertEqual(t.count("[wsl2]"), 1)

    def test_running_twice_changes_nothing(self):
        once = wslconfig.rewrite("[wsl2]\nswap=0\n")
        self.assertEqual(wslconfig.rewrite(once), once)

    def test_old_scanner_block_upgraded(self):
        old = "[wsl2]\r\n# BugBountyScanner: limits for the scanner\r\nmemory=2GB\r\nprocessors=2\r\n"
        t = wslconfig.rewrite(old)
        self.assertEqual(t.count("memory=2GB"), 1)
        self.assertIn("autoMemoryReclaim=dropcache", t)

    def test_command_writes_file(self):
        p = Path(tempfile.mkdtemp()) / ".wslconfig"
        r = subprocess.run([sys.executable, str(LAPTOP / "wslconfig.py"), str(p)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("autoMemoryReclaim=dropcache", p.read_text())


class ListenScope(unittest.TestCase):
    CASES = [('s.bind("tcp://127.0.0.1:0")', "loopback"), ('s.bind("tcp://0.0.0.0:5")', "any"),
             ('s.bind("tcp://*:5")', "any"), ('s.bind("ipc:///tmp/x")', "loopback"),
             ('s.bind("inproc://x")', "loopback"), ('k.bind(("", 80))', "any"),
             ('k.bind(("localhost", 80))', "loopback"), ('app.run(host="0.0.0.0")', "any"),
             ('uvicorn.run(a, host="127.0.0.1")', "loopback"), ("x = 1", "unknown"),
             ('s.bind(f"tcp://{h}:1")', "any"),
             ('a.bind("tcp://127.0.0.1:1")\nb.bind("tcp://0.0.0.0:2")', "any")]

    def test_cases(self):
        for code, want in self.CASES:
            self.assertEqual(facts.listen_scope(code), want, code)


SOCK_LOCAL = 'import zmq\ns = zmq.Context().socket(zmq.REP)\ns.bind("tcp://127.0.0.1:5571")\nobj = s.recv_pyobj()\n'
SOCK_ANY = SOCK_LOCAL.replace("127.0.0.1", "0.0.0.0")


class Judge:
    enabled = True
    max_bytes = 20000

    def __init__(self, verdict):
        self.v = verdict

    def judge(self, f, code, facts=None, priority="high"):
        return {"verdict": self.v, "confidence": 0.95, "outsider_triggerable": self.v == "yes",
                "reason": "only reachable from the same host" if self.v == "no" else "ok"}


class LocalOnlyHold(unittest.TestCase):
    def flow(self, code, verdict):
        f = H.F(rule="py.unsafe-deserialization", path="srv/cache.py", repo="facebook/demo", line=4,
                severity="critical", score=80, snippet=code)
        watch, meta = [], {}
        out = judgeflow.run([f], watch, set(), Judge(verdict), {(f.repo, f.path): code},
                            {"judge": {}, "value": {}, "knownbug": {"enabled": False}}, meta, offline=True, lookup=None)
        return f, out, watch, meta

    def test_local_only_no_is_held(self):
        f, out, watch, meta = self.flow(SOCK_LOCAL, "no")
        self.assertEqual(out, [f])
        self.assertEqual(f.evidence["hold"], "local-only")
        self.assertEqual(meta["judge_stage"]["held_local"], 1)
        ans = checklist.answer(f)
        self.assertEqual(ans["result"], "maybe")              # waits for the owner, not closed
        self.assertIn("this computer only", ans["q1"]["why"])

    def test_network_no_still_dropped(self):
        f, out, watch, _ = self.flow(SOCK_ANY, "no")
        self.assertEqual(out, [])
        self.assertIn(f, watch)
        self.assertNotIn("hold", f.evidence)

    def test_local_only_yes_is_a_normal_lead(self):
        f, out, _, _ = self.flow(SOCK_LOCAL, "yes")
        self.assertEqual(out, [f])
        self.assertNotIn("hold", f.evidence)

    def test_other_kinds_never_held(self):
        f = H.F(rule="py.ssrf", path="srv/api.py", repo="facebook/demo", score=80)
        out = judgeflow.run([f], [], set(), Judge("no"), {(f.repo, f.path): SOCK_LOCAL + "requests.get(u)\n"},
                            {"judge": {}, "value": {}, "knownbug": {"enabled": False}}, {}, offline=True, lookup=None)
        self.assertEqual(out, [])

    def test_local_file_pickle_still_rejected_by_facts(self):
        code = 'import pickle\nwith open("m.pkl","rb") as fh:\n    m = pickle.load(fh)\n'
        f, out, watch, meta = self.flow(code, "no")
        self.assertEqual(out, [])
        self.assertEqual(meta["judge_stage"]["facts_rejected"], 1)


class ZmqPickleCheck(unittest.TestCase):
    def findings(self, code):
        d = Path(tempfile.mkdtemp())
        (d / "server").mkdir()
        (d / "server" / "w.py").write_text(code)
        return [f for f in codechecks.python_checks("facebook/demo", d, ["server/w.py"], "c")
                if f.rule == "py.unsafe-deserialization"]

    def test_recv_pyobj_is_critical(self):
        fs = self.findings(SOCK_ANY + "def f(self):\n    return self.sock.recv_pyobj()\n")
        self.assertEqual(len(fs), 2)
        self.assertTrue(all(f.severity == "critical" for f in fs))

    def test_pickle_of_socket_bytes_is_critical(self):
        fs = self.findings("import pickle, socket\nc = socket.socket()\nobj = pickle.loads(c.recv(4096))\n")
        self.assertEqual([f.severity for f in fs], ["critical"])

    def test_pickle_of_request_body_is_critical(self):
        fs = self.findings("import pickle\nfrom flask import request\ndef h():\n    return pickle.loads(request.get_data())\n")
        self.assertEqual([f.severity for f in fs], ["critical"])

    def test_plain_pickle_stays_high(self):
        fs = self.findings("import pickle\ndef f(fh):\n    return pickle.load(fh)\n")
        self.assertEqual([f.severity for f in fs], ["high"])

    def test_scores_reach_the_judge(self):
        f = self.findings(SOCK_ANY)[0]
        self.assertGreaterEqual(scoring.rule_score(f, {}, {}, {}, 0.5), 70)
        plain = self.findings("import pickle\ndef f(fh):\n    return pickle.load(fh)\n")[0]
        self.assertLess(scoring.rule_score(plain, {}, {}, {}, 0.5), 70)    # unchanged for plain pickle

    def test_network_read_detector(self):
        for code, want in [("pickle.loads(s.recv(9))", True), ("pickle.loads(c.recv_bytes())", True),
                           ("pickle.loads(request.data)", True), ("pickle.loads(request.args['x'])", True),
                           ("pickle.loads(open('f','rb').read())", False), ("pickle.load(fh)", False),
                           ("pickle.loads(data)", False), ("pickle.loads()", False)]:
            self.assertEqual(codechecks._reads_network(ast.parse(code).body[0].value), want, code)


class Clone(unittest.TestCase):
    def setUp(self):
        self.dest = Path(tempfile.mkdtemp()) / "x"

    def env(self, **kw):
        base = {"MAX_REPO_MB": "", "CLONE_SLIM_RETRY": "", "CLONE_TIMEOUT_S": ""}
        base.update(kw)
        return mock.patch.dict(os.environ, base)

    def test_reason_saved_when_slim_off(self):
        with self.env(), mock.patch.object(scan, "run", return_value=mock.Mock(returncode=124, stderr="timeout")):
            self.assertFalse(scan.clone_repo("facebook/demo", self.dest))
        self.assertEqual(scan.LAST_CLONE_ERR, "download took over 400 s")

    def test_error_text_saved(self):
        with self.env(), mock.patch.object(scan, "run",
                                           return_value=mock.Mock(returncode=128, stderr="fatal: repository not found")):
            scan.clone_repo("facebook/demo", self.dest)
        self.assertIn("repository not found", scan.LAST_CLONE_ERR)

    def test_timeout_setting_used(self):
        seen = []
        with self.env(CLONE_TIMEOUT_S="900"), mock.patch.object(
                scan, "run", side_effect=lambda c, **k: seen.append(k) or mock.Mock(returncode=0, stderr="")):
            self.assertTrue(scan.clone_repo("facebook/demo", self.dest))
        self.assertEqual(seen[0]["timeout"], 900)
        self.assertEqual(scan.LAST_CLONE_ERR, "")

    def test_slow_download_retried_slim(self):
        with self.env(CLONE_SLIM_RETRY="1"), \
                mock.patch.object(scan, "run", return_value=mock.Mock(returncode=124, stderr="timeout")), \
                mock.patch.object(scan, "clone_slim", return_value=(True, 3)) as slim:
            self.assertTrue(scan.clone_repo("facebook/demo", self.dest))
            slim.assert_called_once()

    def test_huge_repo_goes_straight_to_slim(self):
        with self.env(CLONE_SLIM_RETRY="1", MAX_REPO_MB="100"), \
                mock.patch.object(scan, "_repo_size_mb", return_value=5000.0), \
                mock.patch.object(scan, "run") as r, \
                mock.patch.object(scan, "clone_slim", return_value=(True, 40)) as slim:
            self.assertTrue(scan.clone_repo("facebook/huge", self.dest))
            r.assert_not_called()
            slim.assert_called_once()

    def test_slim_still_too_big_fails_with_reason(self):
        def fake_slim(full, dest, timeout):
            dest.mkdir(parents=True)
            (dest / "a.bin").write_bytes(b"0" * (2 * 2**20))
            return True, 0
        with self.env(CLONE_SLIM_RETRY="1", MAX_REPO_MB="1"), \
                mock.patch.object(scan, "_repo_size_mb", return_value=None), \
                mock.patch.object(scan, "run", return_value=mock.Mock(returncode=124, stderr="")), \
                mock.patch.object(scan, "clone_slim", side_effect=fake_slim):
            self.assertFalse(scan.clone_repo("facebook/demo", self.dest))
        self.assertFalse(self.dest.exists())
        self.assertIn("still over the size limit", scan.LAST_CLONE_ERR)

    def test_slim_failure_cleans_up(self):
        with self.env(CLONE_SLIM_RETRY="1"), \
                mock.patch.object(scan, "run", return_value=mock.Mock(returncode=124, stderr="")), \
                mock.patch.object(scan, "clone_slim", return_value=(False, 0)):
            self.assertFalse(scan.clone_repo("facebook/demo", self.dest))
        self.assertFalse(self.dest.exists())

    def test_low_disk_reason(self):
        with self.env(), mock.patch.object(scan, "_disk_ok", return_value=False):
            self.assertFalse(scan.clone_repo("facebook/demo", self.dest))
        self.assertEqual(scan.LAST_CLONE_ERR, "not enough free disk space")

    def test_reason_goes_into_scan_errors(self):
        src = (ROOT / "scan.py").read_text()
        self.assertEqual(src.count('log_scan_error(state, full, "clone-failed", LAST_CLONE_ERR)'), 2)


class SparseLeaveOut(unittest.TestCase):
    """The checkout step of clone_slim, on a real git repo: odd file names stay out, the rest is there."""

    def test_patterns_keep_odd_names_out(self):
        d = Path(tempfile.mkdtemp())
        names = ["keep.py", "big*.bin", "#hash.bin", "!bang.bin", "sp ace .bin", "dir/[x].bin", "dir/ok.txt",
                 "back\\slash.bin"]
        for n in names:
            (d / n).parent.mkdir(parents=True, exist_ok=True)
            (d / n).write_text("x")
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(["git", "init", "-q"], cwd=d, check=True)
        subprocess.run(g + ["add", "-A"], cwd=d, check=True)
        subprocess.run(g + ["commit", "-qm", "i"], cwd=d, check=True)
        leave = [n for n in names if n.endswith(".bin")]
        for n in names:
            (d / n).unlink()
        (d / ".git" / "index").unlink()          # like a --no-checkout clone: no index, no files yet
        (d / ".git" / "info").mkdir(exist_ok=True)
        (d / ".git" / "info" / "sparse-checkout").write_text("/*\n" + "".join(scan._sparse_escape(x) + "\n" for x in leave))
        subprocess.run(["git", "config", "core.sparseCheckout", "true"], cwd=d, check=True)
        subprocess.run(["git", "read-tree", "-mu", "HEAD"], cwd=d, check=True)
        for n in names:
            self.assertEqual((d / n).exists(), n not in leave, n)


@unittest.skipUnless(os.environ.get("LIVE_GIT") == "1", "needs github.com (LIVE_GIT=1)")
class SlimLive(unittest.TestCase):
    def test_slim_download_of_public_repo(self):
        dest = Path(tempfile.mkdtemp()) / "x"
        with mock.patch.dict(os.environ, {"SLIM_BLOB_LIMIT": "30k"}):
            ok, n = scan.clone_slim("ryanvarghismathews/bugbounty-fuzz", dest, 300)
        self.assertTrue(ok)
        self.assertGreater(n, 0)
        on_disk = [p for p in dest.rglob("*") if p.is_file() and ".git" not in p.parts]
        self.assertTrue(on_disk)
        self.assertFalse([p for p in on_disk if p.stat().st_size > 30 * 1024])
        self.assertEqual(subprocess.run(["git", "remote"], cwd=dest, capture_output=True, text=True).stdout, "")


@needs_laptop
class DrillGrading(unittest.TestCase):
    KEY = [{"id": "a", "path": "a.py", "expect": "lead"}, {"id": "h", "path": "h.py", "expect": "hold"},
           {"id": "n", "path": "n.py", "expect": "none"}]

    def grade(self, reported=(), watch=()):
        return {r[0]["id"]: (r[1], r[2]) for r in drill.grade(self.KEY, {"reported": list(reported),
                                                                         "watch": list(watch), "suppressed": []})}

    def test_all_right(self):
        g = self.grade([{"path": "a.py", "rule": "r", "severity": "high"},
                        {"path": "h.py", "rule": "r", "severity": "critical", "evidence": {"hold": "local-only"}}])
        self.assertTrue(all(ok for ok, _ in g.values()))

    def test_missed_and_dropped(self):
        g = self.grade(watch=[{"path": "a.py", "rule": "r"}])
        self.assertEqual(g["a"], (False, "spotted (r) but dropped by the checks"))
        self.assertEqual(g["h"], (False, "missed"))

    def test_hold_reported_as_lead_fails(self):
        g = self.grade([{"path": "h.py", "rule": "r", "severity": "critical"}])
        self.assertFalse(g["h"][0])

    def test_false_alarm(self):
        g = self.grade([{"path": "n.py", "rule": "r", "severity": "high"}])
        self.assertEqual(g["n"], (False, "false alarm (r)"))

    def test_low_severity_note_is_not_a_false_alarm(self):
        self.assertTrue(self.grade([{"path": "n.py", "rule": "r", "severity": "low"}])["n"][0])

    def test_answer_key_not_in_the_scanned_copy(self):
        d = Path(tempfile.mkdtemp())
        drill.copy_code(ROOT, d / "c")
        self.assertFalse((d / "c" / "laptop").exists())
        self.assertEqual((d / "c" / "state" / "state.json").read_text(), "{}")
        self.assertFalse(any((d / "c" / "drops").iterdir()))

    def test_target_has_no_hints(self):
        text = "\n".join(p.read_text() for p in (LAPTOP / "drill" / "target").rglob("*") if p.is_file()).lower()
        for word in ("vuln", "bug", "exploit", "planted", "drill", "insecure", "attack"):
            self.assertNotIn(word, text)


@needs_laptop
class DrillWholeRun(unittest.TestCase):
    """The whole drill with the fake judge: every planted bug caught, the local one held, no false alarm."""

    def test_drill_passes(self):
        from tests import fakeserver
        fakeserver.S.__init__()
        srv = fakeserver.serve(0)
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            env = {k: v for k, v in os.environ.items() if not k.startswith(("GROQ", "GITHUB", "GH_"))}
            env.update(GROQ_API_KEY="k1", GROQ_API_KEY2="k2", GITHUB_API_URL=base)
            out = Path(tempfile.mkdtemp()) / "r.txt"
            r = subprocess.run([sys.executable, str(LAPTOP / "drill.py"), "--pub", str(ROOT), "--offline",
                                "--out", str(out), "--ai-url", f"{base}/openai/v1/chat/completions"],
                               env=env, capture_output=True, text=True, timeout=600)
        finally:
            srv.shutdown()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr[-800:])
        self.assertIn("caught 6 of 6 planted bugs, false alarms 0 of 4", r.stdout)
        self.assertIn("held for you", out.read_text())
        self.assertGreater(fakeserver.S.groq_tokens, 0)
        self.assertEqual(fakeserver.S.issues, [])                 # nothing opened


@needs_laptop
class Benchmark(unittest.TestCase):
    def test_parse(self):
        err = ("[scan] [usage] semgrep: peak 412 MB RAM, 80.5 s CPU in 60.0 s (1.34 cores)\n"
               "[scan] [usage] semgrep: peak 300 MB RAM, 1.5 s CPU in 2.0 s (0.75 cores)\n"
               "[scan] [usage] batch: scan.py itself 90 MB RAM, 12 s CPU in 100 s; tools: x\n")
        p = bench.parse(err)
        self.assertEqual(p["semgrep"], [412, 82.0, 62.0])
        self.assertEqual(p["scan.py"], [90, 12.0, 100.0])

    def test_settings_differ_only_in_memory_knobs(self):
        self.assertEqual(set(bench.OLD), set(bench.NEW))
        self.assertTrue(all(v is None for v in bench.OLD.values()))

    def test_runs_on_a_local_repo(self):
        t = Path(tempfile.mkdtemp()) / "t"
        t.mkdir()
        (t / "a.py").write_text("import os\n")
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(["git", "init", "-q"], cwd=t, check=True)
        subprocess.run(g + ["add", "-A"], cwd=t, check=True)
        subprocess.run(g + ["commit", "-qm", "i"], cwd=t, check=True)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GROQ", "GITHUB", "GH_"))}
        env["GITHUB_API_URL"] = "http://127.0.0.1:9"
        r = subprocess.run([sys.executable, str(LAPTOP / "benchmark.py"), "--pub", str(ROOT), "--offline-target",
                            str(t), "--repo", "facebookincubator/x"], env=env, capture_output=True, text=True, timeout=600)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr[-500:])
        self.assertIn("Before/after on facebookincubator/x", r.stdout)
        self.assertIn("scan.py", r.stdout)


@needs_laptop
class LaptopWiring(unittest.TestCase):
    def test_runner_settings(self):
        s = (LAPTOP / "runner.sh").read_text()
        for k in ('MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"', 'SEMGREP_MAX_MEMORY_MB="${SEMGREP_MAX_MEMORY_MB:-1000}"',
                  'CLONE_TIMEOUT_S="${CLONE_TIMEOUT_S:-900}"', 'CLONE_SLIM_RETRY="${CLONE_SLIM_RETRY:-1}"'):
            self.assertIn(k, s)

    def test_setup_uses_wslconfig(self):
        s = (LAPTOP / "bootstrap.sh").read_text()
        self.assertIn('wslconfig.py" "$WC"', s)
        self.assertNotIn("python3 - \"$WC\"", s)

    def test_ctl_commands(self):
        s = (LAPTOP / "ctl.sh").read_text()
        for c in ("wslconfig)", "usage)", "drill)", "benchmark)"):
            self.assertIn(c, s)

    def test_drill_and_benchmark_refuse_while_running(self):
        bb = Path(tempfile.mkdtemp())
        lap = bb / "laptop"
        lap.mkdir()
        for n in ("drill.sh", "benchmark.sh"):
            (lap / n).write_text((LAPTOP / n).read_text())
            (lap / n).chmod(0o755)
            (lap / "ctl.sh").write_text("#!/bin/sh\necho running\n")
            (lap / "ctl.sh").chmod(0o755)
            r = subprocess.run(["bash", str(lap / n)], env=dict(os.environ, BB=str(bb)), capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("Stop it first", r.stdout)

    def test_tray_items(self):
        s = (LAPTOP / "tray.ps1").read_text()
        for t in ('"Show RAM and CPU use"', '"Run test drill (about 10 minutes)"',
                  '"Run before/after test (about 20 minutes)"', 'Start-Visible "drill"', 'Start-Visible "benchmark"',
                  '"$Ctl usage"'):
            self.assertIn(t, s)


if __name__ == "__main__":
    unittest.main()
