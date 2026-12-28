"""Dec 26: RAM/CPU logging, memory settings, slim downloads, local-only sockets closed by the code check, dependency-file facts, ZeroMQ pickle check,
the test drill and the before/after test."""
import ast
import importlib.util
import json
import os
import shutil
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


class CodeqlThreads(unittest.TestCase):
    def cmds(self, env):
        d = Path(tempfile.mkdtemp())
        (d / "a.py").write_text("x = 1\n")
        seen = []
        with mock.patch.dict(os.environ, dict(env, CODEQL_ENABLED="1")), \
                mock.patch.object(tools, "have", return_value=True), \
                mock.patch.object(tools, "run", side_effect=lambda c, **k: seen.append(c) or mock.Mock(
                    returncode=1, stderr="", stdout="")):
            (d / "db").mkdir()
            tools.run_codeql("o/r", d, "c")
        return seen

    def test_default_two_threads(self):
        env = {k: v for k, v in os.environ.items() if k != "CODEQL_THREADS"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertIn("--threads=2", self.cmds({})[0])

    def test_one_thread_from_env(self):
        self.assertIn("--threads=1", self.cmds({"CODEQL_THREADS": "1"})[0])

    def test_zero_means_one(self):
        self.assertIn("--threads=1", self.cmds({"CODEQL_THREADS": "0"})[0])


class CodeqlJavaSettings(unittest.TestCase):
    def envs(self, env):
        d = Path(tempfile.mkdtemp())
        (d / "a.py").write_text("x = 1\n")
        seen = []
        with mock.patch.dict(os.environ, dict(env, CODEQL_ENABLED="1")), \
                mock.patch.object(tools, "have", return_value=True), \
                mock.patch.object(tools, "run", side_effect=lambda c, **k: seen.append(k.get("env_add")) or mock.Mock(
                    returncode=1, stderr="", stdout="")):
            tools.run_codeql("o/r", d, "c")
        return seen

    def test_set_and_merged_with_existing(self):
        seen = self.envs({"CODEQL_JAVA_OPTS": "-XX:TieredStopAtLevel=1", "JAVA_TOOL_OPTIONS": "-Dproxy=x"})
        self.assertEqual(seen[0], {"JAVA_TOOL_OPTIONS": "-Dproxy=x -XX:TieredStopAtLevel=1"})

    def test_empty_means_none(self):
        self.assertEqual(self.envs({"CODEQL_JAVA_OPTS": ""})[0], None)

    def test_env_add_reaches_the_program(self):
        r = common.run([sys.executable, "-c", "import os;print(os.environ.get('JAVA_TOOL_OPTIONS'))"],
                       env_add={"JAVA_TOOL_OPTIONS": "-Xfoo"})
        self.assertEqual(r.stdout.strip(), "-Xfoo")
        r = common.run([sys.executable, "-c", "import os;print(os.environ.get('JAVA_TOOL_OPTIONS'))"],
                       env_add={"JAVA_TOOL_OPTIONS": "-Xfoo"}, peak="j")
        self.assertEqual(r.stdout.strip(), "-Xfoo")

    def test_env_add_cannot_bring_tokens_back_by_accident(self):
        with mock.patch.dict(os.environ, {"GH_TOKEN": "s1"}):
            r = common.run([sys.executable, "-c", "import os;print(os.environ.get('GH_TOKEN'))"], env_add={"X": "1"})
        self.assertEqual(r.stdout.strip(), "None")

    def test_laptop_default(self):
        s = (ROOT / "laptop" / "runner.sh").read_text() if (ROOT / "laptop").exists() else ""
        if s:
            self.assertIn('CODEQL_JAVA_OPTS="${CODEQL_JAVA_OPTS--XX:MaxHeapFreeRatio=20 -XX:MinHeapFreeRatio=5 '
                          '-XX:G1PeriodicGCInterval=1000 -XX:TieredStopAtLevel=1}"', s)

    @unittest.skipUnless(shutil.which("codeql"), "needs CodeQL")
    def test_same_results_with_and_without(self):
        t = LAPTOP / "drill" / "target"
        trial = load("codeql_trial", LAPTOP / "codeql_trial.py")
        rows = [trial.trial(tools, common, "o/r", t, v)[2] for _, v in trial.VARIANTS]
        self.assertEqual(len(set(rows)), 1, rows)


class SemgrepPacksByLanguage(unittest.TestCase):
    def repo(self, names):
        d = Path(tempfile.mkdtemp())
        for n in names:
            (d / n).parent.mkdir(parents=True, exist_ok=True)
            (d / n).write_text("x")
        return d

    def packs(self, d, files=None, on="1"):
        with mock.patch.dict(os.environ, {"SEMGREP_PACKS_BY_LANG": on}):
            return tools.packs_for(d, files, tools.SEMGREP_PACKS)

    def test_off_means_every_pack(self):
        self.assertEqual(self.packs(self.repo(["a.py"]), on="0"), tools.SEMGREP_PACKS)

    def test_python_repo(self):
        got = self.packs(self.repo(["src/a.py", "README.md"]))
        self.assertIn("p/python", got)
        for gone in ("p/java", "p/golang", "p/terraform", "p/dockerfile", "p/kubernetes", "p/javascript"):
            self.assertNotIn(gone, got)
        for always in ("p/security-audit", "p/secrets", "p/github-actions", "p/owasp-top-ten", "p/jwt"):
            self.assertIn(always, got)

    def test_each_language_found(self):
        got = self.packs(self.repo(["a.go", "b.java", "infra/main.tf", "k8s/dep.yaml", "docker/Dockerfile.prod",
                                    "web/x.tsx"]))
        for want in ("p/golang", "p/java", "p/terraform", "p/kubernetes", "p/dockerfile", "p/typescript",
                     "p/javascript"):
            self.assertIn(want, got)

    def test_git_folder_ignored(self):
        self.assertNotIn("p/java", self.packs(self.repo([".git/x.java", "a.py"])))

    def test_changed_files_only(self):
        self.assertEqual([p for p in self.packs(Path("/nope"), ["a/b.go"]) if p.startswith("p/go")], ["p/golang"])

    def test_every_language_pack_is_mapped(self):
        always = {"p/security-audit", "p/secrets", "p/github-actions", "p/owasp-top-ten", "p/jwt"}
        # Dec 28: the extra packs (their own semgrep call) are mapped too
        self.assertEqual((set(tools.SEMGREP_PACKS) | set(tools.SEMGREP_EXTRA_PACKS)) - always, set(tools.PACK_FILES))

    def test_extra_packs_only_where_their_files_are(self):
        self.assertEqual(tools._extra_packs_for(Path("/nope"), ["a.php", "b.py"]), ["p/php"])
        self.assertEqual(tools._extra_packs_for(Path("/nope"), ["b.py"]), [])
        self.assertEqual(sorted(tools._extra_packs_for(Path("/nope"), ["x.rs", "y.kt", "z.c"])), ["p/c", "p/kotlin", "p/rust"])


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


class LocalOnlyClosed(unittest.TestCase):
    """Owner's call (Dec 26): a socket only this computer can reach is not worth reporting. The code
    check drops it before the AI judge, so it costs no tokens."""

    def flow(self, code, verdict="yes"):
        f = H.F(rule="py.unsafe-deserialization", path="srv/cache.py", repo="facebook/demo", line=4,
                severity="critical", score=80, snippet=code)
        watch, meta = [], {}
        j = Judge(verdict)
        j.calls = 0
        orig = j.judge

        def counted(*a, **k):
            j.calls += 1
            return orig(*a, **k)
        j.judge = counted
        out = judgeflow.run([f], watch, set(), j, {(f.repo, f.path): code},
                            {"judge": {}, "value": {}, "knownbug": {"enabled": False}}, meta, offline=True, lookup=None)
        return f, out, watch, meta, j.calls

    def test_local_only_dropped_without_ai(self):
        f, out, watch, meta, calls = self.flow(SOCK_LOCAL)
        self.assertEqual(out, [])
        self.assertIn(f, watch)
        self.assertEqual(calls, 0)
        self.assertIn("this computer only", f.evidence["facts"]["reject"])

    def test_network_socket_goes_to_the_judge(self):
        f, out, _, _, calls = self.flow(SOCK_ANY)
        self.assertEqual((out, calls), ([f], 1))

    def test_network_no_from_judge_dropped(self):
        f, out, watch, _, _ = self.flow(SOCK_ANY, "no")
        self.assertEqual(out, [])
        self.assertIn(f, watch)

    def test_no_hold_left_anywhere(self):
        for name in ("judgeflow.py", "checklist.py"):
            self.assertNotIn("local-only", (ROOT / "scanner" / name).read_text())

    def test_unknown_listen_address_still_judged(self):
        code = "import zmq\ns = zmq.Context().socket(zmq.REP)\ns.bind(ADDR)\nobj = s.recv_pyobj()\n"
        f, out, _, _, calls = self.flow(code)
        self.assertEqual(calls, 1)

    def test_local_file_pickle_still_rejected_by_facts(self):
        code = 'import pickle\nwith open("m.pkl","rb") as fh:\n    m = pickle.load(fh)\n'
        f, out, watch, meta, _ = self.flow(code, "no")
        self.assertEqual(out, [])
        self.assertEqual(meta["judge_stage"]["facts_rejected"], 1)


class DepFileFacts(unittest.TestCase):
    """Dec 26: the judge's 5 wrong "yes" answers in the test set were all dependency files that can't
    be the attack: conda syntax, a pasted pip command, a pip freeze with local paths, and a group name."""

    def dep(self, path, pkg, code):
        f = H.F(rule="dep.confusion", path=path, evidence={"registry": "PyPI", "package": pkg})
        return facts.gather(f, code, {}, None)

    def test_conda_syntax(self):
        fx = self.dep("requirements.txt", "pytorch-cuda", "hydra-core\npytorch-cuda=12.1\nfolly==2024.02.12.00\n")
        self.assertIn("pip can't install", fx["reject"])

    def test_pasted_pip_command(self):
        fx = self.dep("req/requirements.txt", "python-opencv", "numpy\npython-opencv\npip install --pre x[y]\n")
        self.assertIn("line 3", fx["reject"])

    def test_freeze_with_local_paths(self):
        fx = self.dep("requirements.txt", "py-uci", "a==1\nfilelock @ file:///croot/filelock/work\npy-uci==0.1\n")
        self.assertIn("pip can't install", fx["reject"])

    def test_group_name_is_not_a_package(self):
        code = '[project]\nname = "x"\ndependencies = ["torch"]\n[project.optional-dependencies]\napi = ["requests"]\n'
        fx = self.dep("pyproject.toml", "api", code)
        self.assertIn("not a dependency in this file", fx["reject"])

    def test_real_dependency_still_judged(self):
        code = '[project]\nname = "x"\ndependencies = ["acme-internal-utils>=1"]\n'
        self.assertEqual(self.dep("pyproject.toml", "acme-internal-utils", code)["reject"], "")
        code = '[project]\nname = "x"\n[project.optional-dependencies]\ndev = ["Acme_Internal.Utils"]\n'
        self.assertEqual(self.dep("pyproject.toml", "acme-internal-utils", code)["reject"], "")

    def test_poetry_and_build_requires(self):
        code = '[tool.poetry.dependencies]\npython = "^3.10"\nacme-x = "1"\n[build-system]\nrequires = ["acme-build"]\n'
        self.assertEqual(self.dep("pyproject.toml", "acme-x", code)["reject"], "")
        self.assertEqual(self.dep("pyproject.toml", "acme-build", code)["reject"], "")

    def test_good_requirements_still_judged(self):
        code = "requests>=2\nacme-internal-utils==1.2 ; python_version > '3.8'\n-r other.txt\n"
        self.assertEqual(self.dep("requirements.txt", "acme-internal-utils", code)["reject"], "")

    def test_copied_third_party_project(self):
        code = ('[project]\nname = "lm_eval"\n[project.urls]\nRepository = "https://github.com/EleutherAI/lm-evaluation-harness"\n'
                '[dependency-groups]\ndev = ["api"]\n')
        fx = self.dep("lm-evaluation-harness/pyproject.toml", "api", code)
        self.assertIn("EleutherAI/lm-evaluation-harness", fx["reject"])

    def test_meta_project_in_subfolder_still_judged(self):
        code = ('[project]\nname = "x"\ndependencies = ["acme-x"]\n[project.urls]\n'
                'Repository = "https://github.com/facebookresearch/x"\n')
        self.assertEqual(self.dep("pkg/pyproject.toml", "acme-x", code)["reject"], "")

    def test_root_pyproject_never_called_copied(self):
        code = ('[project]\nname = "x"\ndependencies = ["acme-x"]\n[project.urls]\n'
                'Repository = "https://github.com/someone/x"\n')
        self.assertEqual(self.dep("pyproject.toml", "acme-x", code)["reject"], "")

    def test_broken_toml_still_judged(self):
        self.assertEqual(self.dep("pyproject.toml", "acme-x", "[project\n")["reject"], "")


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
    KEY = [{"id": "a", "path": "a.py", "expect": "lead"}, {"id": "n", "path": "n.py", "expect": "none"}]

    def grade(self, reported=(), watch=()):
        return {r[0]["id"]: (r[1], r[2]) for r in drill.grade(self.KEY, {"reported": list(reported),
                                                                         "watch": list(watch), "suppressed": []})}

    def test_all_right(self):
        g = self.grade([{"path": "a.py", "rule": "r", "severity": "high"}], [{"path": "n.py", "rule": "r"}])
        self.assertTrue(all(ok for ok, _ in g.values()))

    def test_missed_and_dropped(self):
        self.assertEqual(self.grade(watch=[{"path": "a.py", "rule": "r"}])["a"],
                         (False, "spotted (r) but dropped: held back"))
        self.assertEqual(self.grade()["a"], (False, "missed"))

    def test_false_alarm(self):
        g = self.grade([{"path": "n.py", "rule": "r", "severity": "high"}])
        self.assertEqual(g["n"], (False, "false alarm (r)"))

    def test_low_severity_note_is_not_a_false_alarm(self):
        self.assertTrue(self.grade([{"path": "n.py", "rule": "r", "severity": "low"}])["n"][0])

    def test_drop_reason_shown(self):
        found = {"reported": [], "watch": [{"path": "a.py", "rule": "r", "score": 60,
                                            "score_notes": ["base high 55", "strict mode: held back (no AI yes)"]}],
                 "suppressed": []}
        self.assertIn("score 60, strict mode: held back", drill.why_dropped("a.py", found))
        found = {"reported": [], "watch": [], "suppressed": [{"path": "a.py", "suppressed_by": "fixed-upstream"}]}
        self.assertEqual(drill.why_dropped("a.py", found), "suppressed (fixed-upstream)")

    def test_key_has_no_hold(self):
        key = json.loads((LAPTOP / "drill" / "expected.json").read_text())["items"]
        self.assertEqual({k["expect"] for k in key}, {"lead", "none"})
        self.assertEqual(sum(k["expect"] == "lead" for k in key), 7)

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
    """The whole drill with the fake judge: every planted bug caught, the local-only socket let go, no false alarm."""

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
        self.assertIn("caught 7 of 7 planted bugs, false alarms 0 of 7", r.stdout)
        self.assertIn("ok   local-pickle-socket: let go", out.read_text())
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

    def test_leftover_folder_does_not_stop_it(self):
        # Dec 26 on the laptop: "File exists: .../code-new" ended run 2
        work = Path(tempfile.mkdtemp())
        (work / "code-new").mkdir()
        (work / "bench-x").mkdir()
        t = Path(tempfile.mkdtemp()) / "t"
        t.mkdir()
        (t / "a.py").write_text("x = 1\n")
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(["git", "init", "-q"], cwd=t, check=True)
        subprocess.run(g + ["add", "-A"], cwd=t, check=True)
        subprocess.run(g + ["commit", "-qm", "i"], cwd=t, check=True)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GROQ", "GITHUB", "GH_"))}
        env.update(GITHUB_API_URL="http://127.0.0.1:9", ORGS="facebookresearch", STATE_FILE="state_fb.json")
        r = subprocess.run([sys.executable, str(LAPTOP / "benchmark.py"), "--pub", str(ROOT), "--offline-target",
                            str(t), "--repo", "facebookincubator/x", "--work", str(work)],
                           env=env, capture_output=True, text=True, timeout=600)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr[-500:])
        self.assertIn("whole scan:", r.stdout)
        self.assertEqual(sorted(p.name for p in work.iterdir()), ["bench-x", "code-new"])   # its own folder is gone

    def test_lean_run_only_changes_codeql_threads(self):
        self.assertEqual({k: v for k, v in bench.LEAN.items() if k != "CODEQL_THREADS"}, bench.NEW)
        self.assertEqual(bench.LEAN["CODEQL_THREADS"], "1")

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
        self.assertIn("Run 3: new settings with CodeQL on one thread", r.stdout)
        self.assertIn("whole scan with CodeQL on one thread", r.stdout)


class LocalTargetNotOnGitHub(unittest.TestCase):
    def test_local_target_skips_the_github_recheck(self):
        # Dec 26: the drill's 5 caught bugs were all dropped as "fixed upstream" on the laptop,
        # because GitHub has no copy of a local test repo (404)
        src = (ROOT / "scan.py").read_text()
        self.assertIn("if f.repo in local or still_present(api, f, file_texts):", src)
        self.assertIn('local = {(sp.partition("=")[2] or Path(sp.partition("=")[0]).name) for sp in args.local_target}',
                      src)


@needs_laptop
class DrillOnline(unittest.TestCase):
    """The drill without --offline, as on the laptop: GitHub answers 404 for the test repo."""

    def test_drill_passes_online(self):
        from tests import fakeserver
        fakeserver.S.__init__()
        srv = fakeserver.serve(0)
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            env = {k: v for k, v in os.environ.items() if not k.startswith(("GROQ", "GITHUB", "GH_"))}
            env.update(GROQ_API_KEY="k1", GROQ_API_KEY2="k2", GITHUB_API_URL=base, SCAN_PAT="fake",
                       ORGS="facebookresearch", STATE_FILE="state_fb.json")
            r = subprocess.run([sys.executable, str(LAPTOP / "drill.py"), "--pub", str(ROOT),
                                "--ai-url", f"{base}/openai/v1/chat/completions"],
                               env=env, capture_output=True, text=True, timeout=900)
        finally:
            srv.shutdown()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr[-800:])
        self.assertIn("caught 7 of 7 planted bugs, false alarms 0 of 7", r.stdout)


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

    def test_commands_start_in_the_linux_home(self):
        s = (LAPTOP / "ctl.sh").read_text()
        self.assertIn('cd "$BB" 2>/dev/null || cd "$HOME"', s)
        bb = Path(tempfile.mkdtemp())
        out = subprocess.run(["bash", "-c", f'cd /tmp && BB={bb} bash {LAPTOP / "ctl.sh"} status >/dev/null; '
                              f'BB={bb} bash -c "source <(sed -n 1,14p {LAPTOP / "ctl.sh"}); pwd"'],
                             capture_output=True, text=True)
        self.assertEqual(out.stdout.strip().splitlines()[-1], str(bb))

    def test_tray_items(self):
        s = (LAPTOP / "tray.ps1").read_text()
        for t in ('"Show RAM and CPU use"', '"Run test drill (about 10 minutes)"',
                  '"Run before/after test (about 30 minutes)"', 'Start-Visible "drill"', 'Start-Visible "benchmark"',
                  '"$Ctl usage"', '"Show when it stopped or slept"', '"$Ctl events 30"'):
            self.assertIn(t, s)


if __name__ == "__main__":
    unittest.main()
