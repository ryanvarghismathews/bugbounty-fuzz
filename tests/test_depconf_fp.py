"""Dependency-confusion false alarms fixed on Dec 14 (Issues #200, #201, #203, #207):
  - a name registered on PyPI with no files (JSON API says 404) was called unclaimed,
  - a name pinned by [tool.uv.sources] to a git repo was called unclaimed,
  - a requirements file pip can't read (so it installs nothing) was still reported."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scanner import depconf, depconfusion, facts
from scanner.common import Finding


def repo(files: dict) -> Path:
    d = Path(tempfile.mkdtemp())
    for rel, text in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return d


def run_check(d: Path, files: list[str], taken: set[str]):
    """depconf.check with a fake registry: names in `taken` exist, everything else is free."""
    seen = []

    def fake_exists(url):
        seen.append(url)
        if "pypi.org/simple/" in url:
            return url.rstrip("/").rsplit("/", 1)[1] in taken
        return None
    with mock.patch.object(depconf, "_exists", side_effect=fake_exists), \
            mock.patch.object(depconf.time, "sleep"):
        out = depconf.check("facebookresearch/x", d, files, files, "c0ffee", {}, [100])
    return out, seen


class RegistryLookup(unittest.TestCase):
    def test_uses_simple_index_with_normalized_name(self):
        with mock.patch.object(depconf, "_exists", return_value=True) as ex:
            self.assertTrue(depconf.pypi_exists("FlashInfer_JIT.Cache"))
        ex.assert_called_once_with("https://pypi.org/simple/flashinfer-jit-cache/")

    def test_404_means_free_and_error_unknown(self):
        with mock.patch.object(depconf, "_exists", return_value=False):
            self.assertIs(depconf.pypi_exists("py-uci"), False)
        with mock.patch.object(depconf, "_exists", return_value=None):
            self.assertIsNone(depconf.pypi_exists("py-uci"))

    def test_never_uses_json_api(self):
        with mock.patch.object(depconf, "_exists", return_value=False) as ex:
            depconf.pypi_exists("detectron2")
        self.assertNotIn("/json", ex.call_args[0][0])

    def test_import_side_recheck_uses_same_lookup(self):
        # facts.registry_lookup is what the import-side judge calls: it must see "claimed"
        with mock.patch.object(depconf, "_exists", side_effect=lambda u: u.endswith("/detectron2/")):
            self.assertTrue(facts.registry_lookup("pypi", "detectron2"))
            self.assertFalse(facts.registry_lookup("pypi", "py-uci"))
        f = Finding(repo="facebookresearch/fairo", rule="dep.confusion", bug_class="Dependency confusion",
                    path="agents/locobot/requirements.txt", line=6, commit="0", severity="high",
                    message="`detectron2` is a dependency", evidence={"registry": "PyPI", "package": "detectron2"})
        c = facts.dep_facts(f, lambda reg, n: True)
        self.assertIn("registered", facts.dep_reject(f, c))


class RequirementsProblem(unittest.TestCase):
    def test_digit360_file_is_unreadable(self):
        lines = ["sounddevice", "pyserial", "matplotlib", "numpy", "cobs", "python-opencv",
                 "pip install --pre betterproto[compiler]"]
        self.assertEqual(depconf.requirements_problem(lines), (7, "pip install"))

    def test_normal_files_are_fine(self):
        good = [
            "# comment", "", "numpy", "numpy>=1.20,<2", "torch==2.1.0+cu118", "Foo_Bar.baz~=1.0",
            "requests[security,socks] >= 2.0", "pywin32; sys_platform == 'win32'",
            "pkg @ https://example.com/pkg.whl", "-e .", "-r other.txt", "-c constraints.txt",
            "--extra-index-url https://download.pytorch.org/whl/cu118", "-f https://x/y.html",
            "git+https://github.com/a/b.git#egg=b", "./local/pkg", "/abs/path/pkg.whl",
            "zipp==3.1.0 \\", "    --hash=sha256:abc", "six --hash=sha256:def",
            "attrs (>=19.1)", "a", "foo==1.0  # pinned", "${PKG_URL}", "foo===1.0",
            "https://files.example.com/x.tar.gz", "file:///tmp/x.whl",
        ]
        self.assertIsNone(depconf.requirements_problem(good))

    def test_other_clear_mistakes(self):
        self.assertEqual(depconf.requirements_problem(["numpy", "conda install pytorch"])[0], 2)
        self.assertEqual(depconf.requirements_problem(["Install these first:", "numpy"])[0], 1)
        self.assertEqual(depconf.requirements_problem(["numpy", "pip3 install -U foo"])[0], 2)

    def test_empty_file(self):
        self.assertIsNone(depconf.requirements_problem([]))


class CheckEndToEnd(unittest.TestCase):
    def test_registered_name_with_no_files_is_not_reported(self):
        d = repo({"agents/locobot/requirements.txt": "torch\ndetectron2\nrospy\n"})
        out, seen = run_check(d, ["agents/locobot/requirements.txt"], taken={"torch", "detectron2"})
        self.assertEqual([f.evidence["package"] for f in out], ["rospy"])
        self.assertTrue(all("/simple/" in u for u in seen))

    def test_broken_requirements_file_reports_nothing(self):
        d = repo({"r/requirements.txt": "cobs\npython-opencv\npip install --pre betterproto[compiler]\n"})
        out, seen = run_check(d, ["r/requirements.txt"], taken={"cobs"})
        self.assertEqual(out, [])
        self.assertEqual(seen, [])          # no registry lookups wasted on it

    def test_uv_sources_git_pin_not_reported(self):
        py = ('[project]\nname = "runbook"\ndependencies = ["batch-invariant-ops", "free-name-xyz", "numpy"]\n'
              '[tool.uv.sources]\nbatch_invariant_ops = { git = "https://github.com/a/b.git", rev = "f22b" }\n')
        d = repo({"tmax/runbook/pyproject.toml": py})
        out, _ = run_check(d, ["tmax/runbook/pyproject.toml"], taken={"numpy"})
        self.assertEqual([f.evidence["package"] for f in out], ["free-name-xyz"])

    def test_uv_sources_index_and_path_pins(self):
        py = ('[project]\nname = "x"\ndependencies = ["flashinfer-jit-cache", "mylib"]\n'
              '[tool.uv.sources]\nflashinfer-jit-cache = { index = "flashinfer-cu130" }\n'
              'mylib = { path = "../mylib" }\n')
        d = repo({"pyproject.toml": py})
        out, _ = run_check(d, ["pyproject.toml"], taken=set())
        self.assertEqual(out, [])

    def test_real_unclaimed_still_reported(self):
        d = repo({"requirements.txt": "prompt-toolkit==3.0.43\npy-uci==0.1\npyarrow==16.1.0\n"})
        out, _ = run_check(d, ["requirements.txt"], taken={"prompt-toolkit", "pyarrow"})
        self.assertEqual([(f.evidence["package"], f.line) for f in out], [("py-uci", 2)])
        self.assertEqual(out[0].rule, "dep.confusion")

    def test_bad_toml_no_crash(self):
        d = repo({"pyproject.toml": "[project\nbroken"})
        out, _ = run_check(d, ["pyproject.toml"], taken=set())
        self.assertEqual(out, [])


class OlderDetector(unittest.TestCase):
    def test_depconfusion_uses_simple_index_and_skips_broken_files(self):
        d = repo({"a/requirements.txt": "torch\ndetectron2\nrospy\n",
                  "b/requirements.txt": "python-opencv\npip install foo\n"})
        urls = []

        def fake(url):
            urls.append(url)
            return url.rstrip("/").rsplit("/", 1)[1] in {"torch", "detectron2"}
        with mock.patch.object(depconfusion, "_exists", side_effect=fake):
            out = depconfusion.check("facebookresearch/x", d, "c0ffee")
        pkgs = sorted(f.evidence["package"] for f in out if f.rule == "depconfusion.pypi")
        self.assertEqual(pkgs, ["rospy"])
        self.assertFalse(any("/json" in u for u in urls if "pypi.org" in u))
        self.assertFalse(any("python-opencv" in u for u in urls))


class CondaFreeze(unittest.TestCase):
    """difFOCI (#206): a conda `pip freeze` with `pkg @ file:///croot/...` lines. pip stops on the first
    missing local path before it looks up any name, so nothing in the file installs."""

    def test_freeze_file_line_is_a_problem(self):
        lines = ["absl-py==2.1.0", "filelock @ file:///croot/filelock_1700591183607/work", "py-uci==0.1"]
        self.assertEqual(depconf.requirements_problem(lines)[0], 2)
        self.assertEqual(depconf.requirements_problem(["gmpy2 @ FILE:///tmp/build/80754af9/gmpy2/work"])[0], 1)

    def test_other_url_forms_still_fine(self):
        for ln in ("pkg @ https://example.com/p.whl", "file:///opt/wheels/x.whl", "-e file:./local",
                   "pkg @ git+https://github.com/a/b.git", "./wheels/x.whl"):
            self.assertIsNone(depconf.requirements_problem(["numpy", ln]), ln)

    def test_freeze_file_reports_nothing_and_skips_lookups(self):
        d = repo({"requirements.txt": "py-uci==0.1\nfilelock @ file:///croot/filelock/work\n"})
        out, seen = run_check(d, ["requirements.txt"], taken=set())
        self.assertEqual(out, [])
        self.assertEqual(seen, [])


class CiInstallsThisFile(unittest.TestCase):
    """fairo (#204): `pip install -r requirements.txt` in a root Dockerfile installs the ROOT file,
    not droidlet/.../remote/requirements.txt. The fact used to match on the file name alone."""
    sub = "droidlet/lowlevel/hello_robot/remote/requirements.txt"

    def check(self, files: dict, manifest: str) -> bool:
        d = repo(files)
        return depconf.ci_installs_manifest(d, list(files), manifest)

    def test_root_dockerfile_does_not_install_sub_file(self):
        f = {"tools/docker/Dockerfile": "RUN pip3 install -r requirements.txt\n"}
        self.assertFalse(self.check(f, self.sub))

    def test_root_dockerfile_installs_root_file(self):
        self.assertTrue(self.check({"Dockerfile": "RUN pip install -r requirements.txt\n"}, "requirements.txt"))

    def test_full_and_dot_slash_paths(self):
        self.assertTrue(self.check({"Dockerfile": f"RUN pip install -r {self.sub}\n"}, self.sub))
        self.assertTrue(self.check({".github/workflows/ci.yml": f"run: pip install -r ./{self.sub} && echo ok\n"}, self.sub))
        self.assertTrue(self.check({"Makefile": f"x:\n\tpip install --requirement={self.sub}\n"}, self.sub))

    def test_script_in_same_folder_bare_name(self):
        f = {"droidlet/lowlevel/hello_robot/remote/setup.sh": "pip install -r requirements.txt\n"}
        self.assertTrue(self.check(f, self.sub))

    def test_script_in_other_folder_bare_name(self):
        f = {"agents/setup.sh": "pip install -r requirements.txt\n"}
        self.assertFalse(self.check(f, self.sub))

    def test_other_requirements_name_no_match(self):
        self.assertFalse(self.check({"Dockerfile": "RUN pip install -r requirements-dev.txt\n"}, "requirements.txt"))


if __name__ == "__main__":
    unittest.main()
