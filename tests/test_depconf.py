"""Dependency facts gathered at scan time (depconf.ci_installs_manifest, local workspace names)."""
import tempfile
import unittest
from pathlib import Path

from scanner import depconf, depconfusion


def repo(files: dict) -> Path:
    d = Path(tempfile.mkdtemp())
    for rel, text in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return d


class Manifest(unittest.TestCase):
    def test_requirements_installed_by_workflow(self):
        d = repo({".github/workflows/ci.yml": "steps:\n - run: pip install -r serving/requirements.txt\n",
                  "serving/requirements.txt": "x\n"})
        files = [".github/workflows/ci.yml", "serving/requirements.txt"]
        self.assertTrue(depconf.ci_installs_manifest(d, files, "serving/requirements.txt"))
        self.assertFalse(depconf.ci_installs_manifest(d, files, "other/requirements-dev.txt"))

    def test_requirements_flag_forms(self):
        d = repo({"Makefile": "install:\n\tpip install --requirement=requirements.txt\n"})
        self.assertTrue(depconf.ci_installs_manifest(d, ["Makefile"], "requirements.txt"))

    def test_package_json_dir_must_match(self):
        d = repo({"Dockerfile": "RUN cd web && npm ci\n"})
        self.assertTrue(depconf.ci_installs_manifest(d, ["Dockerfile"], "web/package.json"))
        self.assertFalse(depconf.ci_installs_manifest(d, ["Dockerfile"], "docs/package.json"))
        self.assertTrue(depconf.ci_installs_manifest(d, ["Dockerfile"], "package.json"))

    def test_pyproject(self):
        d = repo({"scripts/build.sh": "uv sync\n"})
        self.assertTrue(depconf.ci_installs_manifest(d, ["scripts/build.sh"], "pyproject.toml"))

    def test_non_build_files_ignored(self):
        d = repo({"README.md": "pip install -r requirements.txt\n"})
        self.assertFalse(depconf.ci_installs_manifest(d, ["README.md"], "requirements.txt"))

    def test_missing_file_no_crash(self):
        d = repo({})
        self.assertFalse(depconf.ci_installs_manifest(d, [".github/workflows/gone.yml"], "requirements.txt"))


class LocalNames(unittest.TestCase):
    def test_workspace_names(self):
        d = repo({"packages/ui/package.json": '{"name": "@acme/ui"}',
                  "py/pyproject.toml": '[project]\nname = "Acme_Core"\n',
                  "legacy/setup.py": "setup(name='acme.legacy')\n",
                  "node_modules/x/package.json": '{"name": "ignored-dep"}',
                  "bad/package.json": "{not json"})
        names = depconfusion._local_names(d)
        self.assertIn("@acme/ui", names)
        self.assertIn("acme-core", names)
        self.assertIn("acme-legacy", names)
        self.assertNotIn("ignored-dep", names)


if __name__ == "__main__":
    unittest.main()
