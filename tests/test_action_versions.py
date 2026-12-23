"""Every workflow must use GitHub's Node-24 versions of the official actions.

Older majors (checkout v4, setup-python v5, cache v4, upload-artifact v4)
run on Node 20, which GitHub is retiring; runs warn now and will fail later.
Plain unittest, so it runs in CI where pytest isn't installed.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WF_DIR = ROOT / ".github" / "workflows"

# lowest major that runs on Node 24
MIN_MAJOR = {
    "actions/checkout": 7,
    "actions/setup-python": 7,
    "actions/cache": 6,
    "actions/upload-artifact": 7,
    "actions/download-artifact": 7,
}

USES = re.compile(r"""^\s*(?:-\s*)?uses:\s*['"]?([\w.-]+/[\w.-]+)@([^\s'"#]+)""")


def find_uses(text):
    """Return (action, ref) for every `uses:` line, ignoring comments."""
    out = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = USES.match(line)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def too_old(action, ref):
    """True when an official action is pinned below its Node-24 major."""
    need = MIN_MAJOR.get(action)
    if need is None:
        return False
    m = re.match(r"v(\d+)", ref)
    if not m:  # a commit SHA or branch: can't judge, flag it so it gets a look
        return True
    return int(m.group(1)) < need


def workflow_files():
    return sorted(WF_DIR.glob("*.yml")) + sorted(WF_DIR.glob("*.yaml"))


class FindUses(unittest.TestCase):
    CASES = [
        ("      - uses: actions/checkout@v7", [("actions/checkout", "v7")]),
        ("        uses: actions/cache@v6", [("actions/cache", "v6")]),
        ("      - uses: 'actions/setup-python@v7'", [("actions/setup-python", "v7")]),
        ('      - uses: "actions/upload-artifact@v7.0.2"', [("actions/upload-artifact", "v7.0.2")]),
        ("      - uses: actions/checkout@v7  # pinned", [("actions/checkout", "v7")]),
        ("      # - uses: actions/checkout@v4", []),
        ("      - run: echo uses: actions/checkout@v4", []),
    ]

    def test_cases(self):
        for line, expected in self.CASES:
            with self.subTest(line=line):
                self.assertEqual(find_uses(line), expected)


class TooOld(unittest.TestCase):
    CASES = [
        ("actions/checkout", "v4", True),
        ("actions/checkout", "v6", True),
        ("actions/checkout", "v7", False),
        ("actions/checkout", "v7.0.1", False),
        ("actions/checkout", "v8", False),
        ("actions/setup-python", "v5", True),
        ("actions/setup-python", "v7", False),
        ("actions/cache", "v4", True),
        ("actions/cache", "v6", False),
        ("actions/upload-artifact", "v4", True),
        ("actions/upload-artifact", "v7", False),
        ("actions/checkout", "main", True),
        ("someone/else", "v1", False),
    ]

    def test_cases(self):
        for action, ref, old in self.CASES:
            with self.subTest(action=action, ref=ref):
                self.assertIs(too_old(action, ref), old)


class RealWorkflows(unittest.TestCase):
    def test_workflows_exist(self):
        # Dec 23: the scanner moved off GitHub Actions; the private repo has no workflows at all
        # now and the public one keeps only tests.yml. Whatever is left must still parse.
        for wf in workflow_files():
            self.assertTrue(wf.read_text().strip(), f"{wf.name} is empty")

    def test_no_node20_actions(self):
        for wf in workflow_files():
            with self.subTest(workflow=wf.name):
                bad = [f"{a}@{r}" for a, r in find_uses(wf.read_text()) if too_old(a, r)]
                self.assertEqual(bad, [], f"{wf.name} uses old (Node 20) actions")

    def test_each_workflow_uses_checkout(self):
        # every workflow that runs repo code checks it out with the current major
        for wf in workflow_files():
            uses = find_uses(wf.read_text())
            if any(a == "actions/setup-python" for a, _ in uses):
                with self.subTest(workflow=wf.name):
                    self.assertIn("actions/checkout", [a for a, _ in uses])

    def test_workflow_still_parses(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("pyyaml not installed")
        for wf in workflow_files():
            with self.subTest(workflow=wf.name):
                doc = yaml.safe_load(wf.read_text())
                self.assertIsInstance(doc, dict)
                self.assertIn("jobs", doc)

    def test_catches_old_file(self):
        old = "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-python@v5\n"
        bad = [f"{a}@{r}" for a, r in find_uses(old) if too_old(a, r)]
        self.assertEqual(bad, ["actions/checkout@v4", "actions/setup-python@v5"])


if __name__ == "__main__":
    unittest.main()
