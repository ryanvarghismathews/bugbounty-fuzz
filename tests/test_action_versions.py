"""Every workflow must use GitHub's Node-24 versions of the official actions.

Older majors (checkout v4, setup-python v5, cache v4, upload-artifact v4)
run on Node 20, which GitHub is retiring; runs warn now and will fail later.
"""
import re
from pathlib import Path

import pytest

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


# ---- unit cases for the parser and the rule ----

@pytest.mark.parametrize("line,expected", [
    ("      - uses: actions/checkout@v7", [("actions/checkout", "v7")]),
    ("        uses: actions/cache@v6", [("actions/cache", "v6")]),
    ("      - uses: 'actions/setup-python@v7'", [("actions/setup-python", "v7")]),
    ('      - uses: "actions/upload-artifact@v7.0.2"', [("actions/upload-artifact", "v7.0.2")]),
    ("      - uses: actions/checkout@v7  # pinned", [("actions/checkout", "v7")]),
    ("      # - uses: actions/checkout@v4", []),
    ("      - run: echo uses: actions/checkout@v4", []),
])
def test_find_uses(line, expected):
    assert find_uses(line) == expected


@pytest.mark.parametrize("action,ref,old", [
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
])
def test_too_old(action, ref, old):
    assert too_old(action, ref) is old


# ---- the real workflows ----

def workflow_files():
    return sorted(WF_DIR.glob("*.yml")) + sorted(WF_DIR.glob("*.yaml"))


def test_workflows_exist():
    assert workflow_files(), "no workflow files found"


@pytest.mark.parametrize("wf", workflow_files(), ids=lambda p: p.name)
def test_no_node20_actions(wf):
    bad = [f"{a}@{r}" for a, r in find_uses(wf.read_text()) if too_old(a, r)]
    assert not bad, f"{wf.name} uses old (Node 20) actions: {bad}"


@pytest.mark.parametrize("wf", workflow_files(), ids=lambda p: p.name)
def test_workflow_still_parses(wf):
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(wf.read_text())
    assert isinstance(doc, dict) and "jobs" in doc
