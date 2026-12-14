"""The text pasted into Meta's form holds no internal judging data (Dec 14: #204's description
showed raw Python dicts for checklist/facts/known_bug)."""
import tempfile
import unittest
from pathlib import Path

from scanner import report
from scanner.common import Finding


def finding(**ev):
    base = {"registry": "PyPI", "package": "rospy", "defined_in_repo": False, "ci_installs_manifest": False,
            "checklist": {"q1": {"answer": "yes"}, "result": "pass"}, "facts": {"checks": {"x": 1}},
            "known_bug": {"checked": True, "matches": []}, "tier": "high", "value": "high",
            "chain_parts": 3, "fix_patch": "diff", "loot": ["a", "b"]}
    base.update(ev)
    return Finding(repo="facebookresearch/fairo", rule="dep.confusion",
                   bug_class="Dependency confusion (PyPI name unclaimed)",
                   path="droidlet/lowlevel/hello_robot/remote/requirements.txt", line=16, commit="0a01a7fa7a7c65b2",
                   severity="high", message="`rospy` is a dependency", snippet="16: rospy", evidence=base)


class CleanDescription(unittest.TestCase):
    def write(self, f):
        d = Path(tempfile.mkdtemp())
        folder = report.write_folder(d, 1, f, "rospy\n")
        return (folder / "description.md").read_text()

    def test_internal_keys_left_out(self):
        desc = self.write(finding())
        for k in ("checklist", "facts", "known_bug", "tier", "value", "chain_parts", "fix_patch"):
            self.assertNotIn(f"**{k}:**", desc, k)
        self.assertNotIn("{'", desc)          # no dict reprs
        self.assertNotIn("['a', 'b']", desc)  # no list reprs
        self.assertIn("- **loot:** a, b", desc)  # a list of plain values is joined

    def test_plain_facts_kept(self):
        desc = self.write(finding())
        self.assertIn("- **package:** rospy", desc)
        self.assertIn("- **registry:** PyPI", desc)
        self.assertIn("- **ci_installs_manifest:** False", desc)

    def test_no_facts_left(self):
        f = finding()
        f.evidence = {"checklist": {"x": 1}}
        self.assertIn("## Technical details\n- (none)", self.write(f))

    def test_other_sections_intact(self):
        desc = self.write(finding())
        for h in ("## Summary", "## Affected component", "## Vulnerable code", "## Root cause", "## Suggested fix"):
            self.assertIn(h, desc)
        self.assertIn("blob/0a01a7fa7a7c65b2/droidlet/lowlevel/hello_robot/remote/requirements.txt#L16", desc)


if __name__ == "__main__":
    unittest.main()
