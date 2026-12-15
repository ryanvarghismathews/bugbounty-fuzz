"""SUBMIT_TO_META.md follows Meta's form box by box and ends with one private proof.zip link."""
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from tests import helpers as H
from scanner import checklist, report

FORM = ["## Title", "## Description", "## Impact", "## Mobile app version", "## Setup steps",
        "## Reproduction steps", "## Proof"]


def finding(steps=None, **kw):
    f = H.wf_finding(H.PWN_REQUEST, "npm install", "ci.pwn-request", {"loot": ["secrets: NPM_TOKEN"]},
                     path=".github/workflows/pwn.yml", repo="facebook/r", score=85, **kw)
    f.ai = {"title": "Fork code runs with secrets", "impact": "Secret theft",
            "judge": {"verdict": "yes", "confidence": 0.9, "outsider_triggerable": True, "reason": "x"}}
    if steps is not None:
        f.ai["repro_steps"] = steps
    return f


class Numbered(unittest.TestCase):
    def test_cases(self):
        n = report._numbered
        self.assertEqual(n("a\nb"), "1. a\n2. b")
        self.assertEqual(n("1) a\n2) b"), "1. a\n2. b")
        self.assertEqual(n("- a\n* b\n• c"), "1. a\n2. b\n3. c")
        self.assertEqual(n("1. a\n1. b\n5. c"), "1. a\n2. b\n3. c")       # renumbered in order
        self.assertEqual(n("1. a\n   more on a\n2. b"), "1. a\n   more on a\n2. b")
        self.assertEqual(n("1. run\n```\npip install x\n```\n2. see"),
                         "1. run\n   ```\n   pip install x\n   ```\n2. see")
        self.assertEqual(n(""), "")
        self.assertEqual(n(None), "")
        self.assertEqual(n("\n\n  \n"), "")

    def test_demote(self):
        self.assertEqual(report._demote("## A\ntext ## not\n# B"), "### A\ntext ## not\n## B")
        self.assertEqual(report._demote(""), "")


class Private(unittest.TestCase):
    """A folder under a fake repo root's reports/imported/ (the private repo's copy)."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        p = mock.patch("scanner.common.ROOT", self.root)
        p.start()
        self.addCleanup(p.stop)
        self.day = self.root / "reports" / "imported"
        self.day.mkdir(parents=True)

    def make(self, f=None, repo="me/private"):
        f = f or finding()
        f.evidence["checklist"] = checklist.answer(f)
        with mock.patch.dict("os.environ", {"GITHUB_REPOSITORY": repo}):
            return report.write_folder(self.day, 1, f, H.PWN_REQUEST), f

    def test_form_order_and_proof_last(self):
        folder, _ = self.make()
        text = (folder / "SUBMIT_TO_META.md").read_text()
        pos = [text.index(h) for h in FORM]
        self.assertEqual(pos, sorted(pos))
        self.assertLess(text.index("### Is it worth sending?"), pos[0])     # checklist above the form
        self.assertEqual(text.rstrip().rfind("\n## ") + 1, text.index("## Proof"))
        self.assertNotIn("## 1. Title", text)

    def test_proof_link_and_zip(self):
        folder, _ = self.make()
        text = (folder / "SUBMIT_TO_META.md").read_text()
        url = f"https://github.com/me/private/raw/HEAD/reports/imported/{folder.name}/proof.zip"
        self.assertIn(url, text)
        names = zipfile.ZipFile(folder / "proof.zip").namelist()
        att = sorted(p.name for p in (folder / "attachments").iterdir() if p.name != "finding.json")
        self.assertEqual(names, att)          # every proof file (proof.png too, where Pillow is installed)
        self.assertIn("proof_link.txt", names)
        self.assertNotIn("finding.json", names)
        self.assertNotIn("proof.zip", names)
        proof = text.split("## Proof", 1)[1]
        for nm in names:
            self.assertIn(nm, proof)
        self.assertNotIn("finding.json", proof)
        self.assertIn("1. ", proof)

    def test_zip_is_stable_and_follows_attachments(self):
        folder, f = self.make()
        first = (folder / "proof.zip").read_bytes()
        report.write_submit_file(folder, f, repo="me/private")
        self.assertEqual((folder / "proof.zip").read_bytes(), first)     # no new commit for nothing
        (folder / "attachments" / "proof_github.png").write_bytes(b"png")
        report.write_submit_file(folder, f, repo="me/private")
        self.assertIn("proof_github.png", zipfile.ZipFile(folder / "proof.zip").namelist())

    def test_numbered_steps_from_ai_and_templates(self):
        folder, _ = self.make(finding(steps=["1. Fork it", "2) Open a PR", "- Watch the log"]))
        text = (folder / "SUBMIT_TO_META.md").read_text()
        steps = text.split("## Reproduction steps", 1)[1].split("## Proof", 1)[0].strip()
        self.assertEqual(steps, "1. Fork it\n2. Open a PR\n3. Watch the log")
        folder2, _ = self.make(finding())
        st = (folder2 / "SUBMIT_TO_META.md").read_text().split("## Reproduction steps", 1)[1].split("## Proof")[0]
        lines = st.strip().splitlines()
        self.assertTrue(lines[0].startswith("1. "))
        self.assertFalse(any(l.startswith(("1. 1.", "2. 2.")) for l in lines))

    def test_mobile_and_setup_lines(self):
        folder, _ = self.make()
        text = (folder / "SUBMIT_TO_META.md").read_text()
        mob = text.split("## Mobile app version", 1)[1].split("## Setup steps")[0].strip()
        self.assertEqual(mob, "n/a")
        setup = text.split("## Setup steps", 1)[1].split("## Reproduction steps")[0]
        for k in ("Users:", "Environment:", "Browser:", "OS:"):
            self.assertIn(k, setup)

    def test_bad_or_missing_repo_gives_no_link_but_still_a_zip(self):
        for repo in ("", "not a repo", "a/b/c", "x/y?z"):
            folder, _ = self.make(repo=repo)
            text = (folder / "SUBMIT_TO_META.md").read_text()
            self.assertNotIn("raw/HEAD", text)
            self.assertIn("proof.zip", text)
            self.assertTrue((folder / "proof.zip").exists())

    def test_no_attachments_no_zip(self):
        folder = self.day / "F09_empty"
        folder.mkdir()
        (folder / "proof.zip").write_bytes(b"old")
        out = report.write_submit_file(folder, finding(), repo="me/private")
        self.assertFalse((folder / "proof.zip").exists())
        text = out.read_text()
        self.assertIn("## Proof", text)
        self.assertIn("1. (no steps written yet)", text)

    def test_issue_body_order_and_zip_link(self):
        folder, f = self.make()
        import os
        cwd = os.getcwd()
        os.chdir(self.root)
        try:
            rel = str(folder.relative_to(self.root))
            body = report.issue_body(f, rel, "https://github.com/me/private")
        finally:
            os.chdir(cwd)
        heads = ["### Title", "### Description", "### Impact", "### Mobile app version", "### Setup steps",
                 "### Reproduction steps", "### Proof"]
        pos = [body.index(h) for h in heads]
        self.assertEqual(pos, sorted(pos))
        self.assertIn(f"https://github.com/me/private/raw/HEAD/{rel}/proof.zip", body)
        self.assertLess(body.index("Verify first"), pos[0])
        self.assertTrue(body.rstrip().endswith(f"<!-- fp:{f.fingerprint} rule:{f.rule} -->"))


class PublicSide(unittest.TestCase):
    def test_scan_side_makes_no_zip_and_no_link(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.dict("os.environ", {"GITHUB_REPOSITORY": "me/bugbounty-fuzz"}):
            folder = report.write_folder(d, 1, finding(), H.PWN_REQUEST)
        self.assertFalse((folder / "proof.zip").exists())
        text = (folder / "SUBMIT_TO_META.md").read_text()
        self.assertNotIn("github.com/me/bugbounty-fuzz", text)
        self.assertIn("`attachments/` folder", text)

    def test_link_helper(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        with mock.patch("scanner.common.ROOT", root):
            self.assertIsNone(report.proof_zip_link(root / "reports" / "2026-12-15" / "F01", "me/p"))
            self.assertIsNone(report.proof_zip_link(Path("/elsewhere/F01"), "me/p"))
            self.assertEqual(report.proof_zip_link(root / "reports" / "imported" / "F01_x", "me/p"),
                             "https://github.com/me/p/raw/HEAD/reports/imported/F01_x/proof.zip")


if __name__ == "__main__":
    unittest.main()
