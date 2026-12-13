"""Upgrade 5: self-health alert."""
import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

from scanner import health

NOW = dt.datetime(2026, 12, 13, 12, 0, tzinfo=dt.timezone.utc)
CFG = {"scan_stale_hours": 12, "failed_runs_in_a_row": 3, "groq_alert_fraction": 0.95}


def good_state(last="2026-12-13T11:00:00+00:00", **h):
    hh = {"tools_missing": [], "semgrep_runs": 5, "semgrep_pack_failures": 0, "semgrep_local_failures": 0,
          "rule_files_failed": [], "ai_configured": ["groq"], "ai_up": ["groq"], "ai_exhausted": {},
          "tokens": {"cap_per_key": 70000}}
    hh.update(h)
    return {"last_run": last, "health": hh,
            "token_ledger": {"date": "2026-12-13", "used": {"groq": 1000}, "dry": []}}


class FakeGH:
    def __init__(self, runs=None, issues=None):
        self.runs, self.issues, self.created, self.comments = runs or {}, issues or [], [], []

    def get(self, url):
        for k, v in self.runs.items():
            if k in url:
                return {"workflow_runs": v}
        return {"workflow_runs": []}

    def ensure_label(self, *a):
        pass

    def labeled_issues(self, repo, label):
        return self.issues

    def create_issue(self, repo, title, body, labels):
        self.created.append((title, body, labels))
        return {"html_url": "u"}

    def _req(self, method, url, body=None):
        self.comments.append(body)
        return {}, 201


class Health(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.pub = Path(self.d.name)
        (self.pub / "state").mkdir()
        (self.pub / "rules").mkdir()
        (self.pub / "rules" / "ok.yml").write_text("rules:\n  - id: a\n")

    def tearDown(self):
        self.d.cleanup()

    def write(self, fname, st):
        (self.pub / "state" / fname).write_text(json.dumps(st))

    def probs(self):
        return health.pipeline_problems(self.pub, CFG, NOW) + health.parse_problems(self.pub)

    def test_all_healthy(self):
        self.write("state.json", good_state())
        self.write("state_fb.json", good_state())
        self.assertEqual(self.probs(), [])

    def test_stale_missing_and_never(self):
        self.write("state.json", good_state(last="2026-12-12T20:00:00+00:00"))
        p = self.probs()
        self.assertTrue(any("code-scan: last finished batch 16.0h ago" in x for x in p))
        self.assertTrue(any("code-scan-fb: no state file" in x for x in p))
        self.write("state_fb.json", {"health": {}})
        self.assertTrue(any("never finished" in x for x in self.probs()))

    def test_tools_rules_and_packs(self):
        self.write("state.json", good_state(tools_missing=["semgrep", "osv-scanner"],
                                            rule_files_failed=["ci.yml"]))
        self.write("state_fb.json", good_state(semgrep_pack_failures=5))
        p = " | ".join(self.probs())
        self.assertIn("tools missing: semgrep", p)
        self.assertNotIn("osv-scanner", p)            # optional tool
        self.assertIn("rule files failed to load: ci.yml", p)
        self.assertIn("dropped the registry packs", p)

    def test_groq_dry_near_cap_and_down(self):
        st = good_state(ai_up=[], ai_exhausted={"groq": "daily limit"})
        st["token_ledger"] = {"date": "2026-12-13", "used": {"groq": 69000, "groq2": 5}, "dry": ["groq3"]}
        self.write("state.json", st)
        self.write("state_fb.json", good_state())
        p = " | ".join(self.probs())
        self.assertIn("no AI provider is up", p)
        self.assertIn("out of daily tokens: groq3", p)
        self.assertIn("groq used 69000", p)
        self.assertNotIn("groq2 used", p)

    def test_yesterdays_ledger_ignored(self):
        st = good_state()
        st["token_ledger"] = {"date": "2026-12-12", "used": {"groq": 70000}, "dry": ["groq"]}
        self.write("state.json", st)
        self.write("state_fb.json", good_state())
        self.assertEqual(self.probs(), [])

    def test_bad_rule_and_toml(self):
        (self.pub / "rules" / "bad.yml").write_text("rules: [unclosed")
        (self.pub / "rules" / "empty.yml").write_text("foo: 1\n")
        (self.pub / "broken.toml").write_text("[x\n")
        p = " | ".join(health.parse_problems(self.pub))
        self.assertIn("bad.yml` does not parse", p)
        self.assertIn("empty.yml` has no rules list", p)
        self.assertIn("broken.toml` does not parse", p)

    def test_failed_runs(self):
        fail = [{"conclusion": "failure", "html_url": "x"}] * 3
        mixed = [{"conclusion": "failure"}, {"conclusion": "success"}, {"conclusion": "failure"}]
        gh = FakeGH({"code-scan.yml": fail, "code-scan-facebook.yml": mixed})
        p = health.run_problems(gh, "me/pub", "me/priv", CFG)
        self.assertEqual(len(p), 1)
        self.assertIn("code-scan.yml: the last 3 runs failed", p[0])

    def test_report_create_then_comment_then_once_a_day(self):
        gh = FakeGH()
        self.assertEqual(health.report(gh, "me/r", [], NOW), "healthy")
        health.report(gh, "me/r", ["x broke"], NOW)
        self.assertIn("x broke", gh.created[0][1])
        self.assertEqual(gh.created[0][2], ["monitor"])
        gh2 = FakeGH(issues=[{"state": "open", "number": 5, "body": "<!-- health-alert -->",
                              "updated_at": "2026-12-12T00:00:00Z", "comments": 0}])
        self.assertEqual(health.report(gh2, "me/r", ["y"], NOW), "commented #5")
        gh3 = FakeGH(issues=[{"state": "open", "number": 5, "body": "<!-- health-alert -->",
                              "updated_at": "2026-12-13T01:00:00Z", "comments": 1}])
        self.assertEqual(health.report(gh3, "me/r", ["y"], NOW), "already-reported-today")

    def test_eval_regression(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "eval").mkdir()
            (Path(d) / "eval" / "LAST_RESULT.json").write_text(json.dumps({"regression": True, "regression_detail": "lost tp-1"}))
            self.assertIn("lost tp-1", health.eval_problems(Path(d))[0])
            self.assertEqual(health.eval_problems(self.pub), [])

    def test_snapshot_numbers_only(self):
        st = {}
        h = health.snapshot(st, "code-scan", {"semgrep": True, "gitleaks": False},
                            {"semgrep_runs": 2, "semgrep_combined_failed": 1, "rule_files_failed": ["a.yml"]},
                            {"configured": ["groq"], "up": ["groq"], "exhausted": {}}, {"used": {"groq": 5}}, 3)
        self.assertEqual(st["health"], h)
        self.assertEqual(h["tools_missing"], ["gitleaks"])
        self.assertEqual(h["semgrep_pack_failures"], 1)
        self.assertEqual(h["errors"], 3)


if __name__ == "__main__":
    unittest.main()
