"""Health alert when a lead waits too long for the AI judge (state["unjudged"] in the private repo)."""
import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scanner import health, importjudge

NOW = dt.datetime(2026, 12, 20, 12, tzinfo=dt.timezone.utc)
CFG = {"unjudged_alert_hours": 48}


def queued(*hours_ago):
    st = {}
    for i, h in enumerate(hours_ago):
        importjudge.queue_unjudged(st, {"fingerprint": f"fp{i}", "title": "SECRET-DETAIL"}, f"f{i}",
                                   "no verdict", now=NOW - dt.timedelta(hours=h))
    return st


class Unit(unittest.TestCase):
    def test_empty_or_missing(self):
        self.assertEqual(health.unjudged_problems({}, CFG, NOW), [])
        self.assertEqual(health.unjudged_problems({"unjudged": {}}, CFG, NOW), [])
        self.assertEqual(health.unjudged_problems({"unjudged": []}, CFG, NOW), [])

    def test_young_leads_no_alert(self):
        self.assertEqual(health.unjudged_problems(queued(1, 47.9), CFG, NOW), [])

    def test_one_old_lead(self):
        p = health.unjudged_problems(queued(5, 50), CFG, NOW)
        self.assertEqual(len(p), 1)
        self.assertIn("1 lead waiting more than 48h", p[0])
        self.assertIn("oldest since 2026-12-18", p[0])
        self.assertIn("2 waiting in all", p[0])

    def test_many_old_leads_plural_and_oldest(self):
        p = health.unjudged_problems(queued(60, 100, 49), CFG, NOW)
        self.assertIn("3 leads waiting", p[0])
        self.assertIn("oldest since 2026-12-16", p[0])

    def test_no_lead_details_leak(self):
        p = health.unjudged_problems(queued(100), CFG, NOW)
        self.assertNotIn("SECRET-DETAIL", p[0])
        self.assertNotIn("fp0", p[0])
        self.assertNotIn("f0", p[0].replace("of", ""))

    def test_off_and_default(self):
        self.assertEqual(health.unjudged_problems(queued(500), {"unjudged_alert_hours": 0}, NOW), [])
        self.assertEqual(len(health.unjudged_problems(queued(49), {}, NOW)), 1)   # default 48h

    def test_bad_records_skipped(self):
        st = {"unjudged": {"a": "junk", "b": {"since": "not a date"}, "c": {}}}
        self.assertEqual(health.unjudged_problems(st, CFG, NOW), [])


class InCollect(unittest.TestCase):
    def test_collect_reports_it_from_private_state(self):
        with tempfile.TemporaryDirectory() as pub, tempfile.TemporaryDirectory() as priv:
            (Path(priv) / "state").mkdir()
            (Path(priv) / "state" / "state.json").write_text(json.dumps(queued(72)))
            with mock.patch.object(health, "ROOT", Path(priv)), \
                 mock.patch.object(health, "pipeline_problems", return_value=[]), \
                 mock.patch.object(health, "parse_problems", return_value=[]), \
                 mock.patch.object(health, "eval_problems", return_value=[]):
                probs = health.collect(Path(pub), now=NOW, cfg=CFG)
        self.assertTrue(any(p.startswith("AI judge: 1 lead") for p in probs), probs)

    def test_config_has_the_setting(self):
        root = Path(health.__file__).resolve().parent.parent
        self.assertIn("unjudged_alert_hours = 48", (root / "config.toml").read_text())


if __name__ == "__main__":
    unittest.main()
