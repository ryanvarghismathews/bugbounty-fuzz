"""Overnight hardening: dry providers come back after their retry time; health sees a stalled import."""
import datetime as dt
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from tests import helpers as H
from tests.test_budget import VERDICT, _reader, _resp
from scanner import budget, health

T0 = dt.datetime(2026, 12, 13, 18, 0, tzinfo=dt.timezone.utc)


def B(state=None, **cfg):
    b = budget.TokenBudget(state if state is not None else {}, cfg, "code-scan", today="2026-12-13")
    b._now = T0
    return b


class RetryParse(unittest.TestCase):
    def test_header_seconds(self):
        self.assertEqual(budget.parse_retry_seconds("42", ""), 42.0)

    def test_groq_text_minutes_seconds(self):
        d = "rate limit reached ... tokens per day (tpd): limit 200000, used 199134. please try again in 4m35.5s. need more"
        self.assertAlmostEqual(budget.parse_retry_seconds(None, d), 275.5)

    def test_groq_text_hours_and_ms(self):
        self.assertAlmostEqual(budget.parse_retry_seconds("", "Please try again in 1h2m3s"), 3723.0)
        self.assertAlmostEqual(budget.parse_retry_seconds(None, "try again in 850ms"), 0.85)

    def test_nothing_usable(self):
        self.assertIsNone(budget.parse_retry_seconds(None, None))
        self.assertIsNone(budget.parse_retry_seconds("abc", "slow down"))
        self.assertIsNone(budget.parse_retry_seconds("0", ""))
        self.assertIsNone(budget.parse_retry_seconds("-5", "try again later"))

    def test_header_wins_over_text(self):
        self.assertEqual(budget.parse_retry_seconds("600", "try again in 1m"), 600.0)


class DryExpiry(unittest.TestCase):
    def test_dry_until_given_time_then_back(self):
        st = {}
        b = B(st)
        b.mark_dry("groq", 600)
        self.assertFalse(b.can_spend("groq", 1))
        self.assertEqual(b.summary()["dry"], ["groq"])
        b._now = T0 + dt.timedelta(seconds=601)
        self.assertTrue(b.can_spend("groq", 1))
        self.assertEqual(st["token_ledger"]["dry"], [])
        self.assertNotIn("groq", st["token_ledger"]["dry_until"])

    def test_default_retry_minutes_and_clamps(self):
        b = B(dry_retry_minutes=30)
        b.mark_dry("groq")
        self.assertEqual(b.led["dry_until"]["groq"], (T0 + dt.timedelta(minutes=30)).isoformat())
        b.mark_dry("groq2", 1)                       # too short -> 2 min floor (no hammering)
        self.assertEqual(b.led["dry_until"]["groq2"], (T0 + dt.timedelta(seconds=120)).isoformat())
        b.mark_dry("groq3", 10 ** 7)                 # absurd -> 6 h cap
        self.assertEqual(b.led["dry_until"]["groq3"], (T0 + dt.timedelta(hours=6)).isoformat())

    def test_legacy_ledger_without_dry_until_stays_dry_all_day(self):
        st = {"token_ledger": {"date": "2026-12-13", "used": {"groq": 5}, "dry": ["groq"]}}
        b = B(st)
        b._now = T0 + dt.timedelta(hours=5)
        self.assertFalse(b.can_spend("groq", 1))
        self.assertEqual(budget.active_dry(st["token_ledger"], T0), ["groq"])

    def test_dry_again_after_retry_resets_time(self):
        b = B()
        b.mark_dry("groq", 300)
        b._now = T0 + dt.timedelta(minutes=10)
        self.assertTrue(b.can_spend("groq", 1))
        b.mark_dry("groq", 300)
        self.assertFalse(b.can_spend("groq", 1))

    def test_bad_iso_counts_as_dry(self):
        led = {"dry": ["groq"], "dry_until": {"groq": "not-a-time"}}
        self.assertEqual(budget.active_dry(led, T0), ["groq"])

    def test_active_dry_empty_inputs(self):
        self.assertEqual(budget.active_dry(None, T0), [])
        self.assertEqual(budget.active_dry({}, T0), [])

    def test_partial_old_ledger_keys_filled(self):
        st = {"token_ledger": {"date": "2026-12-13"}}
        b = B(st)
        self.assertTrue(b.can_spend("groq", 1))
        b.record("groq", 3)
        self.assertEqual(b.used("groq"), 3)


class DeepReadRetryAfter(unittest.TestCase):
    def _err(self, body, headers=None):
        return urllib.error.HTTPError("u", 429, "limit", headers or {}, io.BytesIO(body))

    def test_groq_daily_text_sets_retry_time(self):
        st = {}
        dr = _reader(st)
        body = (b"Rate limit reached for model `openai/gpt-oss-120b` in organization `org_x` service tier "
                b"`on_demand` on tokens per day (TPD): Limit 200000, Used 199134, Requested 6612. "
                b"Please try again in 8m15s. Need more tokens? Upgrade to Dev Tier today at https://x")
        with mock.patch("urllib.request.urlopen", side_effect=[self._err(body), _resp(VERDICT)]):
            self.assertEqual(dr.judge(H.F(), "code")["verdict"], "yes")     # failed over to groq2
        led = st["token_ledger"]
        self.assertIn("groq", led["dry"])
        until = dt.datetime.fromisoformat(led["dry_until"]["groq"])
        left = (until - dt.datetime.now(dt.timezone.utc)).total_seconds()
        self.assertTrue(480 < left <= 496, left)

    def test_daily_with_header(self):
        st = {}
        dr = _reader(st)
        with mock.patch("urllib.request.urlopen",
                        side_effect=[self._err(b"tokens per day", {"retry-after": "1200"}), _resp(VERDICT)]):
            dr.judge(H.F(), "code")
        until = dt.datetime.fromisoformat(st["token_ledger"]["dry_until"]["groq"])
        left = (until - dt.datetime.now(dt.timezone.utc)).total_seconds()
        self.assertTrue(1180 < left <= 1200, left)

    def test_both_keys_dry_defers_without_crash(self):
        st = {}
        dr = _reader(st)
        errs = [self._err(b"tokens per day (TPD) try again in 2m"), self._err(b"tokens per day (TPD)")]
        with mock.patch("urllib.request.urlopen", side_effect=errs):
            self.assertIsNone(dr.judge(H.F(), "code"))
        self.assertEqual(sorted(st["token_ledger"]["dry"]), ["groq", "groq2"])


NOW = dt.datetime(2026, 12, 13, 20, 0, tzinfo=dt.timezone.utc)


class ImportHealth(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.pub = Path(self.d.name)
        (self.pub / "drops").mkdir()

    def tearDown(self):
        self.d.cleanup()

    def drop(self, name):
        (self.pub / "drops" / name).write_bytes(b"x")

    def test_recent_import_no_waiting_drops(self):
        self.drop("drop-20261213T190000Z.age")
        p = health.import_problems(self.pub, {"imported_drops": ["drop-20261213T190000Z.age"]},
                                   {"import_stale_hours": 8}, NOW, "2026-12-13T19:30:00Z")
        self.assertEqual(p, [])

    def test_stale_import_run(self):
        p = health.import_problems(self.pub, {}, {"import_stale_hours": 8}, NOW, "2026-12-13T08:44:01Z")
        self.assertEqual(len(p), 1)
        self.assertIn("last run 11.3h ago", p[0])

    def test_never_ran_and_unknown(self):
        self.assertIn("never run", health.import_problems(self.pub, {}, {}, NOW, "")[0])
        self.assertEqual(health.import_problems(self.pub, {}, {}, NOW, None), [])   # API unknown: no claim

    def test_old_waiting_drops_counted_new_ones_not_alerted(self):
        self.drop("drop-20261213T080000Z.age")      # 12h old, not imported
        self.drop("drop-20261213T190000Z.age")      # 1h old
        self.drop("drop-20261212T010000Z.age")      # imported
        self.drop("README.txt")
        st = {"imported_drops": ["drop-20261212T010000Z.age"]}
        p = health.import_problems(self.pub, st, {"import_stale_hours": 8}, NOW, "2026-12-13T19:50:00Z")
        self.assertEqual(p, ["import-drops: 1 encrypted drop waiting more than 8h to be imported (2 waiting in all)"])

    def test_bad_drop_names_ignored_and_no_drops_dir(self):
        self.drop("drop-garbage.age")
        self.assertEqual(health.import_problems(self.pub, {}, {}, NOW, "2026-12-13T19:50:00Z"), [])
        empty = Path(self.d.name) / "nope"
        self.assertEqual(health.import_problems(empty, {}, {}, NOW, "2026-12-13T19:50:00Z"), [])

    def test_last_import_run_variants(self):
        class G:
            def __init__(self, r):
                self.r = r

            def get(self, url):
                if isinstance(self.r, Exception):
                    raise self.r
                return self.r
        self.assertEqual(health.last_import_run(G({"workflow_runs": [{"created_at": "t"}]}), "me/r"), "t")
        self.assertEqual(health.last_import_run(G({"workflow_runs": []}), "me/r"), "")
        self.assertIsNone(health.last_import_run(G(RuntimeError("down")), "me/r"))
        self.assertIsNone(health.last_import_run(None, "me/r"))
        self.assertIsNone(health.last_import_run(G(None), ""))

    def test_dry_shown_only_while_active(self):
        st = {"last_run": "2026-12-13T19:00:00+00:00",
              "health": {"tools_missing": [], "ai_configured": ["groq"], "ai_up": ["groq"],
                         "tokens": {"cap_per_key": 70000}},
              "token_ledger": {"date": "2026-12-13", "used": {"groq": 69000}, "dry": ["groq"],
                               "dry_until": {"groq": "2026-12-13T19:30:00+00:00"}}}
        (self.pub / "state").mkdir()
        (self.pub / "state" / "state.json").write_text(json.dumps(st))
        (self.pub / "state" / "state_fb.json").write_text(json.dumps(st))
        p = health.pipeline_problems(self.pub, {"groq_alert_fraction": 0.95}, NOW)
        self.assertFalse(any("out of daily tokens" in x for x in p))
        self.assertTrue(any("used 69000 of its 70000" in x for x in p))   # near-cap still reported


class ReportOncePerDay(unittest.TestCase):
    def test_issue_created_today_is_not_commented_again(self):
        from tests.test_health import FakeGH
        it = {"number": 9, "state": "open", "body": "<!-- health-alert -->", "created_at": "2026-12-13T02:41:00Z",
              "updated_at": "2026-12-13T02:41:00Z", "comments": 0}
        gh = FakeGH(issues=[it])
        self.assertEqual(health.report(gh, "me/r", ["x"], NOW), "already-reported-today")
        self.assertEqual(gh.comments, [])
        old = dict(it, created_at="2026-12-10T02:41:00Z", updated_at="2026-12-12T02:41:00Z")
        gh2 = FakeGH(issues=[old])
        self.assertEqual(health.report(gh2, "me/r", ["x"], NOW), "commented #9")


if __name__ == "__main__":
    unittest.main()
