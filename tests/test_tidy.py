"""Closing the scanner's own status Issues once replaced or no longer true (never lead Issues)."""
import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scanner import digest, health, tidy


def iss(n, body="", title="", state="open", labels=(), pr=False):
    d = {"number": n, "body": body, "title": title, "state": state,
         "labels": [{"name": x} for x in labels]}
    if pr:
        d["pull_request"] = {}
    return d


class FakeGH:
    def __init__(self, issues=None, fail_patch=False, fail_list=False, list_none=False, created_number=50):
        self.issues, self.calls, self.created = list(issues or []), [], []
        self.fail_patch, self.fail_list, self.list_none = fail_patch, fail_list, list_none
        self.created_number = created_number

    def ensure_label(self, *a):
        pass

    def labeled_issues(self, repo, label):
        if self.fail_list:
            raise OSError("api down")
        if self.list_none:
            return None
        return [i for i in self.issues if label in {x["name"] for x in i["labels"]}]

    def create_issue(self, repo, title, body, labels):
        self.created.append((title, body, labels))
        return {"html_url": f"https://github.com/o/r/issues/{self.created_number}", "number": self.created_number}

    def _req(self, method, url, body=None):
        self.calls.append((method, url, body))
        if method == "PATCH" and self.fail_patch:
            return None, {}
        return {}, {}

    def closed(self):
        return [int(u.rsplit("/", 1)[1]) for m, u, b in self.calls if m == "PATCH"]


class CloseMatching(unittest.TestCase):
    def test_closes_only_open_matching_non_lead(self):
        g = FakeGH([iss(1, "x", labels=["digest"]),
                    iss(2, "x", labels=["digest"], state="closed"),
                    iss(3, "x", labels=["digest", "lead"]),
                    iss(4, "y", labels=["digest"]),
                    iss(5, "x", labels=["digest"], pr=True),
                    iss(6, "x", labels=["digest", "submitted"]),
                    iss(7, "x", labels=["digest"])])
        got = tidy.close_matching(g, "o/r", "digest", lambda it: it["body"] == "x", keep=7, note="n")
        self.assertEqual(got, [1])
        self.assertEqual(g.closed(), [1])
        self.assertEqual(g.calls[0], ("POST", "/repos/o/r/issues/1/comments", {"body": "n"}))
        self.assertEqual(g.calls[1][2], {"state": "closed", "state_reason": "completed"})

    def test_no_note_means_no_comment(self):
        g = FakeGH([iss(1, labels=["digest"])])
        tidy.close_matching(g, "o/r", "digest", lambda it: True)
        self.assertEqual([m for m, _, _ in g.calls], ["PATCH"])

    def test_failures_never_raise(self):
        self.assertEqual(tidy.close_matching(FakeGH(fail_list=True), "o/r", "digest", lambda i: True), [])
        self.assertEqual(tidy.close_matching(FakeGH(list_none=True), "o/r", "digest", lambda i: True), [])
        self.assertEqual(tidy.close_matching(None, "o/r", "digest", lambda i: True), [])
        self.assertEqual(tidy.close_matching(FakeGH(), "", "digest", lambda i: True), [])
        g = FakeGH([iss(1, labels=["digest"])], fail_patch=True)
        self.assertEqual(tidy.close_matching(g, "o/r", "digest", lambda i: True), [])
        g = FakeGH([iss(1, labels=["digest"])])
        self.assertEqual(tidy.close_matching(g, "o/r", "digest", lambda i: 1 / 0), [])
        g = FakeGH([{"number": "x", "labels": [{"name": "digest"}]}, "junk", iss(None, labels=["digest"])])
        self.assertEqual(tidy.close_matching(g, "o/r", "digest", lambda i: True), [])

    def test_close_issue_exception(self):
        g = mock.MagicMock()
        g._req.side_effect = OSError("down")
        self.assertFalse(tidy.close_issue(g, "o/r", 3, "n"))


NOW = dt.datetime(2026, 12, 14, 3, 20, tzinfo=dt.timezone.utc)
CFG = {"enabled": True, "hour_utc": 3, "post_when_empty": False}


def queued_state():
    st = {}
    digest.enqueue(st, {"fingerprint": "a", "evidence": {"tier": "high"}, "score": 80, "repo": "o/r",
                        "path": "a.yml", "line": 3, "bug_class": "CI", "rule": "ci.x"}, "u", 1)
    return st


class DailyDigest(unittest.TestCase):
    def test_new_digest_closes_older_daily_ones_only(self):
        g = FakeGH([iss(10, "old\n<!-- daily-digest -->", "Daily digest 2026-12-13: 1 new lead", labels=["digest"]),
                    iss(11, "no marker", "Daily digest 2026-12-12: 2 new leads", labels=["digest"]),
                    iss(12, "x\n<!-- weekly-digest -->", "Weekly digest — 2026-W50", labels=["digest"]),
                    iss(13, "lead", "Daily digest lookalike", labels=["digest", "lead"])])
        url = digest.maybe_post(g, "o/r", queued_state(), CFG, NOW)
        self.assertTrue(url.endswith("/50"))
        self.assertIn("<!-- daily-digest -->", g.created[0][1])
        self.assertEqual(sorted(g.closed()), [10, 11])

    def test_post_works_with_a_client_that_cannot_list(self):
        g = FakeGH(fail_list=True)
        st = queued_state()
        self.assertTrue(digest.maybe_post(g, "o/r", st, CFG, NOW).endswith("/50"))
        self.assertEqual(st["digest_queue"], [])

    def test_failed_post_closes_nothing(self):
        g = FakeGH([iss(10, "<!-- daily-digest -->", labels=["digest"])])
        g.create_issue = lambda *a: None
        st = queued_state()
        self.assertEqual(digest.maybe_post(g, "o/r", st, CFG, NOW), "")
        self.assertEqual(g.closed(), [])
        self.assertEqual(len(st["digest_queue"]), 1)

    def test_is_daily_digest(self):
        self.assertTrue(digest.is_daily_digest({"title": "Daily digest 2026-12-01: x"}))
        self.assertTrue(digest.is_daily_digest({"body": "a <!-- daily-digest -->"}))
        self.assertFalse(digest.is_daily_digest({"title": "Weekly digest — 2026-W50", "body": None}))


class HealthAlert(unittest.TestCase):
    N = dt.datetime(2026, 12, 15, 12, 0, tzinfo=dt.timezone.utc)

    def test_healthy_closes_health_alert_not_other_monitor_issues(self):
        g = FakeGH([iss(199, "<!-- health-alert -->\nThe daily self-check found", labels=["monitor"]),
                    iss(150, "x\n<!-- heartbeat-alert:heartbeat.txt -->", labels=["monitor"]),
                    iss(140, "<!-- health-alert -->", labels=["monitor"], state="closed")])
        self.assertEqual(health.report(g, "o/r", [], self.N), "healthy (closed #199)")
        self.assertEqual(g.closed(), [199])

    def test_healthy_with_nothing_open(self):
        self.assertEqual(health.report(FakeGH(), "o/r", [], self.N), "healthy")

    def test_problems_still_open_an_alert_and_close_nothing(self):
        g = FakeGH()
        self.assertEqual(health.report(g, "o/r", ["code-scan: stale"], self.N), "https://github.com/o/r/issues/50")
        self.assertEqual(g.closed(), [])

    def test_healthy_when_listing_fails(self):
        self.assertEqual(health.report(FakeGH(fail_list=True), "o/r", [], self.N), "healthy")


class Heartbeat(unittest.TestCase):
    def _run(self, issues, fresh=("heartbeat.txt",), stale=()):
        from scanner import check_heartbeat
        d = Path(tempfile.mkdtemp())
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        for f in fresh:
            (d / f).write_text(now)
        for f in stale:
            (d / f).write_text("2026-01-01T00:00:00Z\n")
        g = FakeGH(issues)
        g.last_status = 200
        with mock.patch.object(check_heartbeat, "GitHub", return_value=g), \
                mock.patch.dict("os.environ", {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r"}), \
                mock.patch("sys.argv", ["x", str(d), "6"]):
            check_heartbeat.main()
        return g

    def test_fresh_again_closes_its_alert_only(self):
        g = self._run([iss(7, "x\n<!-- heartbeat-alert:heartbeat.txt -->", labels=["monitor"]),
                       iss(8, "x\n<!-- heartbeat-alert:heartbeat-fb.txt -->", labels=["monitor"])],
                      fresh=("heartbeat.txt",), stale=("heartbeat-fb.txt",))
        self.assertEqual(g.closed(), [7])
        self.assertEqual(g.created, [])          # fb alert already open: not duplicated

    def test_fresh_with_no_alert_closes_nothing(self):
        self.assertEqual(self._run([]).closed(), [])


class ProgressNote(unittest.TestCase):
    def test_new_week_closes_last_weeks_note(self):
        from scanner import progress_note
        d = Path(tempfile.mkdtemp())
        (d / "state").mkdir()
        (d / "state" / "state.json").write_text(json.dumps({"deepread_done": ["a/b"], "org_repos": {"a": ["a/b"]}}))
        g = FakeGH([iss(205, "x\n<!-- progress 2026-W51 -->", labels=["progress"]),
                    iss(206, "unrelated", labels=["progress"])])
        monday = dt.datetime(2026, 12, 21, 9, 0, tzinfo=dt.timezone.utc)   # 2026-W52
        fake_dt = mock.MagicMock(wraps=dt)
        fake_dt.datetime.now.return_value = monday
        fake_dt.timezone = dt.timezone
        with mock.patch.object(progress_note, "GitHub", return_value=g), \
                mock.patch.object(progress_note, "dt", fake_dt), \
                mock.patch.dict("os.environ", {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r"}), \
                mock.patch("sys.argv", ["x", str(d)]):
            progress_note.main()
        self.assertEqual(len(g.created), 1)
        self.assertIn("<!-- progress 2026-W52 -->", g.created[0][1])
        self.assertEqual(g.closed(), [205])

    def test_same_week_posts_nothing_closes_nothing(self):
        from scanner import progress_note
        d = Path(tempfile.mkdtemp())
        (d / "state").mkdir()
        (d / "state" / "state.json").write_text("{}")
        g = FakeGH([iss(205, "<!-- progress 2026-W52 -->", labels=["progress"])])
        fake_dt = mock.MagicMock(wraps=dt)
        fake_dt.datetime.now.return_value = dt.datetime(2026, 12, 21, 9, 0, tzinfo=dt.timezone.utc)
        with mock.patch.object(progress_note, "GitHub", return_value=g), \
                mock.patch.object(progress_note, "dt", fake_dt), \
                mock.patch.dict("os.environ", {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r"}), \
                mock.patch("sys.argv", ["x", str(d)]):
            progress_note.main()
        self.assertEqual((g.created, g.closed()), ([], []))


class WeeklyDigest(unittest.TestCase):
    def test_new_weekly_closes_older_weekly_not_daily(self):
        import scan
        g = FakeGH([iss(30, "x\n<!-- weekly-digest -->", labels=["digest"]),
                    iss(31, "y\n<!-- daily-digest -->", labels=["digest"])])
        fake_dt = mock.MagicMock(wraps=dt)
        fake_dt.date.today.return_value = dt.date(2026, 12, 21)        # a Monday
        st = {}
        with mock.patch.object(scan, "dt", fake_dt):
            scan.post_weekly_digest(g, "o/r", [], {}, st)
        self.assertEqual(st.get("last_digest"), "2026-W52")
        self.assertEqual(g.closed(), [30])


if __name__ == "__main__":
    unittest.main()
