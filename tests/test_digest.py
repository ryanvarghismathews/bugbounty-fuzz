"""Upgrade 7: daily digest."""
import datetime as dt
import unittest

from scanner import digest

NOW = dt.datetime(2026, 12, 14, 3, 20, tzinfo=dt.timezone.utc)
CFG = {"enabled": True, "hour_utc": 3, "post_when_empty": False}


class FakeGH:
    def __init__(self, fail=False, empty=False):
        self.created, self.fail, self.empty = [], fail, empty

    def ensure_label(self, *a):
        pass

    def create_issue(self, repo, title, body, labels):
        if self.fail:
            raise OSError("api down")
        if self.empty:
            return None
        self.created.append((title, body, labels))
        return {"html_url": "https://github.com/me/r/issues/9", "number": 9}


def fd(fp, tier, score, repo="o/r"):
    return {"fingerprint": fp, "evidence": {"tier": tier}, "score": score, "repo": repo,
            "path": "a.yml", "line": 3, "bug_class": "CI", "rule": "ci.x"}


class Digest(unittest.TestCase):
    def test_enqueue_dedupes(self):
        st = {}
        digest.enqueue(st, fd("a", "high", 80), "u", 1)
        digest.enqueue(st, fd("a", "high", 80), "u", 1)
        self.assertEqual(len(st["digest_queue"]), 1)

    def test_due_rules(self):
        self.assertTrue(digest.due({}, CFG, NOW))
        self.assertFalse(digest.due({}, CFG, NOW.replace(hour=2)))
        self.assertFalse(digest.due({"digest_last": "2026-12-14"}, CFG, NOW))
        self.assertFalse(digest.due({}, dict(CFG, enabled=False), NOW))

    def test_ranked_by_tier_then_score(self):
        st = {}
        digest.enqueue(st, fd("a", "low", 99), "u", 1)
        digest.enqueue(st, fd("b", "high", 60), "u", 2)
        digest.enqueue(st, fd("c", "high", 90), "u", 3)
        digest.enqueue(st, fd("d", "medium", 70), "u", 4)
        title, body = digest.render(st, NOW)
        self.assertIn("4 new leads (2 high)", title)
        order = [body.index(x) for x in ("#3", "#2", "#4", "#1")]
        self.assertEqual(order, sorted(order))

    def test_post_clears_queue_and_mentions_once(self):
        st, gh = {}, FakeGH()
        digest.enqueue(st, fd("a", "high", 80), "u", 1)
        digest.add_stats(st, {"facts_rejected": 2, "low_value": 5})
        url = digest.maybe_post(gh, "me/r", st, CFG, NOW, ["code-scan: last run x"])
        self.assertTrue(url.endswith("/9"))
        title, body, labels = gh.created[0]
        self.assertEqual(labels, ["digest"])
        self.assertEqual(body.count("cc @me"), 1)
        self.assertIn("disproved by code-checked facts: 2", body)
        self.assertIn("Scanner health", body)
        self.assertEqual(st["digest_queue"], [])
        self.assertEqual(st["digest_last"], "2026-12-14")
        self.assertEqual(digest.maybe_post(gh, "me/r", st, CFG, NOW), "")   # once a day

    def test_empty_day_skipped_by_default(self):
        st, gh = {}, FakeGH()
        self.assertEqual(digest.maybe_post(gh, "me/r", st, CFG, NOW), "skipped")
        self.assertEqual(gh.created, [])
        st2 = {}
        digest.maybe_post(gh, "me/r", st2, dict(CFG, post_when_empty=True), NOW)
        self.assertIn("No new leads today", gh.created[0][1])

    def test_failed_post_keeps_queue(self):
        for gh in (FakeGH(fail=True), FakeGH(empty=True)):
            st = {}
            digest.enqueue(st, fd("a", "high", 80), "u", 1)
            self.assertEqual(digest.maybe_post(gh, "me/r", st, CFG, NOW), "")
            self.assertEqual(len(st["digest_queue"]), 1)
            self.assertNotIn("digest_last", st)

    def test_stats_bad_values_ignored(self):
        st = {}
        digest.add_stats(st, {"low_value": "x", "known": 1})
        digest.add_stats(st, None)
        self.assertEqual(st["digest_stats"]["known"], 1)
        self.assertEqual(st["digest_stats"]["low_value"], 0)


if __name__ == "__main__":
    unittest.main()


class DigestOff(unittest.TestCase):
    def test_daily_digest_is_off_in_config(self):
        import pathlib
        import tomllib
        cfg = tomllib.loads((pathlib.Path(digest.__file__).resolve().parent.parent / "config.toml").read_text())
        self.assertIs(cfg["digest"]["enabled"], False)
        self.assertFalse(digest.due({}, cfg["digest"], NOW))
