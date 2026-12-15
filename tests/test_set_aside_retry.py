"""Set-aside repos get one more try every set_aside_retry_days; failures go to a saved error log."""
import datetime as dt
import unittest

import scan

NOW = dt.datetime(2026, 12, 22, 12, tzinfo=dt.timezone.utc)


def st(**kw):
    s = {"scan_set_aside": {}, "deepread_done": [], "scan_attempts": {}}
    s.update(kw)
    return s


class Release(unittest.TestCase):
    def test_old_repo_released_with_one_try(self):
        s = st(scan_set_aside={"a/b": "2026-12-14"}, deepread_done=["a/b", "c/d"], scan_attempts={"a/b": 3})
        self.assertEqual(scan.release_set_aside(s, 7, 3, NOW), ["a/b"])
        self.assertNotIn("a/b", s["scan_set_aside"])
        self.assertEqual(s["deepread_done"], ["c/d"])
        self.assertEqual(s["scan_attempts"]["a/b"], 2)
        self.assertEqual(s["set_aside_retries"]["a/b"], 1)

    def test_recent_repo_stays_aside(self):
        s = st(scan_set_aside={"a/b": "2026-12-20"}, deepread_done=["a/b"])
        self.assertEqual(scan.release_set_aside(s, 7, 3, NOW), [])
        self.assertIn("a/b", s["scan_set_aside"])
        self.assertIn("a/b", s["deepread_done"])

    def test_exactly_seven_days_released(self):
        s = st(scan_set_aside={"a/b": "2026-12-15"})
        self.assertEqual(scan.release_set_aside(s, 7, 3, NOW), ["a/b"])

    def test_zero_days_means_never(self):
        s = st(scan_set_aside={"a/b": "2020-01-01"})
        self.assertEqual(scan.release_set_aside(s, 0, 3, NOW), [])

    def test_bad_date_released(self):
        s = st(scan_set_aside={"a/b": "garbage"})
        self.assertEqual(scan.release_set_aside(s, 7, 3, NOW), ["a/b"])

    def test_missing_or_bad_state(self):
        self.assertEqual(scan.release_set_aside({}, 7, 3, NOW), [])
        self.assertEqual(scan.release_set_aside({"scan_set_aside": []}, 7, 3, NOW), [])

    def test_fails_again_is_set_aside_again(self):
        s = st(scan_set_aside={"a/b": "2026-12-01"}, deepread_done=["a/b"], scan_attempts={"a/b": 3})
        scan.release_set_aside(s, 7, 3, NOW)
        self.assertTrue(scan.take_scan_attempt(s, "a/b", 3))     # the one extra try
        self.assertFalse(scan.take_scan_attempt(s, "a/b", 3))    # it didn't finish: aside again
        self.assertIn("a/b", s["scan_set_aside"])
        self.assertEqual(s["scan_errors"][-1]["kind"], "set-aside")

    def test_retry_counter_grows(self):
        s = st(scan_set_aside={"a/b": "2026-12-01"}, set_aside_retries={"a/b": 2})
        scan.release_set_aside(s, 7, 3, NOW)
        self.assertEqual(s["set_aside_retries"]["a/b"], 3)

    def test_live_state_shape(self):
        s = st(scan_set_aside={f"r/{i}": "2026-12-14" for i in range(5)},
               deepread_done=[f"r/{i}" for i in range(5)])
        self.assertEqual(len(scan.release_set_aside(s, 7, 3, NOW)), 5)
        self.assertEqual(s["scan_set_aside"], {})
        self.assertEqual(s["deepread_done"], [])


class ErrorLog(unittest.TestCase):
    def test_entry_fields_and_cut(self):
        s = {}
        scan.log_scan_error(s, "a/b", "scan-error", "X" * 500, NOW)
        e = s["scan_errors"][0]
        self.assertEqual(set(e), {"t", "repo", "kind", "detail"})
        self.assertEqual(e["t"], "2026-12-22T12:00:00Z")
        self.assertEqual(len(e["detail"]), 80)

    def test_capped(self):
        s = {}
        for i in range(scan.SCAN_ERRORS_KEEP + 50):
            scan.log_scan_error(s, f"r/{i}", "clone-failed", "", NOW)
        self.assertEqual(len(s["scan_errors"]), scan.SCAN_ERRORS_KEEP)
        self.assertEqual(s["scan_errors"][-1]["repo"], f"r/{scan.SCAN_ERRORS_KEEP + 49}")

    def test_bad_existing_value_replaced(self):
        s = {"scan_errors": "oops"}
        scan.log_scan_error(s, "a/b", "k", "", NOW)
        self.assertEqual(len(s["scan_errors"]), 1)


class Wiring(unittest.TestCase):
    def test_config_and_calls(self):
        import pathlib
        root = pathlib.Path(scan.__file__).parent
        self.assertIn("set_aside_retry_days = 7", (root / "config.toml").read_text())
        src = (root / "scan.py").read_text()
        self.assertIn("release_set_aside(state", src)
        self.assertEqual(src.count('log_scan_error(state, full, "clone-failed"'), 2)
        self.assertEqual(src.count('log_scan_error(state, full, "scan-error"'), 2)


if __name__ == "__main__":
    unittest.main()
