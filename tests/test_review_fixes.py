"""Full-review fixes (Dec 14): each fix gets several cases, including the edge that used to break."""
import datetime as dt
import http.client
import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from tests import helpers as H
from tests.test_budget import VERDICT, _reader, _resp
from scanner import budget, checklist, common, health, import_kick, knownbug, report
from scanner.gh import GitHub


def _http_err(code, body=b"", headers=None):
    return urllib.error.HTTPError("u", code, "x", headers or {}, io.BytesIO(body))


# ---------------------------------------------------------------- gh.py
class GhWrites(unittest.TestCase):
    def setUp(self):
        self.gh = GitHub(token="t")
        p = mock.patch("time.sleep")
        p.start()
        self.addCleanup(p.stop)

    def test_post_5xx_not_repeated(self):
        with mock.patch("urllib.request.urlopen", side_effect=[_http_err(502)] * 3) as m:
            d, _ = self.gh._req("POST", "/repos/o/r/issues", body={"title": "x"})
        self.assertIsNone(d)
        self.assertEqual(m.call_count, 1)          # a retry could open a duplicate Issue
        self.assertEqual(self.gh.disabled_reason, "")

    def test_get_5xx_retried(self):
        with mock.patch("urllib.request.urlopen", side_effect=[_http_err(502), _resp({"a": 1})]) as m:
            self.assertEqual(self.gh.get("/x"), {"a": 1})
        self.assertEqual(m.call_count, 2)

    def test_post_network_error_keeps_api_on(self):
        with mock.patch("urllib.request.urlopen", side_effect=OSError("reset")) as m:
            d, _ = self.gh._req("POST", "/x", body={})
        self.assertIsNone(d)
        self.assertEqual(m.call_count, 1)
        self.assertEqual(self.gh.disabled_reason, "")
        self.assertEqual(self.gh.last_status, 0)

    def test_http_exception_caught(self):
        with mock.patch("urllib.request.urlopen", side_effect=http.client.IncompleteRead(b"")):
            self.assertIsNone(self.gh.get("/x"))
        self.assertEqual(self.gh.disabled_reason, "network")
        self.assertEqual(self.gh.last_status, 0)

    def test_bad_json_is_failure(self):
        r = _resp({})
        r.read.return_value = b"{cut off"
        r.status = 200
        with mock.patch("urllib.request.urlopen", return_value=r):
            self.assertIsNone(self.gh.get("/x"))
        self.assertEqual(self.gh.last_status, 0)

    def test_disabled_resets_last_status(self):
        self.gh.last_status = 404
        self.gh.disabled_reason = "rate-limit"
        self.assertIsNone(self.gh.get("/x"))
        self.assertEqual(self.gh.last_status, 0)

    def test_repo_advisories_404_is_empty_failure_is_none(self):
        with mock.patch("urllib.request.urlopen", side_effect=_http_err(404)):
            self.assertEqual(self.gh.repo_advisories("o/r"), [])
        g2 = GitHub(token="t")
        with mock.patch("urllib.request.urlopen", side_effect=_http_err(500)), mock.patch("time.sleep"):
            self.assertIsNone(g2.repo_advisories("o/r"))


# ---------------------------------------------------------------- deepread failover
class JudgeFailover(unittest.TestCase):
    def setUp(self):
        p = mock.patch("time.sleep")
        p.start()
        self.addCleanup(p.stop)

    def test_retired_model_fails_over(self):
        dr = _reader({})
        err = _http_err(400, b'{"error":{"message":"The model `x` has been decommissioned"}}')
        with mock.patch("urllib.request.urlopen", side_effect=[err, _resp(VERDICT)]):
            self.assertEqual(dr.judge(H.F(), "code")["verdict"], "yes")
        self.assertTrue(dr.active[0].exhausted)

    def test_context_400_keeps_provider(self):
        dr = _reader({})
        err = _http_err(400, b"please reduce the length of the messages (model context)")
        with mock.patch("urllib.request.urlopen", side_effect=[err, _resp(VERDICT)]):
            self.assertEqual(dr.judge(H.F(), "code")["verdict"], "yes")   # tried the next key
        self.assertFalse(dr.active[0].exhausted)

    def test_one_network_blip_retried_same_provider(self):
        dr = _reader({})
        with mock.patch("urllib.request.urlopen", side_effect=[OSError("reset"), _resp(VERDICT)]):
            self.assertEqual(dr.judge(H.F(), "code")["verdict"], "yes")
        self.assertFalse(dr.active[0].exhausted)

    def test_two_blips_fail_over(self):
        dr = _reader({})
        with mock.patch("urllib.request.urlopen",
                        side_effect=[OSError("a"), http.client.RemoteDisconnected("b"), _resp(VERDICT)]):
            self.assertEqual(dr.judge(H.F(), "code")["verdict"], "yes")
        self.assertTrue(dr.active[0].exhausted)
        self.assertFalse(dr.active[1].exhausted)

    def test_bad_answer_tries_other_key_not_loop(self):
        dr = _reader({})
        junk = {"choices": [{"message": {"content": "no json here"}}]}
        with mock.patch("urllib.request.urlopen", side_effect=[_resp(junk), _resp(junk)]) as m:
            self.assertIsNone(dr.judge(H.F(), "code"))
        self.assertEqual(m.call_count, 2)       # each key once, then deferred

    def test_empty_answer_length_retried_bigger(self):
        dr = _reader({})
        empty = {"choices": [{"message": {"content": ""}, "finish_reason": "length"}]}
        with mock.patch("urllib.request.urlopen", side_effect=[_resp(empty), _resp(VERDICT)]) as m:
            self.assertEqual(dr.judge(H.F(), "code")["verdict"], "yes")
        body = json.loads(m.call_args_list[1].args[0].data)
        self.assertEqual(body["max_tokens"], 2400)

    def test_string_false_is_false(self):
        dr = _reader({})
        v = dict(VERDICT)
        v["choices"] = [{"message": {"content": json.dumps(
            {"verdict": "yes", "confidence": 0.9, "outsider_triggerable": "false"})}}]
        with mock.patch("urllib.request.urlopen", return_value=_resp(v)):
            self.assertFalse(dr.judge(H.F(), "code")["outsider_triggerable"])


# ---------------------------------------------------------------- checklist
def _lead(judge=None, kb=None, facts=None):
    return {"repo": "facebook/x", "path": "a.py", "line": 3,
            "ai": {"judge": judge} if judge else {},
            "evidence": {"known_bug": kb if kb is not None else {"checked": True, "github_checked": True},
                         "facts": facts or {}}}


class Checklist(unittest.TestCase):
    J = {"verdict": "yes", "confidence": 0.9, "outsider_triggerable": True, "reason": "r"}

    def test_pass(self):
        self.assertEqual(checklist.answer(_lead(self.J))["result"], "pass")

    def test_string_false_outsider_is_no(self):
        j = dict(self.J, outsider_triggerable="false")
        self.assertEqual(checklist.answer(_lead(j))["q1"]["answer"], checklist.NO)

    def test_low_confidence_yes_not_enough(self):
        j = dict(self.J, confidence=0.3)
        a = checklist.answer(_lead(j))
        self.assertEqual(a["q2"]["answer"], checklist.UNSURE)
        self.assertEqual(a["result"], "maybe")

    def test_bad_confidence_value(self):
        j = dict(self.J, confidence="high")
        self.assertEqual(checklist.answer(_lead(j))["result"], "maybe")

    def test_github_advisories_unchecked_is_maybe(self):
        a = checklist.answer(_lead(self.J, kb={"checked": True, "github_checked": False}))
        self.assertEqual(a["q3"]["answer"], checklist.UNSURE)
        self.assertEqual(a["result"], "maybe")

    def test_old_record_without_field_still_passes(self):
        self.assertEqual(checklist.answer(_lead(self.J, kb={"checked": True}))["result"], "pass")


# ---------------------------------------------------------------- knownbug
class FakeGH:
    offline = False
    disabled_reason = ""

    def __init__(self, advs=(), glob_ok=True):
        self.advs, self.glob_ok, self.last_status = advs, glob_ok, 200

    def repo_advisories(self, repo):
        return self.advs

    def get(self, url):
        if self.glob_ok:
            self.last_status = 200
            return []
        self.last_status = 0
        return None


class KnownBug(unittest.TestCase):
    def _check(self, gh):
        return knownbug.check("facebook/x", "ci.pwn-request", "ci", "a.py", gh=gh, post=lambda u, b: {"vulns": []})

    def test_all_ok(self):
        r = self._check(FakeGH([]))
        self.assertTrue(r["checked"] and r["github_checked"])

    def test_repo_lookup_failed(self):
        r = self._check(FakeGH(None))
        self.assertFalse(r["github_checked"])
        self.assertTrue(r["checked"])            # OSV worked
        self.assertTrue(r["errors"])

    def test_global_lookup_failed(self):
        r = self._check(FakeGH([], glob_ok=False))
        self.assertFalse(r["github_checked"])

    def test_global_404_is_fine(self):
        g = FakeGH([], glob_ok=False)
        g.get = lambda url: (setattr(g, "last_status", 404), None)[1]
        self.assertTrue(self._check(g)["github_checked"])


# ---------------------------------------------------------------- common: state files, env
class StateFiles(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())

    def test_missing_gives_default(self):
        self.assertEqual(common.load_json(self.d / "no.json", {"a": 1}), {"a": 1})

    def test_corrupt_gives_default_not_crash(self):
        p = self.d / "s.json"
        p.write_text('{"cut off')
        self.assertEqual(common.load_json(p, {}), {})

    def test_save_is_atomic_and_leaves_no_temp(self):
        p = self.d / "s.json"
        common.save_json(p, {"x": [1, 2]})
        self.assertEqual(json.loads(p.read_text()), {"x": [1, 2]})
        self.assertEqual([f.name for f in self.d.iterdir()], ["s.json"])

    def test_failed_save_keeps_old_file(self):
        p = self.d / "s.json"
        common.save_json(p, {"ok": 1})
        with self.assertRaises(TypeError):
            common.save_json(p, {"bad": object()})
        self.assertEqual(json.loads(p.read_text()), {"ok": 1})
        self.assertEqual([f.name for f in self.d.iterdir()], ["s.json"])


class ToolEnv(unittest.TestCase):
    def test_secrets_not_passed_to_tools(self):
        env = {"GITHUB_TOKEN": "a", "GROQ_API_KEY3": "b", "CLOUDFLARE_API_KEY": "c", "IMPORT_KICK_TOKEN": "d",
               "SCAN_PAT": "e", "AGE_PRIVATE_KEY": "f", "MY_PAT": "g", "HOME": "/root", "PATH": os.environ["PATH"]}
        with mock.patch.dict("os.environ", env, clear=True):
            out = common.run(["env"]).stdout
        for k in ("GITHUB_TOKEN", "GROQ_API_KEY3", "CLOUDFLARE_API_KEY", "IMPORT_KICK_TOKEN", "SCAN_PAT",
                  "AGE_PRIVATE_KEY", "MY_PAT"):
            self.assertNotIn(k + "=", out)
        self.assertIn("HOME=/root", out)

    def test_missing_tool_and_timeout(self):
        self.assertEqual(common.run(["no-such-tool-xyz"]).returncode, 127)
        self.assertEqual(common.run(["sleep", "5"], timeout=1).returncode, 124)


# ---------------------------------------------------------------- learn
class LearnFile(unittest.TestCase):
    def test_unreadable_file_not_overwritten(self):
        from scanner import learn
        d = Path(tempfile.mkdtemp())
        p = d / "learned.toml"
        p.write_text("[[rule]\nbroken = ")
        learn.merge_and_write([{"id": "x", "enabled": True}], p)
        self.assertEqual(p.read_text(), "[[rule]\nbroken = ")   # the user's edits stay for them to fix


# ---------------------------------------------------------------- budget
class BudgetCarry(unittest.TestCase):
    def test_future_dry_carried_past_midnight_past_one_dropped(self):
        now = dt.datetime.now(dt.timezone.utc)
        st = {"token_ledger": {"date": "2000-01-01", "used": {"groq": 5}, "dry": ["groq", "groq2"],
                               "dry_until": {"groq": (now + dt.timedelta(hours=1)).isoformat(),
                                             "groq2": (now - dt.timedelta(hours=1)).isoformat()}}}
        b = budget.TokenBudget(st, {}, "code-scan")
        self.assertEqual(st["token_ledger"]["dry"], ["groq"])
        self.assertEqual(st["token_ledger"]["used"], {})
        self.assertFalse(b.can_spend("groq", 1))
        self.assertTrue(b.can_spend("groq2", 1))

    def test_odd_old_ledger_starts_clean(self):
        st = {"token_ledger": {"date": "2000-01-01", "dry_until": "garbage"}}
        budget.TokenBudget(st, {}, "code-scan")
        self.assertEqual(st["token_ledger"]["dry"], [])


# ---------------------------------------------------------------- report
class IssueSize(unittest.TestCase):
    def test_small_body_unchanged(self):
        self.assertEqual(report._fit_issue("abc\n<!-- fp:1 -->", "<!-- fp:1 -->"), "abc\n<!-- fp:1 -->")

    def test_huge_body_keeps_marker(self):
        m = "<!-- fp:abc rule:x -->"
        out = report._fit_issue("x" * 100000 + "\n" + m, m)
        self.assertLessEqual(len(out), 64000)
        self.assertTrue(out.rstrip().endswith(m))
        self.assertIn("cut to fit", out)


# ---------------------------------------------------------------- health
NOW = dt.datetime(2026, 12, 14, 20, 0, tzinfo=dt.timezone.utc)


class HealthImport(unittest.TestCase):
    def test_api_failure_is_unknown_not_never_ran(self):
        g = mock.MagicMock()
        g.get.return_value = None
        self.assertIsNone(health.last_import_run(g, "o/r"))

    def test_no_runs_is_empty(self):
        g = mock.MagicMock()
        g.get.return_value = {"workflow_runs": []}
        self.assertEqual(health.last_import_run(g, "o/r"), "")

    def test_run_time(self):
        g = mock.MagicMock()
        g.get.return_value = {"workflow_runs": [{"created_at": "2026-12-14T19:00:00Z"}]}
        self.assertEqual(health.last_import_run(g, "o/r"), "2026-12-14T19:00:00Z")

    def test_unknown_gives_no_never_ran_alert(self):
        d = Path(tempfile.mkdtemp())
        self.assertEqual(health.import_problems(d, {}, {}, NOW, None), [])

    def test_new_drop_names_still_dated(self):
        t = health._drop_time("drop-20261214T101500Z-a1b2c3.age")
        self.assertEqual(t, dt.datetime(2026, 12, 14, 10, 15, tzinfo=dt.timezone.utc))
        self.assertIsNotNone(health._drop_time("drop-20261214T101500Z.age"))   # older names too
        self.assertIsNone(health._drop_time("junk.age"))

    def test_recent_bad_drops_reported_old_ones_not(self):
        d = Path(tempfile.mkdtemp())
        st = {"bad_drops": ["drop-20261213T101500Z-a1b2c3.age", "drop-20261101T000000Z.age", "junk.age"]}
        probs = health.import_problems(d, st, {}, NOW, "2026-12-14T19:00:00Z")
        self.assertEqual(len(probs), 1)
        self.assertIn("1 drop from the last 7 days", probs[0])
        self.assertEqual(health.import_problems(d, {}, {}, NOW, "2026-12-14T19:00:00Z"), [])

    def test_alert_failure_fails_the_run(self):
        g = mock.MagicMock()
        g.labeled_issues.return_value = []
        g.create_issue.return_value = None
        self.assertEqual(health.report(g, "o/r", ["x"], NOW), "create failed")
        g.labeled_issues.return_value = [{"state": "open", "body": "<!-- health-alert -->", "number": 3,
                                          "created_at": "2026-12-01", "updated_at": "2026-12-01"}]
        g._req.return_value = (None, {})
        self.assertEqual(health.report(g, "o/r", ["x"], NOW), "comment failed")
        g._req.return_value = ({"id": 1}, {})
        self.assertEqual(health.report(g, "o/r", ["x"], NOW), "commented #3")


# ---------------------------------------------------------------- encrypt_out names
class DropNames(unittest.TestCase):
    def test_two_drops_same_second_both_kept(self):
        import shutil
        import subprocess
        import sys
        if not shutil.which("age") or not shutil.which("age-keygen"):
            self.skipTest("needs age")
        d = Path(tempfile.mkdtemp())
        subprocess.run(["age-keygen", "-o", str(d / "k")], capture_output=True, check=True)
        pub = subprocess.run(["age-keygen", "-y", str(d / "k")], capture_output=True, text=True).stdout
        (d / "pub.txt").write_text(pub)
        (d / "rep").mkdir()
        (d / "rep" / "a.txt").write_text("x")
        fixed = dt.datetime(2026, 12, 14, 10, 0, 0, tzinfo=dt.timezone.utc)
        from scanner import encrypt_out
        with mock.patch.object(encrypt_out.dt, "datetime") as m:
            m.now.return_value = fixed
            for _ in range(2):
                with mock.patch.object(sys, "argv", ["x", str(d / "rep"), str(d / "pub.txt"), str(d / "drops")]):
                    self.assertEqual(encrypt_out.main(), 0)
        names = sorted(p.name for p in (d / "drops").iterdir())
        self.assertEqual(len(names), 2)
        for n in names:
            self.assertTrue(n.startswith("drop-20261214T100000Z-"), n)
            self.assertEqual(health._drop_time(n), fixed)


# ---------------------------------------------------------------- import_kick token alert
class TokenAlert(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict("os.environ", {"ALERT_REPO": "o/pub", "ALERT_TOKEN": "t"})
        p.start()
        self.addCleanup(p.stop)
        self.g = mock.MagicMock()
        self.g.last_status = 200
        self.g.paginate.return_value = []

    def test_refused_opens_one(self):
        self.assertEqual(import_kick.token_alert(False, 401, self.g), "opened")
        self.g.create_issue.assert_called_once()
        body = self.g.create_issue.call_args.args[2]
        self.assertIn(import_kick.TOKEN_MARK, body)

    def test_already_open_no_duplicate(self):
        self.g.paginate.return_value = [{"number": 9, "body": "x " + import_kick.TOKEN_MARK}]
        self.assertEqual(import_kick.token_alert(False, 403, self.g), "none")
        self.g.create_issue.assert_not_called()

    def test_works_again_closes(self):
        self.g.paginate.return_value = [{"number": 9, "body": import_kick.TOKEN_MARK}]
        self.assertEqual(import_kick.token_alert(True, 204, self.g), "closed")
        self.g._req.assert_called_once()

    def test_network_trouble_never_alerts(self):
        for st in (0, 500, 502):
            self.assertEqual(import_kick.token_alert(False, st, self.g), "unknown")
        self.g.create_issue.assert_not_called()

    def test_cant_list_issues_never_opens(self):
        self.g.last_status = 0
        self.assertEqual(import_kick.token_alert(False, 401, self.g), "unknown")
        self.g.create_issue.assert_not_called()

    def test_no_alert_repo(self):
        with mock.patch.dict("os.environ", {"ALERT_REPO": ""}):
            self.assertEqual(import_kick.token_alert(False, 401), "no alert repo")



# ---------------------------------------------------------------- scan.py: backlog set-aside, still_present
class ScanAttempts(unittest.TestCase):
    def test_counts_then_sets_aside_after_max(self):
        import scan
        st = {}
        for _ in range(3):
            self.assertTrue(scan.take_scan_attempt(st, "o/big", 3))
        self.assertEqual(st["scan_attempts"]["o/big"], 3)
        self.assertFalse(scan.take_scan_attempt(st, "o/big", 3))   # 4th time: set aside
        self.assertIn("o/big", st["deepread_done"])
        self.assertIn("o/big", st["scan_set_aside"])
        self.assertNotIn("o/big", st["scan_attempts"])

    def test_other_repos_unaffected_and_no_double_done(self):
        import scan
        st = {"scan_attempts": {"o/a": 5}, "deepread_done": ["o/a"]}
        self.assertFalse(scan.take_scan_attempt(st, "o/a", 3))
        self.assertEqual(st["deepread_done"].count("o/a"), 1)
        self.assertTrue(scan.take_scan_attempt(st, "o/b", 3))
        self.assertEqual(st["scan_attempts"], {"o/b": 1})

    def test_junk_count_treated_as_zero(self):
        import scan
        st = {"scan_attempts": {"o/a": None}}
        self.assertTrue(scan.take_scan_attempt(st, "o/a", 3))


class StillPresent(unittest.TestCase):
    def _f(self):
        f = H.F()
        f.line = 1
        return f

    def test_api_off_keeps_lead(self):
        import scan
        g = GitHub(token="t")
        g.disabled_reason = "rate-limit"
        f = self._f()
        self.assertTrue(scan.still_present(g, f, {(f.repo, f.path): "on: pull_request_target"}))

    def test_404_drops_lead_error_keeps_it(self):
        import scan
        f = self._f()
        g = GitHub(token="t")
        with mock.patch("urllib.request.urlopen", side_effect=_http_err(404)):
            self.assertFalse(scan.still_present(g, f, {(f.repo, f.path): "x"}))
        g2 = GitHub(token="t")
        with mock.patch("urllib.request.urlopen", side_effect=_http_err(500)), mock.patch("time.sleep"):
            self.assertTrue(scan.still_present(g2, f, {(f.repo, f.path): "x"}))

    def test_stale_404_from_earlier_call_not_reused(self):
        import scan
        f = self._f()
        g = GitHub(token="t")
        g.last_status = 404
        with mock.patch("urllib.request.urlopen", side_effect=OSError("down")), mock.patch("time.sleep"):
            self.assertTrue(scan.still_present(g, f, {(f.repo, f.path): "x"}))


# ---------------------------------------------------------------- fixdiff
class FixDiff(unittest.TestCase):
    def _api(self, shas):
        a = mock.MagicMock()
        a.offline, a.disabled_reason = False, ""
        a.paginate.return_value = [{"sha": s, "commit": {"message": "Fix XSS in renderer"}} for s in shas]
        return a

    def test_each_commit_own_fingerprint_and_seen_once(self):
        from scanner import fixdiff
        st = {}
        out = fixdiff.check(self._api(["a" * 40, "b" * 40]), "o/r", st)
        self.assertEqual(len({f.fingerprint for f in out}), 2)
        self.assertEqual(fixdiff.check(self._api(["a" * 40]), "o/r", st), [])

    def test_keeps_newest_not_hex_order(self):
        from scanner import fixdiff
        st = {"fixdiff_seen": [f"{i:040x}" for i in range(4000)]}
        fixdiff.check(self._api(["0" * 39 + "z"]), "o/r", st)
        self.assertEqual(len(st["fixdiff_seen"]), 4000)
        self.assertEqual(st["fixdiff_seen"][-1], "0" * 39 + "z")
        self.assertNotIn(f"{0:040x}", st["fixdiff_seen"])       # the oldest one went

    def test_api_off_does_nothing(self):
        from scanner import fixdiff
        a = self._api(["a" * 40])
        a.disabled_reason = "network"
        self.assertEqual(fixdiff.check(a, "o/r", {}), [])


# ---------------------------------------------------------------- dependency confusion parsing
class DepConfParsing(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())

    def test_odd_package_json_shapes(self):
        from scanner import depconf, depconfusion
        for txt in ("[]", "null", '"x"', '{"dependencies": []}', '{"dependencies": "x"}', "{bad", "[" * 5000):
            (self.d / "package.json").write_text(txt)
            self.assertEqual(depconf._npm_deps(self.d, "package.json"), [], txt[:20])
            self.assertIsInstance(depconf._local_package_names(self.d, ["package.json"]), set)
        self.assertEqual(depconfusion._npm_names([]), [])
        self.assertEqual(depconfusion._npm_names({"dependencies": None}), [])

    def test_normal_package_json_still_read(self):
        from scanner import depconf
        (self.d / "package.json").write_text('{"name": "me", "dependencies": {"@acme/x": "1.0.0"}}')
        self.assertIn("@acme/x", [n for n, _ in depconf._npm_deps(self.d, "package.json")])
        self.assertIn("me", depconf._local_package_names(self.d, ["package.json"]))

    def test_npm_scope_unknown_is_not_unclaimed(self):
        from scanner import depconf
        with mock.patch.object(depconf, "_exists", side_effect=[None, False]):
            self.assertIsNone(depconf.npm_scope_exists("@acme"))
        with mock.patch.object(depconf, "_exists", side_effect=[False, False]):
            self.assertFalse(depconf.npm_scope_exists("@acme"))
        with mock.patch.object(depconf, "_exists", side_effect=[False, True]):
            self.assertTrue(depconf.npm_scope_exists("@acme"))
        with mock.patch.object(depconf, "_exists", side_effect=[True]):
            self.assertTrue(depconf.npm_scope_exists("@acme"))


# ---------------------------------------------------------------- liveness alert
class Heartbeat(unittest.TestCase):
    def _run(self, issues, status=200):
        from scanner import check_heartbeat
        d = Path(tempfile.mkdtemp())
        (d / "heartbeat.txt").write_text("2026-01-01T00:00:00Z\n")      # very stale
        g = mock.MagicMock()
        g.labeled_issues.return_value = issues
        g.last_status = status
        with mock.patch.object(check_heartbeat, "GitHub", return_value=g), \
                mock.patch.dict("os.environ", {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r"}), \
                mock.patch("sys.argv", ["x", str(d), "6"]):
            check_heartbeat.main()
        return g

    def test_stale_opens_alert(self):
        self.assertEqual(self._run([]).create_issue.call_count, 1)

    def test_open_alert_not_duplicated(self):
        g = self._run([{"state": "open", "body": "x\n<!-- heartbeat-alert:heartbeat.txt -->"}])
        g.create_issue.assert_not_called()

    def test_closed_alert_does_not_silence(self):
        g = self._run([{"state": "closed", "body": "<!-- heartbeat-alert:heartbeat.txt -->"}])
        self.assertEqual(g.create_issue.call_count, 1)

    def test_list_failure_opens_nothing(self):
        self._run([], status=0).create_issue.assert_not_called()


# ---------------------------------------------------------------- import judge queue / noisy retry
class ImportQueue(unittest.TestCase):
    def test_since_kept_across_requeue(self):
        from scanner import importjudge as ij
        st = {}
        ij.queue_unjudged(st, {"fingerprint": "f1"}, "r", "x", since="2026-12-01T00:00:00Z")
        self.assertEqual(st["unjudged"]["f1"]["since"], "2026-12-01T00:00:00Z")
        ij.queue_unjudged(st, {"fingerprint": "f2"}, "r", "x")
        self.assertTrue(st["unjudged"]["f2"]["since"].startswith("20"))
        ij.queue_unjudged(st, {"fingerprint": ""}, "r", "x")
        self.assertEqual(len(st["unjudged"]), 2)

    def test_muted_rule_gets_fresh_trial(self):
        from scanner import importjudge as ij
        old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=61)).isoformat()
        new = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=5)).isoformat()
        st = {"noisy_off": {"a.rule": {"since": old}, "b.rule": {"since": new}}}
        ij.update_noisy([], st, {"noisy": {"enabled": True, "retry_days": 60}})
        self.assertNotIn("a.rule", st["noisy_off"])
        self.assertIn("b.rule", st["noisy_off"])

    def test_retry_zero_never_unmutes(self):
        from scanner import importjudge as ij
        old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=400)).isoformat()
        st = {"noisy_off": {"a.rule": {"since": old}}}
        ij.update_noisy([], st, {"noisy": {"enabled": True, "retry_days": 0}})
        self.assertIn("a.rule", st["noisy_off"])


class JobGuard(unittest.TestCase):
    def test_guard_forms(self):
        from scanner.facts import _is_guard
        self.assertTrue(_is_guard("github.event.pull_request.head.repo.full_name == github.repository"))
        self.assertTrue(_is_guard("contains(fromJSON('[1]'), github.event.comment.author_association)"))
        self.assertTrue(_is_guard("github.event.pull_request.author_association == 'MEMBER' || "
                                  "github.event.pull_request.author_association == 'OWNER'"))
        self.assertTrue(_is_guard("${{ github.actor == 'alice' && github.event_name == 'pull_request_target' }}"))
        self.assertFalse(_is_guard("github.actor == 'alice' || github.event_name == 'pull_request_target'"))
        self.assertFalse(_is_guard("always()"))
        self.assertFalse(_is_guard(""))
        self.assertFalse(_is_guard("github.actor == 'dependabot[bot]'"))


class OrgSplit(unittest.TestCase):
    @staticmethod
    def _page(data):
        r = _resp(data)
        r.headers = {}
        return r

    def test_org_listing_failed_uses_other_listings(self):
        g = GitHub(token="t")
        with mock.patch("urllib.request.urlopen",
                        side_effect=[_http_err(500)] * 3 + [_http_err(500)] * 3 +
                        [self._page({"items": [{"full_name": "facebook/react"}]})]), mock.patch("time.sleep"):
            out = g.org_repos("facebook", limit=50)
        self.assertEqual([r["full_name"] for r in out], ["facebook/react"])
        self.assertEqual(g.last_status, 200)
        self.assertEqual(g.list_sources, {"org": 0, "user": 0, "search": 1})

    def test_short_listing_merged_without_duplicates(self):
        g = GitHub(token="t")
        org = [{"full_name": "facebook/facebook.github.io"}]
        user = [{"full_name": "facebook/react"}, {"full_name": "facebook/facebook.github.io"}]
        search = {"items": [{"full_name": "facebook/react"}, {"full_name": "facebook/folly"},
                            {"full_name": "someoneelse/react"}]}
        with mock.patch("urllib.request.urlopen",
                        side_effect=[self._page(org), self._page(user), self._page(search)]):
            out = g.org_repos("facebook")
        self.assertEqual([r["full_name"] for r in out],
                         ["facebook/facebook.github.io", "facebook/react", "facebook/folly"])
        self.assertEqual(g.list_sources["org"], 1)

    def test_full_listing_no_extra_calls(self):
        g = GitHub(token="t")
        many = [{"full_name": f"facebook/r{i}"} for i in range(40)]
        with mock.patch("urllib.request.urlopen", side_effect=[self._page(many)]) as m:
            self.assertEqual(len(g.org_repos("facebook")), 40)
        self.assertEqual(m.call_count, 1)

    def test_user_listing_enough_skips_search(self):
        g = GitHub(token="t")
        user = [{"full_name": f"facebook/r{i}"} for i in range(70)]
        with mock.patch("urllib.request.urlopen", side_effect=[self._page([]), self._page(user)]) as m:
            self.assertEqual(len(g.org_repos("facebook")), 70)
        self.assertEqual(m.call_count, 2)

    def test_limit_kept(self):
        g = GitHub(token="t")
        user = [{"full_name": f"facebook/r{i}"} for i in range(20)]
        search = {"items": [{"full_name": f"facebook/s{i}"} for i in range(20)]}
        with mock.patch("urllib.request.urlopen",
                        side_effect=[self._page([]), self._page(user), self._page(search)]):
            self.assertEqual(len(g.org_repos("facebook", limit=25)), 25)

    def test_progress_counts_own_orgs(self):
        from scanner import write_progress
        d = Path(tempfile.mkdtemp())
        (d / "state").mkdir()
        fr = [f"facebookresearch/a{i}" for i in range(1000)]
        ml = [f"meta-llama/b{i}" for i in range(10)]
        fi = [f"facebookincubator/c{i}" for i in range(90)]
        (d / "state" / "s.json").write_text(json.dumps({
            "org_repos": {"facebookresearch": fr, "meta-llama": ml, "facebookincubator": fi},
            "deepread_done": fr[:200] + ml[:5] + fi[:45]}))
        (d / "config.toml").write_text('[scope]\neligible_orgs = ["facebookresearch", "meta-llama", "facebookincubator"]\n')
        cwd = os.getcwd()
        try:
            os.chdir(d)
            with mock.patch.dict("os.environ", {"STATE_FILE": "s.json", "PROGRESS_FILE": "p.txt",
                                                "ORGS": "facebookincubator,meta-llama"}):
                write_progress.main()
            self.assertIn("50/100 ", (d / "p.txt").read_text())
            with mock.patch.dict("os.environ", {"STATE_FILE": "s.json", "PROGRESS_FILE": "p.txt", "ORGS": ""}):
                write_progress.main()
            self.assertIn("250/1100 ", (d / "p.txt").read_text())
            (d / "state" / "s.json").write_text("{not json")
            with mock.patch.dict("os.environ", {"STATE_FILE": "s.json", "PROGRESS_FILE": "p.txt"}):
                write_progress.main()
            self.assertIn("progress: n/a", (d / "p.txt").read_text())
        finally:
            os.chdir(cwd)


class Backlog(unittest.TestCase):
    CFG = {"scope": {"eligible_orgs": ["facebook", "facebookresearch", "meta-llama", "facebookincubator"]},
           "orgs": {"watch": ["facebookincubator", "meta-llama"]}}
    ST = {"org_repos": {"facebookresearch": ["facebookresearch/a", "facebookresearch/b"],
                        "facebookincubator": ["facebookincubator/c"], "meta-llama": ["meta-llama/d"],
                        "other": ["other/e"]},
          "deepread_done": ["meta-llama/d"]}

    def test_split_pipeline_only_own_orgs(self):
        import scan
        with mock.patch.dict("os.environ", {"ORGS": "facebookincubator,meta-llama"}):
            c = scan.backlog_candidates(self.ST, self.CFG, ["facebook/react", "meta-llama/x"], ["meta-llama/new"])
        self.assertEqual(c, ["meta-llama/x", "facebookincubator/c", "meta-llama/new"])

    def test_unsplit_takes_all_eligible(self):
        import scan
        with mock.patch.dict("os.environ", {"ORGS": ""}):
            c = scan.backlog_candidates(self.ST, self.CFG, ["facebook/react"], [])
        self.assertEqual(c[0], "facebook/react")
        self.assertEqual(sorted(c[1:]), ["facebookincubator/c", "facebookresearch/a", "facebookresearch/b"])

    def test_targets_first_done_skipped_no_dupes(self):
        import scan
        with mock.patch.dict("os.environ", {"ORGS": "facebookincubator,meta-llama"}):
            c = scan.backlog_candidates(self.ST, self.CFG, ["facebookincubator/c"], ["facebookincubator/c", "meta-llama/d"])
        self.assertEqual(c, ["facebookincubator/c"])


if __name__ == "__main__":
    unittest.main()


class CondaListNotPip(unittest.TestCase):
    MMCSG = ["omegaconf", "hydra-core", "pytorch", "pytorch-cuda=12.1", "torchaudio", "pysoundfile",
             "sentencepiece", "pybind11", "folly==2024.02.12.00", "eigen==3.4.0", "icu", "glog==0.6.0"]

    def test_lone_equals_stops_pip(self):
        from scanner.depconf import requirements_problem as rp
        self.assertEqual(rp(self.MMCSG), (4, "pytorch-cuda=12.1"))
        for bad in ("a=1", "a=>1", "a =1.0"):
            self.assertIsNotNone(rp([bad]), bad)

    def test_valid_operators_still_read(self):
        from scanner.depconf import requirements_problem as rp
        for ok in ("a==1", "a>=1,<2", "a ~= 1.0", "a===1", "a<2", "a>1", "a<=1", "a!=1", "a==1.*",
                   "a (>=1.0)", "a[x]==1; python_version<'3.9'", "a; sys_platform=='linux'",
                   "a==1 --hash=sha256:ab", "a @ https://x/y.whl", "numpy", "install==1.3.5"):
            self.assertIsNone(rp([ok]), ok)

    def test_conda_list_gives_no_names(self):
        from scanner.depconf import _python_deps
        d = Path(tempfile.mkdtemp())
        (d / "requirements.txt").write_text("\n".join(self.MMCSG) + "\n")
        self.assertEqual(_python_deps(d, "requirements.txt"), ([], False))
        (d / "requirements.txt").write_text("hydra-core==1.3.2\ninstall==1.3.5\n")
        names = [n for n, _ in _python_deps(d, "requirements.txt")[0]]
        self.assertIn("install", names)


class OrgCoverage(unittest.TestCase):
    """Every org in scope is worked by exactly one scan pipeline, and every fixed target is in scope."""
    ROOT = Path(__file__).resolve().parent.parent

    def _orgs(self, wf):
        p = self.ROOT / ".github" / "workflows" / wf
        if not p.exists():
            self.skipTest("workflows live in the public repo")
        import re
        m = re.search(r'^\s*ORGS:\s*"([^"]*)"', p.read_text(), re.M)
        self.assertIsNotNone(m, wf)
        return {o.strip().lower() for o in m.group(1).split(",") if o.strip()}

    def test_pipelines_split_scope_exactly(self):
        import tomllib
        cfg = tomllib.loads((self.ROOT / "config.toml").read_text())
        elig = {o.lower() for o in cfg["scope"]["eligible_orgs"]}
        watch = {o.lower() for o in cfg["orgs"]["watch"]}
        main, fb = self._orgs("code-scan.yml"), self._orgs("code-scan-facebook.yml")
        self.assertFalse(main & fb, "an org is scanned by both pipelines")
        self.assertEqual(main | fb, elig)
        self.assertEqual(watch, elig)
        self.assertIn("meta", main)          # where Meta moved the facebook org's repos in 2026
        self.assertNotIn("react", elig)      # React moved to the React Foundation, not Meta
        self.assertEqual(set(cfg["orgs"]["weight"]), elig)

    def test_targets_in_scope_and_not_old_facebook_names(self):
        import tomllib
        cfg = tomllib.loads((self.ROOT / "config.toml").read_text())
        elig = {o.lower() for o in cfg["scope"]["eligible_orgs"]}
        tg = tomllib.loads((self.ROOT / "targets.toml").read_text())["target"]
        for t in tg:
            self.assertIn(t["repo"].split("/")[0].lower(), elig, t["repo"])
        names = {t["repo"] for t in tg}
        for moved in ("facebook/folly", "facebook/proxygen", "facebook/wangle"):
            self.assertNotIn(moved, names)


class ScopeList(unittest.TestCase):
    """Q3 can be "yes" only for orgs on Meta's scope page (github.com/facebook, github.com/facebookincubator,
    and github.com/meta where the facebook repos moved)."""
    CHECKS = {"fork_can_trigger": True, "attacker_code_executes": True, "secrets_or_write_token": True}

    def _a(self, repo, **ev):
        from scanner import checklist
        from tests.helpers import F
        e = {"facts": {"kind": "ci", "checks": dict(self.CHECKS)},
             "known_bug": {"checked": True, "known": False, "matches": []}}
        e.update(ev)
        f = F(repo=repo, evidence=e)
        f.ai = {"judge": {"verdict": "yes", "outsider_can_trigger": True, "confidence": 0.9, "reason": "r"}}
        return checklist.answer(f)

    def test_listed_orgs_pass(self):
        for repo in ("facebook/x", "facebookincubator/x", "meta/folly", "Facebook/X"):
            a = self._a(repo)
            self.assertEqual(a["q3"]["answer"], "yes", repo)
            self.assertEqual(a["result"], "pass", repo)
        self.assertIn("moved", self._a("meta/folly")["q3"]["why"])

    def test_unlisted_meta_orgs_are_maybe(self):
        for repo in ("facebookresearch/fairo", "meta-llama/llama-stack"):
            a = self._a(repo)
            self.assertEqual(a["q3"]["answer"], "unsure", repo)
            self.assertEqual(a["result"], "maybe", repo)
            self.assertIn("ask Meta", a["q3"]["why"])

    def test_not_meta_and_known_still_no(self):
        a = self._a("someone/else", out_of_scope_cap=60)
        self.assertEqual(a["q3"]["answer"], "no")
        a = self._a("facebookresearch/x", known_bug={"checked": True, "known": True, "matches": [{"id": "GHSA-1"}]})
        self.assertEqual(a["q3"]["answer"], "no")
        self.assertEqual(self._a("", )["q3"]["answer"], "unsure")

    def test_listed_orgs_config_and_fallback(self):
        import tomllib
        from scanner import checklist
        root = Path(__file__).resolve().parent.parent
        cfg = tomllib.loads((root / "config.toml").read_text())
        listed = {o.lower() for o in cfg["scope"]["listed_orgs"]}
        self.assertEqual(listed, {"facebook", "facebookincubator", "meta"})
        self.assertTrue(listed <= {o.lower() for o in cfg["scope"]["eligible_orgs"]})
        old = checklist._LISTED_CACHE
        try:
            for bad in (ValueError("broken toml"), {"scope": {"listed_orgs": "facebook"}}, {"scope": {}}):
                checklist._LISTED_CACHE = None
                side = {"side_effect": bad} if isinstance(bad, Exception) else {"return_value": bad}
                with mock.patch("tomllib.loads", **side):
                    self.assertEqual(checklist.listed_orgs(), set(checklist.DEFAULT_LISTED))
        finally:
            checklist._LISTED_CACHE = old

    def test_backlog_puts_listed_orgs_first(self):
        import scan
        st = {"org_repos": {"facebookresearch": ["facebookresearch/big"], "meta": ["meta/small"]},
              "repo_value": {"facebookresearch/big": 99, "meta/small": 1}}
        cfg = {"scope": {"eligible_orgs": ["meta", "facebookresearch"]},
               "orgs": {"watch": ["meta", "facebookresearch"]}}
        with mock.patch.dict("os.environ", {"ORGS": "meta,facebookresearch"}):
            self.assertEqual(scan.backlog_candidates(st, cfg, [], []), ["meta/small", "facebookresearch/big"])
