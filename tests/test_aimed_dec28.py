"""Dec 28: the aimed AI read pass, model tiers, the watch list reaching the review pack, and the
weekly search for copies of confirmed bug code. No network: GitHub, raw files and the AI are stubbed."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import scan  # noqa: E402
from scanner import deepread, review_pack, variants  # noqa: E402
from scanner.common import Finding  # noqa: E402

WF = ("on:\n  pull_request_target:\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n"
      "          ref: ${{ github.event.pull_request.head.sha }}\n      - run: make\n        env:\n"
      "          T: ${{ secrets.DEPLOY }}\n")
FILES = {".github/workflows/preview.yml": WF,
         "server/api/routes.py": "from flask import request\n@app.post('/x')\ndef x():\n    os.system(request.args['c'])\n",
         "src/util/strings.py": "def pad(s):\n    return s\n",
         "tests/test_x.py": "os.system('x')\n"}


class FakeReader:
    """Stands in for DeepReader: counts reads per tier, returns one AI finding for routes.py."""
    def __init__(self, big=True, small=True, max_files=20):
        self.enabled, self.max_files, self.files_done, self.max_bytes = True, max_files, 0, 20000
        self.left = {"big": big, "small": small}
        self.calls = []

    def can_read(self, tier="big", est=6000):
        return self.left.get(tier, False) and self.files_done < self.max_files

    def scan_file(self, repo, path, text, commit, user=None, tier="big"):
        self.files_done += 1
        self.calls.append((repo, path, tier, user))
        if path.endswith("routes.py"):
            return [Finding(repo=repo, rule="ai.command-injection", bug_class="Command injection", path=path, line=4,
                            commit=commit, severity="high", source="ai-deepread", message="x")]
        return []


def run_pass(state, reader, files=FILES, head="a" * 40, **kw):
    api = mock.Mock()
    api.get.return_value = {"tree": [{"type": "blob", "path": p, "sha": f"s-{p}", "size": len(t)} for p, t in files.items()]}
    found = []
    cfg = {"scope": {"eligible_orgs": ["meta"]}, "orgs": {"watch": ["meta"]}, "aimed": kw}
    with mock.patch.object(scan, "remote_head", return_value=head), \
            mock.patch.object(scan, "_fetch_raw", side_effect=lambda full, sha, rel: files[rel]), \
            mock.patch.object(scan, "save_json"), mock.patch.dict(os.environ, {"ORGS": ""}):
        n = scan.aimed_pass(api, cfg, state, {}, reader, {}, found.extend, limit_s=60)
    return n, found, api


class AimedPass(unittest.TestCase):
    def test_reads_risky_files_with_their_checklist(self):
        state = {"org_repos": {"meta": ["meta/a"]}}
        r = FakeReader()
        n, found, _ = run_pass(state, r)
        read = [c[1] for c in r.calls]
        self.assertEqual(sorted(read), [".github/workflows/preview.yml", "server/api/routes.py"])
        self.assertNotIn("tests/test_x.py", read)
        wf_call = next(c for c in r.calls if c[1].endswith("preview.yml"))
        self.assertIn("pull_request_target", wf_call[3])            # the CI checklist went with it
        self.assertEqual(wf_call[2], "big")
        self.assertEqual([f.rule for f in found], ["ai.command-injection"])
        self.assertEqual(found[0].evidence["aimed"]["kind"], "web")      # its checklist covers command injection too
        self.assertEqual(state["aimed_done"], {"meta/a": "a" * 40})
        self.assertEqual(n, 2)

    def test_unchanged_repo_and_files_cost_nothing(self):
        state = {"org_repos": {"meta": ["meta/a"]}}
        run_pass(state, FakeReader())
        r2 = FakeReader()
        n, _, api = run_pass(state, r2)
        self.assertEqual((n, r2.calls), (0, []))
        api.get.assert_not_called()                                   # same head: no tree call
        # a new head where only one file changed: only that file is read again
        files = dict(FILES)
        files["server/api/routes.py"] += "\n# changed\n"
        r3 = FakeReader()
        state2 = json.loads(json.dumps(state))
        api = mock.Mock()
        tree = [{"type": "blob", "path": p, "sha": f"s-{p}" + ("2" if p.endswith("routes.py") else ""), "size": len(t)}
                for p, t in files.items()]
        api.get.return_value = {"tree": tree}
        with mock.patch.object(scan, "remote_head", return_value="b" * 40), \
                mock.patch.object(scan, "_fetch_raw", side_effect=lambda full, sha, rel: files[rel]), \
                mock.patch.object(scan, "save_json"), mock.patch.dict(os.environ, {"ORGS": ""}):
            scan.aimed_pass(api, {"scope": {"eligible_orgs": ["meta"]}, "orgs": {"watch": ["meta"]}},
                            state2, {}, r3, {}, lambda f: None, limit_s=60)
        self.assertEqual([c[1] for c in r3.calls], ["server/api/routes.py"])

    def test_covered_repos_skip_the_network(self):
        state = {"org_repos": {"meta": ["meta/a"]}, "heads": {"meta/a": "a" * 40}, "aimed_done": {"meta/a": "a" * 40}}
        with mock.patch.object(scan, "remote_head") as rh:
            n, _, api = run_pass(state, FakeReader())
        self.assertEqual(n, 0)

    def test_quota_left_over_waits(self):
        state = {"org_repos": {"meta": ["meta/a"]}}
        r = FakeReader(max_files=1)
        run_pass(state, r)
        self.assertEqual(len(r.calls), 1)
        self.assertNotIn("meta/a", state.get("aimed_done", {}))      # the other risky file waits
        r2 = FakeReader()
        run_pass(state, r2)
        self.assertEqual(len(r2.calls), 1)
        self.assertIn("meta/a", state["aimed_done"])

    def test_no_quota_no_calls(self):
        state = {"org_repos": {"meta": ["meta/a"]}}
        r = FakeReader(big=False, small=False)
        n, _, api = run_pass(state, r)
        self.assertEqual((n, r.calls), (0, []))
        api.get.assert_not_called()

    def test_mid_risk_files_use_the_small_model(self):
        state = {"org_repos": {"meta": ["meta/a"]}}
        r = FakeReader()
        run_pass(state, r, big_model_points=99, small_model_points=3)
        self.assertTrue(r.calls)
        self.assertEqual({c[2] for c in r.calls}, {"small"})
        r2 = FakeReader(small=False)
        run_pass({"org_repos": {"meta": ["meta/a"]}}, r2, big_model_points=99, small_model_points=3)
        self.assertEqual(r2.calls, [])

    def test_listed_orgs_first_and_set_aside_skipped(self):
        state = {"org_repos": {"facebookresearch": ["facebookresearch/z"], "meta": ["meta/a", "meta/b"]},
                 "scan_set_aside": {"meta/b": 3}, "repo_value": {"facebookresearch/z": 99}}
        r = FakeReader()
        cfg_orgs = ["meta", "facebookresearch"]
        api = mock.Mock()
        api.get.return_value = {"tree": [{"type": "blob", "path": p, "sha": "s", "size": 10} for p in FILES]}
        order = []
        with mock.patch.object(scan, "remote_head", side_effect=lambda full: order.append(full) or "c" * 40), \
                mock.patch.object(scan, "_fetch_raw", side_effect=lambda full, sha, rel: FILES[rel]), \
                mock.patch.object(scan, "save_json"), mock.patch.dict(os.environ, {"ORGS": ""}):
            scan.aimed_pass(api, {"scope": {"eligible_orgs": cfg_orgs}, "orgs": {"watch": cfg_orgs}},
                            state, {}, r, {}, lambda f: None, limit_s=60)
        self.assertEqual(order, ["meta/a", "facebookresearch/z"])

    def test_off_switches(self):
        state = {"org_repos": {"meta": ["meta/a"]}}
        self.assertEqual(run_pass(state, FakeReader(), enabled=False)[0], 0)
        self.assertEqual(scan.aimed_pass(None, {}, state, {}, FakeReader(), {}, lambda f: None), 0)


class Tiers(unittest.TestCase):
    def test_small_providers_only_for_small_reads(self):
        with mock.patch.dict(os.environ, {"K1": "a", "K2": "b"}):
            dr = deepread.DeepReader({"enabled": True, "providers": [
                {"name": "big", "endpoint": "https://x", "model": "m1", "key_env": "K1"},
                {"name": "small", "endpoint": "https://x", "model": "m2", "key_env": "K2", "tier": "small"}]})
        self.assertEqual(dr._current().name, "big")                  # judging and writing: big only
        self.assertEqual(dr._current(tier="small").name, "small")
        dr.providers[0].exhausted = True
        self.assertIsNone(dr._current())                              # never falls back to the small model
        self.assertTrue(dr.exhausted("big"))
        self.assertFalse(dr.exhausted("small"))
        self.assertTrue(dr.can_read("small"))
        self.assertFalse(dr.can_read("big"))

    def test_scan_file_uses_the_given_prompt(self):
        with mock.patch.dict(os.environ, {"K1": "a"}):
            dr = deepread.DeepReader({"enabled": True, "seconds_between_calls": 0, "providers": [
                {"name": "big", "endpoint": "https://x", "model": "m1", "key_env": "K1"}]})
        seen = {}
        with mock.patch.object(dr, "_call", side_effect=lambda prov, user, **k: seen.update(user=user) or {"vulns": []}):
            dr.scan_file("o/r", "a.py", "x = 1\n", "c", user="CUSTOM PROMPT")
        self.assertEqual(seen["user"], "CUSTOM PROMPT")


class WatchPack(unittest.TestCase):
    def rows(self):
        base = {"repo": "meta/a", "line": 3, "severity": "high", "message": "m", "at": "2026-12-27"}
        return [dict(base, fp="1", path="a.py", rule="py.ssrf", score=60),
                dict(base, fp="2", path="k.pem", rule="secret.private-key", score=50),
                dict(base, fp="3", path="old.py", rule="py.ssrf", score=99, at="2026-11-01"),
                dict(base, fp="4", path="a.py", rule="py.ssrf", score=58)]

    def test_watch_md(self):
        md = review_pack.build_watch({"scan_watch": self.rows()}, today="2026-12-28")
        lines = [l for l in md.splitlines() if l[:2] in ("1.", "2.", "3.")]
        self.assertEqual(len(lines), 2)                               # old one out, duplicate merged
        self.assertIn("secret.private-key", lines[0])                 # key files are shown first
        self.assertIn("https://github.com/meta/a/blob/HEAD/k.pem#L3", lines[0])
        self.assertIn("Nothing on the watch list", review_pack.build_watch({}, today="2026-12-28"))

    def test_import_keeps_scan_watch(self):
        from scanner import import_drops
        st = {}
        for r in self.rows():
            import_drops._note_scan_watch(st, {"fingerprint": r["fp"], **r}, "2026-12-27")
        import_drops._note_scan_watch(st, {"fingerprint": "1", "repo": "x"}, "2026-12-27")    # same lead again
        self.assertEqual([r["fp"] for r in st["scan_watch"]], ["1", "2", "3", "4"])
        import_drops._note_scan_watch(st, {"repo": "x"}, "2026-12-27")                        # no fingerprint
        self.assertEqual(len(st["scan_watch"]), 4)


class Seeds(unittest.TestCase):
    def test_seed_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("# note\nsome_function_name(arg1, arg2)\n\n  another_distinct_line = 1\n")
        with mock.patch.dict(os.environ, {"VARIANT_SEEDS_FILE": fh.name}):
            self.assertEqual(scan.variant_seeds(), ["some_function_name(arg1, arg2)", "another_distinct_line = 1"])
        with mock.patch.dict(os.environ, {"VARIANT_SEEDS_FILE": "/nope/x.txt"}):
            self.assertEqual(scan.variant_seeds(), [])
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VARIANT_SEEDS_FILE", None)
            self.assertEqual(scan.variant_seeds(), [])

    def test_seed_hunt(self):
        gh = mock.Mock()
        gh.offline = False
        gh.search_code.return_value = [{"repository": {"full_name": "meta/b"}, "path": "x.php"}]
        gh.file_text.return_value = "a\nsome_function_name(arg1, arg2)\nb\n"
        with mock.patch.object(variants.time, "sleep"):
            out = variants.seed_hunt(gh, ["meta"], ["some_function_name(arg1, arg2)", "short"])
        self.assertEqual([(f.rule, f.repo, f.line) for f in out], [("variant.known-pattern", "meta/b", 2)])
        self.assertEqual(gh.search_code.call_count, 1)                # the short line is not searched
        gh.offline = True
        self.assertEqual(variants.seed_hunt(gh, ["meta"], ["some_function_name(arg1, arg2)"]), [])


if __name__ == "__main__":
    unittest.main()
