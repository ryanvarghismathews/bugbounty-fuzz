"""New takeover checks (Dec 23): crates.io / RubyGems names, Go module owners, download domains,
cloud buckets. All lookups are faked: no network."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scan
from scanner import facts, report, scoring, supplyext, tools
from scanner.common import load_toml
from tests.helpers import F


def repo(files: dict) -> Path:
    d = Path(tempfile.mkdtemp())
    for rel, text in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return d


def fake(free: set[str]):
    """Lookups where every name in `free` is unclaimed and everything else exists."""
    return {"crates": lambda n: n not in free, "gem": lambda n: n not in free,
            "go": lambda o: o not in free, "domain": lambda d: d not in free,
            "bucket": lambda k, n: n not in free}


def run_check(files: dict, free: set[str], budget: int = 400, cache: dict | None = None):
    d = repo(files)
    return supplyext.check("facebook/demo", d, list(files), list(files), "abc123", {} if cache is None else cache,
                           [budget], lookups=fake(free))


class Cargo(unittest.TestCase):
    TOML = """[package]
name = "demo"
[dependencies]
serde = "1"
ghost-crate = { version = "0.2" }
local = { path = "../local" }
fromgit = { git = "https://github.com/x/y" }
internal = { version = "1", registry = "corp" }
renamed = { package = "real-name", version = "1" }
shared = { workspace = true }
[target.'cfg(unix)'.dependencies]
unixonly = "0.1"
[dev-dependencies]
devdep = "2"
"""

    def test_reads_registry_deps_only(self):
        self.assertEqual(supplyext.cargo_deps(self.TOML),
                         ["serde", "ghost-crate", "real-name", "devdep", "unixonly"])

    def test_bad_toml_is_empty(self):
        self.assertEqual(supplyext.cargo_deps("[dependencies\nx="), [])

    def test_unclaimed_crate_is_a_finding(self):
        out = run_check({"Cargo.toml": self.TOML}, {"ghost-crate"})
        self.assertEqual(len(out), 1)
        f = out[0]
        self.assertEqual((f.rule, f.evidence["registry"], f.evidence["package"], f.line),
                         ("dep.confusion", "crates.io", "ghost-crate", 5))

    def test_all_claimed_no_finding(self):
        self.assertEqual(run_check({"Cargo.toml": self.TOML}, set()), [])

    def test_path_dep_never_looked_up(self):
        out = run_check({"Cargo.toml": self.TOML}, {"local", "fromgit", "internal", "shared"})
        self.assertEqual(out, [])


class Ruby(unittest.TestCase):
    def test_gemfile(self):
        lines = ['source "https://rubygems.org"', 'gem "rails", "~> 7"', "gem 'ghostgem'",
                 'gem "mine", path: "./mine"', 'gem "fork", git: "https://x/y"', '# gem "commented"',
                 'gem "old", :github => "a/b"']
        self.assertEqual(supplyext.gem_deps(lines), [("rails", 2), ("ghostgem", 3)])

    def test_gemspec(self):
        lines = ['s.add_dependency "faraday"', "s.add_development_dependency('ghost2', '~> 1')",
                 "s.add_runtime_dependency 'x'"]
        self.assertEqual([n for n, _ in supplyext.gem_deps(lines, gemspec=True)], ["faraday", "ghost2", "x"])

    def test_unclaimed_gem_finding(self):
        out = run_check({"Gemfile": "gem 'ghostgem'\ngem 'rails'\n"}, {"ghostgem"})
        self.assertEqual([(f.rule, f.evidence["registry"], f.evidence["package"]) for f in out],
                         [("dep.confusion", "RubyGems", "ghostgem")])


class Go(unittest.TestCase):
    GOMOD = """module github.com/facebook/demo

go 1.21

require (
\tgithub.com/goneuser/lib v1.2.3
\tgithub.com/stretchr/testify v1.8.0 // indirect
\tgolang.org/x/sys v0.1.0
\tgo.deadvanity.dev/tool v0.0.1
)
require github.com/other/one v1.0.0
"""

    def test_requires(self):
        mods = [m for m, _ in supplyext.go_requires(self.GOMOD.splitlines())]
        self.assertEqual(mods, ["github.com/goneuser/lib", "github.com/stretchr/testify", "golang.org/x/sys",
                                "go.deadvanity.dev/tool", "github.com/other/one"])

    def test_missing_owner_and_vanity_domain(self):
        out = run_check({"go.mod": self.GOMOD}, {"goneuser", "deadvanity.dev"})
        got = sorted((f.rule, f.evidence["package"]) for f in out)
        self.assertEqual(got, [("dep.confusion-domain", "deadvanity.dev"), ("dep.confusion-go", "github.com/goneuser")])

    def test_golang_org_never_checked(self):
        self.assertEqual(run_check({"go.mod": self.GOMOD}, {"golang.org"}), [])


class Domains(unittest.TestCase):
    def test_registrable_domain(self):
        cases = {"downloads.acme-tools.com": "acme-tools.com", "a.b.acme.co.uk": "acme.co.uk", "dl.foo.com": "", "127.0.0.1": "",
                 "localhost": "", "build.corp": "", "${HOST}.x.com": "", "example.com": "",
                 "myproj.github.io": "", "bucket.s3.amazonaws.com": "", "x.y.z.io": "z.io",
                 "ip6.arpa": "ip6.arpa", "noperiod": ""}
        for host, want in cases.items():
            self.assertEqual(supplyext.registrable_domain(host), want, host)

    def test_only_fetch_lines(self):
        lines = ["See https://docs.deadsite.com/ for docs",
                 "curl -sSL https://get.deadsite.com/install.sh | sh",
                 "pip install --extra-index-url https://pypi.oldcorp.io/simple pkg",
                 "wget http://127.0.0.1/x"]
        self.assertEqual(supplyext.domains_in(lines), [("deadsite.com", 2), ("oldcorp.io", 3)])

    def test_unregistered_download_domain_finding(self):
        out = run_check({"scripts/install.sh": "curl -fsSL https://dl.gonedomain.net/v1/tool.tgz | tar xz\n",
                         "README.md": "curl https://dl.gonedomain2.net/x\n"}, {"gonedomain.net", "gonedomain2.net"})
        self.assertEqual([(f.rule, f.path, f.evidence["package"]) for f in out],
                         [("dep.confusion-domain", "scripts/install.sh", "gonedomain.net")])

    def test_dockerfile_and_workflow(self):
        files = {"docker/Dockerfile.gpu": "ADD https://mirror.lostdomain.org/cuda.run /tmp/\n",
                 ".github/workflows/ci.yml": "steps:\n  - run: wget https://x.lostdomain2.org/a\n"}
        got = sorted(f.evidence["package"] for f in run_check(files, {"lostdomain.org", "lostdomain2.org"}))
        self.assertEqual(got, ["lostdomain.org", "lostdomain2.org"])


class Buckets(unittest.TestCase):
    def test_patterns(self):
        lines = ["aws s3 cp s3://fb-gone-models/w.pt .",
                 "url = 'https://fb-gone-data.s3.amazonaws.com/x.zip'",
                 "u = 'https://s3.us-west-2.amazonaws.com/fb-gone-west/a'",
                 "gsutil cp gs://fb-gone-gcs/x .",
                 "https://storage.googleapis.com/fb-gone-gcs2/file",
                 "s3://my-bucket/x", "s3://{bucket}/x", "gs://your-bucket-name/x", "s3://ab/x",
                 "s3://bucket-name/x", "s3://example-data/x", "s3://test_bucket/x"]
        got = [(k, n) for k, n, _ in supplyext.buckets_in(lines)]
        self.assertEqual(got, [("s3", "fb-gone-models"), ("s3", "fb-gone-data"), ("s3", "fb-gone-west"),
                               ("gcs", "fb-gone-gcs"), ("gcs", "fb-gone-gcs2")])

    def test_real_name_with_bucket_in_it_is_kept(self):
        got = [n for _, n, _ in supplyext.buckets_in(["aws s3 cp s3://fair-data-bucket-2021/x ."])]
        self.assertEqual(got, ["fair-data-bucket-2021"])

    def test_bucket_finding_and_docs_are_medium(self):
        files = {"download.py": "URL = 's3://fb-gone-models/weights.pt'\n",
                 "README.md": "Get data: `gsutil cp gs://fb-gone-gcs/data .`\n"}
        out = {f.path: f for f in run_check(files, {"fb-gone-models", "fb-gone-gcs"})}
        self.assertEqual(out["download.py"].rule, "dep.confusion-bucket")
        self.assertEqual(out["download.py"].severity, "high")
        self.assertEqual(out["README.md"].severity, "medium")

    def test_existing_bucket_no_finding(self):
        self.assertEqual(run_check({"a.py": "s3://fb-real-bucket/x\n"}, set()), [])


class Limits(unittest.TestCase):
    def test_test_and_vendor_paths_skipped(self):
        files = {"tests/fixtures/install.sh": "curl https://dl.gonedomain.net/x\n",
                 "third_party/x/Cargo.toml": '[dependencies]\nghost = "1"\n',
                 "vendor/go.mod": "require github.com/goneuser/lib v1.0.0\n"}
        self.assertEqual(run_check(files, {"gonedomain.net", "ghost", "goneuser"}), [])

    def test_budget_stops_lookups(self):
        files = {"Cargo.toml": '[dependencies]\na1 = "1"\na2 = "1"\na3 = "1"\n'}
        self.assertEqual(len(run_check(files, {"a1", "a2", "a3"}, budget=2)), 2)

    def test_unknown_lookup_is_not_a_finding(self):
        d = repo({"Cargo.toml": '[dependencies]\nflaky = "1"\n'})
        out = supplyext.check("facebook/demo", d, ["Cargo.toml"], ["Cargo.toml"], "c", {}, [10],
                              lookups={"crates": lambda n: None})
        self.assertEqual(out, [])

    def test_cache_hit_skips_lookup(self):
        calls = []
        d = repo({"Cargo.toml": '[dependencies]\nserde = "1"\n'})
        supplyext.check("facebook/demo", d, ["Cargo.toml"], ["Cargo.toml"], "c", {"crates:serde": True}, [10],
                        lookups={"crates": lambda n: calls.append(n) or True})
        self.assertEqual(calls, [])

    def test_huge_file_skipped(self):
        big = "curl https://dl.gonedomain.net/x\n" + "#" * (supplyext.MAX_FILE_BYTES + 10)
        self.assertEqual(run_check({"install.sh": big}, {"gonedomain.net"}), [])


class Lookups(unittest.TestCase):
    def test_bucket_status_mapping(self):
        with mock.patch.object(supplyext, "_get", return_value=(404, "<Code>NoSuchBucket</Code>")):
            self.assertIs(supplyext.bucket_exists("s3", "x-y-z"), False)
        with mock.patch.object(supplyext, "_get", return_value=(403, "AccessDenied")):
            self.assertIs(supplyext.bucket_exists("gcs", "x-y-z"), True)
        with mock.patch.object(supplyext, "_get", return_value=(500, "")):
            self.assertIsNone(supplyext.bucket_exists("s3", "x-y-z"))
        with mock.patch.object(supplyext, "_get", return_value=(404, "other")):
            self.assertIsNone(supplyext.bucket_exists("s3", "x-y-z"))

    def test_domain_needs_rdap_404(self):
        with mock.patch.object(supplyext, "_resolves", return_value=True):
            self.assertIs(supplyext.domain_registered("a.com"), True)
        with mock.patch.object(supplyext, "_resolves", return_value=False), \
                mock.patch.object(supplyext, "_get", return_value=(404, "")):
            self.assertIs(supplyext.domain_registered("a.com"), False)
        with mock.patch.object(supplyext, "_resolves", return_value=False), \
                mock.patch.object(supplyext, "_get", return_value=(0, "")):
            self.assertIsNone(supplyext.domain_registered("a.com"))

    def test_lookup_dispatch(self):
        with mock.patch.object(supplyext, "crates_exists", return_value=False) as c, \
                mock.patch.object(supplyext, "gh_owner_exists", return_value=True) as g:
            self.assertIs(supplyext.lookup("crates.io", "x"), False)
            self.assertIs(supplyext.lookup("go", "github.com/someone"), True)
            c.assert_called_once_with("x")
            g.assert_called_once_with("someone")
        self.assertIsNone(supplyext.lookup("unknown", "x"))


class Pipeline(unittest.TestCase):
    """The new rules flow through facts, scoring, the strict gate and the report like dep.confusion."""

    def test_facts_registry_and_recheck(self):
        f = F(rule="dep.confusion-bucket", evidence={"registry": "s3", "package": "fb-gone"})
        self.assertEqual(facts._registry(f), "s3")
        c = facts.dep_facts(f, lookup=lambda reg, name: True)
        self.assertIn("registered", facts.dep_reject(f, c))
        c = facts.dep_facts(f, lookup=lambda reg, name: False)
        self.assertEqual(facts.dep_reject(f, c), "")
        self.assertEqual(facts.kind_of(f), "dep")

    def test_registry_lookup_routes_to_supplyext(self):
        with mock.patch.object(supplyext, "lookup", return_value=False) as m:
            self.assertIs(facts.registry_lookup("domain", "gone.com"), False)
            m.assert_called_once_with("domain", "gone.com")

    def test_pypi_and_npm_unchanged(self):
        self.assertEqual(facts._registry(F(rule="dep.confusion", evidence={"registry": "PyPI"})), "pypi")
        self.assertEqual(facts._registry(F(rule="dep.confusion", evidence={"registry": "npm"})), "npm")

    def test_strict_gate_and_bonus(self):
        strict = load_toml("config.toml").get("strict", {})
        for rule in ("dep.confusion-go", "dep.confusion-domain", "dep.confusion-bucket"):
            self.assertEqual(scan.strict_fail_reason(F(rule=rule, severity="high"), strict), "", rule)
        bonus = {"dep.confusion-go": 10, "dep.confusion-domain": 8, "dep.confusion-bucket": 6}
        for rule, want in bonus.items():
            f = F(rule=rule, severity="high")
            s = scoring.rule_score(f, {}, {}, {}, 0.0)
            base = scoring.rule_score(F(rule="other.thing", severity="high"), {}, {}, {}, 0.0)
            self.assertEqual(s - base, want, rule)

    def test_report_folder(self):
        out = run_check({"go.mod": "require github.com/goneuser/lib v1.0.0\n"}, {"goneuser"})
        day = Path(tempfile.mkdtemp())
        folder = report.write_folder(day, 1, out[0], "require github.com/goneuser/lib v1.0.0\n")
        impact = (folder / "impact.md").read_text()
        steps = (folder / "repro_steps.md").read_text()
        self.assertIn("GitHub account that no longer exists", impact)
        self.assertIn("https://github.com/goneuser", steps)
        self.assertIn("Do NOT register", steps)


class DupcheckRefused(unittest.TestCase):
    def test_refused_advisory_lookup_does_not_crash(self):
        from scanner import dupcheck
        gh = mock.Mock(offline=False, disabled_reason="")
        gh.search_issues.return_value = []
        gh.repo_advisories.return_value = None
        cache = {}
        with mock.patch.object(dupcheck.time, "sleep"):
            res = dupcheck.check(gh, F(rule="dep.confusion", path="Cargo.toml"), cache)
        self.assertFalse(res["likely"])
        self.assertNotIn("facebook/demo", cache)      # retried next time, not cached as "none"
        gh.repo_advisories.return_value = [{"summary": "Cargo.toml dependency issue", "html_url": "u"}]
        with mock.patch.object(dupcheck.time, "sleep"):
            res = dupcheck.check(gh, F(rule="dep.confusion", path="Cargo.toml"), cache)
        self.assertTrue(res["likely"])


class SizeLimits(unittest.TestCase):
    def test_codeql_skips_big_source(self):
        d = repo({"a.py": "x = 1\n" * 2000})
        env = {"CODEQL_ENABLED": "1", "CODEQL_MAX_SOURCE_MB": "0.001"}
        with mock.patch.dict(os.environ, env), mock.patch.object(tools, "have", return_value=True), \
                mock.patch.object(tools, "run") as r:
            self.assertEqual(tools.run_codeql("facebook/demo", d, "c"), [])
            r.assert_not_called()

    def test_codeql_passes_ram_limit(self):
        d = repo({"a.py": "x = 1\n"})
        env = {"CODEQL_ENABLED": "1", "CODEQL_RAM_MB": "1500", "CODEQL_MAX_SOURCE_MB": "50"}
        with mock.patch.dict(os.environ, env), mock.patch.object(tools, "have", return_value=True), \
                mock.patch.object(tools, "run") as r:
            tools.run_codeql("facebook/demo", d, "c")
            self.assertIn("--ram=1500", r.call_args_list[0].args[0])

    def test_clone_skips_big_repo_before_download(self):
        with mock.patch.dict(os.environ, {"MAX_REPO_MB": "100"}), \
                mock.patch.object(scan, "_repo_size_mb", return_value=5000.0), \
                mock.patch.object(scan, "run") as r:
            self.assertFalse(scan.clone_repo("facebook/huge", Path(tempfile.mkdtemp()) / "x"))
            r.assert_not_called()

    def test_clone_deletes_oversized_checkout(self):
        dest = Path(tempfile.mkdtemp()) / "x"

        def fake_clone(cmd, **kw):
            dest.mkdir()
            (dest / "big.bin").write_bytes(b"0" * (2 * 2**20))
            return mock.Mock(returncode=0, stderr="")
        with mock.patch.dict(os.environ, {"MAX_REPO_MB": "1"}), \
                mock.patch.object(scan, "_repo_size_mb", return_value=None), \
                mock.patch.object(scan, "run", side_effect=fake_clone):
            self.assertFalse(scan.clone_repo("facebook/demo", dest))
        self.assertFalse(dest.exists())

    def test_no_limit_set_behaves_as_before(self):
        dest = Path(tempfile.mkdtemp()) / "x"
        with mock.patch.dict(os.environ, {"MAX_REPO_MB": ""}), \
                mock.patch.object(scan, "_repo_size_mb") as sz, \
                mock.patch.object(scan, "run", return_value=mock.Mock(returncode=0, stderr="")):
            self.assertTrue(scan.clone_repo("facebook/demo", dest))
            sz.assert_not_called()


if __name__ == "__main__":
    unittest.main()
