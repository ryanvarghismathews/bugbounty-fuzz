"""Dec 28: docs-site addresses someone else could claim (scanner/docsite.py), what published npm /
PyPI packages ship (scanner/pubpkg.py), the weekly light recheck, and the run-once round note
(laptop/round.py). No network: every lookup is stubbed."""
import http.server
import io
import json
import os
import socket
import struct
import sys
import tarfile
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scanner import checklist, docsite, facts, pubpkg, supplyext, value  # noqa: E402
from scanner.common import Finding  # noqa: E402

LAPTOP = ROOT / "laptop"


def write(root: Path, rel: str, text: str) -> str:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return rel


# ------------------------------------------------------------------ DNS packets for the tests
def answer_packet(qid: int, name: str, records: list[tuple[int, str]], rcode: int = 0) -> bytes:
    q = docsite.build_query(name, 1, qid)[12:]
    head = struct.pack(">HHHHHH", qid, 0x8180 | rcode, 1, len(records), 0, 0)
    body = b""
    for t, v in records:
        if t == 5:
            data = b"".join(bytes([len(x)]) + x.encode() for x in v.split(".")) + b"\0"
        else:
            data = socket.inet_aton(v)
        body += b"\xc0\x0c" + struct.pack(">HHIH", t, 1, 300, len(data)) + data
    return head + q + body


class Dns(unittest.TestCase):
    def test_query_shape(self):
        q = docsite.build_query("docs.example.org", 5, 0x1234)
        self.assertEqual(q[:2], b"\x12\x34")
        self.assertIn(b"\x04docs\x07example\x03org\x00", q)
        self.assertEqual(q[-4:], b"\x00\x05\x00\x01")

    def test_parse_cname_and_a(self):
        msg = answer_packet(7, "docs.x.com", [(5, "x.github.io"), (1, "185.199.108.153")])
        st, ans = docsite.parse_answer(msg, 7)
        self.assertEqual(st, "ok")
        self.assertEqual(ans, [(5, "x.github.io"), (1, "185.199.108.153")])

    def test_parse_nxdomain(self):
        self.assertEqual(docsite.parse_answer(answer_packet(9, "a.b.com", [], rcode=3), 9), ("nxdomain", []))

    def test_parse_servfail_and_wrong_id(self):
        self.assertEqual(docsite.parse_answer(answer_packet(9, "a.b.com", [], rcode=2), 9)[0], "servfail")
        self.assertEqual(docsite.parse_answer(answer_packet(9, "a.b.com", []), 10)[0], "bad")
        self.assertEqual(docsite.parse_answer(b"\x00\x01", 1)[0], "bad")

    def test_parse_rejects_pointer_loop(self):
        msg = bytearray(answer_packet(3, "a.b.com", [(5, "c.d.com")]))
        msg[12:14] = b"\xc0\x0c"          # the question name points at itself
        self.assertEqual(docsite.parse_answer(bytes(msg), 3)[0], "bad")

    def test_dns_no_server_is_error(self):
        with mock.patch.object(docsite.socket, "socket") as s:
            s.return_value.recvfrom.side_effect = OSError("timed out")
            self.assertEqual(docsite.dns("a.b.com", 1, server="127.0.0.9", timeout=0.1), ("error", []))


class DocsHosts(unittest.TestCase):
    def test_sources(self):
        self.assertEqual(docsite.hosts_in("docs/CNAME", ["docs.myproj.dev", "other.dev"]), [("docs.myproj.dev", 1)])
        self.assertEqual(docsite.hosts_in("website/docusaurus.config.js", ["  url: 'https://myproj.dev',"]),
                         [("myproj.dev", 1)])
        self.assertEqual(docsite.hosts_in("mkdocs.yml", ["site_url: https://docs.thing.org/"]), [("docs.thing.org", 1)])
        self.assertEqual(docsite.hosts_in("_config.yml", ['url: "https://blog.thing.io"']), [("blog.thing.io", 1)])
        self.assertEqual(docsite.hosts_in("docs/conf.py", ["html_baseurl = 'https://thing.readthedocs.io/'"]), [])
        self.assertEqual(docsite.hosts_in("docs/conf.py", ["html_baseurl = 'https://api.thing.com/'"]),
                         [("api.thing.com", 1)])
        self.assertEqual(docsite.hosts_in("package.json", ['  "homepage": "https://thing.com/x",']), [("thing.com", 1)])

    def test_skips(self):
        self.assertEqual(docsite.hosts_in("package.json", ['"homepage": "https://github.com/meta/x#readme"']), [])
        self.assertEqual(docsite.hosts_in("mkdocs.yml", ["site_url: https://example.com/"]), [])
        self.assertEqual(docsite.hosts_in("README.md", ["url: https://thing.com"]), [])
        self.assertEqual(docsite.hosts_in("CNAME", ["${DOMAIN}"]), [])


def fake_dns(table):
    def f(name, qtype):
        return table.get((name, qtype), ("ok", []))
    return f


class Inspect(unittest.TestCase):
    def test_dangling_heroku_alias(self):
        r = docsite.inspect("docs.x.com", fake_dns({("docs.x.com", 5): ("ok", [(5, "old.herokuapp.com")]),
                                                   ("old.herokuapp.com", 1): ("nxdomain", [])}), lambda h: (0, ""))
        self.assertTrue(r["claimable"])
        self.assertEqual(r["service"], "Heroku")

    def test_dangling_azure_alias(self):
        r = docsite.inspect("d.x.com", fake_dns({("d.x.com", 5): ("ok", [(5, "gone.azurewebsites.net")]),
                                                ("gone.azurewebsites.net", 1): ("nxdomain", [])}), lambda h: (0, ""))
        self.assertTrue(r["claimable"])

    def test_azure_alive_is_fine(self):
        r = docsite.inspect("d.x.com", fake_dns({("d.x.com", 5): ("ok", [(5, "ok.azurewebsites.net")]),
                                                ("ok.azurewebsites.net", 1): ("ok", [(1, "1.2.3.4")])}),
                            lambda h: (200, "hi"))
        self.assertFalse(r["claimable"])

    def test_alias_to_unknown_service_is_fine(self):
        r = docsite.inspect("d.x.com", fake_dns({("d.x.com", 5): ("ok", [(5, "abc.cloudfront.net")])}),
                            lambda h: (404, "x"))
        self.assertFalse(r["claimable"])

    def test_github_pages_unclaimed(self):
        page = "<h1>404</h1> There isn't a GitHub Pages site here."
        r = docsite.inspect("d.x.com", fake_dns({("d.x.com", 5): ("ok", [(5, "meta.github.io")]),
                                                ("meta.github.io", 1): ("ok", [(1, "185.199.108.153")])}),
                            lambda h: (404, page))
        self.assertTrue(r["claimable"])
        self.assertEqual(r["service"], "GitHub Pages")

    def test_github_pages_apex_by_ip(self):
        page = "There isn't a GitHub Pages site here."
        t = {("x.com", 5): ("ok", []), ("x.com", 1): ("ok", [(1, "185.199.110.153")])}
        self.assertTrue(docsite.inspect("x.com", fake_dns(t), lambda h: (404, page))["claimable"])
        self.assertFalse(docsite.inspect("x.com", fake_dns(t), lambda h: (200, "<html>docs</html>"))["claimable"])

    def test_unknown_cases(self):
        self.assertIsNone(docsite.inspect("x.com", lambda n, t: ("error", []), lambda h: (0, ""))["claimable"])
        t = {("x.com", 5): ("ok", [(5, "a.github.io")]), ("a.github.io", 1): ("ok", [(1, "185.199.108.153")])}
        self.assertIsNone(docsite.inspect("x.com", fake_dns(t), lambda h: (0, ""))["claimable"])
        self.assertIsNone(docsite.inspect("x.com", fake_dns({("x.com", 5): ("nxdomain", [])}),
                                          lambda h: (0, ""))["claimable"])

    def test_untrusted_dns_skips(self):
        docsite._TRUSTED.clear()
        with mock.patch.object(docsite, "dns", return_value=("nxdomain", [])):
            self.assertIsNone(docsite.inspect("d.x.com")["claimable"])
            self.assertIsNone(docsite.still_fine("d.x.com"))
        docsite._TRUSTED.clear()
        answers = {"github.com": ("ok", [(1, "140.82.112.3")]), "pypi.org": ("ok", [(1, "151.101.0.223")]),
                   "d.x.com": ("ok", [(5, "gone.herokuapp.com")]), "gone.herokuapp.com": ("nxdomain", [])}
        with mock.patch.object(docsite, "dns", side_effect=lambda n, t, server=None: answers[n]):
            self.assertTrue(docsite.inspect("d.x.com")["claimable"])
            self.assertIs(docsite.still_fine("d.x.com"), False)
        # the public resolver says the alias exists: can't tell, so no lead
        pub = dict(answers, **{"gone.herokuapp.com": ("ok", [(1, "1.2.3.4")])})
        with mock.patch.object(docsite, "dns",
                               side_effect=lambda n, t, server=None: (pub if server else answers)[n]):
            self.assertIsNone(docsite.inspect("d.x.com")["claimable"])
        docsite._TRUSTED.clear()

    def test_other_ip_is_fine(self):
        t = {("x.com", 5): ("ok", []), ("x.com", 1): ("ok", [(1, "157.240.1.35")])}
        self.assertFalse(docsite.inspect("x.com", fake_dns(t), lambda h: (200, ""))["claimable"])


class DocsCheck(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.dangling = fake_dns({("docs.proj.dev", 5): ("ok", [(5, "old.herokuapp.com")]),
                                  ("old.herokuapp.com", 1): ("nxdomain", [])})

    def run_check(self, files, state=None, budget=None, dns_fn=None, domain=True, **kw):
        state = {} if state is None else state
        return docsite.check("meta/x", self.root, files, "abc", state, budget or [50],
                             dns_fn=dns_fn or self.dangling, http_fn=lambda h: (0, ""),
                             domain_fn=lambda d: domain, **kw), state

    def test_takeover_found(self):
        rel = write(self.root, "website/static/CNAME", "docs.proj.dev\n")
        out, _ = self.run_check([rel])
        self.assertEqual([f.rule for f in out], ["dep.confusion-docsite"])
        f = out[0]
        self.assertEqual(f.evidence["registry"], "docsite")
        self.assertEqual(f.evidence["package"], "docs.proj.dev")
        self.assertEqual(f.severity, "high")
        self.assertIn("Heroku", f.message)

    def test_unregistered_domain(self):
        rel = write(self.root, "mkdocs.yml", "site_url: https://docs.proj.dev/\n")
        out, _ = self.run_check([rel], domain=False)
        self.assertEqual([f.rule for f in out], ["dep.confusion-domain"])
        self.assertEqual(out[0].evidence["package"], "proj.dev")

    def test_fine_host_remembered_then_rechecked(self):
        rel = write(self.root, "CNAME", "docs.proj.dev\n")
        calls = []
        dns_fn = lambda n, t: calls.append(n) or ("ok", [(5, "x.cloudfront.net")]) if t == 5 else ("ok", [])
        out, st = self.run_check([rel], dns_fn=dns_fn)
        self.assertEqual(out, [])
        self.assertIn("docs.proj.dev", st["docsite_ok"])
        n = len(calls)
        self.run_check([rel], state=st, dns_fn=dns_fn)
        self.assertEqual(len(calls), n)                      # remembered for 30 days
        self.run_check([rel], state=st, dns_fn=dns_fn, ignore_ok=True)
        self.assertGreater(len(calls), n)                    # the weekly recheck looks again

    def test_test_paths_and_budget(self):
        a = write(self.root, "tests/fixtures/CNAME", "docs.proj.dev\n")
        self.assertEqual(self.run_check([a])[0], [])
        b = write(self.root, "CNAME", "docs.proj.dev\n")
        budget = [0]
        self.assertEqual(self.run_check([b], budget=budget)[0], [])

    def test_unknown_does_not_cache(self):
        rel = write(self.root, "CNAME", "docs.proj.dev\n")
        out, st = self.run_check([rel], dns_fn=lambda n, t: ("error", []))
        self.assertEqual(out, [])
        self.assertNotIn("docs.proj.dev", st.get("docsite_ok", {}))

    def test_facts_recheck_routes_to_docsite(self):
        f = Finding(repo="meta/x", rule="dep.confusion-docsite", bug_class="", path="CNAME", line=1, commit="c",
                    severity="high", message="", evidence={"registry": "docsite", "package": "docs.proj.dev"})
        with mock.patch.object(docsite, "still_fine", return_value=True):
            c = facts.dep_facts(f, facts.registry_lookup)
        self.assertIs(c["claimed_now"], True)
        self.assertIn("nothing to claim", facts.dep_reject(f, c))
        with mock.patch.object(docsite, "still_fine", return_value=False):
            c = facts.dep_facts(f, facts.registry_lookup)
        self.assertEqual(facts.dep_reject(f, c), "")
        self.assertEqual(value.value_tier(f, {"kind": "dep", "checks": c})[0], "high")

    def test_lookup_entry(self):
        with mock.patch.object(docsite, "still_fine", return_value=None) as m:
            self.assertIsNone(supplyext.lookup("docsite", "a.b.com"))
            m.assert_called_once_with("a.b.com")


# ------------------------------------------------------------------ published packages
def tgz(files: dict, top: str = "package") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in files.items():
            b = data if isinstance(data, bytes) else data.encode()
            ti = tarfile.TarInfo(f"{top}/{name}")
            ti.size = len(b)
            t.addfile(ti, io.BytesIO(b))
    return buf.getvalue()


AWS = "AKIA" + "Q" * 16
GH = "ghp_" + "a1B2" * 9


class Packages(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())

    def test_packages_in(self):
        files = [write(self.root, "package.json", json.dumps({"name": "@meta/a", "version": "1.0.0"})),
                 write(self.root, "web/package.json", json.dumps({"name": "site", "version": "0.1", "private": True})),
                 write(self.root, "examples/demo/package.json", json.dumps({"name": "demo", "version": "1"})),
                 write(self.root, "py/pyproject.toml", '[project]\nname = "metapkg"\n'),
                 write(self.root, "old/setup.py", "from setuptools import setup\nsetup(\n  name='oldpkg',\n)\n"),
                 write(self.root, "cfg/setup.cfg", "[metadata]\nname = cfgpkg\n"),
                 write(self.root, "bad/package.json", "{not json")]
        got = pubpkg.packages_in(self.root, files)
        self.assertEqual(got, [("npm", "@meta/a", ""), ("pypi", "metapkg", "py"), ("pypi", "oldpkg", "old"),
                               ("pypi", "cfgpkg", "cfg")])

    def test_links_to_repo(self):
        self.assertTrue(pubpkg.links_to_repo(["git+https://github.com/meta/lexical.git"], "meta/lexical"))
        self.assertTrue(pubpkg.links_to_repo(["git@github.com:Meta/Lexical.git"], "meta/lexical"))
        self.assertTrue(pubpkg.links_to_repo(["https://github.com/meta/lexical/tree/main/packages/x"], "meta/lexical"))
        self.assertFalse(pubpkg.links_to_repo(["https://github.com/meta/lexical-extra"], "meta/lexical"))
        self.assertFalse(pubpkg.links_to_repo(["https://github.com/someone/lexical"], "meta/lexical"))
        self.assertFalse(pubpkg.links_to_repo(["", None], "meta/lexical"))
        self.assertTrue(pubpkg.links_to_repo(["https://github.com/facebook/lexical"], "meta/lexical"))
        self.assertFalse(pubpkg.links_to_repo(["https://github.com/facebook/lexical"], "facebookincubator/lexical"))

    def test_npm_release_needs_repo_link(self):
        good = {"version": "2.0.0", "repository": {"url": "git+https://github.com/meta/x.git"},
                "dist": {"tarball": "https://registry.npmjs.org/x/-/x-2.0.0.tgz"}}
        self.assertEqual(pubpkg.npm_release("x", "meta/x", lambda u: good)["version"], "2.0.0")
        self.assertIsNone(pubpkg.npm_release("x", "meta/x", lambda u: {**good, "repository": "github:other/x"}))
        self.assertIsNone(pubpkg.npm_release("x", "meta/x", lambda u: {**good, "dist": {"tarball": "https://evil.example/x.tgz"}}))
        self.assertIsNone(pubpkg.npm_release("x", "meta/x", lambda u: None))

    def test_pypi_release_picks_sdist_then_wheel(self):
        base = {"info": {"version": "1.2", "project_urls": {"Source": "https://github.com/meta/x"}}}
        sd = {**base, "urls": [{"packagetype": "bdist_wheel", "filename": "x-1.2-py3-none-any.whl",
                                "url": "https://files.pythonhosted.org/w.whl"},
                               {"packagetype": "sdist", "filename": "x-1.2.tar.gz", "url": "https://files.pythonhosted.org/s.tgz"}]}
        self.assertEqual(pubpkg.pypi_release("x", "meta/x", lambda u: sd)["kind"], "tgz")
        wh = {**base, "urls": sd["urls"][:1]}
        self.assertEqual(pubpkg.pypi_release("x", "meta/x", lambda u: wh)["kind"], "zip")
        self.assertIsNone(pubpkg.pypi_release("x", "meta/y", lambda u: sd))

    def test_secret_only_in_package_is_corroborated(self):
        data = tgz({"dist/config.js": f"const k = '{AWS}';\n", "index.js": "module.exports = 1\n"})
        out = pubpkg.scan_archive("meta/x", "npm", "x", "2.0.0", data, "tgz", "", {"index.js"}, "c")
        self.assertEqual([f.rule for f in out], ["secret.aws-key"])
        f = out[0]
        self.assertEqual(f.path, "npm:x@2.0.0/dist/config.js")
        self.assertFalse(f.evidence["file_in_repo"])
        self.assertEqual(f.evidence["consensus"], 2)
        self.assertNotIn(AWS, f.snippet)               # never the whole key
        self.assertEqual(value.value_tier(f, {"kind": "secret", "checks": {}})[0], "high")
        self.assertEqual(checklist._q3(f.to_dict())[0], checklist.UNSURE)

    def test_secret_also_in_repo_is_not_corroborated(self):
        data = tgz({"lib/a.js": f"x = '{GH}'\n"})
        out = pubpkg.scan_archive("meta/x", "npm", "x", "1", data, "tgz", "pkg", {"pkg/lib/a.js"}, "c")
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].evidence["file_in_repo"])
        self.assertNotIn("consensus", out[0].evidence)
        self.assertEqual(value.value_tier(out[0], {"kind": "secret", "checks": {}})[0], "low")

    def test_credential_files(self):
        data = tgz({".npmrc": "//registry.npmjs.org/:_authToken=abcdef123456\n",
                    ".env.example": "API_KEY=changeme-long-value\n",
                    ".env": "PORT=3000\n",
                    "keys/server.pem": "not a key\n"})
        out = pubpkg.scan_archive("meta/x", "npm", "x", "1", data, "tgz", "", set(), "c")
        self.assertEqual([(f.rule, f.path) for f in out], [("pkg.credential-file", "npm:x@1/.npmrc")])
        self.assertEqual(out[0].snippet, "(contents not copied)")

    def test_npmrc_with_env_variable_is_fine(self):
        data = tgz({".npmrc": "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"})
        self.assertEqual(pubpkg.scan_archive("meta/x", "npm", "x", "1", data, "tgz", "", set(), "c"), [])

    def test_wheel_and_binary(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("x/_k.py", f"KEY = '{AWS}'\n")
            z.writestr("x/model.bin", b"\0\0" + AWS.encode())
        out = pubpkg.scan_archive("meta/x", "pypi", "x", "1", buf.getvalue(), "zip", "", set(), "c")
        self.assertEqual([f.path for f in out], ["pypi:x@1/x/_k.py"])

    def test_check_downloads_each_version_once(self):
        files = [write(self.root, "package.json", json.dumps({"name": "x", "version": "1.0.0"}))]
        meta = {"version": "1.0.0", "repository": "https://github.com/meta/x",
                "dist": {"tarball": "https://registry.npmjs.org/x/-/x-1.0.0.tgz"}}
        got = []

        def get_bytes(u):
            got.append(u)
            return 200, tgz({"a.js": f"k='{AWS}'\n"})
        st = {}
        out = pubpkg.check("meta/x", self.root, files, "c", st, [10], lambda u: meta, get_bytes)
        self.assertEqual(len(out), 1)
        self.assertEqual(st["pubpkg_done"], {"npm:x": "1.0.0"})
        self.assertEqual(pubpkg.check("meta/x", self.root, files, "c", st, [10], lambda u: meta, get_bytes), [])
        self.assertEqual(len(got), 1)
        meta["version"] = "1.0.1"
        pubpkg.check("meta/x", self.root, files, "c", st, [10], lambda u: meta, get_bytes)
        self.assertEqual(len(got), 2)                       # a new release is looked at

    def test_check_too_big_or_broken(self):
        files = [write(self.root, "package.json", json.dumps({"name": "x", "version": "1.0.0"}))]
        meta = {"version": "1.0.0", "repository": "https://github.com/meta/x",
                "dist": {"tarball": "https://registry.npmjs.org/x/-/x-1.0.0.tgz"}}
        st = {}
        self.assertEqual(pubpkg.check("meta/x", self.root, files, "c", st, [10], lambda u: meta, lambda u: (-1, b"")), [])
        self.assertNotIn("npm:x", st.get("pubpkg_done", {}))   # tried again next scan
        self.assertEqual(pubpkg.check("meta/x", self.root, files, "c", st, [10], lambda u: meta,
                                      lambda u: (200, b"not a tarball")), [])
        self.assertEqual(st["pubpkg_done"], {"npm:x": "1.0.0"})
        self.assertEqual(pubpkg.check("meta/x", self.root, files, "c", {}, [0], lambda u: meta, lambda u: (200, b"")), [])

    def test_size_limit(self):
        class R:
            status = 200
            headers = {"Content-Length": str(pubpkg.MAX_ARCHIVE_BYTES + 1)}
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n): return b"x"
        with mock.patch.object(pubpkg.urllib.request, "urlopen", return_value=R()):
            self.assertEqual(pubpkg._get("https://x", pubpkg.MAX_ARCHIVE_BYTES), (-1, b""))


# ------------------------------------------------------------------ the scan wiring and light recheck
class Wiring(unittest.TestCase):
    def test_docs_files_count_for_github_only_checks(self):
        import scan
        for p in ("CNAME", "website/docusaurus.config.js", "mkdocs.yml", "docs/conf.py", "_config.yml"):
            self.assertTrue(scan._is_dep_file(p), p)
        for p in ("src/conf.py", "a/b/c/conf.py", "node_modules/x/CNAME"):
            self.assertFalse(scan._is_dep_file(p), p)

    def test_extra_checks_survive_errors(self):
        import scan
        with mock.patch.object(scan.docsite, "check", side_effect=RuntimeError("boom")), \
                mock.patch.object(scan.pubpkg, "check", return_value=["p"]):
            self.assertEqual(scan.extra_checks("meta/x", Path("."), [], [], "c", {}, [5]), ["p"])

    def test_light_recheck_order_and_limits(self):
        import scan
        state = {"org_repos": {"meta": ["meta/a", "meta/b", "meta/c"], "other": ["other/z"]},
                 "light_done": {"meta/a": 100.0}}
        cfg = {"scope": {"eligible_orgs": ["meta"]}, "orgs": {"watch": ["meta"]}}
        seen = []
        with mock.patch.dict(os.environ, {"LIGHT_MAX_REPOS": "2", "ORGS": ""}), \
                mock.patch.object(scan, "remote_head", side_effect=lambda r: "f" * 40), \
                mock.patch.object(scan, "_remote_files_check",
                                  side_effect=lambda api, full, sha, st, meta, ft, light: seen.append((full, light)) or []), \
                mock.patch.object(scan, "save_json"):
            n = scan.light_recheck(None, cfg, state, {}, {}, lambda found: None)
        self.assertEqual(n, 2)
        self.assertEqual(seen, [("meta/b", True), ("meta/c", True)])      # never checked first
        self.assertIn("meta/b", state["light_done"])
        self.assertNotIn("other/z", state["light_done"])

    def test_light_recheck_uses_fresh_cache(self):
        import scan
        state = {"pkg_exists": {"pypi:gone": True}}
        files = {"requirements.txt": "gone==1.0\n"}
        api = mock.Mock()
        api.get.return_value = {"tree": [{"type": "blob", "path": "requirements.txt", "size": 10}]}
        looked = []
        with mock.patch.object(scan, "_fetch_raw", side_effect=lambda full, sha, rel: files[rel]), \
                mock.patch.object(scan.depconf, "check",
                                  side_effect=lambda full, root, got, ch, sha, cache, budget: looked.append(dict(cache)) or []), \
                mock.patch.object(scan.supplyext, "check", return_value=[]), \
                mock.patch.object(scan, "extra_checks", return_value=[]):
            scan._remote_files_check(api, "meta/a", "f" * 40, state, {}, {}, light=True)
            scan._remote_files_check(api, "meta/a", "f" * 40, state, {}, {}, light=False)
        self.assertEqual(looked[0], {})                       # light: every name looked up again
        self.assertEqual(looked[1], {"pypi:gone": True})


# ------------------------------------------------------------------ round note
def load_round():
    sys.path.insert(0, str(LAPTOP))
    import importlib
    import round as r  # noqa: E402
    return importlib.reload(r)


@unittest.skipUnless((LAPTOP / "round.py").exists(), "needs the laptop/ folder (public repo)")
class RoundNote(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.scan, self.bb = self.tmp / "scan", self.tmp / "bb"
        (self.scan / "state").mkdir(parents=True)
        self.bb.mkdir()
        (self.scan / "config.toml").write_text('[scope]\neligible_orgs = ["facebook", "facebookincubator", '
                                               '"meta", "meta-llama", "facebookresearch"]\n')
        self.r = load_round()

    def states(self, main_done, fb_done, rows=(), aside=None):
        (self.scan / "state" / "state.json").write_text(json.dumps({
            "org_repos": {"meta": ["meta/a", "meta/b"], "facebookresearch": ["facebookresearch/old"]},
            "deepread_done": main_done, "scan_set_aside": aside or {}, "usage_repos": list(rows)}))
        (self.scan / "state" / "state_fb.json").write_text(json.dumps({
            "org_repos": {"facebookresearch": ["facebookresearch/x"]}, "deepread_done": fb_done}))

    def test_first_pass(self):
        self.states(["meta/a"], [])
        self.assertEqual(self.r.first_pass_left(self.scan), (2, 3))
        self.states(["meta/a"], ["facebookresearch/x"], aside={"meta/b": 3})
        self.assertEqual(self.r.first_pass_left(self.scan), (0, 3))   # set aside counts as done
        (self.scan / "state" / "state.json").unlink()
        self.assertEqual(self.r.first_pass_left(self.scan), (0, 1))

    def test_summary_counts_only_this_round(self):
        self.states(["meta/a", "meta/b"], ["facebookresearch/x"], rows=[
            {"t": "2000-01-01T00:00:00Z", "kind": "rescan"}, {"t": "2999-01-01T00:00:00Z", "kind": "rescan"},
            {"t": "2999-01-01T00:00:00Z", "kind": "first"}, {"t": "2999-01-01T00:00:00Z", "kind": "unchanged"}])
        (self.bb / ".round").write_text(json.dumps({"t": 1_700_000_000, "leads": 2}))
        (self.bb / "errors.log").write_text("[2000-01-01T00:00:00Z] old\n[2999-01-01T00:00:00Z] x\nno stamp\n")
        s = self.r.summary(self.scan, self.bb)
        self.assertEqual((s["rescanned"], s["new"], s["leads"], s["errors"], s["left"]), (1, 1, 2, 1, 0))

    def test_note_texts(self):
        base = {"rescanned": 0, "new": 0, "leads": 0, "errors": 0, "alert": "", "light": False, "minutes": 4, "left": 0}
        t, b = self.r.note_text(base)
        self.assertIn("no changes", t)
        self.assertIn("stopped by itself", b)
        t, b = self.r.note_text({**base, "rescanned": 3, "leads": 1, "errors": 2, "light": True, "left": 4})
        self.assertIn("3 repos scanned, 1 leads", t)
        self.assertIn("light recheck", b)
        self.assertIn("4 repos still wait", b)
        self.assertIn("Show errors", b)
        t, b = self.r.note_text({**base, "alert": "GitHub refused the token"})
        self.assertIn("needs you", t)
        self.assertIn("**Needs you:** GitHub refused the token", b)
        self.assertNotIn("Everything was dealt with", b)

    def test_finish_opens_note_and_closes_the_old_one(self):
        calls = []

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body):
                b = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                calls.append(("GET", self.path, None))
                self._send(200, [{"number": 5}])

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(n) or b"null")

            def do_POST(self):
                body = self._body()
                calls.append(("POST", self.path, body))
                self._send(201 if self.path.endswith("/issues") else 422, {"number": 9})

            def do_PATCH(self):
                calls.append(("PATCH", self.path, self._body()))
                self._send(200, {})

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.states(["meta/a", "meta/b"], ["facebookresearch/x"])
        env = {"BB": str(self.bb), "SCAN": str(self.scan), "GH_TOKEN": "tok", "ALERT_REPO": "o/priv",
               "GH_API": f"http://127.0.0.1:{srv.server_address[1]}"}
        with mock.patch.dict(os.environ, env):
            r = load_round()
            r.begin()
            r.add_leads(1)
            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(r.finish(), 0)
        srv.shutdown()
        self.assertEqual(out.getvalue().strip(), "sent #9")
        posts = [c for c in calls if c[0] == "POST" and c[1] == "/repos/o/priv/issues"]
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0][2]["labels"], ["scanner-round"])
        self.assertIn("Leads sent: 1", posts[0][2]["body"])
        self.assertIn(("PATCH", "/repos/o/priv/issues/5", {"state": "closed", "state_reason": "completed"}), calls)
        self.assertFalse((self.bb / ".round").exists())

    def test_finish_without_token(self):
        with mock.patch.dict(os.environ, {"BB": str(self.bb), "SCAN": str(self.scan), "GH_TOKEN": ""}):
            r = load_round()
            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(r.finish(), 1)
        self.assertIn("no GitHub token", out.getvalue())


if __name__ == "__main__":
    unittest.main()
