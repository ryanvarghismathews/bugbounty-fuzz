#!/usr/bin/env python3
"""More takeover checks of the dependency-confusion kind (Dec 23). Each one looks for a name a
Meta repo points at that nobody owns, so anyone could register it and serve code there:

1. Cargo.toml / Gemfile / *.gemspec dependencies not registered on crates.io / RubyGems.
2. go.mod modules on github.com whose owner account no longer exists (Go repo-jacking), and
   go.mod modules on a vanity domain that is not registered.
3. Domains that install scripts, Dockerfiles, CI files and package configs download code from,
   when the domain is not registered any more.
4. S3 / Google Cloud Storage bucket names in code or configs that don't exist.

Everything is a read-only GET or DNS lookup. Nothing is registered or created. Results go through
the same facts / value / strict gate as dep.confusion, as rules dep.confusion (crates.io,
RubyGems), dep.confusion-go, dep.confusion-domain and dep.confusion-bucket.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .common import Finding, is_test_like, log, read_lines, snippet_around

UA = "bugbounty-dep-check/1.0 (read-only name lookups)"
MAX_FILE_BYTES = 400_000          # don't regex huge generated files
MAX_TARGETS_PER_REPO = 80         # bounded lookups per repo, on top of the shared budget


# ------------------------------------------------------------------ network lookups
def _get(url: str, timeout: int = 12) -> tuple[int, str]:
    """(status, first 4 KB of body). status 0 = network error."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"}, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(4096).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""
        return e.code, body
    except Exception:  # noqa: BLE001
        return 0, ""


def _exists_by_status(url: str) -> bool | None:
    st, _ = _get(url)
    if st == 200:
        return True
    if st == 404:
        return False
    return None


def crates_exists(name: str) -> bool | None:
    return _exists_by_status("https://crates.io/api/v1/crates/" + urllib.parse.quote(name))


def gem_exists(name: str) -> bool | None:
    return _exists_by_status("https://rubygems.org/api/v1/gems/" + urllib.parse.quote(name) + ".json")


def gh_owner_exists(owner: str) -> bool | None:
    """Users and orgs both answer at /users/<name>; 404 = nobody has the name."""
    import os
    tok = os.environ.get("SCAN_PAT") or os.environ.get("GITHUB_TOKEN") or ""
    url = "https://api.github.com/users/" + urllib.parse.quote(owner)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json",
                                                   **({"Authorization": f"Bearer {tok}"} if tok else {})})
        with urllib.request.urlopen(req, timeout=12) as r:
            return r.status == 200
    except urllib.error.HTTPError as e:
        return False if e.code == 404 else None
    except Exception:  # noqa: BLE001
        return None


def _resolves(host: str) -> bool | None:
    """True = the name resolves, False = NXDOMAIN, None = unknown (DNS trouble)."""
    try:
        socket.getaddrinfo(host, None)
        return True
    except socket.gaierror as e:
        if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)):
            return False
        return None
    except Exception:  # noqa: BLE001
        return None


def domain_registered(domain: str) -> bool | None:
    """True = someone owns it, False = not registered (free to buy), None = unknown.
    DNS first (cheap): a name that resolves is owned. NXDOMAIN alone isn't enough (a registered
    domain can have no records), so it is confirmed with RDAP: 404 there = not registered."""
    if _resolves(domain) is True:
        return True
    st, _ = _get("https://rdap.org/domain/" + urllib.parse.quote(domain))
    if st == 200:
        return True
    if st == 404:
        return False
    return None


def bucket_exists(kind: str, name: str) -> bool | None:
    """Path-style GET: a bucket that doesn't exist answers 404 with NoSuchBucket. Anything else
    (200, 403 AccessDenied, 301 to another region) means somebody owns the name."""
    url = (f"https://s3.amazonaws.com/{urllib.parse.quote(name)}" if kind == "s3"
           else f"https://storage.googleapis.com/{urllib.parse.quote(name)}")
    st, body = _get(url)
    if st == 404 and "NoSuchBucket" in body:
        return False
    if st in (200, 301, 307, 400, 403):
        return True
    return None


def lookup(registry: str, name: str) -> bool | None:
    """One entry point for the facts recheck: registry -> exists?"""
    r = registry.lower()
    if r in ("crates.io", "crates"):
        return crates_exists(name)
    if r in ("rubygems", "gem"):
        return gem_exists(name)
    if r == "go":
        owner = name.split("/")[1] if name.startswith("github.com/") and name.count("/") >= 1 else ""
        return gh_owner_exists(owner) if owner else None
    if r == "domain":
        return domain_registered(name)
    if r in ("s3", "gcs"):
        return bucket_exists(r, name)
    if r == "docsite":      # Dec 28: True = nothing to claim at that docs address now
        from . import docsite
        return docsite.still_fine(name)
    return None


# ------------------------------------------------------------------ name helpers
# second-level public suffixes common enough to matter; anything else takes the last two labels
_TWO_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp",
              "or.jp", "com.cn", "net.cn", "org.cn", "co.in", "net.in", "org.in", "com.br", "com.mx",
              "co.kr", "com.tw", "com.sg", "co.nz", "co.za", "com.tr", "com.hk", "github.io",
              "gitlab.io", "readthedocs.io", "herokuapp.com", "netlify.app", "vercel.app",
              "pages.dev", "web.app", "firebaseapp.com", "azurewebsites.net", "blob.core.windows.net",
              "cloudfront.net", "appspot.com", "s3.amazonaws.com"}
_IGNORE_TLDS = {"local", "localhost", "internal", "corp", "lan", "home", "test", "invalid",
                "example", "intranet", "private", "svc", "cluster", "onion"}
_IGNORE_DOMAINS = {"example.com", "example.org", "example.net", "yourdomain.com", "domain.com",
                   "mydomain.com", "company.com", "foo.com", "bar.com"}
# platform subdomains are owned by whoever registers that account/site, not by buying a domain;
# they are out of scope here (different check, different evidence)
_PLATFORM = {"github.io", "gitlab.io", "readthedocs.io", "herokuapp.com", "netlify.app",
             "vercel.app", "pages.dev", "web.app", "firebaseapp.com", "azurewebsites.net",
             "blob.core.windows.net", "cloudfront.net", "appspot.com", "s3.amazonaws.com"}


def registrable_domain(host: str) -> str:
    """'downloads.foo.co.uk' -> 'foo.co.uk'. '' when it isn't a public, buyable domain."""
    host = (host or "").strip().strip(".").lower()
    if not host or "." not in host or any(c in host for c in "$%{}<>*\\ "):
        return ""
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        pass
    labels = host.split(".")
    if labels[-1] in _IGNORE_TLDS or not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", host):
        return ""
    if not re.fullmatch(r"[a-z]{2,24}|xn--[a-z0-9-]+", labels[-1]):
        return ""
    two = ".".join(labels[-2:])
    if two in _PLATFORM or ".".join(labels[-3:]) in _PLATFORM:
        return ""
    dom = ".".join(labels[-3:]) if two in _TWO_LEVEL and len(labels) >= 3 else two
    if dom in _IGNORE_DOMAINS or dom.split(".")[0] in ("example", "your", "my", "foo", "bar"):
        return ""
    return dom


# placeholder names from docs and templates ("my-bucket", "your-bucket-name", "example-data"), not
# real buckets. Kept narrow: a real name may contain "bucket" (Dec 23 fixture "...-bucket-..." was missed)
_PLACEHOLDER_BUCKET = re.compile(r"^(my|your|our|the|example|sample|test|demo|foo|bar)[-_.]?(s3[-_.]?|gcs[-_.]?)?bucket"
                                 r"|^bucket([-_.]?name)?$|bucket[-_.]?name|(^|[-_.])(your|example|placeholder|changeme|"
                                 r"todo|xxx+)([-_.]|$)", re.I)


def _bucket_ok(name: str) -> bool:
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]", name or ""):
        return False
    if ".." in name or _PLACEHOLDER_BUCKET.search(name):
        return False
    try:
        ipaddress.ip_address(name)
        return False
    except ValueError:
        return True


# ------------------------------------------------------------------ manifest readers
_CARGO_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")


def cargo_deps(text: str) -> list[str]:
    """Registry deps from a Cargo.toml: plain version strings, or tables with no path/git/registry
    and no workspace = true. Uses the `package = "..."` rename when present."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return []
    tables: list[dict] = []
    for s in _CARGO_SECTIONS:
        if isinstance(data.get(s), dict):
            tables.append(data[s])
    ws = data.get("workspace")
    if isinstance(ws, dict) and isinstance(ws.get("dependencies"), dict):
        tables.append(ws["dependencies"])
    tgt = data.get("target")
    if isinstance(tgt, dict):
        for t in tgt.values():
            if isinstance(t, dict):
                for s in _CARGO_SECTIONS:
                    if isinstance(t.get(s), dict):
                        tables.append(t[s])
    out: list[str] = []
    for tbl in tables:
        for name, spec in tbl.items():
            if isinstance(spec, dict):
                if any(k in spec for k in ("path", "git", "registry", "registry-index")) or spec.get("workspace"):
                    continue
                name = str(spec.get("package") or name)
            elif not isinstance(spec, str):
                continue
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name) and name not in out:
                out.append(name)
    return out


_GEM_RE = re.compile(r"""^\s*gem\s*\(?\s*['"]([A-Za-z0-9][A-Za-z0-9._-]*)['"](.*)$""")
_GEMSPEC_RE = re.compile(r"""\.add_(?:runtime_|development_)?dependency\s*\(?\s*['"]([A-Za-z0-9][A-Za-z0-9._-]*)['"]""")
_GEM_LOCAL = re.compile(r"\b(path|git|github|gist|bitbucket)\s*:|:(path|git|github)\s*=>")


def gem_deps(lines: list[str], gemspec: bool = False) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for i, ln in enumerate(lines, 1):
        s = ln.split("#", 1)[0]
        m = (_GEMSPEC_RE.search(s) if gemspec else _GEM_RE.match(s))
        if not m:
            continue
        if not gemspec and _GEM_LOCAL.search(m.group(2)):
            continue
        out.append((m.group(1), i))
    return out


_GOREQ_RE = re.compile(r"^\s*(?:require\s+)?([A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[A-Za-z0-9._~-]+)+)\s+v\d")
# hosts whose module paths aren't owned by a buyable domain or a GitHub account
_GO_SKIP_HOSTS = ("golang.org", "google.golang.org", "gopkg.in", "go.uber.org", "k8s.io",
                  "sigs.k8s.io", "cloud.google.com", "go.opentelemetry.io", "gitlab.com",
                  "bitbucket.org", "go.etcd.io", "honnef.co", "gotest.tools", "go.mongodb.org",
                  "gonum.org", "golang.zx2c4.com", "modernc.org", "lukechampine.com")


def go_requires(lines: list[str]) -> list[tuple[str, int]]:
    out, in_block = [], False
    for i, ln in enumerate(lines, 1):
        s = ln.split("//", 1)[0].rstrip()
        if re.match(r"^\s*require\s*\(\s*$", s):
            in_block = True
            continue
        if in_block and s.strip() == ")":
            in_block = False
            continue
        if in_block or s.lstrip().startswith("require "):
            m = _GOREQ_RE.match(s)
            if m:
                out.append((m.group(1), i))
    return out


# lines that fetch code from a URL (not doc links)
_FETCH_RE = re.compile(r"\b(curl|wget|Invoke-WebRequest|iwr|Start-BitsTransfer|git\s+clone|git\s+submodule|"
                       r"pip3?\s+install|--index-url|--extra-index-url|--find-links|-f\s+https?|"
                       r"go\s+get|go\s+install|npm\s+install|registry\s*=|ADD\s+https?|"
                       r"FetchContent_Declare|ExternalProject_Add|URL\s+https?|urlretrieve|"
                       r"requests\.get|download_url|source\s+['\"]https?)", re.I)
_URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)(?::\d+)?[/\s'\"`)]")
_FETCH_FILES = re.compile(r"(\.(sh|bash|zsh|ps1|bat|cmd|mk|cmake|yml|yaml|toml|cfg|ini|txt|"
                          r"py|npmrc|pypirc)$|(^|/)(Dockerfile[^/]*|Makefile|CMakeLists\.txt|"
                          r"Gemfile|\.npmrc|pip\.conf|setup\.py|install[^/]*|bootstrap[^/]*)$)", re.I)

_BUCKET_RES = [
    ("s3", re.compile(r"\bs3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?=[/\s'\"`),]|$)")),
    ("s3", re.compile(r"https?://([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.s3[.-](?:[a-z0-9-]+\.)?amazonaws\.com")),
    ("s3", re.compile(r"https?://([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.s3\.amazonaws\.com")),
    ("s3", re.compile(r"https?://s3[.-]?(?:[a-z0-9-]+\.)?amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?=[/\s'\"`),]|$)")),
    ("gcs", re.compile(r"\bgs://([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])(?=[/\s'\"`),]|$)")),
    ("gcs", re.compile(r"https?://storage\.(?:googleapis|cloud\.google)\.com/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])(?=[/\s'\"`),]|$)")),
]
_BUCKET_FILES = re.compile(r"\.(py|ipynb|js|mjs|ts|sh|bash|yml|yaml|json|toml|cfg|ini|txt|md|rst|"
                           r"java|kt|go|rs|rb|php|cc|cpp|h|tf|conf)$|(^|/)Dockerfile", re.I)


def domains_in(lines: list[str]) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for i, ln in enumerate(lines, 1):
        if "http" not in ln or not _FETCH_RE.search(ln):
            continue
        for m in _URL_RE.finditer(ln + " "):
            d = registrable_domain(m.group(1))
            if d and (d, i) not in out:
                out.append((d, i))
    return out


def buckets_in(lines: list[str]) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    for i, ln in enumerate(lines, 1):
        if "s3" not in ln and "gs://" not in ln and "storage." not in ln:
            continue
        if "{" in ln and re.search(r"(s3|gs)://[^\s'\"]*\{", ln):
            continue  # templated name
        for kind, rx in _BUCKET_RES:
            for m in rx.finditer(ln):
                n = m.group(1).lower()
                if _bucket_ok(n) and (kind, n, i) not in out and not any(o[1] == n for o in out):
                    out.append((kind, n, i))
    return out


# ------------------------------------------------------------------ the check
def _finding(repo, rel, line, lines, commit, rule, bug_class, registry, name, sev, message, extra=None) -> Finding:
    ev = {"registry": registry, "package": name, "chain_parts": 3, "defined_in_repo": False}
    ev.update(extra or {})
    return Finding(repo=repo, rule=rule, bug_class=bug_class, path=rel, line=line, commit=commit,
                   severity=sev, message=message, snippet=snippet_around(lines, line, 4, 6),
                   evidence=ev)


def check(repo: str, clone: Path, all_files: list[str], changed: list[str], commit: str,
          cache: dict, budget: list[int], lookups: dict | None = None) -> list[Finding]:
    """cache: key -> True (exists), shared with depconf. budget: [remaining lookups] across repos.
    lookups: optional overrides for tests {"crates","gem","go","domain","bucket"}."""
    fns = {"crates": crates_exists, "gem": gem_exists, "go": gh_owner_exists,
           "domain": domain_registered, "bucket": bucket_exists}
    fns.update(lookups or {})
    out: list[Finding] = []
    spent = [0]

    def look(key: str, fn, *args) -> bool | None:
        if key in cache:
            return cache[key]
        if budget[0] <= 0 or spent[0] >= MAX_TARGETS_PER_REPO:
            return None
        budget[0] -= 1
        spent[0] += 1
        res = fn(*args)
        if not lookups:
            time.sleep(0.2)
        if res is True:   # only cache "exists": a free name may be taken (fixed) later
            cache[key] = True
        return res

    files = [f for f in changed if not is_test_like(f) and "node_modules/" not in f
             and "/vendor/" not in f"/{f}" and "third_party/" not in f and "third-party/" not in f]
    seen: set[str] = set()
    for rel in files:
        p = clone / rel
        try:
            if not p.is_file() or p.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        name = Path(rel).name
        lines: list[str] | None = None

        def get_lines() -> list[str]:
            nonlocal lines
            if lines is None:
                lines = read_lines(p)
            return lines

        # 1. Cargo / Ruby
        if name == "Cargo.toml":
            ls = get_lines()
            for dep in cargo_deps("\n".join(ls)):
                if f"crates:{dep}" in seen:
                    continue
                seen.add(f"crates:{dep}")
                if look(f"crates:{dep.lower()}", fns["crates"], dep) is False:
                    ln = next((i for i, l in enumerate(ls, 1) if re.match(rf"\s*{re.escape(dep)}\s*=", l)
                               or f'package = "{dep}"' in l), 1)
                    out.append(_finding(repo, rel, ln, ls, commit, "dep.confusion",
                                        "Dependency confusion (crates.io name unclaimed)", "crates.io", dep, "high",
                                        f"`{dep}` is a dependency in `{rel}` but is not registered on crates.io. Anyone "
                                        f"could publish a crate with that name; `cargo build` would download and run "
                                        f"its build script."))
        elif name == "Gemfile" or name.endswith(".gemspec"):
            ls = get_lines()
            for gem, ln in gem_deps(ls, gemspec=name.endswith(".gemspec")):
                if f"gem:{gem}" in seen:
                    continue
                seen.add(f"gem:{gem}")
                if look(f"gem:{gem.lower()}", fns["gem"], gem) is False:
                    out.append(_finding(repo, rel, ln, ls, commit, "dep.confusion",
                                        "Dependency confusion (RubyGems name unclaimed)", "RubyGems", gem, "high",
                                        f"`{gem}` is a dependency in `{rel}` but is not registered on RubyGems. Anyone "
                                        f"could publish a gem with that name; `bundle install` would install it."))
        # 2. Go modules
        elif name == "go.mod":
            ls = get_lines()
            for mod, ln in go_requires(ls):
                host = mod.split("/")[0].lower()
                if host == "github.com" and mod.count("/") >= 2:
                    owner = mod.split("/")[1]
                    if f"go:{owner.lower()}" in seen:
                        continue
                    seen.add(f"go:{owner.lower()}")
                    if look(f"ghowner:{owner.lower()}", fns["go"], owner) is False:
                        out.append(_finding(repo, rel, ln, ls, commit, "dep.confusion-go",
                                            "Go module repo-jacking (GitHub owner no longer exists)", "go",
                                            f"github.com/{owner}", "high",
                                            f"`{mod}` is required in `{rel}`, but the GitHub account `{owner}` no "
                                            f"longer exists. Anyone can register `{owner}` and publish a repository "
                                            f"at that path; builds without a cached module would fetch it.",
                                            {"module": mod}))
                elif not host.endswith(_GO_SKIP_HOSTS):
                    dom = registrable_domain(host)
                    if dom and f"dom:{dom}" not in seen:
                        seen.add(f"dom:{dom}")
                        if look(f"domain:{dom}", fns["domain"], dom) is False:
                            out.append(_finding(repo, rel, ln, ls, commit, "dep.confusion-domain",
                                                "Unregistered domain serves a Go module", "domain", dom, "high",
                                                f"`{mod}` in `{rel}` is a Go module on the domain `{dom}`, which is "
                                                f"not registered. Anyone could buy `{dom}` and serve their own "
                                                f"code for that module path.", {"module": mod}))
        # 3. download domains in scripts / CI / configs
        if _FETCH_FILES.search(rel) and name != "go.mod":
            ls = get_lines()
            for dom, ln in domains_in(ls):
                if f"dom:{dom}" in seen:
                    continue
                seen.add(f"dom:{dom}")
                if look(f"domain:{dom}", fns["domain"], dom) is False:
                    out.append(_finding(repo, rel, ln, ls, commit, "dep.confusion-domain",
                                        "Code downloaded from an unregistered domain", "domain", dom, "high",
                                        f"`{rel}` downloads from `{dom}`, which is not registered. Anyone could buy "
                                        f"`{dom}` and serve their own files to everyone who runs this."))
        # 4. cloud buckets
        if _BUCKET_FILES.search(rel):
            ls = get_lines()
            for kind, bkt, ln in buckets_in(ls):
                if f"{kind}:{bkt}" in seen:
                    continue
                seen.add(f"{kind}:{bkt}")
                if look(f"bucket:{kind}:{bkt}", fns["bucket"], kind, bkt) is False:
                    label = "S3" if kind == "s3" else "Google Cloud Storage"
                    doc = rel.lower().endswith((".md", ".rst", ".txt"))
                    out.append(_finding(repo, rel, ln, ls, commit, "dep.confusion-bucket",
                                        f"Unclaimed {label} bucket referenced", kind, bkt,
                                        "medium" if doc else "high",
                                        f"`{rel}` uses the {label} bucket `{bkt}`, which does not exist. Anyone could "
                                        f"create a bucket with that name and serve or collect data in its place.",
                                        {"bucket_kind": kind, "docs_only": doc}))
    if out:
        log(f"{repo}: {len(out)} unclaimed names (crates/gems/go/domains/buckets)")
    return out
