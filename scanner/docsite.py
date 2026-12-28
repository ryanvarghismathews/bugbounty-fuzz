#!/usr/bin/env python3
"""Docs-site addresses that someone else could claim (Dec 28).

A repo's docs settings name the web address its site is served at: a GitHub Pages `CNAME` file,
`url:` in docusaurus.config.js or Jekyll's _config.yml, `site_url:` in mkdocs.yml, `html_baseurl`
in Sphinx's conf.py, `homepage` in package.json. When that address points at a hosting service
where nobody holds the site any more, anyone can sign up there and serve pages on Meta's address
(subdomain takeover). Three cases are checked:

1. the address's domain is not registered at all (rule dep.confusion-domain, as in supplyext);
2. the address is an alias (DNS CNAME) for a name on a hosting service, and that name does not
   exist (rule dep.confusion-docsite);
3. the address points at GitHub Pages, Heroku, Read the Docs or an S3 website, and the service
   answers with its own "no site here" page (rule dep.confusion-docsite).

Everything is a read-only DNS lookup or one plain HTTP GET of the site's front page. Nothing is
registered, created or claimed. Results go through the same facts / value / strict gate as the
other unclaimed-name checks; the facts step looks again with lookup("docsite", host).
"""
from __future__ import annotations

import json
import os
import random
import re
import socket
import struct
import time
import urllib.error
import urllib.request
from pathlib import Path

from .common import Finding, is_test_like, log, read_lines, snippet_around
from . import supplyext

UA = "bugbounty-docsite-check/1.0 (read-only lookups)"
MAX_HOSTS_PER_REPO = 10
RECHECK_DAYS = 30              # a site found fine is looked at again after this many days

# hosting services where a dangling alias can be claimed by signing up, with the text their
# "nothing here" page shows (from the public can-i-take-over-xyz list; only ones marked claimable)
SERVICES = [
    ("GitHub Pages", (".github.io",), "There isn't a GitHub Pages site here"),
    ("Heroku", (".herokuapp.com", ".herokudns.com"), "no-such-app"),
    ("Read the Docs", (".readthedocs.io", ".readthedocs.org"), "unknown to Read the Docs"),
    ("Amazon S3 website", (".s3-website", ".s3.amazonaws.com"), "NoSuchBucket"),
    ("Azure", (".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".trafficmanager.net",
               ".blob.core.windows.net", ".azureedge.net"), None),
    ("Surge", (".surge.sh",), "project not found"),
]
GITHUB_PAGES_IPS = {"185.199.108.153", "185.199.109.153", "185.199.110.153", "185.199.111.153"}
# addresses that belong to a platform account, not to a site setting worth checking here
_SKIP_HOSTS = re.compile(r"(^|\.)(github\.com|githubusercontent\.com|npmjs\.(com|org)|pypi\.org|"
                         r"localhost|example\.(com|org|net)|crates\.io|rubygems\.org)$")


# ------------------------------------------------------------------ where docs addresses live
_HOST_RE = r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})"
SOURCES = [
    # (file test, regex whose group 1 is the host)
    (lambda n, rel: n == "CNAME", re.compile(r"^\s*(?:https?://)?([A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*$")),
    (lambda n, rel: re.fullmatch(r"docusaurus\.config\.(js|ts|mjs|cjs)", n) is not None,
     re.compile(r"^\s*url\s*:\s*['\"`]" + _HOST_RE)),
    (lambda n, rel: n in ("mkdocs.yml", "mkdocs.yaml"), re.compile(r"^\s*site_url\s*:\s*['\"]?" + _HOST_RE)),
    (lambda n, rel: n in ("_config.yml", "_config.yaml"), re.compile(r"^\s*url\s*:\s*['\"]?" + _HOST_RE)),
    (lambda n, rel: n == "conf.py", re.compile(r"^\s*html_baseurl\s*=\s*['\"]" + _HOST_RE)),
    (lambda n, rel: n == "package.json", re.compile(r"^\s*\"homepage\"\s*:\s*\"" + _HOST_RE)),
    (lambda n, rel: n in ("book.toml",), re.compile(r"^\s*cname\s*=\s*['\"]([A-Za-z0-9.-]+\.[A-Za-z]{2,})")),
]


def hosts_in(rel: str, lines: list[str]) -> list[tuple[str, int]]:
    name = Path(rel).name
    out: list[tuple[str, int]] = []
    for test, rx in SOURCES:
        if not test(name, rel):
            continue
        for i, ln in enumerate(lines, 1):
            m = rx.search(ln)
            if m:
                h = m.group(1).strip(".").lower()
                if h and not _SKIP_HOSTS.search(h) and supplyext.registrable_domain(h) \
                        and all(h != o[0] for o in out):
                    out.append((h, i))
        if name == "CNAME":
            out = out[:1]          # GitHub Pages reads only the first line
    return out


# ------------------------------------------------------------------ DNS (no extra packages)
def _nameserver() -> str:
    try:
        for ln in Path("/etc/resolv.conf").read_text().splitlines():
            p = ln.split()
            if len(p) >= 2 and p[0] == "nameserver":
                return p[1]
    except OSError:
        pass
    return "1.1.1.1"


def build_query(name: str, qtype: int, qid: int) -> bytes:
    q = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.strip(".").split(".")) + b"\0"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", qtype, 1)


def _read_name(msg: bytes, off: int) -> tuple[str, int]:
    labels, jumped, end, hops = [], False, off, 0
    while True:
        if off >= len(msg) or hops > 40:
            raise ValueError("bad name")
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if not jumped:
                end = off + 2
            off = ((n & 0x3F) << 8) | msg[off + 1]
            jumped, hops = True, hops + 1
            continue
        if n == 0:
            if not jumped:
                end = off + 1
            return ".".join(labels), end
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n


def parse_answer(msg: bytes, qid: int) -> tuple[str, list[tuple[int, str]]]:
    """-> (status, [(type, value)]). status: ok, nxdomain, servfail or bad."""
    if len(msg) < 12:
        return "bad", []
    rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
    if rid != qid:
        return "bad", []
    rcode = flags & 0xF
    if rcode == 3:
        return "nxdomain", []
    if rcode != 0:
        return "servfail", []
    off = 12
    try:
        for _ in range(qd):
            _, off = _read_name(msg, off)
            off += 4
        out = []
        for _ in range(an):
            _, off = _read_name(msg, off)
            t, _c, _ttl, ln = struct.unpack(">HHIH", msg[off:off + 10])
            off += 10
            data = msg[off:off + ln]
            if t == 5:
                out.append((5, _read_name(msg, off)[0].lower()))
            elif t == 1 and ln == 4:
                out.append((1, socket.inet_ntoa(data)))
            off += ln
        return "ok", out
    except (ValueError, struct.error, IndexError):
        return "bad", []


def dns(name: str, qtype: int, server: str | None = None, timeout: float = 4.0) -> tuple[str, list]:
    """One UDP DNS query, two tries. ("error", []) when no answer came."""
    server = server or _nameserver()
    for _ in range(2):
        qid = random.randint(0, 0xFFFF)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(build_query(name, qtype, qid), (server, 53))
            msg, _ = s.recvfrom(4096)
            st, ans = parse_answer(msg, qid)
            if st != "bad":
                return st, ans
        except OSError:
            pass
        finally:
            s.close()
    return "error", []


def _http(host: str, timeout: int = 12) -> tuple[int, str]:
    """GET http://host/ (no redirects followed across hosts). (status, first 8 KB); 0 = no answer."""
    class _NoRedir(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    try:
        op = urllib.request.build_opener(_NoRedir)
        req = urllib.request.Request(f"http://{host}/", headers={"User-Agent": UA}, method="GET")
        with op.open(req, timeout=timeout) as r:
            return r.status, r.read(8192).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(8192).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return e.code, ""
    except Exception:  # noqa: BLE001
        return 0, ""


def _service_of(name: str):
    for label, suffixes, text in SERVICES:
        if any(name.endswith(s) or (s.startswith(".s3-website") and ".s3-website" in name) for s in suffixes):
            return label, text
    return None, None


_TRUSTED: list[bool] = []


def dns_trusted() -> bool:
    """Some networks answer "no such name" for everything (a captive portal, a filtering resolver):
    then a dangling alias can't be told apart. Ask once for names that always exist."""
    if not _TRUSTED:
        ok = all(dns(n, 1)[0] == "ok" and any(t == 1 for t, _ in dns(n, 1)[1]) for n in ("github.com", "pypi.org"))
        _TRUSTED.append(ok)
        if not ok:
            log("docs-site check: this network's DNS can't be trusted (well-known names don't resolve); skipped")
    return _TRUSTED[0]


# ------------------------------------------------------------------ the decision
def inspect(host: str, dns_fn=None, http_fn=None) -> dict:
    """{"claimable": True/False/None, "why": str, "service": str, "target": str}.
    True = someone else could take the address, False = fine, None = can't tell."""
    if dns_fn is None and not dns_trusted():
        return {"claimable": None, "why": "DNS on this network can't be trusted"}
    # a "no such name" from the local resolver is asked again of a public one before it counts
    confirm = (lambda n: dns(n, 1, server="1.1.1.1")[0] == "nxdomain") if dns_fn is None else (lambda n: True)
    dns_fn, http_fn = dns_fn or dns, http_fn or _http
    st, ans = dns_fn(host, 5)
    if st == "error":
        return {"claimable": None, "why": "no DNS answer"}
    cname = next((v for t, v in ans if t == 5), "")
    if cname:
        svc, text = _service_of(cname)
        if not svc:
            return {"claimable": False, "why": f"alias for {cname}, not a claimable hosting service"}
        st2, ans2 = dns_fn(cname, 1)
        if st2 == "nxdomain" and not confirm(cname):
            return {"claimable": None, "why": "resolvers disagree about the alias"}
        if st2 == "nxdomain":
            return {"claimable": True, "service": svc, "target": cname,
                    "why": f"alias for `{cname}` on {svc}, and that name doesn't exist"}
        if st2 == "error":
            return {"claimable": None, "why": "no DNS answer for the alias"}
    else:
        if st == "nxdomain":
            return {"claimable": None, "why": "name doesn't exist (domain check covers it)"}
        st1, ans1 = dns_fn(host, 1)
        ips = {v for t, v in ans1 if t == 1}
        if st1 != "ok" or not ips:
            return {"claimable": None, "why": "no address"}
        if not ips & GITHUB_PAGES_IPS:
            return {"claimable": False, "why": "not on a hosting service this check knows"}
        svc, text = "GitHub Pages", SERVICES[0][2]
    if not text:
        return {"claimable": False, "why": f"on {svc}, which has no 'no site here' page to read"}
    code, body = http_fn(host)
    if code == 0:
        return {"claimable": None, "why": "site didn't answer"}
    if text.lower() in (body or "").lower():
        return {"claimable": True, "service": svc, "target": cname or host,
                "why": f"points at {svc}, which answers that no site is set up there"}
    return {"claimable": False, "why": f"{svc} serves a site there"}


def still_fine(host: str) -> bool | None:
    """For the facts recheck (lookup("docsite", host)): True = nothing to claim now."""
    r = inspect(host)
    return None if r["claimable"] is None else (not r["claimable"])


def check(repo: str, clone: Path, changed: list[str], commit: str, state: dict, budget: list[int],
          dns_fn=None, http_fn=None, domain_fn=None, today: float | None = None,
          ignore_ok: bool = False) -> list[Finding]:
    ok = state.setdefault("docsite_ok", {})
    now = today if today is not None else time.time()
    domain_fn = domain_fn or supplyext.domain_registered
    out: list[Finding] = []
    seen: set[str] = set()
    n = 0
    for rel in changed:
        if is_test_like(rel) or "node_modules/" in rel or "third_party/" in rel or "/vendor/" in f"/{rel}":
            continue
        p = clone / rel
        try:
            if not p.is_file() or p.stat().st_size > 300_000:
                continue
        except OSError:
            continue
        nm = Path(rel).name
        if not any(test(nm, rel) for test, _ in SOURCES):
            continue
        lines = read_lines(p)
        for host, ln in hosts_in(rel, lines):
            if host in seen:
                continue
            seen.add(host)
            if not ignore_ok and now - ok.get(host, 0) < RECHECK_DAYS * 86400:
                continue
            if n >= MAX_HOSTS_PER_REPO or budget[0] <= 0:
                break
            n += 1
            budget[0] -= 1
            dom = supplyext.registrable_domain(host)
            if domain_fn(dom) is False:
                out.append(Finding(
                    repo=repo, rule="dep.confusion-domain", bug_class="Docs site on an unregistered domain",
                    path=rel, line=ln, commit=commit, severity="high", source="docsite",
                    message=(f"`{rel}` says the docs site is at `{host}`, but `{dom}` is not registered. "
                             f"Anyone could buy `{dom}` and publish pages that readers take as the project's."),
                    snippet=snippet_around(lines, ln, 3, 3),
                    evidence={"registry": "domain", "package": dom, "chain_parts": 2, "defined_in_repo": False,
                              "docs_site": host}))
                continue
            r = inspect(host, dns_fn, http_fn)
            if r["claimable"] is True:
                out.append(Finding(
                    repo=repo, rule="dep.confusion-docsite", bug_class="Docs site address can be taken over",
                    path=rel, line=ln, commit=commit, severity="high", source="docsite",
                    message=(f"`{rel}` says the docs site is at `{host}`. It {r['why']}. Anyone could set up a "
                             f"{r['service']} site there and serve pages on this address."),
                    snippet=snippet_around(lines, ln, 3, 3),
                    evidence={"registry": "docsite", "package": host, "service": r["service"],
                              "target": r.get("target", ""), "chain_parts": 2, "defined_in_repo": False}))
            elif r["claimable"] is False:
                ok[host] = now
    if out:
        log(f"{repo}: {len(out)} docs-site addresses someone else could claim")
    return out
