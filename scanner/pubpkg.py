#!/usr/bin/env python3
"""What Meta's published npm and PyPI packages ship, compared with their code on GitHub (Dec 28).

A package on npm or PyPI is built on someone's computer or in CI, and files that were never
committed can slip in: a .env, an .npmrc with a publish token, a private key, a config with an API
key. Those files reach everyone who installs the package, even though the GitHub repo looks clean.

For each package a listed repo defines (package.json without "private", pyproject.toml,
setup.cfg, setup.py), this:
1. reads the registry's page for the package and goes on only if its repository link points back
   at this repo (so a stranger's package with the same name is never looked at);
2. downloads the newest release (npm tarball; PyPI source archive, else wheel), at most 15 MB,
   into memory only, and reads it one file at a time;
3. looks for the same secrets as the repo scan, and for credential files (.env, .npmrc with a
   token, .pypirc, private keys) that are in the package but not in the repo.

Read-only GETs. Nothing is installed or run. Each package version is looked at once. Secret
findings use the same rules as the repo scan (secret.*), so the same facts / value / strict gate
applies; one found only in the package (not committed) counts as corroborated, because it shipped
by mistake.
"""
from __future__ import annotations

import io
import json
import re
import tarfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

from .codechecks import BINARY_EXT, SECRET_PATTERNS, _secret_finding
from .common import Finding, is_test_like, log, read_lines

UA = "bugbounty-pkg-check/1.0 (read-only)"
MAX_ARCHIVE_BYTES = 15_000_000
MAX_MEMBER_BYTES = 1_000_000
MAX_PACKAGES_PER_REPO = 6
CRED_FILES = re.compile(r"(^|/)(\.env(\.[a-z]+)?|\.npmrc|\.pypirc|\.netrc|id_rsa|id_ed25519|id_ecdsa|"
                        r"credentials(\.json)?|service[-_]account.*\.json|[^/]*\.pem|[^/]*\.key|[^/]*\.p12|"
                        r"[^/]*\.pfx)$", re.I)
_ENV_SAFE = re.compile(r"(^|/)\.env\.(example|sample|template|dist|defaults?)$", re.I)


# ------------------------------------------------------------------ network
def _get(url: str, limit: int, timeout: int = 30) -> tuple[int, bytes]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ln = r.headers.get("Content-Length")
            if ln and ln.isdigit() and int(ln) > limit:
                return -1, b""
            data = r.read(limit + 1)
            return (-1, b"") if len(data) > limit else (r.status, data)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception:  # noqa: BLE001
        return 0, b""


def _json(url: str):
    st, body = _get(url, 8_000_000)
    if st != 200:
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


def links_to_repo(urls: list[str], full: str) -> bool:
    org, _, name = full.lower().partition("/")
    # Meta moved github.com/facebook's repos to github.com/meta in 2026; old packages still name facebook/
    wants = ["github.com/" + full.lower()] + ([f"github.com/facebook/{name}"] if org == "meta" else []) + \
        ([f"github.com/meta/{name}"] if org == "facebook" else [])
    return any(_links(urls, w) for w in wants)


def _links(urls: list[str], want: str) -> bool:
    for u in urls:
        u = (u or "").lower().replace("git+", "").replace("git://", "https://").replace("git@github.com:", "github.com/")
        u = re.sub(r"\.git($|#|/)", r"\1", u)
        if re.search(re.escape(want) + r"($|[/#?])", u):
            return True
    return False


def npm_release(name: str, full: str, get_json=None) -> dict | None:
    """{"version", "url", "kind"} of the newest release, if npm says it comes from this repo."""
    get_json = get_json or _json
    m = get_json("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@") + "/latest")
    if not isinstance(m, dict):
        return None
    repo = m.get("repository")
    urls = [repo if isinstance(repo, str) else (repo or {}).get("url", ""), m.get("homepage", ""),
            (m.get("bugs") or {}).get("url", "") if isinstance(m.get("bugs"), dict) else ""]
    if not links_to_repo(urls, full):
        return None
    url = (m.get("dist") or {}).get("tarball", "")
    if not url.startswith("https://registry.npmjs.org/"):
        return None
    return {"version": str(m.get("version", "")), "url": url, "kind": "tgz"}


def pypi_release(name: str, full: str, get_json=None) -> dict | None:
    get_json = get_json or _json
    m = get_json("https://pypi.org/pypi/" + urllib.parse.quote(name) + "/json")
    if not isinstance(m, dict):
        return None
    info = m.get("info") or {}
    urls = [info.get("home_page") or "", info.get("download_url") or ""] + \
        list((info.get("project_urls") or {}).values())
    if not links_to_repo(urls, full):
        return None
    files = m.get("urls") or []
    pick = next((f for f in files if f.get("packagetype") == "sdist" and f.get("filename", "").endswith(".tar.gz")), None) \
        or next((f for f in files if f.get("filename", "").endswith(".whl")), None)
    if not pick or not str(pick.get("url", "")).startswith("https://files.pythonhosted.org/"):
        return None
    return {"version": str(info.get("version", "")), "url": pick["url"],
            "kind": "tgz" if pick["filename"].endswith(".tar.gz") else "zip"}


# ------------------------------------------------------------------ which packages a repo defines
def packages_in(clone: Path, files: list[str]) -> list[tuple[str, str, str]]:
    """[(registry, name, dir in repo)], skipping tests, examples and vendored copies."""
    out: list[tuple[str, str, str]] = []
    for rel in files:
        n = Path(rel).name
        if n not in ("package.json", "pyproject.toml", "setup.cfg", "setup.py"):
            continue
        if is_test_like(rel) or re.search(r"(^|/)(node_modules|third[-_]party|vendor|examples?|fixtures?)/", rel):
            continue
        p = clone / rel
        try:
            if p.stat().st_size > 400_000:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        d = str(Path(rel).parent)
        name = ""
        reg = "npm" if n == "package.json" else "pypi"
        if n == "package.json":
            try:
                j = json.loads(text)
            except ValueError:
                continue
            if isinstance(j, dict) and not j.get("private") and j.get("name") and j.get("version"):
                name = str(j["name"])
        elif n == "pyproject.toml":
            try:
                name = str(((tomllib.loads(text).get("project") or {}).get("name")) or "")
            except tomllib.TOMLDecodeError:
                name = ""
        elif n == "setup.cfg":
            m = re.search(r"^\[metadata\][^\[]*?^name\s*=\s*([A-Za-z0-9._-]+)", text, re.M | re.S)
            name = m.group(1) if m else ""
        else:
            m = re.search(r"\bsetup\s*\((?:.|\n)*?\bname\s*=\s*['\"]([A-Za-z0-9._-]+)['\"]", text)
            name = m.group(1) if m else ""
        if name and re.fullmatch(r"@?[A-Za-z0-9][A-Za-z0-9._/-]*", name) and \
                not any(o[0] == reg and o[1].lower() == name.lower() for o in out):
            out.append((reg, name, "" if d == "." else d))
    return out


# ------------------------------------------------------------------ reading an archive
def members(data: bytes, kind: str):
    """Yield (path inside the package, bytes) one regular file at a time, at most 1 MB each."""
    if kind == "tgz":
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            for m in t:
                if not m.isreg() or m.size > MAX_MEMBER_BYTES:
                    continue
                f = t.extractfile(m)
                if f:
                    yield m.name, f.read()
    else:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                if i.is_dir() or i.file_size > MAX_MEMBER_BYTES:
                    continue
                yield i.filename, z.read(i)


def _strip_top(path: str, kind: str) -> str:
    """npm tarballs put everything under package/, sdists under name-version/."""
    if kind == "tgz" and "/" in path:
        return path.split("/", 1)[1]
    return path


def scan_archive(repo: str, reg: str, name: str, ver: str, data: bytes, kind: str, repo_dir: str,
                 repo_files: set[str], commit: str) -> list[Finding]:
    out: list[Finding] = []
    base = f"{reg}:{name}@{ver}"
    for raw, blob in members(data, kind):
        rel = _strip_top(raw, kind)
        in_repo = rel in repo_files or (f"{repo_dir}/{rel}" if repo_dir else rel) in repo_files
        shown = f"{base}/{rel}"
        if Path(rel).suffix.lower() in BINARY_EXT or b"\0" in blob[:2048]:
            continue
        text = blob.decode("utf-8", "replace")
        lines = text.splitlines()
        hit = False
        for i, ln in enumerate(lines, 1):
            for rule, rx, label in SECRET_PATTERNS:
                if rx.search(ln):
                    f = _secret_finding(repo, shown, i, ln, commit, rule, label,
                                        "\n".join(lines[max(0, i - 3):i + 3]))
                    f.source = "pubpkg"
                    f.message = (f"{label} in the published package `{name}` {ver} on {reg} "
                                 f"(file `{rel}`){'' if in_repo else ', a file that is not in the GitHub repo'}. "
                                 f"Everyone who installs the package gets it.")
                    f.evidence.update({"published_package": f"{reg}:{name}", "version": ver,
                                       "file_in_repo": in_repo})
                    if not in_repo and not f.evidence.get("placeholder"):
                        f.evidence["consensus"] = 2     # shipped by mistake: not a demo value in the code
                    out.append(f)
                    hit = True
                    break
        if not hit and not in_repo and CRED_FILES.search(rel) and not _ENV_SAFE.search(rel) \
                and not is_test_like(rel) and _looks_like_credentials(rel, text):
            out.append(Finding(
                repo=repo, rule="pkg.credential-file", bug_class="Credential file shipped in a published package",
                path=shown, line=1, commit=commit, severity="medium", source="pubpkg",
                message=(f"The published package `{name}` {ver} on {reg} ships `{rel}`, which is not in the "
                         f"GitHub repo and looks like a credentials file. Check what it holds."),
                snippet="(contents not copied)",
                evidence={"published_package": f"{reg}:{name}", "version": ver, "file_in_repo": False}))
    return out


def _looks_like_credentials(rel: str, text: str) -> bool:
    n = Path(rel).name.lower()
    if n in (".npmrc", ".pypirc", ".netrc"):
        return bool(re.search(r"_authToken\s*=\s*[^\s$]|password\s*[=:]\s*\S|^\s*password\s", text, re.I | re.M))
    if n.startswith(".env"):
        return bool(re.search(r"^\s*[A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*\s*=\s*['\"]?[^\s'\"$]{8,}", text, re.M))
    if n.endswith((".pem", ".key")) or n.startswith("id_"):
        return "PRIVATE KEY" in text
    return bool(re.search(r"\"(private_key|client_secret|secret_access_key)\"\s*:", text))


# ------------------------------------------------------------------ entry point
def check(repo: str, clone: Path, all_files: list[str], commit: str, state: dict, budget: list[int],
          get_json=None, get_bytes=None) -> list[Finding]:
    done = state.setdefault("pubpkg_done", {})
    get_bytes = get_bytes or (lambda u: _get(u, MAX_ARCHIVE_BYTES))
    repo_files = set(all_files)
    out: list[Finding] = []
    pk = packages_in(clone, all_files)
    pk.sort(key=lambda x: f"{x[0]}:{x[1].lower()}" in done)    # not looked at yet first, so big monorepos rotate
    for reg, name, d in pk[:MAX_PACKAGES_PER_REPO]:
        if budget[0] <= 0:
            break
        key = f"{reg}:{name.lower()}"
        budget[0] -= 1
        rel = (npm_release if reg == "npm" else pypi_release)(name, repo, get_json)
        if not rel:
            continue
        if done.get(key) == rel["version"]:
            continue
        st, data = get_bytes(rel["url"])
        if st != 200 or not data:
            continue          # too big or not there: try again next scan
        try:
            out += scan_archive(repo, reg, name, rel["version"], data, rel["kind"], d, repo_files, commit)
        except (tarfile.TarError, zipfile.BadZipFile, OSError, EOFError):
            pass
        done[key] = rel["version"]
        del data
        if get_json is None:
            time.sleep(0.3)
    if out:
        log(f"{repo}: {len(out)} findings in its published packages")
    return out
