"""Dependency confusion: dependencies that nobody has registered on the public registry.

Only LOOKS UP names (HTTP GET on pypi.org / registry.npmjs.org). Never registers anything.
"""
from __future__ import annotations

import json
import re
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .common import Finding, is_test_like, log, read_lines, snippet_around
from .depconfusion import PY_STOPLIST   # stdlib + non-package names: never a confusion target

UA = {"User-Agent": "meta-bounty-scanner/1.0 (+https://github.com)"}
REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([<>=!~;].*)?$")
NORMALIZE = re.compile(r"[-_.]+")


def _norm_py(name: str) -> str:
    return NORMALIZE.sub("-", name).lower()


def _exists(url: str) -> bool | None:
    req = urllib.request.Request(url, headers=UA, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status == 200
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        return None
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def pypi_exists(name: str) -> bool | None:
    """Is the name taken on PyPI? Uses the simple index, not /pypi/<name>/json: the JSON API
    answers 404 for a project that is registered but has no files (held, or quarantined by
    PyPI), and nobody else can register such a name. Dec 14: detectron2 and
    flashinfer-jit-cache were reported as unclaimed this way."""
    return _exists(f"https://pypi.org/simple/{urllib.parse.quote(_norm_py(name))}/")


def npm_exists(name: str) -> bool | None:
    return _exists("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))


def npm_scope_exists(scope: str) -> bool | None:
    # an npm org/user page exists if the scope is claimed
    # True if either page exists; False only if BOTH answer "not found"; None (unknown) otherwise,
    # so a timeout or rate limit is never read as "unclaimed"
    org = _exists(f"https://www.npmjs.com/org/{urllib.parse.quote(scope.lstrip('@'))}")
    if org is True:
        return True
    user = _exists(f"https://www.npmjs.com/~{urllib.parse.quote(scope.lstrip('@'))}")
    if user is True:
        return True
    return False if (org is False and user is False) else None


# a requirement line pip accepts: name, optional [extras], then a version, marker or "@ url"
# The version operator must be one pip knows: a lone "=" (conda's "pytorch-cuda=12.1") makes pip
# stop on the whole file (Dec 14: facebookresearch/MMCSG's conda list was read as a pip file).
_PIP_REQ_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\s*(\[[^\]]*\])?\s*"
                         r"(\(?\s*(?:===|==|!=|<=|>=|~=|<(?!=)|>(?!=))\s*[^<>=!~\s,;]*\S*.*|;.*|@.*)?$")
_ABS_FILE_RE = re.compile(r"@\s*file:///", re.I)
_PIP_PATHLIKE = ("-", ".", "/", "~", "git+", "hg+", "svn+", "bzr+", "http:", "https:", "file:")


def requirements_problem(lines: list[str]) -> tuple[int, str] | None:
    """(line, text) of the first line pip can't read, or None. pip reads the WHOLE requirements
    file before it installs anything, so one bad line (e.g. "pip install foo" pasted in) means
    `pip install -r` stops and fetches nothing: no package from that file gets installed.
    Only clear cases count; anything unusual (URLs, paths, ${VARS}, options) is treated as fine."""
    i, n = 0, len(lines)
    while i < n:
        start = i + 1
        ln = lines[i]
        while ln.rstrip().endswith("\\") and i + 1 < n:   # line continuation
            i += 1
            ln = ln.rstrip()[:-1] + " " + lines[i]
        i += 1
        s = re.split(r"(?:^|\s)#", ln, maxsplit=1)[0].strip()
        if _ABS_FILE_RE.search(s):
            return start, s       # "pkg @ file:///croot/..." from a conda `pip freeze`: that path exists
            #                       only on the author's machine, and pip stops before installing anything
        if not s or s.lower().startswith(_PIP_PATHLIKE) or "://" in s or "$" in s or "\\" in s:
            continue
        s = re.split(r"\s+--?[A-Za-z]", s, maxsplit=1)[0].strip()   # per-line options (--hash=...)
        if s and not _PIP_REQ_RE.match(s):
            return start, s
    return None


def _uv_sourced(data: dict) -> set[str]:
    """Names that [tool.uv.sources] pins to a git repo, URL, path, workspace or named index:
    uv never looks them up on public PyPI, so they are not a confusion target."""
    src = ((data.get("tool") or {}).get("uv") or {}).get("sources") or {}
    return {_norm_py(k) for k in src} if isinstance(src, dict) else set()


def _python_deps(clone: Path, rel: str) -> tuple[list[tuple[str, int]], bool]:
    """returns ([(name, line)], uses_extra_index)"""
    lines = read_lines(clone / rel)
    deps, extra = [], False
    name = Path(rel).name
    if name.startswith("requirements") and name.endswith((".txt", ".in")):
        bad = requirements_problem(lines)
        if bad:
            log(f"{rel}: pip can't read line {bad[0]} ({bad[1][:60]!r}), so nothing in it installs; skipped")
            return [], False
        for i, ln in enumerate(lines, 1):
            s = ln.split("#", 1)[0].strip()
            if not s:
                continue
            if s.startswith(("--extra-index-url", "--index-url", "-i ")):
                extra = True
                continue
            if s.startswith(("-", "git+", "http", ".", "/")) or "@" in s or "://" in s:
                continue
            m = REQ_LINE_RE.match(s)
            if m:
                deps.append((m.group(1), i))
    elif name == "pyproject.toml":
        try:
            data = tomllib.loads("\n".join(lines))
        except tomllib.TOMLDecodeError:
            return [], False
        raw = list((data.get("project") or {}).get("dependencies") or [])
        for grp in ((data.get("project") or {}).get("optional-dependencies") or {}).values():
            raw += list(grp)
        for grp in (data.get("dependency-groups") or {}).values():
            raw += [x for x in grp if isinstance(x, str)]
        pinned = _uv_sourced(data)
        text = "\n".join(lines)
        extra = "extra-index-url" in text or "[[tool.uv.index]]" in text or "[[tool.poetry.source]]" in text
        for r in raw:
            if "@" in r or "://" in r:
                continue
            m = REQ_LINE_RE.match(r.strip())
            if m and _norm_py(m.group(1)) in pinned:
                continue          # [tool.uv.sources] installs it from git/url/path/index, not PyPI
            if m:
                line = next((i for i, l in enumerate(lines, 1) if m.group(1) in l), 1)
                deps.append((m.group(1), line))
    return deps, extra


def _npm_deps(clone: Path, rel: str) -> list[tuple[str, int]]:
    lines = read_lines(clone / rel)
    try:
        data = json.loads("\n".join(lines))
    except (json.JSONDecodeError, RecursionError):
        return []
    if not isinstance(data, dict):     # e.g. a test fixture whose top level is [] or null
        return []
    out = []
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(key)
        if not isinstance(deps, dict):
            continue
        for name, ver in deps.items():
            v = str(ver)
            if v.startswith(("file:", "link:", "workspace:", "git", "http", "github:", "npm:", "portal:")) or "/" in v:
                continue
            line = next((i for i, l in enumerate(lines, 1) if f'"{name}"' in l), 1)
            out.append((name, line))
    return out


def _local_package_names(clone: Path, files: list[str]) -> set[str]:
    """Names of packages defined inside the repo (monorepo workspaces are not confusion)."""
    names = set()
    for rel in files:
        n = Path(rel).name
        try:
            if n == "package.json":
                d = json.loads((clone / rel).read_text(encoding="utf-8", errors="replace"))
                if isinstance(d, dict) and d.get("name"):
                    names.add(str(d["name"]).lower())
            elif n == "pyproject.toml":
                d = tomllib.loads((clone / rel).read_text(encoding="utf-8", errors="replace"))
                proj, tool = d.get("project"), d.get("tool")
                nm = (proj.get("name") if isinstance(proj, dict) else None) or \
                    (((tool.get("poetry") or {}) if isinstance(tool, dict) else {}).get("name"))
                if isinstance(nm, str) and nm:
                    names.add(_norm_py(nm))
            elif n == "setup.py":
                m = re.search(r"name\s*=\s*['\"]([^'\"]+)['\"]", (clone / rel).read_text(encoding="utf-8", errors="replace"))
                if m:
                    names.add(_norm_py(m.group(1)))
        except (OSError, ValueError, RecursionError, AttributeError, tomllib.TOMLDecodeError):
            continue
    return names


_BUILD_FILE_RE = re.compile(r"(^|/)(\.github/workflows/[^/]+\.ya?ml|Dockerfile[^/]*|Makefile|[^/]+\.sh|tox\.ini|noxfile\.py|"
                            r"setup\.cfg|\.gitlab-ci\.yml|azure-pipelines\.yml|\.circleci/config\.yml)$")


def ci_installs_manifest(clone: Path, all_files: list[str], manifest_rel: str) -> bool:
    """Read-only fact: does any CI/build file in the repo install from this manifest?
    requirements*.txt -> referenced by name (pip install -r X); package.json/pyproject -> an
    npm/yarn/pnpm/pip install that runs in (or names) that directory."""
    name = Path(manifest_rel).name
    d = str(Path(manifest_rel).parent).replace("\\", "/")
    d = "" if d == "." else d
    for rel in all_files[:20000]:
        if not _BUILD_FILE_RE.search(rel):
            continue
        try:
            t = (clone / rel).read_text(encoding="utf-8", errors="replace")[:200000]
        except OSError:
            continue
        if name.startswith("requirements"):
            # the reference must name THIS file: `-r requirements.txt` in a root Dockerfile installs
            # the root file, not droidlet/.../requirements.txt (Dec 14: fairo was misread this way).
            # A build file in the same folder may use the bare name.
            here = str(Path(rel).parent).replace("\\", "/")
            here = "" if here == "." else here
            for m in re.finditer(r"(?:-r|--requirement)[ =]?\s*([^\s;&|'\"]+)", t):
                ref = m.group(1).lstrip("./")
                if ref == manifest_rel or ref.endswith("/" + manifest_rel) or \
                        (ref == name and here == d) or (d and ref.endswith(d + "/" + name)):
                    return True
        elif name == "package.json":
            if re.search(r"\b(npm\s+(ci|install|i)\b|yarn(\s+install)?\b|pnpm\s+(i|install)\b)", t) and \
                    (not d or d in t):
                return True
        elif name == "pyproject.toml":
            if re.search(r"pip3?\s+install\s+[^\n]*(\.|-e)\b|uv\s+sync|poetry\s+install|pip install \.", t) and \
                    (not d or d in t):
                return True
    return False


def check(repo: str, clone: Path, all_files: list[str], changed: list[str], commit: str,
          cache: dict, budget: list[int]) -> list[Finding]:
    """cache: name-key -> bool (exists). budget: [remaining lookups] shared across repos."""
    out: list[Finding] = []
    manifests = [f for f in changed if (Path(f).name.startswith("requirements") and f.endswith((".txt", ".in")))
                 or Path(f).name in ("pyproject.toml", "package.json")]
    manifests = [f for f in manifests if "node_modules/" not in f and not is_test_like(f)]
    if not manifests:
        return out
    local = _local_package_names(clone, [f for f in all_files if Path(f).name in ("package.json", "pyproject.toml", "setup.py")])

    def lookup(key: str, fn, arg) -> bool | None:
        if key in cache:
            return cache[key]
        if budget[0] <= 0:
            return None
        budget[0] -= 1
        res = fn(arg)
        time.sleep(0.2)
        if res is True:  # only cache "exists": an unclaimed name may be registered (fixed) later
            cache[key] = res
        return res

    for rel in manifests:
        lines = read_lines(clone / rel)
        if Path(rel).name == "package.json":
            for name, line in _npm_deps(clone, rel):
                if name.lower() in local:
                    continue
                ex = lookup(f"npm:{name}", npm_exists, name)
                if ex is False:
                    scope_note, sev = "", "high"
                    if name.startswith("@"):
                        scope = name.split("/")[0]
                        sc = lookup(f"npmscope:{scope}", npm_scope_exists, scope)
                        if sc is not False:
                            continue  # scope owned (or unknown): not reportable
                        scope_note = f" The scope `{scope}` also appears unclaimed."
                    fd = _finding(repo, rel, line, lines, commit, "npm", name, sev, scope_note)
                    fd.evidence["defined_in_repo"] = False
                    fd.evidence["ci_installs_manifest"] = ci_installs_manifest(clone, all_files, rel)
                    out.append(fd)
        else:
            deps, extra = _python_deps(clone, rel)
            for name, line in deps:
                if _norm_py(name) in local or name.lower() in PY_STOPLIST or _norm_py(name) in PY_STOPLIST:
                    continue
                ex = lookup(f"pypi:{_norm_py(name)}", pypi_exists, name)
                if ex is False:
                    note = " The project also configures an extra package index, the classic confusion setup." if extra else ""
                    fd = _finding(repo, rel, line, lines, commit, "PyPI", name, "high", note)
                    fd.evidence["defined_in_repo"] = False
                    fd.evidence["private_index"] = bool(extra)
                    fd.evidence["ci_installs_manifest"] = ci_installs_manifest(clone, all_files, rel)
                    out.append(fd)
    if out:
        log(f"{repo}: {len(out)} unclaimed dependency names")
    return out


def _finding(repo, rel, line, lines, commit, registry, name, sev, note) -> Finding:
    return Finding(
        repo=repo, rule="dep.confusion", bug_class=f"Dependency confusion ({registry} name unclaimed)",
        path=rel, line=line, commit=commit, severity=sev,
        message=(f"`{name}` is a dependency in `{rel}` but is not registered on public {registry}. "
                 f"Anyone could publish a malicious `{name}` there; installs that resolve against the public "
                 f"registry would run it.{note}"),
        snippet=snippet_around(lines, line, 4, 6),
        evidence={"registry": registry, "package": name, "chain_parts": 3})
