#!/usr/bin/env python3
"""Dependency-confusion detector: find declared dependencies whose names are UNCLAIMED on the
public registry. An unclaimed name an internal build pulls = an attacker can publish it and get
code execution in Meta's pipeline. High-value, free (just registry HEAD checks)."""
from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

from .common import Finding, log

UA = "Mozilla/5.0 (compatible; dep-check/1.0)"
MAX_DEPS = 60  # bound registry requests per repo

# Names that are NOT real installable PyPI packages, so "unclaimed on PyPI" means nothing:
# the Python stdlib (you never pip-install these) plus common non-package / stray requirement lines.
PY_STOPLIST = {m.lower() for m in getattr(sys, "stdlib_module_names", set())} | {
    "python", "python3", "pip", "setuptools", "wheel", "pip-tools", "requirements",
    "test", "tests", "todo", "none", "example", "name", "packaging"}


def _exists(url: str) -> bool | None:
    """True=name claimed, False=unclaimed (404), None=unknown (error/rate limit)."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
        with urllib.request.urlopen(req, timeout=12) as r:
            return r.status == 200
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        return None
    except Exception:  # noqa: BLE001
        return None


def _npm_names(data: dict) -> list[str]:
    names = []
    if not isinstance(data, dict):
        return names
    for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(k)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            # skip relative/file/git specs (not registry-resolved)
            if isinstance(spec, str) and re.match(r"(file:|link:|git\+|github:|https?:|\.\.?/)", spec):
                continue
            names.append(name)
    return names


def _local_names(clone: Path) -> set[str]:
    """Packages defined inside the repo (monorepo workspaces): an 'unclaimed' one is not confusion."""
    from .depconf import _local_package_names
    files = []
    for pat in ("package.json", "pyproject.toml", "setup.py"):
        files += [str(p.relative_to(clone)) for p in list(clone.rglob(pat))[:200] if "node_modules" not in p.parts]
    names = _local_package_names(clone, files)
    return names | {re.sub(r"[-_.]+", "-", n).lower() for n in names}


def check(repo: str, clone: Path, commit: str) -> list[Finding]:
    out: list[Finding] = []
    checked = 0
    local = _local_names(clone)
    # ---- npm (package.json) ----
    for pj in list(clone.rglob("package.json"))[:20]:
        if "node_modules" in pj.parts:
            continue
        try:
            data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except (json.JSONDecodeError, OSError):
            continue
        rel = str(pj.relative_to(clone))
        for name in _npm_names(data):
            if checked >= MAX_DEPS:
                break
            if name.lower() in local:
                continue   # workspace package defined in this repo
            scoped = name.startswith("@")
            # registry URL (scopes are URL-encoded)
            url = "https://registry.npmjs.org/" + name.replace("/", "%2f")
            checked += 1
            if _exists(url) is False:
                sev = "high" if not scoped else "medium"
                out.append(Finding(
                    repo=repo, rule="depconfusion.npm", bug_class="Dependency confusion (npm)",
                    severity=sev, path=rel, line=1,
                    message=(f"Dependency `{name}` in {rel} is NOT published on npmjs.org. "
                             f"If an internal build resolves it from the public registry, an attacker "
                             f"can publish `{name}` and run code in the pipeline. Verify it isn't served "
                             f"only from a private registry."),
                    source="depconfusion", commit=commit,
                    evidence={"registry": "npm", "package": name, "defined_in_repo": False}))
    # ---- PyPI (requirements*.txt) ----
    for rq in list(clone.rglob("requirements*.txt"))[:20]:
        try:
            lines = rq.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel = str(rq.relative_to(clone))
        from .depconf import requirements_problem   # late import: depconf imports this module
        if requirements_problem(lines):
            continue            # pip stops on a line it can't read, so nothing in this file installs
        for ln in lines:
            if checked >= MAX_DEPS:
                break
            ln = ln.strip()
            if not ln or ln.startswith(("#", "-", "git+", "http")):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)", ln)
            if not m:
                continue
            name = m.group(1)
            if name.lower() in PY_STOPLIST or re.sub(r"[-_.]+", "-", name).lower() in local:
                continue   # stdlib / non-package name: "unclaimed" is meaningless, not a finding
            checked += 1
            # simple index, not /json: /json is 404 for a registered name with no files
            if _exists(f"https://pypi.org/simple/{re.sub(r'[-_.]+', '-', name).lower()}/") is False:
                out.append(Finding(
                    repo=repo, rule="depconfusion.pypi", bug_class="Dependency confusion (PyPI)",
                    severity="high", path=rel, line=1,
                    message=(f"Requirement `{name}` in {rel} is NOT on PyPI. If the build installs from "
                             f"the public index, an attacker can publish `{name}` and achieve code "
                             f"execution. Confirm it isn't private-index only."),
                    source="depconfusion", commit=commit,
                    evidence={"registry": "PyPI", "package": name, "defined_in_repo": False}))
    if out:
        log(f"depconfusion: {len(out)} unclaimed dependency name(s) in {repo}")
    return out
