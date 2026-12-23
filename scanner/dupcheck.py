"""Duplicate pre-check: is this already public (issue, PR, advisory) for the target repo?"""
from __future__ import annotations

import re
import time
from pathlib import PurePosixPath

from .common import Finding
from .gh import GitHub

SEC_WORDS = re.compile(r"(?i)security|vulnerab|cve-|ghsa-|inject|token|secret|leak|ssrf|traversal|"
                       r"\brce\b|pwn|pull_request_target|workflow_run|exploit|unsafe|pickle|deserial")


def _class_kw(f: Finding) -> str:
    """A short keyword for the bug class, e.g. 'ssrf', 'path traversal', 'expression injection'."""
    bc = (f.bug_class or "").strip().lower()
    if bc:
        return bc
    return f.rule.split(".")[-1].replace("-", " ").strip().lower()


def check(gh: GitHub, f: Finding, advisory_cache: dict) -> dict:
    res = {"likely": False, "matches": []}
    if gh.offline or gh.disabled_reason:
        res["skipped"] = True
        return res
    name = PurePosixPath(f.path).name
    kw = _class_kw(f)
    # 1) open/closed issues AND PRs (GitHub /search/issues returns both) that reference this file in
    #    a security context — a prior report or a merged fix PR means it is already known.
    terms = [f'"{name}"']
    if f.rule.startswith("ci."):
        terms.append("workflow security")
    for t in terms:
        for it in gh.search_issues(f"repo:{f.repo} {t}", limit=10):
            text = f"{it.get('title', '')} {it.get('body') or ''}"
            if SEC_WORDS.search(text) and (name in text or f.rule.startswith("ci.")):
                res["matches"].append(it.get("html_url"))
        time.sleep(2.2)
    # 2) merged security PRs touching this file (an existing fix = already known/patched)
    for it in gh.search_issues(f'repo:{f.repo} is:pr "{name}"', limit=10):
        text = f"{it.get('title', '')} {it.get('body') or ''}"
        if SEC_WORDS.search(text) and name in text:
            res["matches"].append(it.get("html_url"))
    time.sleep(2.2)
    # 3) published repo advisories: match on the file name OR the bug class
    if f.repo not in advisory_cache:
        advs = gh.repo_advisories(f.repo)
        if advs is not None:        # None = the API refused (403 / rate limit): not cached, retried later
            advisory_cache[f.repo] = advs
    else:
        advs = advisory_cache[f.repo]
    for adv in advs or []:          # (a refused lookup used to crash the whole run here)
        blob = f"{adv.get('summary', '')} {adv.get('description', '')}".lower()
        if name.lower() in blob or (kw and len(kw) >= 3 and kw in blob):
            res["matches"].append(adv.get("html_url"))
    res["matches"] = sorted({m for m in res["matches"] if m})
    res["likely"] = bool(res["matches"])
    return res
