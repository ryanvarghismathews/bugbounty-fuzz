#!/usr/bin/env python3
"""N-day / fix-diff lead finder: a recent commit whose message looks like a security fix often
reveals the pre-fix vulnerability (and incomplete fixes are common). Flags such commits as leads
to inspect the diff. Uses the GitHub API (commit list), bounded, deduped by SHA."""
from __future__ import annotations

import re

from .common import Finding, log

SEC_FIX_RE = re.compile(
    r"\b(cve-\d{4}-\d+|ghsa-[\w-]+|security\s+fix|fix(es|ed)?\s+(a\s+)?"
    r"(security|vuln|xss|csrf|ssrf|rce|injection|overflow|traversal|deserial|auth(entication|orization)?\s*bypass|"
    r"sensitive|leak|disclosure|sanitiz)|"
    r"(prevent|avoid|mitigate)\s+(xss|csrf|ssrf|rce|injection|overflow|traversal|dos)|"
    r"unsafe\s+deserial|path\s+traversal|command\s+injection|hardcoded\s+(secret|key|credential))",
    re.I)
# skip pure dependency-bump noise
BUMP_RE = re.compile(r"\b(bump|upgrade|update)\b.*\b(dependency|dependencies|version|lockfile|package)", re.I)


def check(api, repo: str, state: dict, max_commits: int = 20) -> list[Finding]:
    if getattr(api, "offline", False) or getattr(api, "disabled_reason", ""):
        return []
    order = list(state.setdefault("fixdiff_seen", []))   # oldest first
    seen = set(order)
    commits = api.paginate(f"/repos/{repo}/commits?per_page={max_commits}", limit=max_commits)
    out: list[Finding] = []
    for c in commits or []:
        sha = c.get("sha", "")
        msg = ((c.get("commit") or {}).get("message") or "").strip()
        if not sha or sha in seen:
            continue
        first = msg.splitlines()[0][:140] if msg else ""
        if not SEC_FIX_RE.search(msg) or BUMP_RE.search(first):
            continue
        seen.add(sha)
        order.append(sha)
        out.append(Finding(
            repo=repo, rule="fixdiff.security-commit",
            bug_class="Security-fix commit (inspect diff for the pre-fix bug / incomplete fix)",
            severity="medium", path="", line=1, commit=sha, source="fixdiff",
            snippet=f"commit {sha}",   # each commit its own fingerprint (else one per repo, ever)
            message=(f"Recent commit {sha[:10]} looks security-relevant: \"{first}\". "
                     f"Review https://github.com/{repo}/commit/{sha} - the diff often reveals the "
                     f"vulnerability it patches, and fixes are frequently incomplete (bypassable).")))
    state["fixdiff_seen"] = order[-4000:]   # cap growth: forget the OLDEST, not by hex order
    if out:
        log(f"fixdiff: {len(out)} security-shaped commit(s) in {repo}")
    return out
