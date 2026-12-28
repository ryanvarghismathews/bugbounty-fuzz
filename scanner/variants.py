"""Variant hunting: when Meta fixes a security bug somewhere, look for unfixed copies elsewhere."""
from __future__ import annotations

import datetime as dt
import re
import time

from .common import Finding, log
from .gh import GitHub

CODE_CHARS = re.compile(r"[()\[\]{}=.:]")
COMMENT_RE = re.compile(r"^\s*(#|//|/\*|\*|--|<!--)")


def _distinctive_removed_lines(patch: str, max_lines: int = 2) -> list[str]:
    cands = []
    for ln in patch.splitlines():
        if not ln.startswith("-") or ln.startswith("---"):
            continue
        s = ln[1:].strip()
        if len(s) < 25 or len(s) > 160 or COMMENT_RE.match(s) or not CODE_CHARS.search(s):
            continue
        if s.count('"') % 2 or '\\' in s:
            continue  # quoting trouble in exact-phrase search
        idents = len(re.findall(r"[A-Za-z_]{4,}", s))
        cands.append((idents, len(s), s))
    cands.sort(reverse=True)
    out = []
    for _, _, s in cands:
        if s not in out:
            out.append(s)
        if len(out) >= max_lines:
            break
    return out


def hunt(gh: GitHub, orgs: list[str], cfg: dict) -> tuple[list[Finding], list[dict]]:
    findings: list[Finding] = []
    leads: list[dict] = []
    if not cfg.get("enabled", True) or gh.offline:
        return findings, leads
    since = (dt.date.today() - dt.timedelta(days=int(cfg.get("lookback_days", 3)))).isoformat()
    kws = cfg.get("keywords", [])
    groups = [kws[i:i + 4] for i in range(0, len(kws), 4)]
    seen = set()
    commits = []
    for org in orgs:
        for g in groups:
            q = " OR ".join(f'"{k}"' if " " in k else k for k in g)
            items = gh.search_commits(f"org:{org} committer-date:>={since} {q}", limit=20)
            for it in items:
                sha = it.get("sha")
                full = (it.get("repository") or {}).get("full_name")
                if sha and full and sha not in seen:
                    seen.add(sha)
                    commits.append((full, sha, ((it.get("commit") or {}).get("message") or "").partition("\n")[0][:150]))
            time.sleep(6)  # search API: low limit + secondary limits
    commits = commits[: int(cfg.get("max_fix_commits_per_run", 8))]
    org_q = " ".join(f"org:{o}" for o in orgs)

    for full, sha, title in commits:
        c = gh.commit(full, sha)
        if not c:
            continue
        lead = {"repo": full, "sha": sha, "title": title,
                "url": f"https://github.com/{full}/commit/{sha}", "unfixed_copies": []}
        for fobj in (c.get("files") or [])[:10]:
            patch = fobj.get("patch") or ""
            for removed in _distinctive_removed_lines(patch):
                hits = gh.search_code(f'"{removed}" {org_q}', limit=10)
                time.sleep(6.5)  # code search: 10 req/min
                for h in hits:
                    hrepo = (h.get("repository") or {}).get("full_name", "")
                    hpath = h.get("path", "")
                    if hrepo == full and hpath == fobj.get("filename"):
                        continue
                    text = gh.file_text(hrepo, hpath) or ""
                    lines = text.splitlines()
                    line = next((i for i, l in enumerate(lines, 1) if removed in l), 1)
                    lo, hi = max(1, line - 6), min(len(lines), line + 10)
                    snippet = "\n".join(f"{i:>5}: {lines[i - 1]}" for i in range(lo, hi + 1)) if lines else removed
                    lead["unfixed_copies"].append(f"{hrepo}/{hpath}:{line}")
                    findings.append(Finding(
                        repo=hrepo, rule="variant.unfixed-copy", bug_class="Unfixed variant of a fixed Meta security bug",
                        path=hpath, line=line, severity="medium", source="variant",
                        message=(f"Code removed by security fix {full}@{sha[:10]} (\"{title}\") still exists here. "
                                 f"Removed line: `{removed}`"),
                        snippet=snippet,
                        evidence={"fix_commit": lead["url"], "fix_title": title, "removed_line": removed,
                                  "fix_patch": patch[:3000], "chain_parts": 3}))
        leads.append(lead)
    log(f"variant hunting: {len(commits)} fix commits, {len(findings)} unfixed copies")
    return findings, leads


def seed_hunt(gh: GitHub, orgs: list[str], seeds: list[str], limit: int = 10) -> list[Finding]:
    """Dec 28: code lines from bugs already confirmed searched across all of Meta's orgs, since Meta
    copies code between projects. The lines come from a file in the private repo (never this public
    one, since a report can still be open). Each hit is a lead for the judge."""
    out: list[Finding] = []
    if gh.offline or not seeds:
        return out
    org_q = " ".join(f"org:{o}" for o in orgs)
    for seed in seeds:
        s = str(seed).strip()
        if len(s) < 20 or '"' in s:
            continue
        for h in gh.search_code(f'"{s}" {org_q}', limit=limit) or []:
            hrepo = (h.get("repository") or {}).get("full_name", "")
            hpath = h.get("path", "")
            if not hrepo or not hpath:
                continue
            text = gh.file_text(hrepo, hpath) or ""
            lines = text.splitlines()
            line = next((i for i, l in enumerate(lines, 1) if s in l), 1)
            lo, hi = max(1, line - 8), min(len(lines), line + 10)
            snippet = "\n".join(f"{i:>5}: {lines[i - 1]}" for i in range(lo, hi + 1)) if lines else s
            out.append(Finding(
                repo=hrepo, rule="variant.known-pattern", bug_class="Copy of code from a confirmed bug",
                path=hpath, line=line, severity="medium", source="variant",
                message=f"This file has the same code as a bug already reported: `{s}`. Check whether the bug is here too.",
                snippet=snippet, evidence={"seed": s, "chain_parts": 2}))
        time.sleep(6.5)   # code search: 10 requests a minute
    log(f"variant hunting: {len(seeds)} known patterns, {len(out)} copies")
    return out
