#!/usr/bin/env python3
"""Weekly backlog-progress note: open an Issue once a week saying how far the scan has got.

Reads the PUBLIC repo's state (deep-read coverage) and, on Mondays (UTC), opens/refreshes a
single Issue per ISO week in the private repo, @mentioning the owner so it pushes to the phone.
Lets you see it's working even during dry spells. No-op on other days or if already posted.

Usage: python scanner/progress_note.py <public_dir>
Needs GITHUB_TOKEN + GITHUB_REPOSITORY.
"""
from __future__ import annotations

import datetime as dt
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.common import load_json, load_toml, log  # noqa: E402
from scanner.gh import GitHub  # noqa: E402
from scanner.tidy import close_matching  # noqa: E402


def main() -> int:
    public_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    now = dt.datetime.now(dt.timezone.utc)
    if now.weekday() != 0:          # Monday only
        log("progress note: not Monday, skipping")
        return 0
    repo = os.environ.get("GITHUB_REPOSITORY")
    token = os.environ.get("GITHUB_TOKEN")
    if not (repo and token):
        return 0

    state = load_json(public_dir / "state" / "state.json", {})
    done = len(state.get("deepread_done", []))
    eligible = {o.lower() for o in load_toml("config.toml").get("scope", {}).get("eligible_orgs", [])}
    org_repos = state.get("org_repos", {})
    total = sum(len(v) for k, v in org_repos.items() if k.lower() in eligible) or len(
        [r for v in org_repos.values() for r in v])
    pct = f"{100*done/total:.0f}%" if total else "n/a"
    cursor = state.get("dr_cursor", {})

    week = now.strftime("%G-W%V")
    marker = f"<!-- progress {week} -->"
    gh = GitHub(token=token)
    for it in gh.labeled_issues(repo, "progress"):
        if marker in (it.get("body") or ""):
            log("progress note already posted this week")
            return 0
    body = (f"Weekly scanner progress ({week}):\n\n"
            f"- Repos fully deep-read: **{done} / {total}** ({pct})\n"
            f"- In progress (resuming): {len(cursor)}\n\n"
            f"Scanner is running. Findings, if any, arrive as separate `lead` Issues.\n\n"
            f"cc @{repo.split('/')[0]}\n\n{marker}")
    res = gh.create_issue(repo, f"Scanner progress {week}: {done}/{total} repos deep-read",
                          body, ["progress"])
    if res and res.get("html_url"):
        close_matching(gh, repo, "progress", lambda it: "<!-- progress " in (it.get("body") or ""),
                       keep=res.get("number"), note=f"This week's note replaces this one: {res['html_url']}")
    log(f"progress note posted: {done}/{total}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
