#!/usr/bin/env python3
"""Liveness alert: warn if the public scanner's heartbeat is stale.

The public code-scan writes an ISO-8601 UTC timestamp to <public_dir>/heartbeat.txt every
run. This reads it; if it is older than <max_age_hours> (or missing), it opens/refreshes a
single deduped Issue in the private repo so a silently-dead scanner gets noticed.

Usage: python scanner/check_heartbeat.py <public_dir> <max_age_hours>
Needs GITHUB_TOKEN + GITHUB_REPOSITORY to open the Issue; otherwise it only logs.
"""
from __future__ import annotations

import datetime as dt
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.common import log  # noqa: E402
from scanner.gh import GitHub  # noqa: E402

MARKER = "<!-- heartbeat-alert -->"


def main() -> int:
    public_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    max_age_h = float(sys.argv[2]) if len(sys.argv) > 2 else 6.0
    hb = public_dir / "heartbeat.txt"
    now = dt.datetime.now(dt.timezone.utc)
    stale_reason = ""
    if not hb.exists():
        stale_reason = "no heartbeat.txt in the public repo"
    else:
        txt = hb.read_text(encoding="utf-8").strip()
        try:
            ts = dt.datetime.fromisoformat(txt.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=dt.timezone.utc)
            age_h = (now - ts).total_seconds() / 3600.0
            if age_h > max_age_h:
                stale_reason = f"last heartbeat {age_h:.1f}h ago ({txt}), over the {max_age_h:.0f}h limit"
        except ValueError:
            stale_reason = f"unparseable heartbeat value: {txt[:40]!r}"
    if not stale_reason:
        log("heartbeat ok")
        return 0

    log(f"heartbeat STALE: {stale_reason}")
    token = os.environ.get("GITHUB_TOKEN")
    repo = os.environ.get("GITHUB_REPOSITORY")
    if not (token and repo):
        return 0
    gh = GitHub(token=token)
    # dedupe: if an open alert already exists, do not pile on
    for it in gh.labeled_issues(repo, "monitor"):
        if MARKER in (it.get("body") or ""):
            log("heartbeat alert already open; not duplicating")
            return 0
    body = (f"The public scanner heartbeat looks stale: {stale_reason}.\n\n"
            f"Check the `bugbounty-fuzz` repo's Actions tab for a failed/disabled `code-scan` run, "
            f"a `STOP` kill-switch file, or an expired key.\n\ncc @{repo.split('/')[0]}\n\n{MARKER}")
    gh.create_issue(repo, "Scanner liveness alert: heartbeat stale", body, ["monitor"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
