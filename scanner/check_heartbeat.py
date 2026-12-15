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
from scanner.tidy import close_issue  # noqa: E402


def _stale_reason(hb: Path, max_age_h: float, now: dt.datetime) -> str:
    """Empty string if the heartbeat file is fresh, else why it is stale/bad."""
    if not hb.exists():
        return f"no {hb.name} in the public repo"
    txt = hb.read_text(encoding="utf-8").strip()
    try:
        ts = dt.datetime.fromisoformat(txt.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=dt.timezone.utc)
        age_h = (now - ts).total_seconds() / 3600.0
        if age_h > max_age_h:
            return f"last heartbeat {age_h:.1f}h ago ({txt}), over the {max_age_h:.0f}h limit"
    except ValueError:
        return f"unparseable heartbeat value: {txt[:40]!r}"
    return ""


def main() -> int:
    public_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    max_age_h = float(sys.argv[2]) if len(sys.argv) > 2 else 6.0
    now = dt.datetime.now(dt.timezone.utc)
    # check every pipeline's heartbeat (heartbeat.txt, heartbeat-fb.txt, ...); alert per stale one
    hbs = sorted(public_dir.glob("heartbeat*.txt"))
    if not hbs:
        hbs = [public_dir / "heartbeat.txt"]   # force a "missing" alert if none exist at all
    token = os.environ.get("GITHUB_TOKEN")
    repo = os.environ.get("GITHUB_REPOSITORY")
    gh = GitHub(token=token) if (token and repo) else None
    open_markers: dict[str, int] = {}
    if gh:
        listed = gh.labeled_issues(repo, "monitor")
        if getattr(gh, "last_status", 200) != 200:
            log("could not read the alert Issues; not opening any this run (avoids duplicates)")
            gh = None
        for it in listed:
            if it.get("state", "open") != "open":
                continue      # a closed alert must not silence the next stall
            body = it.get("body") or ""
            for line in body.splitlines():
                if line.startswith("<!-- heartbeat-alert:") and line.endswith("-->"):
                    open_markers[line.strip()] = it.get("number")

    any_stale = False
    for hb in hbs:
        reason = _stale_reason(hb, max_age_h, now)
        if not reason:
            log(f"{hb.name} ok")
            num = open_markers.get(f"<!-- heartbeat-alert:{hb.name} -->")
            if gh and isinstance(num, int):
                close_issue(gh, repo, num, f"`{hb.name}` is fresh again, so this alert is closed.")
            continue
        any_stale = True
        log(f"{hb.name} STALE: {reason}")
        if not gh:
            continue
        marker = f"<!-- heartbeat-alert:{hb.name} -->"
        if marker in open_markers:
            log(f"{hb.name} alert already open; not duplicating")
            continue
        body = (f"The public scanner heartbeat `{hb.name}` looks stale: {reason}.\n\n"
                f"Check the `bugbounty-fuzz` repo's Actions tab for a failed/disabled scan run, "
                f"a `STOP` kill-switch file, or an expired key.\n\ncc @{repo.split('/')[0]}\n\n{marker}")
        gh.create_issue(repo, f"Scanner liveness alert: {hb.name} stale", body, ["monitor"])
    if not any_stale:
        log("all heartbeats ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
