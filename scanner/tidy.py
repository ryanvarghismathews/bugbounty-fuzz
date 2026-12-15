"""Close the scanner's own status Issues once a newer one replaces them, or once the problem is gone.

Only status Issues are touched (digests, progress notes, health and liveness alerts). Lead Issues are
never closed here: their open/closed state and why: labels are what the scanner learns from.
Every call is best effort and never raises, so tidying can't break a scan or an import.
"""
from __future__ import annotations

from typing import Callable

from scanner.common import log

NEVER = {"lead", "fuzz-lead", "submitted", "paid"}


def close_issue(gh, repo: str, number: int, note: str = "") -> bool:
    """Comment (if note) and close one Issue as completed. True when GitHub accepted the close."""
    try:
        if note:
            gh._req("POST", f"/repos/{repo}/issues/{number}/comments", body={"body": note})
        data, _ = gh._req("PATCH", f"/repos/{repo}/issues/{number}",
                          body={"state": "closed", "state_reason": "completed"})
        return data is not None
    except Exception as e:  # noqa: BLE001
        log(f"could not close #{number}: {e}")
        return False


def close_matching(gh, repo: str, label: str, match: Callable[[dict], bool],
                   keep: int | None = None, note: str = "") -> list[int]:
    """Close every open Issue with `label` that `match` accepts, except number `keep`.
    Returns the numbers closed."""
    if not (gh and repo):
        return []
    try:
        items = gh.labeled_issues(repo, label) or []
    except Exception as e:  # noqa: BLE001
        log(f"could not list {label} Issues to tidy: {e}")
        return []
    closed = []
    for it in items:
        if not isinstance(it, dict) or "pull_request" in it or it.get("state", "open") != "open":
            continue
        num = it.get("number")
        if not isinstance(num, int) or num == keep:
            continue
        names = {(lb.get("name") if isinstance(lb, dict) else str(lb)) for lb in it.get("labels") or []}
        if names & NEVER:
            continue
        try:
            ok = match(it)
        except Exception:  # noqa: BLE001
            ok = False
        if ok and close_issue(gh, repo, num, note):
            closed.append(num)
    if closed:
        log(f"closed old {label} Issues: {closed}")
    return closed
