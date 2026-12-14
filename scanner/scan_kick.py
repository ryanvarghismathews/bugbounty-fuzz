#!/usr/bin/env python3
"""Each public scan pipeline restarts the other one if its run died.

A run can die without reaching its "Start the next run" step: on Dec 14 GitHub lost the
machine of the main scan at 01:16 UTC, and nothing started it again. So after every batch,
each scan loop calls:

  python scanner/scan_kick.py <other-workflow-file> [quiet-minutes]

It starts the other workflow when that workflow has no run queued or running and its newest
run ended at least <quiet-minutes> ago (default 10, so a run that just finished has time to
start its own next run). Uses only GITHUB_TOKEN (actions: write). Never fails the job.
"""
from __future__ import annotations

import datetime as dt
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.common import log  # noqa: E402
from scanner.gh import GitHub  # noqa: E402
from scanner.import_kick import BUSY, _ts  # noqa: E402


def decide(runs: list[dict] | None, quiet_min: float, now: dt.datetime) -> tuple[bool, str]:
    if runs is None:
        return False, "can't read its runs; leaving it"
    if any(r.get("status") in BUSY for r in runs):
        return False, "it is running or queued"
    ends = [t for t in (_ts(r.get("updated_at") or r.get("created_at") or "") for r in runs) if t]
    if not ends:
        return True, "it has never run; starting it"
    age = (now - max(ends)).total_seconds() / 60
    if age < quiet_min:
        return False, f"its last run ended {age:.0f} min ago; giving it time to start its next one"
    return True, f"no run for {age:.0f} min; starting it"


def main(argv: list[str]) -> int:
    if len(argv) < 2 or not argv[1].endswith((".yml", ".yaml")) or "/" in argv[1]:
        log("usage: scan_kick.py <other-workflow-file> [quiet-minutes]")
        return 0
    wf = argv[1]
    try:
        quiet = float(argv[2]) if len(argv) > 2 else 10.0
    except ValueError:
        quiet = 10.0
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not repo:
        log("scan kick: no GITHUB_REPOSITORY; skipping")
        return 0
    if os.path.exists("STOP"):
        log("scan kick: STOP present; not starting anything")
        return 0
    gh = GitHub(token=os.environ.get("GITHUB_TOKEN") or None)
    d = gh.get(f"/repos/{repo}/actions/workflows/{wf}/runs?per_page=5")
    runs = d.get("workflow_runs") if isinstance(d, dict) and "workflow_runs" in d else None
    go, why = decide(runs, quiet, dt.datetime.now(dt.timezone.utc))
    log(f"scan kick {wf}: {why}")
    if go:
        gh.dispatch_workflow(repo, wf, os.environ.get("GITHUB_REF_NAME") or "main", {})
        log(f"scan kick {wf}: start request -> HTTP {gh.last_status}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
