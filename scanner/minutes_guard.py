#!/usr/bin/env python3
"""Run-count budget guard for the private repo (2000 free Action minutes/month).

Tracks runs per calendar month in state['run_budget'] and refuses to proceed once the
cap is hit, so a runaway schedule can never burn the whole monthly allowance. Writes
`budget=ok` or `budget=over` to $GITHUB_OUTPUT so the workflow can gate the real work.

Usage: python scanner/minutes_guard.py <max_runs_per_month>
Exit code is always 0 (gating is via the output, not failure, so the job stays green).
"""
from __future__ import annotations

import datetime as dt
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.common import ROOT, load_json, log, save_json  # noqa: E402

STATE_FILE = ROOT / "state" / "state.json"


def main() -> int:
    cap = int(sys.argv[1]) if len(sys.argv) > 1 else 1200
    month = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m")
    state = load_json(STATE_FILE, {})
    b = state.get("run_budget") or {}
    if b.get("month") != month:
        b = {"month": month, "count": 0}
    status = "ok"
    if b["count"] >= cap:
        status = "over"
        log(f"minutes guard: {b['count']}/{cap} runs used this month ({month}); skipping")
    else:
        b["count"] += 1
        state["run_budget"] = b
        save_json(STATE_FILE, state)
        log(f"minutes guard: run {b['count']}/{cap} this month ({month})")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"budget={status}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
