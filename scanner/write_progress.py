#!/usr/bin/env python3
"""Write backlog_progress.txt: scan coverage counts only (safe to publish). No finding content."""
from __future__ import annotations

import datetime as dt
import json
import os
import tomllib
from pathlib import Path


def main() -> int:
    # STATE_FILE / PROGRESS_FILE are env-overridable so parallel pipelines write separate files.
    state_path = Path("state") / (os.environ.get("STATE_FILE") or "state.json")
    out_path = Path(os.environ.get("PROGRESS_FILE") or "backlog_progress.txt")
    try:
        s = json.loads(state_path.read_text())
        elig = {o.lower() for o in tomllib.loads(Path("config.toml").read_text()).get("scope", {}).get("eligible_orgs", [])}
        mine = {o.strip().lower() for o in os.environ.get("ORGS", "").split(",") if o.strip()}
        if mine:              # this pipeline's own orgs only
            elig &= mine
        org = s.get("org_repos", {})
        mine_repos = {r for k, v in org.items() if k.lower() in elig for r in v}
        if mine_repos:        # count only this pipeline's own repos, on both sides
            done = len(set(s.get("deepread_done", [])) & mine_repos)
            tot = len(mine_repos)
        else:
            done = len(s.get("deepread_done", []))
            tot = sum(len(v) for v in org.values())
        pct = (100 * done / tot) if tot else 0
        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
        line = f"scanned {done}/{tot} eligible repos ({pct:.0f}%) | resuming {len(s.get('dr_cursor', {}))} | updated {now}"
    except Exception as e:
        line = f"progress: n/a ({e})"
    out_path.write_text(line + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
