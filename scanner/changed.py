#!/usr/bin/env python3
"""Fast pre-flight: has any target repo / watched org had new pushes since the last scan?

Prints 'changed' or 'unchanged' and writes changed=true/false to $GITHUB_OUTPUT.
Uses only the GitHub API (stdlib) + state/state.json. Cheap enough to run hourly: the
full install+scan only runs when this says changed, so idle hours cost almost no minutes.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.common import ROOT, load_json, load_toml, log  # noqa: E402
from scanner.gh import GitHub  # noqa: E402


def newest_push_seen() -> str:
    """Max pushed_at across target repos and watched-org newest repos, vs stored baseline."""
    cfg = load_toml("config.toml")
    targets = [t["repo"] for t in load_toml("targets.toml").get("target", [])]
    orgs = cfg.get("orgs", {}).get("watch", [])
    api = GitHub(token=os.environ.get("SCAN_PAT") or None)
    latest = ""
    # target repos: direct pushed_at
    for full in targets:
        r = api.repo(full)
        if r and r.get("pushed_at", "") > latest:
            latest = r["pushed_at"]
    # watched orgs: newest repo's pushed_at (repos come sorted by pushed desc)
    for org in orgs:
        repos = api.org_repos(org)
        for r in (repos or [])[:5]:
            if not r.get("archived") and not r.get("fork") and r.get("pushed_at", "") > latest:
                latest = r["pushed_at"]
        if api.disabled_reason:
            break
    return latest


def main() -> int:
    state = load_json(ROOT / "state" / "state.json", {})
    baseline = state.get("last_push_seen", "")
    latest = newest_push_seen()
    # changed if we saw a newer push than the last scan recorded, or we've never scanned
    changed = (not baseline) or (latest and latest > baseline)
    log(f"changed-check: baseline={baseline or 'none'} latest={latest or 'unknown'} -> "
        f"{'CHANGED' if changed else 'unchanged'}")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"changed={'true' if changed else 'false'}\n")
    print("changed" if changed else "unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
