#!/usr/bin/env python3
"""Peak RAM and CPU of the scanner, from the numbers scan.py saves after each batch.

Usage: usage.py STATE_DIR [RUNNER_LOG]
Prints, for each pipeline (state.json = main, state_fb.json = research), the last batch and the
highest peak seen so far, one line per tool, highest RAM first. RAM is the most one call held at
once; cores is CPU seconds divided by elapsed seconds (2.00 = both cores busy the whole time).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

NAMES = {"state.json": "main pipeline", "state_fb.json": "research pipeline"}


def describe(state: dict) -> list[str]:
    last = (state.get("usage_last") or {})
    tools = last.get("tools") or {}
    mx = state.get("usage_max") or {}
    if not tools and not mx:
        return ["  no numbers yet (they appear after the next finished batch)"]
    lines = [f"  last batch ({last.get('t', '?')}):"]
    for k, v in sorted(tools.items(), key=lambda kv: -int(kv[1].get("mb", 0))):
        lines.append(f"    {k}: {v.get('mb', 0)} MB RAM, {v.get('cpu_s', 0)} s CPU in {v.get('wall_s', 0)} s, "
                     f"up to {v.get('cores', 0)} cores")
    if mx:
        lines.append("  highest so far:")
        for k, v in sorted(mx.items(), key=lambda kv: -int(kv[1].get("mb", 0))):
            lines.append(f"    {k}: {v.get('mb', 0)} MB RAM, up to {v.get('cores', 0)} cores")
    return lines


def main(argv: list[str]) -> int:
    d = Path(argv[1]) if len(argv) > 1 else Path(".")
    for name, label in NAMES.items():
        p = d / name
        try:
            st = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        except (ValueError, OSError):
            st = {}
        print(f"{label}:")
        print("\n".join(describe(st)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
