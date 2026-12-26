#!/usr/bin/env python3
"""Write the scanner's lines into Windows' .wslconfig, keeping every other line the owner had.

  [wsl2]          memory=2GB, processors=2   (the whole Linux side never uses more)
  [experimental]  autoMemoryReclaim=dropcache (Dec 26: Linux keeps finished scans' file cache in
                  RAM, and Windows counted it as used; this gives it back to Windows once Linux is
                  idle. Scans re-read each new repo from disk anyway, so it costs no scan time.)

Usage: wslconfig.py PATH_TO_.wslconfig   (WSL reads it the next time it starts: wsl --shutdown)
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

MARK = "# BugBountyScanner: limits for the scanner"
WANT = {"wsl2": {"memory": "2GB", "processors": "2"},
        "experimental": {"autoMemoryReclaim": "dropcache"}}


def rewrite(text: str, want: dict = WANT) -> str:
    lines = text.splitlines()
    out: list[str] = []
    section = None
    seen: set = set()
    for line in lines:
        s = line.strip()
        m = re.match(r"\[([^\]]+)\]$", s)
        if m:
            section = m.group(1).strip().lower()
            out.append(line)
            if section in want and section not in seen:
                seen.add(section)
                out.append(MARK)
                out += [f"{k}={v}" for k, v in want[section].items()]
            continue
        if s == MARK or "BugBountyScanner" in s:
            continue
        if section in want and re.match(r"\s*(" + "|".join(map(re.escape, want[section])) + r")\s*=", line, re.I):
            continue          # our value replaces the owner's old one for these keys only
        out.append(line)
    for sec in want:
        if sec not in seen:
            if out and out[-1].strip():
                out.append("")
            out += [f"[{sec}]", MARK] + [f"{k}={v}" for k, v in want[sec].items()]
    return "\r\n".join(out) + "\r\n"


def main(argv: list[str]) -> int:
    p = Path(argv[1])
    text = p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""
    new = rewrite(text)
    if new != text:
        p.write_text(new, encoding="utf-8", newline="")
    print("WSL limits set: 2 GB RAM, 2 CPU cores, unused memory goes back to Windows.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
