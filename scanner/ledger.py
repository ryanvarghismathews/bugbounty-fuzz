#!/usr/bin/env python3
"""Master bug ledger: one running record of every bug, so nothing overlaps.

state['ledger'] is the source of truth (a list of entries keyed by fingerprint for scanner
finds, or by a fixed id for the seed rows). render() writes reports/ALL_BUGS.md from it.

The seed rows are the bugs already found/submitted before this scanner existed (from the
original handoff report). They are also listed in known_findings.toml so the scanner never
re-reports them, which is what keeps the ledger free of overlap.
"""
from __future__ import annotations

import datetime as dt

from .common import ROOT, load_toml

LEDGER_MD = ROOT / "reports" / "ALL_BUGS.md"
# Seed rows (bugs found before this scanner) live in a private-only file so the locations
# never ship in this source. Absent in the public repo -> no seeds, which is correct there.
SEED_FILE = "ledger_seed.toml"


def ensure_seed(state: dict) -> None:
    led = state.setdefault("ledger", [])
    have = {e.get("id") for e in led if e.get("id")}
    for s in load_toml(SEED_FILE).get("seed", []):
        if s.get("id") and s["id"] not in have:
            led.append({"id": s["id"], "repo": s.get("repo", ""), "loc": s.get("loc", ""),
                        "cls": s.get("cls", ""), "status": s.get("status", "known"),
                        "date": s.get("date", "")})


def add(state: dict, *, fp: str, repo: str, path: str, line, cls: str,
        score, status: str = "new", source: str = "scanner") -> bool:
    """Add one scanner finding to the ledger. Deduped by fingerprint. Returns True if added."""
    if not fp:
        return False
    led = state.setdefault("ledger", [])
    if any(e.get("fp") == fp for e in led):
        return False
    led.append({
        "fp": fp, "repo": repo, "loc": f"{path}:{line}", "cls": cls or "",
        "score": score, "status": status, "source": source,
        "date": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
    })
    return True


def render(state: dict) -> str:
    ensure_seed(state)
    led = state.get("ledger", [])
    order = {"submitted": 0, "paid": 0, "drafted": 1, "new": 2, "on-hold": 3, "duplicate": 4}
    rows = sorted(led, key=lambda e: (order.get(e.get("status", "new"), 5), e.get("date", "")))
    lines = [
        "# All bugs — master ledger",
        "",
        "Single running record of every bug. Seed rows (R1–R7) are prior finds from the handoff "
        "report; they are suppressed in `known_findings.toml` so the scanner never re-reports them. "
        "New confirmed findings are appended here, deduped by fingerprint — no overlap.",
        "",
        f"_Updated: {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d %H:%MZ')} · {len(rows)} total_",
        "",
        "| ID | Status | Repo | Location | Class | Score | Date |",
        "|----|--------|------|----------|-------|-------|------|",
    ]
    for e in rows:
        rid = e.get("id") or (e.get("fp", "")[:8])
        sc = e.get("score", "")
        lines.append(f"| {rid} | {e.get('status','')} | {e.get('repo','')} | "
                     f"`{e.get('loc','')}` | {e.get('cls','')} | {sc} | {e.get('date','')} |")
    lines.append("")
    return "\n".join(lines)


def write(state: dict) -> None:
    LEDGER_MD.parent.mkdir(parents=True, exist_ok=True)
    LEDGER_MD.write_text(render(state), encoding="utf-8")
