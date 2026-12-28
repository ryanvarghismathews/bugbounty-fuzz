#!/usr/bin/env python3
"""Run-once rounds (Dec 28). Once every repo has had its first scan and deep-read, Start runs one
round: the changed and new repos, then this sends the owner a short note and the scanner stops.

  round.py firstpass         exit 0 + "done" when the first pass is complete, else exit 1 + "N left"
  round.py begin             start counting a round
  round.py lead N            add N leads found in this round
  round.py finish            open the end-of-round note in the private repo (GitHub emails it, so the
                             phone pings like a lead alert), close the previous one, print "sent #N"

Reads state/state.json and state/state_fb.json in the scan folder ($SCAN), the runner's files in
$BB. The note holds counts only, never finding details (those go in their own lead Issues).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

BB = Path(os.environ.get("BB") or Path.home() / ".bugbounty")
SCAN = Path(os.environ.get("SCAN") or BB / "scan")
ROUND = BB / ".round"
LABEL = "scanner-round"
PIPELINES = (("state.json", ("facebookincubator", "meta-llama", "facebook", "meta")),
             ("state_fb.json", ("facebookresearch",)))


def _load(p: Path, default):
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return default


def first_pass_left(scan: Path = SCAN) -> tuple[int, int]:
    """(repos still waiting for their first full scan, all repos). A repo set aside after failing
    several times counts as done for this (it is retried on its own schedule)."""
    try:
        elig = {o.lower() for o in tomllib.loads((scan / "config.toml").read_text())
                .get("scope", {}).get("eligible_orgs", [])}
    except (OSError, tomllib.TOMLDecodeError):
        elig = set()
    left = total = 0
    for fname, orgs in PIPELINES:
        s = _load(scan / "state" / fname, {})
        mine = {o for o in orgs if not elig or o in elig}
        repos = {r for org, v in (s.get("org_repos") or {}).items() if org.lower() in mine for r in v}
        done = set(s.get("deepread_done") or []) | set((s.get("scan_set_aside") or {}).keys()
                                                        if isinstance(s.get("scan_set_aside"), dict)
                                                        else s.get("scan_set_aside") or [])
        total += len(repos)
        left += len(repos - done)
    return left, total


def begin() -> None:
    ROUND.write_text(json.dumps({"t": time.time(), "leads": 0}))


def add_leads(n: int) -> None:
    r = _load(ROUND, {"t": time.time(), "leads": 0})
    r["leads"] = int(r.get("leads", 0)) + max(0, n)
    ROUND.write_text(json.dumps(r))


def summary(scan: Path = SCAN, bb: Path = BB) -> dict:
    r = _load(bb / ".round", {"t": time.time(), "leads": 0})
    since = dt.datetime.fromtimestamp(float(r["t"]), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    kinds = {"first": 0, "rescan": 0}
    for fname, _ in PIPELINES:
        for row in _load(scan / "state" / fname, {}).get("usage_repos") or []:
            if str(row.get("t", "")) >= since and row.get("kind") in kinds:
                kinds[row["kind"]] += 1
    errors = 0
    for name in ("errors.log.1", "errors.log"):
        try:
            for ln in (bb / name).read_text(errors="replace").splitlines():
                m = re.match(r"\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\]", ln)
                if m and m.group(1) >= since:
                    errors += 1
        except OSError:
            pass
    try:
        alert = (bb / "ALERT").read_text(errors="replace").strip()
    except OSError:
        alert = ""
    light = (bb / ".light_ran").exists() and (bb / ".light_ran").stat().st_mtime >= float(r["t"])
    left, _ = first_pass_left(scan)
    return {"rescanned": kinds["rescan"], "new": kinds["first"], "leads": int(r.get("leads", 0)), "left": left,
            "errors": errors, "alert": alert, "light": light, "minutes": round((time.time() - float(r["t"])) / 60)}


def note_text(s: dict) -> tuple[str, str]:
    when = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    nothing = not (s["rescanned"] or s["new"] or s["leads"])
    if nothing and not s["alert"]:
        title = f"Scanner round done: no changes ({when})"
    elif s["alert"]:
        title = f"Scanner round done: one thing needs you ({when})"
    else:
        title = f"Scanner round done: {s['rescanned'] + s['new']} repos scanned, {s['leads']} leads ({when})"
    lines = []
    if nothing:
        lines.append("No repo changed since the last round, so there was nothing new to scan.")
    else:
        lines.append(f"Rescanned {s['rescanned']} changed repos and scanned {s['new']} new ones.")
        lines.append(f"Leads sent: {s['leads']}." + (" Each one has its own Issue." if s["leads"] else ""))
    if s.get("left"):
        lines.append(f"{s['left']} repos still wait for part of their AI read (the free daily quota ran out). "
                     "That carries on in the next round.")
    if s["light"]:
        lines.append("The weekly light recheck ran too (package names, domains and buckets across all repos).")
    if s["errors"]:
        lines.append(f"{s['errors']} errors came up and were handled by the scanner (retried or set aside). "
                     "The tray's Show errors lists them.")
    if s["alert"]:
        lines.append(f"**Needs you:** {s['alert']}")
    else:
        lines.append("Everything was dealt with. **The scanner has stopped by itself.** Press Start when you "
                     "want the next round.")
    lines.append(f"\n(Round took about {s['minutes']} minutes. This note closes when the next one opens.)")
    return title, "\n\n".join(lines)


def _repo() -> str:
    if os.environ.get("ALERT_REPO"):
        return os.environ["ALERT_REPO"]
    import subprocess
    try:
        url = subprocess.run(["git", "-C", str(BB / "priv"), "remote", "get-url", "origin"],
                             capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        url = ""
    m = re.match(r"^https://(?:[^@/]*@)?github\.com/([^/]+/[^/]+?)(?:\.git)?$", url)
    return m.group(1) if m else ""


def _api(method: str, path: str, body: dict | None = None):
    base = os.environ.get("GH_API", "https://api.github.com")
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {os.environ.get('GH_TOKEN', '')}",
                                          "Accept": "application/vnd.github+json",
                                          "Content-Type": "application/json", "User-Agent": "bugbounty-laptop"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:  # noqa: BLE001
        return 0, None


def finish() -> int:
    if not os.environ.get("GH_TOKEN"):
        print("failed: no GitHub token saved")
        return 1
    repo = _repo()
    if not repo:
        print("failed: can't tell which repo is your private one")
        return 1
    title, body = note_text(summary())
    _api("POST", f"/repos/{repo}/labels", {"name": LABEL, "color": "0e8a16"})   # 422 if it exists: fine
    st, old = _api("GET", f"/repos/{repo}/issues?state=open&labels={LABEL}&per_page=20")
    st2, new = _api("POST", f"/repos/{repo}/issues", {"title": title, "body": body, "labels": [LABEL]})
    if st2 != 201 or not isinstance(new, dict):
        print(f"failed: GitHub said HTTP {st2}")
        return 1
    for i in old or []:
        if isinstance(i, dict) and i.get("number") and i["number"] != new.get("number"):
            _api("PATCH", f"/repos/{repo}/issues/{i['number']}", {"state": "closed", "state_reason": "completed"})
    ROUND.unlink(missing_ok=True)
    print(f"sent #{new.get('number')}")
    return 0


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "firstpass":
        left, total = first_pass_left()
        if total and left == 0:
            print("done")
            return 0
        print(f"{left} of {total} left")
        return 1
    if cmd == "begin":
        begin()
        return 0
    if cmd == "lead":
        add_leads(int(argv[2]) if len(argv) > 2 and argv[2].isdigit() else 0)
        return 0
    if cmd == "finish":
        return finish()
    if cmd == "summary":
        print(json.dumps(summary()))
        return 0
    print("usage: round.py firstpass|begin|lead N|finish|summary")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
