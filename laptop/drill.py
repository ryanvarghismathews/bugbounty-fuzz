#!/usr/bin/env python3
"""Test drill: scan a test repo with planted bugs and safe look-alikes, with the real tools and the
real judge, and check the scanner catches each bug and lets each look-alike go.

    drill.py --pub ~/.bugbounty/scan [--work DIR] [--offline] [--out FILE]

The scanner only gets a copy of laptop/drill/target (no hints in it); the answer key
(laptop/drill/expected.json) is read here, after the scan. Nothing is published: the scan runs with
--no-issues in a scratch copy of the code with its own empty state, and the scratch copy is deleted
afterwards. Exit 0 when every check passes.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_NAME = "facebookincubator/acme-jobs-drill"     # a listed org, so scope rules treat it like a real target
SEV = {"critical": 3, "high": 2, "medium": 1, "low": 0}


def make_target(src: Path, dest: Path) -> Path:
    shutil.copytree(src, dest)
    git = ["git", "-c", "user.name=drill", "-c", "user.email=drill@example.invalid"]
    subprocess.run(["git", "init", "-q"], cwd=dest, check=True)
    subprocess.run(git + ["add", "-A"], cwd=dest, check=True)
    subprocess.run(git + ["commit", "-qm", "initial"], cwd=dest, check=True)
    return dest


def copy_code(pub: Path, dest: Path) -> Path:
    ign = shutil.ignore_patterns(".git", "__pycache__", "reports", "drops", "laptop", ".work", "state")
    shutil.copytree(pub, dest, ignore=ign)
    (dest / "state").mkdir()
    (dest / "state" / "state.json").write_text("{}")
    (dest / "drops").mkdir()
    return dest


def load_findings(code: Path, date: str) -> dict:
    out = {"reported": [], "watch": [], "suppressed": []}
    for fj in sorted((code / "reports" / date).glob("findings*.json")):
        try:
            d = json.loads(fj.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        for k in out:
            out[k] += d.get(k) or []
    return out


def why_dropped(path: str, found: dict) -> str:
    """The reason the strongest finding on this file was not reported, for the drill's output."""
    sup = [f for f in found["suppressed"] if f.get("path") == path]
    if sup:
        return f"suppressed ({sup[0].get('suppressed_by') or '?'})"
    w = sorted((f for f in found["watch"] if f.get("path") == path), key=lambda f: -int(f.get("score") or 0))
    if w:
        notes = w[0].get("score_notes") or []
        sc = w[0].get("score")
        return (f"score {sc}" if sc is not None else "held back") + (f", {notes[-1][:120]}" if notes else "")
    return "not reported"


def grade(items: list, found: dict) -> list:
    """One row per answer-key item: (item, passed, what happened)."""
    rows = []
    for it in items:
        path = it["path"]
        rep = [f for f in found["reported"] if f.get("path") == path]
        seen = rep + [f for k in ("watch", "suppressed") for f in found[k] if f.get("path") == path]
        leads = [f for f in rep if SEV.get(f.get("severity", "low"), 0) >= 1]
        if it["expect"] == "lead":
            ok = bool(leads)
            how = (f"caught ({leads[0].get('rule')})" if ok else
                   f"spotted ({seen[0].get('rule')}) but dropped: {why_dropped(path, found)}" if seen else "missed")
        else:
            bad = [f for f in rep if SEV.get(f.get("severity", "low"), 0) >= 2]
            ok = not bad
            how = ("let go, as it should be" if ok else f"false alarm ({bad[0].get('rule')})")
        rows.append((it, ok, how))
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pub", required=True, help="the scanner's code (public repo folder)")
    ap.add_argument("--work", help="scratch folder (deleted afterwards)")
    ap.add_argument("--offline", action="store_true", help="no GitHub lookups (tests)")
    ap.add_argument("--out", help="also write the result here")
    ap.add_argument("--keep", action="store_true", help="keep the scratch folder (debugging)")
    ap.add_argument("--ai-url", help="tests only: send judge calls here instead of Groq")
    a = ap.parse_args(argv)
    pub = Path(a.pub).resolve()
    drill = pub / "laptop" / "drill"
    key = json.loads((drill / "expected.json").read_text(encoding="utf-8"))["items"]
    if a.keep and a.work:          # debugging: a fixed folder you can look into afterwards
        work = Path(a.work)
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
    else:                          # a fresh, unique folder, so a leftover can't get in the way
        base = Path(a.work) if a.work else Path(tempfile.gettempdir())
        base.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="drill-", dir=base))
    date = dt.date.today().isoformat()
    try:
        code = copy_code(pub, work / "code")
        if a.ai_url:
            cfg = code / "config.toml"
            t = cfg.read_text().replace("https://api.groq.com/openai/v1/chat/completions", a.ai_url)
            cfg.write_text(re.sub(r"seconds_between_calls = \d+", "seconds_between_calls = 0", t))
        target = make_target(drill / "target", work / "target")
        env = dict(os.environ)
        # the runner may have left a pipeline's settings exported: the drill uses its own empty state
        for k in ("ORGS", "PROGRESS_FILE", "BATCH_SECONDS", "GITHUB_STEP_SUMMARY"):
            env.pop(k, None)
        env["STATE_FILE"] = "state.json"
        env["TOKEN_POOL"] = "code-scan"
        cmd = [sys.executable, "scan.py", "--no-issues", "--skip-variants", "--skip-orgs", "--skip-clones",
               "--local-target", f"{target}={REPO_NAME}", "--date", date] + (["--offline"] if a.offline else [])
        print("Scanning the test repo with the real tools and judge (a few minutes)...", flush=True)
        r = subprocess.run(cmd, cwd=code, env=env, capture_output=True, text=True, timeout=3600)
        usage = [ln.split("[usage] ", 1)[1] for ln in r.stderr.splitlines() if "[usage] batch:" in ln]
        if r.returncode != 0:
            print(f"The scan itself failed (exit {r.returncode}). Last lines:\n" + r.stderr[-1500:])
            return 2
        found = load_findings(code, date)
        rows = grade(key, found)
        bugs = [x for x in rows if x[0]["expect"] == "lead"]
        safe = [x for x in rows if x[0]["expect"] == "none"]
        lines = [f"Test drill {dt.datetime.now().strftime('%Y-%m-%d %H:%M')}:",
                 f"  caught {sum(ok for _, ok, _ in bugs)} of {len(bugs)} planted bugs, "
                 f"false alarms {sum(not ok for _, ok, _ in safe)} of {len(safe)} look-alikes"]
        for it, ok, how in rows:
            lines.append(f"  {'ok  ' if ok else 'FAIL'} {it['id']}: {how}")
        if usage:
            lines.append(f"  usage: {usage[-1]}")
        text = "\n".join(lines)
        print(text)
        if a.out:
            Path(a.out).write_text(text + "\n", encoding="utf-8")
        return 0 if all(ok for _, ok, _ in rows) else 1
    finally:
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
