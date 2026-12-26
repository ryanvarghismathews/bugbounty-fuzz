#!/usr/bin/env python3
"""Before/after: scan the same repo twice, once with the old memory settings and once with the new
ones, and print each tool's peak RAM, CPU time and elapsed time side by side.

    benchmark.py --pub ~/.bugbounty/scan [--repo owner/name] [--offline-target DIR]

Uses no AI tokens (--ai none) and opens nothing. The repo is downloaded once and both runs scan the
same copy. Old settings: no memory-pool limit, no semgrep per-file cap. New: the laptop defaults.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from drill import copy_code  # noqa: E402

DEFAULT_REPO = "facebookincubator/Bowler"     # mid-size Python repo the scanner has already covered
USAGE_RE = re.compile(r"\[usage\] ([\w.-]+): peak (\d+) MB RAM, ([\d.]+) s CPU in ([\d.]+) s")
BATCH_RE = re.compile(r"\[usage\] batch: scan\.py itself (\d+) MB RAM, (\d+) s CPU in (\d+) s")
OLD = {"MALLOC_ARENA_MAX": None, "SEMGREP_MAX_MEMORY_MB": None}
NEW = {"MALLOC_ARENA_MAX": "2", "SEMGREP_MAX_MEMORY_MB": "1000"}
# a third run tries CodeQL on one thread (Dec 26: CodeQL peaked at 1.4 GB, and giving it 1000 MB
# instead of 1300 changed nothing), so the numbers show what that costs in time before it changes
LEAN = dict(NEW, CODEQL_THREADS="1")


def parse(stderr: str) -> dict:
    rows: dict = {}
    for m in USAGE_RE.finditer(stderr):
        k, mb, cpu, wall = m.group(1), int(m.group(2)), float(m.group(3)), float(m.group(4))
        r = rows.setdefault(k, [0, 0.0, 0.0])
        r[0], r[1], r[2] = max(r[0], mb), r[1] + cpu, r[2] + wall
    m = BATCH_RE.search(stderr)
    if m:
        rows["scan.py"] = [int(m.group(1)), float(m.group(2)), float(m.group(3))]
    return rows


def one_run(pub: Path, work: Path, target: Path, repo: str, settings: dict, tag: str) -> tuple[dict, float, int]:
    # Dec 26 on the laptop: "File exists: .../code-new" stopped run 2; each run now gets a fresh,
    # unique folder, so a leftover (or a second copy of this test) can't collide with it
    code = Path(tempfile.mkdtemp(prefix=f"code-{tag}-", dir=work))
    code.rmdir()
    copy_code(pub, code)
    env = dict(os.environ)
    for k in ("ORGS", "PROGRESS_FILE", "BATCH_SECONDS"):
        env.pop(k, None)
    env["STATE_FILE"] = "state.json"
    for k, v in settings.items():
        if v is None:
            env.pop(k, None)
        else:
            env[k] = v
    env.pop("GITHUB_STEP_SUMMARY", None)
    t = time.time()
    r = subprocess.run([sys.executable, "scan.py", "--no-issues", "--skip-variants", "--skip-orgs",
                        "--skip-clones", "--ai", "none", "--local-target", f"{target}={repo}"],
                       cwd=code, env=env, capture_output=True, text=True, timeout=5400)
    shutil.rmtree(code, ignore_errors=True)
    return parse(r.stderr), time.time() - t, r.returncode


def pct(a: float, b: float) -> str:
    return "  same" if a == b else (f"{(b - a) / a * 100:+.0f}%" if a else "   new")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pub", required=True)
    ap.add_argument("--repo", default=DEFAULT_REPO)
    ap.add_argument("--offline-target", help="tests: scan this local git folder instead of downloading")
    ap.add_argument("--work")
    ap.add_argument("--no-lean", action="store_true", help="skip the third run (CodeQL on one thread)")
    a = ap.parse_args(argv)
    pub = Path(a.pub).resolve()
    base = Path(a.work) if a.work else Path(tempfile.gettempdir())
    base.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="bench-", dir=base))
    try:
        if a.offline_target:
            target = Path(a.offline_target).resolve()
        else:
            target = work / "target"
            print(f"Downloading {a.repo} once...", flush=True)
            r = subprocess.run(["git", "clone", "--depth", "1", "--quiet", f"https://github.com/{a.repo}.git",
                                str(target)], capture_output=True, text=True, timeout=900)
            if r.returncode != 0:
                print(f"Could not download {a.repo}: {r.stderr.strip()[-200:]}")
                return 2
        print("Run 1: old settings...", flush=True)
        old, t_old, rc1 = one_run(pub, work, target, a.repo, OLD, "old")
        print("Run 2: new settings...", flush=True)
        new, t_new, rc2 = one_run(pub, work, target, a.repo, NEW, "new")
        lean, t_lean, rc3 = ({}, 0.0, 0)
        if not a.no_lean:
            print("Run 3: new settings with CodeQL on one thread...", flush=True)
            lean, t_lean, rc3 = one_run(pub, work, target, a.repo, LEAN, "lean")
        if rc1 or rc2 or rc3:
            print(f"A scan failed (exit {rc1} / {rc2} / {rc3}); the numbers below may be incomplete.")
        print(f"\nBefore/after on {a.repo} (RAM = peak, CPU and time = total):")
        print(f"  {'tool':<20}{'RAM old':>9}{'new':>7}{'':>7}{'CPU old':>10}{'new':>8}{'':>7}{'time old':>10}{'new':>8}")
        for k in sorted(set(old) | set(new), key=lambda k: -max(old.get(k, [0])[0], new.get(k, [0])[0])):
            o, n = old.get(k, [0, 0.0, 0.0]), new.get(k, [0, 0.0, 0.0])
            print(f"  {k:<20}{o[0]:>7}MB{n[0]:>5}MB{pct(o[0], n[0]):>7}{o[1]:>9.0f}s{n[1]:>7.0f}s{pct(o[1], n[1]):>7}"
                  f"{o[2]:>9.0f}s{n[2]:>7.0f}s")
        print(f"  whole scan: {t_old:.0f} s before, {t_new:.0f} s after ({pct(t_old, t_new).strip()})")
        if lean:
            for k in ("codeql-create", "codeql-analyze"):
                n, l = new.get(k), lean.get(k)
                if n and l:
                    print(f"  {k} on one thread: {l[0]} MB (was {n[0]}), {l[2]:.0f} s (was {n[2]:.0f} s)")
            print(f"  whole scan with CodeQL on one thread: {t_lean:.0f} s ({pct(t_new, t_lean).strip()} vs new)")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
