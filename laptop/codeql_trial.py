#!/usr/bin/env python3
"""CodeQL memory trial: run CodeQL alone on one repo with a few settings and print, for each, the
peak RAM, the time and how many results it found, so a lower-memory setting is switched on only
if it finds exactly the same results (Dec 26: CodeQL peaks at ~1.4 GB, the most of any tool, and
its --ram limit made no difference).

    codeql_trial.py --pub ~/.bugbounty/scan [--repo owner/name] [--offline-target DIR]
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_REPOS = ["facebookresearch/hydra", "facebook/facebook-nodejs-business-sdk"]   # Python, JavaScript
LEAN_JAVA = "-XX:MaxHeapFreeRatio=20 -XX:MinHeapFreeRatio=5 -XX:G1PeriodicGCInterval=1000 -XX:TieredStopAtLevel=1"
VARIANTS = [
    ("before (no Java settings)", {"CODEQL_RAM_MB": "1300", "CODEQL_THREADS": "2", "CODEQL_JAVA_OPTS": "",
                                   "CODEQL_HEAP_CAP_MB": ""}),
    ("lighter Java settings", {"CODEQL_RAM_MB": "1300", "CODEQL_THREADS": "2", "CODEQL_JAVA_OPTS": LEAN_JAVA,
                               "CODEQL_HEAP_CAP_MB": ""}),
    ("now (lighter Java + 800 MB cap)", {"CODEQL_RAM_MB": "1300", "CODEQL_THREADS": "2", "CODEQL_JAVA_OPTS": LEAN_JAVA,
                                        "CODEQL_HEAP_CAP_MB": "800"}),
]
KEYS = ("CODEQL_RAM_MB", "CODEQL_THREADS", "CODEQL_JVM_HEAP_MB", "CODEQL_JAVA_OPTS", "CODEQL_HEAP_CAP_MB")


def trial(tools, common, repo: str, clone: Path, settings: dict) -> tuple[int, float, int, str]:
    """(peak MB, seconds, results, note) for one setting."""
    for k in KEYS:
        os.environ.pop(k, None)
    os.environ.update(settings)
    os.environ["CODEQL_ENABLED"] = "1"
    os.environ.pop("CODEQL_MAX_SOURCE_MB", None)
    common.PEAKS.clear()
    t = time.time()
    found = tools.run_codeql(repo, clone, "trial")
    secs = time.time() - t
    peak = max((v["mb"] for k, v in common.PEAKS.items() if k.startswith("codeql")), default=0)
    note = "" if common.PEAKS.get("codeql-analyze") else "analyze did not run"
    return peak, secs, len(found), note


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pub", required=True)
    ap.add_argument("--repo", action="append", help="owner/name (repeatable); default: a Python and a JavaScript repo")
    ap.add_argument("--offline-target", help="tests: use this local folder instead of downloading")
    ap.add_argument("--work")
    a = ap.parse_args(argv)
    sys.path.insert(0, str(Path(a.pub).resolve()))
    from scanner import common, tools  # noqa: E402
    if not tools.have("codeql"):
        print("CodeQL is not installed here; nothing to compare.")
        return 0
    repos = a.repo or (["local/target"] if a.offline_target else DEFAULT_REPOS)
    base = Path(a.work) if a.work else Path(tempfile.gettempdir())
    base.mkdir(parents=True, exist_ok=True)
    differ = False
    for repo in repos:
        work = Path(tempfile.mkdtemp(prefix="cqtrial-", dir=base))
        try:
            if a.offline_target:
                clone = Path(a.offline_target).resolve()
            else:
                clone = work / "target"
                print(f"Downloading {repo}...", flush=True)
                r = subprocess.run(["git", "clone", "--depth", "1", "--quiet", f"https://github.com/{repo}.git",
                                    str(clone)], capture_output=True, text=True, timeout=900)
                if r.returncode != 0:
                    print(f"Could not download {repo}: {r.stderr.strip()[-200:]}")
                    continue
            rows = []
            for name, settings in VARIANTS:
                print(f"  trying: {name}...", flush=True)
                rows.append((name,) + trial(tools, common, repo, clone, settings))
            base_results = rows[0][3]
            print(f"\nCodeQL trial on {repo}:")
            print(f"  {'setting':<30}{'peak RAM':>10}{'time':>8}{'results':>9}")
            for name, mb, secs, n, note in rows:
                same = "same" if n == base_results else "DIFFERENT"
                differ |= n != base_results
                print(f"  {name:<30}{mb:>8}MB{secs:>7.0f}s{n:>6} {same}{(' (' + note + ')') if note else ''}")
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
