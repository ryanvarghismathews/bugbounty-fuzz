#!/usr/bin/env python3
"""Semgrep trial: scan the same repos with every rule pack, then with only the packs that match
the repo's file types (SEMGREP_PACKS_BY_LANG=1), and print peak RAM, CPU, time and whether the
findings are exactly the same.

    semgrep_trial.py --pub ~/.bugbounty/scan [--repo owner/name ...] [--offline-target DIR]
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

DEFAULT_REPOS = ["facebookresearch/hydra", "facebook/facebook-nodejs-business-sdk"]


def one(tools, common, repo, clone, by_lang: str):
    os.environ["SEMGREP_PACKS_BY_LANG"] = by_lang
    common.PEAKS.clear()
    t = time.time()
    found = tools.run_semgrep(repo, clone, "trial", None)
    secs = time.time() - t
    u = common.PEAKS.get("semgrep") or {"mb": 0, "cpu_s": 0.0}
    return u["mb"], u["cpu_s"], secs, sorted({(f.rule, f.path, f.line) for f in found})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pub", required=True)
    ap.add_argument("--repo", action="append")
    ap.add_argument("--offline-target")
    ap.add_argument("--work")
    a = ap.parse_args(argv)
    sys.path.insert(0, str(Path(a.pub).resolve()))
    from scanner import common, tools  # noqa: E402
    if not tools.have("semgrep"):
        print("semgrep is not installed here; nothing to compare.")
        return 0
    repos = a.repo or (["local/target"] if a.offline_target else DEFAULT_REPOS)
    base = Path(a.work) if a.work else Path(tempfile.gettempdir())
    base.mkdir(parents=True, exist_ok=True)
    differ = False
    for repo in repos:
        work = Path(tempfile.mkdtemp(prefix="sgtrial-", dir=base))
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
            packs_all = len(tools.SEMGREP_PACKS)
            os.environ["SEMGREP_PACKS_BY_LANG"] = "1"
            packs_some = len(tools.packs_for(clone, None, tools.SEMGREP_PACKS))
            old = one(tools, common, repo, clone, "0")
            new = one(tools, common, repo, clone, "1")
            same = old[3] == new[3]
            differ |= not same
            print(f"\nSemgrep trial on {repo}:")
            print(f"  every pack ({packs_all}):    {old[0]} MB peak, {old[1]:.0f} s CPU, {old[2]:.0f} s, {len(old[3])} findings")
            print(f"  matching packs ({packs_some}): {new[0]} MB peak, {new[1]:.0f} s CPU, {new[2]:.0f} s, {len(new[3])} findings")
            print(f"  findings: {'exactly the same' if same else 'DIFFERENT'}")
            if not same:
                for x in sorted(set(old[3]) ^ set(new[3]))[:10]:
                    print(f"    only {'before' if x in old[3] else 'after'}: {x}")
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
