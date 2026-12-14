#!/usr/bin/env python3
"""Encrypt a run's findings into a single age 'drop' for the public repo.

Public runner usage:
    python scanner/encrypt_out.py <reports_dir> <recipient_pubkey_file> <drops_dir> [extra_file ...]

Tars <reports_dir> (+ any extra files, e.g. the raw run log) and age-encrypts the tar to the
recipient's PUBLIC key. Only the ciphertext drop is written; plaintext never leaves the runner.
Prints only a generic line — no finding detail — so public Actions logs stay clean.
"""
from __future__ import annotations

import datetime as dt
import secrets
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 4:
        print("usage: encrypt_out.py <reports_dir> <recipient_file> <drops_dir> [extra ...]", file=sys.stderr)
        return 2
    reports_dir = Path(sys.argv[1])
    recipient_file = Path(sys.argv[2])
    drops_dir = Path(sys.argv[3])
    extras = [Path(x) for x in sys.argv[4:]]
    drops_dir.mkdir(parents=True, exist_ok=True)

    if not recipient_file.exists():
        print("ERROR: recipient public-key file missing; cannot encrypt", file=sys.stderr)
        return 1
    recipient = ""
    for line in recipient_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("age1"):
            recipient = line
            break
    if not recipient:
        print("ERROR: no age1... recipient in key file", file=sys.stderr)
        return 1

    has_reports = reports_dir.exists() and any(reports_dir.rglob("*"))
    if not has_reports and not extras:
        print("drop: nothing to encrypt this run")
        return 0

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    with tempfile.TemporaryDirectory() as td:
        tar_path = Path(td) / "drop.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tar:
            if has_reports:
                tar.add(reports_dir, arcname="reports")
            for ex in extras:
                if ex.exists():
                    tar.add(ex, arcname=f"logs/{ex.name}")
        # Two scan loops can finish in the same second; a short random tail keeps names unique.
        # The first 20 characters stay "drop-YYYYmmddTHHMMSS" (health.py reads the time there).
        out = drops_dir / f"drop-{ts}-{secrets.token_hex(3)}.age"
        while out.exists():
            out = drops_dir / f"drop-{ts}-{secrets.token_hex(3)}.age"
        p = subprocess.run(["age", "-r", recipient, "-o", str(out), str(tar_path)],
                           capture_output=True, text=True)
        if p.returncode != 0 or not out.exists():
            print(f"ERROR: age encryption failed: {p.stderr.strip()[-200:]}", file=sys.stderr)
            return 1
    print(f"drop written: {out.name} ({out.stat().st_size} bytes, encrypted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
