#!/usr/bin/env python3
"""Private side: decrypt age 'drops' from the public repo and open Issues/report folders here.

Usage (private repo, with AGE_PRIVATE_KEY in env and the public repo checked out at <public_dir>):
    python scanner/import_drops.py <public_dir>

For each new drop under <public_dir>/drops/*.age: decrypt with AGE_PRIVATE_KEY, extract the tar,
read reports/<date>/findings.json, and for each 'reported' finding open a lead Issue here (deduped
by fingerprint) and copy its report folder into this repo under reports/imported/. Tracks imported
drops in state so each is processed once.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.common import ROOT, Finding, load_json, load_toml, log, save_json  # noqa: E402
from scanner.gh import GitHub  # noqa: E402
from scanner import report as report_mod  # noqa: E402
from scanner import ledger  # noqa: E402
from scanner import digest as digest_mod  # noqa: E402
from scanner import budget as budget_mod  # noqa: E402
from scanner import learn  # noqa: E402

STATE_FILE = ROOT / "state" / "state.json"


def decrypt(drop: Path, key_file: Path, dest: Path) -> bool:
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tf:
        tar_path = Path(tf.name)
    try:
        p = subprocess.run(["age", "-d", "-i", str(key_file), "-o", str(tar_path), str(drop)],
                           capture_output=True, text=True)
        if p.returncode != 0:
            log(f"decrypt failed for {drop.name}: {p.stderr.strip()[-200:]}")
            return False
        with tarfile.open(tar_path) as tar:
            # guard against path traversal in the archive
            for m in tar.getmembers():
                if m.name.startswith("/") or ".." in Path(m.name).parts:
                    log(f"unsafe path in {drop.name}: {m.name}; skipping drop")
                    return False
            tar.extractall(dest)
        return True
    finally:
        tar_path.unlink(missing_ok=True)


def existing_fps(own: GitHub, own_repo: str) -> set[str]:
    fps = set()
    for label in ("lead",):
        for it in own.labeled_issues(own_repo, label):
            m = re.search(r"fp:([0-9a-f]{16})", it.get("body") or "")
            if m:
                fps.add(m.group(1))
    return fps


def main() -> int:
    if len(sys.argv) < 2:
        log("usage: import_drops.py <public_repo_dir>")
        return 2
    public_dir = Path(sys.argv[1])
    drops_dir = public_dir / "drops"
    key_env = os.environ.get("AGE_PRIVATE_KEY", "")
    if not key_env:
        log("AGE_PRIVATE_KEY not set; cannot decrypt drops")
        return 1
    if not drops_dir.exists():
        log("no drops/ in public repo yet")
        return 0

    state = load_json(STATE_FILE, {})
    done = set(state.setdefault("imported_drops", []))
    imported_fps = set(state.setdefault("imported_fps", []))
    known = load_toml("known_findings.toml").get("known", [])

    def is_known(fd: dict) -> bool:
        for k in known:
            if k.get("repo") == fd.get("repo") and (not k.get("path") or k["path"] in fd.get("path", "")) \
                    and (not k.get("rule") or k["rule"].lower() in (fd.get("rule", "") + " " + fd.get("message", "")).lower()):
                return True
        return False
    own = GitHub(token=os.environ.get("GITHUB_TOKEN"))
    own_repo = os.environ.get("GITHUB_REPOSITORY")
    can_issue = bool(own_repo)
    seen_fps = existing_fps(own, own_repo) if can_issue else set()
    cfg = load_toml("config.toml")
    lcfg, dcfg = cfg.get("learn", {}), cfg.get("digest", {})
    urgent = set(dcfg.get("urgent_push_tiers", []) or [])
    use_digest = bool(dcfg.get("enabled", True))
    rules: list = []
    if lcfg.get("enabled", True):
        # learn from close reasons (why:<reason> label / "reason:" comment) before opening anything
        try:
            if can_issue and not state.get("why_labels_done"):
                learn.ensure_labels(own, own_repo)
                state["why_labels_done"] = True
            seed = {k: v for k, v in load_toml("close_reasons_seed.toml").items() if isinstance(v, dict)}
            n = learn.collect(own if can_issue else None, own_repo, state, seed)
            rules = learn.merge_and_write(learn.derive(state, int(lcfg.get("min_repeats", 3))))
            log(f"learn: {n} new close reasons; {sum(1 for r in rules if r.get('enabled', True))} active rules")
        except Exception as e:  # noqa: BLE001 - learning must never block the import
            log(f"learn step skipped: {e}")
            rules = learn.load_rules()

    with tempfile.TemporaryDirectory() as keyd:
        key_file = Path(keyd) / "key.txt"
        key_file.write_text(key_env if key_env.endswith("\n") else key_env + "\n", encoding="utf-8")

        new_issues = 0
        imported = 0
        drops = sorted(p for p in drops_dir.glob("*.age") if p.name not in done)
        for drop in drops:
            with tempfile.TemporaryDirectory() as ext:
                extdir = Path(ext)
                if not decrypt(drop, key_file, extdir):
                    continue
                # find findings.json under extracted reports/
                for fj in extdir.rglob("findings*.json"):
                    data = load_json(fj, {})
                    digest_mod.add_stats(state, (data.get("meta") or {}).get("judge_stage"))
                    for fd in data.get("reported", []):
                        fp = fd.get("fingerprint")
                        if not fp or fp in seen_fps or fp in imported_fps or is_known(fd):
                            continue
                        why = learn.match(fd, rules)
                        if why:      # a rule learned from your own closes says this is junk
                            imported_fps.add(fp)
                            digest_mod.add_stats(state, {"learned": 1})
                            state.setdefault("learned_held", []).append(
                                {"fp": fp, "repo": fd.get("repo", ""), "path": fd.get("path", ""),
                                 "rule": fd.get("rule", ""), "why": why[:200]})
                            state["learned_held"] = state["learned_held"][-200:]
                            log(f"learned rule held back {fd.get('repo')} {fd.get('path')}: {why}")
                            continue
                        # always copy the report folder into reports/imported/ (the private-repo
                        # record of the finding); opening an Issue is a separate, best-effort step
                        src_folder = _folder_for(fj.parent, fp)
                        if not src_folder:
                            continue
                        dest = ROOT / "reports" / "imported" / src_folder.name
                        shutil.rmtree(dest, ignore_errors=True)
                        shutil.copytree(src_folder, dest)
                        rel = str(dest.relative_to(ROOT)).replace("\\", "/")
                        imported_fps.add(fp)
                        imported += 1
                        ledger.add(state, fp=fp, repo=fd.get("repo", ""), path=fd.get("path", ""),
                                   line=fd.get("line", ""), cls=fd.get("bug_class", ""),
                                   score=fd.get("score", ""), status="new",
                                   source=fd.get("source", "scanner"))
                        if can_issue:
                            f = _finding_from(fd)
                            body = report_mod.issue_body(f, rel,
                                                         f"https://github.com/{own_repo}" if own_repo else None)
                            tier = (fd.get("evidence") or {}).get("tier")
                            if not use_digest or (tier and tier in urgent):
                                body += f"\n\ncc @{own_repo.split('/')[0]}"   # instant mobile push
                            labels = ["lead", f.severity]
                            if tier:
                                labels.append(f"tier-{tier}")   # AI-judge confidence tier
                            res = own.create_issue(own_repo, f"[{f.score}] {f.bug_class} - {f.repo}",
                                                   body, labels)
                            if res and res.get("html_url"):
                                new_issues += 1
                                seen_fps.add(fp)
                                if use_digest:
                                    digest_mod.enqueue(state, fd, res["html_url"], res.get("number"))
            done.add(drop.name)
            state["imported_drops"] = sorted(done)
            state["imported_fps"] = sorted(imported_fps)
            save_json(STATE_FILE, state)
    ledger.write(state)          # refresh reports/ALL_BUGS.md from the running ledger
    if use_digest and can_issue:
        url = digest_mod.maybe_post(own, own_repo, state, dcfg, dt.datetime.now(dt.timezone.utc),
                                    health_lines(public_dir))
        if url:
            log(f"digest: {url}")
    save_json(STATE_FILE, state)
    log(f"import: {imported} findings imported ({new_issues} new issues) from {len(drops)} drops")
    return 0


def health_lines(public_dir: Path) -> list[str]:
    """One line per public scan pipeline, from state["health"] (numbers only, written by the scan)."""
    out = []
    for fname, pool in (("state.json", "code-scan"), ("state_fb.json", "code-scan-fb")):
        st = load_json(public_dir / "state" / fname, {})
        h = st.get("health") or {}
        if not h:
            continue
        led = st.get("token_ledger") or {}
        used = sum(int(v) for v in (led.get("used") or {}).values())
        bits = [f"last batch {str(st.get('last_run', '?'))[:16].replace('T', ' ')} UTC"]
        if h.get("rule_files_failed"):
            bits.append(f"{len(h['rule_files_failed'])} rule files failed to load")
        miss = [t for t in h.get("tools_missing", []) if t in ("semgrep", "gitleaks", "zizmor")]
        if miss:
            bits.append("missing tools: " + ", ".join(miss))
        dry_now = budget_mod.active_dry(led)
        if dry_now:
            bits.append("out of AI tokens: " + ", ".join(dry_now))
        bits.append(f"{used} AI tokens used on {led.get('date', '?')}")
        out.append(f"{pool}: " + "; ".join(bits))
    return out


def _folder_for(reports_date_dir: Path, fp: str) -> Path | None:
    for d in reports_date_dir.glob(f"F*_{fp[:6]}"):
        if d.is_dir():
            return d
    return None


def _finding_from(fd: dict) -> Finding:
    f = Finding(repo=fd.get("repo", ""), rule=fd.get("rule", ""), bug_class=fd.get("bug_class", ""),
                path=fd.get("path", ""), line=int(fd.get("line", 1) or 1), message=fd.get("message", ""),
                snippet=fd.get("snippet", ""), severity=fd.get("severity", "medium"),
                source=fd.get("source", "builtin"), commit=fd.get("commit", ""),
                evidence=fd.get("evidence", {}) or {}, ai=fd.get("ai", {}) or {}, dup=fd.get("dup", {}) or {})
    f.score = int(fd.get("score", 0) or 0)
    f.rule_score = int(fd.get("rule_score", 0) or 0)
    f.score_notes = fd.get("score_notes", []) or []
    return f


if __name__ == "__main__":
    sys.exit(main())
