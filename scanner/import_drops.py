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
from scanner import importjudge as ij  # noqa: E402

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
        try:
            return _unpack(tar_path, drop, dest)
        except (tarfile.TarError, OSError) as e:
            log(f"bad archive in {drop.name}: {e}; skipping drop")
            return False
    finally:
        tar_path.unlink(missing_ok=True)


def _unpack(tar_path: Path, drop: Path, dest: Path) -> bool:
    with tarfile.open(tar_path) as tar:
        # guard against path traversal in the archive
        for m in tar.getmembers():
            if m.name.startswith("/") or ".." in Path(m.name).parts:
                log(f"unsafe path in {drop.name}: {m.name}; skipping drop")
                return False
        try:
            tar.extractall(dest, filter="data")   # also refuses links and device files
        except TypeError:                          # Python older than 3.12
            tar.extractall(dest)
    return True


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
            if k.get("repo") == fd.get("repo") and (not k.get("path") or k["path"] in str(fd.get("path") or "")) \
                    and (not k.get("rule") or k["rule"].lower() in (str(fd.get("rule") or "") + " " + str(fd.get("message") or "")).lower()):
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

    ccfg = cfg.get("checklist", {}) or {}
    use_checklist = bool(ccfg.get("enabled", True))
    max_judge = int(ccfg.get("import_judge_max", 12))
    unjudged_days = float(ccfg.get("unjudged_expire_days", 14))
    dr = ij.make_deepreader(cfg, state, os.environ.get("TOKEN_POOL", "private"))
    repo_url = f"https://github.com/{own_repo}" if own_repo else None
    counts = {"issues": 0, "maybe": 0, "watch": 0, "waiting": 0, "judge_calls": 0}
    if can_issue:
        try:   # switch off scan rules whose leads were all closed as false alarms lately
            for r in ij.update_noisy(own.labeled_issues(own_repo, "lead"), state, cfg):
                log(f"noisy rule switched off: {r}")
        except Exception as e:  # noqa: BLE001
            log(f"noisy-rule check skipped: {e}")

    def open_issue(f: Finding, rel: str) -> bool:
        """Rewrite the report folder (with the checklist and SUBMIT_TO_META.md), then open the Issue."""
        folder = ROOT / rel
        code = ij.code_for(folder, f)
        if dr is not None and getattr(dr, "enabled", False) and not (f.ai or {}).get("title"):
            try:
                wr = dr.write_report(f, code, "high" if f.evidence.get("tier") == "high" else "low")
                if wr:
                    f.ai = {**(f.ai or {}), **wr}
            except Exception as e:  # noqa: BLE001
                log(f"write-up skipped for {f.repo}: {e}")
        try:
            m = re.match(r"F(\d+)_", folder.name)
            report_mod.write_folder(folder.parent, int(m.group(1)) if m else 0, f, code or None)
        except Exception as e:  # noqa: BLE001 - keep the scan's folder if the rewrite fails
            log(f"report rewrite skipped for {folder.name}: {e}")
            try:
                report_mod.write_submit_file(folder, f)
            except Exception:  # noqa: BLE001
                pass
        ledger.add(state, fp=f.fingerprint, repo=f.repo, path=f.path, line=f.line, cls=f.bug_class,
                   score=f.score, status="new", source=f.source)
        if not can_issue:
            return True
        fd = f.to_dict()
        body = report_mod.issue_body(f, rel, repo_url)
        tier = f.evidence.get("tier")
        if not use_digest or (tier and tier in urgent):
            body += f"\n\ncc @{own_repo.split('/')[0]}"   # instant mobile push
        labels = ["lead", f.severity] + ([f"tier-{tier}"] if tier else [])
        res = own.create_issue(own_repo, f"[{f.score}] {f.bug_class} - {f.repo}", body, labels)
        if res and res.get("html_url"):
            counts["issues"] += 1
            seen_fps.add(f.fingerprint)
            if use_digest:
                digest_mod.enqueue(state, fd, res["html_url"], res.get("number"))
            return True
        return False

    def route(f: Finding, rel: str, since: str | None = None) -> str:
        """judge (if the scan couldn't) -> checklist -> Issue / maybe / watch / wait for tokens."""
        folder = ROOT / rel
        if not ij.has_verdict(f) and counts["judge_calls"] >= max_judge:
            st, why = "deferred", "judge limit for this hour reached"
        else:
            if not ij.has_verdict(f):
                counts["judge_calls"] += 1
            st, why = ij.judge_lead(f, ij.code_for(folder, f), dr, cfg, gh=own if can_issue else None)
        if st == "deferred":
            old = ij._parse(since or "")
            if old and (dt.datetime.now(dt.timezone.utc) - old).total_seconds() > unjudged_days * 86400:
                ans = ij.decide(f, cfg)        # never judged: park it as a maybe, rechecked weekly
                ij.add_maybe(state, f, rel, ans)
                counts["maybe"] += 1
                return "maybe"
            ij.queue_unjudged(state, f.to_dict(), rel, why, since=since)
            counts["waiting"] += 1
            return "waiting"
        if st == "rejected":
            counts["watch"] += 1
            digest_mod.add_stats(state, {"judge_rejected": 1})
            _note_watch(state, f, why)
            return "watch"
        ans = ij.decide(f, cfg)
        if not use_checklist or ans["result"] == "pass":
            if open_issue(f, rel):
                return "issue"
            # GitHub refused or was unreachable: keep the lead and try again next hour (the Issue
            # list read at the start of that run stops a duplicate if this one did get created)
            ij.queue_unjudged(state, f.to_dict(), rel, "issue create failed", since=since)
            counts["waiting"] += 1
            return "error"
        if ans["result"] == "maybe":
            ij.add_maybe(state, f, rel, ans)
            counts["maybe"] += 1
            return "maybe"
        counts["watch"] += 1
        digest_mod.add_stats(state, {"checklist_no": 1})
        _note_watch(state, f, "checklist: " + ij.checklist.one_line(ans))
        return "watch"

    # leads still waiting for the AI judge from earlier hours go first
    for fp, rec in list((state.get("unjudged") or {}).items()):
        state["unjudged"].pop(fp, None)
        if fp in seen_fps:
            continue
        try:
            route(_finding_from(rec.get("fd") or {}), rec.get("folder", ""), rec.get("since"))
        except Exception as e:  # noqa: BLE001 - one bad record must not block the rest
            log(f"unjudged lead {fp[:8]} skipped: {e}")
            state.setdefault("unjudged", {})[fp] = rec

    def _lead(fd: dict, fj: Path) -> int:
        """One lead from a drop: held back, or copied to reports/imported/ and routed. Returns 1 if imported."""
        if not isinstance(fd, dict):
            return 0
        fp = fd.get("fingerprint")
        if not fp or fp in seen_fps or fp in imported_fps or is_known(fd):
            return 0
        why = learn.match(fd, rules)
        if why:      # a rule learned from your own closes says this is junk
            imported_fps.add(fp)
            digest_mod.add_stats(state, {"learned": 1})
            state.setdefault("learned_held", []).append(
                {"fp": fp, "repo": fd.get("repo", ""), "path": fd.get("path", ""),
                 "rule": fd.get("rule", ""), "why": why[:200]})
            state["learned_held"] = state["learned_held"][-200:]
            log(f"learned rule held back {fd.get('repo')} {fd.get('path')}: {why}")
            return 0
        if ij.is_noisy(fd, state, cfg):
            imported_fps.add(fp)
            digest_mod.add_stats(state, {"noisy": 1})
            return 0
        # always copy the report folder into reports/imported/ (the private-repo
        # record of the finding); what happens next is up to the judge and checklist
        src_folder = _folder_for(fj.parent, fp)
        if not src_folder:
            return 0
        dest = ROOT / "reports" / "imported" / src_folder.name
        shutil.rmtree(dest, ignore_errors=True)
        shutil.copytree(src_folder, dest)
        rel = str(dest.relative_to(ROOT)).replace("\\", "/")
        imported_fps.add(fp)
        try:
            route(_finding_from(fd), rel)
        except Exception as e:  # noqa: BLE001 - retried next hour, never lost
            log(f"lead {fp[:8]} not routed ({e}); queued for the next run")
            ij.queue_unjudged(state, fd, rel, f"error: {e}")
        return 1

    def _import_one(drop: Path, key_file: Path) -> int:
        n = 0
        with tempfile.TemporaryDirectory() as ext:
            extdir = Path(ext)
            if not decrypt(drop, key_file, extdir):
                # never mark an unreadable drop as done on the first try: a wrong or rotated key
                # would otherwise silently throw away every lead in it (retried, then set aside)
                raise RuntimeError("could not decrypt or unpack")
            # find findings.json under extracted reports/
            for fj in extdir.rglob("findings*.json"):
                data = load_json(fj, {})
                if not isinstance(data, dict):
                    log(f"{drop.name}: {fj.name} is not a findings object; skipped")
                    continue
                js = dict((data.get("meta") or {}).get("judge_stage") or {})
                js.pop("deferred", None)     # the import judges those itself (counted there)
                digest_mod.add_stats(state, js)
                for fd in data.get("reported") or []:
                    try:
                        n += _lead(fd, fj)
                    except Exception as e:  # noqa: BLE001 - a malformed lead must not stop its drop
                        log(f"{drop.name}: a lead was skipped ({e.__class__.__name__}: {e})")
                # Dec 28: the scan's watch list (below the bar for an Issue) used to stay on the
                # laptop; keep it so the weekly review pack can show the best of it
                for fd in data.get("watch") or []:
                    if isinstance(fd, dict) and not is_known(fd):
                        _note_scan_watch(state, fd, str(data.get("date") or ""))
                save_json(STATE_FILE, state)
        return n

    with tempfile.TemporaryDirectory() as keyd:
        key_file = Path(keyd) / "key.txt"
        key_file.write_text(key_env if key_env.endswith("\n") else key_env + "\n", encoding="utf-8")

        imported = 0
        drops = sorted(p for p in drops_dir.glob("*.age") if p.name not in done)
        fails = state.setdefault("drop_failures", {})
        for drop in drops:
            n_before = imported
            try:
                imported += _import_one(drop, key_file)
            except Exception as e:  # noqa: BLE001 - one bad drop must never block every later drop
                imported = n_before
                fails[drop.name] = int(fails.get(drop.name, 0)) + 1
                log(f"drop {drop.name} failed ({e.__class__.__name__}: {e}); attempt {fails[drop.name]}")
                save_json(STATE_FILE, state)
                if fails[drop.name] < 3:
                    continue          # maybe a passing problem (disk, network): try again next run
                state.setdefault("bad_drops", []).append(drop.name)
                log(f"drop {drop.name} set aside after 3 failed attempts")
            fails.pop(drop.name, None)
            done.add(drop.name)
            state["imported_drops"] = sorted(done)
            state["imported_fps"] = sorted(imported_fps)
            save_json(STATE_FILE, state)
    if ij.recheck_due(state, cfg):
        try:
            gh_ok = own if can_issue else None
            res = ij.recheck_maybes(
                state, cfg, dr, gh_ok, ROOT, _finding_from,
                still_there=(lambda f, folder: ij.still_there(own, f, ij.code_for(folder, f))) if gh_ok else None)
            for f, rel in res["promote"]:
                if not open_issue(f, rel):
                    ij.queue_unjudged(state, f.to_dict(), rel, "issue create failed")
            log(f"maybe re-check: {len(res['promote'])} promoted, {len(res['dropped'])} dropped, "
                f"{len(res['expired'])} expired, {res['kept']} still maybe")
        except Exception as e:  # noqa: BLE001
            log(f"maybe re-check skipped: {e}")
    ledger.write(state)          # refresh reports/ALL_BUGS.md from the running ledger
    if use_digest and can_issue:
        url = digest_mod.maybe_post(own, own_repo, state, dcfg, dt.datetime.now(dt.timezone.utc),
                                    health_lines(public_dir))
        if url:
            log(f"digest: {url}")
    save_json(STATE_FILE, state)
    log(f"import: {imported} findings imported from {len(drops)} drops; {counts['issues']} new issues, "
        f"{counts['maybe']} maybe, {counts['watch']} watch, {counts['waiting']} waiting for the judge "
        f"({counts['judge_calls']} judge calls)")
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


def _note_watch(state: dict, f: Finding, why: str) -> None:
    w = state.setdefault("import_watch", [])
    w.append({"fp": f.fingerprint, "repo": f.repo, "path": f.path, "line": f.line, "rule": f.rule,
              "why": (why or "")[:200], "at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")})
    state["import_watch"] = w[-300:]


SCAN_WATCH_KEEP = 400


def _note_scan_watch(state: dict, fd: dict, date: str) -> None:
    """One row per watch-list finding from a laptop scan (no code, no secrets), newest kept."""
    w = state.setdefault("scan_watch", [])
    fp = str(fd.get("fingerprint") or "")
    if not fp or any(r.get("fp") == fp for r in w):
        return
    w.append({"fp": fp, "repo": str(fd.get("repo", ""))[:120], "path": str(fd.get("path", ""))[:300],
              "line": int(fd.get("line") or 1) if str(fd.get("line") or "1").isdigit() else 1,
              "rule": str(fd.get("rule", ""))[:80], "score": int(fd.get("score") or 0),
              "severity": str(fd.get("severity", ""))[:10], "message": str(fd.get("message", ""))[:240],
              "at": (date or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"))[:10]})
    state["scan_watch"] = w[-SCAN_WATCH_KEEP:]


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
    f.occurrence = int(fd.get("occurrence", 1) or 1)   # else #2 of a pair takes #1's fingerprint
    return f


if __name__ == "__main__":
    sys.exit(main())
