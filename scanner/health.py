#!/usr/bin/env python3
"""Self-health alert. Two halves:

  * snapshot(): called by scan.py at the end of every batch; saves state["health"] (tool presence,
    semgrep pack/rule load failures, AI provider status, token use, error count). Numbers only,
    no finding data, so it is safe in the public state file.
  * main(): the private daily health.yml runs this against a fresh clone of the public repo and
    opens ONE Issue (label `monitor`) when something is wrong:
      - a scan pipeline hasn't finished a batch for [health] scan_stale_hours
      - its last [health] failed_runs_in_a_row workflow runs all failed
      - a rule file or config file in either repo no longer parses, or semgrep had to drop packs/rules
      - a scan tool is missing
      - Groq (or another AI key) is out of tokens, or nearly ([health] groq_alert_fraction)
      - the private import hasn't run for [health] import_stale_hours, or public drops have waited
        longer than that without being imported
      - the judge test set got worse (eval/LAST_RESULT.json says regression)
    It never closes Issues; a later day with problems adds a comment to the open alert instead.

Usage: python scanner/health.py <public_dir> [--dry-run]
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.common import ROOT, load_json, load_toml, log  # noqa: E402
from scanner.budget import active_dry  # noqa: E402

PIPELINES = {"state.json": ("code-scan", "code-scan.yml"),
             "state_fb.json": ("code-scan-fb", "code-scan-facebook.yml")}
REQUIRED_TOOLS = ("semgrep", "gitleaks", "zizmor")


def snapshot(state: dict, pool: str, tools_avail: dict, tool_health: dict, provider: dict,
             tokens: dict | None, errors: int) -> dict:
    h = {"time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "pool": pool,
         "tools_missing": sorted(t for t, ok in (tools_avail or {}).items() if not ok),
         "semgrep_runs": int(tool_health.get("semgrep_runs", 0)),
         "semgrep_pack_failures": int(tool_health.get("semgrep_combined_failed", 0)),
         "semgrep_local_failures": int(tool_health.get("semgrep_local_failed", 0)),
         "rule_files_failed": list(tool_health.get("rule_files_failed", []))[:20],
         "ai_configured": list((provider or {}).get("configured", [])),
         "ai_up": list((provider or {}).get("up", [])),
         "ai_exhausted": dict((provider or {}).get("exhausted", {})),
         "tokens": tokens or {}, "errors": int(errors)}
    state["health"] = h
    return h


def _age_h(iso: str, now: dt.datetime) -> float | None:
    try:
        t = dt.datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return (now - t).total_seconds() / 3600.0


def parse_problems(base: Path) -> list[str]:
    """Rule packs and config files that no longer load."""
    out = []
    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None
    for rf in sorted((base / "rules").glob("*.y*ml")):
        if yaml is None:
            break
        try:
            doc = yaml.safe_load(rf.read_text(encoding="utf-8"))
            if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list) or not doc["rules"]:
                out.append(f"rule file `{rf.name}` has no rules list")
        except Exception as e:  # noqa: BLE001
            out.append(f"rule file `{rf.name}` does not parse: {str(e)[:120]}")
    for tf in sorted(base.glob("*.toml")):
        try:
            with tf.open("rb") as fh:
                tomllib.load(fh)
        except Exception as e:  # noqa: BLE001
            out.append(f"config `{tf.name}` does not parse: {str(e)[:120]}")
    return out


def pipeline_problems(public_dir: Path, cfg: dict, now: dt.datetime) -> list[str]:
    out = []
    stale_h = float(cfg.get("scan_stale_hours", 12))
    frac = float(cfg.get("groq_alert_fraction", 0.95))
    for fname, (pool, _wf) in PIPELINES.items():
        st = load_json(public_dir / "state" / fname, None)
        if st is None:
            out.append(f"{pool}: no state file in the public repo")
            continue
        age = _age_h(st.get("last_run", ""), now)
        if age is None:
            out.append(f"{pool}: never finished a batch")
        elif age > stale_h:
            out.append(f"{pool}: last finished batch {age:.1f}h ago (limit {stale_h:.0f}h)")
        h = st.get("health") or {}
        miss = [t for t in h.get("tools_missing", []) if t in REQUIRED_TOOLS]
        if miss:
            out.append(f"{pool}: scan tools missing: {', '.join(miss)}")
        if h.get("rule_files_failed"):
            out.append(f"{pool}: semgrep rule files failed to load: {', '.join(h['rule_files_failed'][:5])}")
        elif h.get("semgrep_local_failures"):
            out.append(f"{pool}: semgrep could not load the local rules in {h['semgrep_local_failures']} runs")
        elif h.get("semgrep_runs") and h.get("semgrep_pack_failures", 0) >= max(1, h["semgrep_runs"]):
            out.append(f"{pool}: every semgrep run dropped the registry packs (local rules only)")
        if h.get("ai_configured") and not h.get("ai_up"):
            out.append(f"{pool}: no AI provider is up ({', '.join(f'{k}: {v}' for k, v in h.get('ai_exhausted', {}).items()) or 'keys missing'})")
        led = st.get("token_ledger") or {}
        if led.get("date") == now.strftime("%Y-%m-%d"):
            dry_now = active_dry(led, now)
            if dry_now:
                out.append(f"{pool}: AI key out of daily tokens: {', '.join(dry_now)}")
            cap = int((h.get("tokens") or {}).get("cap_per_key") or 0)
            for prov, used in (led.get("used") or {}).items():
                if cap and int(used) >= frac * cap and prov not in dry_now:
                    out.append(f"{pool}: {prov} used {int(used)} of its {cap} token share today")
    return out


def run_problems(gh, public_repo: str, own_repo: str, cfg: dict) -> list[str]:
    out = []
    n = int(cfg.get("failed_runs_in_a_row", 3))
    checks = [(public_repo, wf) for _f, (_p, wf) in PIPELINES.items()] + [(own_repo, "import-drops.yml")]
    for repo, wf in checks:
        if not repo:
            continue
        try:
            d = gh.get(f"/repos/{repo}/actions/workflows/{wf}/runs?status=completed&per_page={n}")
        except Exception as e:  # noqa: BLE001
            out.append(f"could not read runs of {wf}: {e}")
            continue
        runs = (d or {}).get("workflow_runs", []) if isinstance(d, dict) else []
        if len(runs) >= n and all(r.get("conclusion") == "failure" for r in runs[:n]):
            out.append(f"{wf}: the last {n} runs failed ({runs[0].get('html_url', '')})")
    return out


def _drop_time(name: str) -> dt.datetime | None:
    """drop-20261213T182716Z.age -> its UTC time."""
    try:
        return dt.datetime.strptime(name[5:20], "%Y%m%dT%H%M%S").replace(tzinfo=dt.timezone.utc)
    except (ValueError, IndexError):
        return None


def import_problems(public_dir: Path, own_state: dict, cfg: dict, now: dt.datetime,
                    last_import_iso: str | None = None) -> list[str]:
    """The private import is what turns drops into Issues; GitHub's scheduler can skip its hourly
    runs for hours, so say so when it hasn't run lately or drops are waiting too long."""
    out = []
    stale_h = float(cfg.get("import_stale_hours", 8))
    if last_import_iso is not None:
        age = _age_h(last_import_iso, now)
        if age is None:
            out.append("import-drops: has never run")
        elif age > stale_h:
            out.append(f"import-drops: last run {age:.1f}h ago (limit {stale_h:.0f}h); "
                       "start it from the Actions tab if GitHub skipped its schedule")
    done = set(own_state.get("imported_drops") or [])
    ddir = public_dir / "drops"
    waiting = [p.name for p in ddir.glob("*.age")] if ddir.is_dir() else []
    waiting = [n for n in waiting if n not in done]
    old = [n for n in waiting if (t := _drop_time(n)) is not None and (now - t).total_seconds() > stale_h * 3600]
    if old:
        out.append(f"import-drops: {len(old)} encrypted drop{'s' if len(old) > 1 else ''} waiting more than "
                   f"{stale_h:.0f}h to be imported ({len(waiting)} waiting in all)")
    bad = [n for n in (own_state.get("bad_drops") or [])
           if (t := _drop_time(n)) is not None and (now - t).total_seconds() < 7 * 86400]
    if bad:
        out.append(f"import-drops: {len(bad)} drop{'s' if len(bad) > 1 else ''} from the last 7 days could not be "
                   "read and were set aside (check that AGE_PRIVATE_KEY matches scan_pubkey.txt; to retry, "
                   "remove them from bad_drops in state/state.json)")
    return out


def unjudged_problems(own_state: dict, cfg: dict, now: dt.datetime) -> list[str]:
    """Leads the AI judge couldn't rule on (Groq out of tokens or down) wait in state["unjudged"] and are
    retried every import. Say so when one has waited longer than [health] unjudged_alert_hours: the
    retries aren't getting through. Counts and a date only, no lead details."""
    limit_h = float(cfg.get("unjudged_alert_hours", 48))
    q = own_state.get("unjudged")
    if limit_h <= 0 or not isinstance(q, dict):
        return []
    ages = []
    for rec in q.values():
        a = _age_h(rec.get("since", "") if isinstance(rec, dict) else "", now)
        if a is not None and a > limit_h:
            ages.append(a)
    if not ages:
        return []
    oldest = (now - dt.timedelta(hours=max(ages))).strftime("%Y-%m-%d")
    n = len(ages)
    return [f"AI judge: {n} lead{'s' if n > 1 else ''} waiting more than {limit_h:.0f}h for a verdict "
            f"(oldest since {oldest}, {len(q)} waiting in all); check the Groq keys and the token ledger"]


def last_import_run(gh, own_repo: str) -> str | None:
    """created_at of the newest import-drops run of any kind, "" if none, None if unknown."""
    if gh is None or not own_repo:
        return None
    try:
        d = gh.get(f"/repos/{own_repo}/actions/workflows/import-drops.yml/runs?per_page=1")
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(d, dict) or "workflow_runs" not in d:
        return None  # the API call failed: unknown, not "never ran"
    runs = d.get("workflow_runs") or []
    return (runs[0].get("created_at") or "") if runs else ""


def eval_problems(base: Path) -> list[str]:
    r = load_json(base / "eval" / "LAST_RESULT.json", None)
    if not r:
        return []
    if r.get("regression"):
        return [f"judge test set got worse: {r.get('regression_detail', '')}"[:300]]
    return []


def collect(public_dir: Path, gh=None, public_repo: str = "", own_repo: str = "",
            now: dt.datetime | None = None, cfg: dict | None = None) -> list[str]:
    now = now or dt.datetime.now(dt.timezone.utc)
    cfg = cfg if cfg is not None else load_toml("config.toml").get("health", {})
    probs = pipeline_problems(public_dir, cfg, now)
    probs += [f"public repo: {p}" for p in parse_problems(public_dir)]
    if public_dir.resolve() != ROOT.resolve():
        probs += [f"private repo: {p}" for p in parse_problems(ROOT)]
    probs += eval_problems(ROOT)
    if public_dir.resolve() != ROOT.resolve():   # only the private repo imports drops
        own = load_json(ROOT / "state" / "state.json", {})
        probs += import_problems(public_dir, own, cfg, now, last_import_run(gh, own_repo))
        probs += unjudged_problems(own, cfg, now)
    if gh is not None:
        probs += run_problems(gh, public_repo, own_repo, cfg)
    return probs


def report(gh, own_repo: str, problems: list[str], now: dt.datetime) -> str:
    today = now.strftime("%Y-%m-%d")
    marker = "<!-- health-alert -->"
    if not problems:
        from scanner.tidy import close_matching
        closed = close_matching(gh, own_repo, "monitor", lambda it: marker in (it.get("body") or ""),
                                note=f"The daily self-check found no problems on {today}, so this alert is closed.")
        return "healthy" + (f" (closed {', '.join(f'#{n}' for n in closed)})" if closed else "")
    body = "\n".join(f"- {p}" for p in problems)
    gh.ensure_label(own_repo, "monitor", "b60205")
    for it in gh.labeled_issues(own_repo, "monitor"):
        if it.get("state") == "open" and marker in (it.get("body") or ""):
            if (it.get("created_at") or "")[:10] == today or \
                    ((it.get("updated_at") or "")[:10] == today and it.get("comments", 0)):
                return "already-reported-today"
            ok, _ = gh._req("POST", f"/repos/{own_repo}/issues/{it['number']}/comments",
                         body={"body": f"Still wrong on {today}:\n{body}"})
            return f"commented #{it['number']}" if ok is not None else "comment failed"
    res = gh.create_issue(own_repo, f"Scanner health: {len(problems)} problem{'s' if len(problems) > 1 else ''} ({today})",
                          f"{marker}\nThe daily self-check found:\n\n{body}\n\n"
                          f"cc @{own_repo.split('/')[0]}", ["monitor"])
    return (res or {}).get("html_url", "create failed")


def main() -> int:
    if len(sys.argv) < 2:
        log("usage: health.py <public_dir> [--dry-run]")
        return 2
    public_dir = Path(sys.argv[1])
    dry = "--dry-run" in sys.argv
    own_repo = os.environ.get("GITHUB_REPOSITORY", "")
    public_repo = os.environ.get("PUBLIC_REPO", f"{own_repo.split('/')[0]}/bugbounty-fuzz" if own_repo else "")
    gh = None
    if os.environ.get("GITHUB_TOKEN") and own_repo:
        from scanner.gh import GitHub
        gh = GitHub(token=os.environ["GITHUB_TOKEN"])
    now = dt.datetime.now(dt.timezone.utc)
    probs = collect(public_dir, gh, public_repo, own_repo, now)
    print(json.dumps({"problems": probs}, indent=2))
    if dry or gh is None:
        return 0
    res = report(gh, own_repo, probs, now)
    log(f"health: {res}")
    # If the alert itself could not be posted, fail the run so GitHub's own failure email
    # still tells the owner something is wrong.
    return 1 if res in ("create failed", "comment failed") else 0


if __name__ == "__main__":
    sys.exit(main())
