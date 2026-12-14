#!/usr/bin/env python3
"""Keep the private import running even when GitHub skips its hourly schedule.

GitHub often drops scheduled runs (on Dec 13 only one of about fifteen hourly imports fired),
and the public scan can't start a private workflow without an extra token. So any private
workflow that does get to run can call this:

  python3 scanner/import_kick.py gate <minutes>
      For a backup schedule inside import-drops itself. Writes run=false to $GITHUB_OUTPUT when
      another import started less than <minutes> ago or is still running, so a backup slot costs
      almost nothing when the main slot already ran. Unknown state means run=true.

  python3 scanner/import_kick.py kick <hours> [health.yml]
      For other workflows (health). Starts import-drops when the newest import is older than
      <hours> (or there has never been one) and none is queued or running. With health.yml as the
      third argument it starts the health check the same way instead: GitHub skipped every one of
      health's scheduled runs on Dec 13-14, so the scan loops and each import start it too.

Uses only GITHUB_TOKEN (needs actions: read for gate, actions: write for kick). Never fails the
job: problems are logged and the step exits 0.

From the public scan repo, set IMPORT_REPO=owner/private-repo and GITHUB_TOKEN to a fine-grained
token that has only Actions: read and write on that one repo. The import then starts on the
private repo's main branch (or IMPORT_REF). With no token the kick is skipped quietly.
"""
from __future__ import annotations

import datetime as dt
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.common import log  # noqa: E402
from scanner.gh import GitHub  # noqa: E402

WORKFLOW = "import-drops.yml"
ALLOWED = {"import-drops.yml": "import", "health.yml": "health"}   # the only workflows it may start
BUSY = {"queued", "in_progress", "waiting", "pending", "requested"}


def _ts(s: str) -> dt.datetime | None:
    try:
        return dt.datetime.fromisoformat((s or "").replace("Z", "+00:00"))
    except ValueError:
        return None


def other_runs(gh: GitHub, repo: str, own_run_id: str = "", workflow: str = WORKFLOW) -> list[dict] | None:
    """Recent runs of `workflow` other than this one; None when the API can't be read."""
    d = gh.get(f"/repos/{repo}/actions/workflows/{workflow}/runs?per_page=10")
    if not isinstance(d, dict) or "workflow_runs" not in d:
        return None
    return [r for r in d["workflow_runs"] if str(r.get("id", "")) != str(own_run_id)]


def gate(runs: list[dict] | None, minutes: float, now: dt.datetime) -> tuple[bool, str]:
    if runs is None:
        return True, "can't read recent imports; running to be safe"
    for r in runs:
        if r.get("status") in BUSY:
            return False, f"another import is {r.get('status')}; skipping this backup slot"
    starts = [t for t in (_ts(r.get("created_at", "")) for r in runs) if t]
    if starts:
        age = (now - max(starts)).total_seconds() / 60
        if age < minutes:
            return False, f"last import started {age:.0f} min ago (< {minutes:g}); skipping"
        return True, f"last import started {age:.0f} min ago; running"
    return True, "no earlier import found; running"


def needs_kick(runs: list[dict] | None, hours: float, now: dt.datetime) -> tuple[bool, str]:
    if runs is None:
        return False, "can't read recent imports; not starting one"
    if any(r.get("status") in BUSY for r in runs):
        return False, "an import is already queued or running"
    starts = [t for t in (_ts(r.get("created_at", "")) for r in runs) if t]
    if not starts:
        return True, "no import has ever run; starting one"
    age = (now - max(starts)).total_seconds() / 3600
    if age >= hours:
        return True, f"last import started {age:.1f}h ago (limit {hours:g}h); starting one"
    return False, f"last import started {age:.1f}h ago; fine"


TOKEN_MARK = "<!-- token-alert:IMPORT_KICK_TOKEN -->"


def token_alert(ok: bool, status: int, alert: GitHub | None = None) -> str:
    """From the public scan: when the private-repo token stops working (expired, revoked, lost its
    Actions permission), nothing else can tell you, because the import and the health check it
    starts both stop. So open ONE Issue on the public repo (ALERT_REPO, with ALERT_TOKEN = that
    run's own token). It names only the secret, never a finding. Closed again when the token works.
    Network trouble (status 0 / 5xx) never alerts. Returns what it did (for tests/logs)."""
    arepo = os.environ.get("ALERT_REPO", "").strip()
    atok = os.environ.get("ALERT_TOKEN", "").strip()
    if not arepo or not (atok or alert):
        return "no alert repo"
    alert = alert or GitHub(token=atok)
    bad = (not ok) and status in (401, 403, 404)
    if not ok and not bad:
        return "unknown"
    try:
        listed = alert.paginate(f"/repos/{arepo}/issues?state=open&labels=monitor", limit=100)
        if getattr(alert, "last_status", 200) != 200:
            return "unknown"   # couldn't read the Issue list: never guess (would open duplicates)
        open_ones = [it for it in listed if TOKEN_MARK in (it.get("body") or "")]
    except Exception:  # noqa: BLE001
        return "unknown"
    if bad and not open_ones:
        body = ("The scan could not start the private import: the `IMPORT_KICK_TOKEN` secret in this "
                f"repo was refused (HTTP {status}). It may have expired or lost its access.\n\n"
                "To fix: make a new fine-grained token with access to only the private repo and "
                "Actions read and write, then save it as the `IMPORT_KICK_TOKEN` secret here. This "
                "Issue closes by itself once the token works again.\n\n" + TOKEN_MARK)
        alert.ensure_label(arepo, "monitor", "d93f0b")
        alert.create_issue(arepo, "Scanner alert: the private-repo start token stopped working", body, ["monitor"])
        log("token alert opened")
        return "opened"
    if ok and open_ones:
        for it in open_ones:
            alert._req("PATCH", f"/repos/{arepo}/issues/{it.get('number')}", body={"state": "closed"})
        log("token works again; alert closed")
        return "closed"
    return "none"


def _out(key: str, val: str) -> None:
    p = os.environ.get("GITHUB_OUTPUT")
    if p:
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={val}\n")


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[1] not in ("gate", "kick"):
        log("usage: import_kick.py gate <minutes> | kick <hours> [health.yml]")
        _out("run", "true")
        return 0
    mode = argv[1]
    try:
        limit = float(argv[2])
    except ValueError:
        log(f"bad number {argv[2]!r}")
        _out("run", "true")
        return 0
    workflow = argv[3] if len(argv) > 3 and mode == "kick" else WORKFLOW
    if workflow not in ALLOWED:
        log(f"kick: {workflow!r} is not a workflow this script may start; skipping")
        _out("kicked", "false")
        return 0
    what = ALLOWED[workflow]
    own = os.environ.get("GITHUB_REPOSITORY", "")
    repo = os.environ.get("IMPORT_REPO", "").strip() or own
    cross = repo != own
    if cross and (repo.count("/") != 1 or " " in repo):
        log(f"{what} kick: bad IMPORT_REPO {repo!r}; skipping")
        _out("run", "true")
        _out("kicked", "false")
        return 0
    if cross and not (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")):
        log(f"{what} kick: no token for the private repo; skipping")
        _out("kicked", "false")
        return 0
    gh = GitHub()
    now = dt.datetime.now(dt.timezone.utc)
    own_run = "" if cross else os.environ.get("GITHUB_RUN_ID", "")
    runs = other_runs(gh, repo, own_run, workflow) if repo else None
    _out("access", "ok" if runs is not None else "no")
    if cross:
        token_alert(runs is not None, gh.last_status)
    if mode == "gate":
        go, why = gate(runs, limit, now)
        log(f"import gate: {why}")
        _out("run", "true" if go else "false")
        return 0
    go, why = needs_kick(runs, limit, now)
    if what != "import":
        why = why.replace("import", what)
    log(f"{what} kick: {why}")
    if go:
        ref = os.environ.get("IMPORT_REF", "").strip() or (
            "main" if cross else (os.environ.get("GITHUB_REF_NAME") or "main"))
        gh.dispatch_workflow(repo, workflow, ref, {})
        ok = gh.last_status == 204
        log(f"{what} kick: start request -> HTTP {gh.last_status}" + ("" if ok else " (its schedule stays the fallback)"))
        _out("kicked", "true" if ok else "false")
    else:
        _out("kicked", "false")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
