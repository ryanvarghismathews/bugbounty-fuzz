"""Daily digest: one summary Issue a day instead of a phone push per lead.

The hourly import adds each new lead Issue to state["digest_queue"] (no @mention on the lead itself,
unless its tier is in [digest] urgent_push_tiers). Once a day, at or after [digest] hour_utc, it posts
one "Daily digest" Issue that lists the day's leads ranked by tier, then score, with what the
filters held back. That Issue carries the one @mention, so the phone buzzes once a day.
"""
from __future__ import annotations

import datetime as dt

from .common import log

DAILY_MARKER = "<!-- daily-digest -->"


def is_daily_digest(it: dict) -> bool:
    """A daily digest Issue (older ones have no marker, only the title)."""
    return DAILY_MARKER in (it.get("body") or "") or str(it.get("title") or "").startswith("Daily digest ")

TIER_RANK = {"high": 0, "medium": 1, "low": 2}
STAT_KEYS = ("facts_rejected", "low_value", "judge_rejected", "known", "deferred", "learned",
             "checklist_no", "noisy")
STAT_LABEL = {"facts_rejected": "disproved by code-checked facts", "low_value": "low-value class (no AI)",
              "judge_rejected": "AI judge said not exploitable", "known": "already public (advisory)",
              "deferred": "waiting for tokens (re-judged later)", "learned": "matched a rule learned from your closes",
              "checklist_no": "a checklist answer was no", "noisy": "from a switched-off noisy rule"}


def enqueue(state: dict, fd: dict, url: str, number) -> None:
    q = state.setdefault("digest_queue", [])
    if any(x.get("fp") == fd.get("fingerprint") for x in q):
        return
    q.append({"fp": fd.get("fingerprint", ""), "url": url, "number": number,
              "tier": (fd.get("evidence") or {}).get("tier") or "medium",
              "score": int(fd.get("score", 0) or 0), "repo": fd.get("repo", ""),
              "path": fd.get("path", ""), "line": fd.get("line", ""), "cls": fd.get("bug_class", ""),
              "rule": fd.get("rule", "")})


def add_stats(state: dict, stats: dict | None) -> None:
    acc = state.setdefault("digest_stats", {})
    for k in STAT_KEYS:
        try:
            acc[k] = int(acc.get(k, 0)) + int((stats or {}).get(k, 0) or 0)
        except (TypeError, ValueError):
            pass


def due(state: dict, cfg: dict, now: dt.datetime) -> bool:
    if not cfg.get("enabled", True):
        return False
    today = now.strftime("%Y-%m-%d")
    return state.get("digest_last") != today and now.hour >= int(cfg.get("hour_utc", 3))


def render(state: dict, now: dt.datetime, health_lines: list[str] | None = None) -> tuple[str, str]:
    q = sorted(state.get("digest_queue", []),
               key=lambda x: (TIER_RANK.get(x.get("tier", "medium"), 1), -int(x.get("score", 0))))
    today = now.strftime("%Y-%m-%d")
    counts = {t: sum(1 for x in q if x.get("tier") == t) for t in ("high", "medium", "low")}
    title = (f"Daily digest {today}: {len(q)} new lead{'s' if len(q) != 1 else ''}"
             + (f" ({counts['high']} high)" if counts["high"] else ""))
    lines = [f"New leads since the last digest: **{len(q)}** "
             f"(high {counts['high']}, medium {counts['medium']}, low {counts['low']}).", ""]
    for t in ("high", "medium", "low"):
        items = [x for x in q if x.get("tier") == t]
        if not items:
            continue
        lines.append(f"### {t.capitalize()} tier")
        for x in items:
            ref = f"#{x['number']}" if x.get("number") else (x.get("url") or "")
            lines.append(f"- {ref} [{x.get('score')}] {x.get('cls')} - {x.get('repo')} "
                         f"`{x.get('path')}:{x.get('line')}`")
        lines.append("")
    if not q:
        lines += ["No new leads today.", ""]
    st = state.get("digest_stats", {})
    held = [f"- {STAT_LABEL[k]}: {st[k]}" for k in STAT_KEYS if int(st.get(k, 0) or 0)]
    if held:
        lines += ["### Held back on the watch list (no Issue)"] + held + [""]
    maybes = state.get("digest_maybe", []) or []
    if maybes:
        lines += ["### Maybe (no Issue): one of the 3 checks could not be answered yet",
                  "These are looked at again every week and open an Issue only if all 3 checks turn to yes."]
        for x in maybes[:20]:
            lines.append(f"- {x.get('cls')} - {x.get('repo')} `{x.get('path')}:{x.get('line')}` "
                         f"({x.get('gaps')})")
        if len(maybes) > 20:
            lines.append(f"- and {len(maybes) - 20} more")
        lines.append("")
    noisy = state.get("digest_noisy", []) or []
    if noisy:
        lines += ["### Scan rules switched off"]
        for x in noisy:
            lines.append(f"- `{x.get('rule')}`: every lead it raised in the last {x.get('days', 30)} days "
                         f"was closed as a false alarm ({x.get('false_alarms')}). To switch it back on, add "
                         f"its name to `keep_on` under `[noisy]` in config.toml.")
        lines.append("")
    waiting = len(state.get("unjudged", {}) or {})
    if waiting:
        lines += [f"Waiting for the AI judge (no free tokens yet): **{waiting}** lead"
                  f"{'s' if waiting != 1 else ''}, retried every hour.", ""]
    if health_lines:
        lines += ["### Scanner health"] + [f"- {h}" for h in health_lines] + [""]
    lines.append("Close a lead you don't want with a `why:` label (for example `why:test-code`) or a "
                 "comment starting `reason:`, so the scanner learns from it.")
    return title, "\n".join(lines)


def maybe_post(gh, own_repo: str, state: dict, cfg: dict, now: dt.datetime | None = None,
               health_lines: list[str] | None = None) -> str:
    """Post today's digest if due. Returns the Issue URL, 'skipped', or '' when not due."""
    now = now or dt.datetime.now(dt.timezone.utc)
    if not due(state, cfg, now):
        return ""
    q = state.get("digest_queue", [])
    extra = state.get("digest_maybe") or state.get("digest_noisy")
    if not q and not extra and not cfg.get("post_when_empty", False):
        state["digest_last"] = now.strftime("%Y-%m-%d")
        state["digest_stats"] = {}
        return "skipped"
    title, body = render(state, now, health_lines)
    if not (gh and own_repo):
        return ""
    body += f"\n\ncc @{own_repo.split('/')[0]}\n\n{DAILY_MARKER}"
    try:
        gh.ensure_label(own_repo, "digest", "1d76db")
        res = gh.create_issue(own_repo, title, body, ["digest"])
    except Exception as e:  # noqa: BLE001
        log(f"digest not posted: {e}")
        return ""
    if res and res.get("html_url"):
        from .tidy import close_matching
        close_matching(gh, own_repo, "digest", is_daily_digest, keep=res.get("number"),
                       note=f"A newer daily digest replaces this one: {res['html_url']}")
        state["digest_last"] = now.strftime("%Y-%m-%d")
        state["digest_queue"] = []
        state["digest_stats"] = {}
        state["digest_maybe"] = []
        state["digest_noisy"] = []
        return res["html_url"]
    return ""    # keep the queue; retried next hour
