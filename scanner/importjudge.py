"""Private side of the judge: what the hourly import does with each lead before anything reaches you.

  1. judge_lead: a lead that arrives with no AI verdict (the public scan ran out of tokens, or the drop
     is older than the judge) goes through facts -> value -> AI judge -> known-bug here, with the
     private repo's own Groq share. No tokens -> it waits in state["unjudged"] and is retried next hour.
  2. checklist.answer: only a lead with questions 1-3 all "yes" opens an Issue. Any "unsure" -> a
     "maybe" (state["maybe"], one line in the daily digest). Any "no" -> watch list only.
  3. recheck_maybes: once a week each maybe lead is looked at again (judge if still missing, known-bug,
     still in the code); a pass opens an Issue, a no drops it, and after a few weeks it expires.
  4. noisy rules: a scan rule whose leads were all closed as false alarms in the last 30 days (at least
     3, none kept, submitted or paid) is switched off; its new leads are held back with one digest line.
     Put the rule name in [noisy] keep_on in config.toml to switch it back on.

Everything here only reads public data and the private repo; nothing is sent anywhere else.
"""
from __future__ import annotations

import datetime as dt
from pathlib import Path

from . import budget as budget_mod
from . import checklist
from . import deepread as deepread_mod
from . import judgeflow
from .common import Finding, log

FALSE_REASONS_KEEP = {"submitted", "paid", "kept", "valid", "accepted"}


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(s: str) -> dt.datetime | None:
    try:
        return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def make_deepreader(cfg: dict, state: dict, pool: str = "private"):
    """DeepReader on the private Groq share. Returns None (not an error) when no key is set."""
    try:
        dr = deepread_mod.DeepReader(dict(cfg.get("deepread", {})))
        dr.budget = budget_mod.TokenBudget(state, cfg.get("budget", {}), pool)
        return dr
    except Exception as e:  # noqa: BLE001 - a broken AI setup must never stop the import
        log(f"import judge: AI not available ({e})")
        return None


def code_for(folder: Path | None, f: Finding) -> str:
    """The flagged file as the scan saw it (attachments/vulnerable_<name>), else the snippet."""
    if folder is not None:
        att = folder / "attachments" / ("vulnerable_" + Path(f.path or "x").name)
        try:
            if att.is_file():
                return att.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
    return f.snippet or ""


def has_verdict(f: Finding) -> bool:
    j = (f.ai or {}).get("judge")
    return isinstance(j, dict) and j.get("verdict") in ("yes", "no", "needs-check")


def judge_lead(f: Finding, code: str, deepreader, cfg: dict, gh=None, offline: bool = False,
               post=None, lookup="default") -> tuple[str, str]:
    """Returns (status, why). status: "judged" (go on to the checklist), "rejected" (watch list),
    "deferred" (no AI tokens or no key: try again later)."""
    if has_verdict(f):
        kb = f.evidence.get("known_bug") or {}
        if not kb.get("checked") and not offline:
            kb = refresh_known(f, cfg, gh, post)
        if kb.get("known"):
            ids = ", ".join(m.get("id", "") for m in (kb.get("matches") or [])[:3])
            f.score_notes.append(f"already public: advisory {ids} names this file")
            return "rejected", f"already public: advisory {ids} names this file"
        return "judged", "already judged by the scan"
    if deepreader is None or not getattr(deepreader, "enabled", False):
        return "deferred", "no AI key available on the private side"
    f.evidence.pop("judge", None)          # the scan's "deferred" mark; judged now
    watch: list = []
    meta: dict = {}
    try:
        out = judgeflow.run([f], watch, set(), deepreader, {(f.repo, f.path): code}, cfg, meta,
                            offline=offline, gh=gh, post=post, lookup=lookup, keep_deferred=True)
    except Exception as e:  # noqa: BLE001
        log(f"import judge failed for {f.repo} {f.path}: {e}")
        return "deferred", f"judge error: {e}"
    if not out:
        why = (f.score_notes[-1] if f.score_notes else "held back by the judge")
        return "rejected", why
    if f.evidence.get("judge") == "deferred":
        return "deferred", "AI tokens ran out; retried next hour"
    return "judged", "judged on the private side"


def refresh_known(f: Finding, cfg: dict, gh=None, post=None) -> dict:
    """Run the known-bug check (GitHub advisories + OSV) for one lead; stored on the finding."""
    if not (cfg.get("knownbug", {}) or {}).get("enabled", True):
        return f.evidence.get("known_bug") or {}
    from . import knownbug
    try:
        kb = knownbug.check(f.repo, f.rule, f.bug_class, f.path, getattr(f, "commit", ""), gh=gh, post=post)
    except Exception as e:  # noqa: BLE001
        kb = {"checked": False, "known": False, "matches": [], "related": [], "errors": [str(e)]}
    f.evidence["known_bug"] = kb
    return kb


def decide(f: Finding, cfg: dict) -> dict:
    """The 3-question checklist; stored on the finding."""
    rc = float((cfg.get("judge") or {}).get("reject_confidence", 0.6))
    ans = checklist.answer(f, rc)
    f.evidence["checklist"] = ans
    return ans


# ------------------------------------------------------------------ unjudged queue
def queue_unjudged(state: dict, fd: dict, folder_rel: str, why: str, now: dt.datetime | None = None,
                   since: str | None = None) -> None:
    """since: when the lead first waited (kept across re-queues so the expiry to "maybe" can fire)."""
    q = state.setdefault("unjudged", {})
    fp = fd.get("fingerprint", "")
    if fp and fp not in q:
        q[fp] = {"fd": fd, "folder": folder_rel, "since": since or _iso(now or _now()), "why": why[:200]}


# ------------------------------------------------------------------ maybe list
def add_maybe(state: dict, f: Finding, folder_rel: str, ans: dict, now: dt.datetime | None = None) -> bool:
    """Returns True when the lead is new on the maybe list (so the digest mentions it once)."""
    m = state.setdefault("maybe", {})
    fp = f.fingerprint
    now = now or _now()
    new = fp not in m
    rec = m.get(fp) or {"since": _iso(now)}
    rec.update({"fd": f.to_dict(), "folder": folder_rel, "last_check": _iso(now),
                "gaps": checklist.one_line(ans)})
    m[fp] = rec
    if new:
        state.setdefault("digest_maybe", []).append(
            {"fp": fp, "repo": f.repo, "path": f.path, "line": f.line, "cls": f.bug_class,
             "gaps": rec["gaps"], "folder": folder_rel})
        state["digest_maybe"] = state["digest_maybe"][-50:]
    return new


def recheck_due(state: dict, cfg: dict, now: dt.datetime | None = None) -> bool:
    ccfg = cfg.get("checklist", {}) or {}
    if not ccfg.get("enabled", True) or not state.get("maybe"):
        return False
    last = _parse(state.get("maybe_recheck_last", ""))
    days = float(ccfg.get("recheck_days", 7))
    return last is None or ((now or _now()) - last).total_seconds() >= days * 86400


def recheck_maybes(state: dict, cfg: dict, deepreader, gh, folder_root: Path, finding_from,
                   still_there=None, now: dt.datetime | None = None, offline: bool = False,
                   post=None, lookup="default") -> dict:
    """Look at every maybe lead again. Returns {"promote": [(Finding, folder_rel)], "dropped": [...],
    "expired": [...], "kept": n}. The caller opens Issues for the promoted ones."""
    now = now or _now()
    ccfg = cfg.get("checklist", {}) or {}
    expire_after = float(ccfg.get("maybe_expire_weeks", 8)) * 7 * 86400
    res = {"promote": [], "dropped": [], "expired": [], "kept": 0}
    m = state.get("maybe") or {}
    for fp in list(m):
        rec = m[fp]
        since = _parse(rec.get("since", "")) or now
        f = finding_from(rec.get("fd") or {})
        folder = folder_root / rec["folder"] if rec.get("folder") else None
        if still_there is not None:
            try:
                if not still_there(f, folder):
                    res["dropped"].append(f"{f.repo} {f.path}:{f.line} (fixed upstream)")
                    del m[fp]
                    continue
            except Exception as e:  # noqa: BLE001
                log(f"recheck: still-present check skipped for {f.repo}: {e}")
        # refresh the known-bug result (and the judge, if it never ran)
        f.evidence.pop("known_bug", None)
        st, why = judge_lead(f, code_for(folder, f), deepreader, cfg, gh, offline, post, lookup)
        if st == "deferred":     # still no tokens: refresh known-bug anyway; the checklist keeps it a maybe
            st = "judged"
            if not offline and refresh_known(f, cfg, gh, post).get("known"):
                st, why = "rejected", "already public (advisory names this file)"
        if st == "rejected":
            res["dropped"].append(f"{f.repo} {f.path}:{f.line} ({why})")
            del m[fp]
            continue
        ans = decide(f, cfg)
        if ans["result"] == "pass":
            res["promote"].append((f, rec.get("folder", "")))
            del m[fp]
        elif ans["result"] == "fail":
            res["dropped"].append(f"{f.repo} {f.path}:{f.line} ({checklist.one_line(ans)})")
            del m[fp]
        elif (now - since).total_seconds() >= expire_after:
            res["expired"].append(f"{f.repo} {f.path}:{f.line}")
            del m[fp]
        else:
            rec.update({"fd": f.to_dict(), "last_check": _iso(now), "gaps": checklist.one_line(ans)})
            res["kept"] += 1
    state["maybe_recheck_last"] = _iso(now)
    return res


# ------------------------------------------------------------------ noisy rules
def update_noisy(issues: list, state: dict, cfg: dict, now: dt.datetime | None = None) -> list[str]:
    """Switch off scan rules whose recent leads were all false alarms. `issues` are the lead Issues
    (any state). Returns the rules switched off by this call (for one digest line each)."""
    ncfg = cfg.get("noisy", {}) or {}
    if not ncfg.get("enabled", True):
        return []
    from .learn import _parse_issue     # same parser the learner uses (fp + rule marker)
    now = now or _now()
    window = float(ncfg.get("window_days", 30)) * 86400
    min_false = int(ncfg.get("min_false", 3))
    keep_on = set(ncfg.get("keep_on", []) or [])
    false_n: dict[str, int] = {}
    kept: set[str] = set()
    for it in issues or []:
        rec = _parse_issue(it)
        if not rec or not rec.get("rule"):
            continue
        rule = rec["rule"]
        labels = {str(x).lower() for x in rec.get("labels", [])}
        why = (rec.get("reason") or "").lower()
        if labels & {"submitted", "paid"} or why in FALSE_REASONS_KEEP:
            kept.add(rule)
            continue
        if it.get("state") != "closed":
            created = _parse(it.get("created_at", ""))
            if created and (now - created).total_seconds() < window:
                kept.add(rule)          # a recent lead still open: not proven noise yet
            continue
        if labels & {"duplicate"} or why in ("duplicate", "why:duplicate"):
            continue                    # a second copy of a lead is not a false alarm about the rule
        if it.get("state_reason") == "completed" and not (labels & {"false-positive"}) \
                and not why:
            kept.add(rule)              # closed as done with no false-alarm sign: count as kept
            continue
        closed = _parse(it.get("closed_at", ""))
        if closed is None or (now - closed).total_seconds() > window:
            continue
        false_n[rule] = false_n.get(rule, 0) + 1
    off = state.setdefault("noisy_off", {})
    retry = float(ncfg.get("retry_days", 60)) * 86400
    for r in list(off):                 # your keep_on list always wins
        if r in keep_on:
            del off[r]
            continue
        # a muted rule gets a fresh trial after retry_days: its old false alarms are outside the
        # window by then, so it is muted again only if it keeps making new ones
        since = _parse(str((off[r] or {}).get("since", ""))) if isinstance(off[r], dict) else None
        if retry > 0 and since and (now - since).total_seconds() > retry:
            del off[r]
            log(f"noisy rule {r}: muted since {since:%Y-%m-%d}; switched back on for a fresh trial")
    newly = []
    for rule, n in sorted(false_n.items()):
        if n >= min_false and rule not in kept and rule not in keep_on and rule not in off:
            off[rule] = {"since": _iso(now), "false_alarms": n}
            newly.append(rule)
            state.setdefault("digest_noisy", []).append(
                {"rule": rule, "false_alarms": n, "days": int(window // 86400)})
    return newly


def is_noisy(fd: dict, state: dict, cfg: dict) -> bool:
    ncfg = cfg.get("noisy", {}) or {}
    if not ncfg.get("enabled", True):
        return False
    rule = fd.get("rule", "")
    return bool(rule) and rule in (state.get("noisy_off") or {}) and rule not in set(ncfg.get("keep_on", []) or [])


def still_there(gh, f: Finding, old_code: str) -> bool:
    """Is the flagged line still in the file on the default branch? Unknown -> True (keep)."""
    lines = (old_code or "").splitlines()
    key = lines[f.line - 1].strip() if 0 < f.line <= len(lines) else (f.snippet or "").strip().splitlines()[0:1]
    if isinstance(key, list):
        key = key[0].strip() if key else ""
    new = gh.file_text(f.repo, f.path)
    if new is None:
        return getattr(gh, "last_status", 0) != 404
    return (key in new) if key else True
