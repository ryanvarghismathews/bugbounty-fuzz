"""The stage between the strict gate and the Issue: facts -> value -> AI judge -> known-bug check.

Order (cheapest first, so tokens go where the money is):
  1. facts.gather: plain-code checks (fork trigger, attacker exec, registry claim, test path...).
     A finding the facts alone disprove goes to the watch list with NO AI call.
  2. value.value_tier: low-paying classes go to the watch list with NO AI call.
  3. AI judge (Groq), high-value findings first, given the facts and a trimmed code window.
  4. knownbug.check: a public advisory for the same file -> watch list (already known).
Each step writes why into f.score_notes and meta, so the report shows it.
"""
from __future__ import annotations

from . import facts as facts_mod
from . import knownbug, value
from .common import log

TIER_ORDER = {"high": 0, "medium": 1, "low": 2}


def repo_workflows(file_texts: dict, repo: str) -> dict:
    return {p: t for (r, p), t in file_texts.items()
            if r == repo and p.startswith(".github/workflows/") and t}


def local_only(f) -> bool:
    """Unsafe deserialization from a socket that listens on this computer only (facts said so)."""
    fx = f.evidence.get("facts") or {}
    c = fx.get("checks") or {}
    return fx.get("kind") == "deserial" and c.get("listen_scope") == "loopback" and \
        bool(c.get("network_source") or c.get("network_code_in_file"))


def _demote(f, watch: list, meta: dict, key: str, note: str) -> None:
    f.score_notes.append(note)
    meta.setdefault(key, []).append(f"{f.repo} {f.path}:{f.line} ({f.rule}) - {note[:140]}")
    watch.insert(0, f)


def run(reported: list, watch: list, known_fps: set, deepreader, file_texts: dict, cfg: dict,
        meta: dict, offline: bool = False, gh=None, lookup="default", post=None,
        keep_deferred: bool = False) -> list:
    """Returns the findings that may open an Issue. Demoted ones are inserted into `watch`.
    keep_deferred: a finding the judge could not reach (no tokens) stays in the output, marked
    evidence["judge"]="deferred", so the private import judges it later instead of it being lost
    (the public scan marks a repo done once scanned, so "re-judged next run" would never happen)."""
    jcfg = cfg.get("judge", {}) or {}
    vcfg = cfg.get("value", {}) or {}
    kcfg = cfg.get("knownbug", {}) or {}
    if lookup == "default":
        lookup = None if offline else facts_mod.registry_lookup
    judge_on = deepreader is not None and getattr(deepreader, "enabled", False)
    stats = {"facts_rejected": 0, "low_value": 0, "judged": 0, "judge_rejected": 0,
             "deferred": 0, "known": 0}

    # ---- 1+2: facts and value, no AI
    candidates = []
    keep = []
    for f in reported:
        if f.fingerprint in known_fps:
            keep.append(f)
            continue
        code = file_texts.get((f.repo, f.path)) or f.snippet or ""
        try:
            fx = facts_mod.gather(f, code, repo_workflows(file_texts, f.repo), lookup)
        except Exception as e:  # noqa: BLE001 - a broken fact check must never kill the run
            log(f"facts failed for {f.repo} {f.path}: {e}")
            fx = {"kind": "other", "checks": {}, "reject": "", "version": facts_mod.VERSION, "error": str(e)}
        f.evidence["facts"] = fx
        if fx.get("reject") and jcfg.get("facts_reject", True):
            stats["facts_rejected"] += 1
            _demote(f, watch, meta, "facts_rejected", f"facts: {fx['reject']}")
            continue
        vt, why = value.value_tier(f, fx, vcfg)
        f.evidence["value"] = vt
        if vt == "low" and jcfg.get("skip_low_value", True):
            stats["low_value"] += 1
            _demote(f, watch, meta, "low_value", f"watch list, no AI: {why}")
            continue
        candidates.append(f)

    # ---- 3: AI judge, highest value/score first
    candidates.sort(key=lambda f: (0 if f.rule.startswith(value.SUPPLY_CHAIN) else 1, -f.score))
    max_bytes = int(jcfg.get("max_code_bytes", getattr(deepreader, "max_bytes", 24000) if deepreader else 24000))
    judged = []
    for f in candidates:
        if not judge_on:
            judged.append(f)
            continue
        code = file_texts.get((f.repo, f.path)) or f.snippet or ""
        v = deepreader.judge(f, facts_mod.context_window(f, code, max_bytes), f.evidence.get("facts"), "high")
        if v is None:
            stats["deferred"] += 1
            f.evidence["judge"] = "deferred"
            if keep_deferred:
                f.score_notes.append("AI judge deferred (no tokens): the private import judges it")
                judged.append(f)
                continue
            _demote(f, watch, meta, "judge_deferred", "held: AI judge deferred (budget dry; re-judged next run)")
            continue
        stats["judged"] += 1
        f.ai = {**(f.ai or {}), "judge": v}
        if v["verdict"] == "no" and local_only(f):
            # Dec 26 (CVE-2024-50050): a real bug the judge turned down because only programs on the
            # same computer can reach the socket. Lower value, but the owner decides: it is held
            # (the checklist answers "unsure", so it waits as a maybe lead) instead of dropped.
            stats["held_local"] = stats.get("held_local", 0) + 1
            f.evidence["hold"] = "local-only"
            f.evidence["tier"] = "low"
            f.score_notes.append("held: the judge said no only because it listens on this computer only "
                                 "(127.0.0.1); real but lower value, so it waits for your call")
            judged.append(f)
            continue
        if v["verdict"] == "no" and v["confidence"] >= float(jcfg.get("reject_confidence", 0.6)):
            stats["judge_rejected"] += 1
            _demote(f, watch, meta, "judge_rejected", f"AI judge: not exploitable - {v['reason']}")
            continue
        f.evidence["tier"] = ("high" if (v["verdict"] == "yes" and v["outsider_triggerable"])
                              else "low" if v["verdict"] == "needs-check" else "medium")
        judged.append(f)

    # ---- 4: known-bug check on the survivors only (a few calls)
    out = []
    cache: dict = {}
    for f in judged:
        if kcfg.get("enabled", True) and not offline:
            try:
                kb = knownbug.check(f.repo, f.rule, f.bug_class, f.path, getattr(f, "commit", ""),
                                    gh=gh, post=post, cache=cache)
            except Exception as e:  # noqa: BLE001
                kb = {"checked": False, "known": False, "matches": [], "related": [], "errors": [str(e)]}
            f.evidence["known_bug"] = kb
            if kb.get("known"):
                stats["known"] += 1
                ids = ", ".join(m.get("id", "") for m in kb["matches"][:3])
                _demote(f, watch, meta, "known_bug", f"already public: advisory {ids} names this file")
                continue
        out.append(f)
    out.sort(key=lambda f: (TIER_ORDER.get(f.evidence.get("tier", "medium"), 1), -f.score))
    meta["judge_stage"] = stats
    return keep + out
