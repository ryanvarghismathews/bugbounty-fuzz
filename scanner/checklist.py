"""Is this lead worth sending to Meta? Three questions answered from data the pipeline already has
(read-only facts, the AI judge's verdict, scope and public advisories). No AI call here.

  Q1 outsider  - can someone with no access to Meta's machines or accounts trigger it?
  Q2 impact    - does something bad happen (code runs, a secret leaks, data is exposed/changed)?
  Q3 new       - is it in the program's scope and not already public / reported / fixed?

Each answer is "yes", "no" or "unsure", with a plain-language reason and the line of code it rests on.
  all yes      -> "pass"  : an Issue opens (the fourth question, showing it in a few steps on your
                            own copy, is the one step only a person can do)
  any no       -> "fail"  : watch list only
  else         -> "maybe" : one line in the daily digest; re-checked weekly
"""
from __future__ import annotations

YES, NO, UNSURE = "yes", "no", "unsure"
QUESTIONS = {
    "q1": "Can an outsider trigger it?",
    "q2": "Does something bad happen?",
    "q3": "Is it new and in scope?",
}
VERSION = "checklist-v1"


def _get(f, name, default=None):
    if isinstance(f, dict):
        return f.get(name, default)
    return getattr(f, name, default)


def _truth(v):
    """True/False from a model reply that may say true, "true", "false", "no"...; None if unclear."""
    if isinstance(v, bool):
        return v
    t = str(v).strip().lower()
    if t in ("true", "yes", "1"):
        return True
    if t in ("false", "no", "0"):
        return False
    return None


def _conf(j: dict) -> float:
    try:
        return float(j.get("confidence") or 0)
    except (TypeError, ValueError):
        return 0.0


def _loc(f) -> str:
    return f"`{_get(f, 'path', '?')}` line {_get(f, 'line', '?')}"


def _judge(f) -> dict:
    j = (_get(f, "ai") or {}).get("judge")
    return j if isinstance(j, dict) and j.get("verdict") else {}


def _q1(f, kind: str, c: dict, j: dict) -> tuple[str, str]:
    loc = _loc(f)
    if kind == "ci":
        trig = ", ".join(c.get("triggers") or []) or "its trigger"
        if c.get("fork_can_trigger") is False:
            return NO, f"{loc}: only people with write access can start this workflow ({trig})."
        if c.get("job_guard") or c.get("environment_gate") or c.get("fork_approval") == "approval-required":
            return NO, f"{loc}: the job is guarded (author/label check or approval) before outside code runs."
        if c.get("fork_can_trigger") is True and c.get("attacker_code_executes"):
            return YES, f"{loc}: anyone can start it ({trig}) and their code runs in the job."
        if c.get("fork_can_trigger") is True and c.get("privileged_trigger"):
            return YES, f"{loc}: anyone can start it ({trig}) and it runs with the repo's secrets."
    elif kind == "dep":
        pkg, reg = c.get("package", "?"), c.get("registry", "registry")
        if c.get("claimed_now") is True:
            return NO, f"`{pkg}` is already registered on {reg}, so nobody else can take the name."
        if c.get("claimed_now") is False:
            return YES, f"`{pkg}` is not registered on {reg}: anyone can register it ({loc})."
    elif kind == "secret":
        if c.get("verified_live"):
            return YES, f"{loc}: the secret is in a public repo and a check confirmed it works."
    # fall back to the AI judge
    if j:
        o = _truth(j.get("outsider_triggerable"))
        why = str(j.get("reason", ""))[:220]
        if o is True and j.get("verdict") == "yes":
            return YES, f"AI judge: an outsider can reach it. {why}"
        if o is False:
            return NO, f"AI judge: an outsider cannot reach it. {why}"
        return UNSURE, f"AI judge was not sure who can reach it. {why}"
    return UNSURE, "Not judged yet (no AI verdict), and the code checks alone can't tell."


def _q2(f, kind: str, c: dict, j: dict, reject_conf: float) -> tuple[str, str]:
    facts_yes, why_f = False, ""
    if kind == "ci" and c.get("attacker_code_executes") and c.get("secrets_or_write_token"):
        facts_yes, why_f = True, "outside code runs next to the repo's secrets or write token"
    elif kind == "ci" and c.get("token_persisted") is True and c.get("attacker_code_executes"):
        facts_yes, why_f = True, "the token is stored in .git/config where later outside code can read it"
    elif kind == "dep" and c.get("claimed_now") is False and c.get("ci_installs_manifest"):
        facts_yes, why_f = True, "the repo's CI installs from this file, so a registered fake package would run there"
    elif kind == "secret" and c.get("verified_live"):
        facts_yes, why_f = True, "a working credential is public"
    if j:
        v = j.get("verdict")
        why = str(j.get("reason", ""))[:220]
        if v == "yes" and _conf(j) >= reject_conf:
            return YES, f"AI judge: exploitable. {why}"
        if v == "no" and _conf(j) >= reject_conf:
            return NO, f"AI judge: not exploitable. {why}"
        if facts_yes:
            return YES, f"Code check: {why_f}."
        return UNSURE, f"AI judge wants a closer look. {why}"
    if facts_yes:
        return YES, f"Code check: {why_f}."
    return UNSURE, "Not judged yet (no AI verdict)."


def _q3(f) -> tuple[str, str]:
    ev = _get(f, "evidence") or {}
    if ev.get("out_of_scope_cap"):
        return NO, f"{str(_get(f, 'repo', '')).split('/')[0]} is not one of the orgs Meta's program lists."
    kb = ev.get("known_bug") or {}
    if kb.get("known"):
        ids = ", ".join(m.get("id", "") for m in (kb.get("matches") or [])[:3])
        return NO, f"Already public: advisory {ids} names this file."
    dup = _get(f, "dup") or {}
    if dup.get("likely"):
        return NO, "Looks like an existing public report: " + ", ".join((dup.get("matches") or [])[:2])
    # the GitHub advisory lookup must have worked (older records have no github_checked field)
    if kb.get("checked") and kb.get("github_checked", True):
        return YES, "In a listed Meta org, and no public advisory names this file."
    return UNSURE, "In a listed Meta org, but public advisories could not be checked yet."


def answer(f, reject_confidence: float = 0.6) -> dict:
    """f: a Finding or its to_dict(). Returns {"q1": {...}, "q2": ..., "q3": ..., "result": ...}."""
    ev = _get(f, "evidence") or {}
    fx = ev.get("facts") or {}
    kind, c = fx.get("kind", "other"), fx.get("checks") or {}
    j = _judge(f)
    out = {}
    for key, (a, why) in (("q1", _q1(f, kind, c, j)), ("q2", _q2(f, kind, c, j, reject_confidence)),
                          ("q3", _q3(f))):
        out[key] = {"question": QUESTIONS[key], "answer": a, "why": why}
    answers = [out[k]["answer"] for k in ("q1", "q2", "q3")]
    out["result"] = "fail" if NO in answers else "maybe" if UNSURE in answers else "pass"
    out["version"] = VERSION
    return out


def unsure_only_for_judge(ans: dict) -> bool:
    """True when the only gaps are a missing AI verdict (worth re-judging soon, not just weekly)."""
    gaps = [v for k, v in ans.items() if k.startswith("q") and v["answer"] == UNSURE]
    return bool(gaps) and all("Not judged yet" in v["why"] for v in gaps)


def as_markdown(ans: dict) -> str:
    mark = {YES: "Yes", NO: "No", UNSURE: "Unsure"}
    lines = ["| Question | Answer | Why |", "|---|---|---|"]
    for k in ("q1", "q2", "q3"):
        q = ans[k]
        lines.append(f"| {q['question']} | **{mark[q['answer']]}** | {q['why'].replace('|', '/')} |")
    lines.append("| Can you show it in a few steps on your own copy? | **Your step** | "
                 "Follow the reproduction steps below on a copy you own, never on Meta's real systems. |")
    return "\n".join(lines)


def one_line(ans: dict) -> str:
    gaps = [f"{ans[k]['question'].rstrip('?').lower()}: {ans[k]['answer']}"
            for k in ("q1", "q2", "q3") if ans[k]["answer"] != YES]
    return "; ".join(gaps) or "all three yes"
