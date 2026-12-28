"""0-100 score: how likely a finding is to be valid, novel and paid."""
from __future__ import annotations

from .common import Finding, is_test_like

SEV_BASE = {"critical": 70, "high": 55, "medium": 35, "low": 15}

CLASS_BONUS = {
    "ci.pwn-request": 10,
    "ci.comment-command": 10,
    "ci.repojacking": 10,
    "dep.confusion-go": 10,
    "dep.confusion-domain": 8,
    "dep.confusion-bucket": 6,
    "dep.confusion-docsite": 8,
    "dep.confusion": 8,
    "ci.token-in-git-url": 5,
    "ci.expression-injection": 5,
    "ci.cache-poisoning": 5,
    "ci.github-env-injection": 5,
    "ci.bot-condition-bypass": 5,
    "secret.meta-token": 15,
    "secret.private-key": 5,
    "secret.github-token": 10,
    "secret.aws-key": 10,
    "secret.embedded-key": 8,
    "php.cors-reflection": 8,
    "py.command-injection": 10,
    "py.code-injection": 10,
    "py.ssrf": 3,
    "py.path-traversal": 3,
    "variant.unfixed-copy": 8,
}
# noisy rule families: hard caps so they never reach the Issue threshold alone
CAPS = {
    "semgrep.c-unbounded-string-copy": 30,
    "semgrep.c-memcpy-length-from-packet": 45,
    "semgrep.python-log-headers-unredacted": 30,
    "ci.secrets-inherit": 35,
    "ci.overprovisioned-secrets": 35,
    "ci.untrusted-checkout": 60,
}
SOURCE_CAPS = {"zizmor": 55, "semgrep": 60, "osv": 25, "fixdiff": 45}


def mark_consensus(findings: list) -> None:
    """Flag findings that >=2 DISTINCT tools reported at the same spot (file + nearby line).
    Agreement across independent tools is a strong true-positive signal (our free substitute for
    the AI judgment we dropped). Sets evidence['consensus'] = number of distinct sources."""
    buckets: dict = {}
    for f in findings:
        key = (f.repo, f.path, (f.line or 0) // 4)
        buckets.setdefault(key, set()).add(f.source)
    for f in findings:
        key = (f.repo, f.path, (f.line or 0) // 4)
        n = len(buckets.get(key, {f.source}))
        if n >= 2:
            f.evidence["consensus"] = n


def rule_score(f: Finding, org_weight: dict, repo_priority: dict, fp_rates: dict, fp_start: float) -> int:
    notes = []
    s = SEV_BASE.get(f.severity, 30)
    notes.append(f"base {f.severity} {s}")
    for prefix, bonus in CLASS_BONUS.items():
        if f.rule == prefix or f.rule.startswith(prefix + "-"):
            s += bonus
            notes.append(f"class +{bonus}")
            break
    if f.rule.startswith("secret.gitleaks"):
        s += 5
    parts = int(f.evidence.get("chain_parts", 2))
    if parts > 2:
        b = min(8, 4 * (parts - 2))
        s += b
        notes.append(f"chain +{b}")
    org = f.repo.split("/")[0]
    w = int(org_weight.get(org, 0))
    if w:
        s += w
        notes.append(f"org +{w}")
    pr = repo_priority.get(f.repo)
    if pr == "high":
        s += 5
        notes.append("priority +5")
    elif pr == "low":
        s -= 5
        notes.append("priority -5")
    cons = int(f.evidence.get("consensus", 1))
    if cons >= 2:
        b = 12 if cons == 2 else 22
        s += b
        notes.append(f"consensus x{cons} +{b}")
    if f.new_code:
        s += 10
        notes.append("new code +10")
    elif f.source != "variant":
        s -= 5
        notes.append("old code -5")
    if is_test_like(f.path) and not f.path.startswith(".github/"):
        s -= 30
        notes.append("test/example path -30")
    if f.evidence.get("placeholder"):
        s -= 40
        notes.append("placeholder -40")
    if f.evidence.get("guard"):
        s -= 25
        notes.append("guard -25")
    if f.evidence.get("privileged") is False and f.rule == "ci.expression-injection":
        s -= 20
        notes.append("unprivileged trigger -20")
    rate = fp_rates.get(f.rule)
    if rate is not None and rate > fp_start:
        pen = round(25 * (rate - fp_start) / max(0.01, 1 - fp_start))
        s -= pen
        notes.append(f"feedback fp-rate -{pen}")
    if f.dup.get("likely"):
        s -= 45
        notes.append("likely duplicate -45")
    fa = f.evidence.get("fork_approval", {}).get("verdict")
    if fa == "executes":
        s += 8
        notes.append("fork runs execute (no approval gate) +8")
    elif fa == "approval-required":
        s -= 40
        notes.append("fork PRs require approval -40")
    cap = CAPS.get(f.rule)
    if f.evidence.get("out_of_scope_cap"):
        cap = min(cap, f.evidence["out_of_scope_cap"]) if cap is not None else f.evidence["out_of_scope_cap"]
        notes.append("org not listed in Meta scope")
    # Generic tool hits are leads for the watch list only; only the built-in chain
    # analysis (which checks attacker control + loot) can reach the Issue threshold alone.
    src_cap = SOURCE_CAPS.get(f.source)
    if cons >= 2:
        src_cap = None   # multiple tools agree -> not a lone noisy hit; let it reach the threshold
    if src_cap is not None and (cap is None or src_cap < cap):
        cap = src_cap
    if cap is not None and s > cap:
        s = cap
        notes.append(f"capped {cap}")
    s = max(0, min(100, s))
    f.rule_score = s
    f.score_notes = notes
    return s


def final_score(f: Finding) -> int:
    s = f.rule_score
    ai = f.ai or {}
    if isinstance(ai.get("score"), (int, float)):
        if f.source == "ai-deepread":
            # the AI reasoning IS the whole signal here (no rule corroborates), so weight it heavily
            blended = round(0.2 * s + 0.8 * float(ai["score"]))
        else:
            blended = round(0.4 * s + 0.6 * float(ai["score"]))
            blended = min(blended, s + 15)   # AI may not inflate a weak rule hit much
        if str(ai.get("exploitable", "")).lower() == "no":
            blended = min(blended, 40)
        f.score_notes.append(f"AI {ai['score']} -> blended {blended}")
        s = blended
    cons = int(f.evidence.get("consensus", 1))
    src_cap = None if cons >= 2 else SOURCE_CAPS.get(f.source)
    cap = min([c for c in (CAPS.get(f.rule), src_cap, f.evidence.get("out_of_scope_cap"))
               if c is not None], default=None)
    if cap is not None and s > cap:
        s = cap
    f.score = max(0, min(100, int(s)))
    return f.score
