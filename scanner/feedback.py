"""Read labels you put on lead Issues and learn from them."""
from __future__ import annotations

import re

from .gh import GitHub

MARK_RE = re.compile(r"<!--\s*fp:([0-9a-f]{16})\s+rule:(\S+)\s*-->")


def collect(gh: GitHub, own_repo: str | None, cfg: dict, state: dict) -> None:
    """Updates state['suppressed'] (fingerprint -> reason) and state['rule_stats']."""
    if not own_repo or gh.offline:
        return
    labels = {cfg.get("false_positive", "false-positive"): "false-positive",
              cfg.get("duplicate", "duplicate"): "duplicate",
              cfg.get("submitted", "submitted"): "submitted",
              cfg.get("paid", "paid"): "paid"}
    stats: dict[str, dict] = {}
    suppressed = state.setdefault("suppressed", {})
    for label, kind in labels.items():
        for issue in gh.labeled_issues(own_repo, label):
            m = MARK_RE.search(issue.get("body") or "")
            if not m:
                continue
            fp, rule = m.group(1), m.group(2)
            suppressed[fp] = kind
            st = stats.setdefault(rule, {"false-positive": 0, "duplicate": 0, "submitted": 0, "paid": 0})
            st[kind] += 1
    state["rule_stats"] = stats


def fp_rates(state: dict) -> dict[str, float]:
    out = {}
    for rule, st in (state.get("rule_stats") or {}).items():
        total = sum(st.values())
        if total >= 3:  # need a few labels before penalising a rule
            out[rule] = st.get("false-positive", 0) / total
    return out
