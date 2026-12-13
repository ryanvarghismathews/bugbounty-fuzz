#!/usr/bin/env python3
"""Judge test set: run known false positives and known real bugs through facts -> value -> AI judge,
and check the pipeline still stops the junk and keeps the real ones.

Cases live in eval/cases.jsonl (private repo), one JSON object per line:
  {"id": "...", "label": "fp" | "tp", "note": "why", "finding": {Finding fields},
   "code": "file text", "workflows": {"path": "text"} (optional),
   "registry": {"pypi:name": true|false} (optional, makes the claim check deterministic)}

Usage:
  python scanner/judge_eval.py [--offline] [--set-baseline] [--cases eval/cases.jsonl]
  --offline: facts + value only, no AI call (0 tokens). Cases that would reach the judge count as kept.
Writes eval/LAST_RESULT.json and eval/LAST_RESULT.md. Exits 1 when the result is worse than
eval/BASELINE.json (fewer FPs stopped, or any real bug lost), so the workflow turns red and the
daily health check reports it. AI verdicts are cached in eval/judge_cache.json by a hash of the
judge prompt + model, so an unchanged prompt costs 0 tokens on a re-run.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner import facts as facts_mod  # noqa: E402
from scanner import value  # noqa: E402
from scanner.common import ROOT, Finding, load_json, load_toml, log, save_json  # noqa: E402

EVAL = ROOT / "eval"


def finding_from(d: dict) -> Finding:
    f = Finding(repo=d.get("repo", ""), rule=d.get("rule", ""), bug_class=d.get("bug_class", ""),
                path=d.get("path", ""), line=int(d.get("line", 1) or 1), message=d.get("message", ""),
                snippet=d.get("snippet", ""), severity=d.get("severity", "high"),
                source=d.get("source", "builtin"), commit=d.get("commit", ""),
                evidence=dict(d.get("evidence") or {}))
    f.score = int(d.get("score", 0) or 0)
    return f


def load_cases(path: Path) -> list[dict]:
    out = []
    if not path.exists():
        return out
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            c = json.loads(line)
        except json.JSONDecodeError as e:
            log(f"eval: bad JSON on line {n}: {e}")
            continue
        if c.get("label") not in ("fp", "tp") or not isinstance(c.get("finding"), dict):
            log(f"eval: line {n} needs label fp|tp and a finding object")
            continue
        out.append(c)
    return out


def _lookup_for(case: dict, offline: bool):
    reg = case.get("registry")
    if reg is not None:
        return lambda r, name: reg.get(f"{r}:{name}")
    return None if offline else facts_mod.registry_lookup


def cache_key(case: dict, fx: dict, code: str, model: str) -> str:
    from scanner.deepread import SYSTEM_JUDGE
    h = hashlib.sha256()
    for part in (SYSTEM_JUDGE, model, json.dumps(case["finding"], sort_keys=True),
                 json.dumps(fx, sort_keys=True, default=str), code):
        h.update(part.encode("utf-8", "replace"))
        h.update(b"\0")
    return h.hexdigest()[:24]


def evaluate(cases: list[dict], cfg: dict, offline: bool, dr=None, cache: dict | None = None) -> dict:
    cache = cache if cache is not None else {}
    jcfg, vcfg = cfg.get("judge", {}), cfg.get("value", {})
    rows = []
    tokens_before = getattr(dr, "tokens_used", 0) if dr else 0
    for c in cases:
        f = finding_from(c["finding"])
        code = c.get("code", "") or f.snippet
        row = {"id": c.get("id", f"{f.repo}:{f.path}"), "label": c["label"], "rule": f.rule}
        try:
            fx = facts_mod.gather(f, code, c.get("workflows") or {}, _lookup_for(c, offline))
        except Exception as e:  # noqa: BLE001
            row.update(outcome="error", detail=f"facts crashed: {e}")
            rows.append(row)
            continue
        row["facts_reject"] = fx.get("reject", "")
        if fx.get("reject"):
            row.update(outcome="stopped", stage="facts", detail=fx["reject"])
            rows.append(row)
            continue
        vt, why = value.value_tier(f, fx, vcfg)
        if vt == "low":
            row.update(outcome="stopped", stage="value", detail=why)
            rows.append(row)
            continue
        if offline or dr is None or not getattr(dr, "enabled", False):
            row.update(outcome="kept", stage="would-judge", detail="reaches the AI judge")
            rows.append(row)
            continue
        snippet = facts_mod.context_window(f, code, int(jcfg.get("max_code_bytes", 16000)))
        prov = dr._current()
        model = f"{prov.name}:{prov.model}" if prov else "none"
        key = cache_key(c, fx, snippet, model.split(":", 1)[-1])
        v = cache.get(key)
        if v is None:
            v = dr.judge(f, snippet, fx, "high")
            if v is not None:
                cache[key] = v
        if v is None:
            row.update(outcome="not-judged", stage="judge", detail="AI unavailable or out of tokens")
        elif v["verdict"] == "no" and v["confidence"] >= float(jcfg.get("reject_confidence", 0.6)):
            row.update(outcome="stopped", stage="judge", detail=v.get("reason", "")[:200], verdict=v)
        else:
            row.update(outcome="kept", stage="judge", detail=v.get("reason", "")[:200], verdict=v)
        rows.append(row)
    fps = [r for r in rows if r["label"] == "fp" and r["outcome"] in ("stopped", "kept")]
    tps = [r for r in rows if r["label"] == "tp" and r["outcome"] in ("stopped", "kept")]
    res = {
        "time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "mode": "offline" if (offline or dr is None) else "live",
        "cases": len(rows), "fp_cases": sum(r["label"] == "fp" for r in rows),
        "tp_cases": sum(r["label"] == "tp" for r in rows),
        "fp_stopped": sum(r["outcome"] == "stopped" for r in fps),
        "tp_kept": sum(r["outcome"] == "kept" for r in tps),
        "not_judged": sum(r["outcome"] == "not-judged" for r in rows),
        "errors": sum(r["outcome"] == "error" for r in rows),
        "tokens": (getattr(dr, "tokens_used", 0) - tokens_before) if dr else 0,
        "rows": rows,
    }
    res["fp_stop_rate"] = round(res["fp_stopped"] / len(fps), 3) if fps else None
    res["tp_keep_rate"] = round(res["tp_kept"] / len(tps), 3) if tps else None
    return res


def compare(res: dict, base: dict | None) -> tuple[bool, str]:
    """Regression = lost any real bug, or stops noticeably fewer false positives (same mode only)."""
    if res.get("errors"):
        return True, f"{res['errors']} cases crashed"
    if not base or base.get("mode") != res.get("mode"):
        return False, "no baseline for this mode"
    msgs = []
    if base.get("tp_keep_rate") is not None and res.get("tp_keep_rate") is not None \
            and res["tp_keep_rate"] < base["tp_keep_rate"]:
        lost = [r["id"] for r in res["rows"] if r["label"] == "tp" and r["outcome"] == "stopped"]
        msgs.append(f"real bugs kept fell {base['tp_keep_rate']} -> {res['tp_keep_rate']} ({', '.join(lost[:5])})")
    if base.get("fp_stop_rate") is not None and res.get("fp_stop_rate") is not None \
            and res["fp_stop_rate"] < base["fp_stop_rate"] - 0.05:
        msgs.append(f"false positives stopped fell {base['fp_stop_rate']} -> {res['fp_stop_rate']}")
    return bool(msgs), "; ".join(msgs)


def _judged(res: dict, label: str) -> int:
    return sum(1 for r in res.get("rows", []) if r["label"] == label and r["outcome"] in ("stopped", "kept"))


def baseline_ok(res: dict) -> tuple[bool, str]:
    """Only a complete run may become the baseline: a run cut short by missing tokens would set
    the bar too low (or too high) for every later run."""
    if res.get("errors"):
        return False, f"{res['errors']} cases crashed"
    if res.get("not_judged"):
        return False, f"{res['not_judged']} cases were not judged (no tokens)"
    return True, ""


def to_markdown(res: dict) -> str:
    lines = [f"# Judge test set ({res['mode']}, {res['time']})", "",
             f"- False positives stopped: {res['fp_stopped']} of {_judged(res, 'fp')} judged "
             f"({res['fp_cases']} cases, rate {res['fp_stop_rate']})",
             f"- Real bugs kept: {res['tp_kept']} of {_judged(res, 'tp')} judged "
             f"({res['tp_cases']} cases, rate {res['tp_keep_rate']})",
             f"- Not judged (no tokens): {res['not_judged']}; errors: {res['errors']}; tokens used: {res['tokens']}",
             f"- Regression: {'YES - ' + res.get('regression_detail', '') if res.get('regression') else 'no'}",
             "", "| case | label | outcome | stage | why |", "|---|---|---|---|---|"]
    for r in res["rows"]:
        ok = (r["label"] == "fp" and r["outcome"] == "stopped") or (r["label"] == "tp" and r["outcome"] == "kept")
        mark = "ok" if ok else "MISS" if r["outcome"] in ("stopped", "kept") else r["outcome"]
        lines.append(f"| {r['id']} | {r['label']} | {mark} | {r.get('stage', '')} | "
                     f"{str(r.get('detail', '')).replace('|', '/')[:120]} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--set-baseline", action="store_true")
    ap.add_argument("--cases", default=str(EVAL / "cases.jsonl"))
    ap.add_argument("--out", default=str(EVAL))
    a = ap.parse_args(argv)
    cfg = load_toml("config.toml")
    cases = load_cases(Path(a.cases))
    if not cases:
        log("eval: no cases")
        return 0
    out = Path(a.out)
    dr = None
    cache = load_json(out / "judge_cache.json", {})
    state: dict = load_json(out / "eval_state.json", {})
    if not a.offline:
        from scanner import budget, deepread
        dr = deepread.DeepReader(dict(cfg.get("deepread", {})))
        dr.budget = budget.TokenBudget(state, cfg.get("budget", {}), "eval")
    res = evaluate(cases, cfg, a.offline, dr, cache)
    base = load_json(out / "BASELINE.json", None)
    reg, why = compare(res, base)
    res["regression"], res["regression_detail"] = reg, why
    save_json(out / "LAST_RESULT.json", res)
    (out / "LAST_RESULT.md").write_text(to_markdown(res), encoding="utf-8")
    save_json(out / "judge_cache.json", cache)
    save_json(out / "eval_state.json", state)
    if a.set_baseline:
        ok, why_not = baseline_ok(res)
        if ok:
            save_json(out / "BASELINE.json", {k: v for k, v in res.items() if k != "rows"})
        else:
            log(f"eval: not saving a baseline: {why_not}")
    print(to_markdown(res))
    return 1 if reg else 0


if __name__ == "__main__":
    sys.exit(main())
