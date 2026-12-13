#!/usr/bin/env python3
"""Build eval/cases.jsonl for the judge test set (private repo only: it holds finding data).

Sources:
  * false positives: every closed lead Issue labelled `false-positive` (or closed with a why:
    reason), joined by fingerprint to reports/imported/*/attachments/finding.json and the
    vulnerable_* file copied next to it. One case per fingerprint.
  * real bugs: eval/seed_tp.jsonl (hand-curated cases from Meta's past security fixes), copied as is.
  * any extra cases in eval/seed_extra.jsonl.
Re-running keeps the file stable (sorted by id) so a diff shows what changed.

Usage: python scanner/build_eval_set.py   (needs GITHUB_TOKEN + GITHUB_REPOSITORY, or --no-github)
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.common import ROOT, load_json, log  # noqa: E402

FP_RE = re.compile(r"fp:([0-9a-f]{16})")
MAX_CODE = 60000


def imported_index(base: Path) -> dict[str, Path]:
    idx = {}
    for fj in sorted(base.glob("*/attachments/finding.json")):
        d = load_json(fj, {})
        fp = d.get("fingerprint")
        if fp and fp not in idx:
            idx[fp] = fj.parent
    return idx


def case_from_folder(att: Path, label: str, note: str, issue=None) -> dict | None:
    d = load_json(att / "finding.json", {})
    if not d.get("rule"):
        return None
    fin = {k: d.get(k) for k in ("repo", "rule", "bug_class", "path", "line", "message", "snippet",
                                  "severity", "source", "commit", "score")}
    ev = d.get("evidence") or {}
    fin["evidence"] = {k: v for k, v in ev.items() if k not in ("facts", "judge", "tier", "value", "known_bug")}
    code = ""
    vul = sorted(att.glob("vulnerable_*"))
    if vul:
        try:
            code = vul[0].read_text(encoding="utf-8", errors="replace")[:MAX_CODE]
        except OSError:
            code = ""
    wf = {d["path"]: code} if code and str(d.get("path", "")).startswith(".github/workflows/") else {}
    return {"id": f"{label}-{d.get('fingerprint', att.parent.name)}", "label": label,
            "note": note + (f" (issue #{issue})" if issue else ""), "finding": fin, "code": code,
            "workflows": wf}


def fp_issues(gh, repo: str) -> dict[str, tuple[str, int]]:
    out = {}
    for it in gh.labeled_issues(repo, "lead"):
        if it.get("state") != "closed":
            continue
        labels = [l.get("name", "") for l in it.get("labels") or []]
        whys = [l.split(":", 1)[1] for l in labels if l.startswith("why:")]
        if "false-positive" not in labels and not whys:
            continue
        m = FP_RE.search(it.get("body") or "")
        if m and m.group(1) not in out:
            out[m.group(1)] = (whys[0] if whys else "labelled false-positive", it.get("number"))
    return out


def main() -> int:
    no_gh = "--no-github" in sys.argv
    eval_dir = ROOT / "eval"
    eval_dir.mkdir(exist_ok=True)
    idx = imported_index(ROOT / "reports" / "imported")
    fps: dict = {}
    if not no_gh and os.environ.get("GITHUB_TOKEN") and os.environ.get("GITHUB_REPOSITORY"):
        from scanner.gh import GitHub
        fps = fp_issues(GitHub(token=os.environ["GITHUB_TOKEN"]), os.environ["GITHUB_REPOSITORY"])
    state = load_json(ROOT / "state" / "state.json", {})
    for fp, rec in (state.get("close_reasons") or {}).items():
        if fp not in fps and rec.get("reason") and rec.get("reason") != "unspecified":
            fps[fp] = (rec["reason"], rec.get("issue"))
    cases = {}
    for fp, (note, num) in fps.items():
        att = idx.get(fp)
        if not att:
            continue
        c = case_from_folder(att, "fp", note, num)
        if c:
            cases[c["id"]] = c
    for seed in ("seed_tp.jsonl", "seed_extra.jsonl"):
        p = eval_dir / seed
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip() and not line.startswith("#"):
                    c = json.loads(line)
                    cases[c["id"]] = c
    lines = [json.dumps(cases[k], sort_keys=True) for k in sorted(cases)]
    (eval_dir / "cases.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    log(f"eval set: {sum(c['label'] == 'fp' for c in cases.values())} false positives, "
        f"{sum(c['label'] == 'tp' for c in cases.values())} real bugs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
