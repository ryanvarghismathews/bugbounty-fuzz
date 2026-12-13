"""Pattern sweeps: GitHub code-search for inherently-dangerous code shapes across all eligible
orgs in one query each (no cloning). Unlike variants.hunt (which is seeded by fix commits), this
hunts for bugs that may never have been fixed anywhere. Hits are emitted as low/medium LEADS that
land on the watch list / triage, NOT auto-Issues - common patterns are noisy, so a single hit is a
lead to review, not a confirmed bug. SCAN_PAT is strongly recommended (search API limits are low).
"""
from __future__ import annotations

import re
import time

from .common import Finding, log
from .gh import GitHub

# Literal code-search patterns (GitHub search has no regex). Each: (query, rule, class, severity).
# Kept tight and request/sink-oriented to limit false positives; still watch-level only.
PATTERNS = [
    ('"eval(request"', "pattern.eval-request", "Possible code injection (eval on request data)", "high"),
    ('"exec(request"', "pattern.exec-request", "Possible code injection (exec on request data)", "high"),
    ('"pickle.loads(request"', "pattern.pickle-request", "Unsafe deserialization of request data", "high"),
    ('"os.system(request"', "pattern.ossystem-request", "OS command injection (os.system on request)", "high"),
    ('"subprocess" "shell=True" "request"', "pattern.shell-request", "Possible command injection (shell=True + request)", "medium"),
    ('"yaml.load(request"', "pattern.yaml-request", "Unsafe YAML load of request data", "medium"),
    ('"verify=False" "requests."', "pattern.tls-verify-off", "TLS verification disabled", "medium"),
    ('"ssl._create_unverified_context"', "pattern.ssl-unverified", "TLS verification disabled (unverified context)", "medium"),
    ('"ALLOW_ALL" "cors"', "pattern.cors-allow-all", "Possible permissive CORS", "medium"),
]

SKIP_PATH = re.compile(r"(^|/)(tests?|examples?|fixtures?|vendor|third[_-]?party|node_modules|docs?|samples?)(/|$)", re.I)


def sweep(gh: GitHub, orgs: list[str], cfg: dict) -> list[Finding]:
    if not cfg.get("enabled", True) or gh.offline or not orgs:
        return []
    org_q = " ".join(f"org:{o}" for o in orgs)
    per_pat = int(cfg.get("max_hits_per_pattern", 8))
    max_total = int(cfg.get("max_hits_per_run", 40))
    sleep_s = float(cfg.get("sleep_seconds", 6.5))   # code search: ~10 req/min
    out: list[Finding] = []
    for q, rule, cls, sev in PATTERNS:
        if len(out) >= max_total:
            break
        hits = gh.search_code(f"{q} {org_q}", limit=per_pat)
        time.sleep(sleep_s)
        if not hits:
            continue
        for h in hits:
            repo = (h.get("repository") or {}).get("full_name", "")
            path = h.get("path", "")
            if not repo or not path or SKIP_PATH.search(path):
                continue
            text = gh.file_text(repo, path) or ""
            lines = text.splitlines()
            # locate the pattern's most distinctive literal token for the line number
            token = re.sub(r'^.*?"([^"]+)".*$', r"\1", q.split(" ")[0]) if '"' in q else q
            line = next((i for i, l in enumerate(lines, 1) if token and token in l), 1)
            lo, hi = max(1, line - 5), min(len(lines), line + 8)
            snippet = "\n".join(f"{i:>5}: {lines[i - 1]}" for i in range(lo, hi + 1)) if lines else ""
            out.append(Finding(
                repo=repo, rule=rule, bug_class=cls, path=path, line=line, severity=sev,
                source="patternsweep",
                message=(f"Code-search pattern match for {cls.lower()} in {repo}/{path}. "
                         f"Single-source lead - review before reporting."),
                snippet=snippet,
                evidence={"pattern": q, "sweep": True, "chain_parts": 1}))
            if len(out) >= max_total:
                break
    log(f"pattern sweep: {len(out)} leads across {len(PATTERNS)} patterns")
    return out
