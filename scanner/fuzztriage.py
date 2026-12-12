"""Turn fuzz.sh crash output into deduplicated GitHub Issues + report folders.

Reads reports/fuzz/<date>/crashes.jsonl, drops crashes already seen (state or an
existing fuzz Issue), writes a Meta-form-style folder per new crash, and opens an
Issue. Safe to run with no crashes (does nothing) and offline (writes folders only).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.common import ROOT, load_json, log, save_json  # noqa: E402
from scanner.gh import GitHub  # noqa: E402

STATE_FILE = ROOT / "state" / "fuzz_state.json"


def issue_body(c: dict) -> str:
    return f"""**Fuzzing crash** | project `{c['project']}` | fuzzer `{c['fuzzer']}` | {c['sanitizer']}

> Draft lead, NOT a confirmed bug. Verify before reporting (see checklist).

### Title
Memory-safety crash in {c['project']} ({c['fuzzer']}): {c['signature'][:80]}

### Crash signature
```
{c['signature']}
```

### Sanitizer output (tail)
```
{c['log_tail'][-3500:]}
```

### Proof of concept
The crashing input is attached in the report folder as `{c['poc']}`. Reproduce with OSS-Fuzz:
```
python infra/helper.py build_fuzzers --sanitizer {c['sanitizer']} {c['project']}
python infra/helper.py reproduce {c['project']} {c['fuzzer']} {c['poc']}
```

### Verify before submitting
- [ ] Reproduces on the project's latest `main` (this build was latest, but re-confirm).
- [ ] NOT already reported: search the OSS-Fuzz issue tracker (bugs.chromium.org / issues.oss-fuzz.com) for this crash type in `{c['project']}`. OSS-Fuzz fuzzes these continuously, so duplicates are likely.
- [ ] Confirm the crash is reachable with attacker-controlled input in a real Meta product, not only in the fuzz harness.
- [ ] Confirm `{c['project']}` is in scope on bugbounty.meta.com.
- [ ] Report via Meta (and the project's SECURITY.md), not a public GitHub issue.

<!-- fuzzfp:{c['fingerprint']} -->
"""


def main() -> int:
    if len(sys.argv) < 2:
        log("usage: fuzztriage.py <reports/fuzz/DATE dir>")
        return 2
    day = Path(sys.argv[1])
    jsonl = day / "crashes.jsonl"
    if not jsonl.exists():
        log("no crashes.jsonl; nothing to triage")
        return 0
    crashes = []
    for line in jsonl.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line:
            try:
                crashes.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    if not crashes:
        log("no crashes this run")
        return 0

    import os
    state = load_json(STATE_FILE, {})
    seen = state.setdefault("seen", {})
    own = GitHub(token=os.environ.get("GITHUB_TOKEN"))
    own_repo = os.environ.get("GITHUB_REPOSITORY")
    known = set(seen)
    if own_repo:
        own.ensure_label(own_repo, "fuzz-lead", "b60205")
        import re
        for it in own.labeled_issues(own_repo, "fuzz-lead"):
            m = re.search(r"<!--\s*fuzzfp:([0-9a-f]{16})", it.get("body") or "")
            if m:
                known.add(m.group(1))

    new = 0
    for c in crashes:
        fp = c.get("fingerprint")
        if not fp or fp in known:
            continue
        folder = day / f"crash_{c['project']}_{c['fuzzer']}_{fp[:6]}"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "ISSUE.md").write_text(issue_body(c), encoding="utf-8")
        poc = day / c.get("poc", "")
        if poc.exists():
            try:
                (folder / poc.name).write_bytes(poc.read_bytes())
            except OSError:
                pass
        if own_repo:
            res = own.create_issue(own_repo, f"[fuzz] {c['project']} {c['fuzzer']}: {c['signature'][:60]}",
                                   issue_body(c), ["fuzz-lead"])
            if res and res.get("html_url"):
                new += 1
            # only remember it once an Issue exists, so an offline dry-run can't suppress a real alert
            seen[fp] = sys.argv[1].split("/")[-1]
        known.add(fp)   # within this run, don't double-handle the same crash

    save_json(STATE_FILE, state)
    log(f"fuzz triage: {len(crashes)} crashes, {new} new issues")
    return 0


if __name__ == "__main__":
    sys.exit(main())
