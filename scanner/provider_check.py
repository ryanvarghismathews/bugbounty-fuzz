#!/usr/bin/env python3
"""Ping each deep-read provider once and print its live status (safe: no findings, just HTTP codes).

HTTP 429 = out of tokens/rate limited. 401/403 = bad key. 404 = wrong model/endpoint. OK = working.
Run in CI where the provider keys are set as env vars.
"""
from __future__ import annotations

import json
import os
import sys
import tomllib
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.deepread import UA, _subst_env  # noqa: E402


def judge_selftest() -> int:
    """Run the AI skeptic judge once on a SYNTHETIC finding (no real repo, no real finding), at the
    same size and settings the scan uses, and print how the provider answered. Safe for public logs."""
    import time
    from scanner.deepread import DeepReader, SYSTEM_JUDGE
    from scanner.common import Finding
    cfg = tomllib.load(open("config.toml", "rb")).get("deepread", {})
    dr = DeepReader(dict(cfg))
    print(f"judge selftest: enabled={dr.enabled} active={[p.name for p in dr.active]} max_bytes={dr.max_bytes}")
    if not dr.enabled:
        return 0
    # synthetic workflow-like file padded to the scan's max size, with one obviously benign 'finding'
    lines = ["name: demo", "on: push", "jobs:", "  build:", "    runs-on: ubuntu-latest", "    steps:",
             '      - run: git push "https://x-access-token:${{ secrets.GITHUB_TOKEN }}@github.com/demo/demo.git"']
    i = 0
    while len("\n".join(lines)) < dr.max_bytes:
        lines.append(f"      - run: echo step {i} && python tools/build_{i}.py --out dist/{i}")
        i += 1
    code = "\n".join(lines)[: dr.max_bytes]
    f = Finding(repo="demo/demo", rule="ci.token-in-git-url", bug_class="CI token in git URL",
                path=".github/workflows/demo.yml", line=7, commit="0" * 40, severity="high",
                source="semgrep", message="token embedded in git push URL", snippet=lines[6])
    prov = dr._current()
    user = (f"Finding: {f.bug_class}\nRule: {f.rule}\nRepo: {f.repo}\nLocation: {f.path}:{f.line}\n"
            f"Tool: {f.source}\nSeverity: {f.severity}\nTool message: {f.message}\n\n"
            f"Code (full relevant file/section):\n{code}")
    body = {"model": prov.model, "temperature": 0.1, "max_tokens": 1200,
            "messages": [{"role": "system", "content": SYSTEM_JUDGE}, {"role": "user", "content": user}]}
    req = urllib.request.Request(prov.endpoint, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {prov.token}", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.loads(r.read())
        ch = data["choices"][0]
        content = ch["message"].get("content") or ""
        print(f"raw {prov.name}: HTTP 200 finish_reason={ch.get('finish_reason')} usage={data.get('usage')} "
              f"content_chars={len(content)} reasoning_chars={len(ch['message'].get('reasoning') or '')}")
        print(f"raw content head: {content[:300]!r}")
    except urllib.error.HTTPError as e:
        print(f"raw {prov.name}: HTTP {e.code} :: {e.read()[:300].decode('utf-8', 'replace')}")
    except Exception as e:  # noqa: BLE001
        print(f"raw {prov.name}: ERROR {e}")
    time.sleep(65)   # let the per-minute token window reset before the real code path runs
    v = dr.judge(f, code)
    print(f"DeepReader.judge -> {v}")
    print(f"providers after: {dr.status()}")
    return 0


def main() -> int:
    if "--judge" in sys.argv:
        return judge_selftest()
    cfg = tomllib.load(open("config.toml", "rb")).get("deepread", {})
    for spec in cfg.get("providers", []):
        name = spec["name"]
        key = os.environ.get(spec["key_env"], "")
        if not key:
            print(f"{name}: NO KEY SET ({spec['key_env']})")
            continue
        ep = _subst_env(spec["endpoint"])
        if "${" in ep:
            print(f"{name}: endpoint unresolved (missing account id env)")
            continue
        body = {"model": spec["model"], "max_tokens": 5,
                "messages": [{"role": "user", "content": "ping, reply with ok"}]}
        req = urllib.request.Request(
            ep, data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                print(f"{name}: OK (HTTP {r.status}, model={spec['model']})")
        except urllib.error.HTTPError as e:
            msg = e.read()[:180].decode("utf-8", "replace").replace("\n", " ")
            print(f"{name}: HTTP {e.code} :: {msg}")
        except Exception as e:  # noqa: BLE001
            print(f"{name}: ERROR {e}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
