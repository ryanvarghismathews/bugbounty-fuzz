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


def main() -> int:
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
