"""Synthetic, public-safe fixtures for the unit tests (no real finding data)."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.common import Finding  # noqa: E402


def numbered(text: str, line: int, before: int = 3, after: int = 4) -> str:
    lines = text.splitlines()
    lo, hi = max(1, line - before), min(len(lines), line + after)
    return "\n".join(f"{i:>5}: {lines[i - 1]}" for i in range(lo, hi + 1))


def line_of(text: str, needle: str) -> int:
    for i, l in enumerate(text.splitlines(), 1):
        if needle in l:
            return i
    raise AssertionError(f"{needle!r} not in fixture")


def F(rule="ci.pwn-request", repo="example-org/demo", path=".github/workflows/ci.yml", line=1,
      message="", snippet="", source="builtin", evidence=None, score=80, bug_class="", severity="high",
      commit="") -> Finding:
    f = Finding(repo=repo, rule=rule, bug_class=bug_class or rule, path=path, line=line,
                message=message, snippet=snippet, severity=severity, source=source,
                evidence=dict(evidence or {}), commit=commit)
    f.score = score
    f.rule_score = score
    return f


def wf_finding(text: str, needle: str, rule: str, evidence=None, path=".github/workflows/ci.yml", **kw) -> Finding:
    ln = line_of(text, needle)
    return F(rule=rule, path=path, line=ln, snippet=numbered(text, ln), evidence=evidence, **kw)


# ---------------- workflow fixtures
PWN_REQUEST = """name: ci
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install && npm test
        env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
"""

PWN_GUARDED = """name: ci
on: pull_request_target
jobs:
  build:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install && npm test
"""

PWN_ENV_GATED = """name: ci
on: pull_request_target
jobs:
  build:
    environment: external-pr-approval
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: make test
"""

PUSH_ONLY = """name: release
on:
  push:
    branches: [main]
  workflow_dispatch:
jobs:
  rel:
    runs-on: ubuntu-latest
    steps:
      - run: git clone https://x-access-token:${{ secrets.GH_PAT }}@github.com/o/r.git
"""

# like the llama-stack / llama-api FPs: workflow_run, inline push, no attacker code in the job
TOKEN_INLINE_WR = """name: Commit constraint updates
on:
  workflow_run:
    workflows: ["Update constraints"]
    types: [completed]
jobs:
  commit:
    runs-on: ubuntu-latest
    steps:
      - name: push
        env:
          GH_TOKEN: ${{ secrets.RELEASE_PAT }}
        run: |
          git push "https://x-access-token:${GH_TOKEN}@github.com/${HEAD_REPO}.git" HEAD:${HEAD_REF}
"""
UPSTREAM_PR = """name: Update constraints
on: pull_request
jobs:
  u:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""
UPSTREAM_SCHEDULE = """name: Update constraints
on:
  schedule:
    - cron: "0 0 * * *"
jobs:
  u:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""

TOKEN_PERSISTED_PRT = """name: bot
on: pull_request_target
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: git remote set-url origin https://x-access-token:${{ secrets.BOT_PAT }}@github.com/o/r.git
      - run: ./scripts/build.sh
"""

EXPR_PRIV = """name: comment
on: issue_comment
jobs:
  c:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.comment.body }}"
        env:
          TOKEN: ${{ secrets.DEPLOY_TOKEN }}
"""

EXPR_UNPRIV = """name: pr
on: pull_request
jobs:
  c:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
"""

NOT_YAML = "name: [unclosed\non: : :\n  - {\n"
