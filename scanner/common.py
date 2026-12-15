"""Shared types and helpers. Standard library only (plus optional PyYAML)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def log(msg: str) -> None:
    print(f"[scan] {msg}", file=sys.stderr, flush=True)


def load_toml(name: str) -> dict:
    p = ROOT / name
    if not p.exists():
        return {}
    with p.open("rb") as f:
        return tomllib.load(f)


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (ValueError, OSError) as e:   # JSONDecodeError and UnicodeDecodeError are ValueErrors
        log(f"WARNING: {path} unreadable ({e.__class__.__name__}); starting from an empty copy")
        return default


def save_json(path: Path, data) -> None:
    """Write via a temp file and an atomic rename, so a run killed mid-write (timeout, lost
    runner) leaves the last good file instead of a cut-off one that loads as empty state."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2, sort_keys=True))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 900) -> subprocess.CompletedProcess:
    """Run a command without a shell. Never used to execute target-repo code."""
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    # Never hand our tokens to tools that don't need them.
    for k in list(env):
        if k in ("GITHUB_TOKEN", "GH_TOKEN", "SCAN_PAT", "CF_ACCOUNT_ID", "AGE_PRIVATE_KEY", "BUGBOUNTY") \
                or k.startswith(("GROQ_API_KEY", "IMPORT_KICK")) or k.endswith(("_API_KEY", "_TOKEN", "_PAT")):
            env.pop(k, None)
    try:
        return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                              timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired as e:
        log(f"timeout after {timeout}s: {' '.join(cmd[:3])} ...")
        out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return subprocess.CompletedProcess(cmd, 124, out, "timeout")
    except OSError as e:
        log(f"could not run {cmd[0]}: {e}")
        return subprocess.CompletedProcess(cmd, 127, "", str(e))


TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|testing|__tests__|spec|fixtures?|examples?|samples?|docs?|"
    r"benchmarks?|third[_-]?party|vendor|node_modules|"
    # Dec 15: Pysa's test input (integration_test/fixture_source/, documentation/deliberately_vulnerable_
    # flask_app/) opened 4 false lead Issues (#213-#216): folders of deliberately vulnerable code
    r"documentation|integration[_-]?tests?|testdata|test[_-]data|fixtures?[_-][\w-]+|"
    r"[\w-]*deliberately[_-]vulnerable[\w-]*)(/|$)|_test\.|\.test\.|test_[^/]*$",
    re.I,
)


def is_test_like(path: str) -> bool:
    return bool(TEST_PATH_RE.search(path.replace("\\", "/")))


@dataclass
class Finding:
    repo: str
    rule: str                 # e.g. "ci.fork-code-exec"
    bug_class: str            # human label, e.g. "CI/CD untrusted code execution"
    path: str
    line: int
    message: str
    snippet: str = ""
    severity: str = "medium"  # critical | high | medium | low
    source: str = "builtin"   # builtin | semgrep | gitleaks | zizmor | variant
    commit: str = ""          # commit SHA the finding was seen at
    evidence: dict = field(default_factory=dict)  # extra facts for scoring / reports
    new_code: bool = False    # file changed since last scan
    score: int = 0
    rule_score: int = 0
    score_notes: list = field(default_factory=list)
    ai: dict = field(default_factory=dict)
    dup: dict = field(default_factory=dict)
    suppressed_by: str = ""
    occurrence: int = 1       # nth finding with identical flagged text in the same file+rule

    @property
    def fingerprint(self) -> str:
        """Stable across line-number shifts: based on the flagged line's text, not its number."""
        flagged = ""
        plain = []
        for ln in self.snippet.splitlines():
            m = re.match(r"^\s*(\d+): ?(.*)$", ln)
            if m:
                plain.append(m.group(2))
                if int(m.group(1)) == self.line:
                    flagged = m.group(2)
            else:
                plain.append(ln)
        basis = flagged.strip() or " ".join(plain)
        norm = re.sub(r"\s+", " ", basis.strip())[:300]
        key = f"{self.repo}|{self.rule}|{self.path}|{norm}"
        if self.occurrence > 1:
            key += f"|#{self.occurrence}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d


def read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, UnicodeDecodeError):
        return []


def snippet_around(lines: list[str], line: int, before: int = 6, after: int = 10) -> str:
    if not lines:
        return ""
    lo = max(1, line - before)
    hi = min(len(lines), line + after)
    return "\n".join(f"{i:>5}: {lines[i - 1]}" for i in range(lo, hi + 1))
