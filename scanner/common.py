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


# Peak memory (MB) and CPU use of the heavy tools in this run, so RAM and CPU limits are set from
# real numbers (Dec 26). run(..., peak="semgrep") fills it; scan.py logs a batch summary at the end.
# PEAKS[tool] = {"mb": largest peak RAM, "cpu_s": total CPU seconds, "wall_s": total seconds,
#                "cores": highest average cores in one call, "calls": n}
PEAKS: dict = {}
# Dec 28: the same numbers for one repo at a time (repo_usage_start / repo_usage_end), so the
# laptop's saved state shows what each repo cost: peak RAM and which tool, CPU, download time
REPO_USAGE: dict | None = None


def repo_usage_start() -> None:
    global REPO_USAGE
    REPO_USAGE = {"mb": 0, "tool": "", "cpu_s": 0.0, "dl_s": 0.0}


def repo_usage_end() -> dict:
    global REPO_USAGE
    out = REPO_USAGE or {"mb": 0, "tool": "", "cpu_s": 0.0, "dl_s": 0.0}
    REPO_USAGE = None
    out["cpu_s"], out["dl_s"] = round(out["cpu_s"], 1), round(out["dl_s"], 1)
    return out


def note_usage(label: str, mb: int, cpu_s: float, wall_s: float) -> None:
    rec = PEAKS.setdefault(label, {"mb": 0, "cpu_s": 0.0, "wall_s": 0.0, "cores": 0.0, "calls": 0})
    cores = cpu_s / wall_s if wall_s > 0 else 0.0
    rec["mb"] = max(rec["mb"], mb)
    rec["cpu_s"] += cpu_s
    rec["wall_s"] += wall_s
    rec["cores"] = max(rec["cores"], round(cores, 2))
    rec["calls"] += 1
    if REPO_USAGE is not None:
        if mb > REPO_USAGE["mb"]:
            REPO_USAGE["mb"], REPO_USAGE["tool"] = mb, label
        REPO_USAGE["cpu_s"] += cpu_s
        if label.startswith("git-"):
            REPO_USAGE["dl_s"] += wall_s
    log(f"[usage] {label}: peak {mb} MB RAM, {cpu_s:.1f} s CPU in {wall_s:.1f} s ({cores:.2f} cores)")


def usage_summary() -> str:
    """One line per tool, highest RAM first, for the end of a batch."""
    rows = sorted(PEAKS.items(), key=lambda kv: -kv[1]["mb"])
    return "; ".join(f"{k} {v['mb']} MB, {v['cpu_s']:.0f} s CPU over {v['wall_s']:.0f} s, "
                     f"up to {v['cores']:.2f} cores, {v['calls']} calls" for k, v in rows)


def _run_measured(cmd, cwd, env, timeout, label):
    """Like subprocess.run, but reaps the child with os.wait4 to read its peak memory (ru_maxrss
    covers the child and the helpers it waited for, e.g. semgrep-core or CodeQL's Java)."""
    import threading
    import time as _t
    p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    bufs = {"out": [], "err": []}

    def pump(stream, key):
        for chunk in iter(lambda: stream.read(65536), b""):
            bufs[key].append(chunk)
        stream.close()

    ts = [threading.Thread(target=pump, args=(p.stdout, "out"), daemon=True),
          threading.Thread(target=pump, args=(p.stderr, "err"), daemon=True)]
    for t in ts:
        t.start()
    start = _t.monotonic()
    deadline = start + timeout
    timed_out, status, ru = False, 0, None
    delay = 0.01
    while True:
        pid, status, ru = os.wait4(p.pid, os.WNOHANG)
        if pid:
            break
        if _t.monotonic() > deadline:
            timed_out = True
            p.kill()
            _, status, ru = os.wait4(p.pid, 0)
            break
        _t.sleep(delay)
        delay = min(delay * 2, 0.2)     # quick commands return fast, long ones cost ~5 checks a second
    p.returncode = os.waitstatus_to_exitcode(status)   # reaped here; stops Popen waiting again
    for t in ts:
        t.join(5)
    out = b"".join(bufs["out"]).decode("utf-8", "replace")
    err = b"".join(bufs["err"]).decode("utf-8", "replace")
    if ru is not None:
        # Linux reports ru_maxrss in KB; CPU is user + system time of the child and its helpers
        note_usage(label, int(ru.ru_maxrss / 1024), ru.ru_utime + ru.ru_stime, _t.monotonic() - start)
    if timed_out:
        log(f"timeout after {timeout}s: {' '.join(cmd[:3])} ...")
        return subprocess.CompletedProcess(cmd, 124, out, "timeout")
    return subprocess.CompletedProcess(cmd, p.returncode, out, err)


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 900,
        peak: str | None = None, env_add: dict | None = None) -> subprocess.CompletedProcess:
    """Run a command without a shell. Never used to execute target-repo code.
    peak: a short tool name; its peak memory is logged and kept in PEAKS.
    env_add: extra environment for this command only."""
    env = dict(os.environ)
    env.update(env_add or {})
    env["GIT_TERMINAL_PROMPT"] = "0"
    # Never hand our tokens to tools that don't need them.
    for k in list(env):
        if k in ("GITHUB_TOKEN", "GH_TOKEN", "SCAN_PAT", "CF_ACCOUNT_ID", "AGE_PRIVATE_KEY", "BUGBOUNTY") \
                or k.startswith(("GROQ_API_KEY", "IMPORT_KICK")) or k.endswith(("_API_KEY", "_TOKEN", "_PAT")):
            env.pop(k, None)
    try:
        if peak and hasattr(os, "wait4"):
            return _run_measured(cmd, cwd, env, timeout, peak)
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
