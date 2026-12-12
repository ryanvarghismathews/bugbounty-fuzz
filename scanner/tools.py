"""Optional external scanners (used only if installed) + SARIF ingestion."""
from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from .common import ROOT, Finding, log, read_lines, run, snippet_around

LEVEL_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "low"}

# zizmor audits worth a bounty report. Others (unpinned-uses, excessive-permissions...) are hygiene.
ZIZMOR_KEEP = {
    "template-injection": ("ci.expression-injection", "GitHub Actions expression injection", "high"),
    "dangerous-triggers": ("ci.untrusted-checkout", "Privileged workflow trigger misuse", "medium"),
    "cache-poisoning": ("ci.cache-poisoning", "CI cache poisoning", "high"),
    "bot-conditions": ("ci.bot-condition-bypass", "Spoofable bot condition in workflow", "high"),
    "self-hosted-runner": ("ci.self-hosted-fork-pr", "Self-hosted runner exposed to fork PRs", "medium"),
    "github-env": ("ci.github-env-injection", "GITHUB_ENV injection", "high"),
    "artipacked": ("ci.artipacked", "Credentials persisted into uploaded artifact", "medium"),
    "ref-confusion": ("ci.ref-confusion", "Action ref confusion", "medium"),
    "secrets-inherit": ("ci.secrets-inherit", "Secrets inherited by reusable workflow", "low"),
    "overprovisioned-secrets": ("ci.overprovisioned-secrets", "Over-provisioned secrets", "low"),
    "insecure-commands": ("ci.insecure-commands", "Insecure workflow commands enabled", "high"),
    "unredacted-secrets": ("ci.unredacted-secrets", "Secret derived values not redacted", "medium"),
}


_TOKENISH = __import__("re").compile(r"[A-Za-z0-9_\-+/=]{20,}")


def mask_secrets(text: str) -> str:
    return _TOKENISH.sub(lambda m: m.group(0)[:4] + "*" * (len(m.group(0)) - 8) + m.group(0)[-4:], text)


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def available_tools() -> dict[str, bool]:
    return {t: have(t) for t in ("semgrep", "gitleaks", "zizmor")}


def parse_sarif(path: Path, repo: str, base: Path, tool: str, commit: str) -> list[Finding]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    out: list[Finding] = []
    for runobj in data.get("runs", []):
        for r in runobj.get("results", []):
            rid = str(r.get("ruleId", "unknown"))
            short = rid.split("/")[-1].split(".")[-1]
            locs = r.get("locations") or [{}]
            pl = locs[0].get("physicalLocation", {})
            uri = pl.get("artifactLocation", {}).get("uri", "")
            uri = uri.replace("file://", "")
            try:
                rel = str(Path(uri).resolve().relative_to(base.resolve())) if Path(uri).is_absolute() else uri
            except ValueError:
                rel = uri
            rel = rel.replace("\\", "/")
            if "/.github/" in rel:  # paths relative to a temp dir -> repo-relative
                rel = ".github/" + rel.split("/.github/", 1)[1]
            line = int(pl.get("region", {}).get("startLine", 1) or 1)
            msg = (r.get("message") or {}).get("text", "")
            sev = LEVEL_SEV.get(str(r.get("level", "warning")), "medium")
            rule, cls = f"{tool}.{rid}", rid
            if tool == "zizmor":
                if short not in ZIZMOR_KEEP:
                    continue
                rule, cls, sev = ZIZMOR_KEEP[short]
            elif tool == "gitleaks":
                rule, cls, sev = f"secret.gitleaks-{short}", "Secret committed to public repository", "high"
            elif tool == "semgrep":
                rule = f"semgrep.{short}"
                cls = short.replace("-", " ")
            lines = read_lines(base / rel)
            snip = snippet_around(lines, line) if lines else msg[:400]
            if tool == "gitleaks":  # never copy a live-looking secret into reports/Issues
                snip = mask_secrets(snip)
            out.append(Finding(repo=repo, rule=rule, bug_class=cls, path=rel, line=line, message=msg,
                               snippet=snip,
                               severity=sev, source=tool, commit=commit,
                               evidence={"tool_rule": rid, "chain_parts": 2}))
    return out


def run_semgrep(repo: str, clone: Path, commit: str, files: list[str] | None) -> list[Finding]:
    if not have("semgrep"):
        return []
    if files is not None and not files:
        return []
    targets = ([str(clone / f) for f in files] if files else [str(clone)])[:2000]

    def go(config: Path, td: str) -> list[Finding] | None:
        out = Path(td) / f"s-{config.stem}.sarif"
        p = run(["semgrep", "scan", "--config", str(config), "--sarif", "--output", str(out),
                 "--metrics=off", "--disable-version-check", "--quiet", "--timeout", "20", *targets],
                timeout=1500)
        if not out.exists():
            log(f"semgrep ({config.name}) failed on {repo}: {p.stderr.strip()[-300:]}")
            return None
        return parse_sarif(out, repo, clone, "semgrep", commit)

    with tempfile.TemporaryDirectory() as td:
        res = go(ROOT / "rules", td)
        if res is not None:
            return res
        # one bad rule file should not disable the others
        merged: list[Finding] = []
        for rf in sorted((ROOT / "rules").glob("*.yml")):
            merged += go(rf, td) or []
        return merged


def run_gitleaks(repo: str, clone: Path, commit: str, old: str | None) -> list[Finding]:
    if not have("gitleaks"):
        return []
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "g.sarif"
        cmd = ["gitleaks", "detect", "--source", str(clone), "--report-format", "sarif",
               "--report-path", str(out), "--redact", "--no-banner", "--exit-code", "0"]
        if old:
            cmd += ["--log-opts", f"{old}..{commit}"]
        else:
            cmd += ["--no-git"]  # first run: current tree only, history is mostly already public/known
        run(cmd, timeout=1200)
        return parse_sarif(out, repo, clone, "gitleaks", commit) if out.exists() else []


def run_zizmor(repo: str, workflows_dir: Path, base: Path, commit: str) -> list[Finding]:
    if not have("zizmor") or not workflows_dir.exists():
        return []
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "z.sarif"
        p = run(["zizmor", "--offline", "--format", "sarif", str(workflows_dir)], timeout=600)
        if not p.stdout.strip().startswith("{"):
            return []
        out.write_text(p.stdout, encoding="utf-8")
        return parse_sarif(out, repo, base, "zizmor", commit)
