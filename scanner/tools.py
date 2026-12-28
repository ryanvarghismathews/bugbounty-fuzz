"""Optional external scanners (used only if installed) + SARIF ingestion."""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from .common import ROOT, Finding, log, read_lines, run, snippet_around

# public semgrep registry packs (fetched over the network in CI, then cached). Free.
SEMGREP_PACKS = ["p/security-audit", "p/secrets", "p/github-actions",
                 "p/python", "p/javascript", "p/golang", "p/dockerfile",
                 # broadened coverage: web/OWASP, auth, IaC, more server languages
                 "p/owasp-top-ten", "p/jwt", "p/terraform", "p/kubernetes",
                 "p/java", "p/typescript"]

# packs whose rules only match one kind of file (Dec 26): with SEMGREP_PACKS_BY_LANG=1 a pack is
# left out when the repo has no such file, since it can't match anything there but semgrep still
# downloads and compiles all its rules (CPU and RAM) for every repo. The rest always run.
PACK_FILES = {
    "p/python": (".py", ".pyi"),
    "p/javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".html"),
    "p/typescript": (".ts", ".tsx"),
    "p/golang": (".go",),
    "p/java": (".java",),
    "p/terraform": (".tf", ".hcl", ".tfvars"),
    "p/kubernetes": (".yaml", ".yml"),
    "p/dockerfile": ("dockerfile",),          # matched against the lower-case file name too
    # Dec 28 coverage map: languages the scanned repos have that no pack covered (run apart, below)
    "p/php": (".php",),
    "p/ruby": (".rb", ".erb"),
    "p/rust": (".rs",),
    "p/kotlin": (".kt", ".kts"),
    "p/c": (".c", ".cc", ".cpp", ".h", ".hpp"),
}
# Dec 28: these run in a second semgrep call, only on repos with their files, so a pack the registry
# renames or drops can't take the main packs down with it (a failed combined run falls back to the
# local rules only)
SEMGREP_EXTRA_PACKS = ["p/php", "p/ruby", "p/rust", "p/kotlin", "p/c"]


def _extra_packs_for(clone: Path, files: list[str] | None) -> list[str]:
    """The extra packs whose files this repo has (always by language, whatever the setting)."""
    old = os.environ.get("SEMGREP_PACKS_BY_LANG")
    os.environ["SEMGREP_PACKS_BY_LANG"] = "1"
    try:
        return packs_for(clone, files, SEMGREP_EXTRA_PACKS)
    finally:
        if old is None:
            os.environ.pop("SEMGREP_PACKS_BY_LANG", None)
        else:
            os.environ["SEMGREP_PACKS_BY_LANG"] = old


def packs_for(clone: Path, files: list[str] | None, packs: list[str]) -> list[str]:
    """The packs that can match something in these files (all of them when the setting is off)."""
    if os.environ.get("SEMGREP_PACKS_BY_LANG") != "1":
        return list(packs)
    names = files if files is not None else None
    exts, lowers = set(), set()
    if names is None:
        for dirpath, dirnames, filenames in os.walk(clone):
            if ".git" in dirnames:
                dirnames.remove(".git")
            for fn in filenames:
                lowers.add(fn.lower())
                exts.add(os.path.splitext(fn)[1].lower())
    else:
        for f in names:
            fn = os.path.basename(f)
            lowers.add(fn.lower())
            exts.add(os.path.splitext(fn)[1].lower())
    keep = []
    for pk in packs:
        want = PACK_FILES.get(pk)
        if want is None:
            keep.append(pk)
        elif pk == "p/dockerfile":
            if any("dockerfile" in n or n.endswith(".dockerfile") for n in lowers):
                keep.append(pk)
        elif exts & set(want):
            keep.append(pk)
    return keep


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


# per-process health counters, saved into state["health"] by scan.py for the daily health check
HEALTH: dict = {"semgrep_runs": 0, "semgrep_combined_failed": 0, "semgrep_local_failed": 0, "semgrep_timeouts": 0,
                "rule_files_failed": []}


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def available_tools() -> dict[str, bool]:
    return {t: have(t) for t in ("semgrep", "gitleaks", "zizmor", "trufflehog", "osv-scanner")}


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

    def go(configs: list[str], td: str, tag: str) -> list[Finding] | None:
        out = Path(td) / f"s-{tag}.sarif"
        cfg_args = []
        for c in configs:
            cfg_args += ["--config", c]
        # laptop (Dec 26): SEMGREP_MAX_MEMORY_MB stops one huge file from taking all of the 2 GB
        # (semgrep skips that file and says so, instead of the whole scan being killed);
        # SEMGREP_JOBS sets how many files it works on at once (unset = semgrep's own choice)
        extra = []
        if os.environ.get("SEMGREP_MAX_MEMORY_MB"):
            extra += ["--max-memory", str(int(os.environ["SEMGREP_MAX_MEMORY_MB"]))]
        if os.environ.get("SEMGREP_JOBS"):
            extra += ["--jobs", str(int(os.environ["SEMGREP_JOBS"]))]
        p = run(["semgrep", "scan", *cfg_args, "--sarif", "--output", str(out),
                 "--metrics=off", "--disable-version-check", "--quiet", "--timeout", "20",
                 "--max-target-bytes", "1500000", *extra, *targets], timeout=700, peak="semgrep")
        if not out.exists():
            log(f"semgrep ({tag}) failed on {repo}: {p.stderr.strip()[-300:]}")
            if p.returncode == 124:
                # too big for the time limit: running the same files again (local rules, then each
                # rule file) only multiplies the wait and can push the batch past its kill
                HEALTH["semgrep_timeouts"] += 1
                return []
            return None
        return parse_sarif(out, repo, clone, "semgrep", commit)

    local = str(ROOT / "rules")
    packs = [] if os.environ.get("SEMGREP_NO_REGISTRY") == "1" else packs_for(clone, files, SEMGREP_PACKS)
    HEALTH["semgrep_runs"] += 1
    with tempfile.TemporaryDirectory() as td:
        # one invocation: local custom rules + public registry packs (stays within one timeout)
        res = go([local, *packs], td, "all")
        if res is not None:
            extra = [] if os.environ.get("SEMGREP_NO_REGISTRY") == "1" else \
                [pk for pk in _extra_packs_for(clone, files) if pk not in packs]
            if extra:
                more = go(extra, td, "extra")
                if more is None:
                    HEALTH["semgrep_extra_failed"] = HEALTH.get("semgrep_extra_failed", 0) + 1
                    log(f"semgrep extra packs {extra} failed on {repo}; main results kept")
                res += more or []
            return res
        # registry unreachable or a bad config: fall back to local rules only, file-by-file
        HEALTH["semgrep_combined_failed"] += 1
        log(f"semgrep combined run failed on {repo}; falling back to local rules")
        res = go([local], td, "local")
        if res is not None:
            return res
        HEALTH["semgrep_local_failed"] += 1
        merged: list[Finding] = []
        for rf in sorted((ROOT / "rules").glob("*.yml")):
            r1 = go([str(rf)], td, rf.stem)
            if r1 is None and rf.name not in HEALTH["rule_files_failed"]:
                HEALTH["rule_files_failed"].append(rf.name)
            merged += r1 or []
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
        run(cmd, timeout=300, peak="gitleaks")
        return parse_sarif(out, repo, clone, "gitleaks", commit) if out.exists() else []


CODEQL_LANGS = {"python": [".py"], "javascript": [".js", ".ts", ".jsx", ".tsx"], "go": [".go"], "ruby": [".rb"]}
# other files CodeQL's extractor reads for a language: a change to one of these re-runs that language
# on a rescan too (so skipping an unchanged language never changes its results)
CODEQL_ALSO = {"python": [".pyi"], "javascript": [".mjs", ".cjs", ".vue", ".html", ".htm", ".json"],
               "go": [".mod"], "ruby": [".erb", ".rake", ".gemspec", ".ru"]}


def run_codeql(repo: str, clone: Path, commit: str, changed: list[str] | None = None) -> list[Finding]:
    """Semantic taint analysis (deep SSRF/injection/traversal). Gated: heavy, runs only in the
    weekly workflow (CODEQL_ENABLED=1). build-mode=none for interpreted langs. Degrades to [] if
    codeql isn't installed. Findings carry source='codeql' and flow through consensus + scoring."""
    if os.environ.get("CODEQL_ENABLED") != "1" or not have("codeql"):
        return []
    # one walk of the tree gives every language present and its source size (Dec 26: was one full
    # walk per file type, plus another per language for the size check)
    ext_lang = {ext: lang for lang, exts in CODEQL_LANGS.items() for ext in exts}
    src_bytes: dict = {}
    for dirpath, dirnames, filenames in os.walk(clone):
        if ".git" in dirnames:
            dirnames.remove(".git")
        for fn in filenames:
            lang = ext_lang.get(os.path.splitext(fn)[1])
            if lang:
                fp = os.path.join(dirpath, fn)
                try:
                    if not os.path.islink(fp):
                        src_bytes[lang] = src_bytes.get(lang, 0) + os.path.getsize(fp)
                except OSError:
                    pass
    present = set(src_bytes)
    if not present:
        return []
    out: list[Finding] = []
    # laptop runs (Dec 23) give CodeQL a small memory budget: CODEQL_RAM_MB caps it, and repos with
    # more source than CODEQL_MAX_SOURCE_MB are skipped instead of running out of memory
    ram = int(os.environ.get("CODEQL_RAM_MB") or 4000)
    # CODEQL_THREADS (default 2): Dec 26 laptop numbers showed --ram does not lower CodeQL's peak
    # (1.4 GB at both 1300 and 1000), so the before/after test tries one thread instead
    threads = max(1, int(os.environ.get("CODEQL_THREADS") or 2))
    # CODEQL_JVM_HEAP_MB: a hard cap on CodeQL's Java heap (unset = CodeQL's own choice); the
    # laptop's CodeQL trial measures whether it lowers the peak without losing any result
    jvm = [f"-J=-Xmx{int(os.environ['CODEQL_JVM_HEAP_MB'])}m"] if os.environ.get("CODEQL_JVM_HEAP_MB") else []
    # CODEQL_JAVA_OPTS: Java settings for every CodeQL process, including the query engine that
    # CodeQL starts itself with at least 1.25 GB of heap whatever --ram says (Dec 26). The laptop
    # sets ones that hand unused heap back and use the lighter Java compiler: measured on the same
    # CodeQL version, 13-31% lower peak on Python repos at the same speed, 8% on a large JavaScript
    # repo for a few seconds more, and identical results.
    opts = os.environ.get("CODEQL_JAVA_OPTS", "").strip()
    jenv = {"JAVA_TOOL_OPTIONS": " ".join(x for x in (os.environ.get("JAVA_TOOL_OPTIONS", ""), opts) if x)} \
        if opts else None
    # CODEQL_TIMEOUT_S: per-step limit, so CodeQL fits the laptop's 20-minute batches
    t_create = t_analyze = int(os.environ.get("CODEQL_TIMEOUT_S") or 0)
    t_create, t_analyze = (t_create or 1200), (t_analyze or 1800)
    max_src = float(os.environ.get("CODEQL_MAX_SOURCE_MB") or 0)
    langs = sorted(present)[:2]        # at most 2 languages per repo to bound time
    if changed is not None:
        # a rescan: a language none of whose files changed gives the same results as last time
        watch = {e: l for l, es in CODEQL_ALSO.items() for e in es} | ext_lang
        ext_changed = {watch.get(os.path.splitext(f)[1].lower()) for f in changed}
        if any(os.path.basename(f) in ("Gemfile", "Gemfile.lock") for f in changed):
            ext_changed.add("ruby")
        skipped = [l for l in langs if l not in ext_changed]
        langs = [l for l in langs if l in ext_changed]
        if skipped:
            log(f"codeql on {repo}: {', '.join(skipped)} unchanged since the last scan; not run again")
            HEALTH["codeql_skipped_unchanged"] = HEALTH.get("codeql_skipped_unchanged", 0) + len(skipped)
    for lang in langs:
        if max_src:
            size = src_bytes.get(lang, 0)
            if size / 2**20 > max_src:
                log(f"codeql skipped ({lang}) on {repo}: {size / 2**20:.0f} MB of source > {max_src:g} MB limit")
                HEALTH["codeql_skipped_size"] = HEALTH.get("codeql_skipped_size", 0) + 1
                continue
        # CODEQL_HEAP_CAP_MB (Dec 28): a hard cap on every CodeQL Java process, set through
        # _JAVA_OPTIONS because it overrides the 1.25 GB heap CodeQL picks for its query engine.
        # Measured at 800 MB, same CodeQL version: peak 1.35-1.43 GB -> 0.96-1.03 GB on Python and
        # JavaScript repos of 2-7 MB of source, 0-7% slower, identical results. Only up to
        # CODEQL_HEAP_CAP_MAX_SRC_MB of source (default 15, the size it was measured near); larger
        # code runs uncapped. A step that fails under the cap runs once more without it.
        cap = int(os.environ.get("CODEQL_HEAP_CAP_MB") or 0)
        cap_src = float(os.environ.get("CODEQL_HEAP_CAP_MAX_SRC_MB") or 15)
        # CODEQL_HEAP_CAP_SMALL_MB (Dec 28): a lower cap when the repo has under
        # CODEQL_HEAP_CAP_SMALL_SRC_MB (default 1) of code in all CodeQL languages together.
        # Measured at 500 MB on repos of 0.2-0.7 MB: peak 697-942 -> 570-638 MB, 0-15% slower,
        # identical results; a 1.3 MB repo took 60% longer at 500, so bigger ones keep the main cap.
        small = int(os.environ.get("CODEQL_HEAP_CAP_SMALL_MB") or 0)
        small_src = float(os.environ.get("CODEQL_HEAP_CAP_SMALL_SRC_MB") or 1)
        if cap and small and sum(src_bytes.values()) / 2**20 < small_src:
            cap = min(cap, small)
        tries = [None]
        if cap and src_bytes.get(lang, 0) / 2**20 <= cap_src:
            capped = dict(jenv or {})
            capped["_JAVA_OPTIONS"] = " ".join(x for x in (os.environ.get("_JAVA_OPTIONS", ""), f"-Xmx{cap}m") if x)
            tries = [capped, None]
        for i, extra in enumerate(tries):
            env = extra if extra is not None else jenv
            res = _codeql_one(repo, clone, commit, lang, jvm, ram, threads, t_create, t_analyze, env)
            if res is not None:
                out += res
                break
            if i + 1 < len(tries):
                log(f"codeql ({lang}) on {repo} failed under the {cap} MB memory cap; trying once without it")
                HEALTH["codeql_uncapped_retry"] = HEALTH.get("codeql_uncapped_retry", 0) + 1
                from . import common as _common
                if _common.REPO_USAGE is not None:
                    _common.REPO_USAGE["cq_retry"] = _common.REPO_USAGE.get("cq_retry", 0) + 1
    return out


def _codeql_one(repo, clone, commit, lang, jvm, ram, threads, t_create, t_analyze, env) -> list[Finding] | None:
    """One database create + analyze. None when either step failed (no database or no results file)."""
    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "db"
        c = run(["codeql", "database", "create", *jvm, str(db), f"--language={lang}",
                 "--build-mode=none", f"--source-root={clone}", "--overwrite",
                 f"--ram={ram}", f"--threads={threads}"], timeout=t_create, peak="codeql-create",
                env_add=env)
        if not db.exists() or c.returncode != 0:
            log(f"codeql db create failed ({lang}) on {repo}: {c.stderr.strip()[-200:]}")
            return None
        sarif = Path(td) / f"{lang}.sarif"
        a = run(["codeql", "database", "analyze", *jvm, str(db), f"codeql/{lang}-queries",
                 "--format=sarif-latest", f"--output={sarif}", f"--threads={threads}",
                 f"--ram={ram}"], timeout=t_analyze, peak="codeql-analyze", env_add=env)
        if a.returncode != 0 or not sarif.exists():
            log(f"codeql analyze failed ({lang}) on {repo}: {a.stderr.strip()[-200:]}")
            return None
        return parse_sarif(sarif, repo, clone, "codeql", commit)


def run_osv(repo: str, clone: Path, commit: str) -> list[Finding]:
    """Dependency CVEs via OSV. Low severity (leads only) - often known/out-of-scope for bounties."""
    if not have("osv-scanner"):
        return []
    p = run(["osv-scanner", "--format", "json", "--recursive", str(clone)], timeout=300, peak="osv-scanner")
    txt = p.stdout.strip()
    if not txt.startswith("{"):
        return []
    try:
        data = json.loads(txt)
    except json.JSONDecodeError:
        return []
    out: list[Finding] = []
    seen = set()
    for res in data.get("results", []):
        src = (res.get("source") or {}).get("path", "")
        rel = src.replace(str(clone) + "/", "") or "dependencies"
        for pkg in res.get("packages", []):
            name = (pkg.get("package") or {}).get("name", "?")
            for v in pkg.get("vulnerabilities", [])[:5]:
                vid = v.get("id", "CVE")
                if vid in seen:
                    continue
                seen.add(vid)
                out.append(Finding(
                    repo=repo, rule=f"dep.osv.{vid.lower()}",
                    bug_class=f"Vulnerable dependency: {name} ({vid})", severity="low",
                    path=rel, line=1,
                    message=f"{name} has known vulnerability {vid}: {(v.get('summary') or '')[:160]}. "
                            f"Dependency CVEs are often known/out-of-scope - verify relevance before reporting.",
                    source="osv", commit=commit))
    return out


def run_trufflehog(repo: str, clone: Path, commit: str) -> list[Finding]:
    """Secret scan with live verification. A VERIFIED secret is a near-certain valid finding.
    Never stores the raw secret value - only detector name + location + verified flag."""
    if not have("trufflehog"):
        return []
    p = run(["trufflehog", "filesystem", str(clone), "--json", "--no-update",
             "--concurrency", "2"], timeout=400, peak="trufflehog")
    out: list[Finding] = []
    seen = set()
    for line in p.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        detector = d.get("DetectorName") or "secret"
        verified = bool(d.get("Verified"))
        meta = (d.get("SourceMetadata") or {}).get("Data", {}).get("Filesystem", {}) or {}
        fpath = meta.get("file", "")
        line_no = int(meta.get("line", 0) or 0) + 1
        if not fpath:
            continue
        rel = fpath.replace(str(clone) + "/", "")
        key = (rel, line_no, detector)
        if key in seen:
            continue
        seen.add(key)
        sev = "critical" if verified else "medium"
        vtxt = "VERIFIED LIVE" if verified else "unverified"
        out.append(Finding(
            repo=repo, rule=f"secret.trufflehog.{re.sub(r'[^a-z0-9]+','-',detector.lower())}",
            bug_class=f"Exposed secret: {detector} ({vtxt})", severity=sev,
            path=rel, line=line_no,
            message=(f"TruffleHog detected a {detector} secret at {rel}:{line_no} ({vtxt}). "
                     + ("The key was confirmed active against the provider - treat as a live leak."
                        if verified else "Not verified live; confirm before reporting.")),
            source="trufflehog", commit=commit))
    return out


def run_trufflehog_git(repo: str, clone: Path) -> list[Finding]:
    """Scan the FULL git history for secrets (git mode), catching secrets that were committed and
    later deleted from HEAD but remain in history and often still live. Needs a full (non-shallow)
    clone. Never stores the raw secret value - only detector + commit + location + verified flag."""
    if not have("trufflehog"):
        return []
    p = run(["trufflehog", "git", f"file://{clone}", "--json", "--no-update",
             "--concurrency", "2"], timeout=600, peak="trufflehog-history")
    out: list[Finding] = []
    seen = set()
    for line in p.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        detector = d.get("DetectorName") or "secret"
        verified = bool(d.get("Verified"))
        g = (d.get("SourceMetadata") or {}).get("Data", {}).get("Git", {}) or {}
        fpath = g.get("file", "")
        commit = (g.get("commit") or "")[:40]
        line_no = int(g.get("line", 0) or 0) + 1
        if not fpath:
            continue
        key = (fpath, detector, commit[:12])
        if key in seen:
            continue
        seen.add(key)
        # history-only secrets (not at HEAD) are still reportable if verified live; unverified
        # history hits are noisier, so keep them lower. Verified = near-certain live leak.
        sev = "critical" if verified else "low"
        vtxt = "VERIFIED LIVE" if verified else "unverified (history)"
        out.append(Finding(
            repo=repo, rule=f"secret.history.{re.sub(r'[^a-z0-9]+','-',detector.lower())}",
            bug_class=f"Secret in git history: {detector} ({vtxt})", severity=sev,
            path=fpath, line=line_no, commit=commit,
            message=(f"TruffleHog found a {detector} secret in git history at {fpath} "
                     f"(commit {commit[:12]}, {vtxt}). "
                     + ("Confirmed active against the provider - treat as a live leak and rotate."
                        if verified else "Not verified live; may be stale. Confirm before reporting.")),
            source="trufflehog",
            evidence={"history": True, "commit": commit, "verified": verified}))
    return out


def run_zizmor(repo: str, workflows_dir: Path, base: Path, commit: str) -> list[Finding]:
    if not have("zizmor") or not workflows_dir.exists():
        return []
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "z.sarif"
        p = run(["zizmor", "--offline", "--persona", "auditing", "--format", "sarif", str(workflows_dir)], timeout=300, peak="zizmor")
        if not p.stdout.strip().startswith("{"):
            return []
        out.write_text(p.stdout, encoding="utf-8")
        return parse_sarif(out, repo, base, "zizmor", commit)
