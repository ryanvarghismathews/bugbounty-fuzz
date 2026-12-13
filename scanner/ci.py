"""GitHub Actions workflow analyzer.

Looks for complete exploit chains, not single patterns:
  privileged trigger  +  attacker-controlled code/data  +  execution  +  something worth stealing
"""
from __future__ import annotations

import re

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

from .common import Finding

PRIVILEGED_TRIGGERS = {"pull_request_target", "workflow_run", "issue_comment", "issues",
                       "discussion", "discussion_comment", "pull_request_review_comment"}
# Triggers where an outsider controls event text (title/body/branch name...)
OUTSIDER_TEXT_TRIGGERS = PRIVILEGED_TRIGGERS | {"pull_request", "pull_request_review"}

UNTRUSTED_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(sha|ref|repo)|github\.event\.workflow_run\.head_"
    r"(sha|branch|repository)|github\.head_ref|refs/pull/|github\.event\.issue\.pull_request|"
    r"head_repository\.full_name|pull_request\.head\.repo\.full_name", re.I)

INJECTABLE_CTX_RE = re.compile(
    r"\$\{\{\s*(github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.ref|head\.label)|"
    r"comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|"
    r"head_commit\.(message|author\.(name|email))|commits\[?.*?\]?\.?(message|author)|"
    r"workflow_run\.(head_branch|head_commit\.message|display_title)|pages\[?.*?page_name)|"
    r"github\.head_ref)[^}]*\}\}", re.I)

CLONE_RE = re.compile(r"\b(git\s+(clone|fetch|checkout|pull)|gh\s+pr\s+checkout)\b", re.I)
EXEC_RE = re.compile(
    r"(^|[\s;&|(])(npm\s+(install|ci|run|test|exec)|npx\s|yarn(\s|$)|pnpm\s|pip3?\s+install|"
    r"uv\s+(sync|run|pip|build)|poetry\s+(install|run)|make(\s|$)|cmake\s|cargo\s|"
    r"go\s+(build|run|test|generate)|python3?\s+[-\w./]|\./[\w./-]+|bash\s+[\w./-]+\.sh|"
    r"sh\s+[\w./-]+\.sh|mvn\s|gradle\s|\./gradlew|pre-commit\s|tox(\s|$)|nox(\s|$)|pytest(\s|$)|"
    r"docker\s+(build|compose)|bundle\s+(install|exec)|rake\s|composer\s+install|setup\.py)",
    re.I | re.M)
TOKEN_URL_RE = re.compile(
    r"https://[^\s\"'@/]*:?\$?\{?\{?\s*[^\s\"'@]*(TOKEN|PAT|SECRET|secrets\.)[^\s\"'@]*\}?\}?@", re.I)
GUARD_RE = re.compile(
    r"head\.repo\.full_name\s*==\s*github\.repository|head_repository\.full_name\s*==\s*"
    r"github\.repository|author_association|github\.actor\s*==\s*['\"](?![^'\"]*\[bot\])|"
    r"contains\(\s*github\.event\.pull_request\.labels|github\.event\.label\.name|"
    r"head\.repo\.fork\s*==\s*false|github\.repository_owner\s*==", re.I)
PERM_CHECK_RE = re.compile(
    r"getCollaboratorPermissionLevel|collaborators/[^\s]*/permission|slash-command-dispatch|"
    r"xt0rted/slash-command-action|check-user-permission|check-actor-permission|"
    r"repository-permission|has[-_]permission|permission\s*[!=]=", re.I)
STEP_OUTPUT_REF_RE = re.compile(r"(steps|needs)\.[\w-]+\.outputs\.[\w.-]*(sha|ref|head|branch|pr)", re.I)
USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(/[^@\s'\"]*)?@([^\s'\"#]+)", re.M)
WRITE_PERMS = {"contents", "pull-requests", "packages", "actions", "id-token", "deployments",
               "issues", "statuses", "checks", "security-events", "pages"}


def _triggers(doc: dict) -> set[str]:
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def _perm_summary(perms) -> tuple[str, list[str]]:
    """returns (kind, write_scopes). kind: 'write-all' | 'read' | 'scoped' | 'unset'"""
    if perms is None:
        return "unset", []
    if isinstance(perms, str):
        return ("write-all", ["*"]) if "write" in perms else ("read", [])
    if isinstance(perms, dict):
        w = [k for k, v in perms.items() if str(v) == "write" and k in WRITE_PERMS]
        return ("scoped", w) if w else ("read", [])
    return "unset", []


_CURSOR = {"line": 1}   # search start for the job being analyzed (set per job)


def _line_of(text: str, needle: str) -> int:
    """First line at/after the current job's start containing needle's first line."""
    if not needle:
        return _CURSOR["line"]
    first = needle.strip().splitlines()[0].strip() if needle.strip() else ""
    if not first:
        return _CURSOR["line"]
    lines = text.splitlines()
    start = _CURSOR["line"]
    for i in list(range(start, len(lines) + 1)) + list(range(1, start)):
        if first[:80] in lines[i - 1]:
            return i
    return start


def _line_of_match(text: str, block: str, rx: re.Pattern) -> int:
    """Line in `text` of the first line of `block` that matches rx (falls back to block's first line)."""
    for ln in block.splitlines():
        if rx.search(ln) and ln.strip():
            return _line_of(text, ln)
    return _line_of(text, block)


def _snip(text: str, line: int, before: int = 4, after: int = 12) -> str:
    lines = text.splitlines()
    lo, hi = max(1, line - before), min(len(lines), line + after)
    return "\n".join(f"{i:>5}: {lines[i - 1]}" for i in range(lo, hi + 1))


def _env_untrusted(*envs) -> dict[str, str]:
    out = {}
    for env in envs:
        if isinstance(env, dict):
            for k, v in env.items():
                if isinstance(v, str) and (UNTRUSTED_REF_RE.search(v) or INJECTABLE_CTX_RE.search(v)):
                    out[str(k)] = v
    return out


def analyze_workflow(repo: str, path: str, text: str, commit: str = "") -> list[Finding]:
    findings: list[Finding] = []
    if yaml is None:
        return findings
    try:
        doc = yaml.safe_load(text)
    except Exception:
        return findings
    if not isinstance(doc, dict):
        return findings

    triggers = _triggers(doc)
    privileged = triggers & PRIVILEGED_TRIGGERS
    outsider_text = triggers & OUTSIDER_TEXT_TRIGGERS
    top_perm = _perm_summary(doc.get("permissions"))
    jobs = doc.get("jobs") or {}
    wf_env = doc.get("env") or {}

    text_lines = text.splitlines()
    for job_id, job in (jobs.items() if isinstance(jobs, dict) else []):
        if not isinstance(job, dict):
            continue
        jm = re.compile(rf"^\s+['\"]?{re.escape(str(job_id))}['\"]?\s*:")
        _CURSOR["line"] = next((i for i, l in enumerate(text_lines, 1) if jm.match(l)), 1)
        steps = job.get("steps") or []
        if not isinstance(steps, list):
            continue
        perm = _perm_summary(job["permissions"]) if "permissions" in job else top_perm
        job_text = yaml.safe_dump(job, sort_keys=False) if yaml else ""
        secrets_used = sorted(set(re.findall(r"secrets\.([A-Za-z0-9_]+)", job_text)) - {"GITHUB_TOKEN"})
        runs_on = str(job.get("runs-on", ""))
        self_hosted = "self-hosted" in runs_on
        job_guard = bool(GUARD_RE.search(str(job.get("if", ""))))
        # A deployment environment chosen per fork/external PR usually means required
        # reviewers approve the run first (manual gate) -> treat as guarded.
        env_field = job.get("environment")
        env_text = str(env_field.get("name", "") if isinstance(env_field, dict) else env_field or "")
        if env_text and re.search(r"head_repository|head\.repo|external|fork|approv", env_text, re.I):
            job_guard = True
        env_untrusted = _env_untrusted(wf_env, job.get("env"))

        loot = []
        if secrets_used:
            loot.append(f"secrets: {', '.join(secrets_used)}")
        if perm[0] == "write-all":
            loot.append("permissions: write-all")
        elif perm[1]:
            loot.append("write permissions: " + ", ".join(perm[1]))
        elif perm[0] == "unset":
            loot.append("permissions unset (repo default may be write)")
        if self_hosted:
            loot.append("self-hosted runner")

        untrusted_checkout_at = None   # (index, line, desc)
        exec_after = None
        token_url = None

        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", ""))
            run = step.get("run") if isinstance(step.get("run"), str) else ""
            with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
            step_guard = bool(GUARD_RE.search(str(step.get("if", ""))))
            step_env_untrusted = dict(env_untrusted, **_env_untrusted(step.get("env")))

            if untrusted_checkout_at is None and (PERM_CHECK_RE.search(uses) or PERM_CHECK_RE.search(run or "")
                                                  or PERM_CHECK_RE.search(str(with_.get("script", "")))):
                job_guard = True

            # --- token embedded in a git URL
            if run and TOKEN_URL_RE.search(run):
                token_url = (idx, _line_of_match(text, run, TOKEN_URL_RE), run)

            # --- untrusted checkout
            if untrusted_checkout_at is None:
                desc = None
                if uses.startswith("actions/checkout"):
                    vals = " ".join(str(with_.get(k, "")) for k in ("ref", "repository"))
                    if UNTRUSTED_REF_RE.search(vals):
                        desc = f"actions/checkout with {vals.strip()}"
                    elif privileged and STEP_OUTPUT_REF_RE.search(vals):
                        desc = f"actions/checkout of a PR ref resolved at runtime ({vals.strip()})"
                elif run and CLONE_RE.search(run):
                    refs_env = any(f"${k}" in run or f"${{{k}}}" in run for k in step_env_untrusted)
                    if UNTRUSTED_REF_RE.search(run) or refs_env or "gh pr checkout" in run:
                        desc = "shell git clone/fetch of PR/fork code"
                if desc and not (step_guard or job_guard):
                    if run:
                        ln_no = _line_of_match(text, run, CLONE_RE)
                    else:
                        ln_no = _line_of(text, str(with_.get("ref") or with_.get("repository") or uses))
                    untrusted_checkout_at = (idx, ln_no, desc)
                    # same-step execution after the clone line
                    if run:
                        after = run[CLONE_RE.search(run).end():] if CLONE_RE.search(run) else ""
                        if EXEC_RE.search(after):
                            exec_after = (idx, untrusted_checkout_at[1], "same step: " +
                                          EXEC_RE.search(after).group(0).strip())
                    continue

            # --- execution after untrusted checkout
            if untrusted_checkout_at is not None and exec_after is None:
                if uses.startswith("./"):
                    exec_after = (idx, _line_of(text, uses), f"local action {uses}")
                elif run and EXEC_RE.search(run):
                    m = EXEC_RE.search(run)
                    exec_after = (idx, _line_of_match(text, run, EXEC_RE), m.group(0).strip())

            # --- expression injection
            for field_text, where in ((run, "run"), (str(with_.get("script", "")), "github-script")):
                if not field_text or not outsider_text:
                    continue
                m = INJECTABLE_CTX_RE.search(field_text)
                if m and not (step_guard or job_guard):
                    priv = bool(privileged)
                    sev = "critical" if priv and (secrets_used or perm[1] or perm[0] in ("write-all", "unset")) \
                        else "high" if priv else "low"
                    ln = _line_of(text, m.group(0))
                    findings.append(Finding(
                        repo=repo, rule="ci.expression-injection", bug_class="GitHub Actions expression injection",
                        path=path, line=ln, commit=commit, severity=sev,
                        message=(f"Job `{job_id}` interpolates attacker-controlled `{m.group(0)}` directly "
                                 f"into a {where} script on trigger(s) {sorted(triggers)}. An outsider can "
                                 f"inject shell/JS by choosing that text."),
                        snippet=_snip(text, ln),
                        evidence={"triggers": sorted(triggers), "job": job_id, "loot": loot,
                                  "privileged": priv, "context": m.group(0), "chain_parts": 2 + priv + bool(loot)}))

        guard_note = "job/step guard present" if job_guard else ""

        if untrusted_checkout_at and privileged:
            parts = 2 + bool(exec_after) + bool(loot and not (len(loot) == 1 and "unset" in loot[0]))
            comment = "issue_comment" in privileged
            rule_x = "ci.comment-command" if comment else "ci.pwn-request"
            cls_x = ("Comment-triggered workflow runs PR code without a permission check" if comment
                     else "CI/CD untrusted code execution (pwn request)")
            if exec_after and loot:
                sev, rule, cls = "critical", rule_x, cls_x
            elif exec_after:
                sev, rule, cls = "high", rule_x, cls_x
            else:
                sev, rule, cls = "medium", "ci.untrusted-checkout", "Privileged workflow checks out fork code"
            ln = untrusted_checkout_at[1]
            msg = (f"Job `{job_id}` runs on privileged trigger(s) {sorted(privileged)} and checks out "
                   f"attacker-controlled code ({untrusted_checkout_at[2]}).")
            if exec_after:
                msg += f" It then executes it ({exec_after[2]}, line {exec_after[1]})."
            if loot:
                msg += f" Reachable from that code: {'; '.join(loot)}."
            findings.append(Finding(
                repo=repo, rule=rule, bug_class=cls, path=path, line=ln, commit=commit, severity=sev,
                message=msg, snippet=_snip(text, ln, after=max(12, (exec_after[1] - ln + 4) if exec_after else 12)),
                evidence={"triggers": sorted(triggers), "job": job_id, "loot": loot,
                          "checkout": untrusted_checkout_at[2], "exec": exec_after[2] if exec_after else "",
                          "chain_parts": parts, "guard": guard_note}))

        if token_url:
            # Exploitability hinges on whether attacker-controlled code EXECUTES while the token is
            # in scope - not merely that a token appears in a git URL. A token-in-URL with no
            # execution path (e.g. clone a fork then only `cp`/`git commit`, no build/script) is NOT
            # reachable by an outsider -> watch-list lead only, never an Issue.
            if untrusted_checkout_at and exec_after and privileged:
                sev = "critical"      # attacker fork code runs with the token available
            elif exec_after and privileged:
                sev = "high"          # code executes in a privileged job with the token exposed
            else:
                sev = "low"           # token in URL but no execution path -> not exploitable
            ln = token_url[1]
            findings.append(Finding(
                repo=repo, rule="ci.token-in-git-url", bug_class="CI token persisted in git remote URL",
                path=path, line=ln, commit=commit, severity=sev,
                message=(f"Job `{job_id}` embeds a token in a git URL. git stores it in .git/config, where "
                         f"later steps can read it."
                         + (" Fork/untrusted code is executed later in the same job - the token can be stolen."
                            if exec_after else
                            " No attacker-controlled code executes afterward here, so it is likely not"
                            " outsider-exploitable; confirm before reporting.")),
                snippet=_snip(text, ln),
                evidence={"triggers": sorted(triggers), "job": job_id, "loot": loot,
                          "outsider_exec": bool(exec_after and privileged),
                          "chain_parts": 2 + bool(exec_after) + bool(privileged)}))

        if self_hosted and "pull_request" in triggers and not job_guard:
            ln = _line_of(text, runs_on)
            findings.append(Finding(
                repo=repo, rule="ci.self-hosted-fork-pr", bug_class="Self-hosted runner exposed to fork PRs",
                path=path, line=ln, commit=commit, severity="high",
                message=(f"Job `{job_id}` runs fork pull_request code on a self-hosted runner ({runs_on}). "
                         f"If fork PR approval is not enforced, an outsider gets code execution on "
                         f"persistent internal infrastructure."),
                snippet=_snip(text, ln),
                evidence={"triggers": sorted(triggers), "job": job_id, "loot": loot, "chain_parts": 2}))

    return findings


def extract_uses(text: str) -> list[tuple[str, str, str, int]]:
    """(owner, repo, ref, line) for every remote action / reusable workflow reference."""
    out = []
    for m in USES_RE.finditer(text):
        owner, repo, ref = m.group(1), m.group(2), m.group(4)
        if owner in (".", "docker:") or owner.startswith("."):
            continue
        line = text.count("\n", 0, m.start()) + 1
        out.append((owner, repo, ref, line))
    return out


def repojacking_findings(repo: str, path: str, text: str, missing_owners: set[str], commit: str = "") -> list[Finding]:
    out = []
    for owner, arepo, ref, line in extract_uses(text):
        if owner.lower() not in missing_owners:
            continue
        pinned = bool(re.fullmatch(r"[0-9a-f]{40}", ref))
        out.append(Finding(
            repo=repo, rule="ci.repojacking", bug_class="GitHub Action repo-jacking (owner account no longer exists)",
            path=path, line=line, commit=commit, severity="medium" if pinned else "high",
            message=(f"Workflow uses `{owner}/{arepo}@{ref}`, but the GitHub account `{owner}` does not exist. "
                     f"Anyone can register `{owner}`, create `{arepo}`, and have their code run in this workflow"
                     + (" (pinned to a commit SHA, which limits this)." if pinned else ".")),
            snippet=_snip(text, line),
            evidence={"action": f"{owner}/{arepo}@{ref}", "missing_owner": owner, "sha_pinned": pinned,
                      "chain_parts": 2 if pinned else 3}))
    return out
