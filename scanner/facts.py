"""Hard facts before the AI judge.

Plain code answers the yes/no questions a triager would ask first, so the judge weighs facts
instead of guessing, and clear false positives are dropped with NO AI call:

  CI classes   - can a fork/outsider trigger the workflow? is the job guarded? does attacker code
                 run? is the token stored in .git/config or only passed inline to one git command?
  dep confusion- is the name stdlib / not a package? is it registered on the registry NOW?
                 is it defined inside the repo (monorepo)? does the repo's CI install that manifest?
  secrets      - live-verified? test/example/fixture path? placeholder-looking value?
  deserial.    - weights_only=True? is the data from the network or from a local file path?

Everything here is READ-ONLY: it parses text already downloaded and, for dep confusion, does a
GET on the public registry (pypi.org / registry.npmjs.org). It never registers anything and never
touches Meta systems.
"""
from __future__ import annotations

import re
from pathlib import Path
import sys

from .common import Finding, is_test_like

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

VERSION = "facts-v1"     # bump when fact logic changes (judge eval cache key)

# Triggers an outsider (no repo access) can fire.
OUTSIDER_TRIGGERS = {"pull_request_target", "issue_comment", "pull_request_review_comment",
                     "issues", "discussion", "discussion_comment", "pull_request",
                     "pull_request_review", "fork", "watch"}
# Of those, the ones that run with the BASE repo's secrets / write token.
PRIVILEGED_TRIGGERS = {"pull_request_target", "issue_comment", "pull_request_review_comment",
                       "issues", "discussion", "discussion_comment", "workflow_run"}
# Triggers only maintainers (or the clock) can fire.
INSIDER_TRIGGERS = {"push", "schedule", "workflow_dispatch", "release", "create", "delete",
                    "deployment", "deployment_status", "page_build", "registry_package",
                    "repository_dispatch", "merge_group", "milestone", "label", "public", "status",
                    "check_run", "check_suite", "branch_protection_rule", "project", "project_card",
                    "project_column", "gollum", "member", "workflow_call"}

GUARD_RE = re.compile(
    r"head\.repo\.full_name\s*==\s*github\.repository|head_repository\.full_name\s*==\s*"
    r"github\.repository|author_association|github\.actor\s*==\s*['\"](?![^'\"]*\[bot\])|"
    r"contains\(\s*github\.event\.pull_request\.labels|github\.event\.label\.name|"
    r"head\.repo\.fork\s*==\s*false|github\.repository_owner\s*==|"
    r"github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository", re.I)


def _is_guard(cond: str) -> bool:
    """A job `if:` that keeps outsiders out. With `||`, EVERY alternative must be a guard:
    `author_association == 'MEMBER' || github.event_name == 'push'` still lets a fork PR through
    in some setups, so it is left to the judge instead of being counted as a guard (a wrong "guarded"
    answer silently drops a real lead)."""
    parts = [p for p in cond.split("||") if p.strip()]
    return bool(parts) and all(GUARD_RE.search(p) for p in parts)


ENV_GATE_RE = re.compile(r"head_repository|head\.repo|external|fork|approv", re.I)
# git commands that WRITE the URL into .git/config (persist the token)
PERSIST_RE = re.compile(
    r"git\s+(clone|remote\s+(add|set-url)|submodule\s+add|config\s+[^\n]*\burl\b)", re.I)
# git commands that only USE the URL for one network operation (nothing stored)
INLINE_RE = re.compile(r"git\s+(push|fetch|pull|ls-remote)\b", re.I)
TOKEN_IN_URL_RE = re.compile(r"https://[^\s\"'@/]*(token|pat|secret|\$\{\{|\$\{?[A-Z_]*TOKEN)[^\s\"'@]*@",
                             re.I)

PY_STOPLIST = {m.lower() for m in getattr(sys, "stdlib_module_names", set())} | {
    "python", "python3", "pip", "setuptools", "wheel", "pip-tools", "requirements",
    "test", "tests", "todo", "none", "example", "name", "packaging"}
NET_SOURCE_RE = re.compile(
    r"recv_pyobj|recv_multipart|\.recv\(|socket\.|zmq\.|request\.(data|body|files|get_data|stream|json)|"
    r"await\s+request\.|requests\.(get|post)\(|urlopen\(|websocket|UploadFile|Form\(|flask\.request|"
    r"from\s+flask\s+import[^\n]*request|fastapi|aiohttp|grpc", re.I)
PLACEHOLDER_RE = re.compile(
    r"example|dummy|placeholder|changeme|your[_-]?(api|key|token|secret)|xxxx|<[a-z_ ]+>|fake|"
    r"sample|test[_-]?(key|token|secret)|not[_-]?a[_-]?real|redacted|\*\*\*", re.I)
MASKED_RE = re.compile(r"\S{6,8}\*{4,}\S{4}")    # codechecks._secret_finding's mask: s[:8] + stars + s[-4:]
CERT_DIR_RE = re.compile(r"(^|/)(certs?|certdata|ssl|tls|keys|testdata|fixtures?|test|tests)(/|$)", re.I)


def _flagged_lines(f: Finding) -> str:
    """The flagged line plus a few after it, from the numbered snippet (falls back to the whole snippet)."""
    out = []
    for ln in (f.snippet or "").splitlines():
        m = re.match(r"^\s*(\d+): ?(.*)$", ln)
        if m and f.line <= int(m.group(1)) <= f.line + 3:
            out.append(m.group(2))
    return "\n".join(out) or (f.snippet or "")


def _workflow_doc(text: str):
    if not yaml or not text:
        return None
    try:
        doc = yaml.safe_load(text)
    except Exception:  # noqa: BLE001
        return None
    return doc if isinstance(doc, dict) else None


def _triggers(doc: dict) -> dict:
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {str(x): None for x in on}
    if isinstance(on, dict):
        return {str(k): v for k, v in on.items()}
    return {}


def _job_for_line(text: str, doc: dict, line: int) -> tuple[str, dict]:
    """The job whose block contains `line` (by finding job-id lines under `jobs:`)."""
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict) or not jobs:
        return "", {}
    lines = text.splitlines()
    starts = []
    for jid in jobs:
        rx = re.compile(rf"^\s+['\"]?{re.escape(str(jid))}['\"]?\s*:")
        for i, l in enumerate(lines, 1):
            if rx.match(l):
                starts.append((i, jid))
                break
    starts.sort()
    cur = ""
    for i, jid in starts:
        if i <= line:
            cur = jid
    if not cur and starts:
        cur = starts[0][1]
    job = jobs.get(cur)
    return str(cur), job if isinstance(job, dict) else {}


def ci_facts(f: Finding, text: str, repo_workflows: dict | None = None) -> dict:
    """Facts for a GitHub Actions finding. repo_workflows: {path: text} of the repo's other workflows
    (used to resolve which workflows can fire a workflow_run trigger)."""
    c: dict = {}
    doc = _workflow_doc(text)
    if doc is None:
        c["parsed"] = False
        return c
    c["parsed"] = True
    trig = _triggers(doc)
    names = set(trig)
    c["triggers"] = sorted(names)
    c["privileged_trigger"] = bool(names & PRIVILEGED_TRIGGERS)

    # --- can an outsider fire it?
    can = None
    if names & OUTSIDER_TRIGGERS:
        can = True
    elif "workflow_run" in names:
        upstream = []
        wr = trig.get("workflow_run")
        if isinstance(wr, dict):
            upstream = [str(x) for x in (wr.get("workflows") or [])]
        c["workflow_run_upstream"] = upstream
        if repo_workflows and upstream:
            hits, known = False, 0
            for _p, t in repo_workflows.items():
                d = _workflow_doc(t)
                if not d:
                    continue
                if str(d.get("name", "")) in upstream:
                    known += 1
                    if set(_triggers(d)) & {"pull_request", "pull_request_target", "issue_comment",
                                             "pull_request_review", "pull_request_review_comment"}:
                        hits = True
            if hits:
                can = True
            elif known == len(upstream):
                can = False     # every upstream workflow is insider-only
        # unknown upstream -> leave None (judge must check)
    elif names and names <= INSIDER_TRIGGERS:
        can = False
    c["fork_can_trigger"] = can

    # --- guards
    job_id, job = _job_for_line(text, doc, f.line)
    c["job"] = job_id
    guard = _is_guard(str(job.get("if", "")))
    env_field = job.get("environment")
    env_text = str(env_field.get("name", "") if isinstance(env_field, dict) else env_field or "")
    env_gate = bool(env_text and ENV_GATE_RE.search(env_text))
    c["job_guard"] = guard
    c["environment_gate"] = env_gate

    # --- does attacker code run? (from the chain analysis that produced the finding)
    ev = f.evidence or {}
    if "outsider_exec" in ev:
        c["attacker_code_executes"] = bool(ev.get("outsider_exec"))
    elif ev.get("exec"):
        c["attacker_code_executes"] = True
    elif f.rule in ("ci.pwn-request", "ci.comment-command"):
        c["attacker_code_executes"] = True
    elif f.rule == "ci.untrusted-checkout":
        c["attacker_code_executes"] = False
    loot = [x for x in (ev.get("loot") or []) if "unset" not in str(x)]
    c["secrets_or_write_token"] = bool(loot)

    # --- token-in-URL specifics
    if f.rule == "ci.token-in-git-url":
        seg = _flagged_lines(f)
        persisted = bool(PERSIST_RE.search(seg))
        inline = bool(INLINE_RE.search(seg))
        c["token_persisted"] = True if persisted else (False if inline else None)
        c["token_use"] = "stored in .git/config" if persisted else (
            "passed inline to one git command" if inline else "unclear")

    if f.rule == "ci.expression-injection":
        c["context"] = ev.get("context", "")

    fa = (ev.get("fork_approval") or {}).get("verdict")
    if fa:
        c["fork_approval"] = fa
    return c


def ci_reject(f: Finding, c: dict) -> str:
    if not c.get("parsed"):
        return ""
    if c.get("fork_can_trigger") is False:
        return ("outsiders cannot trigger this workflow (triggers: "
                + ", ".join(c.get("triggers", [])) + ")")
    if c.get("job_guard"):
        return "job is guarded by a same-repo / author / label check"
    if c.get("environment_gate"):
        return "job runs in an approval-gated environment for fork PRs"
    if c.get("fork_approval") == "approval-required":
        return "fork PR runs wait for maintainer approval"
    if f.rule == "ci.token-in-git-url":
        if c.get("token_persisted") is False and not c.get("attacker_code_executes"):
            return ("token is passed inline to one git command (not stored in .git/config) "
                    "and no attacker code runs in the job")
        if not c.get("attacker_code_executes") and not c.get("privileged_trigger"):
            return "no attacker-controlled code runs and the trigger is not privileged"
    if f.rule == "ci.expression-injection" and not c.get("privileged_trigger") \
            and not c.get("secrets_or_write_token"):
        return "runs only in the fork's unprivileged context (no secrets, read-only token)"
    return ""


# ---------------------------------------------------------------- dependency confusion
def _pkg_name(f: Finding) -> str:
    ev = f.evidence or {}
    if ev.get("package"):
        return str(ev["package"])
    m = re.search(r"`([^`]+)`", f.message or "")
    return m.group(1) if m else ""


def _registry(f: Finding) -> str:
    ev = f.evidence or {}
    r = str(ev.get("registry") or "")
    if r:
        rl = r.lower()
        if rl.startswith("npm"):
            return "npm"
        if rl in ("crates.io", "crates", "rubygems", "gem", "go", "domain", "s3", "gcs", "docsite"):
            return rl
        return "pypi"
    if "npm" in f.rule or f.path.endswith("package.json"):
        return "npm"
    return "pypi"


def _pip_file_problem(f: Finding, code: str) -> str:
    """A requirements file pip can't install on another machine: pip reads the whole file first,
    so one bad line means nothing in it is installed (the scan's own manifest reader skips these;
    this catches leads found before that fix, or by another tool)."""
    name = Path(f.path).name
    if not (name.startswith("requirements") and name.endswith((".txt", ".in"))) or not code:
        return ""
    from .depconf import requirements_problem
    bad = requirements_problem(code.splitlines())
    if not bad:
        return ""
    return f"pip can't install this file anywhere else (line {bad[0]}: `{bad[1][:50]}`), so nothing in it is fetched"


def _pyproject_has_dep(code: str, name: str) -> bool | None:
    """True/False: the package is / isn't a dependency in this pyproject.toml; None: can't tell.
    (Dec 26: an optional-dependencies group NAME, "api", was reported as an unclaimed package.)"""
    import tomllib
    try:
        data = tomllib.loads(code)
    except (tomllib.TOMLDecodeError, ValueError):
        return None
    proj = data.get("project") or {}
    raw = list(proj.get("dependencies") or [])
    for grp in (proj.get("optional-dependencies") or {}).values():
        raw += [x for x in grp if isinstance(x, str)]
    for grp in (data.get("dependency-groups") or {}).values():
        raw += [x for x in grp if isinstance(x, str)]
    for sect in ("build-system",):
        raw += [x for x in ((data.get(sect) or {}).get("requires") or []) if isinstance(x, str)]
    poetry = ((data.get("tool") or {}).get("poetry") or {})
    raw += list((poetry.get("dependencies") or {}).keys())
    for grp in (poetry.get("group") or {}).values():
        raw += list(((grp or {}).get("dependencies") or {}).keys())
    if not raw and not poetry:
        return None
    want = re.sub(r"[-_.]+", "-", name).lower()
    for r in raw:
        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", str(r))
        if m and re.sub(r"[-_.]+", "-", m.group(1)).lower() == want:
            return True
    return False


META_GH_ORGS = {"facebook", "facebookincubator", "facebookresearch", "facebookexperimental", "meta",
                "meta-llama", "metaresearch", "pytorch-labs"}


def _vendored_project(f: Finding, code: str) -> str:
    """owner/name when this pyproject.toml is a copy of someone else's project inside the repo: it
    sits in a subfolder and its own [project.urls] point at a GitHub org that isn't Meta's (Dec 26:
    EleutherAI/lm-evaluation-harness inside a Meta repo, a lead Meta can't act on, #212)."""
    import tomllib
    if "/" not in f.path.replace("\\", "/"):
        return ""
    try:
        urls = ((tomllib.loads(code).get("project") or {}).get("urls") or {})
    except (tomllib.TOMLDecodeError, ValueError, AttributeError):
        return ""
    if not isinstance(urls, dict):
        return ""
    for k in ("Repository", "repository", "Source", "source", "Homepage", "homepage", "Source Code"):
        m = re.match(r"https?://github\.com/([\w.-]+)/([\w.-]+)", str(urls.get(k, "")))
        if m:
            return "" if m.group(1).lower() in META_GH_ORGS else f"{m.group(1)}/{m.group(2)}"
    return ""


def dep_facts(f: Finding, lookup=None, code: str = "") -> dict:
    """lookup(registry, name) -> True/False/None (exists?). None = skip the network recheck."""
    c: dict = {}
    name = _pkg_name(f)
    reg = _registry(f)
    c["package"] = name
    c["registry"] = reg
    if reg == "pypi" and code:
        c["pip_cannot_install"] = _pip_file_problem(f, code)
        if Path(f.path).name == "pyproject.toml":
            c["listed_as_dependency"] = _pyproject_has_dep(code, name)
            c["vendored_from"] = _vendored_project(f, code)
    norm = re.sub(r"[-_.]+", "-", name).lower()
    c["stdlib_or_nonpackage"] = reg == "pypi" and (name.lower() in PY_STOPLIST or norm in PY_STOPLIST)
    c["valid_name"] = bool(re.fullmatch(r"@?[A-Za-z0-9][A-Za-z0-9._/-]*", name or ""))
    ev = f.evidence or {}
    if "defined_in_repo" in ev:
        c["defined_in_repo"] = bool(ev["defined_in_repo"])
    if "ci_installs_manifest" in ev:
        c["ci_installs_manifest"] = bool(ev["ci_installs_manifest"])
    if "private_index" in ev:
        c["private_index_configured"] = bool(ev["private_index"])
    c["claimed_now"] = None
    if lookup and name and c["valid_name"] and not c["stdlib_or_nonpackage"]:
        try:
            c["claimed_now"] = lookup(reg, name)
        except Exception:  # noqa: BLE001
            c["claimed_now"] = None
    return c


def dep_reject(f: Finding, c: dict) -> str:
    if not c.get("package"):
        return "no package name could be read from the finding"
    if c.get("stdlib_or_nonpackage"):
        return f"`{c['package']}` is a Python stdlib / non-package name, not installable from PyPI"
    if not c.get("valid_name"):
        return f"`{c['package']}` is not a valid registry package name"
    if c.get("claimed_now") is True:
        return f"`{c['package']}` is registered on {c['registry']} now (nothing to claim)"
    if c.get("defined_in_repo"):
        return f"`{c['package']}` is a package defined inside this repo (workspace), not a registry install"
    if c.get("pip_cannot_install"):
        return c["pip_cannot_install"]
    if c.get("vendored_from"):
        return (f"this file belongs to {c['vendored_from']}, a project copied into the repo, so the fix "
                "and the report belong to that project, not Meta")
    if c.get("listed_as_dependency") is False:
        return f"`{c['package']}` is not a dependency in this file (it is a group or section name, not a package)"
    return ""


def registry_lookup(reg: str, name: str):
    """Real read-only registry check (GET). True=exists, False=404, None=unknown."""
    from . import depconf
    if reg == "npm":
        return depconf.npm_exists(name)
    if reg == "pypi":
        return depconf.pypi_exists(name)
    from . import supplyext   # crates.io, RubyGems, Go owners, domains, buckets (Dec 23)
    return supplyext.lookup(reg, name)


# ---------------------------------------------------------------- secrets
def secret_facts(f: Finding) -> dict:
    c: dict = {}
    c["verified_live"] = bool(f.source == "trufflehog" and "VERIFIED" in (f.bug_class or "").upper()) \
        or bool((f.evidence or {}).get("verified"))
    c["test_or_example_path"] = is_test_like(f.path) or bool(CERT_DIR_RE.search(f.path or ""))
    seg = _flagged_lines(f)
    # Dec 28: the scanner masks every secret it copies (first 8 characters, stars, last 4), and the
    # stars matched the "***" placeholder test, so every masked private key read as a placeholder
    # (the PEM header "-----BEGIN RSA PRIVATE KEY-----" is itself masked). Leave our own masks out.
    unmasked = MASKED_RE.sub("", seg)
    c["placeholder_like"] = bool((f.evidence or {}).get("placeholder")) or bool(PLACEHOLDER_RE.search(unmasked))
    c["private_key_in_cert_dir"] = ("private-key" in f.rule or "PRIVATE KEY" in seg) and \
        bool(CERT_DIR_RE.search(f.path or ""))
    c["doc_file"] = bool(re.search(r"\.(md|rst|txt|ipynb|html)$", f.path or "", re.I))
    return c


def secret_reject(f: Finding, c: dict) -> str:
    if c.get("verified_live"):
        return ""
    if c.get("private_key_in_cert_dir"):
        return "private key in a test/cert fixture directory (not live-verified)"
    if c.get("test_or_example_path"):
        return "secret is in a test / example / fixture path and is not live-verified"
    if c.get("placeholder_like"):
        return "value looks like a placeholder / example and is not live-verified"
    if c.get("doc_file"):
        return "secret appears in documentation and is not live-verified"
    return ""


# ---------------------------------------------------------------- deserialization
def deserial_facts(f: Finding, code: str) -> dict:
    c: dict = {}
    seg = _flagged_lines(f)
    c["weights_only_true"] = bool(re.search(r"weights_only\s*=\s*True", seg))
    c["safe_loader"] = bool(re.search(r"safe_load|SafeLoader|yaml\.load\([^)]*Loader\s*=\s*(yaml\.)?(C?SafeLoader|BaseLoader)", seg))
    net_line = bool(NET_SOURCE_RE.search(seg))
    net_file = bool(NET_SOURCE_RE.search(code or ""))
    c["network_source"] = net_line or (net_file and bool(re.search(r"recv|request|socket|upload", seg, re.I)))
    c["network_code_in_file"] = net_file
    c["source"] = "network" if c["network_source"] else "local-file"
    c["test_or_example_path"] = is_test_like(f.path)
    c["listen_scope"] = listen_scope(code or "")
    return c


# where the file's sockets / servers listen (Dec 26, CVE-2024-50050: llama-stack's pickle socket
# was bound to 127.0.0.1, which only programs on the same computer can reach)
_BIND_RE = re.compile(r"""\.bind\(\s*(?:f?["']([a-z]+)://([^:"'/]*)|\(\s*["']([^"']*)["'])""", re.I)
_HOST_RE = re.compile(r"""\bhost\s*=\s*["']([^"']*)["']""", re.I)
_LOOPBACK = re.compile(r"^(127\.\d+\.\d+\.\d+|localhost|::1|\[::1\])$", re.I)


def listen_scope(code: str) -> str:
    """"loopback" when every listen address in the file is this computer only (127.x, localhost,
    ::1, ipc:// or inproc://), "any" when one is open to the network (0.0.0.0, *, "", a real host),
    "unknown" when the file names none."""
    addrs = []
    for m in _BIND_RE.finditer(code):
        if m.group(1) is not None:
            scheme, host = m.group(1).lower(), m.group(2)
            addrs.append("loopback" if scheme in ("ipc", "inproc") else
                         "loopback" if _LOOPBACK.match(host or "") else "any")
        else:
            addrs.append("loopback" if _LOOPBACK.match(m.group(3) or "") else "any")
    for m in _HOST_RE.finditer(code):
        addrs.append("loopback" if _LOOPBACK.match(m.group(1)) else "any")
    if not addrs:
        return "unknown"
    return "loopback" if all(a == "loopback" for a in addrs) else "any"


def deserial_reject(f: Finding, c: dict) -> str:
    if c.get("weights_only_true"):
        return "torch.load uses weights_only=True (safe unpickler)"
    if c.get("safe_loader"):
        return "uses a safe YAML loader"
    if c.get("test_or_example_path"):
        return "deserialization is in test / example code"
    if not c.get("network_source") and not c.get("network_code_in_file"):
        return "loads a local file path (model weights / own data), no network input reaches it"
    if c.get("listen_scope") == "loopback":
        # Dec 26, owner's call: a socket that only this computer can reach is not worth reporting,
        # and the AI judge says no to it anyway (CVE-2024-50050), so no tokens are spent on it
        return "the socket listens on this computer only (127.0.0.1 / localhost), so an outsider can't send to it"
    return ""


# ---------------------------------------------------------------- dispatcher
def kind_of(f: Finding) -> str:
    r = f.rule.lower()
    if r.startswith("ci."):
        return "ci"
    if r.startswith(("dep.confusion", "depconfusion")):
        return "dep"
    if r.startswith("secret.") or f.source in ("gitleaks", "trufflehog"):
        return "secret"
    if "deserial" in r or "pickle" in r:
        return "deserial"
    return "other"


def gather(f: Finding, code: str = "", repo_workflows: dict | None = None, lookup=None) -> dict:
    """Return {"kind", "checks", "reject", "version"}. reject = reason string when the facts alone
    prove it is not outsider-exploitable (no AI call needed), else ""."""
    k = kind_of(f)
    if k == "ci":
        c = ci_facts(f, code, repo_workflows)
        rej = ci_reject(f, c)
    elif k == "dep":
        c = dep_facts(f, lookup, code)
        rej = dep_reject(f, c)
    elif k == "secret":
        c = secret_facts(f)
        rej = secret_reject(f, c)
    elif k == "deserial":
        c = deserial_facts(f, code)
        rej = deserial_reject(f, c)
    else:
        c = {"test_or_example_path": is_test_like(f.path)}
        rej = "finding is in test / example code" if c["test_or_example_path"] else ""
    return {"kind": k, "checks": c, "reject": rej, "version": VERSION}


def as_prompt(facts: dict) -> str:
    """Facts block for the judge prompt (the judge must not contradict these)."""
    if not facts:
        return ""
    lines = [f"- {k}: {v}" for k, v in (facts.get("checks") or {}).items()
             if v is not None and v != "" and v != []]
    return "Verified facts (computed by code, treat as true):\n" + "\n".join(lines) if lines else ""


def context_window(f: Finding, code: str, max_bytes: int, around: int = 60) -> str:
    """Smaller judge input = fewer tokens. A workflow file is sent whole (triggers at the top matter)
    when it fits; otherwise the header + a window around the line. Other files: a window."""
    code = code or ""
    if len(code) <= max_bytes and (f.path.startswith(".github/workflows/") or len(code) <= 6000):
        return code
    lines = code.splitlines()
    lo, hi = max(1, f.line - around), min(len(lines), f.line + around)
    head = ""
    if f.path.startswith(".github/workflows/") and lo > 1:
        head = "\n".join(f"{i}: {lines[i - 1]}" for i in range(1, min(lo, 25))) + "\n...\n"
    body = "\n".join(f"{i}: {lines[i - 1]}" for i in range(lo, hi + 1))
    return (head + body)[:max_bytes]
