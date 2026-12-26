"""Built-in code checks for a cloned repo: secrets in new code, risky Python server patterns."""
from __future__ import annotations

import ast
import re
from pathlib import Path

from .common import Finding, is_test_like, read_lines, run, snippet_around

SECRET_PATTERNS = [
    ("secret.private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"), "Private key"),
    ("secret.aws-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS access key"),
    ("secret.github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b"), "GitHub token"),
    ("secret.meta-token", re.compile(r"\bEAA[A-Za-z0-9]{90,}\b"), "Meta/Facebook access token"),
    ("secret.slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}\b"), "Slack token"),
    ("secret.google-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API key"),
    ("secret.npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "npm token"),
    ("secret.pypi-token", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b"), "PyPI token"),
    ("secret.hf-token", re.compile(r"\bhf_[A-Za-z]{34}\b"), "Hugging Face token"),
    ("secret.openai-key", re.compile(r"\bsk-(proj-)?[A-Za-z0-9_\-]{40,}\b"), "OpenAI-style API key"),
]
PLACEHOLDER_RE = re.compile(r"(?i)example|dummy|fake|placeholder|xxxx|redacted|your[_-]?(key|token)|<.*?>|\.\.\.")
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".bin", ".so", ".dll",
              ".exe", ".woff", ".woff2", ".ttf", ".mp4", ".mp3", ".wav", ".pt", ".onnx", ".safetensors",
              ".jar", ".class", ".lock"}


def _secret_finding(repo, path, line, text, commit, rule, label, context_lines=None) -> Finding:
    placeholder = bool(PLACEHOLDER_RE.search(text))
    snippet = context_lines if context_lines is not None else text
    # never write a full secret into reports: mask the middle
    def mask(m):
        s = m.group(0)
        return s[:8] + "*" * max(4, len(s) - 12) + s[-4:] if len(s) > 16 else s
    for _, rx, _ in SECRET_PATTERNS:
        snippet = rx.sub(mask, snippet)
    return Finding(
        repo=repo, rule=rule, bug_class="Secret committed to public repository", path=path, line=line,
        commit=commit, severity="high" if not placeholder else "low", source="builtin",
        message=f"{label} found in committed content{' (looks like a placeholder)' if placeholder else ''}.",
        snippet=snippet, evidence={"placeholder": placeholder, "label": label, "chain_parts": 2},
    )


def secrets_in_diff(repo: str, clone: Path, old: str, new: str) -> list[Finding]:
    """Scan only lines ADDED between old..new (incremental)."""
    out: list[Finding] = []
    p = run(["git", "log", "-p", "--no-merges", "--format=COMMIT %H", "-U0", f"{old}..{new}"],
            cwd=clone, timeout=600)
    if p.returncode != 0:
        return out
    commit, path, line = "", "", 0
    for raw in p.stdout.splitlines():
        if raw.startswith("COMMIT "):
            commit = raw[7:].strip()
        elif raw.startswith("+++ "):
            path = raw[6:] if raw.startswith("+++ b/") else ""
        elif raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            line = int(m.group(1)) if m else 0
        elif raw.startswith("+") and not raw.startswith("+++") and path:
            text = raw[1:]
            if Path(path).suffix.lower() not in BINARY_EXT:
                for rule, rx, label in SECRET_PATTERNS:
                    if rx.search(text):
                        out.append(_secret_finding(repo, path, line, text, commit, rule, label))
                        break
            line += 1
    return out


def secrets_in_tree(repo: str, clone: Path, files: list[str], commit: str) -> list[Finding]:
    out: list[Finding] = []
    for rel in files:
        if Path(rel).suffix.lower() in BINARY_EXT:
            continue
        fp = clone / rel
        try:
            if fp.stat().st_size > 2_000_000:
                continue
        except OSError:
            continue
        lines = read_lines(fp)
        for i, text in enumerate(lines, 1):
            for rule, rx, label in SECRET_PATTERNS:
                if rx.search(text):
                    out.append(_secret_finding(repo, rel, i, text, commit, rule, label,
                                               snippet_around(lines, i, 2, 4)))
                    break
    return out


# ---------------- Python AST checks ----------------
ROUTE_DECOS = re.compile(r"\.(get|post|put|patch|delete|route|websocket|api_route)$|^(webmethod|route)$")
HTTP_FUNCS = {("requests", m) for m in ("get", "post", "put", "request", "head", "patch")} | \
             {("httpx", m) for m in ("get", "post", "put", "request", "stream", "head")} | \
             {("urllib.request", "urlopen"), ("urlopen", "")}
CLIENT_METHODS = {"get", "post", "put", "request", "stream", "head", "patch"}


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _uses_names(node, names: set[str]) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and n.id in names:
            return True
    return False


# request/user-input accessors that make a value attacker-controlled (Flask / Django / FastAPI).
REQUEST_RE = re.compile(
    r"(^|\.)request\.(args|form|values|json|get_json|data|get_data|cookies|headers|files|"
    r"query_string|query_params|path_params|GET|POST|body|META|COOKIES)\b", re.I)


def _is_tainted_source(node) -> bool:
    """True if the expression reads attacker-controlled request data (request.args.get, etc.)."""
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute) and REQUEST_RE.search(_dotted(n)):
            return True
        if isinstance(n, ast.Call) and REQUEST_RE.search(_dotted(n.func)):
            return True
    return False


def _tainted_locals(fn, base: set[str]) -> set[str]:
    """base (params) plus local vars assigned from a request source, so taint flows through
    `x = request.args.get(...)` into a later sink. Catches handlers that take no params."""
    taint = set(base)
    for sub in ast.walk(fn):
        if isinstance(sub, ast.Assign) and _is_tainted_source(sub.value):
            for t in sub.targets:
                for nm in ast.walk(t):
                    if isinstance(nm, ast.Name):
                        taint.add(nm.id)
        elif isinstance(sub, ast.AnnAssign) and sub.value is not None \
                and _is_tainted_source(sub.value) and isinstance(sub.target, ast.Name):
            taint.add(sub.target.id)
    return taint


def _is_route(fn) -> bool:
    for d in fn.decorator_list:
        target = d.func if isinstance(d, ast.Call) else d
        if ROUTE_DECOS.search(_dotted(target) or ""):
            return True
    return False


_NET_READS = (".recv", ".recv_bytes", ".recv_multipart", ".recvfrom", ".read_message", "request.data",
              "request.get_data", "request.body", "request.files", "request.stream", "websocket.receive",
              "request.args", "request.form", "request.json", "request.values", "request.cookies")


def _reads_network(call: ast.Call) -> bool:
    """True when the call's first argument reads straight from a socket or a web request."""
    if not call.args:
        return False
    for sub in ast.walk(call.args[0]):
        if isinstance(sub, (ast.Call, ast.Attribute)):
            nm = _dotted(sub.func if isinstance(sub, ast.Call) else sub)
            if any(nm.endswith(x) or nm == x.lstrip(".") for x in _NET_READS):
                return True
    return False


def python_checks(repo: str, clone: Path, files: list[str], commit: str) -> list[Finding]:
    out: list[Finding] = []
    for rel in files:
        if not rel.endswith(".py") or is_test_like(rel):
            continue
        fp = clone / rel
        lines = read_lines(fp)
        try:
            tree = ast.parse("\n".join(lines))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        server_file = bool(re.search(r"(server|provider|api|routes?|endpoint|handler|tool)", rel, re.I))

        def add(node, rule, cls, sev, msg, ev=None):
            ln = getattr(node, "lineno", 1)
            out.append(Finding(repo=repo, rule=rule, bug_class=cls, path=rel, line=ln, commit=commit,
                               severity=sev, message=msg, snippet=snippet_around(lines, ln),
                               evidence=dict(ev or {}, server_file=server_file)))

        # deserialization (file-wide)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _dotted(node.func)
            kw = {k.arg: k.value for k in node.keywords if k.arg}
            if name in ("pickle.load", "pickle.loads", "cloudpickle.load", "cloudpickle.loads",
                        "dill.load", "dill.loads", "joblib.load", "yaml.unsafe_load"):
                if _reads_network(node):
                    # Dec 26 drill: bytes straight off a socket / request into pickle is a full chain
                    # (outside input + code execution); as a plain "high" it scored 58 and never
                    # reached the 70 needed to be judged
                    add(node, "py.unsafe-deserialization", "Unsafe deserialization", "critical",
                        f"`{name}` deserializes bytes read straight from the network (arbitrary code execution).",
                        {"chain_parts": 4, "network_sink": True})
                else:
                    add(node, "py.unsafe-deserialization", "Unsafe deserialization", "high",
                        f"`{name}` deserializes data that may be attacker-controlled (arbitrary code execution).",
                        {"chain_parts": 2})
            elif name.endswith(".recv_pyobj") or name == "recv_pyobj":
                # Dec 26 drill: pyzmq's recv_pyobj() is pickle.loads() on whatever arrives on the
                # socket (CVE-2024-50050, llama-stack); no check here or in the rules caught it
                add(node, "py.unsafe-deserialization", "Unsafe deserialization", "critical",
                    "`recv_pyobj()` unpickles data received on a ZeroMQ socket (arbitrary code execution "
                    "for anyone who can send to it).", {"chain_parts": 4, "network_sink": True})
            elif name == "torch.load":
                wo = kw.get("weights_only")
                if not (isinstance(wo, ast.Constant) and wo.value is True):
                    add(node, "py.unsafe-deserialization", "Unsafe deserialization", "high",
                        "`torch.load` without `weights_only=True` unpickles arbitrary objects.",
                        {"chain_parts": 2})
            elif name == "yaml.load":
                ld = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
                if ld is None or "Safe" not in _dotted(ld):
                    add(node, "py.unsafe-deserialization", "Unsafe deserialization", "medium",
                        "`yaml.load` without SafeLoader can construct arbitrary objects.", {"chain_parts": 2})

        # request-handler taint (SSRF / path traversal / command injection)
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            route = _is_route(fn)
            params = {a.arg for a in fn.args.args + fn.args.kwonlyargs} - {"self", "cls"}
            # taint = params + request-derived locals, so a no-param handler that reads
            # request.args (and taint through `x = request.args.get(...)`) is still covered.
            taint = _tainted_locals(fn, params)
            # still scan route/server handlers with no params or tainted locals: a sink may read
            # an inline request accessor directly (eval(request.args.get(...))), caught by tnt().
            if not (route or server_file):
                continue
            # tnt(x): x is attacker-controlled - a tainted name, or an inline request accessor
            def tnt(x) -> bool:
                return x is not None and (_uses_names(x, taint) or _is_tainted_source(x))
            for node in ast.walk(fn):
                if not isinstance(node, ast.Call):
                    continue
                name = _dotted(node.func)
                first = node.args[0] if node.args else None
                kw = {k.arg: k.value for k in node.keywords if k.arg}
                url_arg = first or kw.get("url")
                head, _, tail = name.rpartition(".")
                is_http = (head, tail) in HTTP_FUNCS or name in ("urlopen", "urllib.request.urlopen") or \
                    (tail in CLIENT_METHODS and re.search(r"(client|session|http)", head, re.I))
                if is_http and tnt(url_arg):
                    add(node, "py.ssrf", "Server-side request forgery (SSRF)",
                        "high" if route else "medium",
                        f"`{name}` fetches a URL built from request input in `{fn.name}`"
                        f"{' (HTTP route handler)' if route else ''}. Check for host allow-listing.",
                        {"route": route, "function": fn.name, "chain_parts": 2 + route})
                if name in ("open", "os.open", "shutil.copy", "send_file", "FileResponse", "Path") and \
                        tnt(first) and route:
                    add(node, "py.path-traversal", "Path traversal", "high",
                        f"`{name}` uses a path derived from route input in `{fn.name}`. Check for ../ "
                        f"and absolute-path handling.", {"route": True, "function": fn.name, "chain_parts": 3})
                shell = kw.get("shell")
                if name.startswith("subprocess.") and isinstance(shell, ast.Constant) and shell.value is True \
                        and tnt(first):
                    add(node, "py.command-injection", "OS command injection", "critical" if route else "high",
                        f"`{name}(..., shell=True)` with request input in `{fn.name}`.",
                        {"route": route, "function": fn.name, "chain_parts": 2 + route})
                if name in ("eval", "exec") and tnt(first):
                    add(node, "py.code-injection", "Code injection", "critical" if route else "high",
                        f"`{name}` on request input in `{fn.name}`.",
                        {"route": route, "function": fn.name, "chain_parts": 2 + route})
    return out
