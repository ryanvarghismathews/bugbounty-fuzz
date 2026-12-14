"""Known-bug check: is this already public in the GitHub Advisory Database or OSV?

Before an Issue opens, look the finding's repo/package up in two free databases:
  * GitHub Advisory Database: the repo's own published advisories, plus global reviewed advisories
    for the repo's package names whose source_code_location is this repo.
  * OSV (api.osv.dev): vulnerabilities affecting the scanned commit, and the package names.
An advisory "matches" when it names the same file, or its CWE / text fits the finding's bug class.
Read-only lookups. Never fails the run: any network error -> {"checked": False}.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import PurePosixPath

OSV_URL = "https://api.osv.dev/v1/query"
UA = {"User-Agent": "meta-bounty-scanner/1.0", "Content-Type": "application/json"}

# rule prefix -> (CWE ids, text keywords)
CLASS_MAP = [
    ("ci.expression-injection", {"CWE-78", "CWE-94", "CWE-77", "CWE-74"}, ["injection", "workflow", "github actions"]),
    ("ci.", {"CWE-829", "CWE-94", "CWE-78", "CWE-522", "CWE-284", "CWE-913"}, ["workflow", "github actions", "pull_request_target", "ci "]),
    ("dep.confusion", {"CWE-427", "CWE-494", "CWE-829"}, ["dependency confusion", "typosquat", "unclaimed"]),
    ("depconfusion", {"CWE-427", "CWE-494", "CWE-829"}, ["dependency confusion", "typosquat", "unclaimed"]),
    ("secret.", {"CWE-798", "CWE-200", "CWE-312", "CWE-522", "CWE-321"}, ["hardcoded", "credential", "secret", "token", "api key", "private key"]),
    ("py.unsafe-deserialization", {"CWE-502"}, ["deserializ", "pickle", "unpickl", "yaml.load", "torch.load"]),
    ("py.command-injection", {"CWE-78", "CWE-77"}, ["command injection", "os command", "shell"]),
    ("py.code-injection", {"CWE-94", "CWE-95"}, ["code injection", "eval", "exec"]),
    ("py.ssrf", {"CWE-918"}, ["ssrf", "server-side request"]),
    ("py.path-traversal", {"CWE-22", "CWE-23"}, ["path traversal", "directory traversal"]),
]


def _class_sig(rule: str, bug_class: str) -> tuple[set, list]:
    for pref, cwes, kws in CLASS_MAP:
        if rule.startswith(pref):
            return cwes, kws
    kw = (bug_class or rule.split(".")[-1].replace("-", " ")).lower()
    return set(), [kw] if len(kw) >= 4 else []


def package_names(repo: str, extra: list[str] | None = None) -> list[str]:
    name = repo.split("/")[-1]
    out = [name, name.lower(), name.lower().replace("_", "-"), name.lower().replace("-", "_")]
    out += [x for x in (extra or []) if x]
    seen, res = set(), []
    for n in out:
        if n not in seen:
            seen.add(n)
            res.append(n)
    return res[:4]


def _post_json(url: str, body: dict, timeout: int = 20):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=UA, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def osv_query(body: dict, post=None) -> list[dict]:
    post = post or _post_json
    try:
        return (post(OSV_URL, body) or {}).get("vulns") or []
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError):
        raise   # caller records the error and treats OSV as unchecked


# file stems too generic to prove an advisory is about this file (only an exact filename counts)
COMMON_STEMS = {"server", "client", "config", "settings", "requirements", "release", "publish",
                "deploy", "build", "setup", "utils", "helpers", "common", "package", "main", "index",
                "handler", "handlers", "router", "routes", "models", "upload", "download", "install",
                "workflow", "update", "loader", "parser", "service", "manager", "runner", "testing"}


def _match(adv_text: str, adv_cwes: set, fname: str, cwes: set, kws: list) -> tuple[str, str]:
    """('strong'|'related'|'', why). strong = names the same file (blocks the Issue);
    related = same weakness class in this project (shown in VERIFY_FIRST, does not block)."""
    t = adv_text.lower()
    stem = fname.rsplit(".", 1)[0].lower() if fname else ""
    if fname and len(fname) > 3 and fname.lower() in t:
        return "strong", "names the same file"
    if stem and len(stem) > 5 and stem not in COMMON_STEMS and re.search(rf"\b{re.escape(stem)}\b", t):
        return "strong", f"names `{stem}`"
    if cwes and adv_cwes & cwes:
        return "related", "same weakness (" + ", ".join(sorted(adv_cwes & cwes)) + ")"
    for k in kws:
        if k and k in t:
            return "related", f"mentions '{k}'"
    return "", ""


def check(repo: str, rule: str, bug_class: str, path: str, commit: str = "",
          packages: list[str] | None = None, gh=None, post=None, cache: dict | None = None) -> dict:
    """Returns {"checked", "known", "matches" (strong: same file -> blocks the Issue),
    "related" (same weakness class, informational), "errors"}"""
    cache = cache if cache is not None else {}
    fname = PurePosixPath(path or "").name
    cwes, kws = _class_sig(rule, bug_class)
    res = {"checked": False, "github_checked": False, "known": False, "matches": [], "errors": []}
    src_url = f"https://github.com/{repo}".lower()
    advs: list[tuple[str, str, str, set, str]] = []   # (id, url, text, cwes, source)

    # ---- GitHub Advisory Database
    if gh is not None and not getattr(gh, "offline", False):
        key = f"gh:{repo}"
        if key not in cache:
            items = []
            try:
                repo_advs = gh.repo_advisories(repo)
                if repo_advs is None:   # rate limit / network / 5xx: unknown, never "none found"
                    raise RuntimeError(f"repo advisories unavailable ({getattr(gh, 'disabled_reason', '') or getattr(gh, 'last_status', '?')})")
                for a in repo_advs:
                    items.append((a.get("ghsa_id", ""), a.get("html_url", ""),
                                  f"{a.get('summary', '')} {a.get('description', '')}",
                                  {c.get("cwe_id") for c in (a.get("cwes") or []) if c.get("cwe_id")}, "github-repo"))
                for pkg in package_names(repo, packages):
                    for eco in ("pip", "npm"):
                        q = f"/advisories?affects={urllib.parse.quote(pkg)}&ecosystem={eco}&per_page=50"
                        found = gh.get(q)
                        if found is None and getattr(gh, "last_status", 0) != 404:
                            raise RuntimeError(f"advisory search unavailable for {pkg}")
                        for a in found or []:
                            loc = str(a.get("source_code_location") or "").lower().rstrip("/")
                            if loc != src_url:
                                continue
                            items.append((a.get("ghsa_id", ""), a.get("html_url", ""),
                                          f"{a.get('summary', '')} {a.get('description', '')}",
                                          {c.get("cwe_id") for c in (a.get("cwes") or []) if c.get("cwe_id")},
                                          "github-global"))
                cache[key] = items
                res["checked"] = True
            except Exception as e:  # noqa: BLE001
                res["errors"].append(f"github: {e}")
                cache[key] = None
        if cache.get(key) is not None:
            advs += cache[key]
            res["checked"] = True
            res["github_checked"] = True

    # ---- OSV
    key = f"osv:{repo}:{commit}"
    if key not in cache:
        items = []
        ok = False
        try:
            bodies = []
            if commit and re.fullmatch(r"[0-9a-f]{40}", commit):
                bodies.append({"commit": commit})
            for pkg in package_names(repo, packages)[:2]:
                bodies.append({"package": {"name": pkg, "ecosystem": "PyPI"}})
                bodies.append({"package": {"name": pkg, "ecosystem": "npm"}})
            for b in bodies:
                for v in osv_query(b, post):
                    refs = " ".join(r.get("url", "") for r in (v.get("references") or [])).lower()
                    via_pkg = "package" in b
                    if via_pkg and src_url not in refs:
                        continue   # same package name, different project
                    cw = set()
                    for c in ((v.get("database_specific") or {}).get("cwe_ids") or []):
                        cw.add(c)
                    items.append((v.get("id", ""), f"https://osv.dev/vulnerability/{v.get('id', '')}",
                                  f"{v.get('summary', '')} {v.get('details', '')}", cw, "osv"))
            ok = True
        except Exception as e:  # noqa: BLE001
            res["errors"].append(f"osv: {e}")
        cache[key] = items if ok else None
    if cache.get(key) is not None:
        advs += cache[key]
        res["checked"] = True

    seen = set()
    res["related"] = []
    for aid, url, text, acw, source in advs:
        if not aid or aid in seen:
            continue
        level, why = _match(text, acw, fname, cwes, kws)
        if level:
            seen.add(aid)
            (res["matches"] if level == "strong" else res["related"]).append(
                {"id": aid, "url": url, "why": why, "source": source})
    res["known"] = bool(res["matches"])
    return res
