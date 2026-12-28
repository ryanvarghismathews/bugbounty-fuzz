#!/usr/bin/env python3
"""Meta bug bounty lead scanner.

Daily flow:
  1. read Issue-label feedback          5. variant hunting on recent security fixes
  2. watch orgs: new repos + workflows  6. score, duplicate-check, AI triage
  3. incremental clone + code scans     7. write Meta-form report folders + summary
  4. external tools if installed        8. open GitHub Issues for new high-score leads

Safety: target code is only ever READ. Nothing from a target repo is built or executed,
and no token is ever placed in a clone URL.
"""
from __future__ import annotations

import argparse
import re
import datetime as dt
import time
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scanner import ai as ai_mod  # noqa: E402
from scanner import checklist  # noqa: E402
from scanner import aimed, ci, codechecks, depconf, depconfusion, docsite, extrachecks, pubpkg, deepread as deepread_mod, budget as budget_mod, dupcheck, health as health_mod, judgeflow, feedback, fixdiff, ledger, patternsweep, report, scoring, supplyext, tools, variants  # noqa: E402
from scanner.common import ROOT, Finding, load_json, load_toml, log, read_lines, run, save_json  # noqa: E402
from scanner.gh import GitHub  # noqa: E402

# STATE_FILE name is env-overridable so parallel pipelines (e.g. a facebook-only workflow and the
# rest) keep separate state and never clobber each other's state.json. Basename only, kept in state/.
STATE_FILE = ROOT / "state" / (os.environ.get("STATE_FILE") or "state.json")


VALUE_RE = re.compile(r"(auth|token|secret|login|oauth|payment|pay|wallet|crypto|key|cred|"
                      r"release|deploy|publish|ci|infra|server|api|gateway|sdk|security|admin|"
                      r"session|account|identity|sign|cert|tls|ssl)", re.I)


def _repo_value(full: str) -> int:
    return len(VALUE_RE.findall(full)) * 5


def _impact_score(r: dict) -> int:
    """Rank a repo by how likely a finding in it pays: popularity + activity (proxies for
    'actually deployed / consumed by Meta') plus security-relevant name keywords. Computed during
    the org crawl where full metadata is available; stored in state['repo_value']."""
    stars = int(r.get("stargazers_count") or 0)
    forks = int(r.get("forks_count") or 0)
    s = _repo_value(r.get("full_name", ""))          # name keywords (auth/token/server/...)
    s += min(stars // 100, 25)                        # popularity (capped)
    s += min(forks // 50, 10)
    days = days_since(r.get("pushed_at"))             # recency = actively maintained/deployed
    if days <= 30:
        s += 12
    elif days <= 90:
        s += 6
    return s


def parse_args():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--offline", action="store_true", help="no GitHub API / network (use with --local-target)")
    ap.add_argument("--local-target", action="append", default=[], metavar="PATH=owner/name",
                    help="scan an existing local checkout instead of cloning (repeatable)")
    ap.add_argument("--full", action="store_true", help="ignore saved state and rescan everything as baseline")
    ap.add_argument("--no-issues", action="store_true", help="do not open GitHub Issues")
    ap.add_argument("--skip-orgs", action="store_true", help="skip org-wide workflow watch")
    ap.add_argument("--skip-clones", action="store_true", help="skip cloning targets.toml repos")
    ap.add_argument("--skip-variants", action="store_true")
    ap.add_argument("--ai", choices=["groq", "ollama", "none", "github"], help="override [ai] provider")
    ap.add_argument("--date", default=dt.date.today().isoformat())
    ap.add_argument("--ai-selftest", action="store_true", help="send one test request to the AI and exit")
    ap.add_argument("--no-aimed", action="store_true", help="skip the aimed AI read after the backlog")
    ap.add_argument("--light-recheck", action="store_true",
                    help="weekly light recheck: names, domains, buckets, docs sites and packages of every repo, no download")
    ap.add_argument("--backlog", action="store_true", help="also deep-scan in-scope repos not yet scanned (existing code)")
    return ap.parse_args()


def days_since(iso: str | None) -> float:
    if not iso:
        return 1e9
    try:
        t = dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return 1e9
    return (dt.datetime.now(dt.timezone.utc) - t).total_seconds() / 86400


# ---------------------------------------------------------------- org watch
def org_watch(api: GitHub, cfg: dict, state: dict, targets: dict, meta: dict, file_texts: dict,
              wf_tmp: Path) -> list[Finding]:
    out: list[Finding] = []
    gen = cfg.get("general", {})
    max_inactive = int(gen.get("max_inactive_days", 180))
    budget = int(gen.get("max_workflow_repos_with_pat", 600) if os.environ.get("SCAN_PAT")
                 else gen.get("max_workflow_repos_per_run", 150))
    org_repos = state.setdefault("org_repos", {})
    pushed = state.setdefault("pushed", {})
    wf_sha = state.setdefault("wf_sha", {})
    per_org = int(gen.get("max_repos_per_org", 800))   # cap huge orgs to the freshest N
    todo = []
    backfill = not state.get("wf_uses_done")   # one-time: record action refs for repo-jacking checks
    wf_uses = state.setdefault("wf_uses", {})
    backfilled = set(state.setdefault("wf_backfilled", []))
    for org in cfg.get("orgs", {}).get("watch", []):
        repos = api.org_repos(org, limit=per_org)
        # how many repos each org listing gave (no finding data): shows a broken listing at a glance
        state.setdefault("org_list", {})[org] = {"repos": len(repos or []), "status": api.last_status,
                                                 "sources": dict(getattr(api, "list_sources", {}) or {}),
                                                 "date": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")}
        if not repos:
            meta["errors"].append(f"could not list repos for org {org} ({api.disabled_reason or 'empty'})")
            continue
        names = {r["full_name"] for r in repos}
        known = set(org_repos.get(org, []))
        if known:
            for r in repos:
                if r["full_name"] not in known and not r.get("fork") and not r.get("archived"):
                    meta["new_repos"].append(r["full_name"])
        org_repos[org] = sorted(names)
        dr_done = state.get("deepread_done", [])
        repo_value = state.setdefault("repo_value", {})
        for r in repos:
            if r.get("archived") or r.get("fork") or r.get("disabled"):
                continue
            repo_value[r["full_name"]] = _impact_score(r)   # impact rank for backlog ordering
            if days_since(r.get("pushed_at")) > max_inactive:
                continue
            # a repo with new commits since we last saw it must be re-scanned: drop it from the
            # "done" set so the backlog re-picks it (otherwise coverage freezes after one sweep).
            if (pushed.get(r["full_name"]) not in (None, r.get("pushed_at"))
                    and r["full_name"] in dr_done):
                dr_done.remove(r["full_name"])
            if pushed.get(r["full_name"]) == r.get("pushed_at") and \
                    (not backfill or r["full_name"] in backfilled):
                continue
            todo.append(r)
    todo.sort(key=lambda r: r.get("pushed_at") or "", reverse=True)
    for r in todo[:budget]:
        full = r["full_name"]
        first_time = full not in pushed
        files = api.workflow_files(full)
        complete = not api.disabled_reason
        for wf in files:
            key = f"{full}/{wf['path']}"
            if wf_sha.get(key) == wf.get("sha") and key in wf_uses:
                continue
            text = api.file_text(full, wf["path"])
            if text is None:
                complete = False
                continue
            changed = key in wf_sha  # existed before with a different sha
            new_file = not first_time and key not in wf_sha
            wf_sha[key] = wf.get("sha")
            meta["workflows"] += 1
            if changed or new_file:
                meta["changed_workflows"].append(f"https://github.com/{full}/blob/HEAD/{wf['path']}")
            fs = ci.analyze_workflow(full, wf["path"], text, commit=r.get("default_branch", "HEAD"))
            state.setdefault("wf_uses", {})[key] = [list(u) for u in ci.extract_uses(text)]
            # zizmor on downloaded copies
            d = wf_tmp / full.replace("/", "__") / ".github" / "workflows"
            d.mkdir(parents=True, exist_ok=True)
            (d / wf["name"]).write_text(text, encoding="utf-8")
            for f in fs:
                f.new_code = changed or new_file or full in meta["new_repos"]
                file_texts[(full, wf["path"])] = text
            out.extend(fs)
        if complete and not api.disabled_reason:
            pushed[full] = r.get("pushed_at")
            if backfill and full not in backfilled:
                backfilled.add(full)
                state["wf_backfilled"].append(full)
        if api.disabled_reason:
            break
    if backfill and len(todo) <= budget and not api.disabled_reason:
        state["wf_uses_done"] = True
        state.pop("wf_backfilled", None)
    if len(todo) > budget:
        meta["errors"].append(f"workflow watch: {len(todo) - budget} repos deferred to next run (API budget)")
    # zizmor over all downloaded workflows
    if tools.have("zizmor"):
        for repo_dir in wf_tmp.iterdir() if wf_tmp.exists() else []:
            full = repo_dir.name.replace("__", "/", 1)
            for f in tools.run_zizmor(full, repo_dir / ".github" / "workflows", repo_dir, "HEAD"):
                f.new_code = any(full in w and w.endswith(f.path) for w in meta["changed_workflows"])
                wf_file = repo_dir / f.path
                if wf_file.is_file():
                    lines = read_lines(wf_file)
                    from scanner.common import snippet_around
                    f.snippet = snippet_around(lines, f.line)
                    file_texts.setdefault((full, f.path), "\n".join(lines) + "\n")
                out.append(f)
    return out


# ---------------------------------------------------------------- clone scans
def _disk_ok(dest: Path, need_gb: float, full: str) -> bool:
    """False when the disk holding dest has less than need_gb free, so a clone can't fill it up."""
    p = dest
    while not p.exists() and p != p.parent:
        p = p.parent
    try:
        free = shutil.disk_usage(p).free / 2**30
    except OSError:
        return True
    if free < need_gb:
        log(f"low disk ({free:.1f} GB free < {need_gb:g}); skipped clone of {full}")
        return False
    return True


def _repo_size_mb(full: str) -> float | None:
    """GitHub's size for the repo (whole history, so an upper bound for a --depth 1 copy)."""
    import urllib.request
    tok = os.environ.get("SCAN_PAT") or os.environ.get("GITHUB_TOKEN") or ""
    req = urllib.request.Request(f"https://api.github.com/repos/{full}",
                                 headers={"Accept": "application/vnd.github+json", "User-Agent": "bugbounty-scan",
                                          **({"Authorization": f"Bearer {tok}"} if tok else {})})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return float(json.loads(r.read()).get("size") or 0) / 1024
    except Exception:  # noqa: BLE001
        return None


def _dir_mb(p: Path) -> float:
    total = 0
    for f in p.rglob("*"):
        try:
            if f.is_file() and not f.is_symlink():
                total += f.stat().st_size
        except OSError:
            pass
    return total / 2**20


# why the last clone_repo call failed, in plain words, for state["scan_errors"] (was always empty)
LAST_CLONE_ERR = ""
GIT_SAFE = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
            "-c", "core.symlinks=false"]   # a repo's symlink (e.g. to /proc/self/environ) stays a text file


def _clone_fail(reason: str) -> bool:
    global LAST_CLONE_ERR
    LAST_CLONE_ERR = reason[:80]
    return False


def _sparse_escape(path: str) -> str:
    """A path as a literal sparse-checkout (gitignore-style) pattern."""
    out = "".join("\\" + ch if ch in "*?[]\\!#" else ch for ch in path)
    if out.endswith(" "):
        out = out[:-1] + "\\ "
    return "!/" + out


def clone_slim(full: str, dest: Path, timeout: int) -> tuple[bool, int]:
    """Shallow clone that leaves out files over SLIM_BLOB_LIMIT (default 2m), for repos whose full
    download fails (too slow or too big). Returns (ok, number of files left out). Files semgrep
    reads are under 1.5 MB anyway; the big ones are mostly models, data and images. The left-out
    files are excluded from the checkout, so git never downloads them later."""
    shutil.rmtree(dest, ignore_errors=True)
    limit = os.environ.get("SLIM_BLOB_LIMIT") or "2m"
    p = run([*GIT_SAFE, "clone", "--depth", "1", "--no-tags", "--single-branch", "--quiet",
             f"--filter=blob:limit={limit}", "--no-checkout",
             f"https://github.com/{full}.git", str(dest)], timeout=timeout, peak="git-clone")
    if p.returncode != 0:
        _clone_fail("small download failed too: " + ("took too long" if p.returncode == 124
                                                    else p.stderr.strip()[-60:]))
        return False, 0
    missing = {ln[1:].strip() for ln in run(["git", "rev-list", "--objects", "--missing=print", "HEAD"],
                                            cwd=dest).stdout.splitlines() if ln.startswith("?")}
    left_out = []
    for rec in run(["git", "ls-tree", "-r", "-z", "HEAD"], cwd=dest).stdout.split("\0"):
        meta_part, _, path = rec.partition("\t")
        bits = meta_part.split()
        if len(bits) == 3 and bits[2] in missing and "\n" not in path:
            left_out.append(path)
    info = dest / ".git" / "info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "sparse-checkout").write_text("/*\n" + "".join(_sparse_escape(x) + "\n" for x in left_out),
                                          encoding="utf-8")
    run(["git", "config", "core.sparseCheckout", "true"], cwd=dest)
    # the remote is taken away first, so a file left out can never be fetched by accident
    run(["git", "remote", "remove", "origin"], cwd=dest)
    c = run([*GIT_SAFE, "read-tree", "-mu", "HEAD"], cwd=dest, timeout=timeout)
    if c.returncode != 0:
        _clone_fail("small download could not be unpacked: " + c.stderr.strip()[-50:])
        return False, len(left_out)
    log(f"{full}: downloaded without {len(left_out)} files over {limit}")
    return True, len(left_out)


# Big repos in Meta's listed scope (Dec 28, the owner's choice: check scope first, then size). Only
# files the checks read are downloaded: code, build and dependency files, CI and config. Models,
# images, data, game assets and docs stay on GitHub, so a 2 GB repo is often a few hundred MB here.
CODE_ONLY_PATTERNS = [
    "/.github/",
    *[f"*.{e}" for e in (
        "py", "pyi", "pyx", "js", "jsx", "mjs", "cjs", "ts", "tsx", "vue", "svelte", "html", "htm",
        "go", "java", "kt", "kts", "scala", "groovy", "rb", "php", "rs", "c", "cc", "cpp", "cxx", "h",
        "hh", "hpp", "cs", "swift", "m", "mm", "sh", "bash", "zsh", "ps1", "bat", "cmd",
        "tf", "tfvars", "hcl", "yml", "yaml", "toml", "cfg", "ini", "conf", "properties", "gradle",
        "xml", "json", "lock", "mod", "sum", "sql", "proto", "graphql", "gemspec",
        "env", "pem", "key", "dockerfile", "bzl", "bazel", "nix", "lua", "pl", "r")],
    "requirements*.txt", "requirements*.in", "constraints*.txt", "CMakeLists.txt",
    "Dockerfile*", "Makefile", "Gemfile", "Pipfile", "Jenkinsfile", "Vagrantfile", "BUILD", "WORKSPACE",
    ".env*", ".npmrc", ".pypirc", ".yarnrc*",
]
# Big repos, first try (Dec 28): everything except media, models and 3D/CAD assets, which no check
# reads. Docs, text and archives stay, so the secret scanners see as much as in a full download.
ASSET_EXTS = ("png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "webp", "ico", "icns", "psd", "xcf", "exr",
              "hdr", "dds", "ktx", "ktx2", "mp4", "mov", "avi", "mkv", "webm", "m4v", "mp3", "wav", "flac",
              "ogg", "m4a", "aac", "h5", "hdf5", "pt", "pth", "ckpt", "safetensors", "onnx", "pb", "tflite",
              "npy", "npz", "parquet", "arrow", "feather", "tfrecord", "glb", "fbx", "obj", "stl", "stp",
              "step", "ply", "usd", "usda", "usdc", "usdz", "uasset", "umap", "blend", "3ds", "dae",
              "woff", "woff2", "ttf", "otf", "pdf", "mdb", "lmdb")
ASSETS_OUT_PATTERNS = ["/*", *[f"!*.{e}" for e in ASSET_EXTS], *[f"!*.{e.upper()}" for e in ASSET_EXTS]]
LAST_CLONE_TOO_BIG = False      # the last clone_repo failure was about size (for the GitHub-only checks)
LAST_CLONE_MODE = ""            # how the last clone_repo downloaded: full, without-assets, code-only, slim


def repo_in_scope(full: str) -> bool:
    """The repo's org is on Meta's listed scope (config [scope].listed_orgs)."""
    from scanner.checklist import listed_orgs
    return full.split("/", 1)[0].lower() in {o.lower() for o in listed_orgs()}


def clone_code_only(full: str, dest: Path, timeout: int, max_mb: float) -> bool:
    global LAST_CLONE_MODE
    LAST_CLONE_MODE = "code-only"
    return clone_sparse(full, dest, timeout, max_mb, CODE_ONLY_PATTERNS, "code and config only")


def clone_without_assets(full: str, dest: Path, timeout: int, max_mb: float) -> bool:
    global LAST_CLONE_MODE
    LAST_CLONE_MODE = "without-assets"
    return clone_sparse(full, dest, timeout, max_mb, ASSETS_OUT_PATTERNS, "without media, models or 3D assets")


def clone_sparse(full: str, dest: Path, timeout: int, max_mb: float, patterns: list[str], what: str) -> bool:
    """Shallow clone that fetches no file contents up front (--filter=blob:none), then checks out
    only the files the patterns allow, so git downloads just those. The remote is removed
    afterwards, so nothing else can be fetched later."""
    shutil.rmtree(dest, ignore_errors=True)
    p = run([*GIT_SAFE, "clone", "--depth", "1", "--no-tags", "--single-branch", "--quiet",
             "--filter=blob:none", "--no-checkout", f"https://github.com/{full}.git", str(dest)],
            timeout=timeout, peak="git-clone")
    if p.returncode != 0:
        return _clone_fail("filtered download failed: " + ("took too long" if p.returncode == 124
                                                           else p.stderr.strip()[-60:]))
    info = dest / ".git" / "info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "sparse-checkout").write_text("".join(x + "\n" for x in patterns), encoding="utf-8")
    run(["git", "config", "core.sparseCheckout", "true"], cwd=dest)
    run(["git", "config", "core.sparseCheckoutCone", "false"], cwd=dest)
    c = run([*GIT_SAFE, "read-tree", "-mu", "HEAD"], cwd=dest, timeout=timeout, peak="git-clone")
    run(["git", "remote", "remove", "origin"], cwd=dest)
    if c.returncode != 0:
        shutil.rmtree(dest, ignore_errors=True)
        return _clone_fail("filtered download could not be unpacked: " +
                           ("took too long" if c.returncode == 124 else c.stderr.strip()[-50:]))
    mb = _dir_mb(dest)
    if mb > max_mb:
        shutil.rmtree(dest, ignore_errors=True)
        return _clone_fail(f"{what} is {mb:.0f} MB, over the {max_mb:g} MB big-repo limit")
    log(f"{full}: big repo; downloaded {what} ({mb:.0f} MB)")
    return True


def clone_repo(full: str, dest: Path, in_scope: bool = False) -> bool:
    global LAST_CLONE_ERR, LAST_CLONE_TOO_BIG, LAST_CLONE_MODE
    LAST_CLONE_ERR = ""
    LAST_CLONE_TOO_BIG = False
    LAST_CLONE_MODE = "full"
    ok = _clone_repo(full, dest, in_scope)
    if not ok:
        LAST_CLONE_MODE = "failed"
    if not ok and not LAST_CLONE_TOO_BIG:
        LAST_CLONE_TOO_BIG = any(w in LAST_CLONE_ERR for w in ("over the", "size limit", "took", "took too long"))
    return ok


def _clone_repo(full: str, dest: Path, in_scope: bool) -> bool:
    global LAST_CLONE_TOO_BIG, LAST_CLONE_MODE
    if not _disk_ok(dest, float(os.environ.get("MIN_FREE_GB_CLONE") or 3), full):
        return _clone_fail("not enough free disk space")
    # laptop runs (Dec 26): a repo whose full download fails or is too big gets one more try
    # without its files over 2 MB, instead of never being scanned
    # Dec 28 (owner's choice): every big repo gets the code-only download, in scope or not, since it
    # is small (a 1.8 GB repo came to 173 MB in 10 s); leads outside Meta's listed orgs are still
    # capped and marked "ask Meta first" by the scoring and checklist
    big_mb = float(os.environ.get("BIG_REPO_MB") or 0)
    big_ok = big_mb > 0
    slim_ok = os.environ.get("CLONE_SLIM_RETRY") == "1" or big_ok
    timeout = int(os.environ.get("CLONE_TIMEOUT_S") or 400)
    # laptop runs (Dec 23): MAX_REPO_MB skips huge repos so one can't fill the disk
    max_mb = float(os.environ.get("MAX_REPO_MB") or 0)
    go_slim, why = False, ""
    if max_mb:
        size = _repo_size_mb(full)
        if big_ok and size is not None and size > max_mb:
            # Dec 28: a full download of such a repo peaked at 1 GB of RAM and 46 s before the
            # filtered one; go straight to the filtered download instead
            why = f"{size:.0f} MB on GitHub, over the {max_mb:g} MB limit"
            log(f"{full}: {why}; skipping the full download")
            go_slim = True
        elif size is not None and size > max_mb * 3:   # history inflates it; the checkout is much smaller
            log(f"skipped clone of {full}: {size:.0f} MB on GitHub, over the {max_mb:g} MB limit")
            why = f"{size:.0f} MB on GitHub, over the limit"
            if not slim_ok:
                return _clone_fail(why)
            go_slim = True
    if not go_slim:
        # --depth 1: download the tree+blobs at HEAD once, so file reads (semgrep + deep-read) are
        # local. blob:none made every file read a separate network fetch -> very slow for this workload.
        p = run([*GIT_SAFE, "clone", "--depth", "1", "--no-tags", "--single-branch", "--quiet",
                 f"https://github.com/{full}.git", str(dest)], timeout=timeout, peak="git-clone")
        if p.returncode != 0:
            log(f"clone failed {full}: {p.stderr.strip()[-200:]}")
            why = f"download took over {timeout} s" if p.returncode == 124 else \
                "download failed: " + p.stderr.strip()[-60:]
            if not slim_ok:
                return _clone_fail(why)
            go_slim = True
        elif max_mb and dest.exists() and _dir_mb(dest) > max_mb:
            log(f"skipped {full}: checkout over the {max_mb:g} MB limit; copy deleted")
            shutil.rmtree(dest, ignore_errors=True)
            why = "checkout over the size limit"
            if not slim_ok:
                return _clone_fail(why)
            go_slim = True
        else:
            return True
    if big_ok:
        # in Meta's listed scope: download code only, with a higher limit, when the disk has room
        if not _disk_ok(dest, float(os.environ.get("MIN_FREE_GB_BIG") or 6), full):
            LAST_CLONE_TOO_BIG = True
            return _clone_fail(f"{why}; not enough free disk for a big repo")
        log(f"{full}: {why}; filtered download{'' if in_scope else ' (outside the listed scope)'}")
        if clone_without_assets(full, dest, timeout, big_mb):
            return True
        if "over the" not in LAST_CLONE_ERR:
            return False
        return clone_code_only(full, dest, timeout, big_mb)
    log(f"{full}: {why}; trying again without files over 2 MB")
    LAST_CLONE_MODE = "slim"
    ok, _ = clone_slim(full, dest, timeout)
    if not ok:
        shutil.rmtree(dest, ignore_errors=True)
        return False
    if max_mb and _dir_mb(dest) > max_mb:
        shutil.rmtree(dest, ignore_errors=True)
        return _clone_fail("still over the size limit without big files")
    return True


# Dependency files only, read straight from GitHub (Dec 28): for a repo too big to download, the
# unclaimed-package checks (the kind of bug #204 was) still run, with no clone. A few API calls and
# one small download per file.
REMOTE_DEP_NAMES = ("pyproject.toml", "package.json", "setup.py", "Cargo.toml", "Gemfile", "go.mod")
REMOTE_DEP_MAX_FILES = 60


def _is_dep_file(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    if "node_modules/" in path or "/vendor/" in f"/{path}" or "third_party/" in path:
        return False
    return (name.startswith("requirements") and name.endswith((".txt", ".in"))) or \
        name in REMOTE_DEP_NAMES or name.endswith(".gemspec") or _is_docs_file(path)


def _is_docs_file(path: str) -> bool:
    """The docs-site settings docsite.py reads (Dec 28). Sphinx's conf.py only at the top or in docs/."""
    name = path.rsplit("/", 1)[-1]
    if name == "conf.py":
        return path.count("/") <= 2 and (path == "conf.py" or path.split("/")[0] in ("doc", "docs", "website"))
    return name == "CNAME" or name in ("mkdocs.yml", "mkdocs.yaml", "_config.yml", "_config.yaml", "book.toml") \
        or bool(re.fullmatch(r"docusaurus\.config\.(js|ts|mjs|cjs)", name))


def _fetch_raw(full: str, sha: str, path: str) -> str | None:
    import urllib.parse
    import urllib.request
    url = f"https://raw.githubusercontent.com/{full}/{sha}/{urllib.parse.quote(path)}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "bugbounty-scan"}),
                                    timeout=20) as r:
            return r.read(1_000_001).decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return None


def remote_dep_check(api, full: str, state: dict, meta: dict, file_texts: dict) -> list[Finding]:
    """depconf + supplyext on a repo's dependency files, fetched from GitHub without a clone."""
    repo = api.repo(full) if api else None
    branch = (repo or {}).get("default_branch") if isinstance(repo, dict) else None
    if not branch:
        return []
    commit = api.get(f"/repos/{full}/commits/{branch}")
    sha = commit.get("sha") if isinstance(commit, dict) else None
    if not sha:
        return []
    done = state.setdefault("remote_deps_done", {})
    if done.get(full) == sha:
        log(f"{full}: dependency files unchanged since the last GitHub-only check")
        return []
    return _remote_files_check(api, full, sha, state, meta, file_texts)


def _remote_files_check(api, full: str, sha: str, state: dict, meta: dict, file_texts: dict,
                        light: bool = False) -> list[Finding]:
    """The name checks on a repo's dependency and docs-site files, read from GitHub (no clone).
    light=True is the weekly recheck: names are looked up again even if they existed last time."""
    done = state.setdefault("remote_deps_done", {})
    tree = api.get(f"/repos/{full}/git/trees/{sha}?recursive=1")
    items = tree.get("tree") if isinstance(tree, dict) else None
    if not isinstance(items, list):
        return []
    paths = [t["path"] for t in items if isinstance(t, dict) and t.get("type") == "blob"
             and isinstance(t.get("path"), str) and int(t.get("size") or 0) <= 1_000_000 and _is_dep_file(t["path"])]
    paths = sorted(paths, key=lambda x: (x.count("/"), x))[:REMOTE_DEP_MAX_FILES]
    if not paths:
        done[full] = sha
        log(f"{full}: no dependency files to check on GitHub")
        return []
    out: list[Finding] = []
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        got = []
        for rel in paths:
            if ".." in rel.split("/") or rel.startswith("/"):
                continue
            text = _fetch_raw(full, sha, rel)
            if text is None:
                continue
            fp = root / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(text, encoding="utf-8")
            got.append(rel)
        if not got:
            return []
        cache = {} if light else state.setdefault("pkg_exists", {})
        budget = meta.setdefault("_light_budget" if light else "_dep_budget", [400])
        out += depconf.check(full, root, got, got, sha, cache, budget)
        if not meta.get("_offline"):
            out += supplyext.check(full, root, got, got, sha, cache, budget)
            out += extra_checks(full, root, got, [t["path"] for t in items if isinstance(t, dict)
                                                  and t.get("type") == "blob" and isinstance(t.get("path"), str)],
                                sha, state, budget, recheck=light)
        for f in out:
            fp = root / f.path
            if fp.is_file():
                file_texts[(full, f.path)] = "\n".join(read_lines(fp)) + "\n"
        if budget[0] > 0:
            done[full] = sha
    log(f"{full}: too big to download; checked {len(got)} dependency files on GitHub, {len(out)} findings")
    return out


def clone_repo_full(full: str, dest: Path, timeout: int = 600) -> bool:
    """Full-history clone of the default branch (no --depth), for git-history secret scanning."""
    if not _disk_ok(dest, float(os.environ.get("MIN_FREE_GB_FULLCLONE") or 8), full):
        return False
    max_mb = float(os.environ.get("MAX_REPO_MB") or 0)
    if max_mb:
        size = _repo_size_mb(full)
        if size is not None and size > max_mb:
            log(f"skipped history scan of {full}: {size:.0f} MB with history, over the {max_mb:g} MB limit")
            return False
    p = run(["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
             "-c", "core.symlinks=false",
             "clone", "--no-tags", "--single-branch", "--quiet",
             f"https://github.com/{full}.git", str(dest)], timeout=timeout, peak="git-clone-history")
    if p.returncode != 0:
        log(f"full clone failed {full}: {p.stderr.strip()[-200:]}")
    return p.returncode == 0


def history_secret_scan(cfg: dict, state: dict, meta: dict, work: Path) -> list[Finding]:
    """Bounded, rotating full-git-history secret scan. Each run full-clones a few not-yet-scanned
    eligible repos and runs TruffleHog git mode (finds secrets deleted from HEAD but live in history).
    Rotates via state['history_scanned']; resets the set once every eligible repo has been scanned."""
    gen = cfg.get("general", {})
    n = int(os.environ.get("HISTORY_REPOS_PER_RUN") or gen.get("history_repos_per_run", 1))
    if n <= 0:
        return []
    eligible = {o.lower() for o in cfg.get("scope", {}).get("eligible_orgs", [])}
    if os.environ.get("ORGS"):        # this pipeline's own orgs only (see the backlog)
        eligible &= {o.lower() for o in cfg.get("orgs", {}).get("watch", [])}
    all_repos = [r for org in state.get("org_repos", {}) if org.lower() in eligible
                 for r in state["org_repos"][org]]
    if not all_repos:
        return []
    done = set(state.setdefault("history_scanned", []))
    todo = [r for r in all_repos if r not in done]
    if not todo:                      # full sweep complete -> start over (catch newly-added secrets)
        state["history_scanned"] = []
        todo = list(all_repos)
    todo.sort(key=_repo_value, reverse=True)
    out: list[Finding] = []
    for full in todo[:n]:
        dest = work / "histclones" / full.replace("/", "__")
        # marked before the heavy work: a repo too big to finish in a batch is not retried forever
        state["history_scanned"].append(full)
        save_json(STATE_FILE, state)
        if clone_repo_full(full, dest):
            hits = tools.run_trufflehog_git(full, dest)
            out += hits
            meta.setdefault("history_scanned", []).append(f"{full} ({len(hits)} hist-secret hits)")
        shutil.rmtree(dest, ignore_errors=True)
    return out


_SERVERISH = re.compile(r"(server|provider|api|route|handler|auth|tool|endpoint|webhook|upload|exec|deserial|pickle)", re.I)


def _deepread_files(full: str, path: Path, files: list, head: str, deepreader,
                    file_texts: dict, state: dict, use_cursor: bool) -> tuple[list, bool]:
    """Deep-read code files in `files`. Returns (findings, finished_all).

    finished_all is True when every eligible file was read (or there was nothing to do /
    deep-read is off). When False (quota/limit hit mid-way), the caller must NOT mark the
    repo done, so it resumes next run. With use_cursor, progress for (repo, head) is saved
    in state['dr_cursor'] so a repo with many files is covered across runs instead of
    restarting from the top each time."""
    out: list = []
    # AI detection is off in the report-writer pivot (deepread.detect=false); treat as "nothing to do"
    if deepreader is None or not getattr(deepreader, "enabled", False) or not getattr(deepreader, "detect", False):
        return out, True
    code = sorted([f for f in files if Path(f).suffix.lower() in deepread_mod.CODE_EXT
                   and not codechecks.is_test_like(f)])
    order = lambda f: (0 if _SERVERISH.search(f) else 1, f)   # noqa: E731
    code.sort(key=order)
    cur = state.setdefault("dr_cursor", {})
    rec = cur.get(full) if use_cursor else None
    # Dec 28: the cursor keeps its place across new commits (it was reset to the top whenever the
    # repo changed, so an often-updated repo re-read its first files and never finished). It
    # remembers the last file read, so files added or removed since don't shift it.
    if rec and isinstance(rec.get("last"), list) and len(rec["last"]) == 2:
        last = (rec["last"][0], rec["last"][1])
        start = sum(1 for f in code if order(f) <= last)
    else:
        start = rec["n"] if (rec and rec.get("head") == head) else 0
    i = start
    while i < len(code):
        if deepreader.files_done >= deepreader.max_files or deepreader.exhausted():
            break
        rel = code[i]
        fp = path / rel
        try:
            if fp.stat().st_size <= deepreader.max_bytes * 2:
                out += deepreader.scan_file(full, rel, "\n".join(read_lines(fp)), head)
        except OSError:
            pass
        i += 1
    finished = i >= len(code)
    if use_cursor:
        if finished:
            cur.pop(full, None)
        elif i > 0:
            cur[full] = {"head": head, "n": i, "last": list(order(code[i - 1]))}
        else:
            cur[full] = {"head": head, "n": 0}
    for f in out:
        f.commit = f.commit or head
        fp = path / f.path
        if (full, f.path) not in file_texts and fp.is_file() and fp.stat().st_size < 300_000:
            file_texts[(full, f.path)] = "\n".join(read_lines(fp)) + "\n"
    return out, finished


def extra_checks(full: str, root: Path, changed: list[str], all_files: list[str], commit: str, state: dict,
                 budget: list[int], recheck: bool = False) -> list[Finding]:
    """Dec 28: docs-site addresses someone else could claim, and what the repo's published npm /
    PyPI packages ship. Network lookups only; a failure in one never stops the scan."""
    out: list[Finding] = []
    for name, fn in (("docsite", lambda: docsite.check(full, root, changed, commit, state, budget,
                                                       ignore_ok=recheck)),
                     ("pubpkg", lambda: pubpkg.check(full, root, all_files, commit, state, budget))):
        try:
            out += fn()
        except Exception as e:  # noqa: BLE001
            log(f"{full}: {name} check error {e.__class__.__name__}: {str(e)[:120]}")
    return out


def light_recheck(api, cfg: dict, state: dict, meta: dict, file_texts: dict, finish) -> int:
    """Dec 28, weekly light recheck: a package name, domain, bucket or docs-site address that was
    taken when a repo was scanned can lapse later with no change to the repo. This reads only each
    repo's dependency and docs-site files from GitHub (no download, no CodeQL, no AI) and looks the
    names up again. Least recently checked repos first; bounded by repos, lookups and time."""
    eligible = {o.lower() for o in cfg.get("scope", {}).get("eligible_orgs", [])}
    split = bool(os.environ.get("ORGS"))
    mine = {o.lower() for o in cfg.get("orgs", {}).get("watch", [])} if split else eligible
    repos = sorted({r for org, v in (state.get("org_repos") or {}).items()
                    if org.lower() in eligible and org.lower() in mine for r in v})
    done = state.setdefault("light_done", {})
    repos.sort(key=lambda r: done.get(r, 0))
    cap = int(os.environ.get("LIGHT_MAX_REPOS") or 900)
    limit_s = int(os.environ.get("BATCH_SECONDS") or 1500)
    meta["_light_budget"] = [int(os.environ.get("LIGHT_LOOKUPS") or 4000)]
    t0, n = time.time(), 0
    for full in repos[:cap]:
        if time.time() - t0 > limit_s or meta["_light_budget"][0] <= 0:
            break
        sha = remote_head(full)
        if not sha:
            continue
        try:
            finish(_remote_files_check(api, full, sha, state, meta, file_texts, light=True))
        except Exception as e:  # noqa: BLE001
            log(f"{full}: light recheck error {e.__class__.__name__}: {str(e)[:120]}")
            continue
        done[full] = time.time()
        n += 1
        if n % 25 == 0:
            save_json(STATE_FILE, state)
    meta["light_checked"] = n
    log(f"light recheck: {n} repos looked at again ({len(repos)} in all)")
    return n


KEY_RULES = {"secret.private-key", "secret.gitleaks-private-key", "secret.embedded-key"}


def variant_seeds() -> list[str]:
    """Code lines of confirmed bugs, one per line, from VARIANT_SEEDS_FILE (the laptop points it at
    variant_seeds.txt in the private repo). Lines starting with # are notes."""
    path = os.environ.get("VARIANT_SEEDS_FILE")
    if not path:
        return []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")][:30]


def aimed_pass(api, cfg: dict, state: dict, meta: dict, deepreader, file_texts: dict, finish,
               limit_s: float | None = None) -> int:
    """Dec 28, the aimed AI read (scanner/aimed.py): the riskiest files of each repo, read with a
    checklist for their kind, straight from GitHub (one tree call per repo, raw files, no download).
    A file is read again only when it changes. Listed orgs first, then by value. Returns files read."""
    acfg = cfg.get("aimed", {})
    if not acfg.get("enabled", True) or deepreader is None or not getattr(deepreader, "enabled", False) or api is None:
        return 0
    eligible = {o.lower() for o in cfg.get("scope", {}).get("eligible_orgs", [])}
    split = bool(os.environ.get("ORGS"))
    mine = {o.lower() for o in cfg.get("orgs", {}).get("watch", [])} if split else eligible
    from scanner.checklist import listed_orgs
    listed = listed_orgs()
    rv = state.get("repo_value", {})
    aside = set(state.get("scan_set_aside", {}) or {})
    repos = sorted({r for org, v in (state.get("org_repos") or {}).items()
                    if org.lower() in eligible and org.lower() in mine for r in v} - aside,
                   key=lambda r: (r.split("/")[0].lower() in listed, rv.get(r, 0)), reverse=True)
    done = state.setdefault("aimed_done", {})        # repo -> head whose risky files are all read
    seen = state.setdefault("aimed_read", {})        # repo -> {path: blob sha read (or skipped)}
    per_repo = int(acfg.get("files_per_repo", 6))
    max_fetch = int(acfg.get("max_fetch", 60))
    big_pts, small_pts = int(acfg.get("big_model_points", 10)), int(acfg.get("small_model_points", 6))
    max_chars = int(acfg.get("max_chars", 14000))
    if limit_s is None:
        limit_s = int(os.environ.get("BATCH_SECONDS") or 1500)
    t0, n_read, n_repos = time.time(), 0, 0
    for full in repos:
        if time.time() - t0 > limit_s or not (deepreader.can_read("big") or deepreader.can_read("small")):
            break
        # the last scanned version: when the aimed read already covered it, nothing to ask GitHub
        # (a changed repo is rescanned by the backlog first, which moves heads on)
        known = (state.get("heads") or {}).get(full)
        if known and done.get(full) == known:
            continue
        head = remote_head(full)
        if not head or done.get(full) == head:
            continue
        tree = api.get(f"/repos/{full}/git/trees/{head}?recursive=1")
        items = tree.get("tree") if isinstance(tree, dict) else None
        if not isinstance(items, list):
            continue
        n_repos += 1
        mem = seen.setdefault(full, {})
        ranked = []
        for _pts, path, sha, _size in aimed.pick(items, max_fetch):
            if mem.get(path) == sha or ".." in path.split("/"):
                continue
            text = _fetch_raw(full, head, path)
            if text is None:
                continue
            pts, kind, hits = aimed.content_score(path, text)
            if pts < small_pts:
                mem[path] = sha                       # not risky enough to spend tokens on
                continue
            ranked.append((pts, path, sha, kind, hits, text))
        ranked.sort(key=lambda x: -x[0])
        left = 0
        for pts, path, sha, kind, hits, text in ranked:
            tier = "big" if pts >= big_pts else "small"
            if n_read >= deepreader.max_files or time.time() - t0 > limit_s:
                left += 1
                continue
            if sum(1 for x in ranked if mem.get(x[1]) == x[2]) >= per_repo or not deepreader.can_read(tier):
                left += 1
                continue
            body = aimed.windows(text, hits, max_chars)
            found = deepreader.scan_file(full, path, text, head, user=aimed.prompt_for(full, path, kind, body), tier=tier)
            for f in found:
                f.evidence["aimed"] = {"kind": kind, "points": pts, "model_tier": tier}
            file_texts[(full, path)] = text
            finish(found)
            mem[path] = sha
            n_read += 1
        if not left:
            done[full] = head
        save_json(STATE_FILE, state)
    meta["aimed_read"] = n_read
    log(f"aimed read: {n_read} risky files read in {n_repos} repos")
    return n_read


def remote_head(full: str) -> str | None:
    """The repo's newest commit on GitHub, from one small git request (no download)."""
    p = run([*GIT_SAFE, "ls-remote", f"https://github.com/{full}.git", "HEAD"], timeout=30)
    sha = p.stdout.split()[0] if p.returncode == 0 and p.stdout.split() else ""
    return sha if re.fullmatch(r"[0-9a-f]{40}", sha) else None


def nothing_to_do_without_download(full: str, state: dict, deepreader) -> bool:
    """True when downloading the repo now could change nothing: same commit as last scan, its
    dependency check done, and no deep-read budget left this batch to carry its deep-read on."""
    old = state.get("heads", {}).get(full)
    if not old or full not in state.get("depconf_done", []):
        return False
    can_read = (deepreader is not None and getattr(deepreader, "enabled", False)
                and getattr(deepreader, "detect", False)
                and deepreader.files_done < deepreader.max_files and not deepreader.exhausted())
    if can_read:
        return False
    return remote_head(full) == old


def _fetch_commit(path: Path, sha: str) -> bool:
    """Fetch one commit (depth 1) from the clone's origin, if it still has one."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha or ""):
        return False
    if "origin" not in run(["git", "remote"], cwd=path).stdout.split():
        return False
    p = run([*GIT_SAFE, "fetch", "-q", "--depth=1", "--no-tags", "origin", sha], cwd=path, timeout=120,
            peak="git-fetch")
    return p.returncode == 0


def scan_checkout(full: str, path: Path, state: dict, full_rescan: bool, meta: dict,
                  file_texts: dict, deepreader=None) -> list[Finding]:
    heads = state.setdefault("heads", {})
    head = run(["git", "rev-parse", "HEAD"], cwd=path).stdout.strip()
    if not head:
        meta["errors"].append(f"{full}: not a git checkout")
        return []
    old = None if full_rescan else heads.get(full)
    dep_done = state.setdefault("depconf_done", [])
    dr_done = state.setdefault("deepread_done", [])
    if old == head:
        meta["_scan_kind"], meta["_scan_files"] = "unchanged", 0
        res: list[Finding] = []
        # deep-read a repo that hasn't had a completed pass yet, even if code is unchanged
        # (e.g. the free AI quota ran out before reaching it on an earlier run)
        if full not in dr_done:
            all_files = [f for f in run(["git", "ls-files"], cwd=path).stdout.splitlines() if (path / f).is_file()]
            dr, finished = _deepread_files(full, path, all_files, head, deepreader, file_texts, state, use_cursor=True)
            res += dr
            if finished:
                dr_done.append(full)
        if full in dep_done:
            if not res:
                log(f"{full}: unchanged since last scan")
            return res
        all_files = [f for f in run(["git", "ls-files"], cwd=path).stdout.splitlines() if (path / f).is_file()]
        res += depconf.check(full, path, all_files, all_files, head, state.setdefault("pkg_exists", {}),
                             meta.setdefault("_dep_budget", [400]))
        if not meta.get("_offline"):     # every check here is a network lookup
            res += supplyext.check(full, path, all_files, all_files, head, state.setdefault("pkg_exists", {}),
                                   meta["_dep_budget"])
            res += extra_checks(full, path, all_files, all_files, head, state, meta["_dep_budget"])
        if meta["_dep_budget"][0] > 0:
            dep_done.append(full)
        for f in res:
            fp = path / f.path
            if fp.is_file():
                file_texts[(full, f.path)] = "\n".join(read_lines(fp)) + "\n"
        return res
    if old and run(["git", "cat-file", "-e", f"{old}^{{commit}}"], cwd=path).returncode != 0:
        # Dec 28: the download is --depth 1, so the last scanned version was never there and every
        # rescan of a changed repo ran as a first scan (all files, all checks, a new deep-read).
        # Fetch just that one commit; only the files that differ come over the network.
        _fetch_commit(path, old)
    if old and run(["git", "cat-file", "-e", f"{old}^{{commit}}"], cwd=path).returncode != 0:
        old = None  # history rewritten, or the old commit can't be fetched
    baseline = old is None
    if baseline:
        files = run(["git", "ls-files"], cwd=path).stdout.splitlines()
    else:
        files = [f for f in run(["git", "diff", "--name-only", "--diff-filter=AMR", old, head],
                                cwd=path).stdout.splitlines() if f]
    files = [f for f in files if (path / f).is_file()]
    log(f"{full}: {'baseline' if baseline else 'incremental'} scan, {len(files)} files")
    meta["_scan_kind"], meta["_scan_files"] = ("first" if baseline else "rescan"), len(files)

    out: list[Finding] = []
    out += codechecks.python_checks(full, path, files, head)
    out += extrachecks.check(full, path, files, head)     # firmware settings, C key bytes, PHP (Dec 28)
    out += (codechecks.secrets_in_tree(full, path, files, head) if baseline
            else codechecks.secrets_in_diff(full, path, old, head))
    for wf in files:
        if wf.startswith(".github/workflows/") and wf.endswith((".yml", ".yaml")):
            wtext = (path / wf).read_text(encoding="utf-8", errors="replace")
            out += ci.analyze_workflow(full, wf, wtext, head)
            state.setdefault("wf_uses", {})[f"{full}/{wf}"] = [list(u) for u in ci.extract_uses(wtext)]
    all_files = files if baseline else run(["git", "ls-files"], cwd=path).stdout.splitlines()
    out += depconf.check(full, path, all_files, files, head, state.setdefault("pkg_exists", {}),
                         meta.setdefault("_dep_budget", [400]))
    if not meta.get("_offline"):         # every check here is a network lookup
        out += supplyext.check(full, path, all_files, files, head, state.setdefault("pkg_exists", {}),
                               meta["_dep_budget"])
        out += extra_checks(full, path, files, all_files, head, state, meta["_dep_budget"])
    out += tools.run_semgrep(full, path, head, None if baseline else files)
    # rescans: only the languages whose files changed (Dec 28: 47 of 81 runs were needed)
    # (deleted files count as changes here: removing a file can change what CodeQL finds)
    touched = None if baseline else (run(["git", "diff", "--name-only", old, head], cwd=path).stdout.splitlines()
                                     or files)
    out += tools.run_codeql(full, path, head, touched)   # gated on CODEQL_ENABLED=1
    out += tools.run_gitleaks(full, path, head, old)
    out += tools.run_trufflehog(full, path, head)
    out += tools.run_osv(full, path, head)
    # (depconfusion.check is not run: depconf.check above covers the same manifests with the
    # test/workspace/path/git filters and line numbers it lacks; running both made duplicate,
    # weaker leads that skipped the strict gate)
    out += tools.run_zizmor(full, path / ".github" / "workflows", path, head)

    # AI deep-read: whole files, not just rule hits. Baseline resumes via cursor across runs
    # (big repos covered over several runs); incremental reads just the changed files.
    dr, dr_finished = _deepread_files(full, path, files, head, deepreader, file_texts, state,
                                      use_cursor=baseline)
    out += dr
    if not baseline and full not in dr_done:
        # the first full deep-read of this repo hasn't finished: carry it on over every file, so
        # rescans reading only the changed files never leave the rest unread
        just_read = set(files)
        every = [f for f in run(["git", "ls-files"], cwd=path).stdout.splitlines()
                 if (path / f).is_file() and f not in just_read]
        seen = {(x.path, x.line, x.rule) for x in out}
        more, dr_finished = _deepread_files(full, path, every, head, deepreader, file_texts, state, use_cursor=True)
        out += [x for x in more if (x.path, x.line, x.rule) not in seen]
    if dr_finished and full not in dr_done:
        dr_done.append(full)

    changed = set(files)
    for f in out:
        f.commit = f.commit or head
        f.new_code = (not baseline) and (f.path in changed or f.source == "gitleaks")
        fp = path / f.path
        if (full, f.path) not in file_texts and fp.is_file() and fp.stat().st_size < 300_000:
            file_texts[(full, f.path)] = "\n".join(read_lines(fp)) + "\n"
    heads[full] = head
    if full not in dep_done and meta.get("_dep_budget", [1])[0] > 0:
        dep_done.append(full)
    meta["scanned"] += 1
    return out


# ---------------------------------------------------------------- repo-jacking
def repojacking_pass(api: GitHub, state: dict, file_texts: dict, meta: dict) -> list[Finding]:
    owners_db = state.setdefault("owner_exists", {})      # owner -> [exists, iso-date]
    wf_uses = state.get("wf_uses", {})
    owners = sorted({u[0].lower() for uses in wf_uses.values() for u in uses})
    today = dt.date.today()
    budget = 150
    for o in owners:
        rec = owners_db.get(o)
        if rec and (today - dt.date.fromisoformat(rec[1])).days < 7:
            continue
        if budget <= 0 or api.disabled_reason:
            break
        budget -= 1
        ex = api.user_exists(o)
        if ex is not None:
            owners_db[o] = [ex, today.isoformat()]
    missing = {o for o, (ex, _) in owners_db.items() if ex is False}
    out: list[Finding] = []
    if not missing:
        return out
    for key, uses in wf_uses.items():
        if not any(u[0].lower() in missing for u in uses):
            continue
        parts = key.split("/", 2)
        full, path = f"{parts[0]}/{parts[1]}", parts[2]
        text = file_texts.get((full, path)) or api.file_text(full, path)
        if not text:
            continue
        file_texts[(full, path)] = text
        for f in ci.repojacking_findings(full, path, text, missing, "HEAD"):
            f.new_code = True
            out.append(f)
    log(f"repo-jacking: {len(owners)} action owners known, {len(missing)} missing, {len(out)} findings")
    return out


def backlog_candidates(state: dict, cfg: dict, targets, new_repos) -> list[str]:
    """Repos still to deep-read, best first: targets.toml, then the crawl ranked by value, then new repos.
    A pipeline given its own orgs (ORGS) works only through those: the two scan loops used to both
    work through facebookresearch (old crawl data in the main state)."""
    eligible = {o.lower() for o in cfg.get("scope", {}).get("eligible_orgs", [])}
    split = bool(os.environ.get("ORGS"))
    mine = {o.lower() for o in cfg.get("orgs", {}).get("watch", [])} if split else eligible
    dr_done = set(state.get("deepread_done", []))
    cand = [t for t in targets if t not in dr_done and (not split or t.split("/")[0].lower() in mine)]
    rest = [r for org in state.get("org_repos", {}) if org.lower() in eligible and org.lower() in mine
            for r in state["org_repos"][org] if r not in dr_done and r not in targets]
    # rank by impact score from the crawl (popularity+activity+keywords); fall back to the
    # name-keyword value for repos not yet scored. Concentrates effort on repos that can pay.
    rv = state.get("repo_value", {})
    # orgs on Meta's scope page first (only their leads can become Issues), then by value
    from scanner.checklist import listed_orgs
    listed = listed_orgs()
    rest.sort(key=lambda r: (r.split("/")[0].lower() in listed, rv.get(r, _repo_value(r))), reverse=True)
    cand += rest
    cand += [r for r in new_repos if r not in dr_done and r not in cand]
    return cand


REPO_USAGE_KEEP = 400


def log_repo_usage(state: dict, full: str, t0: float, meta: dict) -> None:
    """One line per scanned repo in state["usage_repos"] (newest last, last 400 kept): time, peak RAM
    and the tool that had it, tools' CPU, download time, how it was downloaded and what kind of scan
    it was. The laptop saves this with the rest of the state."""
    from scanner import common as common_mod
    u = common_mod.repo_usage_end()
    row = {"r": full, "t": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "s": round(time.time() - t0, 1), "mb": u["mb"], "tool": u["tool"], "cpu": u["cpu_s"], "dl": u["dl_s"],
           "how": LAST_CLONE_MODE or "?", "kind": meta.pop("_scan_kind", "none"), "files": meta.pop("_scan_files", 0)}
    if u.get("cq_retry"):
        row["cq_retry"] = u["cq_retry"]          # CodeQL failed under its memory cap and ran again
    rows = state.setdefault("usage_repos", [])
    rows.append(row)
    del rows[:-REPO_USAGE_KEEP]


def record_usage(state: dict) -> None:
    """Log and save this batch's peak RAM and CPU: scan.py itself plus each heavy tool (numbers
    only). state["usage_last"] is this batch; state["usage_max"] keeps each one's highest peak RAM and
    cores, so a change that raises either shows up (Dec 26: owner asked for RAM and CPU numbers)."""
    import resource
    from scanner import common as common_mod
    me = resource.getrusage(resource.RUSAGE_SELF)
    wall = max(time.time() - RUN_START, 0.001)
    cpu = me.ru_utime + me.ru_stime
    rows = {k: dict(v) for k, v in common_mod.PEAKS.items()}
    rows["scan.py"] = {"mb": int(me.ru_maxrss / 1024), "cpu_s": round(cpu, 1), "wall_s": round(wall, 1),
                       "cores": round(cpu / wall, 2), "calls": 1}
    for v in rows.values():
        v["cpu_s"], v["wall_s"] = round(v["cpu_s"], 1), round(v["wall_s"], 1)
    state["usage_last"] = {"t": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "tools": rows}
    mx = state.setdefault("usage_max", {})
    for k, v in rows.items():
        old = mx.get(k) or {"mb": 0, "cores": 0.0}
        mx[k] = {"mb": max(old.get("mb", 0), v["mb"]), "cores": max(old.get("cores", 0.0), v["cores"])}
    log(f"[usage] batch: scan.py itself {rows['scan.py']['mb']} MB RAM, {cpu:.0f} s CPU in {wall:.0f} s"
        + (f"; tools: {common_mod.usage_summary()}" if common_mod.PEAKS else ""))


SCAN_ERRORS_KEEP = 200


def log_scan_error(state: dict, repo: str, kind: str, detail: str = "", now: dt.datetime | None = None) -> None:
    """Keep a saved record of what went wrong (state["scan_errors"], newest last, capped), so a failure
    is never only in a log that disappears. Public state: repo name, kind and an error CLASS only."""
    errs = state.setdefault("scan_errors", [])
    if not isinstance(errs, list):
        errs = state["scan_errors"] = []
    t = (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    errs.append({"t": t, "repo": str(repo)[:120], "kind": str(kind)[:40], "detail": str(detail)[:80]})
    del errs[:-SCAN_ERRORS_KEEP]


def release_set_aside(state: dict, retry_days: float, max_tries: int, now: dt.datetime | None = None) -> list:
    """A repo set aside after max_tries failed scans gets ONE more try every retry_days, instead of
    being skipped for good (a network blip or a GitHub outage used to cost a repo forever). Returns
    the repos put back in the queue."""
    if retry_days <= 0:
        return []
    now = now or dt.datetime.now(dt.timezone.utc)
    aside = state.get("scan_set_aside")
    if not isinstance(aside, dict):
        return []
    done = state.setdefault("deepread_done", [])
    attempts = state.setdefault("scan_attempts", {})
    retries = state.setdefault("set_aside_retries", {})
    out = []
    for full, day in list(aside.items()):
        try:
            since = dt.datetime.strptime(str(day)[:10], "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
        except ValueError:
            since = now - dt.timedelta(days=retry_days)       # unreadable date: retry now
        if (now - since).total_seconds() < retry_days * 86400:
            continue
        aside.pop(full, None)
        while full in done:
            done.remove(full)
        attempts[full] = max(0, int(max_tries) - 1)            # one try; failing again sets it aside again
        retries[full] = int(retries.get(full, 0) or 0) + 1
        log(f"{full}: set aside since {day}; one more try now")
        out.append(full)
    return out


def take_scan_attempt(state: dict, full: str, max_tries: int) -> bool:
    """Count one scan try of a backlog repo before it starts. False when it already failed to finish
    max_tries times: it is then set aside (marked done) so it can't stall the backlog; release_set_aside
    gives it another try later."""
    attempts = state.setdefault("scan_attempts", {})
    if int(attempts.get(full, 0) or 0) >= max_tries:
        log(f"{full}: scan did not finish in {max_tries} tries; set aside")
        state.setdefault("scan_set_aside", {})[full] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        log_scan_error(state, full, "set-aside", f"did not finish in {max_tries} tries")
        if full not in state.setdefault("deepread_done", []):
            state["deepread_done"].append(full)
        attempts.pop(full, None)
        return False
    attempts[full] = int(attempts.get(full, 0) or 0) + 1
    return True


def still_present(api: GitHub, f: Finding, file_texts: dict) -> bool:
    """Re-fetch the file at the default branch: is the flagged line still there?"""
    if f.source == "variant":
        return True
    old = file_texts.get((f.repo, f.path)) or ""
    old_lines = old.splitlines()
    key = old_lines[f.line - 1].strip() if 0 < f.line <= len(old_lines) else ""
    if getattr(api, "disabled_reason", ""):
        return True                     # API off (rate limit/network): unknown -> keep
    api.last_status = 0
    new = api.file_text(f.repo, f.path)
    if new is None:
        return api.last_status != 404   # unknown -> keep; 404 -> file gone
    return (key in new) if key else True


SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def strict_fail_reason(f: Finding, strict: dict) -> str:
    """Empty string if the finding may open an Issue in strict mode, else the reason it may not."""
    if f.evidence.get("out_of_scope_cap"):
        return "org not in Meta's listed scope"
    if SEV_ORDER.get(f.severity, 0) < SEV_ORDER.get(strict.get("min_severity", "high"), 2):
        return f"severity {f.severity}"
    if f.evidence.get("placeholder"):
        return "looks like a placeholder"
    if f.evidence.get("fork_approval", {}).get("verdict") == "approval-required":
        return "fork PRs require maintainer approval (not outsider-triggerable)"
    if f.dup.get("likely"):
        return "possible duplicate"
    # confidence gate (replaces the old AI gate): a lone generic-tool hit is a watch-list lead;
    # only a corroborated / high-confidence / full-chain / critical finding opens an Issue.
    consensus = int(f.evidence.get("consensus", 1))
    full_chain = any(f.rule == r or (r.endswith(".") and f.rule.startswith(r))
                     for r in strict.get("rules", []))
    verified_secret = (f.source == "trufflehog" and "VERIFIED" in f.bug_class)
    high_conf_source = (f.source == "depconfusion" or verified_secret)
    corroborated = consensus >= 2 or high_conf_source or f.severity == "critical"
    # Ubiquitous, false-positive-prone classes flood the Issue list on big ML/OSS repos:
    #  - unsafe deserialization: every torch.load / pickle.load (loading your own weights is benign)
    #  - a committed secret that is NOT live-verified: test keys, examples, rotated/dummy values
    # For these, a lone full-chain hit is NOT enough - require corroboration (consensus / verified /
    # critical). They still land on the watch list; CI chains, dep-confusion and verified-live
    # secrets keep opening Issues on a single hit.
    # Dec 28: a private key can't be live-tested, so waiting for that kept every committed key off the
    # list (a committed signing key scored 77 and sat on watch). Outside test, example and
    # cert folders, a non-placeholder private key goes on to the judge without that proof.
    key_file = f.rule in KEY_RULES and not f.evidence.get("placeholder") and not codechecks.is_test_like(f.path)
    noisy = ("deserial" in f.rule.lower()
             or f.rule.startswith("secret.")) and not verified_secret and not key_file
    if noisy and not corroborated:
        return "ubiquitous false-positive-prone class, needs corroboration (watch list only)"
    if not (full_chain or corroborated):
        return "single-tool lead without corroboration (watch list only)"
    return ""


def post_weekly_digest(own: GitHub, own_repo: str, watch: list, meta: dict, state: dict) -> None:
    """Once a week (Monday), open one Issue summarizing the top watch/held-back leads."""
    today = dt.date.today()
    if today.weekday() != 0:   # Monday only
        return
    wk = f"{today.isocalendar()[0]}-W{today.isocalendar()[1]:02d}"
    if state.get("last_digest") == wk:
        return
    own.ensure_label(own_repo, "digest", "5319e7")
    held = meta.get("held_back", [])
    lines = [f"# Weekly digest — {wk}", "",
             "Leads that scored high but did not meet the strict bar for their own Issue. "
             "Skim these; ask me about any you want checked.", ""]
    if held:
        lines.append("## Held back by strict mode")
        lines += [f"- {x}" for x in held[:25]]
    lines.append("\n## Watch list (top 25)")
    lines += [f"- {f.score} `{f.rule}` {f.repo} `{f.path}:{f.line}`" for f in watch[:25]] or ["- none"]
    lines.append("\n<!-- weekly-digest -->")
    res = own.create_issue(own_repo, f"Weekly digest — {wk}", "\n".join(lines), ["digest"])
    if res and res.get("html_url"):
        from scanner.tidy import close_matching
        close_matching(own, own_repo, "digest", lambda it: "<!-- weekly-digest -->" in (it.get("body") or ""),
                       keep=res.get("number"), note=f"A newer weekly digest replaces this one: {res['html_url']}")
        state["last_digest"] = wk
        log(f"posted weekly digest {wk}")



def move_finished(state: dict) -> list:
    """Move report folders whose Issue is labeled submitted/paid into <date>/finished/.
    Feedback already recorded those fingerprints in state['suppressed']. Returns moved names."""
    done = {fp for fp, kind in state.get("suppressed", {}).items() if kind in ("submitted", "paid")}
    moved_log = state.setdefault("finished_moved", [])
    out = []
    for fp in done:
        if fp in moved_log:
            continue
        for folder in ROOT.glob(f"reports/*/F*_{fp[:6]}"):
            if "finished" in folder.parts or not folder.is_dir():
                continue
            dest = folder.parent / "finished"
            dest.mkdir(exist_ok=True)
            target = dest / folder.name
            if target.exists():
                shutil.rmtree(target)
            shutil.move(str(folder), str(target))
            out.append(folder.name)
            log(f"moved {folder.name} -> finished/")
        moved_log.append(fp)
    return out


def slim(f: Finding) -> dict:
    return {k: v for k, v in f.to_dict().items() if k in (
        "repo", "rule", "path", "line", "score", "rule_score", "severity", "source", "message",
        "fingerprint", "suppressed_by")}


def existing_issue_fingerprints(own: GitHub, own_repo: str) -> set[str]:
    """Fingerprints of every lead Issue already opened (open or closed).

    Rebuilt from each Issue body (repo, rule, file, line, code block), so it also covers
    Issues created by older versions of the scanner. Fingerprints use the flagged line's
    text, so the same bug is matched even after line numbers shift, while a different
    bug in the same file (different line text) is still alerted.
    """
    import re as _re
    fps = set()
    for it in own.labeled_issues(own_repo, "lead"):
        body = it.get("body") or ""
        m = _re.search(r"<!--\s*fp:([0-9a-f]{16})", body)
        m1 = _re.search(r"\| `([^`]+)` \| ([\w.-]+/[\w.-]+) \|", body)
        m2 = _re.search(r"- File: `([^`]+)` line (\d+)", body)
        m3 = _re.search(r"## Vulnerable code\s*```\n(.*?)\n```", body, _re.S)
        if m1 and m2:
            f = Finding(repo=m1.group(2), rule=m1.group(1), bug_class="", path=m2.group(1),
                        line=int(m2.group(2)), message="", snippet=m3.group(1) if m3 else "")
            fps.add(f.fingerprint)
        if m:
            fps.add(m.group(1))
    return fps


# ---------------------------------------------------------------- fork-PR approval check
FORK_CLASSES = ("ci.pwn-request", "ci.comment-command", "ci.token-in-git-url", "ci.self-hosted-fork-pr")


def fork_approval_check(api: GitHub, f: Finding) -> None:
    """Empirically infer whether fork-triggered runs of this workflow execute without maintainer
    approval. The repo setting itself is not readable without admin, so we read public run history:
    a fork run that completed (success/failure) means approval did not block it; action_required
    means it waited for approval. Result goes in f.evidence['fork_approval']."""
    if f.rule not in FORK_CLASSES or api.offline or api.disabled_reason:
        return
    wf = f.path.split("/")[-1]
    runs = api.workflow_runs(f.repo, wf, limit=60)
    executed, gated, ex_urls = 0, 0, []
    for r in runs or []:
        base = (r.get("repository") or {}).get("full_name")
        head = (r.get("head_repository") or {}).get("full_name")
        if not base or not head or head == base:
            continue  # not a fork-originated run
        concl = r.get("conclusion")
        if concl == "action_required" or r.get("status") == "waiting":
            gated += 1
        elif concl in ("success", "failure", "timed_out", "startup_failure"):
            executed += 1
            if len(ex_urls) < 3 and r.get("html_url"):
                ex_urls.append(r["html_url"])
    if executed > 0:
        verdict = "executes"      # fork runs ran without an approval gate blocking them
    elif gated > 0:
        verdict = "approval-required"
    else:
        verdict = "unknown"       # no fork-originated runs found to judge from
    f.evidence["fork_approval"] = {"verdict": verdict, "executed_fork_runs": executed,
                                   "gated_fork_runs": gated, "examples": ex_urls}


# ---------------------------------------------------------------- per-repo pipeline
# Per-call meta keys: each findings*.json file carries only its own call's values for these, so the
# private side can add them up without counting anything twice.
CALL_KEYS = ("held_back", "fixed_before_alert", "deferred_alerts", "judge_stage", "facts_rejected",
             "low_value", "judge_deferred", "judge_rejected", "known_bug", "checklist")


class Ctx:
    """What the post-scan pipeline shares across the per-repo calls of one scan.py run."""


def make_ctx(args, cfg, state, meta, api, own, own_repo, deepreader, file_texts, targets, known, fp_rates):
    c = Ctx()
    c.args, c.cfg, c.gen, c.state, c.meta = args, cfg, cfg.get("general", {}), state, meta
    c.api, c.own, c.own_repo, c.deepreader, c.file_texts = api, own, own_repo, deepreader, file_texts
    c.targets, c.known, c.fp_rates = targets, known, fp_rates
    c.leads = []
    c.day_dir = ROOT / "reports" / args.date
    c.day_dir.mkdir(parents=True, exist_ok=True)
    nums = [int(m.group(1)) for d in c.day_dir.glob("F*_*") if (m := re.match(r"F(\d+)_", d.name))]
    c.idx = max(nums, default=0)          # report folders keep unique numbers across calls
    c.calls = 0
    c.wrote_findings = 0
    c.new_issues = 0
    c.repo_url = f"https://github.com/{own_repo}" if own_repo else None
    c.can_issue = bool(own_repo and not args.no_issues and not args.offline)
    ai_cfg = dict(cfg.get("ai", {}))
    if args.ai:
        ai_cfg["provider"] = args.ai
    if args.offline and ai_cfg.get("provider") == "github":
        ai_cfg["provider"] = "none"
    c.triage = ai_mod.Triage(ai_cfg)
    c.min_ai = int(ai_cfg.get("min_rule_score_for_ai", 40))
    c.issued = state.setdefault("issued", {})
    state.pop("issued_locs", None)   # replaced by fingerprint matching
    c.known_fps = set(c.issued)
    if c.can_issue:
        c.known_fps |= existing_issue_fingerprints(own, own_repo)
    if own_repo and not args.no_issues and not args.offline:
        own.ensure_label(own_repo, "lead", "d93f0b")
        for lbl, col in (("false-positive", "cccccc"), ("duplicate", "cfd3d7"),
                         ("submitted", "0e8a16"), ("paid", "fbca04")):
            own.ensure_label(own_repo, lbl, col)
    c.adv_cache = {}
    c.all_reported, c.all_watch, c.all_suppressed = [], [], []
    c.active_total = 0
    return c


def _merge_call_meta(meta: dict, cm: dict) -> None:
    for k, v in cm.items():
        if k == "judge_stage" and isinstance(v, dict):
            tot = meta.setdefault("judge_stage", {})
            for kk, n in v.items():
                try:
                    tot[kk] = tot.get(kk, 0) + int(n or 0)
                except (TypeError, ValueError):
                    tot[kk] = n
        elif isinstance(v, list):
            meta.setdefault(k, []).extend(v)
        else:
            meta[k] = v


def finalize(findings: list, ctx, final: bool = False) -> list:
    """dedupe -> suppress -> score -> strict gate -> facts/value/AI judge -> report -> outputs, for one
    repo's findings (or the run's leftovers when final=True). Each call writes its own report folders
    and findings*.json, so a batch killed later still hands every finished repo's leads to the drop."""
    args, cfg, gen, state, meta = ctx.args, ctx.cfg, ctx.gen, ctx.state, ctx.meta
    api, own, own_repo, deepreader, file_texts = ctx.api, ctx.own, ctx.own_repo, ctx.deepreader, ctx.file_texts
    targets, known, fp_rates = ctx.targets, ctx.known, ctx.fp_rates
    issued, known_fps, day_dir = ctx.issued, ctx.known_fps, ctx.day_dir
    ctx.calls += 1
    cm: dict = {}       # this call's own meta (merged into the run's meta at the end)
    findings = list(findings or [])

    # ---- dedupe: same rule at the same location from several tools -> keep the most severe
    by_loc: dict[tuple, Finding] = {}
    for f in findings:
        k = (f.repo, f.path, f.line, f.rule)
        if k not in by_loc or scoring.SEV_BASE.get(f.severity, 0) > scoring.SEV_BASE.get(by_loc[k].severity, 0):
            by_loc[k] = f
    # identical flagged lines at different places in one file are separate bugs: number them
    groups: dict[str, list[Finding]] = {}
    for f in by_loc.values():
        f.occurrence = 1
        groups.setdefault(f.fingerprint, []).append(f)
    for same in groups.values():
        for n, f in enumerate(sorted(same, key=lambda x: x.line), 1):
            f.occurrence = n
    findings = list(by_loc.values())

    # ---- suppressions
    suppressed_state = state.get("suppressed", {})
    active, suppressed = [], []
    for f in findings:
        for k in known:
            if k.get("repo") == f.repo and (not k.get("path") or k["path"] in f.path) and \
                    (not k.get("rule") or k["rule"].lower() in (f.rule + " " + f.message).lower()):
                f.suppressed_by = f"known:{k.get('id')}"
                break
        if not f.suppressed_by and f.fingerprint in suppressed_state:
            f.suppressed_by = f"label:{suppressed_state[f.fingerprint]}"
        (suppressed if f.suppressed_by else active).append(f)

    # ---- scoring, dup check, AI
    org_weight = cfg.get("orgs", {}).get("weight", {})
    fp_start = float(cfg.get("feedback", {}).get("fp_rate_penalty_start", 0.5))
    scope = cfg.get("scope", {})
    eligible = {o.lower() for o in scope.get("eligible_orgs", [])}
    for f in active:
        if eligible and f.repo.split("/")[0].lower() not in eligible:
            f.evidence["out_of_scope_cap"] = int(scope.get("unlisted_org_cap", 60))
    # fork-PR approval inference, only for the top in-scope fork-class candidates (API budget)
    if not args.offline:
        pre = sorted([f for f in active if f.rule in FORK_CLASSES
                      and not f.evidence.get("out_of_scope_cap")],
                     key=lambda x: scoring.SEV_BASE.get(x.severity, 0), reverse=True)[:15]
        for f in pre:
            try:
                fork_approval_check(api, f)
            except Exception as e:  # noqa: BLE001
                log(f"fork-approval check skipped: {e}")
    scoring.mark_consensus(active)   # >=2 distinct tools at one spot -> strong true-positive signal
    for f in active:
        scoring.rule_score(f, org_weight, targets, fp_rates, fp_start)
    active.sort(key=lambda f: f.rule_score, reverse=True)

    thr = int(gen.get("score_threshold", 70))
    sthr = int(gen.get("summary_threshold", 45))
    if cfg.get("dupcheck", {}).get("enabled", True):
        for f in [f for f in active if f.rule_score >= sthr and f.fingerprint not in issued][:25]:
            f.dup = dupcheck.check(api, f, ctx.adv_cache)
            if f.dup.get("likely"):
                scoring.rule_score(f, org_weight, targets, fp_rates, fp_start)

    triage = ctx.triage
    for f in sorted(active, key=lambda f: f.rule_score, reverse=True):
        if f.rule_score >= ctx.min_ai and f.fingerprint not in issued and f.source not in scoring.SOURCE_CAPS \
                and f.source != "ai-deepread" and not f.evidence.get("out_of_scope_cap"):
            f.ai = triage.judge(f, file_texts.get((f.repo, f.path)))
        scoring.final_score(f)
    meta["ai"] = f"{triage.provider} ({triage.calls} calls{'; ' + triage.reason if triage.reason else ''})"

    active.sort(key=lambda f: f.score, reverse=True)
    strict = cfg.get("strict", {})
    # In strict mode the categorical strict gate is the real arbiter, not the numeric score.
    floor = sthr if strict.get("enabled") else thr
    reported = [f for f in active if f.score >= floor]
    watch = [f for f in active if sthr <= f.score < floor]
    if strict.get("enabled"):
        passed = []
        for f in reported:
            why = strict_fail_reason(f, strict)
            if why:
                f.score_notes.append(f"strict mode: held back ({why})")
                cm.setdefault("held_back", []).append(f"{f.score} `{f.rule}` {f.repo} `{f.path}:{f.line}` - {why}")
                watch.insert(0, f)
            else:
                passed.append(f)
        reported = passed

    if not args.offline:
        still = []
        # a --local-target copy (the laptop's test drill) is not on GitHub: asking GitHub for its
        # file gets a 404, which read as "fixed upstream" and dropped every finding (Dec 26)
        local = {(sp.partition("=")[2] or Path(sp.partition("=")[0]).name) for sp in args.local_target}
        for f in reported:
            if f.repo in local or still_present(api, f, file_texts):
                still.append(f)
            else:
                f.suppressed_by = "fixed-upstream"
                suppressed.append(f)
                cm.setdefault("fixed_before_alert", []).append(f"{f.repo} {f.path}:{f.line} ({f.rule})")
        reported = still
    max_new = int(gen.get("max_issues_per_run", 5))
    # facts -> value -> AI judge -> known-bug check (scanner/judgeflow.py). In the public no-issues
    # scan a finding the judge couldn't reach (no tokens) still goes into the drop, marked deferred,
    # and the private import judges it; in Issue mode it waits on the watch list.
    reported = judgeflow.run(reported, watch, known_fps, deepreader, file_texts, cfg, cm,
                             offline=args.offline, gh=api, keep_deferred=bool(args.no_issues))
    # Groq writes the report prose (title/impact/repro) for findings that survived the judge.
    if deepreader is not None and getattr(deepreader, "enabled", False):
        for f in reported[:max_new + 3]:
            if f.fingerprint in known_fps or f.evidence.get("judge") == "deferred":
                continue
            wr = deepreader.write_report(f, file_texts.get((f.repo, f.path)) or f.snippet or "",
                                         "high" if f.evidence.get("tier") == "high" else "low")
            if wr:
                f.ai = {**(f.ai or {}), **wr}
    # Checklist answers ride along with every lead. In Issue mode only a pass (questions 1-3 all yes)
    # opens an Issue; the public scan hands every lead to the private import, which decides there.
    rc = float(cfg.get("judge", {}).get("reject_confidence", 0.6))
    keep = []
    for f in reported:
        if f.fingerprint in known_fps or f.evidence.get("judge") == "deferred":
            keep.append(f)
            continue
        ans = checklist.answer(f, rc)
        f.evidence["checklist"] = ans
        if ctx.can_issue and ans["result"] != "pass" and cfg.get("checklist", {}).get("enabled", True):
            f.score_notes.append(f"checklist {ans['result']}: {checklist.one_line(ans)}")
            cm.setdefault("checklist", []).append(f"{ans['result']}: {f.repo} {f.path}:{f.line} ({f.rule})")
            watch.insert(0, f)
        else:
            keep.append(f)
    reported = keep
    for f in reported:
        if f.fingerprint in known_fps:
            issued.setdefault(f.fingerprint, "already-alerted")
            continue
        if ctx.can_issue and ctx.new_issues >= max_new:
            cm.setdefault("deferred_alerts", []).append(f"{f.repo} {f.path}:{f.line} ({f.rule}, {f.score})")
            continue  # not marked as issued: retried next run
        ctx.idx += 1
        folder = report.write_folder(day_dir, ctx.idx, f, file_texts.get((f.repo, f.path)))
        rel = str(folder.relative_to(ROOT)).replace("\\", "/")
        if ctx.can_issue:
            res = own.create_issue(own_repo, f"[{f.score}] {f.bug_class} - {f.repo} ({Path(f.path).name})",
                                   report.issue_body(f, rel, ctx.repo_url) + f"\n\ncc @{own_repo.split('/')[0]}",
                                   ["lead", f.severity])
            if res and res.get("html_url"):
                issued[f.fingerprint] = res["html_url"]
                known_fps.add(f.fingerprint)
                ctx.new_issues += 1
                # safe real-runner PoC for injection findings: trigger the poc-injection
                # workflow in THIS repo (own token, benign payload, no Meta, no extra secret)
                ref = os.environ.get("GITHUB_REF_NAME", "main")
                num = str(res.get("number", ""))
                try:
                    if f.rule == "ci.expression-injection" and f.evidence.get("context"):
                        own.dispatch_workflow(own_repo, "poc-injection.yml", ref,
                                              {"fp": f.fingerprint,
                                               "context": str(f.evidence["context"])[:200],
                                               "issue": num})
                    elif f.rule in ("ci.pwn-request", "ci.comment-command", "ci.token-in-git-url"):
                        own.dispatch_workflow(own_repo, "poc-pwn.yml", ref,
                                              {"fp": f.fingerprint, "kind": f.rule,
                                               "target": f.repo, "issue": num})
                except Exception as e:  # PoC is best-effort
                    log(f"poc dispatch skipped: {e}")
        else:
            issued[f.fingerprint] = rel
            known_fps.add(f.fingerprint)

    # ---- this call's findings file (the private import reads every findings*.json)
    ctx.all_reported += reported
    ctx.all_watch += watch
    ctx.all_suppressed += suppressed
    ctx.active_total += len(active)
    _merge_call_meta(meta, cm)
    meta["deepread"] = deepreader.status()
    if deepreader.budget is not None:
        meta["tokens"] = deepreader.budget.summary()
    if reported or watch or suppressed or (final and ctx.wrote_findings == 0):
        fmeta = {k: v for k, v in meta.items() if k not in CALL_KEYS}
        fmeta.update(cm)
        name = "findings.json"
        if (day_dir / name).exists():
            name = f"findings-{ctx.calls:03d}-{dt.datetime.now().strftime('%H%M%S%f')}.json"
        save_json(day_dir / name, {
            "date": args.date, "meta": fmeta,
            "reported": [f.to_dict() for f in reported],
            "watch": [slim(f) for f in watch[:300]],
            "suppressed": [slim(f) for f in suppressed],
            "counts": {"active": len(active), "watch": len(watch),
                       "below": len(active) - len(reported) - len(watch)},
        })
        ctx.wrote_findings += 1
    # master ledger: append each reported bug (deduped by fingerprint), refresh ALL_BUGS.md.
    # Skipped in --no-issues runs (the public encrypted scan); the private import keeps the ledger.
    if not args.no_issues and reported:
        for f in reported:
            ledger.add(state, fp=f.fingerprint, repo=f.repo, path=f.path, line=f.line,
                       cls=f.bug_class, score=f.score, status="new", source=f.source)
        ledger.write(state)
    if not final:
        return reported

    # ---- end of run: summary, housekeeping, health, state
    reported, watch, suppressed = ctx.all_reported, ctx.all_watch, ctx.all_suppressed
    if not args.offline:
        done = move_finished(state)
        if done:
            meta["moved_to_finished"] = done
    pushes = [v for v in (state.get("pushed") or {}).values() if v]
    if pushes:
        state["last_push_seen"] = max(pushes + [state.get("last_push_seen", "")])
    state["last_run"] = dt.datetime.now(dt.timezone.utc).isoformat()
    # a second run on the same day keeps the first run's files
    suffix = "" if not (day_dir / "SUMMARY.md").exists() else "-" + dt.datetime.now().strftime("%H%M%S")
    summary_path = report.write_summary(day_dir, reported, watch, suppressed, ctx.leads, meta, suffix)
    record_usage(state)
    try:   # numbers only (no finding data): read by the private daily health check
        health_mod.snapshot(state, os.environ.get("TOKEN_POOL", "private"), tools.available_tools(),
                            tools.HEALTH, deepreader.provider_health(),
                            deepreader.budget.summary() if deepreader.budget else None,
                            len(meta.get("errors", [])))
    except Exception as e:  # noqa: BLE001
        log(f"health snapshot skipped: {e}")
    if own_repo and not args.no_issues and not args.offline and gen.get("weekly_digest", True):
        try:
            post_weekly_digest(own, own_repo, watch, meta, state)
        except Exception as e:  # digest is best-effort; never fail the run over it
            log(f"weekly digest skipped: {e}")
    save_json(STATE_FILE, state)

    log(f"done: {len(reported)} reported ({ctx.new_issues} new issues), {len(watch)} watch, "
        f"{len(suppressed)} suppressed, {ctx.active_total} total active, {ctx.calls} judge passes")
    log(f"summary: {summary_path}")
    # the public pipelines (--no-issues) must never put findings on the public run page: the job
    # summary is visible to anyone, unlike the encrypted drop
    if os.environ.get("GITHUB_STEP_SUMMARY") and not args.no_issues:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(summary_path.read_text(encoding="utf-8"))
    return reported


# ---------------------------------------------------------------- main
RUN_START = time.time()


def main() -> int:
    args = parse_args()
    cfg = load_toml("config.toml")
    # ORGS env overrides the watched-org list so parallel pipelines can split orgs between them
    # (e.g. ORGS="facebook,facebookresearch" for a heavy pipeline, the rest for another). Comma list.
    _orgs_env = os.environ.get("ORGS")
    if _orgs_env:
        cfg.setdefault("orgs", {})["watch"] = [o.strip() for o in _orgs_env.split(",") if o.strip()]
    gen = cfg.get("general", {})
    # kill switch
    if (ROOT / "STOP").exists() or os.environ.get("KILL_SWITCH") == "1":
        log("STOP flag present; exiting without scanning")
        return 0
    if args.ai_selftest:
        ai_cfg = dict(cfg.get("ai", {}))
        if args.ai:
            ai_cfg["provider"] = args.ai
        t = ai_mod.Triage(ai_cfg)
        log(f"AI selftest: provider={t.provider} model={getattr(t, 'model', None)} "
            f"endpoint={getattr(t, 'endpoint', None)} disabled={t.disabled} {t.reason}")
        demo = Finding(repo="example/repo", rule="ci.pwn-request", bug_class="CI test", path=".github/workflows/x.yml",
                       line=1, message="selftest", snippet="on: pull_request_target\n# test")
        res = t.judge(demo)
        log(f"AI selftest result: {json.dumps(res)[:500] if res else 'NO RESULT'} | reason: {t.reason or '-'}")
        print("AI_SELFTEST_OK" if res else "AI_SELFTEST_FAILED")
        return 0 if res else 1
    targets = {t["repo"]: t.get("priority", "medium") for t in load_toml("targets.toml").get("target", [])}
    known = load_toml("known_findings.toml").get("known", [])
    state = load_json(STATE_FILE, {})
    if args.full:  # rescan everything, but keep alert history and learned data
        keep = ("issued", "suppressed", "rule_stats", "owner_exists", "pkg_exists")
        state = {k: v for k, v in state.items() if k in keep}
    meta = {"scanned": 0, "workflows": 0, "new_repos": [], "changed_workflows": [], "errors": [],
            "_offline": args.offline, "tools": tools.available_tools()}

    # read-only API client may use a PAT; writes (issues) always use the workflow token
    api = GitHub(token=os.environ.get("SCAN_PAT") or None, offline=args.offline)
    own = GitHub(token=os.environ.get("GITHUB_TOKEN"), offline=args.offline)
    own_repo = os.environ.get("GITHUB_REPOSITORY")

    feedback.collect(own, own_repo, cfg.get("feedback", {}), state)
    fp_rates = feedback.fp_rates(state)

    file_texts: dict = {}
    deepreader = deepread_mod.DeepReader(dict(cfg.get("deepread", {})))
    # per-run deep-read cap: a manual run may raise it, but it is clamped to a safe ceiling
    # so a run always finishes inside the job limit and commits its progress (small batches only).
    _dr_env = os.environ.get("DEEPREAD_MAX_FILES")
    if _dr_env:
        deepreader.max_files = min(int(_dr_env), 300)
    # daily Groq token split (state["token_ledger"]): each workflow has its own share, and low-priority
    # work (detection, low-tier write-ups) can never use the reserve kept for judging high-tier leads.
    deepreader.budget = budget_mod.TokenBudget(state, cfg.get("budget", {}), os.environ.get("TOKEN_POOL"))
    work = ROOT / gen.get("work_dir", ".work")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True, exist_ok=True)
    ctx = make_ctx(args, cfg, state, meta, api, own, own_repo, deepreader, file_texts, targets, known, fp_rates)
    leftover: list[Finding] = []   # findings with no single repo (history, sweeps, variants): judged at the end

    try:
        if not args.skip_orgs and not args.offline:
            log("org watch: checking workflows across orgs")
            org_found = org_watch(api, cfg, state, targets, meta, file_texts, work / "workflows")
            # checkpoint the (expensive) org crawl immediately: if a later heavy step (history scan,
            # backlog) is killed by the batch timeout, the workflow still commits this crawl progress.
            save_json(STATE_FILE, state)
            finalize(org_found, ctx)        # judge + report the crawl's leads now, not at batch end
            save_json(STATE_FILE, state)

        if getattr(args, "light_recheck", False) and not args.offline:
            light_recheck(api, cfg, state, meta, file_texts, lambda found: finalize(found, ctx))
            save_json(STATE_FILE, state)

        for spec in args.local_target:
            p, _, full = spec.partition("=")
            finalize(scan_checkout(full or Path(p).name, Path(p).resolve(), state, args.full, meta, file_texts,
                                   deepreader), ctx)

        # Unified work queue, scanned a few repos per call (cursor-resumable) so no batch is huge.
        # Order: targets.toml first (curated high-value), then eligible backlog by value, then new
        # repos. A repo leaves the queue only once its deep-read pass is COMPLETE, so quota-dry or
        # partly-read repos are retried. NOTE: this is gated on --backlog, NOT --skip-clones, so a
        # loop batch that skips the org crawl still advances the backlog.
        if args.backlog and not args.offline:
            back = release_set_aside(state, float(gen.get("set_aside_retry_days", 7)),
                                     int(gen.get("max_scan_attempts", 3)))
            if back:
                meta.setdefault("set_aside_retried", []).extend(back)
                save_json(STATE_FILE, state)
            cand = backlog_candidates(state, cfg, targets, meta.get("new_repos", []))
            n_back = min(int(os.environ.get("BACKLOG_PER_RUN") or gen.get("backlog_per_run", 5)), 10)
            meta["backlog_remaining"] = len(cand)
            # internal time budget: stop STARTING new repos past this, so scan.py exits cleanly and
            # saves progress (repos it finished are marked done) instead of being killed mid-batch
            # and retrying the same heavy repos forever.
            batch_budget = int(os.environ.get("BATCH_SECONDS") or gen.get("batch_seconds", 1500))
            batch_start = time.time()
            attempts = state.setdefault("scan_attempts", {})
            max_tries = int(gen.get("max_scan_attempts", 3))
            for full in cand[:n_back]:
                if time.time() - batch_start > batch_budget:
                    meta["errors"].append(f"batch time budget hit; deferred {len(cand[:n_back]) - cand[:n_back].index(full)} repos")
                    log_scan_error(state, full, "time-budget", "batch ran out of time; repo waits for the next batch")
                    break
                # Dec 28: an unchanged repo that only waits for its deep-read was downloaded again each
                # batch even with the deep-read budget used up (meta/litho: 237 s to do nothing)
                if not args.full and nothing_to_do_without_download(full, state, deepreader):
                    log(f"{full}: unchanged and the deep-read budget is used up; not downloaded this batch")
                    meta.setdefault("_skipped_unchanged", 0)
                    meta["_skipped_unchanged"] += 1
                    continue
                # a repo whose scan was cut off (batch killed, crash) max_tries times is set aside,
                # so one oversized repo can't stall the whole backlog forever (Dec 14: stuck at 301)
                if not take_scan_attempt(state, full, max_tries):
                    save_json(STATE_FILE, state)
                    continue
                save_json(STATE_FILE, state)      # counted before the work, so a kill still counts
                dest = work / "clones" / full.replace("/", "__")
                from scanner import common as _cm
                _cm.repo_usage_start()
                t_repo = time.time()
                try:
                    if clone_repo(full, dest, in_scope=repo_in_scope(full)):
                        found = scan_checkout(full, dest, state, args.full, meta, file_texts, deepreader)
                        if not args.offline:
                            found += fixdiff.check(api, full, state)   # n-day lead from recent commits
                        shutil.rmtree(dest, ignore_errors=True)
                        # filter -> judge -> report -> drop-ready folder for THIS repo now, so a batch
                        # killed later keeps every finished repo's leads (the workflow encrypts after a kill)
                        finalize(found, ctx)
                        attempts.pop(full, None)
                    else:
                        log_scan_error(state, full, "clone-failed", LAST_CLONE_ERR)
                        if LAST_CLONE_TOO_BIG and not args.offline:
                            finalize(remote_dep_check(api, full, state, meta, file_texts), ctx)
                    save_json(STATE_FILE, state)
                except Exception as e:  # noqa: BLE001 - one odd repo must not end the batch
                    log(f"{full}: scan error {e.__class__.__name__}: {str(e)[:200]}")
                    meta["errors"].append(f"{full}: {e.__class__.__name__}")
                    log_scan_error(state, full, "scan-error", e.__class__.__name__)
                    save_json(STATE_FILE, state)
                shutil.rmtree(dest, ignore_errors=True)
                log_repo_usage(state, full, t_repo, meta)
                save_json(STATE_FILE, state)
            # Dec 28: the aimed AI read gets whatever time and free quota the backlog left
            if not args.offline and not getattr(args, "no_aimed", False):
                aimed_pass(api, cfg, state, meta, deepreader, file_texts, lambda found: finalize(found, ctx),
                           limit_s=max(300.0, batch_budget - (time.time() - batch_start)))
        elif not args.skip_clones and not args.offline:
            # non-backlog run: just scan targets + new repos, capped
            queue = (list(targets) + [r for r in meta["new_repos"] if r not in targets])[: int(gen.get("max_clones_per_run", 15))]
            for full in queue:
                dest = work / "clones" / full.replace("/", "__")
                try:
                    if clone_repo(full, dest, in_scope=repo_in_scope(full)):
                        found = scan_checkout(full, dest, state, args.full, meta, file_texts, deepreader)
                        shutil.rmtree(dest, ignore_errors=True)
                        finalize(found, ctx)
                        save_json(STATE_FILE, state)
                    else:
                        log_scan_error(state, full, "clone-failed", LAST_CLONE_ERR)
                        if LAST_CLONE_TOO_BIG:
                            finalize(remote_dep_check(api, full, state, meta, file_texts), ctx)
                            save_json(STATE_FILE, state)
                except Exception as e:  # noqa: BLE001
                    log(f"{full}: scan error {e.__class__.__name__}: {str(e)[:200]}")
                    meta["errors"].append(f"{full}: {e.__class__.__name__}")
                    log_scan_error(state, full, "scan-error", e.__class__.__name__)
                shutil.rmtree(dest, ignore_errors=True)

        # full-git-history secret scan: heavy (full clone), so first batch of a job only, and only
        # with time left (a full clone + trufflehog can take 20 min; past the kill, nothing is saved)
        # batch is killed at 2400 s on Actions; the laptop's 20-minute batches set HISTORY_LATEST_START_S
        hist_latest = int(os.environ.get("HISTORY_LATEST_START_S") or gen.get("history_latest_start_s", 1000))
        if args.backlog and not args.offline and not args.skip_orgs \
                and time.time() - RUN_START > hist_latest:
            log("history secret scan skipped this batch: not enough time left")
        elif args.backlog and not args.offline and not args.skip_orgs:
            log("history secret scan (git mode)")
            leftover += history_secret_scan(cfg, state, meta, work)
            save_json(STATE_FILE, state)   # checkpoint history rotation cursor before more heavy work
            # pattern sweeps: code-search for dangerous shapes across all orgs (watch-level leads)
            ps = cfg.get("patternsweep", {})
            if ps.get("enabled", True):
                log("pattern sweep (code search)")
                eorgs = [o for o in cfg.get("scope", {}).get("eligible_orgs", [])]
                leftover += patternsweep.sweep(api, eorgs, ps)

        if not args.offline:
            leftover += repojacking_pass(api, state, file_texts, meta)

        if not args.skip_variants and not args.offline:
            log("variant hunting")
            vf, ctx.leads = variants.hunt(api, cfg.get("orgs", {}).get("watch", []), cfg.get("variants", {}))
            wk = dt.date.today().isocalendar()
            if state.get("seed_hunt_week") != f"{wk[0]}-{wk[1]}":     # the known patterns once a week
                vf += variants.seed_hunt(api, cfg.get("orgs", {}).get("watch", []), variant_seeds())
                state["seed_hunt_week"] = f"{wk[0]}-{wk[1]}"
            for f in vf:
                f.new_code = True
            leftover += vf
    finally:
        shutil.rmtree(work, ignore_errors=True)

    finalize(leftover, ctx, final=True)
    return 0

if __name__ == "__main__":
    sys.exit(main())
