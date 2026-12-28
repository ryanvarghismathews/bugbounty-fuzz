"""Writes Meta-form-shaped report folders, the daily summary, and GitHub Issues."""
from __future__ import annotations

import json
import re
from pathlib import Path

from .common import Finding, log

_MONO_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    "/Library/Fonts/Menlo.ttc", "C:/Windows/Fonts/consola.ttf",
]


import subprocess as _sp


def make_injection_poc(context: str, out_dir: Path) -> bool:
    """Safe local demo that an attacker-controlled Actions expression injects shell commands.

    Runs ONE constructed echo line with a benign marker payload in a temp dir (no network,
    no Meta systems). Proves the mechanism: if `context` reaches a run: shell, injection
    occurs. Writes poc_injection.sh, poc_injection_output.txt, poc_exploit.png.
    """
    import tempfile
    marker = "INJECTED_COMMAND_EXECUTED"
    # what an attacker would set the context value to:
    payload = f'"; echo {marker}-$(id -un); echo arbitrary-code-runs; #'
    # GitHub pastes the context value literally into the step script. A vulnerable step like
    #   echo "${{ {context} }}"
    # becomes, after substitution:
    vuln_line = f'echo "user value: {payload}"'
    script = (
        "#!/usr/bin/env bash\n"
        "# SAFE LOCAL SIMULATION - not run against Meta. Benign payload (prints a marker, runs id).\n"
        f"# Vulnerable workflow step uses: {context}\n"
        "# GitHub expands that expression into the step's shell BEFORE execution, so an\n"
        "# attacker who controls its value injects commands. Simulated substitution:\n"
        f"{vuln_line}\n"
    )
    try:
        with tempfile.TemporaryDirectory() as td:
            sh = Path(td) / "poc.sh"
            sh.write_text(script, encoding="utf-8")
            r = _sp.run(["bash", str(sh)], capture_output=True, text=True, timeout=15,
                        cwd=td, env={"PATH": "/usr/bin:/bin"})
        output = (r.stdout or "") + (r.stderr or "")
        proven = marker in output
        (out_dir / "poc_injection.sh").write_text(script, encoding="utf-8")
        (out_dir / "poc_injection_output.txt").write_text(
            f"$ bash poc.sh\n{output}\n[{'INJECTION CONFIRMED' if proven else 'did not inject'}]\n",
            encoding="utf-8")
        shot = "SAFE LOCAL SIMULATION - expression injection\n\n" + script + "\n$ bash poc.sh\n" + output
        render_terminal_png([l for l in shot.splitlines()], out_dir / "poc_exploit.png",
                            "PoC: Actions expression injection (local, benign payload)")
        return proven
    except Exception as e:  # noqa: BLE001
        log(f"injection PoC skipped: {e}")
        return False


def render_terminal_png(lines: list, out_path: Path, title: str) -> bool:
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return False
    font = None
    for p in _MONO_CANDIDATES:
        try:
            font = ImageFont.truetype(p, 14); break
        except OSError:
            continue
    font = font or ImageFont.load_default()
    pad, lh = 14, 20
    lines = [l[:160] for l in lines][:60]
    w = min(1500, max(640, 8 * (max((len(l) for l in lines), default=50) + 2) + 2 * pad))
    h = pad * 3 + lh * (len(lines) + 1)
    try:
        img = Image.new("RGB", (w, h), (24, 24, 24)); d = ImageDraw.Draw(img)
        d.text((pad, pad), title[:170], fill=(120, 200, 120), font=font)
        y = pad * 2 + lh
        for l in lines:
            col = (120, 255, 120) if "INJECTED_COMMAND_EXECUTED" in l else (220, 220, 220)
            d.text((pad, y), l, fill=col, font=font); y += lh
        img.save(out_path, "PNG"); return True
    except Exception as e:  # noqa: BLE001
        log(f"terminal png skipped: {e}"); return False


def render_proof_png(snippet: str, out_path: Path, highlight_line: int, title: str) -> bool:
    """Render a code snippet to a PNG with the vulnerable line highlighted. Best-effort."""
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return False
    lines = snippet.splitlines()
    if not lines:
        return False
    font = None
    for p in _MONO_CANDIDATES:
        try:
            font = ImageFont.truetype(p, 15)
            break
        except OSError:
            continue
    if font is None:
        try:
            font = ImageFont.load_default()
        except Exception:
            return False
    tfont = font
    pad, lh = 16, 22
    width = min(1400, max(620, 9 * (max((len(x) for x in lines), default=40) + 2) + 2 * pad))
    height = pad * 3 + lh * (len(lines) + 1)
    try:
        img = Image.new("RGB", (width, height), (253, 246, 227))
        d = ImageDraw.Draw(img)
        d.text((pad, pad), title[:160], fill=(80, 80, 80), font=tfont)
        y = pad * 2 + lh
        for ln in lines:
            m = re.match(r"^\s*(\d+):", ln)
            is_hit = bool(m) and int(m.group(1)) == highlight_line
            if is_hit:
                d.rectangle([(0, y - 2), (width, y + lh - 2)], fill=(255, 225, 110))
            d.text((pad, y), ln, fill=(20, 20, 20), font=font)
            y += lh
        img.save(out_path, "PNG")
        return True
    except Exception as e:  # never fail a report over an image
        log(f"proof image skipped: {e}")
        return False

IMPACT_T = {
    "ci.pwn-request": (
        "Any GitHub user can open a pull request from a fork that causes this privileged workflow to "
        "execute attacker-controlled code inside {repo}'s CI. That code runs with {loot}. An attacker can "
        "use this to steal those credentials and push commits, tamper with releases or published "
        "packages, or modify the repository, a supply-chain compromise affecting every downstream user "
        "of {repo}."),
    "ci.comment-command": (
        "Any GitHub user can comment on a pull request and make this privileged workflow check out and run "
        "their own code, because the workflow never checks the commenter's permission. That code runs with "
        "{loot}, so an outsider can steal those credentials and push to or tamper with {repo}."),
    "ci.repojacking": (
        "The workflow runs a GitHub Action from an account that no longer exists. Anyone can register that "
        "account name, publish an action at the same path, and have their code executed in {repo}'s CI with "
        "the workflow's token and secrets ({loot}), enabling repository tampering or credential theft."),
    "dep.confusion": (
        "A dependency name used by {repo} is not registered on the public package registry. An attacker can "
        "register it with malicious code; any install that resolves against the public registry (developer "
        "machines, CI, or users following the install instructions) would execute it."),
    "dep.confusion-go": (
        "A Go module that {repo} requires lives under a GitHub account that no longer exists. An attacker can "
        "register that account name and publish a repository at the same path; any build that fetches the "
        "module without a cached copy would compile and run the attacker's code."),
    "dep.confusion-domain": (
        "{repo} downloads code or packages from a domain that is no longer registered. An attacker can buy the "
        "domain and serve their own files; everyone who runs the install step (developers, CI, users following "
        "the instructions) would download and run them."),
    "dep.confusion-bucket": (
        "{repo} points at a cloud storage bucket that does not exist. An attacker can create a bucket with that "
        "name and serve files (models, data, installers) in its place, or collect data written to it."),
    "php.cors-reflection": (
        "{repo} answers cross-origin requests by echoing the caller's Origin and allowing credentials. Any "
        "website a logged-in user visits can call the endpoint with that user's cookies and read the reply."),
    "secret.embedded-key": (
        "{repo} has private-key bytes written into its source. Anyone with the source has the key, and can "
        "sign or decrypt as the product does; if devices share it, one copy covers all of them."),
    "dep.confusion-docsite": (
        "{repo}'s docs settings name a web address that points at a hosting service where no site is set up "
        "any more. An attacker can sign up there and serve their own pages on that address, which readers trust "
        "as the project's (phishing, fake install steps, cookies of the parent domain)."),
    "ci.token-in-git-url": (
        "The workflow writes a credential into .git/config. Any code that later runs in the same job, "
        "including code from the checked-out repository, can read it and act as the token's owner "
        "({loot}). If an outsider can influence that code, they obtain the token and can write to the "
        "repository or other resources it covers."),
    "ci.expression-injection": (
        "An outsider controls text (issue/PR title, body, branch name or commit message) that is pasted "
        "directly into a shell or script in {repo}'s workflow. Crafted text executes arbitrary commands in "
        "CI with {loot}, allowing credential theft and unauthorized changes to the repository."),
    "ci.self-hosted-fork-pr": (
        "Fork pull requests run on a self-hosted runner. An outsider can execute code on persistent "
        "Meta-controlled infrastructure, persist on the runner, and attack later jobs or the internal "
        "network the runner can reach."),
    "secret": (
        "A live-looking credential ({label}) is committed to the public repository {repo}. Anyone can copy "
        "it and act with its permissions. (Validity was NOT tested; Meta can check whether it is live.)"),
    "py.ssrf": (
        "A server endpoint fetches attacker-supplied URLs. Against a deployed instance an attacker can make "
        "the server request internal services or cloud metadata endpoints (e.g. 169.254.169.254), leaking "
        "credentials or internal data."),
    "py.path-traversal": (
        "A request handler opens files using attacker-supplied paths. An attacker can read or write files "
        "outside the intended directory on a deployed server (configuration, keys, model files)."),
    "py.unsafe-deserialization": (
        "Untrusted data is deserialized with a format that can construct arbitrary objects, giving remote "
        "code execution to anyone who can supply the data (e.g. a malicious model/checkpoint file or "
        "network payload)."),
    "py.command-injection": "Request input reaches a shell command, giving remote command execution on the server.",
    "py.code-injection": "Request input reaches eval/exec, giving remote code execution on the server.",
    "variant": (
        "Meta already fixed this exact code pattern as a security issue in {fix}. The same vulnerable code "
        "remains in {repo}, so the same attack applies here."),
}

REPRO_T = {
    "ci": [
        "Create a private test repository you own and copy `{path}` from {repo} at commit {short} into it unchanged.",
        "Add a dummy secret with the same name(s) ({secrets}) containing a harmless canary value.",
        "From a second GitHub account, fork the test repository and open a pull request whose change is a benign payload (e.g. a script step that prints `CANARY-$(whoami)` and the first 4 characters of the dummy secret).",
        "Trigger the workflow the same way an outsider would on the real repo ({triggers}).",
        "Observe in the Actions log that the fork's code ran in the privileged job and could read the dummy secret / write token.",
        "Point out that {repo}'s real workflow at {permalink} has the identical structure.",
    ],
    "secret": [
        "Open {permalink}.",
        "Observe the {label} committed at line {line} (commit {short}).",
        "Do NOT use the credential. Meta can verify whether it is live.",
    ],
    "py": [
        "Deploy {repo} locally at commit {short} with default configuration.",
        "Send a request to the endpoint served by `{function}` in `{path}` with a crafted value (e.g. `http://127.0.0.1:<port>/` for SSRF or `../../etc/hostname` for traversal).",
        "Observe the server performing the internal request / reading the out-of-root file.",
        "Vulnerable code: {permalink}.",
    ],
    "repojacking": [
        "Open {permalink} and note the `uses:` reference ({action}).",
        "Open https://github.com/{owner} : GitHub shows 404, the account does not exist.",
        "Do NOT register the account. Explain that any user could claim it and publish an action at that path.",
    ],
    "dep": [
        "Open {permalink} and note the dependency `{package}`.",
        "Look it up on the public registry ({registry}): it returns 404 / not found.",
        "Do NOT publish a package under that name. Explain that anyone could, and that installs using the public registry would fetch it.",
    ],
    "dep-go": [
        "Open {permalink} and note the required module ({package}).",
        "Open https://{package}: GitHub shows 404, the account does not exist.",
        "Do NOT register the account. Explain that anyone could claim it and publish a repository at that module path.",
    ],
    "dep-domain": [
        "Open {permalink} and note the download from `{package}`.",
        "Look the domain up with any WHOIS / RDAP service (e.g. https://rdap.org/domain/{package}): it is not registered.",
        "Do NOT buy the domain. Explain that anyone could, and serve their own files to everyone who runs this step.",
    ],
    "dep-bucket": [
        "Open {permalink} and note the bucket `{package}`.",
        "Request the bucket ({registry}): the cloud provider answers NoSuchBucket, so the name is free.",
        "Do NOT create the bucket. Explain that anyone could, and serve or collect data in its place.",
    ],
    "dep-docsite": [
        "Open {permalink} and note the docs address `{package}`.",
        "Look up its DNS and open it: it points at a hosting service that answers that no site is set up there.",
        "Do NOT set up a site there. Explain that anyone could, and serve pages on this address.",
    ],
    "variant": [
        "Review Meta's security fix {fix}.",
        "Open {permalink}: the same vulnerable line still exists.",
        "Apply the attack described in the fix to this location (verify reachability first).",
    ],
    "default": [
        "Open {permalink}.",
        "Review the code at line {line}.",
        "Demonstrate the issue on a local copy you own.",
    ],
}


def _family(rule: str) -> str:
    if rule.startswith("secret."):
        return "secret"
    if rule.startswith("variant."):
        return "variant"
    return rule


def _ctx(f: Finding) -> dict:
    ev = f.evidence
    loot = "; ".join(ev.get("loot", [])) or "the workflow's token and secrets"
    secrets = ", ".join(s.split(": ", 1)[1] for s in ev.get("loot", []) if s.startswith("secrets:")) or "any secrets used"
    commit = f.commit or "HEAD"
    return {
        "repo": f.repo, "path": f.path, "line": f.line, "short": commit[:10],
        "permalink": f"https://github.com/{f.repo}/blob/{commit}/{f.path}#L{f.line}",
        "loot": loot, "secrets": secrets, "triggers": ", ".join(ev.get("triggers", [])) or "its trigger",
        "label": ev.get("label", "credential"), "function": ev.get("function", "the handler"),
        "fix": ev.get("fix_commit", "a previous commit"),
        "action": ev.get("action", ""), "owner": ev.get("missing_owner", ""),
        "package": ev.get("package", ""), "registry": ev.get("registry", "PyPI/npm"),
    }


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", s).strip("-")[:60]


INTERNAL_EVIDENCE = {"fix_patch", "chain_parts", "checklist", "facts", "known_bug", "tier", "value",
                     "judge", "deferred", "provider", "consensus", "out_of_scope_cap", "unlisted_org_cap",
                     "sweep", "history"}


def _plain(v):
    """A value a Meta reviewer can read: scalars as they are, a list of scalars joined; else None."""
    if isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, (list, tuple)) and v and all(isinstance(x, (str, int, float)) for x in v):
        return ", ".join(str(x) for x in v)
    return None


def write_folder(day_dir: Path, idx: int, f: Finding, file_text: str | None) -> Path:
    ctx = _ctx(f)
    fam = _family(f.rule)
    ai = f.ai or {}
    folder = day_dir / f"F{idx:02d}_{_slug(f.repo.split('/')[-1])}_{_slug(f.rule)}_{f.fingerprint[:6]}"
    (folder / "attachments").mkdir(parents=True, exist_ok=True)

    title = ai.get("title") or f"{f.bug_class} in {f.repo} ({f.path.split('/')[-1]})"
    (folder / "title.txt").write_text(title.strip()[:150] + "\n", encoding="utf-8")

    # only plain facts a Meta reviewer can read; the scanner's own judging data (checklist, facts,
    # known_bug, tier, value) is internal and lives in VERIFY_FIRST.md, never in the pasted text
    facts = "\n".join(f"- **{k}:** {_plain(v)}" for k, v in f.evidence.items()
                      if k not in INTERNAL_EVIDENCE and v not in ("", [], None) and _plain(v) is not None)
    desc = f"""## Summary
{f.message}

## Affected component
- Repository: https://github.com/{f.repo}
- File: `{f.path}` line {f.line}
- Permalink: {ctx['permalink']}
- Bug class: {f.bug_class}

## Vulnerable code
```
{f.snippet}
```

## Root cause
{ai.get('reasoning') or f.message}

## Technical details
{facts or '- (none)'}

## Suggested fix
{_fix_hint(f)}
"""
    (folder / "description.md").write_text(desc, encoding="utf-8")

    if ai.get("impact"):
        impact = str(ai["impact"])
    else:
        tmpl = IMPACT_T.get(fam) or (f"Exploiting this {f.bug_class.lower()} in {{repo}} lets an attacker "
                                     f"compromise the confidentiality or integrity of the affected component.")
        impact = tmpl.format(**ctx)
    (folder / "impact.md").write_text(impact + "\n", encoding="utf-8")

    (folder / "mobile_version.txt").write_text("n/a\n", encoding="utf-8")

    users = "Attacker: any GitHub account with no access to the repository" if f.rule.startswith(("ci.", "variant")) else "n/a"
    env = f"Repository {f.repo} at commit {ctx['short']}, file {f.path}"
    setup = f"Users: {users}\n\nEnvironment: {env}\n\nBrowser: n/a\n\nOS: n/a\n"
    (folder / "setup_steps.md").write_text(setup, encoding="utf-8")

    steps = ai.get("repro_steps") if isinstance(ai.get("repro_steps"), list) and ai.get("repro_steps") else None
    if not steps:
        key = ("repojacking" if f.rule == "ci.repojacking" else "ci" if f.rule.startswith("ci.")
               else {"dep.confusion-go": "dep-go", "dep.confusion-domain": "dep-domain",
                     "dep.confusion-bucket": "dep-bucket", "dep.confusion-docsite": "dep-docsite"}.get(f.rule, "dep") if f.rule.startswith("dep.") else "py" if f.rule.startswith("py.")
               else fam if fam in REPRO_T else "default")
        steps = [s.format(**ctx) for s in REPRO_T[key]]
    (folder / "repro_steps.md").write_text(_numbered("\n".join(str(s) for s in steps)) + "\n",
                                           encoding="utf-8")

    att = folder / "attachments"
    (att / "snippet.txt").write_text(f"{ctx['permalink']}\n\n{f.snippet}\n", encoding="utf-8")
    # proof the user uploads to Meta's "Choose files": the exact-line permalink + a code screenshot
    (att / "proof_link.txt").write_text(ctx["permalink"] + "\n", encoding="utf-8")
    proof_png = render_proof_png(f.snippet, att / "proof.png", f.line,
                                 f"{f.repo}  {f.path}:{f.line}")
    if file_text and not f.rule.startswith("secret."):  # don't copy committed secrets around
        (att / ("vulnerable_" + Path(f.path).name)).write_text(file_text, encoding="utf-8")
    if f.evidence.get("fix_patch"):
        (att / "meta_fix_commit.diff").write_text(f.evidence["fix_patch"], encoding="utf-8")
    (att / "finding.json").write_text(json.dumps(f.to_dict(), indent=2), encoding="utf-8")

    if f.rule == "ci.expression-injection" and f.evidence.get("context"):
        if make_injection_poc(f.evidence["context"], att):
            (att / "poc_README.txt").write_text(
                "poc_exploit.png / poc_injection_output.txt show a LOCAL, SAFE simulation (benign payload,\n"
                "no Meta systems) proving the expression injects shell commands. For a full report, also run\n"
                "the step in a test repo you own and screenshot the Actions log.\n", encoding="utf-8")

    proof_files = ["proof_link.txt (the permalink to paste as the proof link)"]
    if (att / "poc_exploit.png").exists():
        proof_files.insert(0, "poc_exploit.png + poc_injection_output.txt (local PoC: the injection actually executing)")
    if proof_png:
        proof_files.insert(0, "proof.png (screenshot of the vulnerable code, bug line highlighted)")
    if file_text and not f.rule.startswith("secret."):
        proof_files.append(f"vulnerable_{Path(f.path).name} (the full affected file)")
    (folder / "PROOF_TO_UPLOAD.md").write_text(
        "# Proof to upload with the report\n\n"
        f"Proof link (paste into the report, and it is in `attachments/proof_link.txt`):\n{ctx['permalink']}\n\n"
        "Files to attach via Meta's \"Choose files\" (all in the `attachments/` folder):\n"
        + "\n".join(f"- {x}" for x in proof_files) + "\n", encoding="utf-8")

    j = ai.get("judge") or {}
    if j:
        tier = f.evidence.get("tier", "?")
        judge_block = (f"AI judge verdict: **{j.get('verdict', '?')}** "
                       f"(confidence {j.get('confidence', 0):.0%}, outsider-triggerable="
                       f"{j.get('outsider_triggerable')}, tier {tier})\n"
                       f"Judge reason: {j.get('reason', '')}\n"
                       f"Most important check: {j.get('verify_step') or 'Confirm an outsider can actually reach and trigger this.'}")
    else:
        judge_block = (f"AI verdict: {ai.get('exploitable', 'not triaged')} - {ai.get('attacker', '')}\n"
                       f"Most important check: {ai.get('verify_first', 'Confirm an outsider can actually reach and trigger this.')}")
    fx = f.evidence.get("facts") or {}
    fact_lines = [f"- {k}: {v}" for k, v in (fx.get("checks") or {}).items() if v not in (None, "", [])]
    facts_block = ("Facts checked by code (read-only):\n" + "\n".join(fact_lines)) if fact_lines else \
        "Facts checked by code: none for this class"
    kb = f.evidence.get("known_bug") or {}
    if kb.get("checked"):
        rel = kb.get("related") or []
        known_block = ("Public advisories (GitHub Advisory DB / OSV): "
                       + ("same weakness in this project: " + ", ".join(f"{r['id']} ({r['why']})" for r in rel[:4])
                          if rel else "none about this file or bug class"))
    elif kb:
        known_block = "Public advisories: could not check (" + "; ".join(kb.get("errors", [])[:2]) + ")"
    else:
        known_block = "Public advisories: not checked"
    verify = f"""# Verify before submitting (not part of the Meta form)

Score: **{f.score}/100** (rule score {f.rule_score})
Score breakdown: {'; '.join(f.score_notes)}

{judge_block}

{facts_block}

{known_block}

Possible duplicates found: {', '.join(f.dup.get('matches', [])) or 'none found'}

Auto-checks: fixed-upstream=re-verified at alert; in-scope={f.repo.split('/')[0]}; fork-PR approval={_fork_line(f)}

Checklist:
- [ ] Reproduced on a copy you own (never attack Meta's real CI or servers)
- [ ] Confirmed it is in scope on bugbounty.meta.com
- [ ] Rewrote title / impact / steps in your own words and checked every claim
- [ ] Checked the repo's latest commit: not already fixed
- [ ] After submitting, label the GitHub Issue `submitted` (or `false-positive` / `duplicate`)\n- [ ] Closing it as not worth it? Add a `why:` label (e.g. `why:test-code`) or a comment starting `reason:` so the scanner learns
"""
    (folder / "VERIFY_FIRST.md").write_text(verify, encoding="utf-8")
    write_submit_file(folder, f)
    return folder


def _read(folder: Path, name: str) -> str:
    try:
        return (folder / name).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


ZIP_NAME = "proof.zip"
ZIP_SKIP = {"finding.json"}        # the scanner's own record of the lead: internal, not proof for Meta
_STEP_RE = re.compile(r"^\s*(?:\d+\s*[.)]|[-*\u2022])\s+")


def _numbered(text: str) -> str:
    """Number step lines 1, 2, 3... whatever they started with (an AI write-up may send "1)", "-" or
    already-numbered lines). A line that is indented or follows no step stays as it is."""
    out, n, fence = [], 0, False
    for ln in (text or "").splitlines():
        if ln.strip().startswith("```"):
            fence = not fence
            out.append("   " + ln.strip())
            continue
        if fence:
            out.append("   " + ln)
            continue
        if not ln.strip():
            continue
        if _STEP_RE.match(ln) and not ln.startswith(("  ", "\t")):
            n += 1
            out.append(f"{n}. {_STEP_RE.sub('', ln, count=1).strip()}")
        elif n == 0 or not ln.startswith((" ", "\t")):
            n += 1
            out.append(f"{n}. {ln.strip()}")
        else:
            out.append("   " + ln.strip())
    return "\n".join(out)


def _demote(md: str) -> str:
    """Headings inside a pasted section go one level down, so they sit under the form's own heading."""
    return re.sub(r"^(#{1,5}) ", lambda m: "#" + m.group(1) + " ", md or "", flags=re.M)


def build_proof_zip(folder: Path) -> Path | None:
    """proof.zip next to attachments/: every proof file (screenshots, text, the affected file) in one
    download. Same bytes for the same files, so a rewrite doesn't make a new commit for nothing."""
    import zipfile
    att = folder / "attachments"
    files = sorted(p for p in att.iterdir() if p.is_file() and p.name not in ZIP_SKIP) if att.is_dir() else []
    out = folder / ZIP_NAME
    if not files:
        out.unlink(missing_ok=True)
        return None
    tmp = folder / (ZIP_NAME + ".tmp")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            for p in files:
                zi = zipfile.ZipInfo(p.name, date_time=(2020, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = 0o644 << 16
                z.writestr(zi, p.read_bytes())
        tmp.replace(out)
        return out
    except (OSError, zipfile.BadZipFile) as e:
        log(f"proof zip not made for {folder.name}: {e}")
        tmp.unlink(missing_ok=True)
        return None


def proof_zip_link(folder: Path, repo: str | None = None) -> str | None:
    """Download link for proof.zip in the PRIVATE repo, or None where there is none to give.
    Only folders under reports/imported/ (the private repo's copy) get a link, so lead details are
    only reachable by someone signed in with access to that repo."""
    import os
    from .common import ROOT
    repo = repo if repo is not None else os.environ.get("GITHUB_REPOSITORY", "")
    try:
        rel = folder.resolve().relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        return None
    if not repo or not rel.startswith("reports/imported/") or not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
        return None
    return f"https://github.com/{repo}/raw/HEAD/{rel}/{ZIP_NAME}"


def _private_folder(folder: Path) -> bool:
    from .common import ROOT
    try:
        return folder.resolve().relative_to(ROOT.resolve()).as_posix().startswith("reports/imported/")
    except ValueError:
        return False


def write_submit_file(folder: Path, f: Finding, ans: dict | None = None, repo: str | None = None) -> Path:
    """SUBMIT_TO_META.md: Meta's report form, box by box and in the form's order (Title, Description,
    Impact, Mobile app version, Setup steps, Reproduction steps), then Proof: one link that downloads
    every proof file as proof.zip. The checklist sits above the form, marked as not part of it.
    Built from the folder's own files, so it can be rewritten after the private import judges a lead."""
    from . import checklist as checklist_mod     # local import: checklist imports nothing from here
    ans = ans or (f.evidence or {}).get("checklist")
    check = checklist_mod.as_markdown(ans) if ans and all(k in ans for k in ("q1", "q2", "q3")) else \
        "_Checklist not answered yet: this lead has not been judged._"
    perm = _read(folder, "attachments/proof_link.txt")
    link = None
    if _private_folder(folder) and build_proof_zip(folder):
        link = proof_zip_link(folder, repo)
    att = folder / "attachments"
    inside = sorted(p.name for p in att.iterdir() if p.is_file() and p.name not in ZIP_SKIP) if att.is_dir() else []
    if link:
        proof = f"Download all proof files (one zip): {link}"
    elif (folder / ZIP_NAME).exists():
        proof = f"All proof files are in `{ZIP_NAME}` in this report folder."
    else:
        proof = "All proof files are in the `attachments/` folder of this report."
    proof += "\n\nAttach every file in it with Meta's \"Choose files\":\n" + \
        ("\n".join(f"{i}. {n}" for i, n in enumerate(inside, 1)) or "1. (no files yet)")
    if perm:
        proof += f"\n\nProof link (exact line on GitHub): {perm}"
    setup = _read(folder, "setup_steps.md") or "Users: n/a\n\nEnvironment: n/a\n\nBrowser: n/a\n\nOS: n/a"
    text = f"""# Ready to paste into Meta's bug bounty form

Not part of the form: do the last check yourself first. Follow the steps on a copy you own (never on
Meta's real systems), and change any line that turns out wrong. Nothing here has been sent to Meta.

### Is it worth sending?
{check}

---

## Title
{_read(folder, "title.txt")}

## Description
{_demote(_read(folder, "description.md"))}

## Impact
{_read(folder, "impact.md")}

## Mobile app version
{_read(folder, "mobile_version.txt") or "n/a"}

## Setup steps
{setup}

## Reproduction steps
{_numbered(_read(folder, "repro_steps.md")) or "1. (no steps written yet)"}

## Proof
{proof}
"""
    out = folder / "SUBMIT_TO_META.md"
    out.write_text(text, encoding="utf-8")
    return out


def _fork_line(f) -> str:
    fa = f.evidence.get("fork_approval")
    if not fa:
        return "n/a"
    v = fa.get("verdict")
    if v == "executes":
        ex = ("; e.g. " + ", ".join(fa.get("examples", [])[:2])) if fa.get("examples") else ""
        return f"fork-triggered runs EXECUTE without an approval gate ({fa.get('executed_fork_runs')} seen){ex}"
    if v == "approval-required":
        return f"fork PRs appear to REQUIRE approval ({fa.get('gated_fork_runs')} gated runs) - likely not outsider-triggerable"
    return "unknown (no fork-triggered runs found to judge from; verify manually)"


def _fix_hint(f: Finding) -> str:
    r = f.rule
    if r == "ci.comment-command":
        return "Check the commenter's permission (e.g. getCollaboratorPermissionLevel or author_association) before checking out PR code, or require a maintainer-applied label."
    if r == "ci.repojacking":
        return "Replace the action with a maintained one (or vendor it), and pin every third-party action to a full commit SHA."
    if r == "dep.confusion-go":
        return "Replace the module with its maintained fork or vendor it, and keep go.sum checked in so a changed module fails verification."
    if r == "dep.confusion-domain":
        return "Re-register the domain, or switch the download to a host Meta controls and verify a checksum of what is downloaded."
    if r == "dep.confusion-bucket":
        return "Create the bucket under Meta's account to reserve the name, or remove the reference and use a bucket Meta owns."
    if r == "php.cors-reflection":
        return "Compare the Origin with a fixed allow-list before echoing it, or drop Access-Control-Allow-Credentials."
    if r == "dep.confusion-docsite":
        return "Remove the DNS record that points at the hosting service, or set the site up there again under Meta's account."
    if r == "dep.confusion":
        return "Register/reserve the name on the public registry, or use a scoped/namespaced name and configure the installer to use only the private index for it."
    if r == "ci.pwn-request":
        return ("Do not check out or execute fork code in privileged workflows. Split into an unprivileged "
                "`pull_request` job that produces artifacts and a privileged job that only consumes data, or "
                "gate on `github.event.workflow_run.head_repository.full_name == github.repository`.")
    if r == "ci.token-in-git-url":
        return "Use actions/checkout with `persist-credentials: false`, or pass the token via a credential helper scoped to a single push step."
    if r == "ci.expression-injection":
        return "Pass the value through an `env:` variable and reference it as a quoted shell variable instead of `${{ }}` interpolation."
    if r.startswith("secret."):
        return "Revoke/rotate the credential, remove it from history, and load it from a secret store."
    if r == "py.ssrf":
        return "Allow-list destination hosts/schemes and block private, loopback and link-local address ranges after DNS resolution."
    if r == "py.path-traversal":
        return "Resolve the path and verify it stays under the intended base directory; reject absolute paths and `..`."
    if r == "py.unsafe-deserialization":
        return "Use a safe format (JSON, safetensors) or `torch.load(..., weights_only=True)` / `yaml.safe_load`."
    return "Validate and constrain attacker-controlled input before it reaches this sink."


def issue_body(f: Finding, folder_rel: str, repo_url: str | None) -> str:
    def rd(name):
        try:
            return (Path(folder_rel) / name).read_text(encoding="utf-8")
        except OSError:
            return ""
    link = f"{repo_url}/tree/HEAD/{folder_rel}" if repo_url else folder_rel
    zip_ok = (Path(folder_rel) / ZIP_NAME).exists()
    if zip_ok and repo_url:
        proof_line = f"Download all proof files (one zip): {repo_url}/raw/HEAD/{folder_rel}/{ZIP_NAME}"
    elif repo_url:
        proof_line = f"Proof files are in the report folder's `attachments/`: {link}/attachments"
    else:
        proof_line = f"Proof files: `{folder_rel}/{ZIP_NAME if zip_ok else 'attachments/'}`"
    perm = rd("attachments/proof_link.txt").strip()
    if perm:
        proof_line += f"\n\nProof link (exact line on GitHub): {perm}"
    ans = (f.evidence or {}).get("checklist")
    check = ""
    if ans and all(k in ans for k in ("q1", "q2", "q3")):
        from . import checklist as checklist_mod
        check = ("### Is it worth sending? (checked automatically)\n" + checklist_mod.as_markdown(ans)
                 + "\n\nReady to paste: `SUBMIT_TO_META.md` in the report folder.\n")
    body = f"""**Score {f.score}/100** | `{f.rule}` | {f.repo} | [report folder]({link})

> Draft only. Verify on a copy you own before submitting. See VERIFY_FIRST.md in the folder.

{check}

<details><summary>Verify first (not part of the form)</summary>

{_demote(_demote(rd('VERIFY_FIRST.md')))}
</details>

---

### Title
{rd('title.txt')}
### Description
{_demote(rd('description.md'))}
### Impact
{rd('impact.md')}
### Mobile app version
{rd('mobile_version.txt').strip() or 'n/a'}

### Setup steps
{rd('setup_steps.md')}
### Reproduction steps
{_numbered(rd('repro_steps.md'))}

### Proof
{proof_line}

<!-- fp:{f.fingerprint} rule:{f.rule} -->
"""
    return _fit_issue(body, f"<!-- fp:{f.fingerprint} rule:{f.rule} -->")


def _fit_issue(body: str, marker: str, limit: int = 64000) -> str:
    """GitHub's body limit is 65536; cut the middle, never the fp marker at the end (it is how
    later runs find this Issue: cutting it off would let the next import open a duplicate)."""
    if len(body) <= limit:
        return body
    note = "\n\n[... cut to fit GitHub's size limit; the full report is in the folder above ...]\n\n"
    tail = "\n\n" + marker + "\n"
    return body[: limit - len(note) - len(tail)] + note + tail


def write_summary(day_dir: Path, reported: list[Finding], watch: list[Finding], suppressed: list[Finding],
                  leads: list[dict], meta: dict, suffix: str = "") -> Path:
    lines = [f"# Scan summary {day_dir.name}", ""]
    lines.append(f"- Repos code-scanned: {meta.get('scanned', 0)} | Workflows checked: {meta.get('workflows', 0)} "
                 f"| New repos seen: {len(meta.get('new_repos', []))}")
    lines.append(f"- Tools: {meta.get('tools')} | AI: {meta.get('ai')}")
    lines.append(f"- Reported (>= threshold): {len(reported)} | Watch list: {len(watch)} | Suppressed: {len(suppressed)}")
    lines.append("")
    lines.append("## Reported leads")
    for f in reported:
        lines.append(f"- **{f.score}** `{f.rule}` {f.repo} `{f.path}:{f.line}` - {f.message[:160]}")
    if not reported:
        lines.append("- none today")
    if meta.get("held_back"):
        lines.append("\n## Held back by strict mode (scored high, but not proven enough for an Issue)")
        lines += [f"- {x}" for x in meta["held_back"][:40]]
    lines.append("\n## Watch list (below threshold, worth a glance)")
    for f in watch[:40]:
        tag = " (org not in listed Meta scope: ask Meta first)" if f.evidence.get("out_of_scope_cap") else ""
        lines.append(f"- {f.score} `{f.rule}` {f.repo} `{f.path}:{f.line}`{tag}")
    if meta.get("new_repos"):
        lines.append("\n## New repos in watched orgs")
        lines += [f"- https://github.com/{r}" for r in meta["new_repos"]]
    if meta.get("changed_workflows"):
        lines.append("\n## New or changed workflows")
        lines += [f"- {w}" for w in meta["changed_workflows"][:60]]
    if leads:
        lines.append("\n## Recent security-fix commits (variant hunting)")
        for l in leads:
            extra = f" -> unfixed copies: {', '.join(l['unfixed_copies'])}" if l["unfixed_copies"] else ""
            lines.append(f"- [{l['repo']}]({l['url']}) {l['title']}{extra}")
    if meta.get("moved_to_finished"):
        lines.append("\n## Moved to finished/ (you labeled these submitted)")
        lines += [f"- {x}" for x in meta["moved_to_finished"]]
    if meta.get("deferred_alerts"):
        lines.append("\n## Alerts deferred to next run (Issue cap reached)")
        lines += [f"- {x}" for x in meta["deferred_alerts"]]
    if meta.get("fixed_before_alert"):
        lines.append("\n## Fixed upstream before alerting (skipped)")
        lines += [f"- {x}" for x in meta["fixed_before_alert"]]
    if meta.get("errors"):
        lines.append("\n## Errors")
        lines += [f"- {e}" for e in meta["errors"]]
    p = day_dir / f"SUMMARY{suffix}.md"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p
