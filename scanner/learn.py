"""Learn from your closes: close reasons -> rules, so the same junk never comes back.

How you record a reason (works from the GitHub phone app, no Claude needed):
  * add a label that starts with `why:` before/after closing the lead Issue, e.g.
      why:not-persisted   why:no-attacker-exec   why:fork-cannot-trigger   why:guarded
      why:test-code       why:placeholder        why:not-a-package         why:name-claimed
      why:local-file      why:out-of-scope       why:duplicate             why:low-value
    (the hourly import creates these labels), or
  * write a comment whose first line starts with `reason:` (free text), e.g. "reason: dev-only script".

The hourly import reads closed lead Issues, stores fingerprint -> reason in state["close_reasons"],
and when the SAME (rule, reason) repeats `min_repeats` times it writes a rule to learned_rules.toml.
A rule either checks a fact (e.g. token_persisted == False) or, for a free-text reason, the scope
(same rule + repo [+ folder]). New findings that match a rule go to the watch list, not an Issue.
Edit learned_rules.toml to turn a rule off (enabled = false).
"""
from __future__ import annotations

import datetime as dt
import os
import re
from pathlib import Path

from .common import ROOT, is_test_like, log

MARK_RE = re.compile(r"<!--\s*fp:([0-9a-f]{16})\s+rule:(\S+)\s*-->")
FILE_RE = re.compile(r"- File: `([^`]+)` line (\d+)")
REPO_RE = re.compile(r"\| `[^`]+` \| ([\w.-]+/[\w.-]+) \|")
REASON_COMMENT_RE = re.compile(r"^\s*reason\s*:\s*(.+)$", re.I | re.M)
LEARNED_FILE = "learned_rules.toml"

# reason slug -> (description, predicate on a finding dict). Predicates read the facts the public
# scan stored in evidence["facts"]["checks"] (or the finding itself).
def _ck(fd: dict) -> dict:
    return (((fd.get("evidence") or {}).get("facts") or {}).get("checks")) or {}


REASONS = {
    "not-persisted": ("token passed inline to one git command, not stored",
                      lambda fd: _ck(fd).get("token_persisted") is False),
    "no-attacker-exec": ("no attacker-controlled code runs",
                         lambda fd: _ck(fd).get("attacker_code_executes") is False),
    "fork-cannot-trigger": ("outsiders cannot trigger the workflow",
                            lambda fd: _ck(fd).get("fork_can_trigger") is False),
    "guarded": ("job guarded / approval-gated",
                lambda fd: bool(_ck(fd).get("job_guard") or _ck(fd).get("environment_gate")
                                or _ck(fd).get("fork_approval") == "approval-required")),
    "test-code": ("test / example / fixture code", lambda fd: is_test_like(fd.get("path", ""))
                  or bool(_ck(fd).get("test_or_example_path"))),
    "placeholder": ("placeholder / example secret, not live",
                    lambda fd: bool(_ck(fd).get("placeholder_like") or _ck(fd).get("private_key_in_cert_dir"))
                    and not _ck(fd).get("verified_live")),
    "not-a-package": ("stdlib / non-package dependency name",
                      lambda fd: bool(_ck(fd).get("stdlib_or_nonpackage"))),
    "name-claimed": ("dependency name already registered", lambda fd: _ck(fd).get("claimed_now") is True),
    "local-file": ("deserializes a local file, no network input",
                   lambda fd: _ck(fd).get("source") == "local-file"),
    "unprivileged": ("unprivileged workflow, no secrets", lambda fd: _ck(fd).get("parsed") is True
                     and not _ck(fd).get("privileged_trigger") and not _ck(fd).get("secrets_or_write_token")),
}
SCOPE_ONLY = {"out-of-scope": "org/repo out of scope", "duplicate": "already reported",
              "low-value": "not worth reporting"}


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")[:60] or "unspecified"


def _parse_issue(it: dict) -> dict | None:
    body = it.get("body") or ""
    m = MARK_RE.search(body)
    if not m:
        return None
    rec = {"fp": m.group(1), "rule": m.group(2), "issue": it.get("number"),
           "closed_at": it.get("closed_at") or "", "state_reason": it.get("state_reason") or ""}
    mf = FILE_RE.search(body)
    if mf:
        rec["path"], rec["line"] = mf.group(1), int(mf.group(2))
    mr = REPO_RE.search(body)
    if mr:
        rec["repo"] = mr.group(1)
    else:   # title "[score] class - owner/repo (file)"
        mt = re.search(r" - ([\w.-]+/[\w.-]+)", it.get("title") or "")
        if mt:
            rec["repo"] = mt.group(1)
    labels = [l.get("name", "") if isinstance(l, dict) else str(l) for l in it.get("labels") or []]
    whys = [l.split(":", 1)[1] for l in labels if l.lower().startswith("why:")]
    if whys:
        rec["reason"] = slug(whys[0])
        rec["reason_source"] = "label"
    rec["labels"] = labels
    return rec


def collect(gh, own_repo: str, state: dict, seed: dict | None = None, max_comment_reads: int = 40) -> int:
    """Read closed lead Issues; record fp -> reason. Returns how many new reasons were recorded."""
    cr = state.setdefault("close_reasons", {})
    new = 0
    for fp, rec in (seed or {}).items():
        if fp not in cr:
            cr[fp] = dict(rec, reason=slug(rec.get("reason", "")), reason_source="seed")
            new += 1
    if gh is None or not own_repo:
        return new
    reads = 0
    for it in gh.labeled_issues(own_repo, "lead"):
        if it.get("state") != "closed" or it.get("pull_request"):
            continue
        rec = _parse_issue(it)
        if not rec:
            continue
        old = cr.get(rec["fp"])
        if old and old.get("reason") and old.get("reason") != "unspecified" and \
                not (rec.get("reason") and rec["reason"] != old["reason"]):
            continue
        if not rec.get("reason") and int(it.get("comments") or 0) > 0 and reads < max_comment_reads:
            reads += 1
            for c in gh.paginate(f"/repos/{own_repo}/issues/{it['number']}/comments", limit=30) or []:
                m = REASON_COMMENT_RE.search(c.get("body") or "")
                if m:
                    rec["reason"] = slug(m.group(1).splitlines()[0])
                    rec["reason_text"] = m.group(1).splitlines()[0][:200]
                    rec["reason_source"] = "comment"
        if not rec.get("reason"):
            if "false-positive" in rec["labels"]:
                rec["reason"] = "false-positive"     # labelled FP but no why: given
            else:
                continue                              # closed with no reason: nothing to learn
        if not old or old.get("reason") != rec["reason"]:
            new += 1
        cr[rec["fp"]] = rec
    return new


def derive(state: dict, min_repeats: int = 3) -> list[dict]:
    """Group recorded reasons by (rule, reason); a group with >= min_repeats becomes a rule."""
    groups: dict[tuple, list[dict]] = {}
    for fp, rec in (state.get("close_reasons") or {}).items():
        r = rec.get("reason") or ""
        if not r or r in ("unspecified",):
            continue
        groups.setdefault((rec.get("rule", ""), r), []).append(dict(rec, fp=fp))
    rules = []
    for (rule, reason), recs in sorted(groups.items()):
        if len(recs) < min_repeats or not rule:
            continue
        rid = f"{rule}|{reason}"
        if reason in REASONS:
            rules.append({"id": rid, "rule": rule, "reason": reason, "kind": "fact",
                          "about": REASONS[reason][0], "count": len(recs), "enabled": True})
            continue
        # free-text / scope reason: learn the narrowest scope all examples share
        repos = {x.get("repo", "") for x in recs}
        r_ = {"id": rid, "rule": rule, "reason": reason, "kind": "scope",
              "about": SCOPE_ONLY.get(reason, (recs[0].get("reason_text") or reason)[:120]),
              "count": len(recs), "enabled": True}
        if len(repos) == 1 and "" not in repos:
            r_["repo"] = repos.pop()
            dirs = {str(Path(x.get("path", "")).parent) for x in recs}
            if len(dirs) == 1 and "" not in dirs and "." not in dirs:
                r_["path_prefix"] = dirs.pop().rstrip("/") + "/"
        elif reason == "false-positive":
            continue   # a bare FP label across repos is too vague to suppress anything
        else:
            orgs = {x.get("repo", "").split("/")[0] for x in recs}
            if len(orgs) == 1 and "" not in orgs:
                r_["org"] = orgs.pop()
            elif reason not in ("low-value", "out-of-scope"):
                continue   # only "this whole class isn't worth it" may apply across orgs
        rules.append(r_)
    return rules


def load_rules(path: Path | None = None) -> list[dict]:
    p = path or (ROOT / LEARNED_FILE)
    return _load_any(p) if p.exists() else []


def _load_any(p: Path) -> list[dict]:
    import tomllib
    try:
        with p.open("rb") as fh:
            return list(tomllib.load(fh).get("rule", []))
    except (OSError, tomllib.TOMLDecodeError) as e:
        log(f"learned rules not loaded ({p.name}): {e}")
        return []


def merge_and_write(derived: list[dict], path: Path | None = None) -> list[dict]:
    """Keep the user's enabled=false edits; refresh counts; write TOML."""
    p = path or (ROOT / LEARNED_FILE)
    if p.exists():
        import tomllib
        try:
            with p.open("rb") as fh:
                tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError) as e:
            # never rewrite over a file we can't read: it may hold your enabled=false / manual rules
            log(f"learned rules file unreadable ({e}); left as it is, not refreshed")
            return _load_any(p)
    old = {r.get("id"): r for r in (_load_any(p) if p.exists() else [])}
    out = []
    for r in derived:
        o = old.get(r["id"])
        if o is not None and o.get("enabled") is False:
            r["enabled"] = False
        out.append(r)
    for rid, o in old.items():             # keep hand-written rules that no longer derive
        if rid not in {r["id"] for r in out} and o.get("manual"):
            out.append(o)
    lines = ["# Rules learned from your close reasons (written by scanner/learn.py, hourly).",
             "# A matching new finding goes to the watch list instead of opening an Issue.",
             "# Turn one off with enabled = false (kept on the next refresh). Add manual = true to a",
             "# rule you write by hand so it is never dropped.",
             f"# updated {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", ""]
    for r in out:
        lines.append("[[rule]]")
        for k in ("id", "rule", "reason", "kind", "about", "repo", "org", "path_prefix", "count", "enabled", "manual"):
            if k in r:
                v = r[k]
                if isinstance(v, bool):
                    lines.append(f"{k} = {'true' if v else 'false'}")
                elif isinstance(v, int):
                    lines.append(f"{k} = {v}")
                else:
                    txt = re.sub(r"[\x00-\x1f\x7f]", " ", str(v).replace(chr(92), "/").replace(chr(34), chr(39)))
                    lines.append(f'{k} = "{txt}"')
        lines.append("")
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text("\n".join(lines), encoding="utf-8")
    os.replace(tmp, p)
    return out


def match(fd: dict, rules: list[dict]) -> str:
    """Reason string if a learned rule says this finding is junk, else ''."""
    rule = fd.get("rule", "")
    for r in rules:
        if not r.get("enabled", True) or r.get("rule") != rule:
            continue
        if r.get("kind") == "fact":
            pred = REASONS.get(r.get("reason", ""), (None, None))[1]
            if pred and pred(fd):
                return f"learned rule `{r['id']}` ({r.get('about', '')}, {r.get('count', 0)} past closes)"
        else:
            if r.get("repo") and fd.get("repo") != r["repo"]:
                continue
            if r.get("org") and str(fd.get("repo", "")).split("/")[0] != r["org"]:
                continue
            if r.get("path_prefix") and not str(fd.get("path", "")).startswith(r["path_prefix"]):
                continue
            if not (r.get("repo") or r.get("org")) and r.get("reason") not in ("low-value", "out-of-scope"):
                continue
            return f"learned rule `{r['id']}` ({r.get('about', '')}, {r.get('count', 0)} past closes)"
    return ""


def ensure_labels(gh, own_repo: str) -> None:
    for s in list(REASONS) + list(SCOPE_ONLY):
        try:
            gh.ensure_label(own_repo, f"why:{s}", "bfdadc")
        except Exception as e:  # noqa: BLE001
            log(f"label why:{s} not created: {e}")
