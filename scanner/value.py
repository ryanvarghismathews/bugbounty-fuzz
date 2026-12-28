"""Spend AI tokens only where money is.

value_tier(f, facts, cfg) -> ("high" | "low", reason)

high = classes Meta pays well for and that our fact checks can back up: CI chains (pwn request,
comment command, privileged expression injection, token theft, repo-jacking, self-hosted runner),
dependency confusion, LIVE-verified secrets, network-reachable deserialization, server-side
injection outside research demos. Everything else is "low": it goes straight to the watch list
with no AI call (and no Issue).
"""
from __future__ import annotations

DEFAULT_HIGH = ["ci.pwn-request", "ci.comment-command", "ci.expression-injection",
                "ci.token-in-git-url", "ci.repojacking", "ci.self-hosted-fork-pr",
                "dep.confusion", "depconfusion.", "secret.", "py.command-injection",
                "py.code-injection", "py.ssrf", "py.path-traversal", "py.unsafe-deserialization",
                "variant.unfixed-copy", "ai.", "php.cors-reflection"]
# code-level bugs (not CI / supply-chain / secrets) in these orgs are mostly research demos
DEFAULT_LOW_ORGS = ["facebookresearch"]
SUPPLY_CHAIN = ("ci.", "dep.confusion", "depconfusion.", "secret.")


def _match(rule: str, prefixes: list[str]) -> bool:
    return any(rule == p or (p.endswith(".") and rule.startswith(p)) or rule.startswith(p + "-")
               for p in prefixes)


def value_tier(f, facts: dict | None, cfg: dict | None = None) -> tuple[str, str]:
    cfg = cfg or {}
    high = list(cfg.get("high_value_rules") or DEFAULT_HIGH)
    lo = cfg.get("low_value_orgs_for_code_bugs")
    low_orgs = [o.lower() for o in (DEFAULT_LOW_ORGS if lo is None else lo)]   # [] = no low orgs
    rule = f.rule
    checks = (facts or {}).get("checks") or {}
    kind = (facts or {}).get("kind", "")
    if not _match(rule, high):
        return "low", f"class `{rule}` is not on the high-value list"
    org = f.repo.split("/")[0].lower()
    ev = getattr(f, "evidence", None) or {}
    shipped = bool(ev.get("published_package")) and ev.get("file_in_repo") is False and not ev.get("placeholder")
    # Dec 28: a private key can't be live-tested; one outside test, example and cert folders that
    # isn't a placeholder is worth the judge's time (a committed signing key was parked here)
    key = rule in ("secret.private-key", "secret.gitleaks-private-key", "secret.embedded-key") and \
        not checks.get("private_key_in_cert_dir") and not checks.get("test_or_example_path") and \
        not checks.get("placeholder_like") and not checks.get("doc_file")
    if kind == "secret" and not checks.get("verified_live") and not shipped and not key:
        return "low", "secret is not live-verified"
    if kind == "deserial" and not checks.get("network_source"):
        return "low", "deserialization of a local file (no network input)"
    if rule == "ci.expression-injection" and checks.get("parsed") and not checks.get("privileged_trigger") \
            and not checks.get("secrets_or_write_token"):
        return "low", "expression injection in an unprivileged workflow"
    if org in low_orgs and not rule.startswith(SUPPLY_CHAIN):
        return "low", f"code-level bug in a research org ({org})"
    return "high", "high-value class"
