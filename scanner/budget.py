"""Daily AI token budget guard.

Groq's free tier gives each key ~200,000 tokens/day. Several jobs share one key (two public scan
pipelines, the private import, the judge test set), and a single greedy step once used the whole
day before the judge got a call. This guard:

  * gives each job ("pool") a fixed share of each provider key's daily tokens,
  * inside a pool, reserves part of the share for HIGH-priority calls (judging high-tier leads),
    so low-priority work (report prose for lower tiers, eval runs) can never drain it,
  * records real usage from each response, and remembers a provider that hit its daily 429 so later
    batches skip it at once. Groq's daily limit is a ROLLING 24h window, so "dry" is not for the rest
    of the UTC day: it lasts until the provider's own "try again in ..." time (or [budget]
    dry_retry_minutes when it gives none), then the provider is tried again.

State lives in state["token_ledger"] = {"date": "YYYY-MM-DD", "used": {provider: n},
"dry": [provider, ...], "dry_until": {provider: iso}} and resets each UTC day. A provider in "dry"
with no "dry_until" entry (older ledgers) stays dry for the rest of that UTC day.
"""
from __future__ import annotations

import datetime as dt
import os
import re

DEFAULT_SHARES = {"code-scan": 0.35, "code-scan-fb": 0.35, "private": 0.15, "eval": 0.15}


MIN_DRY_S, MAX_DRY_S = 120, 6 * 3600


def parse_retry_seconds(header: str | None = None, detail: str | None = None) -> float | None:
    """Seconds until a rate-limited provider may be tried again, from its Retry-After header or from
    Groq's "please try again in 1h2m3.5s" text. None when neither says."""
    try:
        if header not in (None, ""):
            v = float(header)
            if v > 0:
                return v
    except (TypeError, ValueError):
        pass
    m = re.search(r"try again in\s*((?:\d+(?:\.\d+)?\s*(?:h|ms|m|s)\s*)+)", (detail or "").lower())
    if not m:
        return None
    total = 0.0
    for num, unit in re.findall(r"(\d+(?:\.\d+)?)\s*(ms|h|m|s)", m.group(1)):
        total += float(num) * {"h": 3600, "m": 60, "s": 1, "ms": 0.001}[unit]
    return total or None


def active_dry(led: dict | None, now: dt.datetime | None = None) -> list[str]:
    """Providers in a ledger that are still dry at `now` (expired dry_until entries are left out)."""
    led = led or {}
    now = now or dt.datetime.now(dt.timezone.utc)
    until = led.get("dry_until") or {}
    out = []
    for p in led.get("dry") or []:
        u = until.get(p)
        if u:
            try:
                if dt.datetime.fromisoformat(u) <= now:
                    continue
            except (TypeError, ValueError):
                pass
        out.append(p)
    return out


def estimate_tokens(*texts: str, max_out: int = 1200) -> int:
    # ~3.5 chars/token for code+English, plus the reply budget
    return int(sum(len(t or "") for t in texts) / 3.5) + max_out


class TokenBudget:
    def __init__(self, state: dict | None, cfg: dict | None = None, pool: str | None = None,
                 today: str | None = None):
        cfg = cfg or {}
        self.state = state if state is not None else {}
        self.daily = int(cfg.get("daily_tokens_per_key", 200000))
        self.provider_daily = {k: int(v) for k, v in (cfg.get("provider_daily") or {}).items()}
        self.reserve = float(cfg.get("reserve_high_fraction", 0.5))
        self.dry_retry_s = float(cfg.get("dry_retry_minutes", 60)) * 60
        shares = dict(DEFAULT_SHARES)
        shares.update(cfg.get("shares") or {})
        self.pool = pool or os.environ.get("TOKEN_POOL") or "private"
        self.share = float(shares.get(self.pool, cfg.get("default_share", 0.15)))
        self.today = today or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        led = self.state.get("token_ledger") or {}
        if led.get("date") != self.today:
            # Groq's limit is a rolling 24h window: a key still waiting at midnight keeps waiting
            # (else each pool burns one call per key on a certain 429 right after 00:00 UTC)
            carry = {}
            try:
                still = set(active_dry(led, dt.datetime.now(dt.timezone.utc)))
                carry = {k: v for k, v in (led.get("dry_until") or {}).items() if k in still}
            except Exception:  # noqa: BLE001 - an odd old ledger just starts clean
                carry = {}
            led = {"date": self.today, "used": {}, "dry": sorted(carry), "denied": 0}
            if carry:
                led["dry_until"] = carry
        led.setdefault("used", {})
        led.setdefault("dry", [])
        self.state["token_ledger"] = led
        self.led = led
        self._now = None            # tests may pin the clock

    def now(self) -> dt.datetime:
        return self._now or dt.datetime.now(dt.timezone.utc)

    def is_dry(self, provider: str) -> bool:
        if provider not in self.led["dry"]:
            return False
        if provider in active_dry(self.led, self.now()):
            return True
        # its retry time has passed: try it again (a fresh 429 marks it dry again)
        self.led["dry"].remove(provider)
        (self.led.get("dry_until") or {}).pop(provider, None)
        return False

    @property
    def cap(self) -> int:
        return int(self.daily * self.share)

    def cap_for(self, provider: str) -> int:
        return int(self.provider_daily.get(provider, self.daily) * self.share)

    def used(self, provider: str) -> int:
        return int(self.led["used"].get(provider, 0))

    def remaining(self, provider: str) -> int:
        return max(0, self.cap_for(provider) - self.used(provider))

    def can_spend(self, provider: str, est: int, priority: str = "high") -> bool:
        if self.is_dry(provider):
            return False
        cap = self.cap_for(provider)
        limit = cap if priority == "high" else int(cap * (1 - self.reserve))
        ok = self.used(provider) + est <= limit
        if not ok:
            self.led["denied"] = int(self.led.get("denied", 0)) + 1
        return ok

    def record(self, provider: str, tokens: int) -> None:
        self.led["used"][provider] = self.used(provider) + max(0, int(tokens))

    def mark_dry(self, provider: str, retry_after_s: float | None = None) -> None:
        if provider not in self.led["dry"]:
            self.led["dry"].append(provider)
        wait = self.dry_retry_s if retry_after_s is None else float(retry_after_s)
        wait = min(max(wait, MIN_DRY_S), MAX_DRY_S)
        self.led.setdefault("dry_until", {})[provider] = (self.now() + dt.timedelta(seconds=wait)).isoformat()

    def summary(self) -> dict:
        return {"pool": self.pool, "date": self.today, "cap_per_key": self.cap,
                "used": dict(self.led["used"]), "dry": active_dry(self.led, self.now()),
                "denied": int(self.led.get("denied", 0))}
