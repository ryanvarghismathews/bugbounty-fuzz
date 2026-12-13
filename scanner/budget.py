"""Daily AI token budget guard.

Groq's free tier gives each key ~200,000 tokens/day. Several jobs share one key (two public scan
pipelines, the private import, the judge test set), and a single greedy step once used the whole
day before the judge got a call. This guard:

  * gives each job ("pool") a fixed share of each provider key's daily tokens,
  * inside a pool, reserves part of the share for HIGH-priority calls (judging high-tier leads),
    so low-priority work (report prose for lower tiers, eval runs) can never drain it,
  * records real usage from each response, and remembers a provider that hit its daily 429 so later
    batches the same day skip it at once.

State lives in state["token_ledger"] = {"date": "YYYY-MM-DD", "used": {provider: n},
"dry": [provider, ...]} and resets each UTC day.
"""
from __future__ import annotations

import datetime as dt
import os

DEFAULT_SHARES = {"code-scan": 0.35, "code-scan-fb": 0.35, "private": 0.15, "eval": 0.15}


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
        shares = dict(DEFAULT_SHARES)
        shares.update(cfg.get("shares") or {})
        self.pool = pool or os.environ.get("TOKEN_POOL") or "private"
        self.share = float(shares.get(self.pool, cfg.get("default_share", 0.15)))
        self.today = today or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        led = self.state.get("token_ledger") or {}
        if led.get("date") != self.today:
            led = {"date": self.today, "used": {}, "dry": [], "denied": 0}
        self.state["token_ledger"] = led
        self.led = led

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
        if provider in self.led["dry"]:
            return False
        cap = self.cap_for(provider)
        limit = cap if priority == "high" else int(cap * (1 - self.reserve))
        ok = self.used(provider) + est <= limit
        if not ok:
            self.led["denied"] = int(self.led.get("denied", 0)) + 1
        return ok

    def record(self, provider: str, tokens: int) -> None:
        self.led["used"][provider] = self.used(provider) + max(0, int(tokens))

    def mark_dry(self, provider: str) -> None:
        if provider not in self.led["dry"]:
            self.led["dry"].append(provider)

    def summary(self) -> dict:
        return {"pool": self.pool, "date": self.today, "cap_per_key": self.cap,
                "used": dict(self.led["used"]), "dry": list(self.led["dry"]),
                "denied": int(self.led.get("denied", 0))}
