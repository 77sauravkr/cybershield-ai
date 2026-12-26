"""Synthetic transactions for demo workspaces. Every record carries is_synthetic=true."""

import random
import uuid
from datetime import datetime, timedelta
from typing import Any

CHANNELS = ["upi", "imps_api", "neft", "card_pos", "netbanking"]
SCENARIOS = ("account_takeover", "structuring", "mule_fan_in", "velocity_burst", "dormant_reactivation", "normal")


def _tx(account: str, beneficiary: str, amount: float, at: datetime, channel: str = "upi", age: float | None = 2000.0) -> dict[str, Any]:  # fmt: skip
    return {
        "external_tx_ref": f"syn_{uuid.uuid4().hex[:16]}", "account_pseudonym": account, "beneficiary_pseudonym": beneficiary,
        "amount": round(amount, 2), "currency": "INR", "channel": channel, "merchant_category": "p2p_transfer", "geo_country": "IN",
        "beneficiary_age_hours": age, "occurred_at": at.isoformat(), "is_synthetic": True,
    }  # fmt: skip


def history(account: str, now: datetime, rng: random.Random, days: int = 45, silent_days: int = 0) -> list[dict[str, Any]]:  # fmt: skip
    centre = rng.choice([1200, 2500, 4000, 9000])
    known = [f"ben_{account[-6:]}_{i}" for i in range(4)]
    out, at = [], now - timedelta(days=days)
    while at < now - timedelta(days=max(silent_days, 1), hours=2):
        out.append(_tx(account, rng.choice(known), max(50, rng.lognormvariate(0, 0.45) * centre), at, rng.choice(CHANNELS[:3])))  # fmt: skip
        at += timedelta(hours=rng.uniform(14, 60))
    return out


def scenario(name: str, now: datetime, rng: random.Random, account: str | None = None) -> list[dict[str, Any]]:
    account = account or f"acct_syn_{rng.randrange(16**6):06x}"
    if name == "normal":
        return history(account, now, rng)
    if name == "account_takeover":
        return history(account, now, rng) + [_tx(account, f"ben_new_{rng.randrange(16**5):05x}", rng.uniform(180_000, 260_000), now - timedelta(minutes=4), "imps_api", 0.4)]  # fmt: skip
    if name == "structuring":
        return history(account, now, rng) + [_tx(account, f"ben_str_{i % 2}{account[-4:]}", rng.uniform(46_500, 49_700), now - timedelta(minutes=90 - 18 * i), "imps_api", 30) for i in range(5)]  # fmt: skip
    if name == "mule_fan_in":
        mule = f"ben_mule_{rng.randrange(16**5):05x}"
        return [t for i in range(8) for t in (*history(f"{account}_{i}", now, rng, 20), _tx(f"{account}_{i}", mule, rng.uniform(9_000, 19_000), now - timedelta(minutes=170 - 20 * i), "upi", rng.uniform(0.5, 6)))]  # fmt: skip
    if name == "velocity_burst":
        return history(account, now, rng) + [_tx(account, f"ben_v_{i % 3}", rng.uniform(900, 4_900), now - timedelta(seconds=280 - 25 * i), "upi", 3) for i in range(11)]  # fmt: skip
    return history(account, now, rng, 120, 62) + [_tx(account, f"ben_dorm_{account[-4:]}", rng.uniform(70_000, 140_000), now - timedelta(minutes=6), "netbanking", 0.8)]  # fmt: skip
