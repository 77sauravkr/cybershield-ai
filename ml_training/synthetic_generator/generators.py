"""Deterministic synthetic telemetry. Every row is invented; nothing here comes from a real bank or person."""

import math
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

START = datetime(2026, 9, 1, tzinfo=UTC)
PERSONAS = {  # median amount, spread, transactions per day, active hours (local), channels
    "retail_salaried": (1800, 1.0, 0.8, (8, 22), ["upi", "upi", "upi", "imps_api", "card_pos"]),
    "high_net_worth": (60000, 0.9, 0.5, (9, 21), ["imps_api", "neft", "rtgs", "upi"]),
    "merchant_payout": (12000, 0.7, 2.5, (7, 23), ["neft", "imps_api", "payout_api"]),
    "nbfc_treasury": (400000, 0.6, 0.7, (9, 19), ["rtgs", "neft"]),
}
MIX = ["retail_salaried"] * 6 + ["high_net_worth"] * 1 + ["merchant_payout"] * 2 + ["nbfc_treasury"] * 1
BANDS = (50_000.0, 200_000.0, 1_000_000.0)


@dataclass
class Tx:
    ref: str
    account: str
    beneficiary: str
    amount: float
    channel: str
    at: datetime
    beneficiary_age_hours: float | None
    auth_risk: float = 0.0
    label: int = 0
    scenario: str = "normal"


def _moment(rng: random.Random, day: int, hours: tuple[int, int]) -> datetime:
    middle, spread = sum(hours) / 2, (hours[1] - hours[0]) / 4
    hour = min(23.98, max(0.0, rng.gauss(middle, spread)))
    return START + timedelta(days=day, hours=hour) - timedelta(hours=5, minutes=30)


def transactions(seed: int = 7, accounts: int = 700, days: int = 90, anomaly_rate: float = 0.02) -> list[Tx]:
    rng = random.Random(seed)
    rows: list[Tx] = []
    profile = {}
    for index in range(accounts):
        account, persona = f"syn_acct_{index:05d}", rng.choice(MIX)
        median, spread, rate, hours, channels = PERSONAS[persona]
        median *= math.exp(rng.gauss(0, 0.5))
        payees = {f"syn_ben_{index:05d}_{k}": START - timedelta(days=rng.uniform(5, 700)) for k in range(rng.randint(3, 10))}
        profile[account] = (median, hours, channels, payees)
        dormant_from = rng.randint(20, 40) if rng.random() < 0.06 else None
        for day in range(days):
            if dormant_from is not None and day >= dormant_from:
                break
            # Pay-day and weekend rhythms, so honest behaviour has bursts of its own.
            factor = 1.8 if day % 30 in (0, 1, 2) else 1.0
            for _ in range(min(12, int(rng.expovariate(1 / (rate * factor)) + 0.5))):
                at = _moment(rng, day, hours)
                if rng.random() < 0.04:
                    payees[f"syn_ben_{index:05d}_n{day}_{rng.randint(0, 99)}"] = at - timedelta(hours=rng.uniform(0.05, 72))
                payee = rng.choice(list(payees))
                amount = max(10.0, median * math.exp(rng.gauss(0, spread)))
                if rng.random() < 0.012:  # legitimate one-off large payment: a hard negative
                    amount *= rng.uniform(4, 12)
                age = (at - payees[payee]).total_seconds() / 3600
                rows.append(Tx("", account, payee, round(amount, 2), rng.choice(channels), at, None if rng.random() < 0.03 else max(age, 0.05), rng.uniform(40, 75) if rng.random() < 0.015 else rng.uniform(0, 20)))
    names, target = list(profile), int(len(rows) * anomaly_rate)
    made = 0
    while made < target:
        account = rng.choice(names)
        median, hours, channels, _ = profile[account]
        day = rng.randint(35, days - 1)
        at = START + timedelta(days=day, hours=rng.uniform(0, 24))
        kind = rng.choices(["account_takeover", "structuring", "dormant_reactivation", "mule_fan_in"], [4, 3, 1.5, 1.5])[0]
        batch: list[Tx] = []
        if kind == "account_takeover":
            payee, risk = f"syn_ben_ato_{made}", rng.uniform(55, 98) if rng.random() < 0.85 else rng.uniform(0, 30)
            for k in range(rng.randint(1, 3)):
                batch.append(Tx("", account, payee, median * rng.uniform(5, 25), "imps_api", at + timedelta(minutes=4 * k), rng.uniform(0.05, 1.0) + k / 15, risk))
        elif kind == "structuring":
            band = min((b for b in BANDS if b > median), default=BANDS[-1])
            payee, age = f"syn_ben_str_{made}", rng.uniform(1, 200)
            for k in range(rng.randint(3, 7)):
                batch.append(Tx("", account, payee, band * rng.uniform(0.9, 0.995), rng.choice(["imps_api", "neft"]), at + timedelta(minutes=rng.uniform(5, 20) * (k + 1)), age, rng.uniform(0, 30)))
        elif kind == "dormant_reactivation":
            silent = [n for n in names if (last := max((r.at for r in rows if r.account == n), default=None)) and last < START + timedelta(days=42)][:60] if made % 20 == 0 or "silent_cache" not in locals() else locals()["silent_cache"]
            silent_cache = silent or names
            account = rng.choice(silent_cache)
            median = profile[account][0]
            at = START + timedelta(days=rng.randint(88 if day > 88 else 86, days - 1), hours=rng.uniform(0, 24))
            for k in range(rng.randint(2, 5)):
                batch.append(Tx("", account, f"syn_ben_dor_{made}_{k % 2}", median * rng.uniform(2, 8), "imps_api", at + timedelta(minutes=9 * k), rng.uniform(0.1, 48), rng.uniform(0, 60)))
        else:
            payee = f"syn_ben_mule_{made}"
            for k, victim in enumerate(rng.sample(names, rng.randint(5, 9))):
                batch.append(Tx("", victim, payee, profile[victim][0] * rng.uniform(1.5, 6), "upi", at + timedelta(minutes=rng.uniform(5, 40) * (k + 1)), rng.uniform(0.1, 30), rng.uniform(0, 50)))
        for tx in batch:
            tx.amount, tx.label, tx.scenario = round(max(tx.amount, 10.0), 2), 1, kind
        rows += batch
        made += len(batch)
    rows.sort(key=lambda r: r.at)
    for index, row in enumerate(rows):
        row.ref = f"syn_tx_{seed}_{index:07d}"
    return rows


def auth_vectors(seed: int = 11, count: int = 30000, anomaly_rate: float = 0.02) -> list[tuple[dict, datetime, int, str]]:
    """Raw sign-in context as the live pipeline would compute it, plus a label used only for evaluation."""
    rng = random.Random(seed)
    out = []
    for index in range(count):
        at = START + timedelta(days=90 * index / count, hours=rng.uniform(0, 1))
        hour = min(23.9, max(0.0, rng.gauss(14, 4)))
        at = at.replace(hour=int(hour), minute=rng.randint(0, 59)) - timedelta(hours=5, minutes=30)
        raw = {
            "failed_15m": rng.choices([0, 1, 2, 3], [88, 8, 3, 1])[0], "failed_24h": 0, "velocity_kmh": abs(rng.gauss(0, 25)) if rng.random() < 0.3 else 0,
            "unseen_device": rng.random() < 0.04, "unseen_asn": rng.random() < 0.05, "unseen_country": rng.random() < 0.004,
            "device_fanout": 1 + (rng.random() < 0.05), "ip_fanout": rng.choices([0, 1, 2, 3], [70, 22, 6, 2])[0],
            "ip_reputation": max(0, rng.gauss(4, 5)), "mfa_used": rng.random() < 0.7,
        }
        if rng.random() < 0.01:  # an honest traveller: a flight, new country, still using the second factor
            raw |= {"velocity_kmh": rng.uniform(300, 850), "unseen_country": True, "unseen_asn": True, "mfa_used": True}
        raw["failed_24h"] = raw["failed_15m"] + rng.choices([0, 1, 2], [85, 10, 5])[0]
        label, kind = 0, "normal"
        if rng.random() < anomaly_rate:
            label, kind = 1, rng.choice(["brute_force", "credential_stuffing", "impossible_travel", "takeover"])
            if kind == "brute_force":
                n = rng.randint(6, 40)
                raw |= {"failed_15m": n, "failed_24h": n + rng.randint(0, 20), "unseen_device": True, "unseen_asn": rng.random() < 0.8, "mfa_used": False, "ip_reputation": rng.uniform(10, 90)}
            elif kind == "credential_stuffing":
                raw |= {"ip_fanout": rng.randint(8, 40), "device_fanout": rng.randint(3, 30), "failed_15m": rng.randint(1, 5), "unseen_device": True, "unseen_asn": True, "mfa_used": False, "ip_reputation": rng.uniform(40, 100)}
            elif kind == "impossible_travel":
                raw |= {"velocity_kmh": rng.uniform(1000, 14000), "unseen_country": True, "unseen_asn": True, "unseen_device": rng.random() < 0.85, "mfa_used": rng.random() < 0.1, "ip_reputation": rng.uniform(5, 80)}
            else:
                raw |= {"unseen_device": True, "unseen_asn": True, "unseen_country": rng.random() < 0.6, "mfa_used": False, "ip_reputation": rng.uniform(50, 100)}
                at = at.replace(hour=21)
        out.append((raw, at, label, kind))
    out.sort(key=lambda r: r[1])
    return out
