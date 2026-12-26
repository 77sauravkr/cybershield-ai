"""Behavioural features, shared by training and live scoring so both always compute the same thing."""

import math
import statistics
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

AUTH_FEATURES = [
    "failed_logins_15m", "failed_logins_24h", "geodesic_velocity_kmh", "is_unseen_device_30d", "is_unseen_asn_30d",
    "is_unseen_country_30d", "device_account_fanout_1h", "ip_account_fanout_10m", "ip_reputation_score", "mfa_missing",
    "hour_sin", "hour_cos", "is_night",
]  # fmt: skip
FRAUD_FEATURES = [
    "log_amount", "amount_zscore_user_30d", "amount_mad_ratio_30d", "tx_velocity_1h", "tx_velocity_24h",
    "tx_amount_sum_24h_ratio", "beneficiary_age_log_hours", "beneficiary_age_missing", "beneficiary_fan_in_24h",
    "near_threshold_count_2h", "days_since_last_tx", "history_count_log", "channel_rarity", "hour_sin", "hour_cos",
    "is_night", "is_weekend", "recent_bankshield_max_risk_6h",
]  # fmt: skip

# Transfers just under a reporting or two-person-approval band (INR), used by the structuring features.
REPORTING_BANDS = (50_000.0, 200_000.0, 1_000_000.0)
LOCAL_OFFSET = timedelta(hours=5, minutes=30)
LABELS = {
    "failed_logins_15m": "Failed sign-ins in the last 15 minutes", "failed_logins_24h": "Failed sign-ins in the last 24 hours",
    "geodesic_velocity_kmh": "Travel speed since the last sign-in (km/h)", "is_unseen_device_30d": "Device not seen in 30 days",
    "is_unseen_asn_30d": "Network not seen in 30 days", "is_unseen_country_30d": "Country not seen in 30 days",
    "device_account_fanout_1h": "Accounts using this device in one hour", "ip_account_fanout_10m": "Accounts failing from this IP in 10 minutes",
    "ip_reputation_score": "IP reputation risk", "mfa_missing": "No second factor used", "hour_sin": "Time of day",
    "hour_cos": "Time of day", "is_night": "Night-time activity", "is_weekend": "Weekend activity",
    "log_amount": "Transaction amount", "amount_zscore_user_30d": "Amount vs. 30-day average (standard deviations)",
    "amount_mad_ratio_30d": "Amount vs. 30-day median (deviations)", "tx_velocity_1h": "Transactions in the last hour",
    "tx_velocity_24h": "Transactions in the last 24 hours", "tx_amount_sum_24h_ratio": "24-hour total vs. usual daily total",
    "beneficiary_age_log_hours": "Age of the beneficiary", "beneficiary_age_missing": "Beneficiary age unknown",
    "beneficiary_fan_in_24h": "Accounts paying this beneficiary in 24 hours", "near_threshold_count_2h": "Transfers just under a reporting limit in 2 hours",
    "days_since_last_tx": "Days since the last transaction", "history_count_log": "Length of account history",
    "channel_rarity": "Channel unusual for this account", "recent_bankshield_max_risk_6h": "Sign-in risk in the last 6 hours",
}  # fmt: skip


def geodesic_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 6371.0088 * 2 * math.asin(min(1.0, math.sqrt(a)))


def _clock(at: datetime) -> dict[str, float]:
    local = at + LOCAL_OFFSET
    hour = local.hour + local.minute / 60
    return {
        "hour_sin": math.sin(2 * math.pi * hour / 24),
        "hour_cos": math.cos(2 * math.pi * hour / 24),
        "is_night": float(hour < 5 or hour >= 23.5),
        "is_weekend": float(local.weekday() >= 5),
    }


def auth_features(raw: dict[str, Any], at: datetime) -> dict[str, float]:
    clock = _clock(at)
    return {
        "failed_logins_15m": min(float(raw.get("failed_15m", 0)), 50),
        "failed_logins_24h": min(float(raw.get("failed_24h", 0)), 200),
        "geodesic_velocity_kmh": min(float(raw.get("velocity_kmh") or 0), 20000),
        "is_unseen_device_30d": float(bool(raw.get("unseen_device"))),
        "is_unseen_asn_30d": float(bool(raw.get("unseen_asn"))),
        "is_unseen_country_30d": float(bool(raw.get("unseen_country"))),
        "device_account_fanout_1h": min(float(raw.get("device_fanout", 1)), 50),
        "ip_account_fanout_10m": min(float(raw.get("ip_fanout", 0)), 50),
        "ip_reputation_score": float(raw.get("ip_reputation") or 0),
        "mfa_missing": float(not raw.get("mfa_used")),
        "hour_sin": clock["hour_sin"],
        "hour_cos": clock["hour_cos"],
        "is_night": clock["is_night"],
    }


def near_threshold(amount: float) -> bool:
    return any(0.88 * band <= amount < band for band in REPORTING_BANDS)


def fraud_features(
    amount: float, channel: str, beneficiary_age_hours: float | None, at: datetime,
    history: Sequence[tuple[datetime, float, str]], fan_in_24h: int, auth_risk_6h: float,
) -> dict[str, float]:  # fmt: skip
    """`history` holds this account's earlier (time, amount, channel) rows from the last 30-90 days, oldest first."""
    month = [h for h in history if h[0] >= at - timedelta(days=30)]
    # Baselines come from amounts before the last 24h, so a burst cannot hide itself by raising its own average.
    base = [h[1] for h in month if h[0] < at - timedelta(hours=24)] or [h[1] for h in history]
    day = [h for h in month if h[0] >= at - timedelta(hours=24)]
    hour = [h for h in day if h[0] >= at - timedelta(hours=1)]
    if len(base) >= 5:
        mean, median = statistics.fmean(base), statistics.median(base)
        spread = max(statistics.pstdev(base), 0.1 * mean, 1.0)
        mad = max(statistics.median(abs(b - median) for b in base) * 1.4826, 0.1 * median, 1.0)
        z, mad_ratio = (amount - mean) / spread, (amount - median) / mad
        daily = max(sum(base) / 30, mean / 3, 1.0)
        ratio = (sum(h[1] for h in day) + amount) / daily
        rarity = 1 - sum(1 for h in month if h[2] == channel) / max(len(month), 1)
    else:  # cold start: neutral values, and history_count tells the model that the baseline is weak
        z, mad_ratio, ratio, rarity = 0.0, 0.0, 1.0, 0.5
    # Longest silence that ended within the last 24 hours, so every transfer of a reactivation burst still shows it.
    times = [h[0] for h in history] + [at]
    gap = max(((b - a).total_seconds() / 86400 for a, b in zip(times, times[1:], strict=False) if b >= at - timedelta(hours=24)), default=0.0)  # fmt: skip
    recent = [h for h in day if h[0] >= at - timedelta(hours=2)]
    clock = _clock(at)
    return {
        "log_amount": math.log1p(amount),
        "amount_zscore_user_30d": max(-5.0, min(z, 50.0)),
        "amount_mad_ratio_30d": max(-5.0, min(mad_ratio, 100.0)),
        "tx_velocity_1h": float(min(len(hour) + 1, 60)),
        "tx_velocity_24h": float(min(len(day) + 1, 200)),
        "tx_amount_sum_24h_ratio": min(ratio, 200.0),
        "beneficiary_age_log_hours": math.log1p(max(beneficiary_age_hours, 0)) if beneficiary_age_hours is not None else 6.0,
        "beneficiary_age_missing": float(beneficiary_age_hours is None),
        "beneficiary_fan_in_24h": float(min(fan_in_24h, 100)),
        "near_threshold_count_2h": float(sum(near_threshold(h[1]) for h in recent) + near_threshold(amount)),
        "days_since_last_tx": min(gap, 90.0),
        "history_count_log": math.log1p(len(history)),
        "channel_rarity": rarity,
        "recent_bankshield_max_risk_6h": auth_risk_6h,
        **clock,
    }
