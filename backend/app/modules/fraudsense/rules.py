"""Deterministic transaction rules. They run with or without the model."""

import math

from app.ml.rules_hybrid import RuleHit


def evaluate_rules(f: dict[str, float]) -> list[RuleHit]:
    hits = []
    z, mad = f["amount_zscore_user_30d"], f["amount_mad_ratio_30d"]
    age = math.expm1(f["beneficiary_age_log_hours"]) if not f["beneficiary_age_missing"] else None
    known = f["history_count_log"] >= math.log1p(5)
    if known and z > 4.0:
        hits.append(RuleHit("FS_AMOUNT_ZSCORE", min(90.0, 55 + 4 * z), f"Amount is {z:.1f}σ above the 30-day average"))
    if age is not None and age < 1 and known and mad > 2:
        hits.append(RuleHit("FS_NEW_BENEFICIARY_HIGH_RATIO", 75, f"Large transfer to a beneficiary added {age:.1f} hours ago"))  # fmt: skip
    if f["near_threshold_count_2h"] >= 3:
        hits.append(RuleHit("FS_STRUCTURING", 80, f"{int(f['near_threshold_count_2h'])} transfers just under a reporting limit within 2 hours", floor=70))  # fmt: skip
    if f["tx_velocity_1h"] >= 8:
        hits.append(RuleHit("FS_VELOCITY_1H", 65, f"{int(f['tx_velocity_1h'])} transactions in one hour"))
    if f["days_since_last_tx"] >= 45 and known:
        hits.append(RuleHit("FS_DORMANT_REACTIVATION", 65, f"First activity after {f['days_since_last_tx']:.0f} silent days"))  # fmt: skip
    if f["beneficiary_fan_in_24h"] >= 5:
        hits.append(RuleHit("FS_MULE_FAN_IN", 80, f"{int(f['beneficiary_fan_in_24h'])} accounts paid this beneficiary within 24 hours", floor=70))  # fmt: skip
    if f["recent_bankshield_max_risk_6h"] >= 65 and (known and z > 2 or age is not None and age < 24):
        hits.append(RuleHit("FS_AUTH_RISK_LINKED", 80, f"Sign-in risk of {f['recent_bankshield_max_risk_6h']:.0f} within the last 6 hours", floor=70))  # fmt: skip
    return hits
