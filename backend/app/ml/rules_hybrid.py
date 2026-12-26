"""Bounded hybrid risk score: 0.45 rules + 0.40 ML + 0.15 context, with floors for high-confidence rules."""

from dataclasses import dataclass
from typing import Any

CRITICALITY_SCORE = {"critical": 100.0, "high": 70.0, "medium": 40.0, "low": 20.0}


@dataclass
class RuleHit:
    code: str
    score: float  # 0..100
    reason: str
    floor: float = 0.0  # minimum final score when this rule fires


def severity_for(score: float) -> str:
    return "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low"


def priority_for(severity: str) -> str:
    return {"critical": "P1", "high": "P2", "medium": "P3"}.get(severity, "P4")


def rules_score(hits: list[RuleHit]) -> float:
    """Strongest rule in full, each further rule at a quarter of its weight."""
    if not hits:
        return 0.0
    ordered = sorted((h.score for h in hits), reverse=True)
    return min(100.0, ordered[0] + 0.25 * sum(ordered[1:]))


def context_score(criticality: str | None, modifier: float = 0.0) -> float:
    return min(100.0, CRITICALITY_SCORE.get(criticality or "medium", 40.0) + modifier)


def hybrid_score(hits: list[RuleHit], ml_anomaly: float | None, context: float) -> tuple[float, dict[str, Any]]:
    rules = rules_score(hits)
    if ml_anomaly is None:  # no model: rules take over the ML share, so the scale stays comparable
        raw, mode = 0.85 * rules + 0.15 * context, "rules_fallback"
        parts = {"rules": 0.85 * rules, "ml": 0.0, "context": 0.15 * context}
    else:
        raw, mode = 0.45 * rules + 40 * ml_anomaly + 0.15 * context, "hybrid"
        parts = {"rules": 0.45 * rules, "ml": 40 * ml_anomaly, "context": 0.15 * context}
    floor = max((h.floor for h in hits), default=0.0)
    score = round(min(100.0, max(raw, floor, 0.0)), 2)
    return score, {
        "scoring_mode": mode,
        "components": {k: round(v, 1) for k, v in parts.items()},
        "floor_applied": floor > raw,
        "rule_hits": [{"code": h.code, "score": h.score, "reason": h.reason} for h in hits],
        "ml_anomaly_score": ml_anomaly,
    }
