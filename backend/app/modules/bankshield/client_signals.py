"""Signs, from the customer's own device, that somebody else is steering: remote access, screen sharing, pasted account numbers.

Only yes or no answers and one number about rhythm arrive here. What was typed never leaves the device, and a field that
could carry it is refused."""

import json
import math
import uuid
from datetime import datetime
from typing import Any

from pydantic import Field

from app.core.redis import get_redis
from app.db.session import db_session
from app.ml.rules_hybrid import RuleHit, rules_score, severity_for
from app.modules.auth.schemas import Strict
from app.modules.intelligence_hub.alerts import after_alerts, raise_alert

KEEP = 30 * 60  # a remote session matters for the payments of the next half hour
BASELINE = 90 * 86400
ROBOT, LEARN = 0.04, 8


class ClientSignals(Strict):
    """`typing_cadence_var` is the spread of pauses between keys divided by their average. People are around 0.3 to 1."""

    typing_cadence_var: float | None = Field(default=None, ge=0, le=100)
    account_number_pasted: bool = False
    remote_access_active: bool = False
    screen_share_active: bool = False
    accessibility_overlay: bool = False
    automation_detected: bool = False


def rules(s: dict[str, Any], usual: tuple[int, float, float] | None) -> list[RuleHit]:
    hits = []
    steered = s.get("remote_access_active") or s.get("accessibility_overlay")
    if s.get("remote_access_active"):
        hits.append(RuleHit("BS_REMOTE_ACCESS", 76, "A remote access tool was active during the session", 70))
    if s.get("accessibility_overlay"):
        hits.append(RuleHit("BS_SCREEN_OVERLAY", 78, "Another app was drawing over the banking screen", 70))
    if s.get("screen_share_active"):
        hits.append(RuleHit("BS_SCREEN_SHARED", 55, "The screen was being shared"))
    if s.get("automation_detected"):
        hits.append(RuleHit("BS_AUTOMATED_CLIENT", 72, "The browser was driven by a program", 65))
    if s.get("account_number_pasted") and (steered or s.get("screen_share_active")):
        hits.append(RuleHit("BS_PASTED_WHILE_STEERED", 84, "An account number was pasted while somebody else could see or steer the screen", 80))  # fmt: skip
    rhythm = s.get("typing_cadence_var")
    if rhythm is not None and rhythm < ROBOT:
        hits.append(RuleHit("BS_TYPING_ROBOT", 58, "The typing was as even as a machine's"))
    elif rhythm is not None and usual and usual[0] >= LEARN:
        spread = max(math.sqrt(usual[2] / usual[0]), 0.08)
        if abs(rhythm - usual[1]) / spread > 4:
            hits.append(RuleHit("BS_TYPING_CHANGED", 42, "The typing rhythm is unlike this customer's usual one"))
    return hits


async def _usual(org: Any, actor: str, rhythm: float | None) -> tuple[int, float, float] | None:
    """Count, mean and spread so far, kept as three numbers. The new value joins them afterwards."""
    key = f"cs:typing:{org}:{actor}"
    raw = await get_redis().get(key)
    n, mean, spread = json.loads(raw) if raw else (0, 0.0, 0.0)
    if rhythm is not None and rhythm >= ROBOT:
        delta = rhythm - mean
        new_mean = mean + delta / (n + 1)
        await get_redis().set(key, json.dumps([n + 1, new_mean, spread + delta * (rhythm - new_mean)]), ex=BASELINE)
    return (n, mean, spread) if raw else None


async def process_client_signals(org_id: uuid.UUID, bodies: list[dict[str, Any]]) -> int:
    from app.workers.ingest import remember_auth_risk

    raised = []
    async with db_session(org_id=org_id) as db:
        for body in bodies:
            e = body["event"]
            at = min(datetime.fromisoformat(e["occurred_at"]), datetime.fromisoformat(body["received_at"]))
            s, actor = e["signals"], e["actor_ref"]
            hits = rules(s, await _usual(org_id, actor, s.get("typing_cadence_var")))
            if not hits:
                continue
            score = min(97.0, max(0.9 * rules_score(hits), *(h.floor for h in hits)))
            if score >= 65:
                await get_redis().set(f"cs:steered:{org_id}:{actor}", max(hits, key=lambda h: h.score).reason, ex=KEEP)
                await remember_auth_risk(org_id, actor, score, at)
            if score >= 60:
                top = max(hits, key=lambda h: h.score)
                raised.append(await raise_alert(db, org_id, engine="bankshield", rule=top.code, target=actor, title=f"Somebody may be steering {actor}'s session", description="; ".join(h.reason for h in hits) + ". Typical for callers who pretend to be the bank. Call the customer back before money moves.", score=score, confidence=min(0.9, 0.6 + 0.1 * len(hits)), severity=severity_for(score), explanation={"rule_hits": [{"code": h.code, "score": h.score, "reason": h.reason} for h in hits], "actor_ref": actor}, at=at, synthetic=bool(e.get("is_synthetic"))))  # fmt: skip
    await after_alerts(org_id, [r for r in raised if r])
    return len(bodies)

