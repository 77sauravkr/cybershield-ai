"""Decoys: a key and an address that nobody has a reason to use. Whoever touches one is not where they should be."""

import uuid
from typing import Any

from sqlalchemy import select

from app.core.context import client_ip, utcnow
from app.core.rate_limit import hit
from app.db.models import CanaryTrap
from app.db.session import db_session, set_context
from app.modules.intelligence_hub.alerts import after_alerts, raise_alert

KINDS = {"api_key": "decoy API key", "url": "decoy address"}


async def find(token_hash: str) -> dict[str, str] | None:
    async with db_session(lookup_hash=token_hash) as db:
        row = (await db.execute(select(CanaryTrap).where(CanaryTrap.trap_token_hash == token_hash, CanaryTrap.active))).scalar_one_or_none()
    return {"id": str(row.id), "org": str(row.organization_id)} if row else None


async def trip(trap: dict[str, str], how: str) -> None:
    """Record and alert. The visitor must not notice, so nothing here may change the answer."""
    org, now, ip = uuid.UUID(trap["org"]), utcnow(), client_ip.get()
    if not (await hit(f"trap:{trap['id']}", 120, 60))[0]:
        return  # somebody hammers it; the alarm is already up
    async with db_session(org_id=org) as db:
        await set_context(db, org_id=org)
        row = await db.get(CanaryTrap, uuid.UUID(trap["id"]), with_for_update=True)
        if row is None or not row.active:
            return
        row.trigger_count, row.last_triggered_at, row.last_source_ip = row.trigger_count + 1, now, ip
        reason = f"The {KINDS[row.trap_type]} '{row.label}' was used from {ip or 'an unknown address'}"
        details: dict[str, Any] = {"rule_hits": [{"code": "DECEPTION_TRIGGERED", "score": 98, "reason": reason}], "actor_ref": f"decoy:{row.label}", "source_ip": ip, "placed_at": row.placed_at, "request": how[:200]}  # fmt: skip
        raised = await raise_alert(db, org, engine="intelligence_hub", rule="DECEPTION_TRIGGERED", target=f"decoy:{row.id}", title=f"Decoy used: {row.label}", description=f"{reason}. It was placed here: {row.placed_at}. No real system uses it, so look at who can read that place.", score=98, confidence=0.97, severity="critical", explanation=details, at=now, window=3600)  # fmt: skip
    if raised:
        await after_alerts(org, [raised])
