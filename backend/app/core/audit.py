"""Append-only, hash-chained audit log. One chain per organisation plus one platform chain."""

import hashlib
import json
import uuid
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.context import client_ip, current_correlation_id, utcnow
from app.db.models import AuditChainHead, AuditLog
from app.db.session import db_session

GENESIS = "0" * 64
PLATFORM_CHAIN = uuid.UUID(int=0)


def _digest(prev: str, row: dict[str, Any]) -> str:
    canonical = json.dumps(row, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev + canonical).encode()).hexdigest()


def _hashable(entry: AuditLog) -> dict[str, Any]:
    return {
        "organization_id": str(entry.organization_id) if entry.organization_id else None,
        "actor_user_id": str(entry.actor_user_id) if entry.actor_user_id else None,
        "actor_type": entry.actor_type,
        "action": entry.action,
        "resource_type": entry.resource_type,
        "resource_id": entry.resource_id,
        "ip_address": str(entry.ip_address).split("/")[0] if entry.ip_address else None,
        "correlation_id": str(entry.correlation_id) if entry.correlation_id else None,
        "details_json": entry.details_json,
        "occurred_at": entry.occurred_at.isoformat(),
    }


def _correlation_uuid() -> uuid.UUID:
    value = current_correlation_id()
    try:
        return uuid.UUID(value)
    except ValueError:
        return uuid.uuid5(uuid.NAMESPACE_URL, value)


async def audit(
    session: AsyncSession,
    action: str,
    resource_type: str,
    resource_id: Any = None,
    *,
    org_id: uuid.UUID | None = None,
    actor_id: uuid.UUID | None = None,
    actor_type: str = "user",
    details: dict[str, Any] | None = None,
) -> None:
    """Write in the caller's transaction, so the action and its record commit or roll back together."""
    chain = org_id or PLATFORM_CHAIN
    await session.execute(insert(AuditChainHead).values(chain_key=chain, last_hash=GENESIS).on_conflict_do_nothing())
    head = (
        await session.execute(select(AuditChainHead).where(AuditChainHead.chain_key == chain).with_for_update().execution_options(populate_existing=True))
    ).scalar_one()  # fmt: skip
    entry = AuditLog(
        organization_id=org_id,
        actor_user_id=actor_id,
        actor_type=actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id)[:128] if resource_id is not None else None,
        ip_address=client_ip.get(),
        correlation_id=_correlation_uuid(),
        details_json=json.loads(json.dumps(details or {}, default=str)),
        occurred_at=utcnow(),
    )
    entry.prev_hash = head.last_hash
    entry.entry_hash = _digest(head.last_hash, _hashable(entry))
    head.last_hash = entry.entry_hash
    head.entry_count = (head.entry_count or 0) + 1
    # Core insert without RETURNING: platform-chain rows are not readable from a tenant context.
    await session.flush()
    await session.execute(
        AuditLog.__table__.insert().inline(),
        {c.name: getattr(entry, c.name) for c in AuditLog.__table__.columns if c.name != "id"},
    )


async def audit_now(action: str, resource_type: str, resource_id: Any = None, **kwargs: Any) -> None:
    """Write in its own transaction: used when the request itself is about to be refused and rolled back."""
    async with db_session(org_id=kwargs.get("org_id")) as session:
        await audit(session, action, resource_type, resource_id, **kwargs)


async def verify_chain(session: AsyncSession, org_id: uuid.UUID | None) -> dict[str, Any]:
    where = AuditLog.organization_id == org_id if org_id else AuditLog.organization_id.is_(None)
    previous, count, last_id = GENESIS, 0, 0
    while True:
        rows = (
            await session.execute(select(AuditLog).where(where, AuditLog.id > last_id).order_by(AuditLog.id).limit(1000))
        ).scalars().all()  # fmt: skip
        if not rows:
            break
        for row in rows:
            if row.prev_hash != previous or row.entry_hash != _digest(previous, _hashable(row)):
                return {"valid": False, "entries_checked": count, "first_broken_id": row.id}
            previous, count, last_id = row.entry_hash, count + 1, row.id
            session.expunge(row)
    head = await session.get(AuditChainHead, org_id or PLATFORM_CHAIN)
    if head and (head.last_hash != previous or head.entry_count != count):
        return {"valid": False, "entries_checked": count, "first_broken_id": None, "reason": "entries_missing_at_end"}
    return {"valid": True, "entries_checked": count, "last_hash": previous}


async def lock_timeout(session: AsyncSession, value: str = "5s") -> None:
    await session.execute(text("SELECT set_config('lock_timeout', :v, true)"), {"v": value})
