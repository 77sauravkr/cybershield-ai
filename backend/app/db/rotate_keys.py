"""Moves every stored secret to the current master key. Runbook: docs/runbooks/key-rotation.md.

Values keep working throughout: they are rewritten one by one, each under a row lock, in short transactions. Stopping halfway is
harmless, because a second run skips what is done. Runs with the owner login, which reaches every organisation's rows."""

import uuid
from typing import Any

from sqlalchemy import LargeBinary, column, literal, select, table, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine

from app.core.audit import audit_now
from app.core.config import get_settings
from app.core.security import decrypt_secret, encrypt_secret, wrapped_with_current_key
from app.db.models import Organization
from app.db.session import db_session

BATCH = 100
# Table, encrypted column, and the name each value was bound to when it was written.
STORED = (
    ("users", "mfa_secret_encrypted", "users"),
    ("integrations", "encrypted_credentials", "integrations"),
    ("sso_connections", "encrypted_credentials", "sso_connections"),
    ("scan_agents", "encrypted_signing_secret", "scan_agents"),
)


async def _table(engine: AsyncEngine, name: str, field: str, context: str, apply: bool, own_keys: dict[Any, str]) -> dict[str, Any]:
    owned = name != "users"  # people belong to no single organisation, so their codes always use our key
    t = table(name, column("id"), column(field, LargeBinary), *([column("organization_id")] if owned else []))
    value = t.c[field]
    found: dict[str, Any] = {"current": 0, "moved": 0, "old": 0, "unreadable": []}
    last = uuid.UUID(int=0)
    while True:
        async with engine.begin() as db:
            stmt = select(t.c.id, value, t.c.organization_id if owned else literal(None)).where(value.is_not(None), t.c.id > last).order_by(t.c.id).limit(BATCH)
            rows = (await db.execute(stmt.with_for_update() if apply else stmt)).all()
            for row_id, blob, org in rows:
                last = row_id
                own = own_keys.get(org)
                if wrapped_with_current_key(blob, own):
                    found["current"] += 1
                    continue
                try:
                    plain = decrypt_secret(blob, f"{context}:{row_id}")
                except Exception:  # a key that is missing here, or a damaged value: name it and carry on with the rest
                    found["unreadable"].append(str(row_id))
                    continue
                if apply:
                    await db.execute(update(t).where(t.c.id == row_id).values({field: encrypt_secret(plain, f"{context}:{row_id}", own)}))  # fmt: skip
                    found["moved"] += 1
                else:
                    found["old"] += 1
        if len(rows) < BATCH:
            return found


async def _own_keys() -> dict[Any, str]:
    """Organisations with their own key stay on it: this run is about ours."""
    async with db_session(platform=True) as db:
        rows = await db.execute(select(Organization.id, Organization.encryption_key_arn).where(Organization.encryption_key_arn.is_not(None)))
        return dict(rows.tuples().all())


async def move_organisation(db: AsyncSession, org: uuid.UUID, key: str | None) -> int:
    """Inside the caller's transaction, so a refused key leaves everything as it was."""
    moved = 0
    for name, field, context in STORED[1:]:
        t = table(name, column("id"), column(field, LargeBinary), column("organization_id"))
        rows = (await db.execute(select(t.c.id, t.c[field]).where(t.c.organization_id == org, t.c[field].is_not(None)).with_for_update())).all()
        for row_id, blob in rows:
            if not wrapped_with_current_key(blob, key):
                sealed = encrypt_secret(decrypt_secret(blob, f"{context}:{row_id}"), f"{context}:{row_id}", key)
                await db.execute(update(t).where(t.c.id == row_id).values({field: sealed}))
                moved += 1
    return moved


async def rewrap(apply: bool) -> dict[str, Any]:
    engine = create_async_engine(get_settings().database_migration_url)
    try:
        own_keys = await _own_keys()
        tables = {f"{name}.{field}": await _table(engine, name, field, context, apply, own_keys) for name, field, context in STORED}  # fmt: skip
    finally:
        await engine.dispose()
    # `valid` decides the exit code: after this run, does anything still need the old key?
    valid = not any(t["old"] or t["unreadable"] for t in tables.values())
    if apply:
        counts = {name: {"moved": t["moved"], "unreadable": len(t["unreadable"])} for name, t in tables.items()}
        await audit_now("platform.secrets.rewrapped", "platform", None, actor_type="system", details=counts)
    return {"valid": valid, "tables": tables}
