"""Moves every stored secret to the current master key. Runbook: docs/runbooks/key-rotation.md.

Values keep working throughout: they are rewritten one by one, each under a row lock, in short transactions. Stopping halfway is
harmless, because a second run skips what is done. Runs with the owner login, which reaches every organisation's rows."""

import uuid
from typing import Any

from sqlalchemy import LargeBinary, column, select, table, update
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from app.core.audit import audit_now
from app.core.config import get_settings
from app.core.security import decrypt_secret, encrypt_secret, wrapped_with_current_key

BATCH = 100
# Table, encrypted column, and the name each value was bound to when it was written.
STORED = (
    ("users", "mfa_secret_encrypted", "users"),
    ("integrations", "encrypted_credentials", "integrations"),
    ("sso_connections", "encrypted_credentials", "sso_connections"),
    ("scan_agents", "encrypted_signing_secret", "scan_agents"),
)


async def _table(engine: AsyncEngine, name: str, field: str, context: str, apply: bool) -> dict[str, Any]:
    t = table(name, column("id"), column(field, LargeBinary))
    value = t.c[field]
    found: dict[str, Any] = {"current": 0, "moved": 0, "old": 0, "unreadable": []}
    last = uuid.UUID(int=0)
    while True:
        async with engine.begin() as db:
            stmt = select(t.c.id, value).where(value.is_not(None), t.c.id > last).order_by(t.c.id).limit(BATCH)
            rows = (await db.execute(stmt.with_for_update() if apply else stmt)).all()
            for row_id, blob in rows:
                last = row_id
                if wrapped_with_current_key(blob):
                    found["current"] += 1
                    continue
                try:
                    plain = decrypt_secret(blob, f"{context}:{row_id}")
                except Exception:  # a key that is missing here, or a damaged value: name it and carry on with the rest
                    found["unreadable"].append(str(row_id))
                    continue
                if apply:
                    await db.execute(update(t).where(t.c.id == row_id).values({field: encrypt_secret(plain, f"{context}:{row_id}")}))  # fmt: skip
                    found["moved"] += 1
                else:
                    found["old"] += 1
        if len(rows) < BATCH:
            return found


async def rewrap(apply: bool) -> dict[str, Any]:
    engine = create_async_engine(get_settings().database_migration_url)
    try:
        tables = {f"{name}.{field}": await _table(engine, name, field, context, apply) for name, field, context in STORED}  # fmt: skip
    finally:
        await engine.dispose()
    # `valid` decides the exit code: after this run, does anything still need the old key?
    valid = not any(t["old"] or t["unreadable"] for t in tables.values())
    if apply:
        counts = {name: {"moved": t["moved"], "unreadable": len(t["unreadable"])} for name, t in tables.items()}
        await audit_now("platform.secrets.rewrapped", "platform", None, actor_type="system", details=counts)
    return {"valid": valid, "tables": tables}
