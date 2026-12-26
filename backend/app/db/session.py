"""Database sessions that always carry a tenant context.

`set_config(..., is_local => true)` ties the context to the current transaction, so a pooled connection can never leak
one tenant's context into the next request. After a commit the context is re-applied automatically.
"""

import asyncio
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from weakref import WeakKeyDictionary

from sqlalchemy import String, bindparam, event, func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import Session

from app.core.config import get_settings

_engines: "WeakKeyDictionary[asyncio.AbstractEventLoop, AsyncEngine]" = WeakKeyDictionary()
_KEYS = {
    "org_id": "app.current_organization_id",
    "user_id": "app.current_user_id",
    "lookup_hash": "app.lookup_hash",
    "lookup_email": "app.lookup_email",
    "platform": "app.platform_scope",
}
_SET = select(*(func.set_config(name, bindparam(key, type_=String), True) for key, name in _KEYS.items()))


def get_engine() -> AsyncEngine:
    loop = asyncio.get_running_loop()
    engine = _engines.get(loop)
    if engine is None:
        settings = get_settings()
        engine = create_async_engine(
            settings.database_url,
            pool_size=settings.db_pool_size,
            max_overflow=settings.db_max_overflow,
            pool_pre_ping=True,
            connect_args={"server_settings": {"timezone": "UTC", "application_name": "cybershield", "jit": "off"}},
        )
        _engines[loop] = engine
    return engine


async def dispose_engine() -> None:
    engine = _engines.pop(asyncio.get_running_loop(), None)
    if engine is not None:
        await engine.dispose()


@event.listens_for(Session, "after_begin")
def _apply_context(session: Session, _transaction: Any, connection: Any) -> None:
    context = session.info.get("tenant")
    if context is not None:
        connection.execute(_SET, {key: context.get(key, "") for key in _KEYS})


async def set_context(session: AsyncSession, **changes: uuid.UUID | str | bool | None) -> None:
    """Change who this session acts for. Only server-verified values may be passed here."""
    context = session.info.setdefault("tenant", {})
    for key, value in changes.items():
        if key not in _KEYS:
            raise KeyError(key)
        context[key] = "on" if value is True else "" if value in (None, False) else str(value)
    if session.in_transaction():
        await session.execute(_SET, {key: context.get(key, "") for key in _KEYS})


@asynccontextmanager
async def db_session(**context: uuid.UUID | str | bool | None) -> AsyncIterator[AsyncSession]:
    async with AsyncSession(get_engine(), expire_on_commit=False) as session:
        await set_context(session, **context)
        try:
            yield session
            await session.commit()
        except BaseException:
            await session.rollback()
            raise
