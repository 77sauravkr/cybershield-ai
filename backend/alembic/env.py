"""Async Alembic runner. Always connects as cybershield_migrator, never as the application role."""

import asyncio
import sys
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from alembic import context

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parent.parent)]

from app.core.config import get_settings  # noqa: E402
from app.db.models import Base  # noqa: E402

config = context.config
url = config.attributes.get("url") or get_settings().database_migration_url


def run_sync(connection) -> None:
    context.configure(connection=connection, target_metadata=Base.metadata, transaction_per_migration=True)
    with context.begin_transaction():
        connection.execute(text("SET lock_timeout = '5s'"))
        context.run_migrations()


async def main() -> None:
    engine = create_async_engine(url)
    async with engine.connect() as connection:
        await connection.run_sync(run_sync)
        await connection.commit()
    await engine.dispose()


if context.is_offline_mode():
    context.configure(url=url, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    asyncio.run(main())
