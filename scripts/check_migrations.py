"""Migration gate: upgrade, downgrade and upgrade again on an empty database, then check that every tenant table is isolated.

Usage (from backend/): DATABASE_MIGRATION_URL=... uv run python ../scripts/check_migrations.py
The database name must contain "test"; its contents are dropped.
"""

import asyncio
import subprocess  # nosec B404
import sys

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import get_settings
from app.db.isolation import CHECKS


async def main() -> int:
    engine = create_async_engine(get_settings().database_migration_url)
    if "test" not in (engine.url.database or ""):
        print("Refusing to run: this check empties the database, so its name must contain 'test'.")
        return 2
    async with engine.begin() as db:
        await db.execute(text("DROP SCHEMA public CASCADE"))
        await db.execute(text("CREATE SCHEMA public"))
        await db.execute(text("GRANT USAGE ON SCHEMA public TO PUBLIC"))
    for step in (["upgrade", "head"], ["downgrade", "base"], ["upgrade", "head"]):
        done = subprocess.run([sys.executable, "-m", "alembic", *step], capture_output=True, text=True)  # noqa: S603, ASYNC221
        if done.returncode:
            print(f"alembic {' '.join(step)} failed:\n{done.stderr[-3000:]}")
            return 1
    problems = []
    async with engine.connect() as db:
        for label, query in CHECKS:
            problems += [f"{name}: {label}" for name in (await db.execute(text(query))).scalars()]
    await engine.dispose()
    print("\n".join(problems) or "Migrations run both ways and every tenant table is isolated.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
