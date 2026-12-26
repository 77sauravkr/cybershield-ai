"""Migration gate: upgrade, downgrade and upgrade again on an empty database, then check that every tenant table is isolated.

Usage (from backend/): DATABASE_MIGRATION_URL=... uv run python ../scripts/check_migrations.py
The database name must contain "test"; its contents are dropped.
"""

import asyncio
import subprocess
import sys

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import get_settings

# Tables with an organisation column that PostgreSQL must guard. Partitions inherit their parent's policies through it.
GAPS = """
SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'organization_id' AND NOT a.attisdropped
WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
  AND NOT (c.relrowsecurity AND c.relforcerowsecurity AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid))
"""
OPEN_PARTITIONS = """
SELECT c.relname FROM pg_class c WHERE c.relispartition AND c.relkind = 'r'
  AND has_table_privilege('cybershield_app', c.oid, 'SELECT') AND NOT c.relrowsecurity
"""
POWERS = "SELECT rolname FROM pg_roles WHERE rolname IN ('cybershield_app', 'cybershield_migrator') AND (rolsuper OR rolbypassrls)"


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
        done = subprocess.run([sys.executable, "-m", "alembic", *step], capture_output=True, text=True)  # noqa: ASYNC221
        if done.returncode:
            print(f"alembic {' '.join(step)} failed:\n{done.stderr[-3000:]}")
            return 1
    problems = []
    async with engine.connect() as db:
        for label, query in (("no forced row level security", GAPS), ("partition readable directly", OPEN_PARTITIONS), ("role can bypass isolation", POWERS)):
            problems += [f"{name}: {label}" for name in (await db.execute(text(query))).scalars()]
    await engine.dispose()
    print("\n".join(problems) or "Migrations run both ways and every tenant table is isolated.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
