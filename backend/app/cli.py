"""Operator commands: `python -m app.cli db-roles | bootstrap | make-admin <email> | feeds | seed <org-slug> | verify-audit | verify-restore | dead-letters [replay] | rewrap-secrets [apply] | buckets`."""

import asyncio
import json
import sys
from typing import Any, cast

from sqlalchemy import select, text

from app.core.logging import setup_logging
from app.db.session import db_session, dispose_engine


async def db_roles() -> Any:
    """First run on a new AWS database, with the master login in DB_ADMIN_JSON (the secret RDS manages). Safe to repeat.

    Creates the database and its two logins, and sets their passwords to the ones in the connection URLs."""
    import os

    import asyncpg
    from sqlalchemy.engine import make_url

    from app.core.config import get_settings

    s, admin = get_settings(), json.loads(os.environ["DB_ADMIN_JSON"])
    app, owner = make_url(s.database_url), make_url(s.database_migration_url)
    db = await asyncpg.connect(host=owner.host, port=owner.port, user=admin["username"], password=admin["password"], database="postgres", ssl=owner.query.get("ssl"))  # type: ignore[arg-type]  # fmt: skip
    try:
        for url in (owner, app):
            name, password = f'"{url.username}"', str(url.password).replace("'", "''")
            if not await db.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", url.username):
                await db.execute(f"CREATE ROLE {name} LOGIN NOCREATEROLE NOCREATEDB")
            await db.execute(f"ALTER ROLE {name} PASSWORD '{password}'")
        if created := not await db.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", owner.database):
            await db.execute(f'GRANT "{owner.username}" TO CURRENT_USER')
            await db.execute(f'CREATE DATABASE "{owner.database}" OWNER "{owner.username}"')
        unsafe = await db.fetchval("SELECT count(*) FROM pg_roles WHERE rolname = ANY($1) AND (rolsuper OR rolbypassrls)", [app.username, owner.username])
    finally:
        await db.close()
    if unsafe:
        raise RuntimeError("An application role can bypass row level security. Refusing to continue.")
    return {"database_created": created}


async def bootstrap() -> Any:
    from app.db.seed_synthetic import seed_indicators
    from app.ml.registry import register_bundled_models
    from app.workers.sweeps import maintain_partitions

    await maintain_partitions()
    await seed_indicators()
    return {"models_added": await register_bundled_models()}


async def make_admin(email: str) -> Any:
    """Runs with the owner role on purpose: the running application cannot grant this."""
    from sqlalchemy.ext.asyncio import create_async_engine

    from app.core.config import get_settings

    engine = create_async_engine(get_settings().database_migration_url)
    async with engine.begin() as db:
        await db.execute(text("SELECT set_config('app.lookup_email', :e, true)"), {"e": email})
        n = (await db.execute(text("UPDATE users SET is_platform_admin = true, token_version = token_version + 1 WHERE email = :e"), {"e": email})).rowcount  # fmt: skip
    await engine.dispose()
    return {"updated": n}


async def feeds() -> Any:
    from app.modules.securebank_auditor.feeds import sync_feeds

    return await sync_feeds(which="all")


async def seed(slug: str) -> Any:
    from app.db.models import Organization
    from app.db.seed_synthetic import seed_sandbox

    async with db_session(platform=True) as db:
        org = (await db.execute(select(Organization.id).where(Organization.slug == slug))).scalar_one()
    return await seed_sandbox(str(org))


async def verify_audit() -> Any:
    from app.core.audit import verify_chain
    from app.workers.sweeps import org_ids

    out = {}
    for org in await org_ids():
        async with db_session(org_id=org) as db:
            out[str(org)] = await verify_chain(db, org)
    async with db_session(platform=True) as db:
        out["platform"] = await verify_chain(db, None)
    return out


async def verify_restore() -> Any:
    """Checks a restored copy. RESTORED_HOST swaps only the host, so the copy is reached with the live logins."""
    import os

    from sqlalchemy.engine import make_url

    from app.core.config import get_settings
    from app.db.isolation import verify_restore as check

    if host := os.environ.get("RESTORED_HOST"):
        s = get_settings()
        s.database_url = make_url(s.database_url).set(host=host).render_as_string(hide_password=False)
    return await check()


async def dead_letters(action: str = "list") -> Any:
    """Counts the events that could not be processed. `replay` queues them again, after the cause is fixed."""
    from collections import Counter

    from app.core.event_bus import DLQ, get_bus
    from app.core.redis import get_redis

    redis, bus, seen, last = get_redis(), get_bus(), Counter[str](), "-"
    while rows := cast("list[tuple[str, dict[str, str]]]", await redis.xrange(DLQ, min=last, count=500)):
        for row_id, item in rows:
            seen[f"{item['error']} in {item['stream']} for {item['org_id']}"] += 1
            if action == "replay":  # queued first and removed after, so a crash in between repeats an event and never loses one
                await bus.publish(item["stream"], [json.loads(item["b"])], key=item["org_id"])
                await redis.xdel(DLQ, row_id)
        last = f"({rows[-1][0]}"
    return dict(seen)


async def rewrap_secrets(action: str = "check") -> Any:
    """Counts stored secrets still wrapped with an old master key. `apply` moves them to the current one. Never prints a secret."""
    from app.db.rotate_keys import rewrap

    if action not in ("check", "apply"):
        raise SystemExit("Use: rewrap-secrets [check|apply]")
    return await rewrap(action == "apply")


async def buckets() -> list[str]:
    """Creates missing buckets on a local MinIO. On AWS, Terraform owns the buckets."""
    from app.core.storage import create_missing_buckets

    return await asyncio.to_thread(create_missing_buckets)


COMMANDS = {"db-roles": db_roles, "buckets": buckets, "bootstrap": bootstrap, "make-admin": make_admin, "feeds": feeds, "seed": seed, "verify-audit": verify_audit, "verify-restore": verify_restore, "dead-letters": dead_letters, "rewrap-secrets": rewrap_secrets}  # fmt: skip


async def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print(__doc__)
        return 2
    setup_logging("cli", "INFO")
    result = await COMMANDS[sys.argv[1]](*sys.argv[2:])  # type: ignore[operator]
    print(result)
    await dispose_engine()
    if isinstance(result, dict) and result.get("valid") is False:
        return 1
    broken = [k for k, v in result.items() if isinstance(v, dict) and v.get("valid") is False] if isinstance(result, dict) else []  # fmt: skip
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
