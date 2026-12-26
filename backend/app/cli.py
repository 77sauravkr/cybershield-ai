"""Operator commands: `python -m app.cli bootstrap | make-admin <email> | feeds | seed <org-slug> | verify-audit`."""

import asyncio
import sys
from typing import Any

from sqlalchemy import select, text

from app.core.logging import setup_logging
from app.db.session import db_session, dispose_engine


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


async def buckets() -> list[str]:
    """Creates missing buckets on a local MinIO. On AWS, Terraform owns the buckets."""
    from app.core.storage import create_missing_buckets

    return await asyncio.to_thread(create_missing_buckets)


COMMANDS = {"buckets": buckets, "bootstrap": bootstrap, "make-admin": make_admin, "feeds": feeds, "seed": seed, "verify-audit": verify_audit}  # fmt: skip


async def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print(__doc__)
        return 2
    setup_logging("cli", "INFO")
    result = await COMMANDS[sys.argv[1]](*sys.argv[2:])  # type: ignore[operator]
    print(result)
    await dispose_engine()
    broken = [k for k, v in result.items() if isinstance(v, dict) and v.get("valid") is False] if isinstance(result, dict) else []  # fmt: skip
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
