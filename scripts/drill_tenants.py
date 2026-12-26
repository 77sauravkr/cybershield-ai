"""Creates synthetic tenants with sandbox data straight in the database. Used by dr_drill.sh on its throwaway server."""

import asyncio
import sys
import uuid

from sqlalchemy.engine import make_url

from app.core.audit import audit_now
from app.core.config import get_settings
from app.db.models import Organization
from app.db.seed_synthetic import seed_indicators, seed_sandbox
from app.db.session import db_session, dispose_engine
from app.ml.registry import register_bundled_models
from app.workers.sweeps import maintain_partitions


async def main(count: int) -> None:
    if make_url(get_settings().database_url).port in (None, 5432):
        raise SystemExit("Refusing to run against a normal database port: this script is for the drill's own server.")
    await maintain_partitions()
    await seed_indicators()
    await register_bundled_models()
    for _ in range(count):
        org = uuid.uuid4()
        async with db_session(org_id=org, platform=True) as db:
            db.add(Organization(id=org, name=f"Drill Bank {org.hex[:6]}", slug=f"drill-{org.hex[:10]}", industry_type="bank", status="sandbox"))
        await seed_sandbox(str(org))
        for n in range(20):
            await audit_now("drill.activity", "drill", str(n), org_id=org)
    await dispose_engine()


asyncio.run(main(int(sys.argv[1])))
