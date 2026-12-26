"""Checks that PostgreSQL itself keeps tenants apart. Used by the migration gate and after every restore."""

import uuid
from typing import Any

from sqlalchemy import text

from app.core.audit import verify_chain
from app.db.session import db_session
from app.workers.sweeps import org_ids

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
CHECKS = (("no forced row level security", GAPS), ("partition readable directly", OPEN_PARTITIONS), ("role can bypass isolation", POWERS))


async def verify_restore() -> dict[str, Any]:
    """Reads only: audit chains unbroken, tenants isolated, partitions present."""
    problems: list[str] = []
    chains, orgs = 0, await org_ids()
    everyone: list[uuid.UUID | None] = [*orgs, None]
    for org in everyone:
        async with db_session(org_id=org) if org else db_session(platform=True) as db:
            result = await verify_chain(db, org)
            chains += 1
            if not result["valid"]:
                problems.append(f"audit chain broken for {org or 'the platform'}: {result}")
            if org:  # row level security must filter even a query that forgets to
                strangers = await db.scalar(text("SELECT count(*) FROM security_events WHERE organization_id <> :o"), {"o": org})
                strangers += await db.scalar(text("SELECT count(*) FROM threat_alerts WHERE organization_id <> :o"), {"o": org})
                if strangers:
                    problems.append(f"{org} can read {strangers} rows of other tenants")
    async with db_session(platform=True) as db:
        for label, query in CHECKS:
            problems += [f"{name}: {label}" for name in (await db.execute(text(query))).scalars()]
        partitions = await db.scalar(text("SELECT count(*) FROM pg_inherits WHERE inhparent = 'security_events'::regclass"))
        newest = await db.scalar(text("SELECT max(occurred_at) FROM audit_logs"))
    if not partitions:
        problems.append("security_events has no partitions")
    return {"valid": not problems, "tenants": len(orgs), "audit_chains": chains, "partitions": partitions, "newest_platform_audit": str(newest), "problems": problems}
