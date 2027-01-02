import uuid

import pytest
from sqlalchemy import text

from app.core.rbac import ROLES
from app.db.session import db_session
from tests.conftest import make_client


async def test_rls_blocks_missing_filter(tenant, other):
    await tenant.asset("Only A")
    async with db_session(org_id=other.id) as db:
        assert (await db.execute(text("SELECT count(*) FROM assets WHERE organization_id = :o"), {"o": tenant.id})).scalar() == 0
    async with db_session() as db:
        assert (await db.execute(text("SELECT count(*) FROM assets"))).scalar() == 0
    with pytest.raises(Exception, match="row-level security"):
        async with db_session(org_id=other.id) as db:
            await db.execute(text("INSERT INTO assets (organization_id, name, asset_type) VALUES (:o, 'x', 'application')"), {"o": tenant.id})


async def test_every_tenant_table_has_forced_rls():
    async with db_session() as db:
        rows = (await db.execute(text("SELECT c.relname, c.relrowsecurity AND c.relforcerowsecurity FROM pg_class c JOIN information_schema.columns k ON k.table_name = c.relname AND k.table_schema = 'public' WHERE k.column_name = 'organization_id' AND c.relkind IN ('r','p') AND c.relname NOT LIKE 'security_events_%'"))).all()
    assert len(rows) > 20 and not [n for n, ok in rows if not ok]


async def test_cross_tenant_ids_look_missing(tenant, other):
    asset = await tenant.asset("Hidden asset")
    case = (await tenant.owner.post("/incidents", {"title": "Private case", "severity": "high"}, 201))["data"]["id"]
    for path in (f"/assets/{asset}", f"/incidents/{case}", f"/intelligence/investigations/{case}/summary", f"/organizations/{tenant.id}"):
        reply = await other.owner.client.get(f"/api/v1{path}")
        assert reply.status_code in (403, 404), path
    await other.owner.post("/incidents", {"title": "Borrowed asset", "severity": "high", "asset_id": asset}, 404)
    await other.owner.post("/remediation-tasks", {"title": "abc", "instructions": "abc", "incident_id": case}, 404)
    assert asset not in str(await other.owner.get("/assets"))


async def test_role_matrix(app, tenant):
    """Every guarded GET route answers each role exactly as its permissions say."""
    routes = {}

    def walk(items):
        for r in items:
            inner = getattr(r, "original_router", None) or getattr(r, "router", None)
            if inner is not None and not hasattr(r, "endpoint"):
                walk(inner.routes)
            elif "GET" in (getattr(r, "methods", None) or ()) and "{" not in r.path and hasattr(r, "dependant"):
                for d in r.dependant.dependencies:
                    if need := getattr(d.call, "required_permissions", None):
                        routes[r.path] = set(need)

    walk(app.routes)
    assert len(routes) > 25
    for role in ("org_admin", "security_analyst", "fraud_analyst", "auditor_readonly", "security_lead"):
        person = await tenant.member(role)
        held = ROLES[role][2]
        for path, need in routes.items():
            reply = await person.client.get(path)
            # "Confirm it is you" is only asked of someone who holds the permission.
            refused = reply.status_code == 403 and reply.json()["error"]["code"] != "STEP_UP_REQUIRED"
            assert refused != (need <= held), f"{role} {path} {reply.status_code}"


async def test_privilege_rules(app, tenant):
    admin = await tenant.member("org_admin")
    denied = await admin.post(f"/organizations/{tenant.id}/members", {"email": "boss@bank-one.co.in", "full_name": "Boss", "role_names": ["org_owner"]}, 403)
    assert denied["error"]["code"] == "PRIVILEGE_ESCALATION_BLOCKED"
    await tenant.owner.call("DELETE", f"/organizations/{tenant.id}/members/{tenant.owner.user_id}", None)
    await tenant.owner.get("/auth/me")  # the last owner cannot remove themself
    key = await tenant.key("bankshield:ingest")
    async with make_client(app) as c:
        assert (await c.get("/api/v1/incidents", headers={"X-API-Key": key})).status_code == 403
        assert (await c.get("/api/v1/incidents", headers={"X-API-Key": key + "x"})).status_code == 401
        assert (await c.get("/api/v1/incidents")).status_code == 401


async def test_audit_chain_detects_tampering(tenant):
    from sqlalchemy.ext.asyncio import create_async_engine

    from app.core.config import get_settings

    assert (await tenant.owner.get("/audit-logs/verify"))["data"]["valid"]
    async with db_session(org_id=tenant.id) as db:
        with pytest.raises(Exception, match="(append-only|permission denied|immutable)"):
            await db.execute(text("UPDATE audit_logs SET action = 'x'"))
    engine = create_async_engine(get_settings().database_migration_url)
    async with engine.connect() as c:  # a rogue owner of the database, rolled back at the end
        await c.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER USER"))
        await c.execute(text("ALTER TABLE audit_logs NO FORCE ROW LEVEL SECURITY"))
        await c.execute(text("UPDATE audit_logs SET action = 'harmless' WHERE id = (SELECT min(id) FROM audit_logs WHERE organization_id = :o)"), {"o": tenant.id})
        from sqlalchemy.ext.asyncio import AsyncSession

        from app.core.audit import verify_chain

        async with AsyncSession(bind=c) as db:
            assert (await verify_chain(db, uuid.UUID(tenant.id)))["valid"] is False
        await c.rollback()
    await engine.dispose()


async def test_custom_domain_rules(tenant):
    for bad, code in (("gmail.com", "PUBLIC_EMAIL_DOMAIN_BLOCKED"), ("server.local", "INTERNAL_DOMAIN_BLOCKED"), ("no spaces", "INVALID_DOMAIN")):
        reply = await tenant.owner.post("/leakwatch/domains", {"domain_name": bad}, 422)
        assert reply["error"]["code"] == code
