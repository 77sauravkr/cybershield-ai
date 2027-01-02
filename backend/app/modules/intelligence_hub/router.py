import re
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request, Response
from pydantic import Field
from sqlalchemy import delete, func, select

from app.core.audit import audit
from app.core.config import get_settings
from app.core.context import envelope
from app.core.deps import Allow, CurrentUser, Principal, TenantDb, check_mfa
from app.core.exceptions import ApiError, forbidden, not_found
from app.core.pagination import paginate
from app.core.privacy_filter import for_reader, hides_identifiers
from app.core.rate_limit import enforce
from app.db.models import (  # fmt: skip
    ApiEndpoint,
    Asset,
    Domain,
    ExposedAsset,
    Incident,
    Integration,
    OrgThreatIndicator,
    SecurityEvent,
    ThreatAlert,
    TransactionMetadata,
    Vulnerability,
)
from app.modules.auth.schemas import Strict
from app.modules.bankshield.router import AlertPatch, _events, event_view, list_alerts, patch_alert_row
from app.modules.intelligence_hub import brief as briefs
from app.modules.intelligence_hub import stix
from app.modules.intelligence_hub.alerts import alert_view
from app.modules.intelligence_hub.catalog import RULES, THRESHOLD
from app.modules.intelligence_hub.correlator import correlate_org
from app.modules.intelligence_hub.enrichment import lookup_ioc
from app.modules.intelligence_hub.posture import posture
from app.modules.notifications.router import NEEDS

router = APIRouter(prefix="/api/v1/intelligence", tags=["intelligence"])
Limit = Annotated[int, Query(ge=1, le=100)]
FORMATS = {
    "cve": re.compile(r"^CVE-\d{4}-\d{4,7}$"), "domain": re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$"),
    "ip": re.compile(r"^[0-9a-fA-F:.]{2,45}$"), "hash": re.compile(r"^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$"),
}  # fmt: skip


class CorrelateIn(Strict):
    asset_id: uuid.UUID | None = None
    actor_ref: str | None = Field(default=None, max_length=255)
    window_hours: int = Field(default=24, ge=1, le=168)
    auto_create_incident: bool = False


def engines_for(p: Principal) -> list[str]:
    return [e for e, need in NEEDS.items() if need in p.permissions]


@router.post("/correlate")
async def correlate(body: CorrelateIn, p: Allow("intelligence:correlate"), db: TenantDb, response: Response):
    await enforce(f"correlate:{p.rate_key}", 5, 60, response)
    if body.asset_id and await db.get(Asset, body.asset_id) is None:
        raise not_found("Asset")
    if body.auto_create_incident and "incidents:write" not in p.permissions:
        raise forbidden()
    await audit(db, "intelligence.correlation.run", "correlation", None, **p.actor, details=body.model_dump(mode="json"))  # fmt: skip
    await db.commit()
    found = await correlate_org(p.org_id, window_hours=body.window_hours, create=body.auto_create_incident, asset_id=body.asset_id, actor=body.actor_ref)  # fmt: skip
    return envelope({"clusters": found, "window_hours": body.window_hours, "threshold": THRESHOLD, "disclaimer": briefs.DISCLAIMER})  # fmt: skip


@router.get("/rules")
async def rules(p: Allow("intelligence:read"), db: TenantDb):
    rows = {code: (n, last) for code, n, last in (await db.execute(select(Incident.correlation_rule, func.count(), func.max(Incident.created_at)).where(Incident.correlation_rule.is_not(None)).group_by(Incident.correlation_rule))).all()}  # fmt: skip
    return envelope([{"code": r.code, "title": r.title, "meaning": r.meaning, "engines": [s.engine for s in r.slots], "window_hours": r.window_hours, "linked_by": r.link, "cases": rows.get(r.code, (0, None))[0], "last_case_at": rows.get(r.code, (0, None))[1]} for r in RULES])  # fmt: skip


@router.get("/threat-intel")
async def threat_intel(p: Allow("intelligence:read"), db: TenantDb, ioc_type: Literal["ip", "domain", "cve", "hash"], value: Annotated[str, Query(min_length=2, max_length=253)], response: Response):  # fmt: skip
    await enforce(f"intel:{p.rate_key}", 30, 60, response)
    value = value.strip().upper() if ioc_type == "cve" else value.strip().lower()
    valid = bool(FORMATS[ioc_type].fullmatch(value))
    if valid and ioc_type == "ip":
        import ipaddress

        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            valid = False
    if not valid:
        raise ApiError(422, "INVALID_IOC", f"That is not a valid {ioc_type}.", [{"field": "value", "issue": "format"}])
    return envelope(await lookup_ioc(db, ioc_type, value))


@router.get("/investigations/{incident_id}/summary")
async def summary(incident_id: uuid.UUID, p: Allow("intelligence:read"), db: TenantDb):
    incident = await db.get(Incident, incident_id)
    if incident is None:
        raise not_found("Incident")
    import json

    return envelope(for_reader(p, json.loads(incident.ai_investigation_brief) if incident.ai_investigation_brief else await briefs.build(p.org_id, incident_id)))  # fmt: skip


@router.post("/investigations/{incident_id}/summary")
async def regenerate(incident_id: uuid.UUID, p: Allow("intelligence:read", "incidents:write"), db: TenantDb, response: Response):  # fmt: skip
    await enforce(f"brief:{p.rate_key}", 10, 60, response)
    if await db.get(Incident, incident_id) is None:
        raise not_found("Incident")
    result = await briefs.build(p.org_id, incident_id)
    await audit(db, "intelligence.brief.generated", "incident", incident_id, **p.actor, details={"source": result["summary_source"]})  # fmt: skip
    return envelope(result)


@router.get("/risk-posture")
async def risk_posture(p: Allow("intelligence:read"), window: Literal["24h", "7d", "30d", "90d"] = "30d", exclude_synthetic: bool = False, environment: Literal["all", "production", "staging", "sandbox"] = "all"):  # fmt: skip
    return envelope(await posture(p.org_id, window, exclude_synthetic, None if environment == "all" else environment))


@router.get("/events")
async def events(user: CurrentUser, db: TenantDb, engine: str | None = None, severity: Literal["info", "low", "medium", "high", "critical"] | None = None, asset_id: uuid.UUID | None = None, actor_ref: str | None = None, source_ip: str | None = None, search: Annotated[str | None, Query(max_length=128)] = None, since: datetime | None = None, until: datetime | None = None, cursor: str | None = None, limit: Limit = 50):  # fmt: skip
    """Normalised events of every engine this person may see. Also fills gaps after a dropped live connection."""
    if user.org_id is None or "intelligence:read" not in user.permissions:
        raise forbidden()
    check_mfa(user)
    allowed = engines_for(user)
    if engine:
        allowed = [e for e in allowed if e == engine]
    if search and get_settings().opensearch_enabled and not cursor:
        from app.workers.search_index import search_events

        found = await search_events(user.org_id, search, allowed, severity, limit)
        if found is not None:
            return envelope(found, {"cursor": None, "has_more": False, "limit": limit, "source": "opensearch"})
    stmt = _events(select(SecurityEvent).where(SecurityEvent.source_engine.in_(allowed)), actor_ref, source_ip, since, until, severity, search)  # fmt: skip
    if asset_id:
        stmt = stmt.where(SecurityEvent.asset_id == asset_id)
    rows, page = await paginate(db, stmt, SecurityEvent.occurred_at, SecurityEvent.id, cursor, limit)
    return envelope(for_reader(user, [event_view(e) for e in rows]), page)


@router.get("/alerts")
async def alerts(user: CurrentUser, db: TenantDb, engine: str | None = None, status: str | None = None, severity: str | None = None, rule_code: str | None = None, min_risk: Annotated[int, Query(ge=0, le=100)] = 0, entity_ref: str | None = None, cursor: str | None = None, limit: Limit = 25):  # fmt: skip
    if user.org_id is None:
        raise forbidden("Create or join an organisation first.", "ORG_REQUIRED")
    check_mfa(user)
    allowed = [e for e in engines_for(user) if engine in (None, e)]
    return await list_alerts(db, user, allowed, status, severity, rule_code, min_risk, entity_ref, cursor, limit)


@router.get("/alerts/{alert_id}")
async def alert(alert_id: uuid.UUID, user: CurrentUser, db: TenantDb):
    check_mfa(user)
    row = await db.get(ThreatAlert, alert_id)
    if row is None or row.source_engine not in engines_for(user):
        raise not_found("Alert")
    return envelope(for_reader(user, alert_view(row)))


@router.patch("/alerts/{alert_id}")
async def patch_alert(alert_id: uuid.UUID, body: AlertPatch, p: Allow("alerts:triage"), db: TenantDb):
    return envelope(await patch_alert_row(db, p, alert_id, body, engines_for(p)))


@router.get("/graph")
async def graph(p: Allow("intelligence:read"), db: TenantDb, asset_id: uuid.UUID | None = None, entity_ref: Annotated[str | None, Query(max_length=255)] = None, incident_id: uuid.UUID | None = None):  # fmt: skip
    """Nodes and edges around an asset, an account or a case. At most 200 nodes."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: set[tuple[str, str, str]] = set()
    allowed = engines_for(p)

    def node(kind: str, key: Any, label: str, **extra: Any) -> str:
        name = f"{kind}:{key}"
        if len(nodes) < 200 or name in nodes:
            nodes.setdefault(name, {"id": name, "kind": kind, "label": label[:120], **extra})
        return name

    def link(a: str, b: str, kind: str) -> None:
        if a in nodes and b in nodes and a != b:
            edges.add((a, b, kind))

    assets = {a.id: a for a in (await db.execute(select(Asset).where(Asset.archived_at.is_(None)))).scalars()}
    focus: set[uuid.UUID] = set()
    alert_stmt = select(ThreatAlert).where(ThreatAlert.source_engine.in_(allowed), ThreatAlert.severity.in_(["medium", "high", "critical"]))  # fmt: skip
    if incident_id:
        if await db.get(Incident, incident_id) is None:
            raise not_found("Incident")
        alert_stmt = alert_stmt.where(ThreatAlert.incident_id == incident_id)
    elif asset_id:
        if asset_id not in assets:
            raise not_found("Asset")
        focus = {asset_id}
        for _ in range(6):
            focus |= {a.id for a in assets.values() if a.parent_asset_id in focus}
        if (parent := assets[asset_id].parent_asset_id) in assets:
            focus.add(parent)
        alert_stmt = alert_stmt.where(ThreatAlert.asset_id.in_(focus))
    elif entity_ref:
        alert_stmt = alert_stmt.where((ThreatAlert.entity_ref == entity_ref) | (ThreatAlert.explanation_json["actor_ref"].astext == entity_ref) | (ThreatAlert.explanation_json["identifier"].astext == entity_ref))  # fmt: skip
    rows = (await db.execute(alert_stmt.order_by(ThreatAlert.risk_score.desc()).limit(60))).scalars().all()
    focus |= {a.asset_id for a in rows if a.asset_id in assets}
    for i in list(focus):
        if (parent := assets[i].parent_asset_id) in assets:
            focus.add(parent)
    if not (asset_id or entity_ref or incident_id) and not focus:
        focus = set(list(assets)[:40])
    for i in focus:
        a = assets[i]
        node("asset", a.id, a.name, asset_type=a.asset_type, criticality=a.criticality)
    for i in focus:
        if assets[i].parent_asset_id in focus:
            link(f"asset:{assets[i].parent_asset_id}", f"asset:{i}", "contains")
    for a in rows:
        name = node("alert", a.id, a.title, severity=a.severity, engine=a.source_engine, risk_score=a.risk_score, incident_id=str(a.incident_id) if a.incident_id else None)  # fmt: skip
        if a.asset_id:
            link(f"asset:{a.asset_id}", name, "raised_on")
        who = (a.explanation_json or {}).get("actor_ref") or (a.explanation_json or {}).get("identifier")
        if who:
            label = who
            link(node("account", uuid.uuid5(uuid.NAMESPACE_URL, who), label), name, "involved_in")
            for i in focus:
                if who in (assets[i].metadata_json.get("members") or []):
                    link(f"asset:{i}", f"account:{uuid.uuid5(uuid.NAMESPACE_URL, who)}", "member")
        if a.incident_id:
            case = await db.get(Incident, a.incident_id)
            link(name, node("incident", case.id, case.incident_number, severity=case.severity, status=case.status), "part_of")  # fmt: skip
    for d in (await db.execute(select(Domain).where(Domain.asset_id.in_(focus)).limit(20))).scalars():
        link(f"asset:{d.asset_id}", node("domain", d.id, d.domain_name, verified=d.verification_status == "verified"), "owns")  # fmt: skip
    if "api_guardian:read" in p.permissions:
        for e in (await db.execute(select(ApiEndpoint).where(ApiEndpoint.asset_id.in_(focus)).limit(30))).scalars():
            link(f"asset:{e.asset_id}", node("endpoint", e.id, f"{e.method} {e.path_pattern}"), "serves")
    for v in (await db.execute(select(Vulnerability).where(Vulnerability.asset_id.in_(focus), Vulnerability.source_engine.in_(allowed), Vulnerability.status.in_(["open", "in_progress"])).order_by(Vulnerability.priority_score.desc()).limit(25))).scalars():  # fmt: skip
        name = node("vulnerability", v.id, v.title, severity=v.severity, kev=v.is_kev_listed)
        link(f"endpoint:{v.api_endpoint_id}" if f"endpoint:{v.api_endpoint_id}" in nodes else f"asset:{v.asset_id}", name, "has_weakness")  # fmt: skip
    return envelope({"nodes": for_reader(p, list(nodes.values())), "edges": [{"source": a, "target": b, "kind": k} for a, b, k in sorted(edges)], "truncated": len(nodes) >= 200})  # fmt: skip


@router.get("/search")
async def search(user: CurrentUser, db: TenantDb, q: Annotated[str, Query(min_length=2, max_length=100)]):
    """Command palette search across the records this person can open."""
    if user.org_id is None:
        raise forbidden("Create or join an organisation first.", "ORG_REQUIRED")
    check_mfa(user)
    out: list[dict[str, Any]] = []

    async def add(perm: str, model: Any, column: Any, kind: str, label: Any, href: Any) -> None:
        if perm in user.permissions:
            for row in (await db.execute(select(model).where(column.icontains(q, autoescape=True)).limit(5))).scalars():
                out.append({"kind": kind, "id": str(row.id), "label": label(row), "href": href(row)})

    await add("incidents:read", Incident, Incident.title, "Incident", lambda r: f"{r.incident_number} {r.title}", lambda r: f"/incidents/{r.id}")  # fmt: skip
    await add("incidents:read", Incident, Incident.incident_number, "Incident", lambda r: f"{r.incident_number} {r.title}", lambda r: f"/incidents/{r.id}")  # fmt: skip
    await add("assets:read", Asset, Asset.name, "Asset", lambda r: r.name, lambda r: f"/assets?asset={r.id}")
    if not hides_identifiers(user):
        await add("leakwatch:read", ExposedAsset, ExposedAsset.exposed_identifier, "Exposure", lambda r: f"{r.exposed_identifier} in {r.breach_name}", lambda r: "/leakwatch")  # fmt: skip
    await add("fraudsense:read", TransactionMetadata, TransactionMetadata.account_pseudonym, "Transfer", lambda r: f"{r.account_pseudonym} {r.currency} {r.amount:,.0f}", lambda r: f"/fraudsense?case={r.id}")  # fmt: skip
    await add("auditor:read", Vulnerability, Vulnerability.title, "Finding", lambda r: r.title, lambda r: "/auditor" if r.source_engine == "securebank_auditor" else "/api-guardian")  # fmt: skip
    unique = {(r["kind"], r["id"]): r for r in out}
    return envelope(for_reader(user, list(unique.values())[:25]))


# --- the organisation's own indicator feeds -------------------------------------------------------------------------
class FeedSyncIn(Strict):
    integration_id: uuid.UUID


@router.get("/feeds/own")
async def own_feeds(p: Allow("intelligence:read"), db: TenantDb):
    return envelope(await stix.count(db))


@router.post("/feeds/stix-import")
async def stix_import(request: Request, p: Allow("integrations:write"), db: TenantDb, response: Response, source: Annotated[str, Query(min_length=2, max_length=80, pattern=r"^[\w .-]+$")]):  # fmt: skip
    """A STIX 2.1 bundle as the request body, for feeds that arrive as a file."""
    await enforce(f"stix:{p.org_id}", 10, 60, response)
    try:
        objects = stix.bundle(await request.body())
    except ValueError as exc:
        raise ApiError(422, "INVALID_STIX", "This is not a STIX 2.1 bundle.") from exc
    items, skipped = stix.read_objects(objects)
    stored = await stix.store(db, p.org_id, source, items)
    await audit(db, "intelligence.feed.imported", "feed", None, **p.actor, details={"source": source, "stored": stored, "skipped": skipped})
    return envelope({"stored": stored, "skipped": skipped})


@router.delete("/feeds/own")
async def drop_feed(p: Allow("integrations:write"), db: TenantDb, source: Annotated[str, Query(min_length=2, max_length=80)]):
    done = await db.execute(delete(OrgThreatIndicator).where(OrgThreatIndicator.source == source))
    await audit(db, "intelligence.feed.removed", "feed", None, **p.actor, details={"source": source, "removed": done.rowcount})  # type: ignore[attr-defined]
    return envelope({"removed": done.rowcount})  # type: ignore[attr-defined]


@router.post("/feeds/stix-sync")
async def stix_sync(body: FeedSyncIn, p: Allow("integrations:write"), db: TenantDb, response: Response):
    await enforce(f"stix_sync:{p.org_id}", 6, 60, response)
    row = await db.get(Integration, body.integration_id)
    if row is None or row.provider_name != "taxii" or row.status in ("deleted", "disabled"):
        raise not_found("Feed")
    await audit(db, "intelligence.feed.synced", "integration", row.id, **p.actor)
    await db.commit()
    return envelope(await stix.pull(p.org_id, row.id))
