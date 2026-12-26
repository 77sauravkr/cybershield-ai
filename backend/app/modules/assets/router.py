import re
import uuid
from datetime import timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query
from pydantic import Field, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from app.core.audit import audit
from app.core.context import envelope, utcnow
from app.core.deps import Allow, CurrentPrincipal, TenantDb, check_mfa
from app.core.exceptions import ApiError, forbidden, invalid, not_found
from app.db.models import ApiEndpoint, Asset, Domain, ExposedAsset, Incident, ThreatAlert, Vulnerability
from app.modules.auth.schemas import Strict

router = APIRouter(prefix="/api/v1/assets", tags=["assets"])
AssetType = Literal["domain", "application", "api_service", "container_image", "repository", "identity_group", "cloud_account"]  # fmt: skip


def clean_tags(tags: list[str] | None) -> list[str] | None:
    if tags is None:
        return None
    for tag in tags:
        if not re.fullmatch(r"[\w .:/-]{1,40}", tag):
            raise ValueError("Tags can hold letters, numbers, spaces and . : / - _")
    return sorted(set(tags))


class AssetIn(Strict):
    name: str = Field(min_length=1, max_length=200)
    asset_type: AssetType
    environment: Literal["production", "staging", "sandbox"] = "production"
    criticality: Literal["critical", "high", "medium", "low"] = "medium"
    exposure: Literal["internet_facing", "partner_facing", "internal"] = "internal"
    owner_team: str | None = Field(default=None, max_length=120)
    parent_asset_id: uuid.UUID | None = None
    tags: list[str] = Field(default_factory=list, max_length=20)
    members: list[str] = Field(default_factory=list, max_length=500)  # account pseudonyms or work emails in this group
    _tags = field_validator("tags")(clean_tags)


class AssetPatch(Strict):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    environment: Literal["production", "staging", "sandbox"] | None = None
    criticality: Literal["critical", "high", "medium", "low"] | None = None
    exposure: Literal["internet_facing", "partner_facing", "internal"] | None = None
    owner_team: str | None = Field(default=None, max_length=120)
    parent_asset_id: uuid.UUID | None = None
    tags: list[str] | None = Field(default=None, max_length=20)
    members: list[str] | None = Field(default=None, max_length=500)
    _tags = field_validator("tags")(clean_tags)


class BulkIn(Strict):
    assets: list[AssetIn] = Field(min_length=1, max_length=500)


def view(a: Asset, posture: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": str(a.id), "name": a.name, "asset_type": a.asset_type, "environment": a.environment, "criticality": a.criticality, "exposure": a.exposure,
        "owner_team": a.owner_team, "parent_asset_id": str(a.parent_asset_id) if a.parent_asset_id else None, "tags": a.metadata_json.get("tags", []), "members": a.metadata_json.get("members", []),
        "is_synthetic": a.is_synthetic, "archived_at": a.archived_at, "created_at": a.created_at, "posture": posture,
    }  # fmt: skip


async def postures(db, asset_ids: list[uuid.UUID]) -> dict[uuid.UUID, dict[str, Any]]:
    """Open findings per asset, and one composite score that criticality scales."""
    out = {i: {"open_vulnerabilities": 0, "critical_vulnerabilities": 0, "kev": 0, "open_alerts": 0, "open_exposures": 0, "risk_score": 0.0} for i in asset_ids}  # fmt: skip
    if not asset_ids:
        return out
    active = Vulnerability.status.in_(["open", "in_progress"])
    for i, n, crit, kev, top in await db.execute(select(Vulnerability.asset_id, func.count(), func.count().filter(Vulnerability.severity == "critical"), func.count().filter(Vulnerability.is_kev_listed), func.max(Vulnerability.priority_score)).where(Vulnerability.asset_id.in_(asset_ids), active).group_by(Vulnerability.asset_id)):  # fmt: skip
        out[i] |= {"open_vulnerabilities": n, "critical_vulnerabilities": crit, "kev": kev, "risk_score": float(top or 0)}  # fmt: skip
    for i, n, top in await db.execute(select(ThreatAlert.asset_id, func.count(), func.max(ThreatAlert.risk_score)).where(ThreatAlert.asset_id.in_(asset_ids), ThreatAlert.status.in_(["open", "acknowledged", "escalated"]), ThreatAlert.last_seen_at > utcnow() - timedelta(days=30)).group_by(ThreatAlert.asset_id)):  # fmt: skip
        out[i]["open_alerts"], out[i]["risk_score"] = n, max(out[i]["risk_score"], float(top or 0))
    for i, n in await db.execute(select(ExposedAsset.asset_id, func.count()).where(ExposedAsset.asset_id.in_(asset_ids), ExposedAsset.remediation_status == "open").group_by(ExposedAsset.asset_id)):  # fmt: skip
        out[i]["open_exposures"], out[i]["risk_score"] = n, max(out[i]["risk_score"], 45.0)
    return out


SCALE = {"critical": 1.0, "high": 0.92, "medium": 0.8, "low": 0.65}


async def _no_cycle(db, asset_id: uuid.UUID | None, parent_id: uuid.UUID | None) -> None:
    seen, current = {asset_id}, parent_id
    while current is not None:
        if current in seen:
            raise invalid("That parent would create a loop.", "ASSET_CYCLE", "parent_asset_id")
        seen.add(current)
        parent = await db.get(Asset, current)
        if parent is None:
            raise invalid("The parent asset does not exist.", field="parent_asset_id")
        current = parent.parent_asset_id
        if len(seen) > 50:
            raise invalid("The hierarchy is too deep.", field="parent_asset_id")


@router.get("")
async def list_assets(p: Allow("assets:read"), db: TenantDb, asset_type: AssetType | None = None, criticality: str | None = None, environment: str | None = None, search: Annotated[str | None, Query(max_length=100)] = None, page: Annotated[int, Query(ge=1)] = 1, limit: Annotated[int, Query(ge=1, le=500)] = 200):  # fmt: skip
    stmt = select(Asset).where(Asset.archived_at.is_(None))
    for column, value in ((Asset.asset_type, asset_type), (Asset.criticality, criticality), (Asset.environment, environment)):  # fmt: skip
        if value:
            stmt = stmt.where(column == value)
    if search:
        stmt = stmt.where(Asset.name.icontains(search, autoescape=True))
    total = (await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    rows = (await db.execute(stmt.order_by(Asset.name).offset((page - 1) * limit).limit(limit))).scalars().all()
    scores = await postures(db, [a.id for a in rows])
    data = [view(a, {**scores[a.id], "risk_score": round(scores[a.id]["risk_score"] * SCALE[a.criticality], 1)}) for a in rows]  # fmt: skip
    return envelope(data, {"page": page, "limit": limit, "total": total, "has_more": page * limit < total})


async def _create(db, p, body: AssetIn) -> Asset:
    await _no_cycle(db, None, body.parent_asset_id)
    asset = Asset(id=uuid.uuid4(), organization_id=p.org_id, metadata_json={"tags": body.tags, **({"members": body.members} if body.members else {})}, **body.model_dump(exclude={"tags", "members"}))  # fmt: skip
    db.add(asset)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise ApiError(409, "ASSET_EXISTS", f"An asset named {body.name} already exists for this type and environment.") from exc  # fmt: skip
    await audit(db, "asset.created", "asset", asset.id, **p.actor, details={"name": asset.name, "type": asset.asset_type})  # fmt: skip
    return asset


@router.post("", status_code=201)
async def create_asset(body: AssetIn, p: Allow("assets:write"), db: TenantDb):
    return envelope(view(await _create(db, p, body)))


@router.post("/import", status_code=201)
async def import_assets(body: BulkIn, p: Allow("assets:write"), db: TenantDb):
    """All or nothing, so a bad row never leaves half an inventory behind."""
    return envelope({"created": [str((await _create(db, p, item)).id) for item in body.assets]})


@router.get("/attack-surface")
async def attack_surface(p: Allow("assets:read"), db: TenantDb, exclude_synthetic: bool = False):
    real = Asset.is_synthetic.is_(False) if exclude_synthetic else text("true")

    async def one(stmt: Any) -> int:
        return (await db.execute(stmt)).scalar_one()

    live = Asset.archived_at.is_(None)
    kev = select(Vulnerability.asset_id).where(Vulnerability.is_kev_listed, Vulnerability.status.in_(["open", "in_progress"]))  # fmt: skip
    data = {
        "total_assets": await one(select(func.count()).select_from(Asset).where(live, real)),
        "internet_facing_assets": await one(select(func.count()).select_from(Asset).where(live, real, Asset.exposure == "internet_facing")),
        "critical_assets": await one(select(func.count()).select_from(Asset).where(live, real, Asset.criticality == "critical")),
        "critical_assets_with_kev": await one(select(func.count()).select_from(Asset).where(live, real, Asset.criticality == "critical", Asset.id.in_(kev))),
        "verified_domains": await one(select(func.count()).select_from(Domain).where(Domain.verification_status == "verified")),
        "unmonitored_domains": await one(select(func.count()).select_from(Domain).where((Domain.verification_status != "verified") | Domain.monitoring_enabled.is_(False))),
        "api_endpoints": await one(select(func.count()).select_from(ApiEndpoint)),
        "internet_facing_endpoints": await one(select(func.count()).select_from(ApiEndpoint).where(ApiEndpoint.is_internet_facing)),
        "open_kev_vulnerabilities": await one(select(func.count()).select_from(Vulnerability).join(Asset, Asset.id == Vulnerability.asset_id).where(real, Vulnerability.is_kev_listed, Vulnerability.status.in_(["open", "in_progress"]))),
        "open_critical_vulnerabilities": await one(select(func.count()).select_from(Vulnerability).join(Asset, Asset.id == Vulnerability.asset_id).where(real, Vulnerability.severity == "critical", Vulnerability.status.in_(["open", "in_progress"]))),
        "open_exposures": await one(select(func.count()).select_from(ExposedAsset).where(ExposedAsset.remediation_status == "open")),
    }  # fmt: skip
    return envelope(data)


@router.get("/{asset_id}")
async def get_asset(asset_id: uuid.UUID, p: Allow("assets:read"), db: TenantDb):
    asset = await db.get(Asset, asset_id)
    if asset is None:
        raise not_found("Asset")
    children = (await db.execute(select(Asset).where(Asset.parent_asset_id == asset_id, Asset.archived_at.is_(None)))).scalars()  # fmt: skip
    alerts = (await db.execute(select(ThreatAlert).where(ThreatAlert.asset_id == asset_id).order_by(ThreatAlert.last_seen_at.desc()).limit(20))).scalars()  # fmt: skip
    vulns = (await db.execute(select(Vulnerability).where(Vulnerability.asset_id == asset_id, Vulnerability.status.in_(["open", "in_progress"])).order_by(Vulnerability.priority_score.desc()).limit(20))).scalars()  # fmt: skip
    data = view(asset, (await postures(db, [asset_id]))[asset_id])
    data["children"] = [view(c) for c in children]
    data["timeline"] = sorted(
        [{"kind": "alert", "engine": a.source_engine, "title": a.title, "severity": a.severity, "at": a.last_seen_at, "id": str(a.id)} for a in alerts]
        + [{"kind": "vulnerability", "engine": v.source_engine, "title": v.title, "severity": v.severity, "at": v.last_detected_at, "id": str(v.id)} for v in vulns],
        key=lambda x: x["at"], reverse=True,
    )  # fmt: skip
    return envelope(data)


@router.patch("/{asset_id}")
async def patch_asset(asset_id: uuid.UUID, body: AssetPatch, p: CurrentPrincipal, db: TenantDb):
    changes = body.model_dump(exclude_unset=True)
    needed = "assets:tag" if set(changes) <= {"tags"} else "assets:write"
    if needed not in p.permissions and "assets:write" not in p.permissions:
        raise forbidden()
    check_mfa(p)
    asset = await db.get(Asset, asset_id)
    if asset is None or asset.archived_at:
        raise not_found("Asset")
    if "parent_asset_id" in changes:
        await _no_cycle(db, asset_id, changes["parent_asset_id"])
    diff = {}
    for key, value in changes.items():
        if key in ("tags", "members"):
            diff[key] = {"before": asset.metadata_json.get(key, []), "after": value}
            asset.metadata_json = {**asset.metadata_json, key: value or []}
        elif value is not None or key in ("parent_asset_id", "owner_team"):
            diff[key] = {"before": str(getattr(asset, key)), "after": str(value)}
            setattr(asset, key, value)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise ApiError(409, "ASSET_EXISTS", "Another asset already has this name.") from exc
    await audit(db, "asset.updated", "asset", asset_id, **p.actor, details=diff)
    return envelope(view(asset))


@router.delete("/{asset_id}")
async def archive_asset(asset_id: uuid.UUID, p: Allow("assets:write"), db: TenantDb):
    asset = await db.get(Asset, asset_id)
    if asset is None or asset.archived_at:
        raise not_found("Asset")
    linked = select(ThreatAlert.incident_id).where(ThreatAlert.asset_id == asset_id, ThreatAlert.incident_id.is_not(None))  # fmt: skip
    busy = (await db.execute(select(Incident.incident_number).where((Incident.asset_id == asset_id) | Incident.id.in_(linked), Incident.status.not_in(["resolved", "closed"])).limit(1))).scalar_one_or_none()  # fmt: skip
    if busy:
        raise ApiError(409, "ASSET_IN_USE", f"{busy} is still open for this asset. Close it first.")
    asset.archived_at = utcnow()
    await audit(db, "asset.archived", "asset", asset_id, **p.actor, details={"name": asset.name})
    return envelope({"archived": True})
