import uuid
from datetime import date, timedelta
from typing import Any, Literal

from fastapi import APIRouter
from pydantic import Field, model_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.core.audit import audit
from app.core.context import envelope, utcnow
from app.core.deps import Allow, TenantDb, check_fresh_mfa
from app.core.exceptions import ApiError, invalid, not_found
from app.db.models import ApiEndpoint, Asset, Incident, IncidentEvidence, Integration, SoarAction, VendorPartner
from app.modules.auth.schemas import Strict
from app.modules.incidents.service import announce, create_incident
from app.modules.notifications.service import notify_roles
from app.modules.vendors import runtime, service

router = APIRouter(prefix="/api/v1/vendors", tags=["vendors"])


class VendorFields(Strict):
    risk_tier: Literal["critical", "high", "medium", "low"] | None = None
    linked_key_id: uuid.UUID | None = None
    linked_asset_ids: list[uuid.UUID] | None = Field(default=None, max_length=50)
    linked_endpoint_ids: list[uuid.UUID] | None = Field(default=None, max_length=200)
    hourly_payout_cap: float | None = Field(default=None, gt=0, le=1e13)
    hourly_api_cap: int | None = Field(default=None, ge=1, le=10_000_000)
    active_from_hour: int | None = Field(default=None, ge=0, le=23)
    active_to_hour: int | None = Field(default=None, ge=0, le=23)
    sla_attested_at: date | None = None
    vapt_valid_until: date | None = None

    @model_validator(mode="after")
    def both_hours(self) -> "VendorFields":
        if (self.active_from_hour is None) != (self.active_to_hour is None):
            raise ValueError("Give both the first and the last working hour, or neither")
        return self


class VendorIn(VendorFields):
    name: str = Field(min_length=2, max_length=150)
    slug: str = Field(pattern=r"^[a-z0-9](?:[a-z0-9-]{0,62})[a-z0-9]$")
    risk_tier: Literal["critical", "high", "medium", "low"] = "medium"


class VendorPatch(VendorFields):
    name: str | None = Field(default=None, min_length=2, max_length=150)


class SwitchIn(Strict):
    justification: str = Field(min_length=20, max_length=2000)
    incident_id: uuid.UUID | None = None


class ReinstateIn(Strict):
    linked_key_id: uuid.UUID
    reason: str = Field(min_length=10, max_length=500)


async def _check_links(db: Any, body: VendorFields) -> dict[str, Any]:
    sent = body.model_dump(exclude_unset=True, exclude={"name", "slug"})
    if body.linked_key_id:
        key = await db.get(Integration, body.linked_key_id)
        if key is None or key.kind != "ingestion_key" or key.status != "active":
            raise invalid("Choose an active ingestion key.", field="linked_key_id")
    for name, model in (("linked_asset_ids", Asset), ("linked_endpoint_ids", ApiEndpoint)):
        ids = sent.get(name)
        if ids:
            found = (await db.execute(select(func.count()).select_from(model).where(model.id.in_(ids)))).scalar_one()
            if found != len(set(ids)):
                raise invalid("One of these does not exist.", field=name)
        if ids is not None:
            sent[name] = sorted({str(i) for i in ids})
    return sent


async def _own(db: Any, vendor_id: uuid.UUID, lock: bool = False) -> VendorPartner:
    v = await db.get(VendorPartner, vendor_id, with_for_update=lock or None)
    if v is None:
        raise not_found("Vendor")
    return v


@router.get("")
async def listing(_: Allow("vendors:read"), db: TenantDb):
    rows = (await db.execute(select(VendorPartner).order_by(VendorPartner.name))).scalars()
    return envelope(sorted((service.view(v) for v in rows), key=lambda v: -v["risk_score"]))


@router.post("", status_code=201)
async def create(body: VendorIn, p: Allow("vendors:write"), db: TenantDb):
    v = VendorPartner(id=uuid.uuid4(), organization_id=p.org_id, name=body.name, slug=body.slug, status="active", created_by=p.user_id)
    for key, value in (await _check_links(db, body)).items():
        setattr(v, key, value)
    db.add(v)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise ApiError(409, "VENDOR_EXISTS", "This short name, or this key, already belongs to a vendor.") from exc
    await audit(db, "vendor.created", "vendor", v.id, **p.actor, details={"name": v.name, "tier": v.risk_tier})
    await db.commit()
    await service.forget_key(db, v.linked_key_id)
    return envelope(service.view(v))


@router.get("/{vendor_id}")
async def detail(vendor_id: uuid.UUID, _: Allow("vendors:read"), db: TenantDb):
    v = await _own(db, vendor_id)
    pending = await service.pending_switch(db, vendor_id)
    switch = {"action_id": str(pending.id), "incident_id": str(pending.incident_id), "requested_by": str(pending.requested_by), "expires_at": pending.expires_at, "justification": pending.justification} if pending else None  # fmt: skip
    return envelope({**service.view(v), "usage": await runtime.usage(v.id), "pending_switch": switch})


@router.patch("/{vendor_id}")
async def patch(vendor_id: uuid.UUID, body: VendorPatch, p: Allow("vendors:write"), db: TenantDb):
    check_fresh_mfa(p)  # a raised limit lets money out
    v = await _own(db, vendor_id, lock=True)
    before, old_key = service.view(v), v.linked_key_id
    if v.status == "suspended" and body.linked_key_id:
        raise ApiError(409, "VENDOR_SUSPENDED", "Reinstate this vendor to give it a key.")
    for key, value in (await _check_links(db, body)).items():
        setattr(v, key, value)
    if body.name:
        v.name = body.name
    try:
        await db.flush()
    except IntegrityError as exc:
        raise ApiError(409, "VENDOR_EXISTS", "This key already belongs to another vendor.") from exc
    after = service.view(v)
    await audit(db, "vendor.updated", "vendor", v.id, **p.actor, details={k: {"before": before[k], "after": after[k]} for k in after if before[k] != after[k]})  # fmt: skip
    await db.commit()
    for key_id in {old_key, v.linked_key_id}:
        await service.forget_key(db, key_id)
    return envelope(after)


@router.post("/{vendor_id}/circuit-breaker", status_code=201)
async def circuit_breaker(vendor_id: uuid.UUID, body: SwitchIn, p: Allow("vendors:read", "soar:request"), db: TenantDb):
    """Asks for the vendor to be cut off. A second person decides; until then its payments are held for review."""
    from app.modules.soar.router import TTL_HOURS
    from app.modules.soar.router import view as action_view

    v = await _own(db, vendor_id, lock=True)
    if v.status == "suspended":
        raise ApiError(409, "VENDOR_SUSPENDED", "This vendor is already cut off.")
    if await service.pending_switch(db, vendor_id):
        raise ApiError(409, "ALREADY_REQUESTED", "Somebody already asked for this. It waits for a second person.")
    if body.incident_id:
        incident = await db.get(Incident, body.incident_id)
        if incident is None or incident.status == "closed":
            raise invalid("Choose an open case.", field="incident_id")
    else:
        incident = await create_incident(db, p.org_id, title=f"Vendor cut-off requested: {v.name}", summary=body.justification, severity="high", entity=f"vendor:{v.slug}", created_by=p.user_id, actor=p.actor)  # fmt: skip
    sink = (await db.execute(select(Integration).where(Integration.provider_name == "soar_webhook", Integration.status.in_(["active", "degraded"])).order_by(Integration.created_at).limit(1))).scalar_one_or_none()  # fmt: skip
    row = SoarAction(id=uuid.uuid4(), organization_id=p.org_id, incident_id=incident.id, integration_id=sink.id if sink else None, playbook="suspend_vendor_channel", target_ref=str(v.id), justification=body.justification, status="pending_approval", result_json={"vendor": v.name}, requested_by=p.user_id, expires_at=utcnow() + timedelta(hours=TTL_HOURS))  # fmt: skip
    db.add(row)
    db.add(IncidentEvidence(organization_id=p.org_id, incident_id=incident.id, evidence_type="containment", title=f"Requested: cut off {v.name}"[:200], description=body.justification, added_by=p.user_id, metadata_json={"action_id": str(row.id)}))  # fmt: skip
    until = await service.limit(db, v, "a cut-off was requested and waits for a second person")
    await audit(db, "soar.action.requested", "soar_action", row.id, **p.actor, details={"playbook": row.playbook, "target": v.name, "incident": incident.incident_number, "payments_held_until": until})  # fmt: skip
    await db.commit()
    if not body.incident_id:
        await announce(p.org_id, incident.id, "created")
    await notify_roles(p.org_id, ["security_lead", "org_owner"], severity="critical", source_type="soar_action", source_id=row.id, title=f"Approval needed: cut off vendor {v.name}", deep_link=f"/vendors?vendor={v.id}", forced=True)  # fmt: skip
    return envelope({**action_view(row), "payments_held_until": until, "gateway_connected": sink is not None})


@router.post("/{vendor_id}/lift-limit")
async def lift_limit(vendor_id: uuid.UUID, p: Allow("vendors:write"), db: TenantDb):
    check_fresh_mfa(p)
    v = await _own(db, vendor_id, lock=True)
    if await service.pending_switch(db, vendor_id):
        raise ApiError(409, "ALREADY_REQUESTED", "A cut-off request is waiting. Reject it to let payments through again.")
    await audit(db, "vendor.limit_lifted", "vendor", v.id, **p.actor, details={"reason": v.limit_reason})
    await service.lift(db, v)
    return envelope(service.view(v))


@router.post("/{vendor_id}/reinstate")
async def reinstate(vendor_id: uuid.UUID, body: ReinstateIn, p: Allow("vendors:write", "soar:approve"), db: TenantDb):
    """The old key stays revoked. The vendor comes back with a new one."""
    check_fresh_mfa(p)
    v = await _own(db, vendor_id, lock=True)
    if v.status != "suspended":
        raise ApiError(409, "VENDOR_ACTIVE", "This vendor is not cut off.")
    await _check_links(db, VendorFields(linked_key_id=body.linked_key_id))
    v.status, v.suspended_at, v.linked_key_id = "active", None, body.linked_key_id
    await service.lift(db, v)
    await audit(db, "vendor.reinstated", "vendor", v.id, **p.actor, details={"reason": body.reason})
    return envelope(service.view(v))
