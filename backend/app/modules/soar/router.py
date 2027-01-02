"""Containment actions. One person asks, a different person approves, and only then is the customer's system called."""

import json
import uuid
from datetime import timedelta
from typing import Annotated, Any, Literal

import httpcore
import httpx
from fastapi import APIRouter, Query
from pydantic import Field
from sqlalchemy import select

from app.core.audit import audit
from app.core.context import envelope, utcnow
from app.core.deps import Allow, TenantDb, check_fresh_mfa, invalidate_policy
from app.core.exceptions import ApiError, forbidden, invalid, not_found
from app.core.pagination import paginate
from app.core.privacy_filter import find_violation
from app.core.security import KeyUnavailable
from app.core.ssrf_guard import SsrfBlocked
from app.db.models import Incident, IncidentEvidence, Integration, SoarAction, VendorPartner
from app.db.session import db_session
from app.modules.auth.schemas import Strict
from app.modules.notifications.delivery import post_webhook
from app.modules.notifications.service import notify_roles
from app.modules.soar.adapters import ADAPTERS, SUPPORTS, Refused, public_address, supported

router = APIRouter(prefix="/api/v1/soar", tags=["soar"])
PLAYBOOKS = {
    "revoke_sessions": ("End all sessions of an account", "account"), "disable_account": ("Disable an account", "account"),
    "force_password_reset": ("Force a password reset", "account"), "block_ip": ("Block an address at the edge", "ip"),
    "hold_transfers": ("Hold transfers from an account for review", "account"), "rotate_api_key": ("Rotate an API key", "key id"),
    "suspend_vendor_channel": ("Cut off a vendor", "vendor"),
}  # fmt: skip
TTL_HOURS = 4
VENDOR = "suspend_vendor_channel"  # asked for on the vendor's own page, where the payments are held meanwhile


class ActionIn(Strict):
    incident_id: uuid.UUID
    integration_id: uuid.UUID
    playbook: str
    target_ref: str = Field(min_length=2, max_length=255)
    justification: str = Field(min_length=20, max_length=2000)


class DecisionIn(Strict):
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=1000)


def view(a: SoarAction) -> dict[str, Any]:
    return {"id": str(a.id), "incident_id": str(a.incident_id), "integration_id": str(a.integration_id) if a.integration_id else None, "playbook": a.playbook, "playbook_label": PLAYBOOKS[a.playbook][0], "target_ref": a.target_ref, "target_label": a.result_json.get("vendor") or a.target_ref, "justification": a.justification, "status": a.status, "requested_by": str(a.requested_by), "decided_by": str(a.decided_by) if a.decided_by else None, "decided_at": a.decided_at, "executed_at": a.executed_at, "result": a.result_json, "expires_at": a.expires_at, "created_at": a.created_at}  # fmt: skip


@router.get("/playbooks")
async def playbooks(_: Allow("incidents:read")):
    return envelope([{"code": k, "label": v[0], "target": v[1], "providers": [n for n in ("soar_webhook", *SUPPORTS) if supported(n, k)]} for k, v in PLAYBOOKS.items() if k != VENDOR])


@router.get("/actions")
async def listing(_: Allow("incidents:read"), db: TenantDb, incident_id: uuid.UUID | None = None, status: str | None = None, cursor: str | None = None, limit: Annotated[int, Query(ge=1, le=100)] = 25):  # fmt: skip
    stmt = select(SoarAction)
    if incident_id:
        stmt = stmt.where(SoarAction.incident_id == incident_id)
    if status:
        stmt = stmt.where(SoarAction.status == status)
    rows, page = await paginate(db, stmt, SoarAction.created_at, SoarAction.id, cursor, limit)
    return envelope([view(r) for r in rows], page)


@router.post("/actions", status_code=201)
async def request(body: ActionIn, p: Allow("soar:request"), db: TenantDb):
    if body.playbook not in PLAYBOOKS or body.playbook == VENDOR:
        raise invalid("Unknown playbook.", field="playbook")
    if find_violation(f"{body.target_ref} {body.justification}"):
        raise ApiError(422, "PII_PCI_DATA_PROHIBITED", "Do not include card numbers.")
    if PLAYBOOKS[body.playbook][1] == "ip":
        import ipaddress

        try:
            address = ipaddress.ip_address(body.target_ref)
        except ValueError as exc:
            raise invalid("Enter one IP address.", field="target_ref") from exc
        if address.is_loopback or address.is_unspecified or address.is_multicast:
            raise invalid("This address cannot be blocked.", field="target_ref")
    incident, sink = await db.get(Incident, body.incident_id), await db.get(Integration, body.integration_id)
    if incident is None:
        raise not_found("Incident")
    if incident.status == "closed":
        raise ApiError(400, "INVALID_STATE_TRANSITION", "Reopen the case before asking for containment.")
    if sink is None or sink.kind != "soar" or sink.status in ("deleted", "disabled"):
        raise invalid("Choose a connected containment tool.", field="integration_id")
    if not supported(sink.provider_name, body.playbook):
        raise invalid("This tool cannot do that. Choose another one.", field="integration_id")
    if body.playbook == "block_ip" and sink.provider_name in ADAPTERS:
        try:
            public_address(body.target_ref)
        except Refused as exc:
            raise invalid(f"{str(exc).capitalize()}.", field="target_ref") from exc
    row = SoarAction(id=uuid.uuid4(), organization_id=p.org_id, requested_by=p.user_id, status="pending_approval", expires_at=utcnow() + timedelta(hours=TTL_HOURS), **body.model_dump())  # fmt: skip
    db.add(row)
    db.add(IncidentEvidence(organization_id=p.org_id, incident_id=incident.id, evidence_type="containment", title=f"Requested: {PLAYBOOKS[body.playbook][0]} ({body.target_ref})"[:200], description=body.justification, added_by=p.user_id, metadata_json={"action_id": str(row.id)}))  # fmt: skip
    await db.flush()
    await audit(db, "soar.action.requested", "soar_action", row.id, **p.actor, details={"playbook": body.playbook, "target": body.target_ref, "incident": incident.incident_number})  # fmt: skip
    await db.commit()
    await notify_roles(p.org_id, ["security_lead", "org_owner"], severity="high", source_type="soar_action", source_id=row.id, title=f"Approval needed: {PLAYBOOKS[body.playbook][0]}", deep_link=f"/incidents/{incident.id}", forced=True)  # fmt: skip
    return envelope(view(row))


@router.post("/actions/{action_id}/decision")
async def decide(action_id: uuid.UUID, body: DecisionIn, p: Allow("soar:approve"), db: TenantDb):
    if body.decision == "approve":
        check_fresh_mfa(p)
    row = await db.get(SoarAction, action_id, with_for_update=True)
    if row is None:
        raise not_found("Action")
    if row.status != "pending_approval":
        raise ApiError(409, "ALREADY_DECIDED", f"This request is already {row.status.replace('_', ' ')}.")
    if row.expires_at < utcnow():
        row.status = "expired"
        await db.commit()
        raise ApiError(409, "APPROVAL_EXPIRED", "This request has expired. Ask for it again if it is still needed.")
    if row.requested_by == p.user_id:
        raise forbidden("A different person must approve this action.", "FOUR_EYES_REQUIRED")
    row.status, row.decided_by, row.decided_at = "approved" if body.decision == "approve" else "rejected", p.user_id, utcnow()  # fmt: skip
    row.result_json = {**row.result_json, "note": body.note}
    if row.playbook == VENDOR and row.status == "rejected":
        from app.modules.vendors.service import lift

        if vendor := await db.get(VendorPartner, uuid.UUID(row.target_ref), with_for_update=True):
            await lift(db, vendor)
    await audit(db, f"soar.action.{row.status}", "soar_action", row.id, **p.actor, details={"playbook": row.playbook, "target": row.target_ref, "note": body.note})  # fmt: skip
    await db.commit()  # the approval is on record before anything outside is touched
    if row.status == "approved":
        await execute(p.org_id, row.id)
    async with db_session(org_id=p.org_id) as fresh:
        return envelope(view(await fresh.get(SoarAction, action_id)))


async def execute(org_id: uuid.UUID, action_id: uuid.UUID) -> None:
    async with db_session(org_id=org_id) as db:
        row = await db.get(SoarAction, action_id, with_for_update=True)
        if row.status != "approved":
            return
        sink = await db.get(Integration, row.integration_id) if row.integration_id else None
        error, extra = None, {}
        if row.playbook == VENDOR:
            from app.modules.vendors.service import suspend

            extra = await suspend(db, row)
            key_hash = extra.pop("key_hash")
            await db.commit()  # cut off here first; the gateway call below may be slow or fail
            await invalidate_policy(key_hash=key_hash)
            row = await db.get(SoarAction, action_id, with_for_update=True)
        try:
            if sink is None:
                raise SsrfBlocked("no containment webhook is connected, so the bank's gateway was not told")
            if sink.status in ("deleted", "disabled"):
                raise SsrfBlocked("the integration is switched off")
            if sink.provider_name in ADAPTERS:
                await ADAPTERS[sink.provider_name](sink, row.playbook, row.target_ref)
                code = 200
            # `idempotency_key` lets the receiver ignore a repeat; we never retry an action by ourselves.
            else:
                code = await post_webhook(sink, {"type": "containment_action", "idempotency_key": str(row.id), "action": row.playbook, "target_ref": row.target_ref, "incident_id": str(row.incident_id), "approved_at": row.decided_at.isoformat(), **({"vendor": extra["vendor"]} if extra else {})})  # fmt: skip
            error = f"HTTP {code}" if code >= 300 else None
        except Refused as exc:
            error = str(exc)[:200]
        except KeyUnavailable:
            error = "your encryption key cannot be used right now"
        except (KeyError, ValueError, TypeError):  # an answer we do not understand must not leave the action half done
            error = "the other system gave an answer we could not read"
        except (SsrfBlocked, httpx.HTTPError, httpcore.NetworkError, httpcore.TimeoutException, OSError) as exc:
            error = f"{type(exc).__name__}: {exc}"[:200]
        done = error is None or bool(extra)  # a vendor is cut off on our side even if the gateway did not hear of it
        row.status, row.executed_at = "executed" if done else "failed", utcnow()
        row.result_json = json.loads(json.dumps({**row.result_json, **extra, "error": error}))
        db.add(IncidentEvidence(organization_id=org_id, incident_id=row.incident_id, evidence_type="containment", title=f"{'Done' if done else 'Failed'}: {PLAYBOOKS[row.playbook][0]} ({extra.get('vendor') or row.target_ref})"[:200], description=error, metadata_json={"action_id": str(row.id)}))  # fmt: skip
        await audit(db, f"soar.action.{row.status}", "soar_action", row.id, org_id=org_id, actor_type="system", details={"error": error})  # fmt: skip
