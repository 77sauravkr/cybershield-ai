import hashlib
import uuid
from datetime import datetime
from pathlib import PurePath
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request, Response
from pydantic import Field, ValidationError
from sqlalchemy import func, select, update

from app.core import storage
from app.core.audit import audit
from app.core.context import envelope, utcnow
from app.core.deps import Allow, Principal, TenantDb
from app.core.exceptions import ApiError, forbidden, invalid, not_found
from app.core.pagination import paginate
from app.core.privacy_filter import find_violation, for_reader
from app.core.rate_limit import enforce
from app.db.models import (
    Asset,
    ExposedAsset,
    Incident,
    IncidentEvidence,
    ModelPrediction,
    RemediationTask,
    SuppressionRule,
    ThreatAlert,
    TransactionMetadata,
    User,
    UserRole,
    Vulnerability,
)  # fmt: skip
from app.modules.auth.schemas import Strict
from app.modules.incidents.service import NEXT, announce, create_incident, priority_of, view
from app.modules.intelligence_hub.posture import forget
from app.modules.notifications.service import notify_users

router = APIRouter(prefix="/api/v1", tags=["incidents"])
Severity = Literal["critical", "high", "medium", "low"]
Limit = Annotated[int, Query(ge=1, le=100)]
EXTENSIONS = {".json", ".txt", ".csv", ".png", ".pdf", ".log"}
MAX_EVIDENCE = 10 * 1024 * 1024


class IncidentIn(Strict):
    title: str = Field(min_length=5, max_length=255)
    summary: str = Field(default="", max_length=5000)
    severity: Severity
    asset_id: uuid.UUID | None = None
    threat_alert_ids: list[uuid.UUID] = Field(default_factory=list, max_length=100)
    event_id: uuid.UUID | None = None


class AssignIn(Strict):
    assignee_id: uuid.UUID | None
    expected_version: int = Field(ge=1)


class StatusIn(Strict):
    status: Literal["triaging", "investigating", "contained", "resolved"]
    expected_version: int = Field(ge=1)
    note: str | None = Field(default=None, max_length=2000)


class SeverityIn(Strict):
    severity: Severity
    expected_version: int = Field(ge=1)
    reason: str = Field(min_length=5, max_length=1000)


class CloseIn(Strict):
    expected_version: int = Field(ge=1)
    closing_disposition: str | None = None
    resolution_summary: str = Field(default="", max_length=5000)
    override_reason: str | None = Field(default=None, max_length=1000)
    suppress_rule_hours: int | None = Field(default=None, ge=1, le=720)


class EvidenceRef(Strict):
    evidence_type: Literal["note", "threat_alert", "vulnerability", "exposure", "transaction", "link"]
    title: str = Field(min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    source_id: uuid.UUID | None = None


class TaskIn(Strict):
    title: str = Field(min_length=3, max_length=255)
    instructions: str = Field(min_length=3, max_length=5000)
    priority: Severity = "medium"
    incident_id: uuid.UUID | None = None
    vulnerability_id: uuid.UUID | None = None
    asset_id: uuid.UUID | None = None
    assigned_to: uuid.UUID | None = None
    due_at: datetime | None = None


class TaskPatch(Strict):
    status: Literal["todo", "in_progress", "blocked", "done", "cancelled"] | None = None
    priority: Severity | None = None
    assigned_to: uuid.UUID | None = None
    due_at: datetime | None = None


async def load(db, incident_id: uuid.UUID, version: int | None = None) -> Incident:
    row = (await db.execute(select(Incident).where(Incident.id == incident_id).with_for_update() if version else select(Incident).where(Incident.id == incident_id))).scalar_one_or_none()  # fmt: skip
    if row is None:
        raise not_found("Incident")
    if version is not None and row.version != version:
        raise ApiError(409, "VERSION_CONFLICT", "Someone else changed this case. Reload it and try again.", [{"field": "expected_version", "issue": f"current version is {row.version}"}])  # fmt: skip
    return row


async def names_of(db, ids: set) -> dict:
    ids = {i for i in ids if i}
    return dict((await db.execute(select(User.id, User.full_name).where(User.id.in_(ids)))).all()) if ids else {}


async def member(db, user_id: uuid.UUID) -> User:
    row = (await db.execute(select(User).join(UserRole, UserRole.user_id == User.id).where(User.id == user_id, User.status == "active").limit(1))).scalar_one_or_none()  # fmt: skip
    if row is None:
        raise invalid("Choose an active member of this organisation.", field="assignee_id")
    return row


def note(incident: Incident, p: Principal, kind: str, title: str, **data: Any) -> IncidentEvidence:
    return IncidentEvidence(organization_id=incident.organization_id, incident_id=incident.id, evidence_type=kind, title=title[:200], added_by=p.user_id, description=data.pop("description", None), metadata_json=data)  # fmt: skip


def alert_evidence(org_id: Any, incident_id: Any, a: ThreatAlert, by: Any) -> IncidentEvidence:
    from app.modules.intelligence_hub.correlator import Signal

    label = Signal("threat_alert", a.id, a.source_engine, a.rule_code, 0, "", "", a.last_seen_at, False).label
    return IncidentEvidence(organization_id=org_id, incident_id=incident_id, evidence_type="threat_alert", title=f"{label}: {a.title}"[:200], added_by=by, metadata_json={"source_id": str(a.id), "label": label, "engine": a.source_engine, "rule_code": a.rule_code, "severity": a.severity, "risk_score": a.risk_score, "at": a.last_seen_at.isoformat(), "asset_id": str(a.asset_id) if a.asset_id else None})  # fmt: skip


@router.post("/incidents", status_code=201)
async def create(body: IncidentIn, p: Allow("incidents:write"), db: TenantDb, response: Response):
    await enforce(f"incidents:{p.rate_key}", 60, 60, response)
    asset = await db.get(Asset, body.asset_id) if body.asset_id else None
    if body.asset_id and asset is None:
        raise not_found("Asset")
    alerts = (await db.execute(select(ThreatAlert).where(ThreatAlert.id.in_(body.threat_alert_ids)).with_for_update())).scalars().all()  # fmt: skip
    if len(alerts) != len(set(body.threat_alert_ids)):
        raise ApiError(404, "ALERT_NOT_FOUND", "One of the alerts was not found.")
    if taken := next((a for a in alerts if a.incident_id), None):
        raise ApiError(409, "ALERT_ALREADY_LINKED", "An alert already belongs to another case.", [{"field": "threat_alert_ids", "issue": str(taken.incident_id)}])  # fmt: skip
    if asset is None and alerts and alerts[0].asset_id:
        asset = await db.get(Asset, alerts[0].asset_id)
    incident = await create_incident(db, p.org_id, title=body.title, summary=body.summary, severity=body.severity, asset=asset, entity=alerts[0].entity_ref if alerts else None, synthetic=bool(alerts) and all(a.is_synthetic for a in alerts), created_by=p.user_id, actor=p.actor)  # fmt: skip
    for a in alerts:
        a.incident_id, a.status = incident.id, "escalated"
        db.add(alert_evidence(p.org_id, incident.id, a, p.user_id))
    if body.event_id:
        db.add(note(incident, p, "link", "Raised from a live event", source_id=str(body.event_id)))
    await db.commit()
    await announce(p.org_id, incident.id, "created")
    return envelope(view(incident))


@router.get("/incidents")
async def listing(p: Allow("incidents:read"), db: TenantDb, status: str | None = None, priority: str | None = None, assigned_to: str | None = None, severity: str | None = None, search: Annotated[str | None, Query(max_length=100)] = None, cursor: str | None = None, limit: Limit = 25):  # fmt: skip
    stmt = select(Incident)
    if status == "active":
        stmt = stmt.where(Incident.status.not_in(["resolved", "closed"]))
    elif status:
        stmt = stmt.where(Incident.status.in_(status.split(",")))
    if priority:
        stmt = stmt.where(Incident.priority.in_(priority.split(",")))
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if assigned_to:
        try:
            who = p.user_id if assigned_to == "me" else uuid.UUID(assigned_to)
        except ValueError as exc:
            raise ApiError(400, "INVALID_FILTER", "assigned_to must be a member id or `me`.") from exc
        stmt = stmt.where(Incident.assigned_to == who)
    if search:
        stmt = stmt.where(Incident.title.icontains(search, autoescape=True) | Incident.incident_number.icontains(search, autoescape=True))  # fmt: skip
    rows, page = await paginate(db, stmt, Incident.created_at, Incident.id, cursor, limit)
    names = await names_of(db, {r.assigned_to for r in rows})
    return envelope(for_reader(p, [view(r, names) for r in rows]), page)


@router.get("/incidents/{incident_id}")
async def detail(incident_id: uuid.UUID, p: Allow("incidents:read"), db: TenantDb):
    incident = await load(db, incident_id)
    evidence = (await db.execute(select(IncidentEvidence).where(IncidentEvidence.incident_id == incident_id).order_by(IncidentEvidence.created_at).limit(500))).scalars().all()  # fmt: skip
    tasks = (await db.execute(select(RemediationTask).where(RemediationTask.incident_id == incident_id).order_by(RemediationTask.created_at))).scalars().all()  # fmt: skip
    names = await names_of(db, {incident.assigned_to, incident.created_by, *(e.added_by for e in evidence), *(t.assigned_to for t in tasks)})  # fmt: skip
    data = view(incident, names)
    items = [{"id": str(e.id), "evidence_type": e.evidence_type, "title": e.title, "description": e.description, "sha256_digest": e.sha256_digest, "has_file": e.storage_object_key is not None, "metadata": e.metadata_json, "added_by": names.get(e.added_by) or ("System" if e.added_by is None else None), "created_at": e.created_at} for e in evidence]  # fmt: skip
    data["evidence"] = [i for i in items if i["evidence_type"] not in ("status_change", "assignment", "escalation")]
    data["timeline"] = sorted([{"at": i["metadata"].get("at") or i["created_at"].isoformat(), "kind": i["evidence_type"], "title": i["title"], "engine": i["metadata"].get("engine"), "severity": i["metadata"].get("severity"), "by": i["added_by"], "description": i["description"]} for i in items], key=lambda x: datetime.fromisoformat(x["at"]))  # fmt: skip
    data["tasks"] = [task_view(t, names) for t in tasks]
    import json

    data["brief"] = json.loads(incident.ai_investigation_brief) if incident.ai_investigation_brief else None
    data["pivots"] = [{"label": f"Transfers of {incident.primary_entity} within 24 hours", "href": f"/fraudsense?account={incident.primary_entity}"}, {"label": f"Sign-ins of {incident.primary_entity}", "href": f"/bankshield?actor={incident.primary_entity}"}] if incident.primary_entity and incident.asset_id is None else []  # fmt: skip
    return envelope(for_reader(p, data))


@router.patch("/incidents/{incident_id}/assign")
async def assign(incident_id: uuid.UUID, body: AssignIn, p: Allow("incidents:write"), db: TenantDb):
    """Leads assign anyone. Analysts may claim an unassigned case for themselves."""
    incident = await load(db, incident_id, body.expected_version)
    if "incidents:assign" not in p.permissions and not (body.assignee_id == p.user_id and incident.assigned_to in (None, p.user_id)):  # fmt: skip
        raise forbidden("Only a security lead can assign cases to other people.")
    if incident.status == "closed":
        raise ApiError(400, "INVALID_STATE_TRANSITION", "A closed case cannot be assigned.")
    person = await member(db, body.assignee_id) if body.assignee_id else None
    before, incident.assigned_to = incident.assigned_to, body.assignee_id
    incident.version += 1
    db.add(note(incident, p, "assignment", f"Assigned to {person.full_name}" if person else "Assignment removed"))
    await audit(db, "incident.assigned", "incident", incident_id, **p.actor, details={"before": str(before) if before else None, "after": str(body.assignee_id) if body.assignee_id else None})  # fmt: skip
    await db.commit()
    if person and person.id != p.user_id:
        await notify_users(p.org_id, [person.id], [], severity=incident.severity, source_type="incident", source_id=incident_id, title=f"{incident.incident_number} was assigned to you", deep_link=f"/incidents/{incident_id}", forced=incident.priority == "P1")  # fmt: skip
    return envelope(view(incident, {person.id: person.full_name} if person else {}))


@router.patch("/incidents/{incident_id}/status")
async def status(incident_id: uuid.UUID, body: StatusIn, p: Allow("incidents:write"), db: TenantDb):
    incident = await load(db, incident_id, body.expected_version)
    if body.status not in NEXT[incident.status]:
        raise ApiError(400, "INVALID_STATE_TRANSITION", f"A case cannot go from {incident.status} to {body.status}.", [{"field": "status", "issue": "allowed next states", "allowed": sorted(NEXT[incident.status])}])  # fmt: skip
    if incident.status == "closed" and "incidents:close" not in p.permissions:
        raise forbidden("Only a security lead or owner can reopen a case.")
    before, incident.status = incident.status, body.status
    incident.version += 1
    now = utcnow()
    if before == "open":
        incident.acknowledged_at = now
        incident.assigned_to = incident.assigned_to or p.user_id
    if body.status == "contained":
        incident.contained_at = now
    if body.status == "resolved":
        incident.resolved_at = now
    if before == "closed":
        incident.closed_at = incident.resolved_at = None
    db.add(note(incident, p, "status_change", f"Status changed from {before} to {body.status}", description=body.note))
    await audit(db, "incident.status.changed", "incident", incident_id, **p.actor, details={"before": before, "after": body.status})  # fmt: skip
    await db.commit()
    await forget(p.org_id)
    return envelope(view(incident, await names_of(db, {incident.assigned_to})))


@router.patch("/incidents/{incident_id}/severity")
async def severity(incident_id: uuid.UUID, body: SeverityIn, p: Allow("incidents:write"), db: TenantDb):
    incident = await load(db, incident_id, body.expected_version)
    asset = await db.get(Asset, incident.asset_id) if incident.asset_id else None
    before = incident.priority
    incident.severity, incident.priority = body.severity, priority_of(body.severity, asset.criticality if asset else None)  # fmt: skip
    incident.version += 1
    db.add(note(incident, p, "status_change", f"Priority changed from {before} to {incident.priority}", description=body.reason))  # fmt: skip
    await audit(db, "incident.severity.changed", "incident", incident_id, **p.actor, details={"before": before, "after": incident.priority, "reason": body.reason})  # fmt: skip
    await db.commit()
    if incident.priority == "P1" and before != "P1":
        await announce(p.org_id, incident_id, "updated")
    return envelope(view(incident))


@router.post("/incidents/{incident_id}/evidence", status_code=201)
async def add_evidence(incident_id: uuid.UUID, request: Request, p: Allow("incidents:write"), db: TenantDb):
    incident = await load(db, incident_id)
    if incident.status == "closed":
        raise ApiError(400, "INVALID_STATE_TRANSITION", "Reopen the case before adding evidence.")
    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        form = await request.form(max_files=1, max_fields=4, max_part_size=MAX_EVIDENCE)
        upload = form.get("file")
        if upload is None or isinstance(upload, str):
            raise invalid("Attach a file.", field="file")
        data = await upload.read()
        name = PurePath(upload.filename or "evidence").name[:150]
        suffix = PurePath(name).suffix.lower()
        if not data or len(data) > MAX_EVIDENCE:
            raise ApiError(413 if data else 422, "INVALID_EVIDENCE_FILE", "Evidence files must be between 1 byte and 10 MB.")  # fmt: skip
        if suffix not in EXTENSIONS or not _content_matches(suffix, data):
            raise ApiError(422, "UNSUPPORTED_FILE", "Attach a json, txt, csv, png, pdf or log file whose content matches its type.")  # fmt: skip
        if suffix not in (".png", ".pdf") and find_violation(data.decode(errors="replace")):
            raise ApiError(422, "PII_PCI_DATA_PROHIBITED", "The file seems to contain a payment card number. Remove it and try again.")  # fmt: skip
        digest = hashlib.sha256(data).hexdigest()
        row = note(incident, p, "attachment", str(form.get("title") or name), description=str(form.get("description") or "")[:5000] or None, filename=name, size=len(data))  # fmt: skip
        row.id = uuid.uuid4()
        row.storage_object_key, row.sha256_digest = f"{p.org_id}/{incident_id}/{row.id}{suffix}", digest
        await storage.put("evidence", row.storage_object_key, data)
    else:
        try:
            body = EvidenceRef.model_validate(await request.json())
        except ValidationError as exc:
            raise ApiError(422, "VALIDATION_ERROR", "Some fields are not valid.", [{"field": ".".join(map(str, e["loc"])), "issue": e["msg"]} for e in exc.errors()]) from exc  # fmt: skip
        except ValueError as exc:
            raise ApiError(400, "BAD_REQUEST", "The request body is not valid JSON.") from exc
        row = await _reference(db, incident, body, p)
        row.id = uuid.uuid4()
        row.sha256_digest = hashlib.sha256(f"{row.evidence_type}|{row.title}|{row.description}|{sorted(row.metadata_json.items())}".encode()).hexdigest()  # fmt: skip
    db.add(row)
    incident.version += 1
    await db.flush()
    await audit(db, "incident.evidence.added", "incident", incident_id, **p.actor, details={"evidence_id": str(row.id), "type": row.evidence_type, "sha256": row.sha256_digest})  # fmt: skip
    return envelope({"id": str(row.id), "evidence_type": row.evidence_type, "title": row.title, "sha256_digest": row.sha256_digest, "version": incident.version})  # fmt: skip


def _content_matches(suffix: str, data: bytes) -> bool:
    if suffix == ".png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if suffix == ".pdf":
        return data.startswith(b"%PDF-")
    if b"\x00" in data:
        return False
    try:
        text = data.decode("utf-8")
        if suffix == ".json":
            import json

            json.loads(text)
    except (ValueError, RecursionError):
        return False
    return True


async def _reference(db, incident: Incident, body: EvidenceRef, p: Principal) -> IncidentEvidence:
    if body.evidence_type in ("note", "link"):
        if find_violation(f"{body.title} {body.description or ''}"):
            raise ApiError(422, "PII_PCI_DATA_PROHIBITED", "The note seems to contain a payment card number.")
        return note(incident, p, body.evidence_type, body.title, description=body.description)
    model = {"threat_alert": ThreatAlert, "vulnerability": Vulnerability, "exposure": ExposedAsset, "transaction": TransactionMetadata}[body.evidence_type]  # fmt: skip
    source = await db.get(model, body.source_id) if body.source_id else None
    if source is None:
        raise not_found("Evidence source")
    if body.evidence_type == "threat_alert":
        if source.incident_id and source.incident_id != incident.id:
            raise ApiError(409, "ALERT_ALREADY_LINKED", "This alert already belongs to another case.")
        source.incident_id, source.status = incident.id, "escalated"
        row = alert_evidence(incident.organization_id, incident.id, source, p.user_id)
        row.description = body.description
        return row
    prefix, engine, at = {"vulnerability": ("AG" if getattr(source, "source_engine", "") == "api_guardian" else "SBA", getattr(source, "source_engine", ""), getattr(source, "last_detected_at", None)), "exposure": ("LW", "leakwatch", getattr(source, "detected_at", None)), "transaction": ("FS", "fraudsense", getattr(source, "occurred_at", None))}[body.evidence_type]  # fmt: skip
    score = float(getattr(source, "priority_score", None) or getattr(source, "exposure_score", None) or getattr(source, "risk_score", None) or 0)  # fmt: skip
    from app.ml.rules_hybrid import severity_for

    return note(incident, p, body.evidence_type, f"{prefix}-{str(source.id)[:8]}: {body.title}", description=body.description, source_id=str(source.id), label=f"{prefix}-{str(source.id)[:8]}", engine=engine, rule_code=body.evidence_type, severity=getattr(source, "severity", None) or severity_for(score), risk_score=score, at=at.isoformat())  # fmt: skip


@router.get("/incidents/{incident_id}/evidence/{evidence_id}/download")
async def download(incident_id: uuid.UUID, evidence_id: uuid.UUID, p: Allow("incidents:read"), db: TenantDb):
    row = await db.get(IncidentEvidence, evidence_id)
    if row is None or row.incident_id != incident_id or not row.storage_object_key:
        raise not_found("Evidence file")
    await audit(db, "incident.evidence.downloaded", "incident", incident_id, **p.actor, details={"evidence_id": str(evidence_id)})  # fmt: skip
    return envelope({"download_url": await storage.signed_url("evidence", row.storage_object_key, row.metadata_json.get("filename", "evidence")), "expires_in_seconds": storage.DOWNLOAD_TTL, "sha256": row.sha256_digest})  # fmt: skip


FEEDBACK = {"true_positive_contained": ("true_positive", "confirmed_fraud_by_analyst"), "false_positive": ("false_positive", "false_positive"), "benign_activity": ("benign_positive", "legitimate_exception")}  # fmt: skip


@router.post("/incidents/{incident_id}/close")
async def close(incident_id: uuid.UUID, body: CloseIn, p: Allow("incidents:close"), db: TenantDb):
    incident = await load(db, incident_id, body.expected_version)
    if body.closing_disposition not in ("true_positive_contained", "false_positive", "benign_activity", "duplicate"):
        raise ApiError(422, "MISSING_DISPOSITION", "Choose how this case ended.", [{"field": "closing_disposition", "issue": "required"}])  # fmt: skip
    if len(body.resolution_summary.strip()) < 20:
        raise ApiError(422, "MISSING_DISPOSITION", "Write a resolution summary of at least 20 characters.", [{"field": "resolution_summary", "issue": "too short"}])  # fmt: skip
    if "closed" not in NEXT[incident.status]:
        raise ApiError(400, "INVALID_STATE_TRANSITION", f"A case cannot go from {incident.status} to closed.", [{"field": "status", "issue": "allowed next states", "allowed": sorted(NEXT[incident.status])}])  # fmt: skip
    if incident.status in ("triaging", "investigating") and body.closing_disposition == "true_positive_contained":
        raise ApiError(400, "INVALID_STATE_TRANSITION", "Contain and resolve a real incident before closing it.", [{"field": "status", "issue": "allowed next states", "allowed": sorted(NEXT[incident.status])}])  # fmt: skip
    pending = (await db.execute(select(func.count()).select_from(RemediationTask).where(RemediationTask.incident_id == incident_id, RemediationTask.priority == "critical", RemediationTask.status.not_in(["done", "cancelled"])))).scalar_one()  # fmt: skip
    if pending and len((body.override_reason or "").strip()) < 10:
        raise ApiError(409, "CRITICAL_TASKS_OPEN", f"{pending} critical tasks are still open. Finish them, or write why you are closing anyway.", [{"field": "override_reason", "issue": "required"}])  # fmt: skip
    now, before = utcnow(), incident.status
    incident.status, incident.closed_at, incident.closing_disposition, incident.resolution_summary = "closed", now, body.closing_disposition, body.resolution_summary.strip()  # fmt: skip
    incident.resolved_at = incident.resolved_at or now
    incident.version += 1
    alerts = (await db.execute(select(ThreatAlert).where(ThreatAlert.incident_id == incident_id))).scalars().all()
    if labels := FEEDBACK.get(body.closing_disposition):
        subjects = [uuid.UUID(e) for a in alerts for e in a.evidence_event_ids if len(str(e)) == 36]
        await db.execute(update(ModelPrediction).where(ModelPrediction.subject_id.in_(subjects), ModelPrediction.analyst_feedback.is_(None)).values(analyst_feedback=labels[1], feedback_at=now))  # fmt: skip
        for a in alerts:
            a.status = labels[0]
    if body.suppress_rule_hours and body.closing_disposition == "false_positive":
        from datetime import timedelta

        for rule_code, entity in {(a.rule_code, a.entity_ref) for a in alerts}:
            db.add(SuppressionRule(organization_id=p.org_id, rule_code=rule_code, entity_ref=entity, reason=f"False positive in {incident.incident_number}", created_by=p.user_id, expires_at=now + timedelta(hours=body.suppress_rule_hours)))  # fmt: skip
    db.add(note(incident, p, "status_change", f"Closed as {body.closing_disposition.replace('_', ' ')}", description=incident.resolution_summary))  # fmt: skip
    await audit(db, "incident.closed", "incident", incident_id, **p.actor, details={"before": before, "disposition": body.closing_disposition, "override_reason": body.override_reason if pending else None})  # fmt: skip
    await db.commit()
    await forget(p.org_id)
    if incident.priority == "P1":
        from app.modules.notifications.service import notify_roles

        await notify_roles(p.org_id, ["org_owner"], severity="high", source_type="incident", source_id=incident_id, title=f"{incident.incident_number} was closed", deep_link=f"/incidents/{incident_id}")  # fmt: skip
    return envelope(view(incident))


# --- remediation tasks ----------------------------------------------------------------------------------------------
def task_view(t: RemediationTask, names: dict) -> dict[str, Any]:
    return {
        "id": str(t.id), "title": t.title, "instructions": t.instructions, "priority": t.priority, "status": t.status, "assigned_to": str(t.assigned_to) if t.assigned_to else None,
        "assignee_name": names.get(t.assigned_to), "asset_id": str(t.asset_id) if t.asset_id else None, "incident_id": str(t.incident_id) if t.incident_id else None,
        "vulnerability_id": str(t.vulnerability_id) if t.vulnerability_id else None, "due_at": t.due_at, "completed_at": t.completed_at, "created_at": t.created_at,
        "overdue": bool(t.due_at and t.due_at < utcnow() and t.status not in ("done", "cancelled")),
    }  # fmt: skip


@router.get("/remediation-tasks")
async def tasks(p: Allow("incidents:read"), db: TenantDb, status: str | None = None, priority: str | None = None, assigned_to: str | None = None, incident_id: uuid.UUID | None = None, cursor: str | None = None, limit: Limit = 50):  # fmt: skip
    t = RemediationTask
    stmt = select(t)
    if status == "active":
        stmt = stmt.where(t.status.in_(["todo", "in_progress", "blocked"]))
    elif status:
        stmt = stmt.where(t.status == status)
    if priority:
        stmt = stmt.where(t.priority == priority)
    if assigned_to == "me":
        stmt = stmt.where(t.assigned_to == p.user_id)
    if incident_id:
        stmt = stmt.where(t.incident_id == incident_id)
    rows, page = await paginate(db, stmt, t.created_at, t.id, cursor, limit)
    names = await names_of(db, {r.assigned_to for r in rows})
    return envelope([task_view(r, names) for r in rows], page)


@router.post("/remediation-tasks", status_code=201)
async def add_task(body: TaskIn, p: Allow("incidents:write"), db: TenantDb):
    for model, value, label in ((Incident, body.incident_id, "Incident"), (Vulnerability, body.vulnerability_id, "Finding"), (Asset, body.asset_id, "Asset")):  # fmt: skip
        if value and await db.get(model, value) is None:  # row-level security makes another tenant's id look missing
            raise not_found(label)
    person = await member(db, body.assigned_to) if body.assigned_to else None
    task = RemediationTask(id=uuid.uuid4(), organization_id=p.org_id, status="todo", **body.model_dump())
    db.add(task)
    await db.flush()
    await audit(db, "remediation.task.created", "remediation_task", task.id, **p.actor, details={"title": body.title, "incident_id": str(body.incident_id) if body.incident_id else None})  # fmt: skip
    await db.commit()
    if person and person.id != p.user_id:
        await notify_users(p.org_id, [person.id], [], severity=body.priority, source_type="remediation_task", source_id=task.id, title=f"New task: {body.title}", deep_link="/incidents?tab=tasks")  # fmt: skip
    return envelope(task_view(task, {person.id: person.full_name} if person else {}))


@router.patch("/remediation-tasks/{task_id}")
async def patch_task(task_id: uuid.UUID, body: TaskPatch, p: Allow("incidents:write"), db: TenantDb):
    task = await db.get(RemediationTask, task_id)
    if task is None:
        raise not_found("Task")
    changes = body.model_dump(exclude_unset=True)
    if changes.get("assigned_to"):
        await member(db, changes["assigned_to"])
    before = {k: str(getattr(task, k)) for k in changes}
    for key, value in changes.items():
        if value is not None or key in ("assigned_to", "due_at"):
            setattr(task, key, value)
    if "status" in changes:
        task.completed_at = utcnow() if task.status == "done" else None
        if task.status == "done" and task.vulnerability_id:
            vuln = await db.get(Vulnerability, task.vulnerability_id)
            if vuln and vuln.status == "open":
                vuln.status = "in_progress"  # only the next scan can prove that it is fixed
    await audit(db, "remediation.task.updated", "remediation_task", task_id, **p.actor, details={"before": before, "after": {k: str(v) for k, v in changes.items()}})  # fmt: skip
    return envelope(task_view(task, await names_of(db, {task.assigned_to})))
