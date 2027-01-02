"""Email and webhook delivery with retries, a dead-letter state, digests and escalation sweeps."""

import json
import logging
import smtplib
import uuid
from datetime import timedelta
from typing import Any

import httpcore
import httpx
from sqlalchemy import select

from app.core.config import get_settings
from app.core.context import utcnow
from app.core.redis import get_redis
from app.core.security import KeyUnavailable, decrypt_secret, hmac_signature
from app.core.ssrf_guard import GuardedClient, SsrfBlocked
from app.db.models import Incident, IncidentEvidence, Integration, Notification, Organization, ThreatAlert, User
from app.db.session import db_session
from app.modules.notifications.email import send_email
from app.modules.notifications.service import backoff, notify_roles

log = logging.getLogger("cybershield.delivery")
MAX_RETRIES = 4
CLOSED = ("resolved", "closed")


async def deliver_notification(org_id: str, notification_id: str) -> None:
    from app.workers.dispatch import enqueue

    retry_in = None
    failed_permanently = False
    async with db_session(org_id=org_id) as db:
        note = (await db.execute(select(Notification).where(Notification.id == uuid.UUID(notification_id)).with_for_update())).scalar_one_or_none()  # fmt: skip
        if note is None or note.delivery_status not in ("queued", "retrying"):
            return
        user = await db.get(User, note.user_id)
        if user is None or user.status != "active":
            note.delivery_status = "skipped"
            return
        try:
            await send_email(user.email, f"[{note.priority.upper()}] {note.title}", "Sign in to see the details. For your security, this email does not include them.", get_settings().frontend_origin + note.deep_link)  # fmt: skip
            note.delivery_status, note.sent_at, note.error_code = "sent", utcnow(), None
        except smtplib.SMTPRecipientsRefused:
            note.delivery_status, note.error_code, failed_permanently = "failed_permanent", "recipient_refused", True
        except (OSError, smtplib.SMTPException) as exc:
            note.error_code = type(exc).__name__
            if note.retry_count >= MAX_RETRIES:
                note.delivery_status, failed_permanently = "failed_dlq", True
            else:
                delay = backoff(note.retry_count)
                note.retry_count += 1
                note.delivery_status, note.next_attempt_at = "retrying", utcnow() + delay
                retry_in = delay.total_seconds()
        source_id = note.id
    if retry_in is not None:
        await enqueue("deliver_notification", countdown=retry_in, org_id=org_id, notification_id=notification_id)
    if failed_permanently:
        async with db_session(org_id=org_id) as db:
            from app.modules.notifications.service import recipients

            for admin in await recipients(db, uuid.UUID(org_id), ["org_admin", "org_owner"]):
                db.add(Notification(organization_id=uuid.UUID(org_id), user_id=admin.id, source_type="delivery_failure", source_id=source_id, channel="in_app", priority="high", title="An email alert could not be delivered", body_preview="Check the mail settings and the recipient address.", deep_link="/notifications", delivery_status="delivered", sent_at=utcnow()))  # fmt: skip


def webhook_body(provider: str, item: dict[str, Any]) -> dict[str, Any]:
    text = f"[{item['severity'].upper()}] {item['title']}"
    if provider == "slack":
        return {"text": f"{text}\n{item['link']}"}
    if provider == "teams":
        return {"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": text, "title": text, "text": item["link"]}  # fmt: skip
    if provider == "splunk_hec":
        return {"sourcetype": "cybershield:alert", "source": "cybershield-ai", "event": item}
    if provider == "pagerduty":
        return {"event_action": "trigger", "dedup_key": item["id"], "payload": {"summary": text, "severity": "critical", "source": "cybershield-ai", "custom_details": item}}  # fmt: skip
    return {"type": item["type"], "data": item}


async def post_webhook(integration: Integration, body: dict[str, Any]) -> int:
    credentials = json.loads(decrypt_secret(integration.encrypted_credentials, f"integrations:{integration.id}")) if integration.encrypted_credentials else {}  # fmt: skip
    url = credentials.get("webhook_url") or integration.config_json.get("webhook_url", "")
    if integration.provider_name == "pagerduty":
        body = {**body, "routing_key": credentials.get("routing_key", "")}
        url = url or "https://events.pagerduty.com/v2/enqueue"
    raw = json.dumps(body, default=str).encode()
    headers = {"Content-Type": "application/json"}
    if integration.provider_name == "splunk_hec" and credentials.get("hec_token"):
        headers["Authorization"] = f"Splunk {credentials['hec_token']}"
    if credentials.get("signing_secret"):
        stamp = str(int(utcnow().timestamp()))
        headers |= {"X-CyberShield-Timestamp": stamp, "X-CyberShield-Signature": hmac_signature(credentials["signing_secret"], stamp.encode() + b"." + raw)}  # fmt: skip
    async with GuardedClient(timeout=5) as client:
        reply = await client.post(url, content=raw, headers=headers)
    return reply.status_code


async def deliver_webhooks(org_id: str, event_type: str, object_id: str, integration_id: str | None = None, attempt: int = 0) -> None:  # fmt: skip
    from app.workers.dispatch import enqueue

    model = ThreatAlert if event_type == "threat_alert" else Incident
    async with db_session(org_id=org_id) as db:
        item = await db.get(model, uuid.UUID(object_id))
        stmt = select(Integration).where(Integration.kind.in_(["chatops", "siem", "webhook", "pager"]), Integration.status.in_(["active", "degraded"]))  # fmt: skip
        if integration_id:
            stmt = stmt.where(Integration.id == uuid.UUID(integration_id))
        sinks = (await db.execute(stmt)).scalars().all()
        if item is None:
            return
        path = f"/incidents/{item.id}" if event_type == "incident" else "/live"
        view = {"type": event_type, "id": str(item.id), "title": item.title, "severity": item.severity, "status": item.status, "link": get_settings().frontend_origin + path}  # fmt: skip
        for sink in sinks:
            error = None
            try:
                status = await post_webhook(sink, webhook_body(sink.provider_name, view))
                if status >= 300:
                    error = f"HTTP {status}"
            except SsrfBlocked as exc:
                sink.status, sink.last_error = "failed", str(exc)
                continue
            except (KeyUnavailable, httpx.HTTPError, httpcore.NetworkError, httpcore.TimeoutException, OSError) as exc:
                error = type(exc).__name__
            sink.last_health_check_at = utcnow()
            if error is None:
                sink.status, sink.last_error = "active", None
            elif attempt >= MAX_RETRIES:
                sink.status, sink.last_error = "degraded", f"Gave up after {attempt + 1} tries: {error}"
                await get_redis().lpush(f"webhook_dlq:{org_id}", json.dumps({**view, "integration_id": str(sink.id), "error": error}))  # type: ignore[misc]  # fmt: skip
                await get_redis().ltrim(f"webhook_dlq:{org_id}", 0, 999)  # type: ignore[misc]
            else:
                sink.last_error = error
                await enqueue("deliver_webhooks", countdown=backoff(attempt).total_seconds(), org_id=org_id, event_type=event_type, object_id=object_id, integration_id=str(sink.id), attempt=attempt + 1)  # fmt: skip


async def escalate(org_id: uuid.UUID) -> int:
    """Every minute: unacknowledged P1/P2 incidents past their SLA go to the lead and the owner, once."""
    due = []
    async with db_session(org_id=org_id) as db:
        organisation = await db.get(Organization, org_id)
        policy = {"p1_minutes": 15, "p2_minutes": 60, **((organisation.settings_json or {}).get("escalation") or {})}
        rows = (await db.execute(select(Incident).where(Incident.priority.in_(["P1", "P2"]), Incident.acknowledged_at.is_(None), Incident.escalated_at.is_(None), Incident.status == "open", Incident.is_synthetic.is_(False)).with_for_update(skip_locked=True))).scalars()  # fmt: skip
        for incident in rows:
            minutes = policy["p1_minutes" if incident.priority == "P1" else "p2_minutes"]
            if incident.created_at + timedelta(minutes=minutes) <= utcnow():
                incident.escalated_at = utcnow()
                db.add(IncidentEvidence(organization_id=org_id, incident_id=incident.id, evidence_type="escalation", title=f"Escalated: not acknowledged within {minutes} minutes", metadata_json={"priority": incident.priority}))  # fmt: skip
                due.append((incident.id, incident.incident_number, incident.title, incident.priority, minutes))
    for incident_id, number, title, priority, minutes in due:
        await notify_roles(org_id, ["security_lead", "org_owner"] if priority == "P1" else ["security_lead"], severity="critical" if priority == "P1" else "high", source_type="incident_escalation", source_id=incident_id, title=f"{number} has waited {minutes} minutes: {title}", deep_link=f"/incidents/{incident_id}", forced=True)  # fmt: skip
    return len(due)


async def send_digests(org_id: uuid.UUID) -> int:
    """Daily roll-up of email items that were held back by digest mode or quiet hours."""
    sent = 0
    async with db_session(org_id=org_id) as db:
        rows = (await db.execute(select(Notification).where(Notification.delivery_status == "digest").with_for_update(skip_locked=True))).scalars().all()  # fmt: skip
        by_user: dict[uuid.UUID, list[Notification]] = {}
        for row in rows:
            by_user.setdefault(row.user_id, []).append(row)
        for user_id, notes in by_user.items():
            user = await db.get(User, user_id)
            if user is None or user.status != "active":
                continue
            try:
                await send_email(user.email, f"{len(notes)} security updates", "\n".join(f"• [{n.priority}] {n.title}" for n in notes[:30]), get_settings().frontend_origin + "/notifications")  # fmt: skip
            except (OSError, smtplib.SMTPException):
                log.warning("digest_failed")
                continue
            for note in notes:
                note.delivery_status, note.sent_at = "sent", utcnow()
            sent += 1
    return sent
