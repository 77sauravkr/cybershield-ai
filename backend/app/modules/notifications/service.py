"""Who gets told, on which channel, and when."""

import uuid
from datetime import datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import select

from app.core.context import utcnow
from app.core.redis import get_redis
from app.db.models import Notification, NotificationPreference, Organization, Role, ThreatAlert, User, UserRole
from app.db.session import db_session

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
PRIORITY = {"critical": "urgent", "high": "high", "medium": "normal", "low": "low", "info": "low"}
DEFAULTS = {
    "in_app": {"min_severity": "medium", "digest_mode": "immediate", "enabled": True},
    "websocket": {"min_severity": "high", "digest_mode": "immediate", "enabled": True},
    "email": {"min_severity": "high", "digest_mode": "immediate", "enabled": True},
}
ENGINE_ROLES = {"fraudsense": ["fraud_analyst", "security_lead", "org_owner"]}
DEFAULT_ROLES = ["security_analyst", "security_lead", "org_owner"]


def in_quiet_hours(quiet: dict[str, Any] | None, zone: str, now: datetime | None = None) -> bool:
    if not quiet or not quiet.get("start") or not quiet.get("end"):
        return False
    local = (now or utcnow()).astimezone(ZoneInfo(zone)).time()
    start, end = time.fromisoformat(quiet["start"]), time.fromisoformat(quiet["end"])
    return start <= local < end if start <= end else local >= start or local < end


async def recipients(db: Any, org_id: uuid.UUID, roles: list[str]) -> list[User]:
    stmt = select(User).join(UserRole, UserRole.user_id == User.id).join(Role, Role.id == UserRole.role_id)
    return list((await db.execute(stmt.where(UserRole.organization_id == org_id, Role.name.in_(roles), User.status == "active").distinct())).scalars())  # fmt: skip


async def notify_users(org_id: uuid.UUID, user_ids: list[uuid.UUID] | None, roles: list[str], *, severity: str, source_type: str, source_id: uuid.UUID, title: str, deep_link: str, body: str = "", dedup_key: str | None = None, forced: bool = False) -> int:  # fmt: skip
    """`forced` marks an escalation: preferences and quiet hours cannot silence it."""
    from app.modules.intelligence_hub.alerts import publish_live
    from app.workers.dispatch import enqueue

    queued, pushed = [], 0
    async with db_session(org_id=org_id) as db:
        organisation = await db.get(Organization, org_id)
        people = await recipients(db, org_id, roles) if user_ids is None else list((await db.execute(select(User).where(User.id.in_(user_ids), User.status == "active"))).scalars())  # fmt: skip
        saved = (await db.execute(select(NotificationPreference).where(NotificationPreference.user_id.in_([p.id for p in people])))).scalars()  # fmt: skip
        prefs = {(p.user_id, p.channel): p for p in saved}
        for person in people:
            in_app_id = None
            for channel, default in DEFAULTS.items():
                pref = prefs.get((person.id, channel))
                minimum = pref.min_severity if pref else default["min_severity"]
                enabled = pref.enabled if pref else default["enabled"]
                mode = pref.digest_mode if pref else default["digest_mode"]
                if not forced and (not enabled or RANK[severity] < RANK[str(minimum)]):
                    continue
                if dedup_key:
                    window = 900 if RANK[severity] >= 3 else 3600
                    if not await get_redis().set(f"notif_dedup:{org_id}:{person.id}:{dedup_key}:{channel}", "1", nx=True, ex=window):  # fmt: skip
                        continue
                if channel == "websocket":
                    await publish_live(org_id, "notification", {"user_id": str(person.id), "title": title, "severity": severity, "deep_link": deep_link, "notification_id": str(in_app_id) if in_app_id else None})  # fmt: skip
                    pushed += 1
                    continue
                quiet = channel == "email" and in_quiet_hours(pref.quiet_hours_json if pref else None, organisation.default_timezone)  # fmt: skip
                digest = channel == "email" and not forced and severity != "critical" and (mode != "immediate" or quiet)
                note = Notification(
                    id=uuid.uuid4(), organization_id=org_id, user_id=person.id, source_type=source_type, source_id=source_id,
                    channel=channel, priority=PRIORITY[severity], title=title[:255], body_preview=body[:500], deep_link=deep_link[:255],
                    delivery_status="delivered" if channel == "in_app" else "digest" if digest else "queued",
                    sent_at=utcnow() if channel == "in_app" else None,
                )  # fmt: skip
                db.add(note)
                if channel == "in_app":
                    in_app_id = note.id
                elif not digest:
                    queued.append(note.id)
    for note_id in queued:
        await enqueue("deliver_notification", org_id=str(org_id), notification_id=str(note_id))
    return len(queued) + pushed


async def notify_roles(org_id: uuid.UUID, roles: list[str], **kwargs: Any) -> int:
    return await notify_users(org_id, None, roles, **kwargs)


async def notify_alert(org_id: uuid.UUID, alert: ThreatAlert) -> None:
    from app.workers.dispatch import enqueue

    if alert.is_synthetic and await get_redis().exists(f"seeding:{org_id}"):
        return  # filling a demo workspace should not mail anyone
    await notify_roles(
        org_id, ENGINE_ROLES.get(alert.source_engine, DEFAULT_ROLES), severity=alert.severity, source_type="threat_alert",
        source_id=alert.id, title=alert.title, deep_link=f"/{ENGINE_PATHS.get(alert.source_engine, 'live')}?alert={alert.id}",
        dedup_key=alert.dedup_key,
    )  # fmt: skip
    if alert.severity == "critical":
        await enqueue("deliver_webhooks", org_id=str(org_id), event_type="threat_alert", object_id=str(alert.id))


ENGINE_PATHS = {
    "bankshield": "bankshield", "leakwatch": "leakwatch", "api_guardian": "api-guardian", "fraudsense": "fraudsense",
    "securebank_auditor": "auditor", "intelligence_hub": "intelligence",
}  # fmt: skip


def backoff(attempt: int) -> timedelta:
    """30s, 2m, 10m, 30m with a little jitter."""
    import random

    base = [30, 120, 600, 1800][min(attempt, 3)]
    return timedelta(seconds=base * random.uniform(1.0, 1.2))
