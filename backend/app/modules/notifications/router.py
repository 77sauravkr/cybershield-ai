import asyncio
import contextlib
import json
import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect
from pydantic import Field, model_validator
from sqlalchemy import func, select, update

from app.core.audit import audit
from app.core.context import envelope, utcnow
from app.core.deps import CurrentUser, TenantDb, check_mfa
from app.core.exceptions import forbidden, not_found
from app.core.live_hub import live_hub
from app.core.pagination import paginate
from app.core.privacy_filter import mask_emails
from app.core.redis import get_redis
from app.core.security import sha256_hex
from app.db.models import Notification, NotificationPreference
from app.modules.auth.schemas import Strict
from app.modules.notifications.service import DEFAULTS

router = APIRouter(prefix="/api/v1/notifications", tags=["notifications"])
ws_router = APIRouter()


def _member(user) -> None:
    if user.org_id is None:
        raise forbidden("Create or join an organisation first.", "ORG_REQUIRED")
    check_mfa(user)


def view(n: Notification) -> dict:
    return {"id": str(n.id), "source_type": n.source_type, "source_id": str(n.source_id), "priority": n.priority, "title": n.title, "body_preview": n.body_preview, "deep_link": n.deep_link, "read_at": n.read_at, "created_at": n.created_at}  # fmt: skip


@router.get("")
async def inbox(user: CurrentUser, db: TenantDb, unread: bool = False, cursor: str | None = None, limit: Annotated[int, Query(ge=1, le=100)] = 25):  # fmt: skip
    _member(user)
    mine = select(Notification).where(Notification.user_id == user.user_id, Notification.channel == "in_app")
    if unread:
        mine = mine.where(Notification.read_at.is_(None))
    rows, page = await paginate(db, mine, Notification.created_at, Notification.id, cursor, limit)
    count = (await db.execute(select(func.count()).select_from(Notification).where(Notification.user_id == user.user_id, Notification.channel == "in_app", Notification.read_at.is_(None)))).scalar_one()  # fmt: skip
    failed = (await db.execute(select(func.count()).select_from(Notification).where(Notification.user_id == user.user_id, Notification.delivery_status.in_(["failed_permanent", "failed_dlq"])))).scalar_one()  # fmt: skip
    return envelope({"items": [view(n) for n in rows], "unread_count": count, "failed_email_count": failed}, page)


@router.patch("/{notification_id}/read")
async def mark_read(notification_id: uuid.UUID, user: CurrentUser, db: TenantDb):
    _member(user)
    done = await db.execute(update(Notification).where(Notification.id == notification_id, Notification.user_id == user.user_id).values(read_at=func.coalesce(Notification.read_at, utcnow())))  # fmt: skip
    if not done.rowcount:
        raise not_found("Notification")
    return envelope({"read": True})


@router.post("/read-all")
async def read_all(user: CurrentUser, db: TenantDb):
    _member(user)
    done = await db.execute(update(Notification).where(Notification.user_id == user.user_id, Notification.read_at.is_(None)).values(read_at=utcnow()))  # fmt: skip
    return envelope({"updated": done.rowcount})


class Quiet(Strict):
    start: str = Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    end: str = Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")


class PreferenceIn(Strict):
    channel: Literal["in_app", "websocket", "email"]
    min_severity: Literal["critical", "high", "medium", "low"]
    digest_mode: Literal["immediate", "daily"] = "immediate"
    enabled: bool = True
    quiet_hours: Quiet | None = None


class PreferencesIn(Strict):
    preferences: list[PreferenceIn] = Field(min_length=1, max_length=3)

    @model_validator(mode="after")
    def keep_one(self) -> "PreferencesIn":
        if len(self.preferences) == 3 and not any(p.enabled for p in self.preferences):
            raise ValueError("Keep at least one channel on, so critical escalations can reach you")
        return self


async def _prefs(db, user_id) -> list[dict]:
    saved = {p.channel: p for p in (await db.execute(select(NotificationPreference).where(NotificationPreference.user_id == user_id))).scalars()}  # fmt: skip
    out = []
    for channel, default in DEFAULTS.items():
        p = saved.get(channel)
        out.append({"channel": channel, "min_severity": p.min_severity, "digest_mode": p.digest_mode, "enabled": p.enabled, "quiet_hours": p.quiet_hours_json} if p else {"channel": channel, **default, "quiet_hours": None})  # fmt: skip
    return out


@router.get("/preferences")
async def get_preferences(user: CurrentUser, db: TenantDb):
    _member(user)
    return envelope(await _prefs(db, user.user_id))


@router.put("/preferences")
async def put_preferences(body: PreferencesIn, user: CurrentUser, db: TenantDb):
    _member(user)
    saved = {p.channel: p for p in (await db.execute(select(NotificationPreference).where(NotificationPreference.user_id == user.user_id))).scalars()}  # fmt: skip
    for item in body.preferences:
        row = saved.get(item.channel)
        if row is None:
            row = NotificationPreference(organization_id=user.org_id, user_id=user.user_id, channel=item.channel)
            db.add(row)
        row.min_severity, row.digest_mode, row.enabled = item.min_severity, item.digest_mode, item.enabled
        row.quiet_hours_json = item.quiet_hours.model_dump() if item.quiet_hours else None
    await db.flush()
    await audit(db, "notifications.preferences.updated", "user", user.user_id, **user.actor)
    return envelope(await _prefs(db, user.user_id))


# --- live stream ----------------------------------------------------------------------------------------------------
NEEDS = {"bankshield": "bankshield:read", "leakwatch": "leakwatch:read", "api_guardian": "api_guardian:read", "fraudsense": "fraudsense:read", "securebank_auditor": "auditor:read", "intelligence_hub": "intelligence:read"}  # fmt: skip


def visible(message: dict, user_id: str, permissions: set[str]) -> bool:
    kind, payload = message["type"], message["payload"]
    if kind == "notification":
        return payload.get("user_id") == user_id
    engine = payload.get("source_engine") or payload.get("engine")
    return engine is None or NEEDS.get(engine, "platform:admin") in permissions


@ws_router.websocket("/ws/v1/live-events")
async def live_events(socket: WebSocket, ticket: str = ""):
    """The tenant comes only from the single-use ticket. Anything else the client sends is ignored."""
    raw = await get_redis().getdel(f"ws_ticket:{sha256_hex(ticket)}") if ticket else None
    if not raw:
        await socket.close(code=4401)
        return
    claims = json.loads(raw)
    permissions = set(claims["permissions"])
    masked = claims.get("masked", False)
    await socket.accept()
    async def reader() -> None:
        with contextlib.suppress(WebSocketDisconnect, RuntimeError):
            while True:
                await socket.receive_text()

    async def writer(queue: asyncio.Queue[str]) -> None:
        from app.core.deps import _user_policy

        checked, idle = asyncio.get_running_loop().time(), 0
        while True:
            try:
                message = await asyncio.wait_for(queue.get(), 1.0)
            except TimeoutError:
                message = None
            now = asyncio.get_running_loop().time()
            if now - checked > 5:  # suspended users and ended sessions lose the stream within seconds
                checked, idle = now, idle + 1
                policy = await _user_policy(claims["user_id"], claims["org_id"])
                if not policy["active"] or not policy["roles"] or await get_redis().exists(f"revoked_family:{claims['family']}"):  # fmt: skip
                    await socket.close(code=4403)
                    return
                permissions.clear()
                permissions.update(policy["permissions"])
                if idle % 4 == 0:
                    await socket.send_json({"type": "ping", "payload": {}})
            if message:
                body = json.loads(message)
                if visible(body, claims["user_id"], permissions):
                    await socket.send_json(mask_emails(body) if masked else body)

    async with live_hub().listen(f"org:{claims['org_id']}:live_stream") as queue:
        tasks = []
        try:
            await socket.send_json({"type": "ready", "payload": {"server_time": utcnow().isoformat()}})
            tasks = [asyncio.create_task(reader()), asyncio.create_task(writer(queue))]
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except WebSocketDisconnect:
            pass
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        with contextlib.suppress(RuntimeError, WebSocketDisconnect):
            await socket.close()
