import secrets
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import select

from app.core.audit import audit
from app.core.config import get_settings
from app.core.context import envelope
from app.core.deps import Allow, TenantDb, check_fresh_mfa
from app.core.exceptions import error_body, not_found
from app.core.rate_limit import limit_ip
from app.core.security import sha256_hex
from app.db.models import CanaryTrap
from app.modules.auth.schemas import Strict
from app.modules.deception import service

router = APIRouter(prefix="/api/v1", tags=["deception"])


class TrapIn(Strict):
    trap_type: Literal["api_key", "url"]
    label: str = Field(min_length=3, max_length=120)
    placed_at: str = Field(min_length=3, max_length=255)


def view(t: CanaryTrap) -> dict[str, Any]:
    return {"id": str(t.id), "trap_type": t.trap_type, "label": t.label, "placed_at": t.placed_at, "hint": t.hint, "trigger_count": t.trigger_count, "last_triggered_at": t.last_triggered_at, "last_source_ip": str(t.last_source_ip) if t.last_source_ip else None, "active": t.active, "created_at": t.created_at}  # fmt: skip


@router.get("/deception/canaries")
async def listing(_: Allow("deception:read"), db: TenantDb):
    return envelope([view(t) for t in (await db.execute(select(CanaryTrap).where(CanaryTrap.active).order_by(CanaryTrap.created_at.desc()))).scalars()])


@router.post("/deception/canaries", status_code=201)
async def create(body: TrapIn, p: Allow("deception:manage"), db: TenantDb):
    """The value is shown once. A decoy key looks exactly like a real one."""
    check_fresh_mfa(p)
    if body.trap_type == "api_key":
        prefix = secrets.token_hex(4)
        value, hint = f"cs_live_{prefix}_{secrets.token_urlsafe(32)}", f"cs_live_{prefix}"
        token = value
    else:
        token = secrets.token_urlsafe(24)
        value, hint = f"{get_settings().frontend_origin.rstrip('/')}/api/v1/backup/{token}/customers.csv", f".../{token[:6]}"
    row = CanaryTrap(id=uuid.uuid4(), organization_id=p.org_id, trap_type=body.trap_type, label=body.label, placed_at=body.placed_at, trap_token_hash=sha256_hex(token), hint=hint, created_by=p.user_id, active=True, trigger_count=0)  # fmt: skip
    db.add(row)
    await db.flush()
    await audit(db, "deception.trap.created", "canary_trap", row.id, **p.actor, details={"type": body.trap_type, "label": body.label})
    return envelope({**view(row), "value": value, "note": "Shown once. Put it where only an intruder would find it."})


@router.delete("/deception/canaries/{trap_id}")
async def remove(trap_id: uuid.UUID, p: Allow("deception:manage"), db: TenantDb):
    check_fresh_mfa(p)
    row = await db.get(CanaryTrap, trap_id)
    if row is None or not row.active:
        raise not_found("Decoy")
    row.active = False
    await audit(db, "deception.trap.removed", "canary_trap", trap_id, **p.actor, details={"label": row.label})
    return envelope({"removed": True})


@router.api_route("/backup/{token}/{name:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE"], include_in_schema=False, dependencies=[Depends(limit_ip("backup", 60, 60))])  # fmt: skip
async def decoy(token: str, name: str, request: Request):
    """Always the same dull refusal, whether or not the address is a decoy."""
    if 20 <= len(token) <= 64 and (trap := await service.find(sha256_hex(token))):
        await service.trip(trap, f"{request.method} {name}")
    return JSONResponse(error_body("FORBIDDEN", "You do not have access to this file.", []), 403)
