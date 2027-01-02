"""Organisation profile, members, roles, ingestion keys, suppression rules and the audit log."""

import ipaddress
import json
import secrets
import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal
from zoneinfo import available_timezones

from fastapi import APIRouter, Query, Response
from fastapi.responses import StreamingResponse
from pydantic import AwareDatetime, EmailStr, Field, field_validator
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import audit, audit_now, verify_chain
from app.core.config import get_settings
from app.core.context import client_ip, envelope, utcnow
from app.core.deps import Allow, CurrentUser, Principal, TenantDb, check_fresh_mfa, invalidate_policy, ip_allowed
from app.core.exceptions import ApiError, forbidden, invalid, not_found
from app.core.rate_limit import enforce
from app.core.rbac import API_KEY_SCOPES
from app.core.request_signing import new_signing_secret
from app.core.security import KeyUnavailable, decrypt_secret, encrypt_secret, sha256_hex
from app.core.tenant_keys import seal
from app.db.models import (
    Asset,
    AuditLog,
    Domain,
    Integration,
    Organization,
    Permission,
    Role,
    RolePermission,
    SecurityEvent,
    User,
    UserRole,
    UserToken,
)  # fmt: skip
from app.db.session import db_session, set_context
from app.modules.auth.schemas import Strict
from app.modules.auth.service import issue_email_token, sign_out_everywhere
from app.modules.fraudsense.sync import PaymentPolicy
from app.modules.notifications.email import send_account_email
from app.workers.dispatch import enqueue

router = APIRouter(prefix="/api/v1", tags=["organizations"])


class OrgIn(Strict):
    name: str = Field(min_length=2, max_length=150)
    slug: str = Field(pattern=r"^[a-z0-9](?:[a-z0-9-]{1,46})[a-z0-9]$")
    industry_type: Literal["bank", "nbfc", "fintech", "saas", "enterprise"]
    default_timezone: str = "Asia/Kolkata"
    seed_sandbox: bool = False

    @field_validator("default_timezone")
    @classmethod
    def known_zone(cls, value: str) -> str:
        if value not in available_timezones():
            raise ValueError("Unknown timezone")
        return value


class EscalationPolicy(Strict):
    p1_minutes: int = Field(default=15, ge=5, le=60)
    p2_minutes: int = Field(default=60, ge=15, le=480)


class OrgSettingsIn(Strict):
    mfa_required_all: bool | None = None
    session_timeout_minutes: int | None = Field(default=None, ge=15, le=480)
    admin_ip_allowlist: list[str] | None = Field(default=None, max_length=50)
    show_synthetic: bool | None = None
    mask_identifiers_for_auditor: bool | None = None
    llm_brief_enabled: bool | None = None
    escalation: EscalationPolicy | None = None
    payment_policy: PaymentPolicy | None = None

    @field_validator("admin_ip_allowlist")
    @classmethod
    def cidrs(cls, value: list[str] | None) -> list[str] | None:
        return [str(ipaddress.ip_network(v, strict=False)) for v in value] if value is not None else None


class OrgPatch(Strict):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    default_timezone: str | None = None
    event_retention_days: int | None = Field(default=None, ge=90, le=2555)
    audit_retention_days: int | None = Field(default=None, ge=180, le=2555)
    settings: OrgSettingsIn | None = None


class InviteIn(Strict):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=150)
    role_names: list[str] = Field(min_length=1, max_length=5)


class MemberPatch(Strict):
    role_names: list[str] | None = Field(default=None, min_length=1, max_length=5)
    status: Literal["active", "suspended"] | None = None


class RoleIn(Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{2,40}$")
    display_name: str = Field(min_length=2, max_length=100)
    description: str = Field(default="", max_length=500)
    permissions: list[str] = Field(min_length=1, max_length=60)


KEY_DAYS, KEY_MAX_DAYS = 90, 365


class KeyLimits(Strict):
    allowed_cidrs: list[str] | None = Field(default=None, max_length=50)
    expires_at: AwareDatetime | None = None
    cert_fingerprint_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    require_signature: bool | None = None

    @field_validator("allowed_cidrs")
    @classmethod
    def networks(cls, value: list[str] | None) -> list[str] | None:
        nets = [ipaddress.ip_network(v, strict=False) for v in value or []]
        if any(n.prefixlen == 0 for n in nets):
            raise ValueError("This range covers every address. Leave the list empty instead")
        return sorted({str(n) for n in nets}) if value is not None else None

    @field_validator("expires_at")
    @classmethod
    def within_a_year(cls, value: datetime | None) -> datetime | None:
        if value and not utcnow() < value <= utcnow() + timedelta(days=KEY_MAX_DAYS, hours=1):
            raise ValueError(f"Choose a time within the next {KEY_MAX_DAYS} days")
        return value


class KeyPatch(KeyLimits):
    label: str | None = Field(default=None, min_length=2, max_length=120)


class KeyIn(KeyLimits):
    label: str = Field(min_length=2, max_length=120)
    scopes: list[str] = Field(min_length=1)

    @field_validator("scopes")
    @classmethod
    def known(cls, value: list[str]) -> list[str]:
        if unknown := set(value) - API_KEY_SCOPES:
            raise ValueError(f"Unknown scopes: {', '.join(sorted(unknown))}")
        return sorted(set(value))


def own_org(org_id: uuid.UUID, principal: Principal) -> None:
    """The path id is never trusted: it must equal the organisation in the verified token."""
    if org_id != principal.org_id:
        raise not_found("Organisation")


def org_view(o: Organization) -> dict[str, Any]:
    return {
        "id": str(o.id), "name": o.name, "slug": o.slug, "industry_type": o.industry_type, "plan_tier": o.plan_tier,
        "status": o.status, "default_timezone": o.default_timezone, "event_retention_days": o.event_retention_days,
        "audit_retention_days": o.audit_retention_days, "settings": o.settings_json, "created_at": o.created_at,
    }  # fmt: skip


@router.post("/organizations", status_code=201)
async def create_org(body: OrgIn, user: CurrentUser, response: Response):
    await enforce(f"org_create:{user.user_id}", 10, 60, response)
    org_id = uuid.uuid4()
    try:
        async with db_session(org_id=org_id, user_id=user.user_id) as db:
            organisation = Organization(
                id=org_id, name=body.name, slug=body.slug, industry_type=body.industry_type, default_timezone=body.default_timezone,
                settings_json={"mfa_required_all": False, "session_timeout_minutes": 60, "show_synthetic": True, "escalation": {"p1_minutes": 15, "p2_minutes": 60}},
            )  # fmt: skip
            db.add(organisation)
            await db.flush()
            owner = (await db.execute(select(Role).where(Role.name == "org_owner", Role.organization_id.is_(None)))).scalar_one()  # fmt: skip
            db.add(UserRole(organization_id=org_id, user_id=user.user_id, role_id=owner.id, granted_by=user.user_id))
            await db.execute(update(User).where(User.id == user.user_id, User.primary_organization_id.is_(None)).values(primary_organization_id=org_id))  # fmt: skip
            await audit(db, "org.created", "organization", org_id, org_id=org_id, actor_id=user.user_id, details={"slug": body.slug})  # fmt: skip
    except IntegrityError as exc:
        suffix = secrets.token_hex(2)
        raise ApiError(409, "SLUG_EXISTS", "That address is taken.", [{"field": "slug", "issue": "taken", "suggestions": [f"{body.slug[:43]}-{suffix}", f"{body.slug[:44]}-in"]}]) from exc  # fmt: skip
    data = org_view(organisation)
    if body.seed_sandbox:
        await enqueue("seed_sandbox", org_id=str(org_id), user_id=str(user.user_id))
        data["sandbox_seed_job_id"] = f"seed-{org_id}"
    return envelope(data)


@router.get("/organizations/{org_id}")
async def get_org(org_id: uuid.UUID, p: Allow("org:read"), db: TenantDb):
    own_org(org_id, p)
    return envelope(org_view(await db.get(Organization, org_id)))


@router.patch("/organizations/{org_id}")
async def patch_org(org_id: uuid.UUID, body: OrgPatch, p: Allow("org:update"), db: TenantDb):
    own_org(org_id, p)
    organisation = await db.get(Organization, org_id)
    before = org_view(organisation)
    changes = body.model_dump(exclude_unset=True, exclude={"settings"})
    if "default_timezone" in changes and changes["default_timezone"] not in available_timezones():
        raise invalid("Unknown timezone.", field="default_timezone")
    for key, value in changes.items():
        if value is not None:
            setattr(organisation, key, value)
    if body.settings:
        new = body.settings.model_dump(exclude_unset=True, exclude_none=True)
        guards = {"admin_ip_allowlist": [], "mfa_required_all": False, "payment_policy": PaymentPolicy().model_dump()}
        if any(k in new and new[k] != (before["settings"] or {}).get(k, unset) for k, unset in guards.items()):
            check_fresh_mfa(p)
        if new.get("admin_ip_allowlist") and not ip_allowed(client_ip.get(), new["admin_ip_allowlist"]):
            raise invalid(f"Add your current address ({client_ip.get()}) to the list, or you will lock yourself out.", "SELF_LOCKOUT", "admin_ip_allowlist")  # fmt: skip
        organisation.settings_json = {**(organisation.settings_json or {}), **new}
    after = org_view(organisation)
    diff = {k: {"before": before[k], "after": after[k]} for k in after if before[k] != after[k]}
    await audit(db, "org.settings.updated", "organization", org_id, **p.actor, details=diff)
    await db.commit()
    await invalidate_policy(org_id=org_id)
    return envelope(after)


@router.get("/organizations/{org_id}/onboarding")
async def onboarding(org_id: uuid.UUID, p: Allow("org:read"), db: TenantDb):
    own_org(org_id, p)
    from app.core.redis import get_redis

    async def count(stmt: Any) -> int:
        return (await db.execute(stmt)).scalar_one()

    organisation = await db.get(Organization, org_id)
    state = {
        "profile": True,
        "domain_registered": await count(select(func.count()).select_from(Domain)) > 0,
        "domain_verified": await count(select(func.count()).select_from(Domain).where(Domain.verification_status == "verified", Domain.is_synthetic.is_(False))) > 0,
        "team_invited": await count(select(func.count(func.distinct(UserRole.user_id))).where(UserRole.organization_id == org_id)) > 1 or await count(select(func.count()).select_from(UserToken).where(UserToken.organization_id == org_id, UserToken.purpose == "invite")) > 0,
        "ingestion_key": await count(select(func.count()).select_from(Integration).where(Integration.kind == "ingestion_key")) > 0,
        "sandbox_seeded": await count(select(func.count()).select_from(Asset).where(Asset.is_synthetic)) > 0,
        "events_received": (await db.execute(select(SecurityEvent.id).where(SecurityEvent.is_synthetic.is_(False)).limit(1))).first() is not None,
    }  # fmt: skip
    return envelope({"steps": state, "completed": bool(organisation.settings_json.get("onboarding_completed")), "seed_status": await get_redis().get(f"seed_status:{org_id}")})  # fmt: skip


class OnboardingPatch(Strict):
    completed: bool | None = None
    seed_sandbox: bool | None = None


@router.patch("/organizations/{org_id}/onboarding")
async def patch_onboarding(org_id: uuid.UUID, body: OnboardingPatch, p: Allow("org:update"), db: TenantDb):
    own_org(org_id, p)
    organisation = await db.get(Organization, org_id)
    if body.completed is not None:
        organisation.settings_json = {**organisation.settings_json, "onboarding_completed": body.completed}
    if body.seed_sandbox:
        await audit(db, "org.sandbox.seed_requested", "organization", org_id, **p.actor)
        await db.commit()
        await enqueue("seed_sandbox", org_id=str(org_id), user_id=str(p.user_id))
    return envelope({"completed": bool(organisation.settings_json.get("onboarding_completed"))})


# --- members --------------------------------------------------------------------------------------------------------
async def _roles_by_name(db: AsyncSession, names: list[str], p: Principal) -> list[Role]:
    if {"org_owner"} & set(names) and "org_owner" not in p.roles or "platform_super_admin" in names:
        await audit_now("security.privilege_escalation_blocked", "role", ",".join(names), **p.actor)
        raise forbidden("You cannot grant that role.", "PRIVILEGE_ESCALATION_BLOCKED")
    roles = (await db.execute(select(Role).where(Role.name.in_(names)))).scalars().all()
    if len({r.name for r in roles}) != len(set(names)):
        raise invalid("One of the roles does not exist.", field="role_names")
    return list(roles)


async def _owner_ids(db: AsyncSession) -> set[uuid.UUID]:
    rows = await db.execute(
        select(UserRole.user_id).join(Role, Role.id == UserRole.role_id).join(User, User.id == UserRole.user_id)
        .where(Role.name == "org_owner", User.status == "active").with_for_update(of=UserRole)
    )  # fmt: skip
    return set(rows.scalars())


@router.get("/organizations/{org_id}/members")
async def members(org_id: uuid.UUID, p: Allow("members:read"), db: TenantDb):
    own_org(org_id, p)
    rows = await db.execute(select(User, Role.name).join(UserRole, UserRole.user_id == User.id).join(Role, Role.id == UserRole.role_id).where(UserRole.organization_id == org_id).order_by(User.full_name))  # fmt: skip
    found: dict[uuid.UUID, dict[str, Any]] = {}
    for user, role in rows:
        entry = found.setdefault(user.id, {"user_id": str(user.id), "email": user.email, "full_name": user.full_name, "status": user.status, "mfa_enabled": user.mfa_enabled, "last_login_at": user.last_login_at, "roles": []})  # fmt: skip
        entry["roles"].append(role)
    pending = (await db.execute(select(UserToken).where(UserToken.organization_id == org_id, UserToken.purpose == "invite", UserToken.used_at.is_(None), UserToken.expires_at > utcnow()))).scalars()  # fmt: skip
    invites = [{"membership_id": str(t.id), "email": t.payload_json["email"], "full_name": t.payload_json["full_name"], "roles": t.payload_json["roles"], "expires_at": t.expires_at} for t in pending]  # fmt: skip
    return envelope({"members": list(found.values()), "pending_invites": invites})


@router.post("/organizations/{org_id}/members", status_code=201)
async def invite(org_id: uuid.UUID, body: InviteIn, p: Allow("members:write"), db: TenantDb, response: Response):
    own_org(org_id, p)
    await enforce(f"invite:{org_id}", 30, 60, response)
    await _roles_by_name(db, body.role_names, p)
    email = body.email.lower()
    await set_context(db, lookup_email=email)
    user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if user is not None:
        member = await db.execute(select(UserRole.id).where(UserRole.user_id == user.id, UserRole.organization_id == org_id))  # fmt: skip
        if member.first():
            raise ApiError(409, "ALREADY_MEMBER", "This person is already in your organisation.")
    else:
        user = User(id=uuid.uuid4(), email=email, full_name=body.full_name, password_hash="!invited", status="invited")  # noqa: S106
        db.add(user)
        await db.flush()
    await db.execute(update(UserToken).where(UserToken.user_id == user.id, UserToken.organization_id == org_id, UserToken.used_at.is_(None)).values(used_at=utcnow()))  # fmt: skip
    raw = await issue_email_token(db, user.id, "invite", timedelta(hours=72), org_id, {"email": email, "full_name": body.full_name, "roles": body.role_names, "invited_by": str(p.user_id)})  # fmt: skip
    organisation = await db.get(Organization, org_id)
    await audit(db, "org.member.invited", "user", user.id, **p.actor, details={"roles": body.role_names})
    await db.commit()
    await send_account_email(email, f"Join {organisation.name} on CYBERSHIELD AI", "You have been invited to a security workspace. The link works for 72 hours.", f"{get_settings().frontend_origin}/accept-invite?token={raw}")  # fmt: skip
    return envelope({"membership_id": str(user.id), "email": email, "roles": body.role_names, "invite_status": "sent", "expires_at": utcnow() + timedelta(hours=72)})  # fmt: skip


@router.patch("/organizations/{org_id}/members/{user_id}")
async def patch_member(org_id: uuid.UUID, user_id: uuid.UUID, body: MemberPatch, p: Allow("members:write"), db: TenantDb):  # fmt: skip
    own_org(org_id, p)
    current = (await db.execute(select(Role.name).join(UserRole, UserRole.role_id == Role.id).where(UserRole.user_id == user_id, UserRole.organization_id == org_id))).scalars().all()  # fmt: skip
    if not current:
        raise not_found("Member")
    if user_id == p.user_id:
        raise forbidden("You cannot change your own role or status.", "PRIVILEGE_ESCALATION_BLOCKED")
    if "org_owner" in current and "org_owner" not in p.roles:
        raise forbidden("Only an owner can change another owner.", "PRIVILEGE_ESCALATION_BLOCKED")
    losing_owner = "org_owner" in current and (body.status == "suspended" or body.role_names and "org_owner" not in body.role_names)  # fmt: skip
    if losing_owner and not await _owner_ids(db) - {user_id}:
        raise ApiError(409, "LAST_OWNER_PROTECTED", "An organisation needs at least one owner.")
    if body.role_names:
        roles = await _roles_by_name(db, body.role_names, p)
        await db.execute(delete(UserRole).where(UserRole.user_id == user_id, UserRole.organization_id == org_id))
        for role in roles:
            db.add(UserRole(organization_id=org_id, user_id=user_id, role_id=role.id, granted_by=p.user_id))
        await audit(db, "org.member.role_changed", "user", user_id, **p.actor, details={"before": list(current), "after": body.role_names})  # fmt: skip
    if body.status:
        user = await db.get(User, user_id)
        if user.primary_organization_id != org_id:
            raise ApiError(409, "NOT_HOME_ORGANISATION", "This account belongs to another organisation. Remove it from yours instead.")  # fmt: skip
        user.status = body.status
        await db.flush()
        if body.status == "suspended":
            await sign_out_everywhere(db, user_id, "suspended")
        await audit(db, f"org.member.{'suspended' if body.status == 'suspended' else 'reactivated'}", "user", user_id, **p.actor)  # fmt: skip
    await db.commit()
    await invalidate_policy(user_id=user_id)
    return envelope({"user_id": str(user_id), "roles": body.role_names or list(current), "status": body.status})


@router.delete("/organizations/{org_id}/members/{user_id}")
async def remove_member(org_id: uuid.UUID, user_id: uuid.UUID, p: Allow("members:write"), db: TenantDb):
    own_org(org_id, p)
    names = (await db.execute(select(Role.name).join(UserRole, UserRole.role_id == Role.id).where(UserRole.user_id == user_id, UserRole.organization_id == org_id))).scalars().all()  # fmt: skip
    if not names:
        pending = await db.execute(update(UserToken).where((UserToken.id == user_id) | (UserToken.user_id == user_id), UserToken.organization_id == org_id, UserToken.purpose == "invite", UserToken.used_at.is_(None)).values(used_at=utcnow()).returning(UserToken.id))  # fmt: skip
        if pending.first() is None:
            raise not_found("Member")
        await audit(db, "org.member.invite_cancelled", "user", user_id, **p.actor)
        return envelope({"removed": True})
    if "org_owner" in names:
        if "org_owner" not in p.roles:
            raise forbidden("Only an owner can remove another owner.", "PRIVILEGE_ESCALATION_BLOCKED")
        if not await _owner_ids(db) - {user_id}:
            raise ApiError(409, "LAST_OWNER_PROTECTED", "An organisation needs at least one owner.")
    await sign_out_everywhere(db, user_id, "membership_revoked")
    await db.execute(update(User).where(User.id == user_id, User.primary_organization_id == org_id).values(primary_organization_id=None))  # fmt: skip
    await db.execute(delete(UserRole).where(UserRole.user_id == user_id, UserRole.organization_id == org_id))
    await audit(db, "org.member.revoked", "user", user_id, **p.actor, details={"roles": list(names)})
    await db.commit()
    await invalidate_policy(user_id=user_id)
    return envelope({"removed": True})


@router.get("/organizations/{org_id}/roles")
async def roles(org_id: uuid.UUID, p: Allow("org:read"), db: TenantDb):
    own_org(org_id, p)
    rows = await db.execute(select(Role, func.array_agg(Permission.code)).join(RolePermission, RolePermission.role_id == Role.id).join(Permission, Permission.id == RolePermission.permission_id).where(Role.name != "platform_super_admin").group_by(Role.id).order_by(Role.organization_id.nulls_first(), Role.created_at, Role.name))  # fmt: skip
    catalogue = (await db.execute(select(Permission).where(Permission.code != "platform:admin").order_by(Permission.code))).scalars()  # fmt: skip
    return envelope({
        "roles": [{"id": str(r.id), "name": r.name, "display_name": r.display_name, "description": r.description, "is_system_role": r.is_system_role, "permissions": sorted(codes)} for r, codes in rows],
        "permissions": [{"code": c.code, "module": c.module, "description": c.description} for c in catalogue],
    })  # fmt: skip


@router.post("/organizations/{org_id}/roles", status_code=201)
async def create_role(org_id: uuid.UUID, body: RoleIn, p: Allow("members:write"), db: TenantDb):
    own_org(org_id, p)
    wanted = set(body.permissions)
    if not wanted <= p.permissions:
        raise forbidden("You cannot grant permissions you do not hold.", "PRIVILEGE_ESCALATION_BLOCKED")
    if (await db.execute(select(Role.id).where(Role.name == body.name))).first():
        raise ApiError(409, "ROLE_EXISTS", "A role with this name already exists.")
    role = Role(id=uuid.uuid4(), organization_id=org_id, name=body.name, display_name=body.display_name, description=body.description)  # fmt: skip
    db.add(role)
    await db.flush()
    for permission_id in (await db.execute(select(Permission.id).where(Permission.code.in_(wanted)))).scalars():
        db.add(RolePermission(role_id=role.id, permission_id=permission_id))
    await audit(db, "org.role.created", "role", role.id, **p.actor, details={"name": body.name, "permissions": sorted(wanted)})  # fmt: skip
    return envelope({"id": str(role.id), "name": role.name})


# --- the customer's own encryption key ------------------------------------------------------------------------------
class EncryptionKeyIn(Strict):
    key_arn: str | None = Field(default=None, max_length=2048, pattern=r"^arn:aws(-[a-z]+)*:kms:[a-z0-9-]+:\d{12}:key/[0-9a-f-]{36}$")


@router.get("/organizations/{org_id}/encryption-key")
async def encryption_key(org_id: uuid.UUID, p: Allow("org:update"), db: TenantDb):
    own_org(org_id, p)
    organisation = await db.get(Organization, org_id)
    return envelope({"key_arn": organisation.encryption_key_arn, "available": get_settings().kms_provider == "aws"})


@router.put("/organizations/{org_id}/encryption-key")
async def set_encryption_key(org_id: uuid.UUID, body: EncryptionKeyIn, p: Allow("org:update"), db: TenantDb):
    """Checks the key, then moves every secret of this organisation to it. All or nothing."""
    from app.db.rotate_keys import move_organisation

    own_org(org_id, p)
    check_fresh_mfa(p)
    if "org_owner" not in p.roles:
        raise forbidden("Only the owner can change the encryption key.")
    if get_settings().kms_provider != "aws":
        raise ApiError(409, "KMS_NOT_AVAILABLE", "Your own key needs the AWS installation of this platform.")
    probe = f"key-check:{org_id}"
    try:
        if decrypt_secret(encrypt_secret("ok", probe, body.key_arn), probe) != "ok":
            raise KeyUnavailable
    except KeyUnavailable as exc:
        raise invalid("We may not use this key. Allow our role kms:GenerateDataKey and kms:Decrypt in its key policy.", "KEY_REFUSED", "key_arn") from exc  # fmt: skip
    organisation = await db.get(Organization, org_id, with_for_update=True)
    before, organisation.encryption_key_arn = organisation.encryption_key_arn, body.key_arn
    moved = await move_organisation(db, org_id, body.key_arn)
    await audit(db, "org.encryption_key.changed", "organization", org_id, **p.actor, details={"before": before, "after": body.key_arn, "moved": moved})  # fmt: skip
    return envelope({"key_arn": body.key_arn, "moved": moved})


# --- ingestion keys -------------------------------------------------------------------------------------------------
def key_view(k: Integration) -> dict[str, Any]:
    expired = k.status == "active" and k.expires_at is not None and k.expires_at <= utcnow()
    return {
        "id": str(k.id), "label": k.display_name, "key_prefix": k.key_prefix, "scopes": k.config_json.get("scopes", []),
        "status": "expired" if expired else k.status, "created_at": k.created_at, "expires_at": k.expires_at, "allowed_cidrs": k.allowed_cidrs,
        "cert_fingerprint_sha256": k.cert_fingerprint_sha256, "has_signing_secret": bool(k.encrypted_credentials), "require_signature": k.require_signature,
    }  # fmt: skip


async def own_key(db: AsyncSession, key_id: uuid.UUID, active: bool = True) -> Integration:
    key = (await db.execute(select(Integration).where(Integration.id == key_id, Integration.kind == "ingestion_key").with_for_update())).scalar_one_or_none()  # fmt: skip
    if key is None:
        raise not_found("Key")
    if active and key.status != "active":
        raise ApiError(409, "KEY_REVOKED", "This key was revoked. Make a new one.")
    return key


@router.get("/organizations/{org_id}/ingestion-keys")
async def list_keys(org_id: uuid.UUID, p: Allow("org:update"), db: TenantDb):
    own_org(org_id, p)
    rows = (await db.execute(select(Integration).where(Integration.kind == "ingestion_key").order_by(Integration.created_at.desc()))).scalars()  # fmt: skip
    return envelope([key_view(k) for k in rows])


@router.post("/organizations/{org_id}/ingestion-keys", status_code=201)
async def create_key(org_id: uuid.UUID, body: KeyIn, p: Allow("org:update"), db: TenantDb):
    own_org(org_id, p)
    check_fresh_mfa(p)
    prefix = secrets.token_hex(4)
    raw = f"cs_live_{prefix}_{secrets.token_urlsafe(32)}"
    key = Integration(id=uuid.uuid4(), organization_id=org_id, kind="ingestion_key", provider_name="cybershield", display_name=body.label, config_json={"scopes": body.scopes}, key_prefix=f"cs_live_{prefix}", key_hash=sha256_hex(raw), status="active")  # fmt: skip
    key.allowed_cidrs, key.expires_at = body.allowed_cidrs or [], body.expires_at or utcnow() + timedelta(days=KEY_DAYS)
    key.cert_fingerprint_sha256, key.require_signature = body.cert_fingerprint_sha256, bool(body.require_signature)
    signing = new_signing_secret() if body.require_signature else None
    if signing:
        key.encrypted_credentials = await seal(db, org_id, signing, f"integrations:{key.id}")
    db.add(key)
    await db.flush()
    await audit(db, "org.ingestion_key.created", "ingestion_key", key.id, **p.actor, details={"label": body.label, "scopes": body.scopes, "allowed_cidrs": key.allowed_cidrs, "expires_at": key.expires_at, "require_signature": key.require_signature})  # fmt: skip
    return envelope({**key_view(key), "api_key": raw, "signing_secret": signing, "note": "Shown once. Store it now."})


@router.patch("/organizations/{org_id}/ingestion-keys/{key_id}")
async def patch_key(org_id: uuid.UUID, key_id: uuid.UUID, body: KeyPatch, p: Allow("org:update"), db: TenantDb):
    own_org(org_id, p)
    check_fresh_mfa(p)
    key = await own_key(db, key_id)
    sent = body.model_fields_set
    if body.require_signature and not key.encrypted_credentials:
        raise ApiError(409, "NO_SIGNING_SECRET", "Create a signing secret for this key first.")
    if "expires_at" in sent and body.expires_at is None:
        raise invalid("Every key needs an end date.", field="expires_at")
    before = key_view(key)
    if body.label:
        key.display_name = body.label
    if body.allowed_cidrs is not None:
        key.allowed_cidrs = body.allowed_cidrs
    if body.expires_at:
        key.expires_at = body.expires_at
    if "cert_fingerprint_sha256" in sent:
        key.cert_fingerprint_sha256 = body.cert_fingerprint_sha256
    if body.require_signature is not None:
        key.require_signature = body.require_signature
    after = key_view(key)
    await audit(db, "org.ingestion_key.updated", "ingestion_key", key_id, **p.actor, details={k: {"before": before[k], "after": after[k]} for k in after if before[k] != after[k]})  # fmt: skip
    await db.commit()
    await invalidate_policy(key_hash=key.key_hash)
    return envelope(after)


@router.post("/organizations/{org_id}/ingestion-keys/{key_id}/signing-secret")
async def new_key_signing_secret(org_id: uuid.UUID, key_id: uuid.UUID, p: Allow("org:update"), db: TenantDb):
    """Make or replace the signing secret. The old one stops working at once."""
    own_org(org_id, p)
    check_fresh_mfa(p)
    key = await own_key(db, key_id)
    signing = new_signing_secret()
    key.encrypted_credentials = await seal(db, org_id, signing, f"integrations:{key.id}")
    await audit(db, "org.ingestion_key.signing_secret_created", "ingestion_key", key_id, **p.actor)
    await db.commit()
    await invalidate_policy(key_hash=key.key_hash)
    return envelope({"signing_secret": signing, "note": "Shown once. Store it now."})


@router.delete("/organizations/{org_id}/ingestion-keys/{key_id}")
async def revoke_key(org_id: uuid.UUID, key_id: uuid.UUID, p: Allow("org:update"), db: TenantDb):
    own_org(org_id, p)
    check_fresh_mfa(p)
    key = await own_key(db, key_id, active=False)
    key.status = "revoked"
    await audit(db, "org.ingestion_key.revoked", "ingestion_key", key_id, **p.actor)
    await db.commit()
    await invalidate_policy(key_hash=key.key_hash)
    return envelope({"revoked": True})


# --- audit log ------------------------------------------------------------------------------------------------------
def _audit_view(row: AuditLog, names: dict[uuid.UUID, str]) -> dict[str, Any]:
    return {
        "id": row.id, "action": row.action, "actor_type": row.actor_type, "actor_user_id": str(row.actor_user_id) if row.actor_user_id else None,
        "actor_name": names.get(row.actor_user_id), "resource_type": row.resource_type, "resource_id": row.resource_id,
        "ip_address": str(row.ip_address) if row.ip_address else None, "details": row.details_json, "entry_hash": row.entry_hash,
        "occurred_at": row.occurred_at,
    }  # fmt: skip


@router.get("/audit-logs")
async def audit_logs(p: Allow("audit:read"), db: TenantDb, action: Annotated[str | None, Query(max_length=96)] = None, before_id: int | None = None, limit: Annotated[int, Query(ge=1, le=100)] = 50):  # fmt: skip
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action.startswith(action, autoescape=True))
    if before_id:
        stmt = stmt.where(AuditLog.id < before_id)
    rows = (await db.execute(stmt.order_by(AuditLog.id.desc()).limit(limit + 1))).scalars().all()
    names = dict((await db.execute(select(User.id, User.full_name))).tuples().all())
    page = rows[:limit]
    return envelope([_audit_view(r, names) for r in page], {"cursor": str(page[-1].id) if len(rows) > limit else None, "has_more": len(rows) > limit, "limit": limit})  # fmt: skip


@router.get("/audit-logs/verify")
async def audit_verify(p: Allow("audit:read"), db: TenantDb):
    return envelope(await verify_chain(db, p.org_id))


@router.get("/audit-logs/export")
async def audit_export(p: Allow("audit:read")):
    check_fresh_mfa(p)
    await audit_now("audit_log.exported", "audit_log", None, **p.actor)

    async def stream():
        last = 0
        async with db_session(org_id=p.org_id) as db:
            while rows := (await db.execute(select(AuditLog).where(AuditLog.id > last).order_by(AuditLog.id).limit(1000))).scalars().all():  # fmt: skip
                for row in rows:
                    yield json.dumps({**_audit_view(row, {}), "prev_hash": row.prev_hash}, default=str) + "\n"
                    last = row.id
                    db.expunge(row)

    return StreamingResponse(stream(), media_type="application/x-ndjson", headers={"Content-Disposition": 'attachment; filename="audit-log.ndjson"'})  # fmt: skip


