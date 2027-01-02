"""Accounts, sessions and two-step verification."""

import json
import secrets
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import security as sec
from app.core.audit import audit, audit_now
from app.core.config import get_settings
from app.core.context import client_ip, utcnow
from app.core.deps import invalidate_policy
from app.core.exceptions import ApiError, invalid, not_found
from app.core.rbac import PRIVILEGED_ROLES
from app.core.redis import get_redis
from app.db.models import Organization, Role, User, UserRole, UserSession, UserToken, WebauthnCredential
from app.db.session import db_session, set_context
from app.modules.notifications.email import send_account_email

LOCK_AFTER = 5
INVALID_LOGIN = ApiError(401, "INVALID_CREDENTIALS", "Invalid credentials.")


def _mask(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain}"


async def issue_email_token(db: AsyncSession, user_id: uuid.UUID, purpose: str, ttl: timedelta, org_id: uuid.UUID | None = None, payload: dict[str, Any] | None = None) -> str:  # fmt: skip
    raw = {"verify_email": "vfy_", "reset_password": "rst_", "invite": "inv_"}[purpose] + secrets.token_urlsafe(32)
    if purpose != "invite":  # a newer link replaces older ones
        await db.execute(update(UserToken).where(UserToken.user_id == user_id, UserToken.purpose == purpose, UserToken.used_at.is_(None)).values(used_at=utcnow()))  # fmt: skip
    db.add(UserToken(user_id=user_id, organization_id=org_id, purpose=purpose, token_hash=sec.sha256_hex(raw), expires_at=utcnow() + ttl, payload_json=payload or {}))  # fmt: skip
    await db.flush()
    return raw


async def _consume_token(db: AsyncSession, raw: str, purpose: str) -> UserToken:
    digest = sec.sha256_hex(raw)
    await set_context(db, lookup_hash=digest)
    token = (await db.execute(select(UserToken).where(UserToken.token_hash == digest, UserToken.purpose == purpose).with_for_update())).scalar_one_or_none()  # fmt: skip
    if token is None or token.used_at or token.expires_at < utcnow():
        raise ApiError(400, "TOKEN_INVALID_OR_EXPIRED", "This link is no longer valid. Ask for a new one.")
    await set_context(db, user_id=token.user_id)
    token.used_at = utcnow()
    return token


async def register(email: str, full_name: str, password: str) -> dict[str, Any]:
    if problem := sec.password_problem(password, email):
        raise invalid(problem, "WEAK_PASSWORD", "password")
    async with db_session(lookup_email=email) as db:
        if (await db.execute(select(User.id).where(User.email == email))).scalar_one_or_none():
            raise ApiError(409, "EMAIL_EXISTS", "An account with this email already exists. Sign in or reset the password.")
        user = User(id=uuid.uuid4(), email=email, full_name=full_name, password_hash=sec.hash_password(password))
        user.is_platform_admin = bool(get_settings().platform_admin_email) and email == get_settings().platform_admin_email.lower()  # fmt: skip
        db.add(user)
        await db.flush()
        await set_context(db, user_id=user.id)
        raw = await issue_email_token(db, user.id, "verify_email", timedelta(hours=24))
        await audit(db, "auth.user.registered", "user", user.id, actor_id=user.id, details={"email": _mask(email)})
    await send_account_email(email, "Confirm your email", "Confirm your email address to finish creating your account. The link works for 24 hours.", f"{get_settings().frontend_origin}/verify-email?token={raw}")  # fmt: skip
    return {"user_id": str(user.id), "email": email, "status": "pending_verification", "mfa_enabled": False}


async def verify_email(raw: str) -> dict[str, Any]:
    async with db_session() as db:
        token = await _consume_token(db, raw, "verify_email")
        user = await db.get(User, token.user_id)
        if user is None:
            raise not_found("User")
        if user.status == "pending_verification":
            user.status = "active"
        await audit(db, "auth.email.verified", "user", user.id, actor_id=user.id)
    return {"verified": True}


async def _memberships(db: AsyncSession, user_id: uuid.UUID) -> list[tuple[Organization, list[str]]]:
    rows = await db.execute(
        select(Organization, Role.name)
        .join(UserRole, UserRole.organization_id == Organization.id)
        .outerjoin(Role, Role.id == UserRole.role_id)
        .where(UserRole.user_id == user_id)
        .order_by(Organization.name)
    )
    found: dict[uuid.UUID, tuple[Organization, list[str]]] = {}
    for organisation, role in rows:
        found.setdefault(organisation.id, (organisation, []))[1].append(role or "custom")
    return list(found.values())


async def _record_failure(user_id: uuid.UUID, email: str) -> None:
    async with db_session(user_id=user_id) as db:
        count = (await db.execute(update(User).where(User.id == user_id).values(failed_login_count=User.failed_login_count + 1).returning(User.failed_login_count))).scalar_one()  # fmt: skip
        if count % LOCK_AFTER == 0:
            minutes = min(15 * 2 ** (count // LOCK_AFTER - 1), 24 * 60)
            await db.execute(update(User).where(User.id == user_id).values(locked_until=utcnow() + timedelta(minutes=minutes)))  # fmt: skip
        await audit(db, "auth.login.failed", "user", user_id, actor_id=user_id, details={"email": _mask(email), "failures": count})  # fmt: skip


async def login(email: str, password: str, slug: str | None, user_agent: str) -> tuple[dict[str, Any], str | None]:
    async with db_session(lookup_email=email) as db:
        user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if user is None:
        sec.verify_password(password, sec.DUMMY_HASH)
        await audit_now("auth.login.failed", "user", None, actor_type="anonymous", details={"email": _mask(email)})
        raise INVALID_LOGIN
    if user.locked_until and user.locked_until > utcnow():
        retry = int((user.locked_until - utcnow()).total_seconds()) + 1
        raise ApiError(423, "ACCOUNT_LOCKED", f"Too many failed attempts. Try again in {retry // 60 + 1} minutes.", headers={"Retry-After": str(retry)})  # fmt: skip
    if not sec.verify_password(password, user.password_hash):
        await _record_failure(user.id, email)
        raise INVALID_LOGIN
    if user.status == "pending_verification":
        raise ApiError(403, "EMAIL_NOT_VERIFIED", "Confirm your email address first. Check your inbox for the link.")
    if user.status != "active":
        raise INVALID_LOGIN
    async with db_session(user_id=user.id) as db:
        org_id = await _choose_org(db, user, slug)
    if user.mfa_enabled:
        challenge = sec.create_jwt({"sub": str(user.id), "org": str(org_id) if org_id else None, "tv": user.token_version}, timedelta(minutes=5), "mfa_challenge")  # fmt: skip
        return {"mfa_required": True, "mfa_challenge_token": challenge, "challenge_expires_in_seconds": 300}, None
    return await start_session(user.id, org_id, user_agent, mfa=False)


async def _choose_org(db: AsyncSession, user: User, slug: str | None) -> uuid.UUID | None:
    memberships = await _memberships(db, user.id)
    if slug:
        for organisation, _ in memberships:
            if organisation.slug == slug:
                return organisation.id
        raise INVALID_LOGIN
    ids = [o.id for o, _ in memberships]
    return user.primary_organization_id if user.primary_organization_id in ids else (ids[0] if ids else None)


def _access_token(user_id: uuid.UUID, org_id: uuid.UUID | None, version: int, family: uuid.UUID, mfa: bool, mfa_at: datetime | None) -> dict[str, Any]:  # fmt: skip
    ttl = timedelta(minutes=get_settings().access_token_expire_minutes)
    claims = {"sub": str(user_id), "org": str(org_id) if org_id else None, "tv": version, "mfa": mfa, "fam": str(family), "last_mfa_at": int(mfa_at.timestamp()) if mfa_at else None}  # fmt: skip
    return {"access_token": sec.create_jwt(claims, ttl, "access"), "token_type": "Bearer", "expires_in": int(ttl.total_seconds())}  # fmt: skip


async def step_up(user_id: uuid.UUID, org_id: uuid.UUID | None, family: uuid.UUID) -> dict[str, Any]:
    """A second step was just checked in an open session: remember when, and hand out an access token that says so.

    The refresh token stays as it is. Replacing it here would look like a replay to another tab that is refreshing."""
    now = utcnow()
    async with db_session(user_id=user_id, org_id=org_id) as db:
        open_rows = await db.execute(update(UserSession).where(UserSession.token_family_id == family, UserSession.user_id == user_id, UserSession.revoked_at.is_(None)).values(last_mfa_at=now, mfa_verified=True))  # fmt: skip
        user = await db.get(User, user_id)
        if user is None or not open_rows.rowcount:  # type: ignore[attr-defined]
            raise ApiError(401, "SESSION_REVOKED", "This session was signed out. Sign in again.")
        await audit(db, "auth.mfa.step_up", "user", user_id, org_id=org_id, actor_id=user_id)
    return _access_token(user_id, org_id, user.token_version, family, True, now)


async def step_up_methods(user_id: uuid.UUID, family: str | None) -> list[str]:
    async with db_session(user_id=user_id) as db:
        user = await db.get(User, user_id)
        passkey = (await db.execute(select(WebauthnCredential.id).where(WebauthnCredential.user_id == user_id).limit(1))).first()  # fmt: skip
    methods = ["totp", "backup_code"] if user is not None and user.mfa_enabled else []
    if passkey:
        methods.append("passkey")
    if await get_redis().exists(f"sso_family:{family}"):
        methods.append("sso")
    return methods


async def start_session(user_id: uuid.UUID, org_id: uuid.UUID | None, user_agent: str, *, mfa: bool, mfa_at: datetime | None = None, family: uuid.UUID | None = None, action: str | None = "auth.login.succeeded") -> tuple[dict[str, Any], str]:  # fmt: skip
    """Create a session row and return (token payload, refresh token). `mfa_at` is when a second step was really checked."""
    refresh = secrets.token_urlsafe(48)
    family = family or uuid.uuid4()
    async with db_session(user_id=user_id, org_id=org_id) as db:
        user = await db.get(User, user_id)
        if user is None or user.status != "active":
            raise ApiError(401, "SESSION_REVOKED", "This account is not active.")
        roles = [r for o, rs in await _memberships(db, user_id) if o.id == org_id for r in rs]
        if org_id and not roles:
            org_id = None
        if user.is_platform_admin:
            roles.append("platform_super_admin")
        db.add(
            UserSession(
                user_id=user_id, organization_id=org_id, token_family_id=family, refresh_token_hash=sec.sha256_hex(refresh),
                ip_address=client_ip.get() or "0.0.0.0", user_agent=user_agent[:512], mfa_verified=mfa, last_mfa_at=mfa_at,  # noqa: S104  # nosec B104 - a stored value, nothing listens here
                expires_at=utcnow() + timedelta(days=get_settings().refresh_token_expire_days),
            )
        )  # fmt: skip
        if action:
            user.failed_login_count, user.locked_until, user.last_login_at = 0, None, utcnow()
            await audit(db, action, "user", user_id, org_id=org_id, actor_id=user_id, details={"user_agent": user_agent[:200], "mfa": mfa})  # fmt: skip
    return {
        "mfa_required": False, **_access_token(user_id, org_id, user.token_version, family, mfa, mfa_at),
        "organization_id": str(org_id) if org_id else None, "roles": roles,
        "mfa_enrollment_required": not mfa and bool(PRIVILEGED_ROLES & set(roles)),
    }, refresh  # fmt: skip


async def revoke_family(db: AsyncSession, family: uuid.UUID, reason: str) -> None:
    await db.execute(update(UserSession).where(UserSession.token_family_id == family, UserSession.revoked_at.is_(None)).values(revoked_at=utcnow(), revocation_reason=reason))  # fmt: skip
    await get_redis().set(f"revoked_family:{family}", "1", ex=get_settings().access_token_expire_minutes * 60 + 60)


async def refresh(raw: str, user_agent: str) -> tuple[dict[str, Any], str]:
    digest = sec.sha256_hex(raw)
    failure = ApiError(401, "REFRESH_INVALID_OR_REUSED", "Your session has ended. Sign in again.")
    reused = False
    async with db_session(lookup_hash=digest) as db:
        row = (await db.execute(select(UserSession).where(UserSession.refresh_token_hash == digest).with_for_update())).scalar_one_or_none()  # fmt: skip
        if row is None:
            raise failure
        await set_context(db, user_id=row.user_id, org_id=row.organization_id)
        if row.revoked_at is not None:
            reused = row.revocation_reason == "rotated"
            if reused:
                await revoke_family(db, row.token_family_id, "reuse_detected")
                await audit(db, "auth.token.reuse_detected", "user_session", row.id, org_id=row.organization_id, actor_id=row.user_id, details={"severity": "critical", "token_family_id": row.token_family_id})  # fmt: skip
        elif row.expires_at < utcnow():
            reused = False
        else:
            idle = 0
            if row.organization_id:
                organisation = await db.get(Organization, row.organization_id)
                idle = int((organisation.settings_json or {}).get("session_timeout_minutes", 0)) if organisation else 0
            row.revoked_at = utcnow()
            if idle and utcnow() - row.created_at > timedelta(minutes=idle):
                row.revocation_reason = "idle_timeout"
            else:
                row.revocation_reason = "rotated"
                await audit(db, "auth.token.refreshed", "user_session", row.id, org_id=row.organization_id, actor_id=row.user_id)  # fmt: skip
    if reused and row.organization_id:
        from app.modules.notifications.service import notify_roles

        await notify_roles(row.organization_id, ["org_owner", "security_lead"], severity="critical", source_type="session", source_id=row.id, title="A used sign-in token was replayed; the session was ended", deep_link="/users")  # fmt: skip
    if row.revocation_reason != "rotated" or reused:
        raise failure
    return await start_session(row.user_id, row.organization_id, user_agent, mfa=row.mfa_verified, mfa_at=row.last_mfa_at, family=row.token_family_id, action=None)  # fmt: skip


async def logout(raw: str | None, all_sessions: bool) -> None:
    if not raw:
        return
    digest = sec.sha256_hex(raw)
    async with db_session(lookup_hash=digest) as db:
        row = (await db.execute(select(UserSession).where(UserSession.refresh_token_hash == digest))).scalar_one_or_none()  # fmt: skip
        if row is None:
            return
        await set_context(db, user_id=row.user_id, org_id=row.organization_id)
        if all_sessions:
            await sign_out_everywhere(db, row.user_id, "logout_all")
        else:
            await revoke_family(db, row.token_family_id, "logout")
        await audit(db, "auth.logout", "user", row.user_id, org_id=row.organization_id, actor_id=row.user_id, details={"all_sessions": all_sessions})  # fmt: skip
    if all_sessions:
        await invalidate_policy(user_id=row.user_id)


async def sign_out_everywhere(db: AsyncSession, user_id: uuid.UUID, reason: str) -> None:
    """Bumps token_version, so every access token already issued stops working too."""
    await db.execute(update(User).where(User.id == user_id).values(token_version=User.token_version + 1))
    await db.execute(update(UserSession).where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None)).values(revoked_at=utcnow(), revocation_reason=reason))  # fmt: skip


async def enroll_mfa(user_id: uuid.UUID) -> dict[str, Any]:
    async with db_session(user_id=user_id) as db:
        user = await db.get(User, user_id)
        if user is None:
            raise not_found("User")
        if user.mfa_enabled:
            raise ApiError(409, "MFA_ALREADY_ENABLED", "Two-step verification is already on.")
        secret, codes = sec.new_totp_secret(), sec.new_backup_codes()
        user.mfa_secret_encrypted = sec.encrypt_secret(secret, f"users:{user_id}")
        user.mfa_backup_codes_hashes = [sec.hash_backup_code(c.replace("-", "")) for c in codes]
        await audit(db, "auth.mfa.enrolled", "user", user_id, actor_id=user_id)
    return {"secret": secret, "otpauth_uri": sec.totp_uri(secret, user.email), "backup_codes": codes}


async def check_second_factor(user_id: uuid.UUID, totp: str | None, backup: str | None) -> None:
    ok = False
    async with db_session(user_id=user_id) as db:
        user = (await db.execute(select(User).where(User.id == user_id).with_for_update())).scalar_one()
        if totp and user.mfa_secret_encrypted:
            step = sec.matching_totp_step(sec.decrypt_secret(user.mfa_secret_encrypted, f"users:{user_id}"), totp)
            ok = step is not None and bool(await get_redis().set(f"totp_used:{user_id}:{step}", "1", ex=120, nx=True))
        elif backup and user.mfa_enabled:
            normal = backup.upper().replace("-", "")
            for index, hashed in enumerate(user.mfa_backup_codes_hashes or []):
                if sec.verify_backup_code(normal, hashed):
                    user.mfa_backup_codes_hashes = [h for i, h in enumerate(user.mfa_backup_codes_hashes) if i != index]
                    ok = True
                    break
        if ok:
            user.mfa_enabled = True
        await audit(db, "auth.mfa.verified" if ok else "auth.mfa.failed", "user", user_id, actor_id=user_id, details={"method": "totp" if totp else "backup_code"})  # fmt: skip
    if not ok:
        raise ApiError(400, "INVALID_TOTP_CODE", "That code is not valid. Wait for the next code and try again.")
    await invalidate_policy(user_id=user_id)


def read_challenge(token: str) -> dict[str, Any]:
    claims = sec.decode_jwt(token, "mfa_challenge")
    if not claims:
        raise ApiError(401, "CHALLENGE_EXPIRED", "The sign-in step has expired. Start again.")
    return claims


async def disable_mfa(user_id: uuid.UUID, roles: list[str], totp: str | None, backup: str | None) -> None:
    if PRIVILEGED_ROLES & set(roles):
        raise ApiError(403, "MFA_REQUIRED_FOR_ROLE", "Your role must keep two-step verification on.")
    await check_second_factor(user_id, totp, backup)
    async with db_session(user_id=user_id) as db:
        await db.execute(update(User).where(User.id == user_id).values(mfa_enabled=False, mfa_secret_encrypted=None, mfa_backup_codes_hashes=None))  # fmt: skip
        await audit(db, "auth.mfa.disabled", "user", user_id, actor_id=user_id)
    await invalidate_policy(user_id=user_id)


async def request_reset(email: str) -> None:
    """Behaves the same whether or not the account exists."""
    async with db_session(lookup_email=email) as db:
        user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
        raw = None
        if user is not None and user.status in ("active", "pending_verification"):
            await set_context(db, user_id=user.id)
            raw = await issue_email_token(db, user.id, "reset_password", timedelta(minutes=15))
        await audit(db, "auth.password_reset.requested", "user", user.id if user else None, actor_type="anonymous", details={"email": _mask(email)})  # fmt: skip
    if raw:
        await send_account_email(email, "Reset your password", "Use this link within 15 minutes to choose a new password. If you did not ask for it, ignore this email.", f"{get_settings().frontend_origin}/reset-password?token={raw}")  # fmt: skip


async def confirm_reset(raw: str, new_password: str) -> None:
    if problem := sec.password_problem(new_password):
        raise invalid(problem, "WEAK_PASSWORD", "new_password")
    async with db_session() as db:
        token = await _consume_token(db, raw, "reset_password")
        user = await db.get(User, token.user_id)
        if user is None:
            raise not_found("User")
        user.password_hash = sec.hash_password(new_password)
        user.failed_login_count, user.locked_until = 0, None
        if user.status == "pending_verification":  # the link proves control of the mailbox
            user.status = "active"
        await db.flush()
        await sign_out_everywhere(db, user.id, "password_reset")
        await audit(db, "auth.password_reset.completed", "user", user.id, actor_id=user.id)
    await invalidate_policy(user_id=user.id)


async def accept_invite(raw: str, full_name: str | None, password: str | None) -> dict[str, Any]:
    async with db_session() as db:
        token = await _consume_token(db, raw, "invite")
        await set_context(db, org_id=token.organization_id)
        user = await db.get(User, token.user_id)
        if user is None:
            raise not_found("User")
        if user.status == "invited":
            if not password:
                raise invalid("Choose a password to finish joining.", "PASSWORD_REQUIRED", "password")
            if problem := sec.password_problem(password, user.email):
                raise invalid(problem, "WEAK_PASSWORD", "password")
            user.password_hash, user.status = sec.hash_password(password), "active"
            user.full_name = full_name or user.full_name
            user.primary_organization_id = token.organization_id
        roles = (await db.execute(select(Role).where(Role.name.in_(token.payload_json.get("roles", []))))).scalars().all()  # fmt: skip
        existing = set((await db.execute(select(UserRole.role_id).where(UserRole.user_id == user.id, UserRole.organization_id == token.organization_id))).scalars())  # fmt: skip
        for role in roles:
            if role.id not in existing:
                db.add(UserRole(organization_id=token.organization_id, user_id=user.id, role_id=role.id, granted_by=uuid.UUID(token.payload_json["invited_by"])))  # fmt: skip
        await audit(db, "org.member.joined", "user", user.id, org_id=token.organization_id, actor_id=user.id, details={"roles": [r.name for r in roles]})  # fmt: skip
    await invalidate_policy(user_id=user.id)
    return {"email": user.email, "organization_id": str(token.organization_id)}


async def profile(user_id: uuid.UUID, org_id: uuid.UUID | None) -> dict[str, Any]:
    async with db_session(user_id=user_id, org_id=org_id) as db:
        user = await db.get(User, user_id)
        if user is None:
            raise not_found("User")
        memberships = await _memberships(db, user_id)
    return {
        "id": str(user.id), "email": user.email, "full_name": user.full_name, "mfa_enabled": user.mfa_enabled,
        "backup_codes_left": len(user.mfa_backup_codes_hashes or []), "is_platform_admin": user.is_platform_admin,
        "last_login_at": user.last_login_at,
        "organizations": [
            {"id": str(o.id), "name": o.name, "slug": o.slug, "status": o.status, "plan_tier": o.plan_tier, "roles": roles, "timezone": o.default_timezone}
            for o, roles in memberships
        ],
    }  # fmt: skip


async def list_sessions(user_id: uuid.UUID, current_family: str | None) -> list[dict[str, Any]]:
    async with db_session(user_id=user_id) as db:
        rows = (await db.execute(select(UserSession).where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None), UserSession.expires_at > utcnow()).order_by(UserSession.created_at.desc()))).scalars().all()  # fmt: skip
    newest = {r.token_family_id: r for r in reversed(rows)}  # one sign-in can hold two live tokens for a few seconds after a refresh
    return [
        {"id": str(r.token_family_id), "ip_address": str(r.ip_address), "user_agent": r.user_agent, "last_active_at": r.created_at, "expires_at": r.expires_at, "current": str(r.token_family_id) == current_family}
        for r in sorted(newest.values(), key=lambda r: r.created_at, reverse=True)
    ]  # fmt: skip


async def revoke_session(user_id: uuid.UUID, family: uuid.UUID) -> None:
    async with db_session(user_id=user_id) as db:
        if not (await db.execute(select(UserSession.id).where(UserSession.token_family_id == family).limit(1))).first():
            raise not_found("Session")
        await revoke_family(db, family, "revoked_by_user")
        await audit(db, "auth.session.revoked", "user_session", family, actor_id=user_id)


async def ws_ticket(user_id: uuid.UUID, org_id: uuid.UUID, permissions: set[str], family: str | None, masked: bool = False) -> str:
    ticket = secrets.token_urlsafe(32)
    payload = {"user_id": str(user_id), "org_id": str(org_id), "permissions": sorted(permissions), "family": family, "masked": masked}
    await get_redis().set(f"ws_ticket:{sec.sha256_hex(ticket)}", json.dumps(payload), ex=30)
    return ticket
