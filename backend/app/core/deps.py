"""Authentication, tenant context and permission guards for every route."""

import base64
import hmac
import ipaddress
import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import audit_now
from app.core.client_cert import client_fingerprint
from app.core.context import client_ip, log_org_id, utcnow
from app.core.exceptions import ApiError, forbidden
from app.core.rate_limit import hit
from app.core.rbac import PRIVILEGED_ROLES
from app.core.redis import get_redis
from app.core.request_signing import HEADER, verify_signature
from app.core.security import decode_jwt, sha256_hex
from app.db.models import Integration, Organization, Permission, Role, RolePermission, User, UserRole
from app.db.session import db_session

POLICY_TTL = 5  # seconds: upper bound for a suspension, role change or key revocation to take effect
STEP_UP_SECONDS = 15 * 60  # critical actions need a second step at most this old


@dataclass
class Principal:
    kind: str  # "user" | "api_key"
    org_id: uuid.UUID | None
    user_id: uuid.UUID | None = None
    email: str = ""
    roles: list[str] = field(default_factory=list)
    permissions: set[str] = field(default_factory=set)
    mfa: bool = False
    mfa_at: int | None = None  # when the second step was last checked, in seconds since 1970
    key_id: uuid.UUID | None = None
    session_family: str | None = None
    vendor: dict[str, Any] | None = None  # set when the key belongs to an outside vendor
    org_settings: dict[str, Any] = field(default_factory=dict)
    is_platform_admin: bool = False

    @property
    def actor(self) -> dict[str, Any]:
        """Keyword arguments identifying this caller to `audit()`."""
        return {"org_id": self.org_id, "actor_id": self.user_id, "actor_type": self.kind}

    @property
    def mfa_time(self) -> datetime | None:
        return datetime.fromtimestamp(self.mfa_at, UTC) if self.mfa_at else None

    @property
    def rate_key(self) -> str:
        return str(self.user_id or self.key_id)


async def invalidate_policy(org_id: Any = None, user_id: Any = None, key_hash: str | None = None) -> None:
    redis = get_redis()
    if key_hash:
        await redis.delete(f"key_policy_3:{key_hash}")
    if org_id and user_id:
        await redis.delete(f"policy:{org_id}:{user_id}")
    elif org_id:
        async for key in redis.scan_iter(f"policy:{org_id}:*", count=500):
            await redis.delete(key)
    if user_id and not org_id:
        async for key in redis.scan_iter(f"policy:*:{user_id}", count=500):
            await redis.delete(key)


async def _load_user_policy(user_id: str, org_id: str | None) -> dict[str, Any]:
    async with db_session(user_id=user_id, org_id=org_id) as db:
        user = await db.get(User, uuid.UUID(user_id))
        if user is None:
            return {"active": False}
        policy: dict[str, Any] = {
            "active": user.status == "active", "email": user.email, "token_version": user.token_version,
            "mfa_enabled": user.mfa_enabled, "roles": [], "permissions": [], "org_status": None, "settings": {},
            "is_platform_admin": user.is_platform_admin,
        }  # fmt: skip
        if user.is_platform_admin:
            policy["roles"], policy["permissions"] = ["platform_super_admin"], ["platform:admin"]
        if org_id:
            organisation = await db.get(Organization, uuid.UUID(org_id))
            rows = await db.execute(
                select(Role.name, Permission.code)
                .join(UserRole, UserRole.role_id == Role.id)
                .outerjoin(RolePermission, RolePermission.role_id == Role.id)
                .outerjoin(Permission, Permission.id == RolePermission.permission_id)
                .where(UserRole.user_id == user.id, UserRole.organization_id == uuid.UUID(org_id))
            )
            pairs = rows.all()
            policy["roles"] += sorted({r for r, _ in pairs})
            policy["permissions"] += sorted({p for _, p in pairs if p})
            policy["org_status"] = organisation.status if organisation else None
            policy["settings"] = organisation.settings_json if organisation else {}
        return policy


async def _user_policy(user_id: str, org_id: str | None) -> dict[str, Any]:
    key = f"policy:{org_id or 'none'}:{user_id}"
    cached = await get_redis().get(key)
    if cached:
        return json.loads(cached)
    policy = await _load_user_policy(user_id, org_id)
    await get_redis().set(key, json.dumps(policy), ex=POLICY_TTL)
    return policy


async def _from_jwt(token: str) -> Principal:
    claims = decode_jwt(token, "access")
    if not claims:
        raise ApiError(401, "UNAUTHENTICATED", "Your session has expired. Sign in again.")
    org_id = claims.get("org")
    policy = await _user_policy(claims["sub"], org_id)
    if not policy["active"] or policy["token_version"] != claims.get("tv"):
        raise ApiError(401, "SESSION_REVOKED", "This session was signed out. Sign in again.")
    if org_id and not policy["roles"]:
        raise ApiError(401, "SESSION_REVOKED", "You are no longer a member of this organisation.")
    if org_id and policy["org_status"] not in ("active", "sandbox"):
        raise forbidden("This organisation is suspended.", "ORG_SUSPENDED")
    if await get_redis().exists(f"revoked_family:{claims.get('fam')}"):
        raise ApiError(401, "SESSION_REVOKED", "This session was signed out. Sign in again.")
    return Principal(
        kind="user", org_id=uuid.UUID(org_id) if org_id else None, user_id=uuid.UUID(claims["sub"]), email=policy["email"],
        roles=policy["roles"], permissions=set(policy["permissions"]), mfa=bool(claims.get("mfa")), mfa_at=claims.get("last_mfa_at"),
        session_family=claims.get("fam"), org_settings=policy["settings"], is_platform_admin=policy["is_platform_admin"],
    )  # fmt: skip


async def _refuse_key(info: dict[str, Any], exc: ApiError) -> ApiError:
    """Put a refused key on record: once a minute per reason and address, 20 a minute in all, so retries cannot flood the log."""
    new = await get_redis().set(f"key_refused:{info['id']}:{exc.code}:{client_ip.get()}", "1", ex=60, nx=True)
    if new and (await hit(f"key_refused:{info['id']}", 20, 60))[0]:
        await audit_now("org.ingestion_key.refused", "ingestion_key", info["id"], org_id=uuid.UUID(info["org"]), actor_type="api_key", details={"reason": exc.code})  # fmt: skip
    return exc


async def check_key_limits(info: dict[str, Any], request: Request) -> None:
    """Expiry, network, certificate and signature of an ingestion key, cheapest first."""
    if info["expires_at"] and datetime.fromisoformat(info["expires_at"]) <= utcnow():
        raise ApiError(401, "KEY_EXPIRED", "This API key has expired. Make a new one or extend it in Org Settings.")
    if not ip_allowed(client_ip.get(), info["cidrs"]):
        raise forbidden("This API key cannot be used from this network.", "IP_NOT_ALLOWED")
    if info["cert"] and not hmac.compare_digest(info["cert"], client_fingerprint(request) or ""):
        raise ApiError(401, "CLIENT_CERT_REQUIRED", "This API key works only with its registered certificate.")
    # A signature that is sent is always checked, so a bank can test it before making it compulsory.
    if info["signed"] or (info["secret"] and HEADER in request.headers):
        await verify_signature(request, info["id"], base64.b64decode(info["secret"]), f"integrations:{info['id']}")


async def resolve_api_key(raw: str, request: Request) -> Principal:
    from app.modules.deception.service import find as find_trap
    from app.modules.deception.service import trip
    from app.modules.vendors.runtime import count_call
    from app.modules.vendors.service import find_for_key, snapshot

    digest = sha256_hex(raw)
    cached = await get_redis().get(f"key_policy_3:{digest}")
    if cached:
        info = json.loads(cached)
    else:
        info = {}
        async with db_session(lookup_hash=digest) as db:
            row = (await db.execute(select(Integration).where(Integration.key_hash == digest, Integration.kind == "ingestion_key"))).scalar_one_or_none()  # fmt: skip
        if row is not None and row.status == "active":
            async with db_session(org_id=row.organization_id) as db:
                organisation = await db.get(Organization, row.organization_id)
                vendor = await find_for_key(db, row.id)
            info = {
                "org": str(row.organization_id), "id": str(row.id), "scopes": row.config_json.get("scopes", []),
                "status": organisation.status if organisation else None,
                "settings": organisation.settings_json if organisation else {},
                "cidrs": row.allowed_cidrs, "expires_at": row.expires_at.isoformat() if row.expires_at else None,
                "cert": row.cert_fingerprint_sha256, "signed": row.require_signature,
                "secret": base64.b64encode(row.encrypted_credentials or b"").decode(),  # still encrypted
                "vendor": snapshot(vendor, organisation.default_timezone) if vendor else None,
            }  # fmt: skip
        if not info and raw.startswith("cs_live_") and (trap := await find_trap(digest)):
            info = {"trap": trap}
        await get_redis().set(f"key_policy_3:{digest}", json.dumps(info), ex=POLICY_TTL)
    if "trap" in info:  # a decoy: raise the alarm, and answer exactly as for any wrong key
        await trip(info["trap"], f"{request.method} {request.url.path}")
        info = {}
    if not info:
        raise ApiError(401, "INVALID_API_KEY", "The API key is not valid or was revoked.")
    try:
        await check_key_limits(info, request)
    except ApiError as exc:
        raise await _refuse_key(info, exc) from None
    if info["vendor"]:
        await count_call(info["org"], info["vendor"])
    if info["status"] not in ("active", "sandbox"):
        raise forbidden("This organisation is suspended.", "ORG_SUSPENDED")
    return Principal(
        kind="api_key", org_id=uuid.UUID(info["org"]), permissions=set(info["scopes"]), key_id=uuid.UUID(info["id"]),
        org_settings=info["settings"], vendor=info["vendor"],
    )  # fmt: skip


async def current_principal(request: Request) -> Principal:
    header = request.headers.get("authorization", "")
    api_key = request.headers.get("x-api-key")
    if header.lower().startswith("bearer "):
        principal = await _from_jwt(header[7:].strip())
    elif api_key:
        principal = await resolve_api_key(api_key, request)
    else:
        raise ApiError(401, "UNAUTHENTICATED", "Sign in to continue.")
    log_org_id.set(str(principal.org_id or ""))
    return principal


CurrentPrincipal = Annotated[Principal, Depends(current_principal)]


async def current_user(principal: CurrentPrincipal) -> Principal:
    if principal.kind != "user":
        raise forbidden("API keys cannot use this endpoint.")
    return principal


CurrentUser = Annotated[Principal, Depends(current_user)]


def ip_allowed(ip: str | None, allowlist: list[str]) -> bool:
    if not allowlist:
        return True
    if not ip:
        return False
    address = ipaddress.ip_address(ip)
    address = getattr(address, "ipv4_mapped", None) or address  # ::ffff:203.0.113.7 is 203.0.113.7
    return any(address in ipaddress.ip_network(cidr, strict=False) for cidr in allowlist)


def check_mfa(principal: Principal) -> None:
    needs = PRIVILEGED_ROLES & set(principal.roles) or principal.org_settings.get("mfa_required_all")
    if principal.kind == "user" and needs and not principal.mfa:
        raise forbidden("Set up two-step verification to continue.", "MFA_ENROLLMENT_REQUIRED")


def check_fresh_mfa(principal: Principal) -> None:
    """For actions that do lasting harm in the wrong hands: a stolen open session is not enough."""
    if principal.kind != "user" or principal.mfa_at is None or utcnow().timestamp() - principal.mfa_at > STEP_UP_SECONDS:
        raise forbidden("Confirm it is you to continue.", "STEP_UP_REQUIRED")


def require_permission(*codes: str) -> Callable[..., Awaitable[Principal]]:
    """Every listed permission must be held. Also enforces MFA for privileged roles and the admin IP allowlist."""

    async def dependency(principal: CurrentPrincipal) -> Principal:
        if not set(codes) <= principal.permissions:
            raise forbidden()
        if codes != ("platform:admin",) and principal.org_id is None:
            raise forbidden("Create or join an organisation first.", "ORG_REQUIRED")
        check_mfa(principal)
        allowlist = principal.org_settings.get("admin_ip_allowlist") or []
        if (
            principal.kind == "user"
            and {"org_owner", "org_admin"} & set(principal.roles)
            and not ip_allowed(client_ip.get(), allowlist)
        ):
            raise forbidden("Admin access from this network is not allowed.", "IP_NOT_ALLOWED")
        return principal

    dependency.required_permissions = codes  # type: ignore[attr-defined]
    return dependency


def Allow(*codes: str) -> Any:  # noqa: N802 - reads as a type in route signatures
    return Annotated[Principal, Depends(require_permission(*codes))]


async def tenant_db(principal: CurrentPrincipal) -> AsyncIterator[AsyncSession]:
    async with db_session(org_id=principal.org_id, user_id=principal.user_id) as session:
        yield session


TenantDb = Annotated[AsyncSession, Depends(tenant_db)]
