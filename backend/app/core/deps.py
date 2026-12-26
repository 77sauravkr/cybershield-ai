"""Authentication, tenant context and permission guards for every route."""

import ipaddress
import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from typing import Annotated, Any

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.context import client_ip, log_org_id
from app.core.exceptions import ApiError, forbidden
from app.core.rbac import PRIVILEGED_ROLES
from app.core.redis import get_redis
from app.core.security import decode_jwt, sha256_hex
from app.db.models import Integration, Organization, Permission, Role, RolePermission, User, UserRole
from app.db.session import db_session

POLICY_TTL = 5  # seconds: upper bound for a suspension, role change or key revocation to take effect


@dataclass
class Principal:
    kind: str  # "user" | "api_key"
    org_id: uuid.UUID | None
    user_id: uuid.UUID | None = None
    email: str = ""
    roles: list[str] = field(default_factory=list)
    permissions: set[str] = field(default_factory=set)
    mfa: bool = False
    key_id: uuid.UUID | None = None
    session_family: str | None = None
    org_settings: dict[str, Any] = field(default_factory=dict)
    is_platform_admin: bool = False

    @property
    def actor(self) -> dict[str, Any]:
        """Keyword arguments identifying this caller to `audit()`."""
        return {"org_id": self.org_id, "actor_id": self.user_id, "actor_type": self.kind}

    @property
    def rate_key(self) -> str:
        return str(self.user_id or self.key_id)


async def invalidate_policy(org_id: Any = None, user_id: Any = None, key_hash: str | None = None) -> None:
    redis = get_redis()
    if key_hash:
        await redis.delete(f"key_policy:{key_hash}")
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
        roles=policy["roles"], permissions=set(policy["permissions"]), mfa=bool(claims.get("mfa")),
        session_family=claims.get("fam"), org_settings=policy["settings"], is_platform_admin=policy["is_platform_admin"],
    )  # fmt: skip


async def resolve_api_key(raw: str) -> Principal:
    digest = sha256_hex(raw)
    cached = await get_redis().get(f"key_policy:{digest}")
    if cached:
        info = json.loads(cached)
    else:
        info = {}
        async with db_session(lookup_hash=digest) as db:
            row = (await db.execute(select(Integration).where(Integration.key_hash == digest, Integration.kind == "ingestion_key"))).scalar_one_or_none()  # fmt: skip
        if row is not None and row.status == "active":
            async with db_session(org_id=row.organization_id) as db:
                organisation = await db.get(Organization, row.organization_id)
            info = {
                "org": str(row.organization_id), "id": str(row.id), "scopes": row.config_json.get("scopes", []),
                "status": organisation.status if organisation else None,
                "settings": organisation.settings_json if organisation else {},
            }  # fmt: skip
        await get_redis().set(f"key_policy:{digest}", json.dumps(info), ex=POLICY_TTL)
    if not info:
        raise ApiError(401, "INVALID_API_KEY", "The API key is not valid or was revoked.")
    if info["status"] not in ("active", "sandbox"):
        raise forbidden("This organisation is suspended.", "ORG_SUSPENDED")
    return Principal(
        kind="api_key", org_id=uuid.UUID(info["org"]), permissions=set(info["scopes"]), key_id=uuid.UUID(info["id"]),
        org_settings=info["settings"],
    )  # fmt: skip


async def current_principal(request: Request) -> Principal:
    header = request.headers.get("authorization", "")
    api_key = request.headers.get("x-api-key")
    if header.lower().startswith("bearer "):
        principal = await _from_jwt(header[7:].strip())
    elif api_key:
        principal = await resolve_api_key(api_key)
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
    return any(address in ipaddress.ip_network(cidr, strict=False) for cidr in allowlist)


def check_mfa(principal: Principal) -> None:
    needs = PRIVILEGED_ROLES & set(principal.roles) or principal.org_settings.get("mfa_required_all")
    if principal.kind == "user" and needs and not principal.mfa:
        raise forbidden("Set up two-step verification to continue.", "MFA_ENROLLMENT_REQUIRED")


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
