import hmac
import secrets
import uuid

from fastapi import APIRouter, Depends, Request, Response

from app.core.config import get_settings
from app.core.context import client_ip, envelope, utcnow
from app.core.deps import CurrentUser, check_mfa
from app.core.exceptions import ApiError, forbidden
from app.core.privacy_filter import hides_identifiers
from app.core.rate_limit import enforce, limit_ip
from app.core.redis import get_redis
from app.core.security import sha256_hex
from app.modules.auth import service
from app.modules.auth.schemas import (
    AcceptInviteIn,
    LoginIn,
    LogoutIn,
    MfaVerifyIn,
    RegisterIn,
    ResetConfirmIn,
    ResetRequestIn,
    StepUpIn,
    SwitchOrgIn,
    TokenIn,
)  # fmt: skip

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
REFRESH, CSRF = "cs_refresh", "cs_csrf"


def set_cookies(response: Response, refresh: str) -> None:
    s = get_settings()
    age = s.refresh_token_expire_days * 86400
    response.set_cookie(REFRESH, refresh, max_age=age, httponly=True, secure=s.cookie_secure, samesite="strict", path="/api/v1/auth")  # fmt: skip
    response.set_cookie(CSRF, secrets.token_urlsafe(24), max_age=age, httponly=False, secure=s.cookie_secure, samesite="strict", path="/")  # fmt: skip


def clear_cookies(response: Response) -> None:
    response.delete_cookie(REFRESH, path="/api/v1/auth")
    response.delete_cookie(CSRF, path="/")


def check_csrf(request: Request) -> None:
    cookie, header = request.cookies.get(CSRF, ""), request.headers.get("x-csrf-token", "")
    if not cookie or not hmac.compare_digest(cookie, header):
        raise forbidden("The request could not be verified. Reload the page.", "CSRF_FAILED")


def _agent(request: Request) -> str:
    return request.headers.get("user-agent", "unknown")


@router.post("/register", status_code=201, dependencies=[Depends(limit_ip("register", 5, 60))])
async def register(body: RegisterIn):
    return envelope(await service.register(body.email, body.full_name, body.password))


@router.post("/verify-email", dependencies=[Depends(limit_ip("verify", 20, 60))])
async def verify_email(body: TokenIn):
    return envelope(await service.verify_email(body.token))


@router.post("/login", dependencies=[Depends(limit_ip("login", 10, 60))])
async def login(body: LoginIn, request: Request, response: Response):
    data, refresh = await service.login(body.email, body.password, body.organization_slug, _agent(request))
    if refresh:
        set_cookies(response, refresh)
    return envelope(data)


@router.post("/mfa/enroll", dependencies=[Depends(limit_ip("mfa_enroll", 10, 300))])
async def mfa_enroll(user: CurrentUser):
    return envelope(await service.enroll_mfa(user.user_id))


@router.post("/mfa/verify")
async def mfa_verify(body: MfaVerifyIn, request: Request, response: Response):
    if bool(body.totp_code) == bool(body.backup_code):
        raise ApiError(422, "VALIDATION_ERROR", "Enter either a 6-digit code or a backup code.")
    if body.mfa_challenge_token:
        claims = service.read_challenge(body.mfa_challenge_token)
        user_id, org_id = uuid.UUID(claims["sub"]), uuid.UUID(claims["org"]) if claims.get("org") else None
        family, action = None, "auth.login.succeeded"
    else:
        from app.core.deps import current_principal

        principal = await current_principal(request)
        if principal.kind != "user" or principal.user_id is None:
            raise forbidden()
        user_id, org_id, action = principal.user_id, principal.org_id, None
        family = uuid.UUID(principal.session_family) if principal.session_family else None
    await enforce(f"mfa:{user_id}", 5, 300, response)
    await service.check_second_factor(user_id, body.totp_code, body.backup_code)
    data, refresh = await service.start_session(user_id, org_id, _agent(request), mfa=True, mfa_at=utcnow(), family=family, action=action)  # fmt: skip
    set_cookies(response, refresh)
    return envelope(data)


@router.get("/mfa/step-up")
async def step_up_options(user: CurrentUser):
    """How this person can confirm it is them. An empty list means two-step verification must be set up first."""
    return envelope({"methods": await service.step_up_methods(user.user_id, user.session_family)})


@router.post("/mfa/step-up")
async def step_up(body: StepUpIn, user: CurrentUser, response: Response):
    await enforce(f"mfa:{user.user_id}", 5, 300, response)
    if "totp" not in await service.step_up_methods(user.user_id, user.session_family):
        raise forbidden("Set up two-step verification to continue.", "MFA_ENROLLMENT_REQUIRED")
    await service.check_second_factor(user.user_id, body.totp_code, body.backup_code)
    return envelope(await service.step_up(user.user_id, user.org_id, uuid.UUID(user.session_family)))


@router.post("/mfa/disable")
async def mfa_disable(body: MfaVerifyIn, user: CurrentUser):
    await enforce(f"mfa:{user.user_id}", 5, 300)
    await service.disable_mfa(user.user_id, user.roles, body.totp_code, body.backup_code)
    return envelope({"mfa_enabled": False})


@router.post("/refresh")
async def refresh(request: Request, response: Response):
    check_csrf(request)
    raw = request.cookies.get(REFRESH)
    if not raw:
        raise ApiError(401, "REFRESH_INVALID_OR_REUSED", "Your session has ended. Sign in again.")
    address = sha256_hex(client_ip.get() or "")  # the caller, not the load balancer that everyone shares
    await enforce(f"refresh:{address}", 1200, 60, response)  # a whole office can share one address
    try:
        data, new = await service.refresh(raw, _agent(request))
    except ApiError:
        await enforce(f"refresh_bad:{address}", 30, 60)  # guessing tokens is what needs the tight limit
        raise
    set_cookies(response, new)
    return envelope(data)


@router.post("/logout")
async def logout(body: LogoutIn, request: Request, response: Response):
    check_csrf(request)
    await service.logout(request.cookies.get(REFRESH), body.revoke_all_sessions)
    clear_cookies(response)
    return envelope({"revoked": True})


@router.post("/password-reset/request", dependencies=[Depends(limit_ip("reset", 10, 900))])
async def reset_request(body: ResetRequestIn):
    await enforce(f"reset:{sha256_hex(body.email)}", 3, 900)
    await service.request_reset(body.email)
    return envelope({"message": "If the account exists, a reset link is on its way."})


@router.post("/password-reset/confirm", dependencies=[Depends(limit_ip("reset_confirm", 10, 900))])
async def reset_confirm(body: ResetConfirmIn):
    await service.confirm_reset(body.token, body.new_password)
    return envelope({"message": "Password updated. All active sessions have been revoked."})


@router.post("/accept-invite", dependencies=[Depends(limit_ip("invite", 10, 300))])
async def accept_invite(body: AcceptInviteIn):
    return envelope(await service.accept_invite(body.token, body.full_name, body.password))


@router.get("/me")
async def me(user: CurrentUser):
    data = await service.profile(user.user_id, user.org_id)
    data |= {
        "organization_id": str(user.org_id) if user.org_id else None, "roles": user.roles,
        "permissions": sorted(user.permissions), "mfa_verified": user.mfa,
    }  # fmt: skip
    return envelope(data)


@router.get("/sessions")
async def sessions(user: CurrentUser):
    return envelope(await service.list_sessions(user.user_id, user.session_family))


@router.delete("/sessions/{family_id}")
async def end_session(family_id: uuid.UUID, user: CurrentUser):
    await service.revoke_session(user.user_id, family_id)
    return envelope({"revoked": True})


@router.post("/switch-org")
async def switch_org(body: SwitchOrgIn, user: CurrentUser, request: Request, response: Response):
    pinned = await get_redis().get(f"sso_family:{user.session_family}")
    if pinned and pinned != body.organization_id:
        raise forbidden("You signed in through one organisation. Sign in again to open another.", "SSO_SESSION_PINNED")
    data, refresh = await service.start_session(user.user_id, uuid.UUID(body.organization_id), _agent(request), mfa=user.mfa, mfa_at=user.mfa_time, family=uuid.UUID(user.session_family), action=None)  # fmt: skip
    if data["organization_id"] is None:
        raise forbidden("You are not a member of that organisation.")
    set_cookies(response, refresh)
    return envelope(data)


@router.post("/ws-ticket")
async def ws_ticket(user: CurrentUser):
    if user.org_id is None:
        raise forbidden("Create or join an organisation first.", "ORG_REQUIRED")
    check_mfa(user)
    return envelope({"ticket": await service.ws_ticket(user.user_id, user.org_id, user.permissions, user.session_family, hides_identifiers(user)), "expires_in_seconds": 30})  # fmt: skip
