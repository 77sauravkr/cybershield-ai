"""WebAuthn passkeys and security keys as the second step of sign-in."""

import json
import uuid
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Request, Response
from pydantic import Field
from sqlalchemy import select
from webauthn import (  # fmt: skip
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (  # fmt: skip
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.core.audit import audit
from app.core.config import get_settings
from app.core.context import envelope, utcnow
from app.core.deps import CurrentUser
from app.core.exceptions import ApiError, forbidden, not_found
from app.core.rate_limit import enforce
from app.core.redis import get_redis
from app.db.models import WebauthnCredential
from app.db.session import db_session
from app.modules.auth.router import _agent, set_cookies
from app.modules.auth.schemas import Strict
from app.modules.auth.service import read_challenge, start_session, step_up

router = APIRouter(prefix="/api/v1/auth/passkeys", tags=["passkeys"])


class RegisterIn(Strict):
    label: str = Field(min_length=1, max_length=80)
    credential: dict[str, Any]


class ChallengeIn(Strict):
    mfa_challenge_token: str = Field(max_length=4000)


class VerifyIn(ChallengeIn):
    credential: dict[str, Any]


class StepUpIn(Strict):
    credential: dict[str, Any]


def _rp_id() -> str:
    return urlsplit(get_settings().frontend_origin).hostname or "localhost"


async def _mine(user_id: uuid.UUID) -> list[WebauthnCredential]:
    async with db_session(user_id=user_id) as db:
        return list((await db.execute(select(WebauthnCredential).where(WebauthnCredential.user_id == user_id).order_by(WebauthnCredential.created_at))).scalars())  # fmt: skip


@router.get("")
async def listing(user: CurrentUser):
    return envelope([{"id": str(c.id), "label": c.label, "created_at": c.created_at, "last_used_at": c.last_used_at} for c in await _mine(user.user_id)])  # fmt: skip


@router.post("/register/options")
async def register_options(user: CurrentUser):
    if not user.mfa:  # codes stay as the way back in if the key is lost
        raise forbidden("Set up two-step verification with an app first, then add a passkey.", "MFA_REQUIRED")
    options = generate_registration_options(
        rp_id=_rp_id(), rp_name="CYBERSHIELD AI", user_id=user.user_id.bytes, user_name=user.email,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=c.credential_id) for c in await _mine(user.user_id)],
        authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.PREFERRED, user_verification=UserVerificationRequirement.REQUIRED),
    )  # fmt: skip
    await get_redis().set(f"webauthn:reg:{user.user_id}", bytes_to_base64url(options.challenge), ex=300)
    return envelope(json.loads(options_to_json(options)))


@router.post("/register/verify", status_code=201)
async def register_verify(body: RegisterIn, user: CurrentUser):
    challenge = await get_redis().getdel(f"webauthn:reg:{user.user_id}")
    if not challenge or not user.mfa:
        raise ApiError(400, "CHALLENGE_EXPIRED", "The request has expired. Start again.")
    try:
        done = verify_registration_response(credential=body.credential, expected_challenge=base64url_to_bytes(challenge), expected_rp_id=_rp_id(), expected_origin=get_settings().frontend_origin, require_user_verification=True)  # fmt: skip
    except Exception as exc:
        raise ApiError(400, "PASSKEY_INVALID", "This passkey could not be verified.") from exc
    async with db_session(user_id=user.user_id) as db:
        row = WebauthnCredential(id=uuid.uuid4(), user_id=user.user_id, credential_id=done.credential_id, public_key=done.credential_public_key, sign_count=done.sign_count, label=body.label)  # fmt: skip
        db.add(row)
        await audit(db, "auth.passkey.added", "webauthn_credential", row.id, actor_id=user.user_id, details={"label": body.label})  # fmt: skip
    return envelope({"id": str(row.id), "label": row.label})


@router.delete("/{credential_id}")
async def remove(credential_id: uuid.UUID, user: CurrentUser):
    async with db_session(user_id=user.user_id) as db:
        row = await db.get(WebauthnCredential, credential_id)
        if row is None:
            raise not_found("Passkey")
        await db.delete(row)
        await audit(db, "auth.passkey.removed", "webauthn_credential", credential_id, actor_id=user.user_id)
    return envelope({"deleted": True})


async def _ask(user_id: uuid.UUID, purpose: str) -> dict[str, Any]:
    await enforce(f"passkey:{user_id}", 20, 300)
    keys = await _mine(user_id)
    if not keys:
        raise ApiError(404, "NO_PASSKEY", "No passkey is set up for this account.")
    options = generate_authentication_options(rp_id=_rp_id(), allow_credentials=[PublicKeyCredentialDescriptor(id=c.credential_id) for c in keys], user_verification=UserVerificationRequirement.REQUIRED)  # fmt: skip
    await get_redis().set(f"webauthn:{purpose}:{user_id}", bytes_to_base64url(options.challenge), ex=300)
    return json.loads(options_to_json(options))


async def _check(user_id: uuid.UUID, purpose: str, credential: dict[str, Any]) -> None:
    challenge = await get_redis().getdel(f"webauthn:{purpose}:{user_id}")
    if not challenge:
        raise ApiError(400, "CHALLENGE_EXPIRED", "The request has expired. Start again.")
    async with db_session(user_id=user_id) as db:
        raw = str(credential.get("rawId") or credential.get("id") or "")
        try:
            row = (await db.execute(select(WebauthnCredential).where(WebauthnCredential.credential_id == base64url_to_bytes(raw)).with_for_update())).scalar_one()  # fmt: skip
            done = verify_authentication_response(credential=credential, expected_challenge=base64url_to_bytes(challenge), expected_rp_id=_rp_id(), expected_origin=get_settings().frontend_origin, credential_public_key=row.public_key, credential_current_sign_count=row.sign_count, require_user_verification=True)  # fmt: skip
        except Exception as exc:
            raise ApiError(400, "PASSKEY_INVALID", "This passkey could not be verified.") from exc
        row.sign_count, row.last_used_at = done.new_sign_count, utcnow()
        await audit(db, "auth.mfa.verified", "user", user_id, actor_id=user_id, details={"method": "passkey"})


@router.post("/login/options")
async def login_options(body: ChallengeIn):
    return envelope(await _ask(uuid.UUID(read_challenge(body.mfa_challenge_token)["sub"]), "auth"))


@router.post("/login/verify")
async def login_verify(body: VerifyIn, request: Request, response: Response):
    claims = read_challenge(body.mfa_challenge_token)
    user_id = uuid.UUID(claims["sub"])
    await enforce(f"mfa:{user_id}", 5, 300, response)
    await _check(user_id, "auth", body.credential)
    org_id = uuid.UUID(claims["org"]) if claims.get("org") else None
    data, refresh = await start_session(user_id, org_id, _agent(request), mfa=True, mfa_at=utcnow())
    set_cookies(response, refresh)
    return envelope(data)


@router.post("/step-up/options")
async def step_up_options(user: CurrentUser):
    return envelope(await _ask(user.user_id, "step_up"))


@router.post("/step-up/verify")
async def step_up_verify(body: StepUpIn, user: CurrentUser, response: Response):
    await enforce(f"mfa:{user.user_id}", 5, 300, response)
    await _check(user.user_id, "step_up", body.credential)
    return envelope(await step_up(user.user_id, user.org_id, uuid.UUID(user.session_family)))
