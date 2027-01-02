"""Single sign-on: OpenID Connect (code flow with PKCE) and SAML 2.0 (signed assertions only)."""

import base64
import hashlib
import json
import secrets
import uuid
import zlib
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from urllib.parse import urlencode

import jwt
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse, Response
from pydantic import EmailStr, Field, model_validator
from sqlalchemy import select

from app.core.audit import audit
from app.core.config import get_settings
from app.core.context import envelope, utcnow
from app.core.deps import Allow, TenantDb, check_fresh_mfa
from app.core.exceptions import ApiError, invalid, not_found
from app.core.rate_limit import limit_ip
from app.core.redis import get_redis
from app.core.security import decrypt_secret, hash_password
from app.core.ssrf_guard import GuardedClient, SsrfBlocked, check_url
from app.core.tenant_keys import seal
from app.db.models import Domain, Role, SsoConnection, User, UserRole
from app.db.session import db_session, set_context
from app.modules.auth.router import _agent, set_cookies
from app.modules.auth.schemas import Strict
from app.modules.auth.service import start_session

router = APIRouter(prefix="/api/v1", tags=["sso"])
STATE_TTL = 600
BIND = "cs_sso"  # ties the browser that started the sign-in to the one that finishes it
SAML = "urn:oasis:names:tc:SAML:2.0:"


class ConnectionIn(Strict):
    protocol: Literal["oidc", "saml"]
    display_name: str = Field(min_length=2, max_length=120)
    email_domain: str = Field(max_length=253)
    default_role: Literal["security_analyst", "fraud_analyst", "auditor_readonly"] = "security_analyst"
    issuer: str | None = Field(default=None, max_length=500)
    client_id: str | None = Field(default=None, max_length=200)
    client_secret: str | None = Field(default=None, max_length=500)
    idp_entity_id: str | None = Field(default=None, max_length=500)
    idp_sso_url: str | None = Field(default=None, max_length=1000)
    idp_certificate_pem: str | None = Field(default=None, max_length=10_000)

    @model_validator(mode="after")
    def complete(self) -> "ConnectionIn":
        need = ("issuer", "client_id", "client_secret") if self.protocol == "oidc" else ("idp_entity_id", "idp_sso_url", "idp_certificate_pem")  # fmt: skip
        if missing := [n for n in need if not getattr(self, n)]:
            raise ValueError(f"{missing[0]} is required")
        return self


class StartIn(Strict):
    email: EmailStr
    reauthenticate: bool = False  # ask the provider for a fresh sign-in, before a critical action


def view(c: SsoConnection) -> dict[str, Any]:
    base = get_settings().api_base_url.rstrip("/")
    urls = {"callback_url": f"{base}/api/v1/auth/sso/oidc/callback"} if c.protocol == "oidc" else {"acs_url": f"{base}/api/v1/auth/sso/saml/{c.id}/acs", "entity_id": f"{base}/api/v1/auth/sso/saml/{c.id}/metadata"}  # fmt: skip
    return {"id": str(c.id), "protocol": c.protocol, "display_name": c.display_name, "email_domain": c.email_domain, "default_role": c.default_role, "enabled": c.enabled, "issuer": c.config_json.get("issuer") or c.config_json.get("idp_entity_id"), "created_at": c.created_at, **urls}  # fmt: skip


async def _get_json(url: str) -> dict[str, Any]:
    try:
        async with GuardedClient(timeout=5) as client:
            reply = await client.get(url)
            reply.raise_for_status()
            return reply.json()
    except SsrfBlocked as exc:
        raise ApiError(422, "SSRF_TARGET_BLOCKED", "The identity provider address is not a public https address.") from exc  # fmt: skip
    except Exception as exc:
        raise ApiError(502, "IDP_UNAVAILABLE", "The identity provider did not answer correctly.") from exc


@router.get("/sso/connections")
async def listing(_: Allow("org:read"), db: TenantDb):
    return envelope([view(c) for c in (await db.execute(select(SsoConnection).order_by(SsoConnection.created_at))).scalars()])  # fmt: skip


@router.post("/sso/connections", status_code=201)
async def create(body: ConnectionIn, p: Allow("org:update"), db: TenantDb):
    check_fresh_mfa(p)
    domain = body.email_domain.strip().lower()
    owned = (await db.execute(select(Domain.id).where(Domain.domain_name == domain, Domain.verification_status == "verified"))).first()  # fmt: skip
    if owned is None:  # otherwise anyone could route another company's staff to their own login page
        raise ApiError(403, "DOMAIN_NOT_VERIFIED", "Verify this email domain first.")
    if (await db.execute(select(SsoConnection.id).where(SsoConnection.email_domain == domain))).first():
        raise ApiError(409, "SSO_DOMAIN_EXISTS", "This domain already has a sign-in connection.")
    if body.protocol == "oidc":
        issuer = (body.issuer or "").rstrip("/")
        found = await _get_json(f"{issuer}/.well-known/openid-configuration")
        if found.get("issuer", "").rstrip("/") != issuer:
            raise invalid("The provider reports a different issuer.", field="issuer")
        config = {"issuer": found["issuer"], "client_id": body.client_id, **{k: found[k] for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")}}  # fmt: skip
    else:
        try:
            await check_url(body.idp_sso_url or "")
            from cryptography import x509

            x509.load_pem_x509_certificate((body.idp_certificate_pem or "").encode())
        except SsrfBlocked as exc:
            raise ApiError(422, "SSRF_TARGET_BLOCKED", "Use the provider's public https address.") from exc
        except ValueError as exc:
            raise invalid("The certificate is not valid PEM.", field="idp_certificate_pem") from exc
        config = {"idp_entity_id": body.idp_entity_id, "idp_sso_url": body.idp_sso_url, "idp_certificate_pem": body.idp_certificate_pem}  # fmt: skip
    row = SsoConnection(id=uuid.uuid4(), organization_id=p.org_id, protocol=body.protocol, display_name=body.display_name, email_domain=domain, default_role=body.default_role, config_json=config, enabled=True)  # fmt: skip
    if body.client_secret:
        row.encrypted_credentials = await seal(db, p.org_id, body.client_secret, f"sso_connections:{row.id}")
    db.add(row)
    await db.flush()
    await audit(db, "sso.connection.created", "sso_connection", row.id, **p.actor, details={"protocol": body.protocol, "domain": domain})  # fmt: skip
    return envelope(view(row))


@router.delete("/sso/connections/{connection_id}")
async def remove(connection_id: uuid.UUID, p: Allow("org:update"), db: TenantDb):
    check_fresh_mfa(p)
    row = await db.get(SsoConnection, connection_id)
    if row is None:
        raise not_found("Connection")
    await db.delete(row)
    await audit(db, "sso.connection.deleted", "sso_connection", connection_id, **p.actor)
    return envelope({"deleted": True})


@router.post("/auth/sso/start", dependencies=[Depends(limit_ip("sso_start", 20, 60))])
async def start(body: StartIn, response: Response):
    domain = body.email.rsplit("@", 1)[1].lower()
    async with db_session(lookup_email=domain) as db:
        c = (await db.execute(select(SsoConnection).where(SsoConnection.email_domain == domain, SsoConnection.enabled).order_by(SsoConnection.created_at).limit(1))).scalar_one_or_none()  # fmt: skip
    if c is None:
        raise ApiError(404, "SSO_NOT_CONFIGURED", "Single sign-on is not set up for this email domain. Use your password.")  # fmt: skip
    state, bind = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    keep = {"connection": str(c.id), "bind": hashlib.sha256(bind.encode()).hexdigest()}
    if c.protocol == "oidc":
        keep |= {"verifier": secrets.token_urlsafe(64), "nonce": secrets.token_urlsafe(24)}
        challenge = base64.urlsafe_b64encode(hashlib.sha256(keep["verifier"].encode()).digest()).rstrip(b"=").decode()
        query = {"response_type": "code", "client_id": c.config_json["client_id"], "redirect_uri": view(c)["callback_url"], "scope": "openid email profile", "state": state, "nonce": keep["nonce"], "code_challenge": challenge, "code_challenge_method": "S256", "login_hint": body.email}  # fmt: skip
        if body.reauthenticate:
            query |= {"prompt": "login", "max_age": "0"}
        target = c.config_json["authorization_endpoint"]
    else:
        keep["request_id"] = f"_{uuid.uuid4().hex}"
        force = ' ForceAuthn="true"' if body.reauthenticate else ""
        xml = f'<samlp:AuthnRequest xmlns:samlp="{SAML}protocol" xmlns:saml="{SAML}assertion" ID="{keep["request_id"]}" Version="2.0"{force} IssueInstant="{utcnow():%Y-%m-%dT%H:%M:%SZ}" AssertionConsumerServiceURL="{view(c)["acs_url"]}" ProtocolBinding="{SAML}bindings:HTTP-POST"><saml:Issuer>{view(c)["entity_id"]}</saml:Issuer></samlp:AuthnRequest>'  # fmt: skip
        packer = zlib.compressobj(wbits=-15)
        query = {"SAMLRequest": base64.b64encode(packer.compress(xml.encode()) + packer.flush()).decode(), "RelayState": state}  # fmt: skip
        target = c.config_json["idp_sso_url"]
    await get_redis().set(f"sso_state:{state}", json.dumps(keep), ex=STATE_TTL)
    # The SAML answer arrives as a cross-site POST, which only carries SameSite=None cookies.
    secure = get_settings().cookie_secure
    response.set_cookie(BIND, bind, max_age=STATE_TTL, httponly=True, secure=secure, samesite="none" if c.protocol == "saml" and secure else "lax", path="/api/v1/auth/sso")  # fmt: skip
    return envelope({"redirect_url": f"{target}{'&' if '?' in target else '?'}{urlencode(query)}"})


async def _take_state(request: Request, state: str) -> tuple[dict[str, str], SsoConnection]:
    raw = await get_redis().getdel(f"sso_state:{state}") if len(state) < 200 else None
    keep = json.loads(raw) if raw else None
    bind = hashlib.sha256(request.cookies.get(BIND, "").encode()).hexdigest()
    if keep is None or not secrets.compare_digest(keep["bind"], bind):
        raise ApiError(400, "SSO_STATE_INVALID", "This sign-in attempt has expired. Start again.")
    async with db_session(lookup_hash=keep["connection"]) as db:
        c = await db.get(SsoConnection, uuid.UUID(keep["connection"]))
    if c is None or not c.enabled:
        raise ApiError(400, "SSO_STATE_INVALID", "This sign-in connection is switched off.")
    return keep, c


def _failed(code: str) -> RedirectResponse:
    return RedirectResponse(f"{get_settings().frontend_origin}/login?sso_error={code}", 303)


@router.get("/auth/sso/oidc/callback", dependencies=[Depends(limit_ip("sso_callback", 30, 60))])
async def oidc_callback(request: Request, state: str = "", code: str = "", error: str = ""):
    try:
        keep, c = await _take_state(request, state)
        if error or not code or c.protocol != "oidc":
            raise ApiError(400, "SSO_REFUSED", "The identity provider refused the sign-in.")
        claims = await _exchange(c, code, keep)
        email = str(claims.get("email", "")).lower()
        if claims.get("email_verified") is False:
            raise ApiError(403, "SSO_EMAIL_UNVERIFIED", "The identity provider has not verified this email.")
        mfa = bool({"mfa", "otp", "hwk", "swk", "fido"} & set(claims.get("amr") or []))
        signed_in = claims.get("auth_time")
        at = datetime.fromtimestamp(signed_in, UTC) if isinstance(signed_in, int) else None
        return await _finish(request, c, email, str(claims.get("name") or email), mfa, at)
    except ApiError as exc:
        return _failed(exc.code)


async def _exchange(c: SsoConnection, code: str, keep: dict[str, str]) -> dict[str, Any]:
    secret = decrypt_secret(c.encrypted_credentials, f"sso_connections:{c.id}")
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": view(c)["callback_url"], "client_id": c.config_json["client_id"], "client_secret": secret, "code_verifier": keep["verifier"]}  # fmt: skip
    try:
        async with GuardedClient(timeout=8) as client:
            reply = await client.post(c.config_json["token_endpoint"], data=form)
            reply.raise_for_status()
            token = reply.json()["id_token"]
        keys = jwt.PyJWKSet.from_dict(await _get_json(c.config_json["jwks_uri"]))
        header = jwt.get_unverified_header(token)
        if header.get("alg") not in ("RS256", "ES256", "PS256", "EdDSA"):
            raise ValueError("algorithm")
        key = next(k for k in keys.keys if k.key_id == header.get("kid") or len(keys.keys) == 1)
        claims = jwt.decode(token, key.key, algorithms=[header["alg"]], audience=c.config_json["client_id"], issuer=c.config_json["issuer"], leeway=60, options={"require": ["exp", "iat", "sub"]})  # fmt: skip
        if not secrets.compare_digest(str(claims.get("nonce", "")), keep["nonce"]):
            raise ValueError("nonce")
        return claims
    except ApiError:
        raise
    except Exception as exc:
        raise ApiError(400, "SSO_TOKEN_INVALID", "The identity provider's answer could not be verified.") from exc


@router.post("/auth/sso/saml/{connection_id}/acs", dependencies=[Depends(limit_ip("sso_callback", 30, 60))])
async def saml_acs(connection_id: uuid.UUID, request: Request, SAMLResponse: Annotated[str, Form(max_length=500_000)], RelayState: Annotated[str, Form(max_length=200)] = ""):  # noqa: N803  # fmt: skip
    try:
        keep, c = await _take_state(request, RelayState)
        if c.protocol != "saml" or c.id != connection_id:
            raise ApiError(400, "SSO_STATE_INVALID", "This sign-in attempt has expired. Start again.")
        email, name, mfa, at = read_assertion(c, base64.b64decode(SAMLResponse), keep["request_id"])
        return await _finish(request, c, email, name, mfa, at)
    except ApiError as exc:
        return _failed(exc.code)


def read_assertion(c: SsoConnection, raw: bytes, request_id: str) -> tuple[str, str, bool, datetime | None]:
    """Read only the element that the signature covers; anything else in the document is ignored."""
    from defusedxml.ElementTree import fromstring
    from signxml import SignatureConfiguration, XMLVerifier

    ns = {"p": f"{SAML}protocol", "a": f"{SAML}assertion"}
    try:
        fromstring(raw, forbid_dtd=True)  # refuses DTDs and entities before lxml sees the document
        config = SignatureConfiguration(location=".//")
        signed = XMLVerifier().verify(raw, x509_cert=c.config_json["idp_certificate_pem"], expect_config=config).signed_xml  # fmt: skip
        if signed.tag == f"{{{ns['p']}}}Response":
            status = signed.find("p:Status/p:StatusCode", ns)
            if status is None or not status.get("Value", "").endswith(":Success"):
                raise ValueError("status")
            found = signed.findall("a:Assertion", ns)
            if len(found) != 1:
                raise ValueError("one assertion expected")
            assertion = found[0]
        elif signed.tag == f"{{{ns['a']}}}Assertion":
            assertion = signed
        else:
            raise ValueError("unexpected signed element")
        urls, now, skew = view(c), utcnow(), timedelta(seconds=90)

        def at(value: str) -> datetime:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))

        if assertion.findtext("a:Issuer", "", ns).strip() != c.config_json["idp_entity_id"]:
            raise ValueError("issuer")
        conditions = assertion.find("a:Conditions", ns)
        if at(conditions.get("NotBefore")) - skew > now or at(conditions.get("NotOnOrAfter")) + skew <= now:
            raise ValueError("time")
        if urls["entity_id"] not in [x.text.strip() for x in conditions.findall("a:AudienceRestriction/a:Audience", ns)]:  # fmt: skip
            raise ValueError("audience")
        confirm = assertion.find("a:Subject/a:SubjectConfirmation/a:SubjectConfirmationData", ns)
        if confirm.get("Recipient") != urls["acs_url"] or confirm.get("InResponseTo") != request_id or at(confirm.get("NotOnOrAfter")) + skew <= now:  # fmt: skip
            raise ValueError("confirmation")
        values = {x.get("Name", "").rsplit("/", 1)[-1].lower(): x.findtext("a:AttributeValue", "", ns) for x in assertion.findall("a:AttributeStatement/a:Attribute", ns)}  # fmt: skip
        email = (values.get("email") or values.get("emailaddress") or values.get("mail") or assertion.findtext("a:Subject/a:NameID", "", ns)).strip().lower()  # fmt: skip
        context = assertion.findtext("a:AuthnStatement/a:AuthnContext/a:AuthnContextClassRef", "", ns)
        statement = assertion.find("a:AuthnStatement", ns)
        signed_in = at(statement.get("AuthnInstant")).astimezone(UTC) if statement is not None and statement.get("AuthnInstant") else None
        return email, values.get("displayname") or values.get("name") or email, "multifactor" in context.lower().replace("-", ""), signed_in  # fmt: skip
    except Exception as exc:
        raise ApiError(400, "SSO_ASSERTION_INVALID", "The identity provider's answer could not be verified.") from exc


@router.get("/auth/sso/saml/{connection_id}/metadata")
async def metadata(connection_id: uuid.UUID):
    async with db_session(lookup_hash=str(connection_id)) as db:
        c = await db.get(SsoConnection, connection_id)
    if c is None or c.protocol != "saml":
        raise not_found("Connection")
    v = view(c)
    xml = f'<?xml version="1.0"?><EntityDescriptor xmlns="{SAML}metadata" entityID="{v["entity_id"]}"><SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="{SAML}protocol"><AssertionConsumerService Binding="{SAML}bindings:HTTP-POST" Location="{v["acs_url"]}" index="0"/></SPSSODescriptor></EntityDescriptor>'  # fmt: skip
    return Response(xml, media_type="application/samlmetadata+xml")


async def _finish(request: Request, c: SsoConnection, email: str, name: str, mfa: bool, signed_in: datetime | None) -> RedirectResponse:
    if "@" not in email or email.rsplit("@", 1)[1] != c.email_domain:
        raise ApiError(403, "SSO_DOMAIN_MISMATCH", "This account does not belong to the connected email domain.")
    org = c.organization_id
    async with db_session(lookup_email=email) as db:
        user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
        if user is not None and user.is_platform_admin:
            raise ApiError(403, "SSO_NOT_ALLOWED", "Platform operators must sign in with a password.")
        if user is not None and user.status in ("suspended", "deleted"):
            raise ApiError(403, "SSO_NOT_ALLOWED", "This account is not active.")
        if user is None:
            user = User(id=uuid.uuid4(), email=email, full_name=name[:150], password_hash=hash_password(secrets.token_urlsafe(48)), status="active", primary_organization_id=org)  # fmt: skip
            db.add(user)
            await db.flush()
        await set_context(db, user_id=user.id, org_id=org)
        if user.status != "active":
            user.status = "active"
        if (await db.execute(select(UserRole.role_id).where(UserRole.user_id == user.id, UserRole.organization_id == org))).first() is None:  # fmt: skip
            role = (await db.execute(select(Role).where(Role.name == c.default_role, Role.organization_id.is_(None)))).scalar_one()  # fmt: skip
            db.add(UserRole(organization_id=org, user_id=user.id, role_id=role.id))
            await audit(db, "org.member.joined", "user", user.id, org_id=org, actor_id=user.id, details={"via": "sso", "role": role.name})  # fmt: skip
    # The provider may have checked the second step hours ago. Without its word on when, it does not count as fresh.
    mfa_at = min(signed_in, utcnow()) if mfa and signed_in else None
    family = uuid.uuid4()
    # One company's identity provider must not open the door to another workspace of the same person.
    await get_redis().set(f"sso_family:{family}", str(org), ex=get_settings().refresh_token_expire_days * 86400)
    _, refresh = await start_session(user.id, org, _agent(request), mfa=mfa, mfa_at=mfa_at, family=family)
    reply = RedirectResponse(f"{get_settings().frontend_origin}/sso-complete", 303)
    set_cookies(reply, refresh)
    reply.delete_cookie(BIND, path="/api/v1/auth/sso")
    return reply
