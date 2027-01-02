"""Carries out an approved action directly in the customer's identity provider or firewall.

Only called after a second person approved. Every address is fixed or checked, and each tool gets only the actions it knows."""

import asyncio
import ipaddress
import json
from typing import Any
from urllib.parse import quote

import httpx

from app.core.security import decrypt_secret
from app.core.ssrf_guard import GuardedClient, is_public_ip
from app.db.models import Integration

ACCOUNT = frozenset({"revoke_sessions", "disable_account"})
SUPPORTS: dict[str, frozenset[str]] = {
    "okta": ACCOUNT | {"force_password_reset"}, "entra": ACCOUNT, "cloudflare": frozenset({"block_ip"}), "aws_waf": frozenset({"block_ip"}),
}  # fmt: skip


class Refused(Exception):
    """The other system said no, or the target cannot be used. The text is safe to show."""


def supported(provider: str, playbook: str) -> bool:
    return provider not in SUPPORTS or playbook in SUPPORTS[provider]


def secrets_of(sink: Integration) -> dict[str, str]:
    return json.loads(decrypt_secret(sink.encrypted_credentials, f"integrations:{sink.id}")) if sink.encrypted_credentials else {}


def public_address(target: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Blocking a private or reserved address at the edge would cut off the customer's own systems."""
    address = ipaddress.ip_address(target)
    if not is_public_ip(target):
        raise Refused("only public addresses can be blocked at the edge")
    return address


async def _call(client: httpx.AsyncClient, method: str, url: str, ok: tuple[int, ...] = (200, 201, 204), **kwargs: Any) -> httpx.Response:
    reply = await client.request(method, url, **kwargs)
    if reply.status_code not in ok:
        hint = {401: "it did not accept our login", 403: "our login may not do this", 404: "it does not know this account", 429: "it asked us to slow down"}.get(reply.status_code)  # fmt: skip
        raise Refused(f"HTTP {reply.status_code}{': ' + hint if hint else ''}")
    return reply


async def okta(sink: Integration, playbook: str, target: str) -> None:
    base, user = f"{sink.config_json['org_url'].rstrip('/')}/api/v1/users", quote(target, safe="")
    async with GuardedClient(timeout=10, headers={"Authorization": f"SSWS {secrets_of(sink)['api_token']}", "Accept": "application/json"}) as c:
        if playbook == "revoke_sessions":
            await _call(c, "DELETE", f"{base}/{user}/sessions?oauthTokens=true")
        elif playbook == "disable_account":
            await _call(c, "POST", f"{base}/{user}/lifecycle/suspend")
        else:
            await _call(c, "POST", f"{base}/{user}/lifecycle/expire_password")


async def entra_token(client: httpx.AsyncClient, sink: Integration) -> str:
    form = {"grant_type": "client_credentials", "client_id": sink.config_json["client_id"], "client_secret": secrets_of(sink)["client_secret"], "scope": "https://graph.microsoft.com/.default"}  # fmt: skip
    reply = await _call(client, "POST", f"https://login.microsoftonline.com/{sink.config_json['tenant_id']}/oauth2/v2.0/token", data=form)
    return reply.json()["access_token"]


async def entra(sink: Integration, playbook: str, target: str) -> None:
    async with GuardedClient(timeout=10) as c:
        headers = {"Authorization": f"Bearer {await entra_token(c, sink)}"}
        url = f"https://graph.microsoft.com/v1.0/users/{quote(target, safe='')}"
        if playbook == "disable_account":
            await _call(c, "PATCH", url, json={"accountEnabled": False}, headers=headers)
        await _call(c, "POST", f"{url}/revokeSignInSessions", json={}, headers=headers)


async def cloudflare(sink: Integration, _: str, target: str) -> None:
    address = public_address(target)
    body = {"mode": "block", "configuration": {"target": "ip6" if address.version == 6 else "ip", "value": str(address)}, "notes": "CYBERSHIELD AI, approved containment"}  # fmt: skip
    url = f"https://api.cloudflare.com/client/v4/accounts/{sink.config_json['account_id']}/firewall/access_rules/rules"
    async with GuardedClient(timeout=10, headers={"Authorization": f"Bearer {secrets_of(sink)['api_token']}"}) as c:
        reply = await c.post(url, json=body)
        if reply.status_code in (400, 409) and "duplicate" in reply.text.lower():
            return  # already blocked
        if reply.status_code >= 300:
            raise Refused(f"HTTP {reply.status_code}")


def _waf_block(config: dict[str, Any], cidr: str) -> None:
    from app.modules.integrations.aws import session_for

    client = session_for(config["role_arn"], config["external_id"], config["region"]).client("wafv2")
    which = {"Name": config["ip_set_name"], "Id": config["ip_set_id"], "Scope": config["scope"]}
    for attempt in range(3):  # somebody else may change the list at the same moment; the lock token notices
        current = client.get_ip_set(**which)
        addresses = set(current["IPSet"]["Addresses"])
        if cidr in addresses:
            return
        try:
            client.update_ip_set(**which, Addresses=sorted(addresses | {cidr}), LockToken=current["LockToken"])
            return
        except client.exceptions.WAFOptimisticLockException:
            if attempt == 2:
                raise


async def aws_waf(sink: Integration, _: str, target: str) -> None:
    address = public_address(target)
    try:
        await asyncio.wait_for(asyncio.to_thread(_waf_block, sink.config_json, f"{address}/{address.max_prefixlen}"), 20)
    except Exception as exc:  # botocore raises many types
        raise Refused(f"AWS refused: {type(exc).__name__}") from exc


ADAPTERS = {"okta": okta, "entra": entra, "cloudflare": cloudflare, "aws_waf": aws_waf}


async def check(sink: Integration) -> str | None:
    """For the Test button: proves the login without changing anything. Returns what is wrong."""
    try:
        if sink.provider_name == "okta":
            async with GuardedClient(timeout=10, headers={"Authorization": f"SSWS {secrets_of(sink)['api_token']}"}) as c:
                await _call(c, "GET", f"{sink.config_json['org_url'].rstrip('/')}/api/v1/users/me")
        elif sink.provider_name == "entra":
            async with GuardedClient(timeout=10) as c:
                await entra_token(c, sink)
        elif sink.provider_name == "cloudflare":
            async with GuardedClient(timeout=10, headers={"Authorization": f"Bearer {secrets_of(sink)['api_token']}"}) as c:
                await _call(c, "GET", "https://api.cloudflare.com/client/v4/user/tokens/verify")
        else:
            from app.modules.integrations.aws import session_for

            config = sink.config_json
            await asyncio.wait_for(asyncio.to_thread(session_for, config["role_arn"], config["external_id"], config["region"]), 10)
    except Refused as exc:
        return str(exc)
    except Exception as exc:
        return f"No answer ({type(exc).__name__})"
    return None
