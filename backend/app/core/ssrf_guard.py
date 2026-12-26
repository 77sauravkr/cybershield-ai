"""Outbound request guard.

Every scan, webhook and domain check goes through `GuardedClient`: the host is resolved once, every returned address
must be public, and the socket is opened to that exact address (DNS pinning), while TLS still verifies the hostname.
Redirects are never followed.
"""

import asyncio
import ipaddress
import socket
import ssl
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx

from app.core.config import get_settings

BLOCKED = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
        "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32",
        "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
    )
]  # fmt: skip


class SsrfBlocked(Exception):
    pass


def is_public_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not any(ip.version == n.version and ip in n for n in BLOCKED)


def _test_allowed(host: str, port: int) -> bool:
    settings = get_settings()
    return settings.app_env in ("development", "test") and f"{host}:{port}" in settings.ssrf_test_allow_hosts.split(",")


async def resolve_public(host: str, port: int, networks: Iterable[str] | None = None) -> str:
    """Resolve and return one address. `networks` (agent mode only) permits explicit private ranges."""
    host = host.strip("[]").rstrip(".").lower()
    if not host or host == "localhost" and not _test_allowed(host, port):
        raise SsrfBlocked("Loopback hosts are not allowed.")
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise httpcore.ConnectError(f"Could not resolve {host}") from exc
    addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
    if _test_allowed(host, port):
        return addresses[0]
    if networks is not None:
        allowed = [ipaddress.ip_network(n) for n in networks]
        for address in addresses:
            ip = ipaddress.ip_address(address)
            never = ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
            if never or not any(ip.version == n.version and ip in n for n in allowed):
                raise SsrfBlocked("The target is outside the approved private networks.")
        return addresses[0]
    # One private answer among public ones is treated as hostile (DNS rebinding).
    if not addresses or not all(is_public_ip(a) for a in addresses):
        raise SsrfBlocked("The target resolves to a private, loopback, link-local or reserved address.")
    return addresses[0]


async def check_url(url: str, *, allow_http: bool = False, networks: Iterable[str] | None = None) -> str:
    parts = urlsplit(url)
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise SsrfBlocked("The URL has an invalid port.") from exc
    host = parts.hostname or ""
    test_ok = _test_allowed(host, port)
    if parts.scheme != "https" and not (parts.scheme == "http" and (allow_http or test_ok or networks is not None)):
        raise SsrfBlocked("Only https:// targets are allowed.")
    if parts.username or parts.password:
        raise SsrfBlocked("URLs with embedded credentials are not allowed.")
    return await resolve_public(host, port, networks)


class _PinnedBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, networks: Iterable[str] | None = None) -> None:
        self._inner, self._networks = httpcore.AnyIOBackend(), networks

    async def connect_tcp(self, host: str, port: int, timeout: float | None = None, local_address: str | None = None, socket_options: Any = None) -> httpcore.AsyncNetworkStream:  # fmt: skip
        address = await resolve_public(host, port, self._networks)
        return await self._inner.connect_tcp(address, port, timeout, local_address, socket_options)

    async def connect_unix_socket(self, path: str, timeout: float | None = None, socket_options: Any = None) -> httpcore.AsyncNetworkStream:  # fmt: skip
        raise SsrfBlocked("Unix sockets are not allowed.")

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


class _GuardedTransport(httpx.AsyncHTTPTransport):
    def __init__(self, networks: Iterable[str] | None = None, verify: ssl.SSLContext | bool = True):
        super().__init__(verify=verify, trust_env=False)
        context = ssl.create_default_context() if verify is True else verify
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=context or None, max_connections=10, http1=True, network_backend=_PinnedBackend(networks)
        )


class GuardedClient(httpx.AsyncClient):
    def __init__(self, *, timeout: float = 5.0, networks: Iterable[str] | None = None, **kwargs: Any):
        super().__init__(
            transport=_GuardedTransport(networks), timeout=timeout, follow_redirects=False, trust_env=False, **kwargs
        )


async def read_capped(response: httpx.Response, limit: int = 65536) -> bytes:
    """Read at most `limit` bytes so a hostile server cannot exhaust memory."""
    chunks, size = [], 0
    async for chunk in response.aiter_bytes():
        chunks.append(chunk[: limit - size])
        size += len(chunk)
        if size >= limit:
            break
    return b"".join(chunks)
