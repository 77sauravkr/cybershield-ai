"""The caller's client certificate, as proved to the load balancer."""

from urllib.parse import unquote

from fastapi import Request

from app.core.config import get_settings


def client_fingerprint(request: Request) -> str | None:
    """The load balancer proves the caller holds the private key and passes the certificate on."""
    if not get_settings().trusted_proxy_count:
        return None
    pem = request.headers.get("x-amzn-mtls-clientcert")
    if not pem:
        return None
    from cryptography import x509
    from cryptography.hazmat.primitives.hashes import SHA256

    try:
        return x509.load_pem_x509_certificate(unquote(pem).encode()).fingerprint(SHA256()).hex()
    except ValueError:
        return None
