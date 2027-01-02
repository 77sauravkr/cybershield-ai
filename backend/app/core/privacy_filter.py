"""Edge privacy filter: refuses credentials and card data before anything is queued, stored or logged."""

import re
from typing import Any

from app.core.exceptions import ApiError

PROHIBITED_KEYS = {
    "password", "passwd", "pwd", "passphrase", "secret", "client_secret", "raw_token", "token", "access_token",
    "refresh_token", "private_key", "cvv", "cvv2", "cvc", "pan", "pin", "card_number", "cardnumber", "otp",
    "ssn", "aadhaar", "plaintext_secret", "keystrokes", "key_log", "keylog", "typed_text", "clipboard", "clipboard_text", "screen_content",
}  # fmt: skip
_DIGITS = re.compile(r"(?<![\w.-])(?:\d[ -]?){12,18}\d(?![\w.-])")


def luhn_valid(number: str) -> bool:
    total, parity = 0, len(number) % 2
    for index, char in enumerate(number):
        digit = int(char)
        if index % 2 == parity:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


def looks_like_pan(value: str) -> bool:
    for match in _DIGITS.finditer(value):
        digits = re.sub(r"\D", "", match.group())
        if 13 <= len(digits) <= 19 and len(set(digits)) > 1 and luhn_valid(digits):
            return True
    return False


def _normal(key: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower().replace("-", "_").strip()


def find_violation(payload: Any, path: str = "") -> tuple[str, str] | None:
    """Return (path, kind) of the first prohibited item. The value itself is never returned."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            here = f"{path}.{key}" if path else str(key)
            if _normal(str(key)) in PROHIBITED_KEYS:
                return here[:120], "credential_key"
            if found := find_violation(value, here):
                return found
    elif isinstance(payload, list):
        for index, value in enumerate(payload):
            if found := find_violation(value, f"{path}[{index}]"):
                return found
    elif isinstance(payload, str):
        if looks_like_pan(payload):
            return path[:120], "card_number"
    elif isinstance(payload, int) and not isinstance(payload, bool) and payload > 10**12:
        if looks_like_pan(str(payload)):
            return path[:120], "card_number"
    return None


def strip_secrets(payload: dict[str, Any], allowed: set[str]) -> dict[str, Any]:
    """Allow-list copy used for upstream breach data: anything not named is dropped."""
    return {k: v for k, v in payload.items() if k in allowed and _normal(k) not in PROHIBITED_KEYS}


def reject(kind: str, path: str, code: str) -> ApiError:
    what = "a credential field" if kind == "credential_key" else "what looks like a payment card number"
    return ApiError(422, code, f"The payload contains {what}, so it was not stored.", [{"field": path, "issue": kind}])


EMAIL = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def mask_email(address: str) -> str:
    local, _, domain = address.partition("@")
    return f"{local[:2]}{'*' * max(3, len(local) - 2)}@{domain}"


def hides_identifiers(principal: Any) -> bool:
    return "auditor_readonly" in principal.roles and principal.org_settings.get("mask_identifiers_for_auditor", True)


def mask_emails(value: Any) -> Any:
    if isinstance(value, str):
        return EMAIL.sub(lambda m: mask_email(m.group(0)), value)
    if isinstance(value, dict):
        return {k: mask_emails(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [mask_emails(v) for v in value]
    return value


def for_reader(principal: Any, value: Any) -> Any:
    """Compliance readers see masked work emails everywhere, including titles, evidence and briefs."""
    return mask_emails(value) if hides_identifiers(principal) else value
