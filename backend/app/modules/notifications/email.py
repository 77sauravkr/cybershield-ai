"""Outgoing mail. Bodies carry titles and links only, never event details."""

import asyncio
import json
import logging
import smtplib
from email.message import EmailMessage
from html import escape

from app.core.config import get_settings
from app.core.context import utcnow
from app.core.redis import get_redis

log = logging.getLogger("cybershield.email")
_background: set[asyncio.Task] = set()

_HTML = """<!doctype html><html><body style="background:#070B14;padding:24px;font-family:Arial,sans-serif">
<div style="max-width:520px;margin:auto;background:#0D1424;border:1px solid #1E293B;border-radius:8px;padding:24px;color:#F8FAFC">
<p style="color:#38BDF8;font-weight:bold;margin:0 0 16px">CYBERSHIELD AI</p><h1 style="font-size:18px">{title}</h1>
<p style="color:#CBD5E1;line-height:1.5">{body}</p>{button}</div></body></html>"""


def _smtp_send(message: EmailMessage) -> None:
    s = get_settings()
    with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as client:
        if s.smtp_starttls:
            client.starttls()
        if s.smtp_username:
            client.login(s.smtp_username, s.smtp_password)
        client.send_message(message)


async def send_email(to: str, subject: str, body: str, link: str | None = None) -> None:
    """Raises on failure so queue workers can retry."""
    s = get_settings()
    subject = " ".join(subject.split())
    if s.email_backend == "outbox":
        entry = json.dumps({"to": to, "subject": subject, "body": body, "link": link, "at": utcnow().isoformat()})
        await get_redis().lpush("email:outbox", entry)  # type: ignore[misc]
        await get_redis().ltrim("email:outbox", 0, 499)  # type: ignore[misc]
        return
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = s.email_from, to, subject
    message.set_content(body + (f"\n\n{link}" if link else ""))
    button = f'<p><a href="{escape(link)}" style="background:#38BDF8;color:#070B14;padding:10px 16px;border-radius:6px;text-decoration:none">Open</a></p>' if link else ""  # fmt: skip
    message.add_alternative(_HTML.format(title=escape(subject), body=escape(body), button=button), subtype="html")
    await asyncio.to_thread(_smtp_send, message)


async def _with_retries(to: str, subject: str, body: str, link: str | None) -> None:
    for delay in (0, 2, 10, 30):
        await asyncio.sleep(delay)
        try:
            return await send_email(to, subject, body, link)
        except (OSError, smtplib.SMTPException) as exc:
            log.warning("account_email_failed", extra={"fields": {"error": type(exc).__name__}})


async def send_account_email(to: str, subject: str, body: str, link: str | None = None) -> None:
    """Sign-up, reset and invitation mail: the request does not wait for the mail server."""
    if get_settings().email_backend == "outbox":
        return await send_email(to, subject, body, link)
    task = asyncio.create_task(_with_retries(to, subject, body, link))
    _background.add(task)
    task.add_done_callback(_background.discard)
