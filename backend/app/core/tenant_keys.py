"""A customer's own encryption key (bring your own key) in AWS KMS.

The customer keeps the key in their AWS account and lets our role use it. If they switch it off, everything that it protects here
stops working at once, which is the point. Values keep the name of the key in their header, so several keys can be in use."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import encrypt_secret
from app.db.models import Organization


async def key_of(db: AsyncSession, org_id: uuid.UUID | None) -> str | None:
    return (await db.execute(select(Organization.encryption_key_arn).where(Organization.id == org_id))).scalar_one_or_none() if org_id else None


async def seal(db: AsyncSession, org_id: Any, plaintext: str, context: str) -> bytes:
    """Encrypt something that belongs to an organisation: with its own key if it has one, else with ours."""
    return encrypt_secret(plaintext, context, await key_of(db, org_id))
