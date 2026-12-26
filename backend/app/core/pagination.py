"""Opaque keyset cursors."""

import base64
import json
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import Select, and_, or_
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ApiError


def encode(value: Any, row_id: Any) -> str:
    raw = value.isoformat() if isinstance(value, datetime) else value
    return base64.urlsafe_b64encode(json.dumps([raw, str(row_id)]).encode()).decode()


def decode(cursor: str, is_time: bool) -> tuple[Any, UUID]:
    try:
        value, row_id = json.loads(base64.urlsafe_b64decode(cursor.encode()))
        return (datetime.fromisoformat(value) if is_time else float(value)), UUID(row_id)
    except (ValueError, TypeError) as exc:
        raise ApiError(400, "INVALID_CURSOR", "The page cursor is not valid.") from exc


async def paginate(
    session: AsyncSession, stmt: Select, sort_col: Any, id_col: Any, cursor: str | None, limit: int
) -> tuple[list[Any], dict[str, Any]]:
    """Newest or highest first. `stmt` must select ORM entities; `sort_col` must not be NULL."""
    is_time = "TIMESTAMP" in str(sort_col.type).upper() or "DATETIME" in str(sort_col.type).upper()
    if cursor:
        value, row_id = decode(cursor, is_time)
        stmt = stmt.where(or_(sort_col < value, and_(sort_col == value, id_col < row_id)))
    rows = (await session.execute(stmt.order_by(sort_col.desc(), id_col.desc()).limit(limit + 1))).scalars().all()
    more = len(rows) > limit
    rows = list(rows[:limit])
    last = rows[-1] if more else None
    return rows, {
        "cursor": encode(getattr(last, sort_col.key), last.id) if last is not None else None,
        "has_more": more,
        "limit": limit,
    }
