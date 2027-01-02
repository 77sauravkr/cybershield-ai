"""What the payment check knows about an account, kept in Redis so that an answer needs no database query.

The database stays the source. A marker says when an account or beneficiary was last loaded from it; without the marker it
is loaded again. The worker adds each stored transaction, and the payment check adds each attempt at once."""

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select

from app.core.context import utcnow
from app.core.redis import get_redis
from app.db.models import BeneficiaryCooldown, TransactionMetadata
from app.db.session import db_session

DAY, KEEP_DAYS, KEEP_ROWS = 86400, 90, 1000
WARM, LIVE = 6 * 3600, 3 * DAY  # seconds: reload from the database after WARM; the data itself outlives the marker
ANY_ACCOUNT = "*"
Row = tuple[datetime, float, str]


@dataclass
class State:
    warm: bool = False
    history: dict[str, Row] = field(default_factory=dict)  # by transaction reference
    payers: set[str] = field(default_factory=set)
    inflow_2h: float = 0.0
    first_paid: datetime | None = None
    auth_risk: float = 0.0
    peer_median: float | None = None
    blocked: str | None = None
    steered: str | None = None  # signs that somebody else controls the customer's device
    flag: str | None = None  # a corporate approval warning on this payment or account


def _member(at: datetime, amount: float, channel: str, ref: str) -> str:
    return f"{at.timestamp():.3f}|{amount:.2f}|{channel}|{ref}"


def _row(member: str) -> tuple[str, Row]:
    at, amount, channel, ref = member.split("|", 3)
    return ref, (datetime.fromtimestamp(float(at), UTC), float(amount), channel)


def keys(org: Any, account: str, beneficiary: str | None) -> dict[str, str]:
    b = beneficiary or "-"
    return {
        "hist": f"fs:hist:{org}:{account}", "in": f"fs:in:{org}:{account}", "ben": f"fs:ben:{org}:{account}", "payers": f"fs:payers:{org}:{b}",
        "warm_a": f"fs:warm:{org}:a:{account}", "warm_b": f"fs:warm:{org}:b:{b}", "block": f"fs:block:{org}",
    }  # fmt: skip


async def read(org: uuid.UUID, account: str, beneficiary: str | None, channel: str, tx_ref: str, at: datetime) -> State:
    k, now = keys(org, account, beneficiary), at.timestamp()
    async with get_redis().pipeline(transaction=False) as p:
        p.mget(k["warm_a"], k["warm_b"], f"fs_peer:{org}:{channel}", f"fs:flag:{org}:tx:{tx_ref}", f"fs:flag:{org}:acct:{account}", f"cs:steered:{org}:{account}")
        p.zrangebyscore(k["hist"], now - KEEP_DAYS * DAY, now + 1)
        p.zrangebyscore(k["payers"], now - DAY, now + 1)
        p.zrangebyscore(k["in"], now - 2 * 3600, now + 1)
        p.hget(k["ben"], beneficiary or "-")
        p.hmget(k["block"], "ready", f"{ANY_ACCOUNT}|{beneficiary}", f"{account}|{beneficiary}")
        p.zrangebyscore(f"auth_risk:{org}:{account}", now - 6 * 3600, now)
        marks, hist, payers, inflow, first, block, risk = await p.execute()
    state = State(warm=bool(marks[0] and (marks[1] or not beneficiary) and block[0]))
    state.history = dict(_row(m) for m in hist)
    state.payers = set(payers)
    state.inflow_2h = sum(_row(m)[1][1] for m in inflow)
    state.first_paid = datetime.fromtimestamp(float(first), UTC) if first else None
    state.auth_risk = max((float(m.split(":")[0]) for m in risk), default=0.0)
    state.peer_median = float(marks[2]) or None if marks[2] else None
    state.flag, state.steered = marks[3] or marks[4], marks[5]
    for raw in block[1:]:
        if raw and ((rule := json.loads(raw))["until"] is None or datetime.fromisoformat(rule["until"]) > at):
            state.blocked = rule["reason"]
    return state


async def load(org: uuid.UUID, account: str, beneficiary: str | None) -> None:
    """Fill Redis from the database. Safe to repeat and to run next to the worker: every write is idempotent."""
    t, now = TransactionMetadata, utcnow()
    async with db_session(org_id=org) as db:
        since = now - timedelta(days=KEEP_DAYS)
        own = (await db.execute(select(t.occurred_at, t.amount, t.channel, t.external_tx_ref).where(t.account_pseudonym == account, t.occurred_at > since).order_by(t.occurred_at.desc()).limit(KEEP_ROWS))).all()  # fmt: skip
        firsts = (await db.execute(select(t.beneficiary_pseudonym, func.min(t.occurred_at)).where(t.account_pseudonym == account, t.beneficiary_pseudonym.is_not(None)).group_by(t.beneficiary_pseudonym).limit(5000))).all()  # fmt: skip
        received = (await db.execute(select(t.occurred_at, t.amount, t.channel, t.external_tx_ref).where(t.beneficiary_pseudonym == account, t.occurred_at > now - timedelta(hours=3)).limit(KEEP_ROWS))).all()  # fmt: skip
        payers = (await db.execute(select(t.account_pseudonym, func.max(t.occurred_at)).where(t.beneficiary_pseudonym == beneficiary, t.occurred_at > now - timedelta(days=1)).group_by(t.account_pseudonym).limit(1000))).all() if beneficiary else []  # fmt: skip
    await load_blocks(org)
    k = keys(org, account, beneficiary)
    async with get_redis().pipeline(transaction=False) as p:
        for name, rows in (("hist", own), ("in", received)):
            if rows:
                p.zadd(k[name], {_member(*r): r[0].timestamp() for r in rows})
                p.expire(k[name], LIVE)
        if firsts:
            p.hset(k["ben"], mapping={b: at.timestamp() for b, at in firsts})
            p.expire(k["ben"], LIVE)
        if payers:
            p.zadd(k["payers"], {a: at.timestamp() for a, at in payers})
            p.expire(k["payers"], 2 * DAY)
        p.set(k["warm_a"], "1", ex=WARM)
        p.set(k["warm_b"], "1", ex=WARM)
        await p.execute()


async def remember(org: uuid.UUID, rows: list[dict[str, Any]]) -> None:
    """Add transactions: {account, beneficiary, amount, channel, ref, at}."""
    if not rows:
        return
    async with get_redis().pipeline(transaction=False) as p:
        for r in rows:
            k, at = keys(org, r["account"], r["beneficiary"]), r["at"].timestamp()
            member = _member(r["at"], r["amount"], r["channel"], r["ref"])
            p.zadd(k["hist"], {member: at})
            p.zremrangebyscore(k["hist"], 0, at - KEEP_DAYS * DAY)
            p.zremrangebyrank(k["hist"], 0, -KEEP_ROWS - 1)
            p.expire(k["hist"], LIVE)
            if r["beneficiary"]:
                p.hsetnx(k["ben"], r["beneficiary"], str(at))
                p.expire(k["ben"], LIVE)
                p.zadd(k["payers"], {r["account"]: at}, gt=True)
                p.zremrangebyscore(k["payers"], 0, at - DAY)
                p.expire(k["payers"], 2 * DAY)
                received = keys(org, r["beneficiary"], None)["in"]
                p.zadd(received, {member: at})
                p.zremrangebyscore(received, 0, at - 3 * 3600)
                p.expire(received, 6 * 3600)
        await p.execute()


async def load_blocks(org: uuid.UUID) -> None:
    c = BeneficiaryCooldown
    async with db_session(org_id=org) as db:
        rows = (await db.execute(select(c).where(c.is_blocked, or_(c.cooldown_until.is_(None), c.cooldown_until > utcnow())))).scalars().all()
    rules: dict[Any, Any] = {f"{r.account_ref}|{r.beneficiary_ref}": json.dumps({"reason": r.reason, "until": r.cooldown_until.isoformat() if r.cooldown_until else None}) for r in rows}  # fmt: skip
    key = f"fs:block:{org}"
    async with get_redis().pipeline(transaction=True) as p:  # readers never see a half-written list
        p.delete(key)
        p.hset(key, mapping={"ready": "1", **rules})
        p.expire(key, WARM)
        await p.execute()


async def flag(org: uuid.UUID, tx_ref: str | None, account: str | None, reason: str) -> None:
    """Corporate approval warnings hold the payment for a day, whatever its score."""
    for key in ([f"fs:flag:{org}:tx:{tx_ref}"] if tx_ref else []) + ([f"fs:flag:{org}:acct:{account}"] if account else []):  # fmt: skip
        await get_redis().set(key, reason, ex=DAY)
