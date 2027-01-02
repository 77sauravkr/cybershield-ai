"""Groups of accounts that seem to pass money on for somebody else: circles, chains, and shared devices.

It sees only this organisation's transactions. A ring that crosses to another bank shows here up to the point where it leaves.
A group is a lead for a person to check, and is never called proven."""

import json
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, text

from app.core.context import utcnow
from app.core.security import sha256_hex
from app.db.models import MuleCluster, SecurityEvent, TransactionMetadata
from app.db.session import db_session
from app.ml.rules_hybrid import severity_for
from app.modules.intelligence_hub.alerts import after_alerts, raise_alert

MIN_AMOUNT = 10_000
KEEPS = 0.8  # a pass-through account sends on at least this share of what it got
PASS_WITHIN = timedelta(hours=24)
HUB = 50  # more partners than this is a shop or a salary account, not a mule
DEVICE_ACCOUNTS, ADDRESS_ACCOUNTS = 3, 5
MAX_ROWS, MAX_NODES = 50_000, 60


@dataclass
class Flow:
    amount: float = 0.0
    count: int = 0
    first: datetime | None = None
    last: datetime | None = None
    steps: list[tuple[datetime, float]] = field(default_factory=list)


@dataclass
class Found:
    kind: str
    nodes: list[str]
    hops: int
    score: float
    reason: str


Flows = dict[tuple[str, str], Flow]


def build(rows: list[tuple[str, str, float, datetime]]) -> Flows:
    flows: Flows = defaultdict(Flow)
    for payer, payee, amount, at in rows:
        if payer != payee:
            f = flows[payer, payee]
            f.amount, f.count, f.steps = f.amount + amount, f.count + 1, [*f.steps, (at, amount)]
            f.first, f.last = min(f.first or at, at), max(f.last or at, at)
    return flows


def find(flows: Flows, devices: dict[str, set[str]], addresses: dict[str, set[str]]) -> list[Found]:
    """Every step must come after the one before it and carry most of the money on; otherwise shared shops look like rings."""
    out, into = defaultdict(list), defaultdict(list)
    for (a, b), f in flows.items():
        out[a].append((b, f))
        into[b].append((a, f))
    found: list[Found] = []

    def onward(frm: str, got_at: datetime, got: float) -> list[tuple[str, datetime, float]]:
        """Who received most of `got` from `frm` soon after it arrived."""
        if len(into[frm]) > HUB or len(out[frm]) > HUB:
            return []
        result = []
        for to, f in out[frm]:
            later = [(t, v) for t, v in f.steps if got_at < t <= got_at + PASS_WITHIN]
            total = sum(v for _, v in later)
            if later and KEEPS * got <= total <= 1.05 * got:
                result.append((to, min(t for t, _ in later), total))
        return result

    chains: set[tuple[str, ...]] = set()
    for (a, b), f in flows.items():
        for at, amount in f.steps:
            if amount < MIN_AMOUNT:
                continue
            for c, t2, v2 in onward(b, at, amount):
                if c == a:
                    found.append(Found("circle", [a, b], 2, 84, f"Money went from {a} to {b} and came back within a day"))
                    continue
                longer = onward(c, t2, v2)
                for d, _, _ in longer:
                    if d == a:
                        found.append(Found("circle", [a, b, c], 3, 90, f"Money went round {a}, {b} and {c} and came back"))
                    elif d != b:
                        chains.add((a, b, c, d))
                if not longer:
                    chains.add((a, b, c))
    chains = {c for c in chains if not any(c != o and len(o) > len(c) and (o[: len(c)] == c or o[-len(c) :] == c) for o in chains)}
    for chain in chains:
        found.append(Found("chain", list(chain), len(chain) - 1, 80 if len(chain) == 4 else 72, f"Most of the money was passed on within a day through {' to '.join(chain)}"))  # fmt: skip

    parties = {n for pair in flows for n in pair}
    for shared, least, kind, score, words in ((devices, DEVICE_ACCOUNTS, "device", 82, "one device"), (addresses, ADDRESS_ACCOUNTS, "address", 58, "one network address")):  # fmt: skip
        for accounts in shared.values():
            here = sorted(accounts & parties)
            if not least <= len(here) <= HUB:
                continue
            members = set(here)
            # Sharing alone can be a family. It counts when these accounts also pay each other or the same outsider.
            inside = [p for p in flows if p[0] in members and p[1] in members]
            common = [b for b in parties - members if len({a for a, _ in into[b]} & members) >= least]
            if inside or common:
                found.append(Found(kind, here + sorted(common)[:5], 1, score, f"{len(here)} accounts that share {words} " + ("pay each other" if inside else "pay the same account")))  # fmt: skip
    return found


def merge(found: list[Found], flows: Flows) -> list[dict[str, Any]]:
    """Findings that share an account belong to one group."""
    parent: dict[str, str] = {}

    def root(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for f in found:
        for n in f.nodes[1:]:
            parent[root(n)] = root(f.nodes[0])
    groups: dict[str, list[Found]] = defaultdict(list)
    for f in found:
        groups[root(f.nodes[0])].append(f)
    clusters = []
    for items in groups.values():
        unique = {(f.kind, tuple(f.nodes)): f for f in items}
        best = sorted({f.kind: f.score for f in sorted(unique.values(), key=lambda f: f.score)}.values(), reverse=True)
        nodes = sorted({n for f in items for n in f.nodes})[:MAX_NODES]
        edges: list[dict[str, Any]] = [{"from": a, "to": b, "amount": round(f.amount, 2), "count": f.count, "first": f.first, "last": f.last} for (a, b), f in flows.items() if a in nodes and b in nodes]  # fmt: skip
        if not edges:
            continue
        clusters.append({
            "nodes": nodes, "edges": edges, "hops": max(f.hops for f in items), "score": min(99.0, best[0] + 0.15 * sum(best[1:])), "total": round(sum(e["amount"] for e in edges), 2),
            "signals": [{"kind": f.kind, "reason": f.reason} for f in sorted(unique.values(), key=lambda f: -f.score)][:12], "first": min(e["first"] for e in edges), "last": max(e["last"] for e in edges),
        })  # fmt: skip
    return clusters


async def scan(org_id: uuid.UUID, hours: int = 72) -> dict[str, int]:
    since, new, raised = utcnow() - timedelta(hours=hours), 0, []
    t, e = TransactionMetadata, SecurityEvent
    async with db_session(org_id=org_id) as db:
        await db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 13))"), {"k": f"mules:{org_id}"})
        rows = (await db.execute(select(t.account_pseudonym, t.beneficiary_pseudonym, t.amount, t.occurred_at, t.is_synthetic).where(t.occurred_at >= since, t.beneficiary_pseudonym.is_not(None)).order_by(t.occurred_at.desc()).limit(MAX_ROWS))).all()  # fmt: skip
        flows = build([(a, b, float(v), at) for a, b, v, at, _ in reversed(rows)])
        synthetic = {n for a, b, _, _, s in rows if s for n in (a, b)}
        devices: dict[str, set[str]] = defaultdict(set)
        addresses: dict[str, set[str]] = defaultdict(set)
        seen = (await db.execute(select(e.actor_ref, e.device_fingerprint_hash, e.source_ip).where(e.source_engine == "bankshield", e.occurred_at >= since, e.event_type.in_(["login_success", "session_created"])).distinct().limit(MAX_ROWS))).all()  # fmt: skip
        for who, device, address in seen:
            if device:
                devices[device].add(who)
            if address:
                addresses[str(address)].add(who)
        m = MuleCluster
        recent = (await db.execute(select(m).where(m.last_seen_at >= since - timedelta(days=7)))).scalars().all()
        for c in merge(find(flows, devices, addresses), flows):
            nodes = set(c["nodes"])
            # A group grows over time. Half of its accounts in common makes it the same group, also after a person decided on it.
            same = next((r for r in recent if len(nodes & set(r.node_refs)) >= 0.5 * min(len(nodes), len(r.node_refs))), None)
            edges = json.loads(json.dumps(c["edges"], default=str))
            if same:
                grown = len(nodes - set(same.node_refs)) > 0
                same.node_refs, same.edges, same.shared_signals = sorted(nodes | set(same.node_refs))[:MAX_NODES], edges, c["signals"]
                same.hops, same.total_amount, same.last_seen_at = max(same.hops, c["hops"]), c["total"], c["last"]
                same.risk_score = max(float(same.risk_score), c["score"])
                if not grown or same.status != "open":
                    continue
                row = same
            else:
                digest = sha256_hex("|".join(sorted(nodes)) + c["first"].isoformat())
                row = m(id=uuid.uuid4(), organization_id=org_id, cluster_hash=digest, hops=c["hops"], node_refs=sorted(nodes), edges=edges, shared_signals=c["signals"], total_amount=c["total"], risk_score=c["score"], status="open", export_status="none", first_seen_at=c["first"], last_seen_at=c["last"], is_synthetic=bool(nodes & synthetic))  # fmt: skip
                db.add(row)
                await db.flush()
                recent.append(row)
                new += 1
            busiest = max(nodes, key=lambda n: sum(x["amount"] for x in c["edges"] if n in (x["from"], x["to"])))
            raised.append(await raise_alert(
                db, org_id, engine="fraudsense", rule="FS_MULE_RING", target=f"ring:{row.id}", title=f"Possible mule ring: {len(nodes)} accounts, INR {c['total']:,.0f}", description="; ".join(s["reason"] for s in c["signals"][:3]) + ".",
                score=c["score"], confidence=0.7, severity=severity_for(c["score"]), at=min(c["last"], utcnow()), synthetic=row.is_synthetic, window=86400,
                explanation={"rule_hits": [{"code": f"FS_MULE_{s['kind'].upper()}", "score": c["score"], "reason": s["reason"]} for s in c["signals"][:5]], "actor_ref": busiest, "cluster_id": str(row.id)},
            ))  # fmt: skip
    await after_alerts(org_id, [r for r in raised if r])
    return {"transactions": len(rows), "new": new, "updated": len(raised) - new}


async def sweep(org_id: uuid.UUID) -> None:
    await scan(org_id)
