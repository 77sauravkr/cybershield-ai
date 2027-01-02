"""Find signals from different engines that meet on one identity or asset group, and open one case for them."""

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import audit
from app.core.context import utcnow
from app.core.redis import get_redis
from app.db.models import Asset, Domain, Incident, IncidentEvidence, ThreatAlert, Vulnerability
from app.db.session import db_session
from app.modules.intelligence_hub.catalog import RULES, SYNERGY, THRESHOLD, CorrelationRule

LEVELS = ["low", "medium", "high", "critical"]
IGNORED = ("false_positive", "benign_positive", "suppressed", "resolved")


@dataclass
class Signal:
    kind: str  # "threat_alert" or "vulnerability"
    id: uuid.UUID
    engine: str
    rule: str
    score: float
    severity: str
    title: str
    at: datetime
    synthetic: bool
    incident_id: uuid.UUID | None = None
    asset_id: uuid.UUID | None = None
    actors: set[str] = field(default_factory=set)
    group: uuid.UUID | None = None

    @property
    def label(self) -> str:
        prefix = {"bankshield": "BS", "leakwatch": "LW", "api_guardian": "AG", "fraudsense": "FS", "securebank_auditor": "SBA"}.get(self.engine, "EV")  # fmt: skip
        return f"{prefix}-{str(self.id)[:8]}"


@dataclass
class Cluster:
    rule: CorrelationRule
    entity: str
    asset_id: uuid.UUID | None
    signals: list[Signal]
    confidence: float

    @property
    def engines(self) -> list[str]:
        return sorted({s.engine for s in self.signals})

    @property
    def severity(self) -> str:
        top = max(LEVELS.index(s.severity) if s.severity in LEVELS else 0 for s in self.signals)
        return LEVELS[min(3, top + (1 if len(self.engines) >= 3 else 0))]


class AssetMap:
    """Resolves any asset, account or email to the top of its asset tree."""

    def __init__(self, assets: list[Asset]):
        self.by_id = {a.id: a for a in assets}
        self.members: dict[str, uuid.UUID] = {}
        for a in assets:
            for member in a.metadata_json.get("members") or []:
                self.members[str(member).lower()] = a.id

    def root(self, asset_id: uuid.UUID | None) -> uuid.UUID | None:
        seen: set[uuid.UUID] = set()
        while asset_id in self.by_id and asset_id not in seen:
            seen.add(asset_id)  # type: ignore[arg-type]
            parent = self.by_id[asset_id].parent_asset_id  # type: ignore[index]
            if parent is None or parent not in self.by_id:
                return asset_id
            asset_id = parent
        return asset_id



async def load_signals(db: AsyncSession, since: datetime) -> tuple[list[Signal], AssetMap]:
    assets = AssetMap(list((await db.execute(select(Asset).where(Asset.archived_at.is_(None)))).scalars()))
    domains = {d.domain_name: d.asset_id for d in (await db.execute(select(Domain))).scalars()}
    out = []
    alerts = (await db.execute(select(ThreatAlert).where(ThreatAlert.last_seen_at >= since, ThreatAlert.severity.in_(["medium", "high", "critical"]), ThreatAlert.status.not_in(IGNORED)).order_by(ThreatAlert.last_seen_at.desc()).limit(5000))).scalars()  # fmt: skip
    for a in alerts:
        e = a.explanation_json or {}
        actors = {str(e[k]).lower() for k in ("actor_ref", "identifier") if e.get(k)}
        asset_id = a.asset_id
        if asset_id is None or a.source_engine in ("bankshield", "leakwatch"):
            member = next((assets.members[x] for x in actors if x in assets.members), None)
            asset_id = member or asset_id
        if asset_id is None:  # last resort: the domain part of an email
            asset_id = next((domains[x.split("@")[1]] for x in actors if "@" in x and x.split("@")[1] in domains), None)
        out.append(Signal("threat_alert", a.id, a.source_engine, a.rule_code, a.risk_score, a.severity, a.title, a.last_seen_at, a.is_synthetic, a.incident_id, asset_id, actors, assets.root(asset_id)))  # fmt: skip
    covered = {s.title for s in out if s.engine == "securebank_auditor"}
    kev = (await db.execute(select(Vulnerability).join(Asset, Asset.id == Vulnerability.asset_id).where(Vulnerability.is_kev_listed, Vulnerability.status.in_(["open", "in_progress"]), Asset.exposure == "internet_facing").limit(500))).scalars()  # fmt: skip
    for v in kev:  # an unpatched exploited flaw stays relevant long after its alert left the window
        if v.title not in covered:
            out.append(Signal("vulnerability", v.id, v.source_engine, "SBA_KEV_CVE", v.priority_score, v.severity, v.title, max(v.last_detected_at, since), v.is_synthetic, None, v.asset_id, set(), assets.root(v.asset_id)))  # fmt: skip
    return out, assets


def find_clusters(signals: list[Signal], assets: AssetMap, only_window: int | None = None) -> list[Cluster]:
    clusters = []
    by_actor: dict[str, list[Signal]] = defaultdict(list)
    by_group: dict[uuid.UUID, list[Signal]] = defaultdict(list)
    for s in signals:
        for actor in s.actors:
            by_actor[actor].append(s)
        if s.group:
            by_group[s.group].append(s)
    for rule in sorted(RULES, key=lambda r: (-len(r.slots), r.code)):
        window = timedelta(hours=min(rule.window_hours, only_window or rule.window_hours))
        pools: list[tuple[str, uuid.UUID | None, list[Signal]]] = (
            [(actor, None, items) for actor, items in by_actor.items()] if rule.link == "actor"
            else [(assets.by_id[g].name, g, items) for g, items in by_group.items() if g in assets.by_id]
        )  # fmt: skip
        for entity, group, items in pools:
            chosen = _match(rule, items, window)
            if chosen:
                clusters.append(Cluster(rule, entity, group or next((s.asset_id for s in chosen if s.asset_id), None), chosen, _confidence(rule, chosen, window)))  # fmt: skip
    return clusters


def _match(rule: CorrelationRule, items: list[Signal], window: timedelta) -> list[Signal] | None:
    fitting = [[s for s in items if slot.fits(s.engine, s.rule, s.score)] for slot in rule.slots]  # fmt: skip
    if not all(fitting):
        return None
    # Slide back from each signal in turn; keep the newest window in which every slot is filled.
    for end in sorted({s.at for group in fitting for s in group}, reverse=True):
        inside = [[s for s in group if end - window <= s.at <= end] for group in fitting]
        if all(inside):
            unique = {s.id: s for group in inside for s in sorted(group, key=lambda s: -s.score)[:10]}
            return sorted(unique.values(), key=lambda s: s.at)
    return None


def _confidence(rule: CorrelationRule, signals: list[Signal], window: timedelta) -> float:
    """min(0.99, base + synergy per engine), less a little for signals far apart in time or only loosely linked."""
    engines = {s.engine for s in signals}
    spread = (signals[-1].at - signals[0].at) / window if window else 0
    shared = set.intersection(*[s.actors for s in signals]) if all(s.actors for s in signals) else set()
    distance = 0.0 if shared or rule.link == "actor" else 0.01 if len({s.asset_id for s in signals}) > 1 else 0.0
    return round(min(0.99, rule.base + SYNERGY * len(engines) + 0.03 - 0.04 * spread - distance), 3)


async def correlate_org(org_id: uuid.UUID, *, window_hours: int | None = None, create: bool = True, asset_id: uuid.UUID | None = None, actor: str | None = None) -> list[dict[str, Any]]:  # fmt: skip
    from app.modules.incidents.service import announce

    if await get_redis().exists(f"simulating:{org_id}"):
        return []  # made-up alerts are about for a moment; the next sweep finds the real ones
    results, news = [], []
    async with db_session(org_id=org_id) as db:
        await db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 7))"), {"k": f"correlate:{org_id}"})
        signals, assets = await load_signals(db, utcnow() - timedelta(hours=window_hours or 72))
        if asset_id:
            signals = [s for s in signals if s.group == assets.root(asset_id)]
        if actor:
            groups = {s.group for s in signals if actor.lower() in s.actors}
            signals = [s for s in signals if actor.lower() in s.actors or (s.group and s.group in groups)]
        taken: set[uuid.UUID] = set()
        for cluster in find_clusters(signals, assets, window_hours):
            # Signals already explained by a stronger rule in this sweep do not open a second case.
            repeated = {s.id for s in cluster.signals} <= taken
            incident = None
            if create and cluster.confidence >= THRESHOLD and not repeated:
                incident, state = await _open_case(db, org_id, cluster, assets)
                taken |= {s.id for s in cluster.signals}
                if state != "unchanged":
                    news.append((incident.id, state))
            results.append({
                "rule": cluster.rule.code, "title": cluster.rule.title, "meaning": cluster.rule.meaning, "entity": cluster.entity, "asset_id": str(cluster.asset_id) if cluster.asset_id else None,
                "severity": cluster.severity, "confidence": cluster.confidence, "engines": cluster.engines, "incident_id": str(incident.id) if incident else next((str(s.incident_id) for s in cluster.signals if s.incident_id), None),
                "signals": [{"kind": s.kind, "id": str(s.id), "label": s.label, "engine": s.engine, "rule_code": s.rule, "title": s.title, "severity": s.severity, "risk_score": s.score, "at": s.at} for s in cluster.signals],
            })  # fmt: skip
    for incident_id, state in news:
        await announce(org_id, incident_id, state)
    return results


async def _open_case(db: AsyncSession, org_id: uuid.UUID, cluster: Cluster, assets: AssetMap) -> tuple[Incident, str]:
    from app.modules.incidents.service import create_incident, priority_of

    ids = [s.incident_id for s in cluster.signals if s.incident_id]
    linked = (await db.execute(select(Incident).where(Incident.id.in_(ids)).order_by(Incident.created_at.desc()))).scalars().all() if ids else []  # fmt: skip
    recent = (await db.execute(select(Incident).where(Incident.correlation_rule == cluster.rule.code, Incident.primary_entity == cluster.entity, Incident.created_at > utcnow() - timedelta(hours=24)).order_by(Incident.created_at.desc()).limit(1))).scalar_one_or_none()  # fmt: skip
    existing = next((i for i in linked if i.status != "closed"), None) or recent or next(iter(linked), None)
    asset = assets.by_id.get(cluster.asset_id) if cluster.asset_id else None
    known = set((await db.execute(select(IncidentEvidence.metadata_json["source_id"].astext).where(IncidentEvidence.incident_id == existing.id))).scalars()) if existing else set()  # fmt: skip
    fresh = [s for s in cluster.signals if str(s.id) not in known]
    if existing is None:
        incident = await create_incident(
            db, org_id, title=f"{cluster.rule.title}: {cluster.entity}",
            summary=f"{cluster.rule.meaning} Elevated multi-signal correlation, pending investigation. This is not a confirmed breach.",
            severity=cluster.severity, asset=asset, confidence=cluster.confidence, rule=cluster.rule.code, entity=cluster.entity, synthetic=all(s.synthetic for s in cluster.signals),
        )  # fmt: skip
        state = "created"
    elif not fresh:
        return existing, "unchanged"
    else:
        incident, state = existing, "updated"
        incident.version += 1
        incident.correlation_confidence = max(incident.correlation_confidence or 0, cluster.confidence)
        if LEVELS.index(cluster.severity) > LEVELS.index(incident.severity):
            incident.severity = cluster.severity
            incident.priority = min(incident.priority, priority_of(cluster.severity, asset.criticality if asset else None))  # fmt: skip
        if incident.status == "closed":
            if incident.closing_disposition in ("false_positive", "benign_activity", "duplicate"):
                return incident, "unchanged"
            incident.status, state = "investigating", "reopened"
            incident.closed_at = incident.resolved_at = None
            await audit(db, "incident.reopened", "incident", incident.id, org_id=org_id, actor_type="system", details={"reason": "New correlated evidence"})  # fmt: skip
    for s in fresh:
        db.add(IncidentEvidence(organization_id=org_id, incident_id=incident.id, evidence_type=s.kind, title=f"{s.label}: {s.title}"[:200], metadata_json={"source_id": str(s.id), "label": s.label, "engine": s.engine, "rule_code": s.rule, "severity": s.severity, "risk_score": s.score, "at": s.at.isoformat(), "asset_id": str(s.asset_id) if s.asset_id else None}))  # fmt: skip
        if s.kind == "threat_alert":
            alert = await db.get(ThreatAlert, s.id)
            if alert is not None and alert.incident_id is None:
                alert.incident_id = incident.id
                if alert.status in ("open", "acknowledged"):
                    alert.status = "escalated"
    await db.flush()
    return incident, state


async def correlate(org_id: str) -> None:
    await correlate_org(uuid.UUID(org_id))
