"""Alerts from tools that the customer already runs: firewalls, cloud platforms, endpoint protection and database access control.

Each adapter checks the few fields it needs and drops everything else, so raw vendor records are never stored."""

import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress, ValidationError, field_validator
from sqlalchemy import func, select

from app.core.exceptions import ApiError
from app.core.redis import get_redis
from app.db.models import Asset
from app.db.session import db_session
from app.modules.intelligence_hub.alerts import after_alerts, raise_alert

FLOOD_WINDOW, FLOOD_HOST, FLOOD_IP = 300, 200, 100
LEVELS = {"critical": 92.0, "high": 78.0, "medium": 55.0, "moderate": 55.0, "low": 30.0, "informational": 10.0, "information": 10.0, "unspecified": 30.0}  # fmt: skip
BULK_ROWS = 10_000


class Vendor(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True, str_max_length=4000)


def found(rule: str, ident: str, title: str, text: str, score: float, at: datetime, **extra: Any) -> dict[str, Any]:
    return {"rule": rule, "id": str(ident)[:200], "title": title[:255], "description": text[:1500], "score": score, "at": at.astimezone(UTC).isoformat(), **{k: str(v)[:255] for k, v in extra.items() if v}}  # fmt: skip


def level(word: str | None) -> float:
    return LEVELS.get((word or "low").strip().lower(), 30.0)


# --- firewalls: single blocks are noise, so only counts leave this step ---------------------------------------------
class CloudflareEvent(Vendor):
    Action: str
    ClientIP: IPvAnyAddress
    ClientRequestHost: str
    Datetime: AwareDatetime
    RayID: str = ""

    def normal(self) -> dict[str, Any] | None:
        if self.Action.lower() not in ("block", "challenge", "jschallenge", "managed_challenge", "managedchallenge", "drop"):
            return None
        return {"flood": True, "ip": str(self.ClientIP), "host": self.ClientRequestHost.lower()[:253], "at": self.Datetime.isoformat(), "id": self.RayID[:200]}


class WafRequest(Vendor):
    clientIp: IPvAnyAddress
    headers: list[dict[str, Any]] = Field(default_factory=list, max_length=200)
    host: str | None = None


class AwsWafEvent(Vendor):
    timestamp: int = Field(gt=10**12, lt=10**14)
    action: str
    httpRequest: WafRequest
    webaclId: str = ""

    def normal(self) -> dict[str, Any] | None:
        if self.action.upper() not in ("BLOCK", "CAPTCHA", "CHALLENGE"):
            return None
        host = self.httpRequest.host or next((str(h.get("value")) for h in self.httpRequest.headers if str(h.get("name")).lower() == "host"), "")
        return {"flood": True, "ip": str(self.httpRequest.clientIp), "host": host.lower()[:253], "at": datetime.fromtimestamp(self.timestamp / 1000, UTC).isoformat(), "id": ""}  # fmt: skip


# --- identity and cloud ---------------------------------------------------------------------------------------------
class EntraTarget(Vendor):
    displayName: str | None = None
    userPrincipalName: str | None = None


class EntraUser(Vendor):
    userPrincipalName: str | None = None


class EntraBy(Vendor):
    user: EntraUser | None = None
    app: EntraTarget | None = None


class EntraAudit(Vendor):
    """Microsoft Graph, auditLogs/directoryAudits."""

    id: str
    activityDisplayName: str
    activityDateTime: AwareDatetime
    result: str = "success"
    initiatedBy: EntraBy = Field(default_factory=EntraBy)
    targetResources: list[EntraTarget] = Field(default_factory=list, max_length=50)

    def normal(self) -> dict[str, Any] | None:
        name = self.activityDisplayName.lower()
        risky = (("add member to role", 74.0), ("add eligible member to role", 66.0), ("conditional access policy", 72.0), ("consent to application", 68.0), ("disable strong authentication", 80.0), ("add service principal credentials", 74.0), ("set federation settings", 86.0))  # fmt: skip
        score = next((s for words, s in risky if words in name), None)
        if score is None or self.result.lower() != "success":
            return None
        who = (self.initiatedBy.user.userPrincipalName if self.initiatedBy.user else None) or (self.initiatedBy.app.displayName if self.initiatedBy.app else None) or "unknown"  # fmt: skip
        what = ", ".join(t.userPrincipalName or t.displayName or "" for t in self.targetResources[:3])
        return found("CLOUD_IAM_CHANGE", self.id, f"Entra ID: {self.activityDisplayName}", f"{who} changed who may do what. Target: {what or 'not given'}.", score, self.activityDateTime, actor=who)  # fmt: skip


class DefenderCloudProperties(Vendor):
    alertDisplayName: str
    severity: str
    systemAlertId: str
    timeGeneratedUtc: AwareDatetime
    description: str = ""
    compromisedEntity: str = ""


class DefenderCloudAlert(Vendor):
    properties: DefenderCloudProperties

    def normal(self) -> dict[str, Any] | None:
        p = self.properties
        return found("CLOUD_ALERT", p.systemAlertId, f"Defender for Cloud: {p.alertDisplayName}", p.description, level(p.severity), p.timeGeneratedUtc, asset=p.compromisedEntity)  # fmt: skip


class SccFinding(Vendor):
    name: str
    category: str
    severity: str = "LOW"
    state: str = "ACTIVE"
    eventTime: AwareDatetime
    resourceName: str = ""
    description: str = ""


class SccMessage(Vendor):
    finding: SccFinding

    def normal(self) -> dict[str, Any] | None:
        f = self.finding
        if f.state.upper() != "ACTIVE":
            return None
        return found("CLOUD_ALERT", f.name, f"Google Cloud: {f.category.replace('_', ' ').capitalize()}", f.description or "Reported by Security Command Center.", level(f.severity), f.eventTime, asset=f.resourceName.rsplit("/", 1)[-1])  # fmt: skip


class CloudTrailUser(Vendor):
    arn: str | None = None
    type: str | None = None


class CloudTrailEvent(Vendor):
    eventID: str
    eventName: str
    eventSource: str
    eventTime: AwareDatetime
    userIdentity: CloudTrailUser = Field(default_factory=CloudTrailUser)
    sourceIPAddress: str | None = None
    recipientAccountId: str | None = None
    errorCode: str | None = None

    def normal(self) -> dict[str, Any] | None:
        risky = {"StopLogging": 92.0, "DeleteTrail": 92.0, "CreateAccessKey": 66.0, "CreateUser": 60.0, "AttachUserPolicy": 74.0, "AttachRolePolicy": 72.0, "PutUserPolicy": 74.0, "PutRolePolicy": 72.0, "CreatePolicyVersion": 70.0, "SetDefaultPolicyVersion": 70.0, "UpdateAssumeRolePolicy": 78.0, "DeactivateMFADevice": 82.0, "PutBucketPolicy": 66.0, "ScheduleKeyDeletion": 84.0, "DisableKey": 80.0}  # fmt: skip
        root = self.userIdentity.type == "Root"
        score = risky.get(self.eventName)
        if self.errorCode or score is None and not root:
            return None
        who = self.userIdentity.arn or "unknown"
        return found("CLOUD_IAM_CHANGE", self.eventID, f"AWS: {self.eventName}{' by the root user' if root else ''}", f"{who} called {self.eventName} on {self.eventSource}.", max(score or 0, 86.0 if root else 0), self.eventTime, actor=who, ip=self.sourceIPAddress, asset=self.recipientAccountId)  # fmt: skip


# --- computers and databases ----------------------------------------------------------------------------------------
RANSOM = ("ransom", "encrypt", "shadow copy", "vssadmin", "lockbit", "blackcat")


def endpoint(ident: str, tool: str, name: str, severity: float, at: datetime, computer: str, text: str) -> dict[str, Any]:
    ransom = any(w in f"{name} {text}".lower() for w in RANSOM)
    return found("EDR_RANSOMWARE" if ransom else "EDR_ALERT", ident, f"{tool}: {name}", text or "Reported by endpoint protection.", max(severity, 94.0) if ransom else severity, at, asset=computer)  # fmt: skip


class FalconMeta(Vendor):
    eventType: str
    eventCreationTime: int = Field(gt=10**12, lt=10**14)


class FalconEvent(Vendor):
    DetectId: str
    DetectName: str
    SeverityName: str
    ComputerName: str
    DetectDescription: str = ""


class CrowdStrikeAlert(Vendor):
    """Falcon event stream, DetectionSummaryEvent."""

    metadata: FalconMeta
    event: FalconEvent

    def normal(self) -> dict[str, Any] | None:
        e = self.event
        return endpoint(e.DetectId, "CrowdStrike", e.DetectName, level(e.SeverityName), datetime.fromtimestamp(self.metadata.eventCreationTime / 1000, UTC), e.ComputerName, e.DetectDescription)  # fmt: skip


class DefenderEndpointAlert(Vendor):
    id: str
    title: str
    severity: str
    alertCreationTime: AwareDatetime
    computerDnsName: str = ""
    description: str = ""

    def normal(self) -> dict[str, Any] | None:
        return endpoint(self.id, "Microsoft Defender", self.title, level(self.severity), self.alertCreationTime, self.computerDnsName, self.description)


class WazuhRule(Vendor):
    level: int = Field(ge=0, le=16)
    description: str
    id: str


class WazuhAgent(Vendor):
    name: str = ""


class WazuhAlert(Vendor):
    id: str
    timestamp: datetime
    rule: WazuhRule
    agent: WazuhAgent = Field(default_factory=WazuhAgent)

    @field_validator("timestamp")
    @classmethod
    def zone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("A time zone is needed")
        return value

    def normal(self) -> dict[str, Any] | None:
        if self.rule.level < 7:
            return None
        return endpoint(self.id, "Wazuh", self.rule.description, min(95.0, 6.0 * self.rule.level), self.timestamp, self.agent.name, f"Rule {self.rule.id}, level {self.rule.level}.")  # fmt: skip


class PamEvent(Vendor):
    """Our own small format, because database access tools share none."""

    id: str
    at: AwareDatetime
    actor: str
    action: str
    database: str
    rows: int = Field(default=0, ge=0)
    approved: bool = False

    def normal(self) -> dict[str, Any] | None:
        big = self.rows >= BULK_ROWS
        if not big and self.action.lower() not in ("drop", "grant", "disable_audit"):
            return None
        score = (70.0 if self.approved else 86.0) if big else (60.0 if self.approved else 82.0)
        text = f"{self.actor} {'read' if big else 'ran'} {f'{self.rows:,} rows' if big else self.action} on {self.database}, {'with' if self.approved else 'without'} an approved request."  # fmt: skip
        return found("PAM_BULK_EXPORT" if big else "PAM_RISKY_COMMAND", self.id, f"Database access: {'bulk export' if big else self.action} on {self.database}", text, score, self.at, actor=self.actor, asset=self.database)  # fmt: skip


SOURCES: dict[str, tuple[str, type[Vendor]]] = {
    "cloudflare_waf": ("Cloudflare firewall events", CloudflareEvent), "aws_waf": ("AWS WAF logs", AwsWafEvent), "entra_id": ("Microsoft Entra ID audit log", EntraAudit),
    "defender_cloud": ("Microsoft Defender for Cloud", DefenderCloudAlert), "gcp_scc": ("Google Security Command Center", SccMessage), "aws_cloudtrail": ("AWS CloudTrail", CloudTrailEvent),
    "crowdstrike": ("CrowdStrike Falcon", CrowdStrikeAlert), "defender_endpoint": ("Microsoft Defender for Endpoint", DefenderEndpointAlert), "wazuh": ("Wazuh", WazuhAlert), "pam": ("Database access control", PamEvent),
}  # fmt: skip


def normalise(source: str, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """All or nothing, so that a mapping mistake shows at once and not as silently missing alerts."""
    model: Callable[..., Any] = SOURCES[source][1]
    out = []
    for index, raw in enumerate(events):
        try:
            item = model(**raw).normal()
        except (ValidationError, TypeError) as exc:
            where = ".".join(str(p) for p in exc.errors()[0]["loc"]) if isinstance(exc, ValidationError) else "event"
            raise ApiError(422, "VALIDATION_ERROR", f"Event {index + 1} does not look like {SOURCES[source][0]}.", [{"field": f"events.{index}.{where}", "issue": "missing or not valid"}]) from exc  # fmt: skip
        if item:
            out.append(item)
    return out


async def _flood(org: uuid.UUID, kind: str, target: str, n: int) -> int:
    key = f"waf:{kind}:{org}:{target}"
    total = await get_redis().incrby(key, n)
    await get_redis().expire(key, FLOOD_WINDOW, nx=True)
    return total


async def process_external(org_id: uuid.UUID, bodies: list[dict[str, Any]]) -> int:
    raised, floods = [], {}
    demo = any(b.get("synthetic") for b in bodies)  # a demo workspace fills itself through the same path
    items = [{**b["event"], "source": b["source"], "received_at": b["received_at"]} for b in bodies]
    for e in items:
        if e.get("flood"):
            for kind, target in (("host", e["host"]), ("ip", e["ip"])):
                if target:
                    f = floods.setdefault((kind, target, e["source"]), {"n": 0, "at": e["at"], "host": e["host"]})
                    f["n"], f["at"] = f["n"] + 1, max(f["at"], e["at"])
    async with db_session(org_id=org_id) as db:
        wanted = {n.lower() for e in items for n in (e.get("asset"), e.get("host")) if n}
        assets: dict[str, uuid.UUID] = dict((await db.execute(select(func.lower(Asset.name), Asset.id).where(func.lower(Asset.name).in_(wanted), Asset.archived_at.is_(None)))).tuples().all()) if wanted else {}  # fmt: skip
        for (kind, target, source), f in floods.items():
            total = await _flood(org_id, kind, target, f["n"])
            if total >= (FLOOD_HOST if kind == "host" else FLOOD_IP):
                reason = f"{total:,} requests {'to' if kind == 'host' else 'from'} {target} were blocked within 5 minutes"
                at = min(datetime.fromisoformat(f["at"]), datetime.fromisoformat(items[0]["received_at"]))
                raised.append(await raise_alert(db, org_id, engine="bankshield", rule="BS_EDGE_BOT_FLOOD", target=target, title=f"Bot flood {'against' if kind == 'host' else 'from'} {target}", description=f"{reason}, says {SOURCES[source][0]}.", score=min(90.0, 68 + total / 100), confidence=0.85, explanation={"rule_hits": [{"code": "BS_EDGE_BOT_FLOOD", "score": 75, "reason": reason}], "source_ip": target if kind == "ip" else None, "provider": source}, at=at, asset_id=assets.get(f["host"]), occurrences=total, synthetic=demo))  # fmt: skip
        for e in items:
            if e.get("flood"):
                continue
            at = min(datetime.fromisoformat(e["at"]), datetime.fromisoformat(e["received_at"]))
            raised.append(await raise_alert(db, org_id, engine="intelligence_hub", rule=e["rule"], target=f"{e['source']}:{e['id']}", title=e["title"], description=e["description"], score=e["score"], confidence=0.85, explanation={"rule_hits": [{"code": e["rule"], "score": e["score"], "reason": e["title"]}], "provider": e["source"], "actor_ref": e.get("actor"), "source_ip": e.get("ip"), "resource": e.get("asset")}, at=at, asset_id=assets.get((e.get("asset") or "").lower()), window=86400, synthetic=demo))  # fmt: skip
    await after_alerts(org_id, [r for r in raised if r])
    return len(bodies)
