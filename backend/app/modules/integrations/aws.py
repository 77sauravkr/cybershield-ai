"""Read-only pull of AWS Security Hub and GuardDuty findings through a role in the customer's account."""

import asyncio
import json
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select

from app.core.context import utcnow
from app.db.models import Asset, Integration
from app.db.session import db_session
from app.modules.intelligence_hub.alerts import after_alerts, raise_alert

LEVEL = {"CRITICAL": 92.0, "HIGH": 78.0, "MEDIUM": 52.0, "LOW": 25.0, "INFORMATIONAL": 5.0}


def session_for(role_arn: str, external_id: str, region: str) -> Any:
    import boto3

    reply = boto3.client("sts", region_name=region).assume_role(RoleArn=role_arn, RoleSessionName="cybershield-readonly", ExternalId=external_id, DurationSeconds=900)["Credentials"]  # fmt: skip
    return boto3.Session(aws_access_key_id=reply["AccessKeyId"], aws_secret_access_key=reply["SecretAccessKey"], aws_session_token=reply["SessionToken"], region_name=region)  # fmt: skip


def fetch(config: dict[str, Any], since: datetime) -> list[dict[str, Any]]:
    session, out = session_for(config["role_arn"], config["external_id"], config["region"]), []
    if "securityhub" in config["services"]:
        filters = {
            "UpdatedAt": [{"Start": since.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "End": utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z")}],
            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}], "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}],
        }  # fmt: skip
        for page in session.client("securityhub").get_paginator("get_findings").paginate(Filters=filters, PaginationConfig={"MaxItems": 500}):  # fmt: skip
            for f in page["Findings"]:
                resource = (f.get("Resources") or [{}])[0]
                out.append({"id": f["Id"], "source": "aws_securityhub", "title": f["Title"], "description": f.get("Description", ""), "score": LEVEL.get(f.get("Severity", {}).get("Label", "LOW"), 25.0), "resource": resource.get("Id", ""), "type": (f.get("Types") or ["finding"])[0], "at": f["UpdatedAt"], "account": f.get("AwsAccountId")})  # fmt: skip
    if "guardduty" in config["services"]:
        client = session.client("guardduty")
        for detector in client.list_detectors()["DetectorIds"]:
            ids = client.list_findings(DetectorId=detector, FindingCriteria={"Criterion": {"updatedAt": {"GreaterThanOrEqual": int(since.timestamp() * 1000)}}}, MaxResults=50)["FindingIds"]  # fmt: skip
            for f in client.get_findings(DetectorId=detector, FindingIds=ids)["Findings"] if ids else []:
                out.append({"id": f["Id"], "source": "aws_guardduty", "title": f["Title"], "description": f.get("Description", ""), "score": min(98.0, float(f["Severity"]) * 11), "resource": f.get("Resource", {}).get("ResourceType", ""), "type": f["Type"], "at": f["UpdatedAt"], "account": f.get("AccountId")})  # fmt: skip
    return out


async def sync(org_id: uuid.UUID, integration_id: uuid.UUID) -> int:
    async with db_session(org_id=org_id) as db:
        row = await db.get(Integration, integration_id)
    since = datetime.fromisoformat(row.config_json["last_synced_at"]) if row.config_json.get("last_synced_at") else utcnow() - timedelta(days=1)  # fmt: skip
    started = utcnow()
    try:
        items = await asyncio.to_thread(fetch, row.config_json, since)
    except Exception as exc:  # botocore raises many types; every one means "not connected"
        async with db_session(org_id=org_id) as db:
            current = await db.get(Integration, integration_id)
            current.status, current.last_error, current.last_health_check_at = "degraded", f"AWS refused the request: {type(exc).__name__}", started  # fmt: skip
        return 0
    raised = []
    async with db_session(org_id=org_id) as db:
        accounts = {str(i["account"]) for i in items}
        clouds = (await db.execute(select(Asset).where(Asset.asset_type == "cloud_account", Asset.archived_at.is_(None)))).scalars()  # fmt: skip
        owned = {account: a.id for a in clouds for account in accounts if account in a.name}
        for i in items:
            at = min(datetime.fromisoformat(i["at"].replace("Z", "+00:00")), started)
            alert = await raise_alert(db, org_id, engine="intelligence_hub", rule="AWS_" + i["source"].split("_")[1].upper(), target=i["id"], title=i["title"], description=i["description"][:2000], score=i["score"], confidence=0.85, explanation={"provider": i["source"], "resource": i["resource"], "finding_type": i["type"], "finding_id": i["id"]}, at=at, asset_id=owned.get(str(i["account"])))  # fmt: skip
            if alert:
                raised.append(alert)
        current = await db.get(Integration, integration_id)
        current.config_json = json.loads(json.dumps({**current.config_json, "last_synced_at": started.isoformat()}))
        current.status, current.last_error, current.last_health_check_at = "active", None, started
    await after_alerts(org_id, raised)
    return len(items)


async def sweep(org_id: uuid.UUID) -> int:
    async with db_session(org_id=org_id) as db:
        rows = (await db.execute(select(Integration).where(Integration.kind == "cloud", Integration.status.in_(["active", "degraded"])))).scalars().all()  # fmt: skip
    total = 0
    for row in rows:
        due = row.last_health_check_at is None or row.last_health_check_at + timedelta(minutes=row.config_json.get("sync_interval_minutes", 15)) <= utcnow()  # fmt: skip
        if due:
            total += await sync(org_id, row.id)
    return total
