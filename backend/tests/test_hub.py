import json

import pytest
from sqlalchemy import text

from app.db.seed_synthetic import seed_sandbox
from app.db.session import db_session
from tests.conftest import make_tenant


@pytest.fixture(scope="module")
async def seeded(app):
    t = await make_tenant(app)
    result = await seed_sandbox(t.id, t.owner.user_id)
    assert result["status"] == "completed" and result["seconds"] < 10, result
    t.result = result
    return t


async def test_seed_correlates_three_engines_into_one_case(seeded):
    cases = (await seeded.owner.get("/incidents"))["data"]
    top = [c for c in cases if c["correlation_rule"] == "CORR-001"]
    assert len(top) == 1, cases
    assert top[0]["correlation_confidence"] == pytest.approx(0.89, abs=0.05) and top[0]["priority"] == "P1"
    detail = (await seeded.owner.get(f"/incidents/{top[0]['id']}"))["data"]
    engines = {e["metadata"].get("engine") for e in detail["evidence"]}
    assert {"leakwatch", "bankshield", "api_guardian"} <= engines
    assert detail["brief"] and detail["timeline"] == sorted(detail["timeline"], key=lambda x: x["at"][:19])
    text = json.dumps(detail).lower()
    text = text.replace("this is not a confirmed breach", "")
    assert "confirmed breach" not in text and "confirmed fraud" not in text
    before = len(cases)
    again = await seeded.owner.post("/intelligence/correlate", {"window_hours": 72, "auto_create_incident": True})
    assert again["data"]["clusters"]
    assert len((await seeded.owner.get("/incidents"))["data"]) == before  # sweeps never duplicate a case
    assert (await seed_sandbox(seeded.id))["note"] == "already seeded"


async def test_dashboards(seeded):
    data = (await seeded.owner.get("/intelligence/risk-posture"))["data"]
    assert 0 < data["enterprise_risk_score"] <= 100 and len(data["engines"]) == 5 and all(c["score"] is not None for c in data["engines"])
    real = (await seeded.owner.get("/intelligence/risk-posture?exclude_synthetic=true"))["data"]
    assert real["incidents"]["open_by_priority"] == {} and real["enterprise_risk_score"] < data["enterprise_risk_score"]
    assert len((await seeded.owner.get("/intelligence/rules"))["data"]) == 15
    graph = (await seeded.owner.get("/intelligence/graph"))["data"]
    assert {"asset", "alert", "incident", "vulnerability", "account"} <= {n["kind"] for n in graph["nodes"]} and graph["edges"]
    ids = {n["id"] for n in graph["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in graph["edges"])
    for path in ("/bankshield/summary", "/auditor/summary", "/api-guardian/summary", "/fraudsense/summary", "/leakwatch/breach-history", "/assets/attack-surface", "/intelligence/events", "/intelligence/alerts", "/notifications", "/bankshield/logins", "/bankshield/risk-scores", "/bankshield/suspicious-activities"):
        assert (await seeded.owner.get(path))["data"], path
    async with db_session(org_id=seeded.id) as db:  # nothing that the demo makes up may pass for real
        for table in ("threat_alerts", "incidents", "mule_clusters", "lookalike_domains", "payment_decisions", "workflow_audit_events", "transactions_metadata"):
            assert await db.scalar(text(f"SELECT count(*) FROM {table} WHERE NOT is_synthetic")) == 0, table  # noqa: S608


async def test_intel_and_search(seeded):
    ip = (await seeded.owner.get("/intelligence/threat-intel?ioc_type=ip&value=203.0.113.7"))["data"]
    assert ip["verdict"] == "malicious" and "tor_exit" in ip["tags"]
    for kind, value in (("ip", "999.1.1.1"), ("domain", "x y"), ("cve", "CVE-1"), ("hash", "zz")):
        await seeded.owner.get(f"/intelligence/threat-intel?ioc_type={kind}&value={value}", 422)
    found = (await seeded.owner.get("/intelligence/search?q=log4j"))["data"]
    assert found and found[0]["kind"] == "Finding"


async def test_graph_hides_identities_from_auditors(seeded):
    auditor = await seeded.member("auditor_readonly")
    text = json.dumps(await auditor.get("/intelligence/graph"))
    text += json.dumps(await auditor.get("/intelligence/alerts?limit=100")) + json.dumps(await auditor.get("/intelligence/search?q=devops"))
    for case in (await auditor.get("/incidents"))["data"]:
        text += json.dumps(await auditor.get(f"/incidents/{case['id']}"))
    assert "devops-lead@" not in text and "de*" in text


async def test_case_lifecycle(seeded):
    analyst, lead = await seeded.member("security_analyst"), await seeded.member("security_lead")
    alerts = [a for a in (await seeded.owner.get("/intelligence/alerts?engine=bankshield"))["data"] if not a["incident_id"]]
    case = (await analyst.post("/incidents", {"title": "Manual case", "severity": "critical", "threat_alert_ids": [alerts[0]["id"]]}, 201))["data"]
    await analyst.post("/incidents", {"title": "Second case", "severity": "low", "threat_alert_ids": [alerts[0]["id"]]}, 409)
    url = f"/incidents/{case['id']}"
    await analyst.patch(f"{url}/assign", {"assignee_id": lead.user_id, "expected_version": 1}, 403)
    v = (await lead.patch(f"{url}/assign", {"assignee_id": analyst.user_id, "expected_version": 1}))["data"]["version"]
    stale = await analyst.patch(f"{url}/status", {"status": "triaging", "expected_version": 1}, 409)
    assert stale["error"]["code"] == "VERSION_CONFLICT"
    jump = await analyst.patch(f"{url}/status", {"status": "contained", "expected_version": v}, 400)
    assert jump["error"]["code"] == "INVALID_STATE_TRANSITION" and "triaging" in jump["error"]["details"][0]["allowed"]
    for state in ("triaging", "investigating", "contained", "resolved"):
        if state == "contained":
            up = {"files": {"file": ("note.txt", b"seen at 10:02")}, "data": {"title": "Console log"}}
            made = (await analyst.post(f"{url}/evidence", status=201, **up))["data"]
            import hashlib

            assert made["sha256_digest"] == hashlib.sha256(b"seen at 10:02").hexdigest()
            await analyst.post(f"{url}/evidence", status=422, files={"file": ("x.png", b"not a png")}, data={"title": "t"})
            await analyst.post(f"{url}/evidence", status=422, files={"file": ("x.exe", b"MZ")}, data={"title": "t"})
            link = (await analyst.get(f"{url}/evidence/{made['id']}/download"))["data"]["download_url"]
            got = await analyst.client.get(link)
            assert got.content == b"seen at 10:02" and got.headers["content-disposition"].startswith("attachment")
            await analyst.post(f"{url}/evidence", {"evidence_type": "note", "title": "Called the user"}, 201)
            v = made["version"] + 1
        v = (await analyst.patch(f"{url}/status", {"status": state, "expected_version": v}))["data"]["version"]
    task = (await analyst.post("/remediation-tasks", {"title": "Rotate keys", "instructions": "Rotate them", "priority": "critical", "incident_id": case["id"]}, 201))["data"]
    await analyst.post(f"{url}/close", {"expected_version": v, "closing_disposition": "true_positive_contained", "resolution_summary": "x" * 30}, 403)
    body = {"expected_version": v, "resolution_summary": "Sessions were revoked and keys rotated."}
    assert (await lead.post(f"{url}/close", body, 422))["error"]["code"] == "MISSING_DISPOSITION"
    body["closing_disposition"] = "true_positive_contained"
    assert (await lead.post(f"{url}/close", body, 409))["error"]["code"] == "CRITICAL_TASKS_OPEN"
    await analyst.patch(f"/remediation-tasks/{task['id']}", {"status": "done"})
    assert (await lead.post(f"{url}/close", body))["data"]["status"] == "closed"
    alert = (await seeded.owner.get(f"/intelligence/alerts/{alerts[0]['id']}"))["data"]
    assert alert["status"] == "true_positive"


async def test_reports(seeded):
    from datetime import date, timedelta

    window = {"date_from": (date.today() - timedelta(days=30)).isoformat(), "date_to": (date.today() + timedelta(days=1)).isoformat()}
    for kind in ("executive_posture", "bankshield_auth_threats", "leakwatch_exposure", "api_guardian_owasp", "dependency_patch_compliance", "incident_audit_readiness"):
        for fmt in ("pdf", "csv", "json") if kind == "executive_posture" else ("json", "pdf"):
            made = (await seeded.owner.post("/reports", {"report_type": kind, "format": fmt, "include_synthetic": True, **window}, 202))["data"]
            state = (await seeded.owner.get(f"/reports/{made['report_id']}"))["data"]
            assert state["status"] == "completed", (kind, fmt, state)
            link = (await seeded.owner.get(f"/reports/{made['report_id']}/export"))["data"]
            blob = (await seeded.owner.client.get(link["download_url"])).content
            import hashlib

            assert hashlib.sha256(blob).hexdigest() == link["sha256"]
            assert blob.startswith(b"%PDF") if fmt == "pdf" else b"SYNTHETIC" in blob
    clean = (await seeded.owner.post("/reports", {"report_type": "dependency_patch_compliance", "format": "json", **window}, 202))["data"]
    link = (await seeded.owner.get(f"/reports/{clean['report_id']}/export"))["data"]["download_url"]
    assert b"log4j" not in (await seeded.owner.client.get(link)).content
    await seeded.owner.post("/reports", {"report_type": "executive_posture", "format": "pdf", "date_from": "2024-01-01", "date_to": "2026-01-01"}, 422)
    await seeded.owner.post("/reports/schedules", {"report_type": "executive_posture", "cadence": "weekly"}, 201)
    assert (await seeded.owner.get("/reports/schedules"))["data"]


def test_csv_cells_cannot_run():
    from app.modules.reports.service import neutral

    assert [neutral(x) for x in ("=1+1", "@SUM(A1)", " +cmd", "-2", "ok", -2, "\t=1")] == ["'=1+1", "'@SUM(A1)", "' +cmd", "'-2", "ok", "-2", "'\t=1"]


async def test_scheduled_sweeps_run(seeded):
    from app.workers.celery_app import SWEEPS
    from app.workers.sweeps import run_sweep

    for name in SWEEPS:
        result = await run_sweep(name)
        assert not (isinstance(result, dict) and result.get("failed")), (name, result)
