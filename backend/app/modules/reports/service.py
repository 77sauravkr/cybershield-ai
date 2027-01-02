"""Report generation: gather, render to PDF, JSON or CSV, hash, store. Nothing remote is ever loaded."""

import asyncio
import csv
import hashlib
import io
import json
import uuid
from datetime import date, datetime, time, timedelta
from typing import Any

from jinja2 import Environment, select_autoescape
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import storage
from app.core.audit import verify_chain
from app.core.context import utcnow
from app.core.privacy_filter import mask_emails
from app.db.models import (  # fmt: skip
    Asset,
    AuditLog,
    Domain,
    ExposedAsset,
    Incident,
    Organization,
    RemediationTask,
    ReportSchedule,
    ScanJob,
    SecurityEvent,
    ThreatAlert,
    User,
    Vulnerability,
)
from app.db.session import db_session
from app.modules.findings.service import finish_job, guarded_job, start_job
from app.modules.reports import annex

TEMPLATES = {
    "executive_posture": "Executive Security Posture Summary",
    "bankshield_auth_threats": "BankShield Sign-in Threat Summary",
    "leakwatch_exposure": "LeakWatch Domain Exposure Report",
    "api_guardian_owasp": "API Guardian OWASP API Top 10 Assessment",
    "dependency_patch_compliance": "Dependency, CVE and Patch Compliance Report",
    "incident_audit_readiness": "Incident and Audit Log Readiness Pack",
    "incident_closure": "Incident Closure Report",
    "certin_annex": "Incident Report Draft (CERT-In and RBI)",
    "attack_simulation": "Attack Simulation Report",
}
WATERMARK = "CONTAINS SYNTHETIC DEMO DATA"
NOTICE = "Prepared from data in this workspace. It supports a compliance review; it is not a certificate or legal advice."


async def _group(db: AsyncSession, column: Any, *where: Any) -> dict[str, int]:
    return {str(k): n for k, n in (await db.execute(select(column, func.count()).where(*where).group_by(column))).all()}


async def gather(db: AsyncSession, kind: str, start: datetime, end: datetime, synthetic: bool, assets: list[uuid.UUID], incident_id: str | None) -> dict[str, Any]:  # fmt: skip
    """Return {"facts": [(label, value)], "tables": [{"title", "columns", "rows"}], "synthetic": bool}."""

    def real(model: Any) -> list[Any]:
        return [] if synthetic else [model.is_synthetic.is_(False)]

    facts: list[tuple[str, Any]] = []
    tables: list[dict[str, Any]] = []
    a, v, i, e = ThreatAlert, Vulnerability, Incident, ExposedAsset
    in_window = lambda column: column.between(start, end)  # noqa: E731
    on_asset = lambda column: [column.in_(assets)] if assets else []  # noqa: E731

    async def alert_table(engine: str | None, title: str, limit: int = 100) -> None:
        where = [in_window(a.last_seen_at), *real(a), *on_asset(a.asset_id), *([a.source_engine == engine] if engine else [])]  # fmt: skip
        rows = (await db.execute(select(a).where(*where).order_by(a.risk_score.desc()).limit(limit))).scalars()
        tables.append({"title": title, "columns": ["Last seen (UTC)", "Alert", "Severity", "Risk", "Times", "Status"], "rows": [[r.last_seen_at.strftime("%Y-%m-%d %H:%M"), r.title, r.severity, round(r.risk_score), r.occurrence_count, r.status.replace("_", " ")] for r in rows]})  # fmt: skip

    async def vuln_table(engine: str, title: str) -> None:
        rows = (await db.execute(select(v, Asset.name).join(Asset, Asset.id == v.asset_id).where(v.source_engine == engine, v.last_detected_at >= start, v.first_detected_at <= end, *real(v), *on_asset(v.asset_id)).order_by(v.priority_score.desc()).limit(500))).all()  # fmt: skip
        tables.append({"title": title, "columns": ["Finding", "Asset", "Category", "Severity", "CVSS", "Priority", "Exploited (KEV)", "Fix", "Status"], "rows": [[r.title, name, r.owasp_category or r.vuln_type, r.severity, r.cvss_score, round(r.priority_score), "yes" if r.is_kev_listed else "no", r.remediation_text, r.status.replace("_", " ")] for r, name in rows]})  # fmt: skip

    if kind == "executive_posture":
        from app.modules.intelligence_hub.posture import compute

        organisation = (await db.execute(select(Organization.id))).scalars().first()
        now = await compute(organisation, "30d", not synthetic, None)
        facts += [("Enterprise risk score today", f"{now['enterprise_risk_score']} of 100 ({now['risk_level']})"), ("Change over 7 days", now["delta_7d"] if now["delta_7d"] is not None else "not enough history yet")]  # fmt: skip
        facts += [(f"{c['engine'].replace('_', ' ').title()} score", c["score"] if c["score"] is not None else "unavailable") for c in now["engines"]]  # fmt: skip
        tables.append({"title": "Highest-risk assets", "columns": ["Asset", "Criticality", "Exposure", "Risk", "Open findings", "Open alerts"], "rows": [[x["name"], x["criticality"], x["exposure"].replace("_", " "), x["risk_score"], x["open_vulnerabilities"], x["open_alerts"]] for x in now["high_risk_assets"]]})  # fmt: skip
        by = await _group(db, a.severity, in_window(a.first_seen_at), *real(a))
        facts += [("Alerts in this period", sum(by.values())), ("Critical alerts", by.get("critical", 0))]
    if kind in ("executive_posture", "incident_audit_readiness"):
        rows = (await db.execute(select(i).where(in_window(i.created_at), *real(i)).order_by(i.priority, i.created_at.desc()).limit(300))).scalars().all()  # fmt: skip
        done = [r for r in rows if r.resolved_at]
        facts += [("Incidents opened", len(rows)), ("Incidents resolved", len(done)), ("Average hours to resolve", round(sum((r.resolved_at - r.created_at).total_seconds() for r in done) / 3600 / len(done), 1) if done else "none resolved")]  # fmt: skip
        tables.append({"title": "Incidents", "columns": ["Number", "Title", "Priority", "Status", "Opened (UTC)", "Acknowledged (UTC)", "Result"], "rows": [[r.incident_number, r.title, r.priority, r.status, r.created_at.strftime("%Y-%m-%d %H:%M"), r.acknowledged_at.strftime("%Y-%m-%d %H:%M") if r.acknowledged_at else "", (r.closing_disposition or "").replace("_", " ")] for r in rows]})  # fmt: skip
    if kind == "bankshield_auth_threats":
        ev = SecurityEvent
        where = [ev.source_engine == "bankshield", in_window(ev.occurred_at), *real(ev)]
        kinds = await _group(db, ev.event_type, *where)
        facts += [("Successful sign-ins", kinds.get("login_success", 0)), ("Failed sign-ins", kinds.get("login_failed", 0))]
        rules = (await db.execute(select(a.rule_code, func.count(), func.sum(a.occurrence_count), func.max(a.risk_score)).where(a.source_engine == "bankshield", in_window(a.last_seen_at), *real(a)).group_by(a.rule_code).order_by(func.count().desc()))).all()  # fmt: skip
        tables.append({"title": "Detections by rule", "columns": ["Rule", "Alerts", "Occurrences", "Highest risk"], "rows": [[r, n, int(o), round(m)] for r, n, o, m in rules]})  # fmt: skip
        await alert_table("bankshield", "Highest-risk sign-in alerts")
    if kind == "leakwatch_exposure":
        rows = (await db.execute(select(e, Domain.domain_name).join(Domain, Domain.id == e.domain_id).where(in_window(e.detected_at), *real(e)).order_by(e.exposure_score.desc()).limit(1000))).all()  # fmt: skip
        facts += [("Exposed accounts", len(rows)), ("Still open", sum(r.remediation_status == "open" for r, _ in rows))]
        tables.append({"title": "Exposures (metadata only; no secrets are collected)", "columns": ["Account", "Domain", "Breach", "Breach date", "Exposed data", "Severity", "Source", "Status"], "rows": [[r.exposed_identifier, d, r.breach_name, str(r.breach_date or ""), ", ".join(r.exposed_data_classes), r.severity, r.source_provider, r.remediation_status.replace("_", " ")] for r, d in rows]})  # fmt: skip
    if kind == "api_guardian_owasp":
        by_cat = await _group(db, v.owasp_category, v.source_engine == "api_guardian", v.last_detected_at >= start, *real(v), *on_asset(v.asset_id))  # fmt: skip
        from app.modules.api_guardian.checks import OWASP

        tested = {1, 2, 3, 4, 5, 8, 9}
        tables.append({"title": "OWASP API Security Top 10 (2023) coverage", "columns": ["Category", "Findings", "Covered by automated checks"], "rows": [[name, by_cat.get(name, 0), "yes" if n in tested else "no, needs a manual review"] for n, name in OWASP.items()]})  # fmt: skip
        await vuln_table("api_guardian", "Findings")
        jobs = (await db.execute(select(func.count()).select_from(ScanJob).where(ScanJob.engine == "api_guardian", in_window(ScanJob.created_at)))).scalar_one()  # fmt: skip
        facts += [("Scans in this period", jobs), ("Findings", sum(by_cat.values()))]
    if kind == "dependency_patch_compliance":
        by = await _group(db, v.severity, v.source_engine == "securebank_auditor", v.status.in_(["open", "in_progress"]), *real(v), *on_asset(v.asset_id))  # fmt: skip
        kev = (await db.execute(select(func.count()).select_from(v).where(v.is_kev_listed, v.status.in_(["open", "in_progress"]), *real(v)))).scalar_one()  # fmt: skip
        late = (await db.execute(select(func.count()).select_from(RemediationTask).where(RemediationTask.due_at < utcnow(), RemediationTask.status.not_in(["done", "cancelled"])))).scalar_one()  # fmt: skip
        facts += [("Open findings", sum(by.values())), ("Critical", by.get("critical", 0)), ("Known exploited (CISA KEV)", kev), ("Overdue patch tasks", late)]  # fmt: skip
        await vuln_table("securebank_auditor", "Findings by patch priority")
    if kind == "incident_audit_readiness":
        organisation = (await db.execute(select(Organization))).scalars().first()
        chain = await verify_chain(db, organisation.id)
        mfa = (await db.execute(select(func.count(), func.count().filter(User.mfa_enabled)).where(User.status == "active"))).one()  # fmt: skip
        actions = (await db.execute(select(AuditLog.action, func.count(), func.max(AuditLog.occurred_at)).where(in_window(AuditLog.occurred_at)).group_by(AuditLog.action).order_by(func.count().desc()).limit(60))).all()  # fmt: skip
        verified = (await db.execute(select(func.count()).select_from(Domain).where(Domain.verification_status == "verified"))).scalar_one()  # fmt: skip
        good = chain["valid"]
        facts += [("Audit log hash chain", f"{'intact' if good else 'BROKEN'} ({chain['entries_checked']} entries checked)"), ("Members with two-step verification", f"{mfa[1]} of {mfa[0]}")]  # fmt: skip
        tables.append({"title": "Audit activity", "columns": ["Action", "Count", "Latest (UTC)"], "rows": [[x, n, t.strftime("%Y-%m-%d %H:%M")] for x, n, t in actions]})  # fmt: skip
        checks = [
            ["CERT-In Directions (2022)", "Logs kept for 180 days or more", "met" if organisation.audit_retention_days >= 180 and organisation.event_retention_days >= 180 else "gap: raise event retention to 180 days"],
            ["CERT-In Directions (2022)", "Reportable incidents assessed within 6 hours", "supported: timer shown on critical cases; reporting is a legal decision"],
            ["DPDPA 2023", "Data minimisation: no passwords or card numbers stored", "met: refused at the edge"],
            ["DPDPA 2023", "Notices, consent and processor agreements", "needs a legal review"],
            ["NIST CSF 2.0 PR.AA", "Two-step verification for everyone", "met" if mfa[0] == mfa[1] else "partly met"],
            ["NIST CSF 2.0 DE.CM", "Continuous monitoring of sign-ins and transfers", "supported"],
            ["NIST CSF 2.0 ID.AM", "Verified asset ownership", "met" if verified else "gap: verify a domain"],
            ["OWASP ASVS V7", "Append-only, tamper-evident audit log", "met" if good else "gap: chain verification failed"],
        ]  # fmt: skip
        tables.append({"title": "Readiness checklist", "columns": ["Reference", "Control", "State"], "rows": checks})
    if kind == "incident_closure":
        from app.db.models import IncidentEvidence

        case = await db.get(Incident, uuid.UUID(incident_id or ""))
        facts += [("Case", f"{case.incident_number}: {case.title}"), ("Priority", case.priority), ("Status", case.status), ("Result", (case.closing_disposition or "not closed").replace("_", " ")), ("Opened (UTC)", case.created_at.strftime("%Y-%m-%d %H:%M")), ("Closed (UTC)", case.closed_at.strftime("%Y-%m-%d %H:%M") if case.closed_at else ""), ("Resolution", case.resolution_summary or "")]  # fmt: skip
        rows = (await db.execute(select(IncidentEvidence).where(IncidentEvidence.incident_id == case.id).order_by(IncidentEvidence.created_at))).scalars()  # fmt: skip
        tables.append({"title": "Timeline and evidence", "columns": ["Time (UTC)", "Type", "Entry", "SHA-256"], "rows": [[r.created_at.strftime("%Y-%m-%d %H:%M"), r.evidence_type.replace("_", " "), r.title, r.sha256_digest or ""] for r in rows]})  # fmt: skip
        synthetic = synthetic or case.is_synthetic
    return {"facts": facts, "tables": tables, "synthetic": synthetic}


def neutral(value: Any) -> Any:
    """Stop spreadsheets from running a cell as a formula."""
    text = "" if value is None else str(value)
    return f"'{text}" if text.lstrip("\t\r\n ")[:1] in ("=", "+", "-", "@") and not isinstance(value, int | float) or text[:1] in ("\t", "\r") else text  # fmt: skip


def to_csv(meta: dict[str, Any], data: dict[str, Any]) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow([meta["title"]])
    writer.writerow([neutral(meta["organisation"]), meta["period"], meta["generated_at"]])
    if data["synthetic"]:
        writer.writerow([WATERMARK])
    for label, value in data["facts"]:
        writer.writerow([neutral(label), neutral(value)])
    for table in data["tables"]:
        writer.writerow([])
        writer.writerow([table["title"]])
        writer.writerow(table["columns"])
        writer.writerows([[neutral(c) for c in row] for row in table["rows"]])
    return out.getvalue().encode("utf-8-sig")


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{{ m.title }}</title><style>
@page { size: A4; margin: 18mm 15mm 20mm; @bottom-left { content: "{{ m.footer }}"; font: 8pt sans-serif; color: #475569 }
 @bottom-right { content: counter(page) " / " counter(pages); font: 8pt sans-serif; color: #475569 } }
body { font: 9.5pt/1.45 "DejaVu Sans", "Liberation Sans", sans-serif; color: #0f172a }
h1 { font-size: 19pt; margin: 0 0 2mm } h2 { font-size: 12pt; margin: 8mm 0 2mm; break-after: avoid }
.sub { color: #475569; margin: 0 0 6mm } .mark { background: #fef3c7; border: 1px solid #b45309; color: #78350f; padding: 2mm 3mm; font-weight: bold; margin: 0 0 5mm }
table { width: 100%; border-collapse: collapse; table-layout: auto } th { text-align: left; font-size: 8pt; color: #334155; border-bottom: 1.2px solid #0f172a; padding: 1.4mm }
td { padding: 1.4mm; border-bottom: .4px solid #cbd5e1; vertical-align: top; overflow-wrap: anywhere; font-size: 8.3pt } tr { break-inside: avoid }
.facts td:first-child { width: 45%; color: #334155 } .facts td { font-size: 9.5pt }
.ghost { position: fixed; top: 110mm; left: 0; right: 0; text-align: center; transform: rotate(-32deg); font-size: 27pt; color: rgba(180,83,9,.13); font-weight: bold }
</style></head><body>{% if d.synthetic %}<div class="ghost">{{ mark }}</div>{% endif %}
<h1>{{ m.title }}</h1><p class="sub">{{ m.organisation }} · {{ m.period }} · generated {{ m.generated_at }}</p>
{% if d.synthetic %}<p class="mark">{{ mark }}</p>{% endif %}
<table class="facts">{% for label, value in d.facts %}<tr><td>{{ label }}</td><td>{{ value }}</td></tr>{% endfor %}</table>
{% for t in d.tables %}<h2>{{ t.title }}</h2>{% if t.rows %}<table><thead><tr>{% for c in t.columns %}<th>{{ c }}</th>{% endfor %}</tr></thead>
<tbody>{% for row in t.rows %}<tr>{% for c in row %}<td>{{ c if c is not none else "" }}</td>{% endfor %}</tr>{% endfor %}</tbody></table>
{% else %}<p>Nothing to report for this period.</p>{% endif %}{% endfor %}<p class="sub">{{ notice }}</p></body></html>"""


def _no_fetch(url: str, *_: Any, **__: Any) -> Any:
    raise ValueError(f"External resources are blocked: {url[:60]}")


def to_pdf(meta: dict[str, Any], data: dict[str, Any]) -> bytes:
    from weasyprint import HTML

    page = Environment(autoescape=select_autoescape(default=True, default_for_string=True)).from_string(PAGE)
    html = page.render(m={**meta, "footer": "CYBERSHIELD AI - Confidential"}, d=data, mark=WATERMARK, notice=NOTICE)
    return HTML(string=html, url_fetcher=_no_fetch).write_pdf()


async def render_report(org_id: str, report_id: str) -> None:
    job = await start_job(org_id, report_id)
    if job is None:
        return
    async with guarded_job(org_id, report_id):
        org, c = uuid.UUID(org_id), job.config_json
        start = datetime.combine(date.fromisoformat(c["date_from"]), time.min, utcnow().tzinfo)
        end = datetime.combine(date.fromisoformat(c["date_to"]), time.max, utcnow().tzinfo)
        results = None
        if job.job_type == "attack_simulation":
            from app.modules.reports import stress

            results = await stress.run(org)
        async with db_session(org_id=org) as db:
            organisation = await db.get(Organization, org)
            if results is not None:
                data = annex.simulation(results)
            elif job.job_type == "certin_annex":
                data = await annex.gather(db, uuid.UUID(c["incident_id"]))
            else:
                data = await gather(db, job.job_type, start, end, c["include_synthetic"], [uuid.UUID(x) for x in c.get("filter_asset_ids", [])], c.get("incident_id"))  # fmt: skip
        if c.get("masked"):
            data = {**data, "facts": [(k, mask_emails(v)) for k, v in data["facts"]], "tables": mask_emails(data["tables"])}  # fmt: skip
        meta = {"title": TEMPLATES[job.job_type], "organisation": organisation.name, "period": f"{c['date_from']} to {c['date_to']} (UTC)", "generated_at": utcnow().strftime("%Y-%m-%d %H:%M UTC")}  # fmt: skip
        if c["format"] == "pdf":
            blob, mime = await asyncio.to_thread(to_pdf, meta, data), "application/pdf"
        elif c["format"] == "csv":
            blob, mime = to_csv(meta, data), "text/csv"
        else:
            body = {**meta, "watermark": WATERMARK if data["synthetic"] else None, "facts": dict(data["facts"]), "tables": [{"title": t["title"], "rows": [dict(zip(t["columns"], r, strict=True)) for r in t["rows"]]} for t in data["tables"]], "notice": NOTICE}  # fmt: skip
            blob, mime = json.dumps(body, default=str, indent=2).encode(), "application/json"
        key = f"{org_id}/{report_id}.{c['format']}"
        await storage.put("reports", key, blob, mime)
        await finish_job(org_id, report_id, "completed", artifact_storage_key=key, artifact_sha256=hashlib.sha256(blob).hexdigest(), config_json={**c, "size": len(blob), "contains_synthetic": data["synthetic"], **({"results": results} if results is not None else {})})  # fmt: skip
        if job.authorized_by:
            from app.modules.notifications.service import notify_users

            await notify_users(org, [job.authorized_by], [], severity="medium", source_type="report", source_id=job.id, title=f"Your report is ready: {TEMPLATES[job.job_type]}", deep_link="/reports")  # fmt: skip


async def run_schedules(org_id: uuid.UUID) -> int:
    from app.workers.dispatch import enqueue

    now, jobs = utcnow(), []
    async with db_session(org_id=org_id) as db:
        rows = (await db.execute(select(ReportSchedule).where(ReportSchedule.enabled, ReportSchedule.next_run_at <= now).with_for_update(skip_locked=True))).scalars()  # fmt: skip
        for s in rows:
            days = 7 if s.cadence == "weekly" else 30
            job = ScanJob(id=uuid.uuid4(), organization_id=org_id, engine="reports", job_type=s.report_type, target_summary=TEMPLATES[s.report_type], authorized_by=s.created_by, config_json={"format": s.format, "date_from": (now - timedelta(days=days)).date().isoformat(), "date_to": now.date().isoformat(), "include_synthetic": False, "scheduled": True})  # fmt: skip
            db.add(job)
            jobs.append(job.id)
            s.last_run_at = now
            while s.next_run_at <= now:
                s.next_run_at += timedelta(days=days)
    for job_id in jobs:
        await enqueue("render_report", org_id=str(org_id), report_id=str(job_id))
    return len(jobs)
