"""A draft for the two reports an Indian bank may owe after an incident: CERT-In within 6 hours, and the RBI.

It fills in what the platform knows and leaves the rest visibly open. We do not hold an official machine-readable form, so the order
of the fields is ours. A person checks it against the current form, decides whether to report, and sends it. Nothing is sent from here."""

import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Asset, Incident, IncidentEvidence, Organization, SoarAction, ThreatAlert

OPEN = "TO BE FILLED IN"
# Rule prefixes -> the kind of incident that the CERT-In Directions of 28 April 2022 describe. A suggestion for a person to confirm.
TYPES = (
    (("EDR_RANSOMWARE",), "Malicious code attack (ransomware)"), (("LW_LOOKALIKE", "BS_REMOTE", "BS_PASTED", "BS_SCREEN"), "Identity theft, spoofing or phishing"), (("BS_EDGE_BOT",), "Denial of service, or automated attack on a server"),
    (("FS_", "PAY_", "BS_MC_", "VG_"), "Attack or incident affecting a digital payment system"), (("AG_",), "Attack on an application or server"), (("CLOUD_", "AWS_"), "Attack or suspicious activity affecting cloud systems"),
    (("PAM_", "LW_"), "Data breach or data leak"), (("BS_", "DECEPTION"), "Unauthorised access to an IT system or data"), (("SBA_",), "Compromise of a system through a known weakness"),
)  # fmt: skip


def kind_of(rules: list[str]) -> str:
    found = list(dict.fromkeys(text for r in rules for prefixes, text in TYPES if r.startswith(prefixes)))
    return "; ".join(found[:3]) or OPEN


def stamp(at: datetime | None) -> str:
    return f"{at:%Y-%m-%d %H:%M} UTC ({at + timedelta(hours=5, minutes=30):%H:%M} India)" if at else OPEN


async def gather(db: AsyncSession, incident_id: uuid.UUID) -> dict[str, Any]:
    case = await db.get(Incident, incident_id)
    organisation = (await db.execute(select(Organization))).scalars().first()
    asset = await db.get(Asset, case.asset_id) if case.asset_id else None
    alerts = (await db.execute(select(ThreatAlert).where(ThreatAlert.incident_id == incident_id).order_by(ThreatAlert.first_seen_at).limit(200))).scalars().all()
    evidence = (await db.execute(select(IncidentEvidence).where(IncidentEvidence.incident_id == incident_id).order_by(IncidentEvidence.created_at).limit(300))).scalars().all()
    actions = (await db.execute(select(SoarAction).where(SoarAction.incident_id == incident_id).order_by(SoarAction.created_at))).scalars().all()
    addresses = sorted({str(a.explanation_json["source_ip"]) for a in alerts if a.explanation_json.get("source_ip")})
    first = min((a.first_seen_at for a in alerts), default=None)
    facts = [
        ("Status of this document", "DRAFT. A person must check it, decide whether to report, and send it"), ("Organisation", organisation.name), ("Sector", organisation.industry_type.replace("_", " ").upper()),
        ("Contact person, role, telephone, email", OPEN), ("Our case number", case.incident_number), ("Incident", case.title), ("Suggested type, to be confirmed", kind_of([a.rule_code for a in alerts])),
        ("First sign of it", stamp(first)), ("Noticed (case opened)", stamp(case.created_at)), ("Six hours after noticing", stamp(case.created_at + timedelta(hours=6))),
        ("Severity", f"{case.severity}, {case.priority}"), ("Affected system", f"{asset.name} ({asset.asset_type.replace('_', ' ')}, {asset.criticality})" if asset else OPEN), ("Location of the system", OPEN),
        ("Source addresses seen", ", ".join(addresses[:20]) or "none recorded"), ("Is it still going on?", "contained" if case.contained_at else "not yet contained"), ("Customers or records affected", OPEN), ("Amount of money affected", OPEN),
        ("Effect on services to customers", OPEN), ("Reported to police or others", OPEN), ("Result of the investigation", case.resolution_summary or "still open"),
    ]  # fmt: skip
    day = "%Y-%m-%d %H:%M"
    tables = [
        {"title": "What was seen", "columns": ["First (UTC)", "Last (UTC)", "Sign", "Severity", "Times"], "rows": [[a.first_seen_at.strftime(day), a.last_seen_at.strftime(day), a.title, a.severity, a.occurrence_count] for a in alerts]},
        {"title": "What was done", "columns": ["Time (UTC)", "Entry", "SHA-256 of the file"], "rows": [[e.created_at.strftime(day), e.title, e.sha256_digest or ""] for e in evidence]},
        {"title": "Containment", "columns": ["Asked (UTC)", "Action", "On", "State"], "rows": [[x.created_at.strftime(day), x.playbook.replace("_", " "), x.result_json.get("vendor") or x.target_ref, x.status.replace("_", " ")] for x in actions]},
        {"title": "Before you send it", "columns": ["Check"], "rows": [["Compare with the current CERT-In form and the RBI's own reporting channel; this layout is ours"], ["Fill in every field that says TO BE FILLED IN"], ["Have your legal counsel decide whether and to whom this is reportable"], ["Keep the logs of at least the last 180 days"], ["Remove what the receiver does not need, above all customer data"]]},
    ]  # fmt: skip
    return {"facts": facts, "tables": tables, "synthetic": case.is_synthetic}


def simulation(results: list[dict[str, Any]]) -> dict[str, Any]:
    caught = [r for r in results if r["caught"]]
    areas = sorted({r["area"] for r in results})
    return {
        "facts": [("Attacks played", len(results)), ("Noticed", f"{len(caught)} of {len(results)}"), *((f"{a}", f"{sum(r['caught'] for r in results if r['area'] == a)} of {sum(r['area'] == a for r in results)}") for a in areas), ("What this shows", "That this platform's rules react to made-up versions of known attacks. It does not test the bank's own systems and is not a certificate.")],  # fmt: skip
        "tables": [{"title": "Results", "columns": ["No.", "Attack", "Area", "Result", "Signs seen", "Time (ms)"], "rows": [[r["code"], r["title"], r["area"], "noticed" if r["caught"] else f"error: {r['error']}" if r["error"] else "MISSED", ", ".join(r["seen"]), r["ms"]] for r in results]}],  # fmt: skip
        "synthetic": True,
    }
