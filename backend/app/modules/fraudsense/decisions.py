"""Stores payment decisions after the bank has its answer, and handles everything else on the payments stream."""

import uuid
from collections import defaultdict
from datetime import datetime
from typing import Any

from sqlalchemy.dialects.postgresql import insert

from app.core.audit import audit
from app.db.models import PaymentDecision
from app.db.session import db_session
from app.modules.intelligence_hub.alerts import after_alerts, raise_alert


async def store_decisions(org_id: uuid.UUID, bodies: list[dict[str, Any]]) -> None:
    raised = []
    async with db_session(org_id=org_id) as db:
        for body in bodies:
            e = body["event"]
            at = datetime.fromisoformat(e["decided_at"])
            values = {k: e[k] for k in ("external_tx_ref", "account_pseudonym", "beneficiary_pseudonym", "amount", "currency", "channel", "decision", "risk_score", "reasons", "degraded", "latency_ms")}  # fmt: skip
            row = insert(PaymentDecision).values(id=uuid.UUID(e["evaluation_id"]), organization_id=org_id, vendor_id=uuid.UUID(e["vendor_id"]) if e["vendor_id"] else None, is_synthetic=e["is_synthetic"], decided_at=at, **values)  # fmt: skip
            new, old = row.excluded, PaymentDecision
            # A later check of the same payment (after the second step) replaces the first, but never a person's answer.
            row = row.on_conflict_do_update(index_elements=["organization_id", "external_tx_ref"], set_={k: getattr(new, k) for k in ("decision", "risk_score", "reasons", "degraded", "latency_ms", "decided_at")}, where=old.resolution.is_(None) & (old.decided_at <= new.decided_at))  # fmt: skip
            stored = (await db.execute(row.returning(PaymentDecision.id))).first()
            if stored is None or e["decision"] == "ALLOW":
                continue
            await audit(db, f"payment.{'held' if e['decision'] == 'HOLD_FOR_REVIEW' else 'step_up'}", "payment_decision", stored.id, org_id=org_id, actor_type="system", details={"external_tx_ref": e["external_tx_ref"], "reasons": [r["code"] for r in e["reasons"]], "degraded": e["degraded"]})  # fmt: skip
            if e["decision"] == "HOLD_FOR_REVIEW":
                score = max(75.0, e["risk_score"] or 0)
                raised.append(await raise_alert(
                    db, org_id, engine="fraudsense", rule="FS_PAYMENT_HELD", target=f"{e['account_pseudonym']}|{e['beneficiary_pseudonym'] or ''}", title=f"Payment held for review: {e['currency']} {e['amount']:,.0f} from {e['account_pseudonym']}",
                    description="; ".join(r["reason"] for r in e["reasons"]) + ".", score=score, confidence=0.7, at=at, evidence=[str(stored.id)], synthetic=e["is_synthetic"],
                    explanation={"rule_hits": [{"code": r["code"], "score": score, "reason": r["reason"]} for r in e["reasons"]], "actor_ref": e["account_pseudonym"], "external_tx_ref": e["external_tx_ref"]},
                ))  # fmt: skip
    await after_alerts(org_id, [r for r in raised if r])


async def process_payments(org_id: uuid.UUID, bodies: list[dict[str, Any]]) -> int:
    from app.modules.api_guardian.runtime import process_runtime
    from app.modules.bankshield.client_signals import process_client_signals
    from app.modules.bankshield.workflow import process_workflow
    from app.modules.integrations.external import process_external
    from app.modules.vendors.service import on_signal

    kinds: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for body in bodies:
        kinds[body["kind"]].append(body)
    if kinds["workflow"]:
        await process_workflow(org_id, kinds["workflow"])
    if kinds["decision"]:
        await store_decisions(org_id, kinds["decision"])
    if kinds["runtime"]:
        await process_runtime(org_id, kinds["runtime"])
    if kinds["client"]:
        await process_client_signals(org_id, kinds["client"])
    if kinds["external"]:
        await process_external(org_id, kinds["external"])
    for body in kinds["vendor_signal"]:
        await on_signal(org_id, body["event"])
    return len(bodies)
