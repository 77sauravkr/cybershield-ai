import { useState } from "react";
import { dateTime, money, num, words } from "@/components/format";
import { Checkbox } from "@/components/ui/controls";
import { JsonEvidenceDrawer } from "@/components/ui/JsonEvidenceDrawer";
import { EmptyState, RiskBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { useList } from "@/hooks/useApi";

interface Step {
  id: string; tx_ref: string; step_type: string; actor_ref: string; account_ref: string | null; source_ip: string | null; amount: number | null; currency: string | null; item_count: number | null;
  findings: { code: string; reason: string }[]; occurred_at: string; is_synthetic: boolean;
}
const LABELS: Record<string, string> = { maker_created: "Payment made", checker_approved: "Payment approved", otp_challenge_passed: "One-time code entered", otp_challenge_bypassed: "One-time code skipped", beneficiary_bulk_added: "Beneficiaries added", limit_modified: "Limit changed" };

/** Who made a corporate payment, who approved it, and whether the usual checks happened. */
export function Approvals() {
  const [flagged, setFlagged] = useState(true);
  const [open, setOpen] = useState<Step | null>(null);
  const list = useList<Step>(`/bankshield/workflow-events?flagged=${flagged}&limit=50`, { refetchInterval: 20_000 });
  const columns: Column<Step>[] = [
    { id: "t", header: "Time", accessorKey: "occurred_at", cell: ({ row }) => dateTime(row.original.occurred_at), meta: { mono: true, className: "whitespace-nowrap" } }, { id: "s", header: "Step", cell: ({ row }) => <span className="flex flex-wrap gap-1.5">{LABELS[row.original.step_type] ?? words(row.original.step_type)}{row.original.is_synthetic && <SyntheticBadge />}</span> },
    { id: "r", header: "Payment", accessorKey: "tx_ref", meta: { mono: true } }, { id: "a", header: "Person", accessorKey: "actor_ref", meta: { mono: true } },
    { id: "m", header: "Amount", cell: ({ row }) => row.original.amount != null && row.original.currency ? money(row.original.amount, row.original.currency) : row.original.item_count != null ? `${num(row.original.item_count)} items` : "—", meta: { className: "tnum whitespace-nowrap" } },
    { id: "f", header: "What was wrong", cell: ({ row }) => row.original.findings.length ? <span className="flex flex-col items-start gap-1">{row.original.findings.map((f) => <RiskBadge key={f.code} level={f.code === "BS_MC_SAME_ADDRESS" ? "low" : "high"} label={f.reason} />)}</span> : <span className="text-muted">Nothing</span>, meta: { className: "min-w-72 [&_span]:whitespace-normal" } },
  ];
  return (
    <>
      <div className="px-4 pt-4"><Checkbox label="Only steps with a warning" checked={flagged} onChange={(e) => setFlagged(e.target.checked)} /></div>
      <TelemetryTable label="Corporate approvals" columns={columns} rows={list.rows} rowId={(s) => s.id} rowLabel={(s) => `${LABELS[s.step_type]}, ${s.tx_ref}`} onRow={setOpen} query={list} empty={<EmptyState title={flagged ? "No warnings" : "No approval steps yet"}>{flagged ? "Payments had two people and a one-time code." : "Send maker, checker and one-time-code steps to see them here. The integration guide shows how."}</EmptyState>} />
      {open && <JsonEvidenceDrawer title={`${LABELS[open.step_type]}: ${open.tx_ref}`} value={open} onClose={() => setOpen(null)} />}
    </>
  );
}
