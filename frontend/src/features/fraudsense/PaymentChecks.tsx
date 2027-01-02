import { useState } from "react";
import { ago, dateTime, money, num, words } from "@/components/format";
import { Button, ConfirmButton, Dialog, Input, Select, Textarea } from "@/components/ui/controls";
import { KpiStatCard } from "@/components/ui/KpiStatCard";
import { Card, EmptyState, Facts, Loaded, RiskBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useList } from "@/hooks/useApi";
import { del, post } from "@/services/api";
import { usePermission } from "@/stores/session";

interface Decision {
  id: string; external_tx_ref: string; account_pseudonym: string; beneficiary_pseudonym: string | null; amount: number; currency: string; channel: string; vendor_name: string | null;
  decision: "ALLOW" | "STEP_UP_MFA" | "HOLD_FOR_REVIEW"; risk_score: number | null; reasons: { code: string; reason: string; effect: string }[]; degraded: boolean; latency_ms: number | null;
  resolution: "released" | "rejected" | null; resolved_at: string | null; resolution_note: string | null; is_synthetic: boolean; decided_at: string;
}
interface Totals { allowed: number; step_up: number; held: number; waiting: number; p95_ms: number | null; incomplete: number }
interface Blocked { id: string; beneficiary_ref: string; account_ref: string | null; until: string | null; reason: string; created_at: string }

const LOOK = { ALLOW: ["safe", "Allowed"], STEP_UP_MFA: ["medium", "Second step asked"], HOLD_FOR_REVIEW: ["high", "On hold"] } as const;
export function DecisionBadge({ d }: { d: Pick<Decision, "decision" | "resolution"> }) {
  if (d.resolution) return <RiskBadge level={d.resolution === "released" ? "safe" : "critical"} label={d.resolution === "released" ? "Released" : "Rejected"} />;
  const [level, label] = LOOK[d.decision];
  return <RiskBadge level={level} label={label} />;
}

export function PaymentChecks() {
  const [state, setState] = useState("waiting");
  const totals = useApi<Totals>("/fraudsense/decisions/summary", { refetchInterval: 30_000 });
  const list = useList<Decision>(`/fraudsense/decisions?state=${state}&limit=50`, { refetchInterval: 10_000 });
  const [open, setOpen] = useState<Decision | null>(null);
  const t = totals.data;
  const columns: Column<Decision>[] = [
    { id: "a", header: "Account", accessorKey: "account_pseudonym", meta: { mono: true } }, { id: "m", header: "Amount", accessorKey: "amount", cell: ({ row }) => money(row.original.amount, row.original.currency), meta: { className: "tnum whitespace-nowrap" } },
    { id: "d", header: "Answer", accessorKey: "decision", cell: ({ row }) => <span className="flex flex-wrap gap-1"><DecisionBadge d={row.original} />{row.original.is_synthetic && <SyntheticBadge />}</span> },
    { id: "w", header: "Main reason", cell: ({ row }) => row.original.reasons[0]?.reason ?? "Nothing unusual", meta: { className: "min-w-64" } }, { id: "v", header: "Through", cell: ({ row }) => row.original.vendor_name ?? "Own channel" },
    { id: "t", header: "Time", accessorKey: "decided_at", cell: ({ row }) => <span className="whitespace-nowrap text-muted">{ago(row.original.decided_at)}</span> },
  ];
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <KpiStatCard label="Waiting for a person" value={t?.waiting} /><KpiStatCard label="On hold, 24 hours" value={t?.held} note={t ? `${num(t.step_up)} asked for a second step` : ""} />
        <KpiStatCard label="Allowed, 24 hours" value={t?.allowed} /><KpiStatCard label="Answer time, 95%" value={t?.p95_ms} unit={t?.p95_ms == null ? undefined : "ms"} note={t?.incomplete ? `${num(t.incomplete)} checks did not finish in time` : "Target: under 50 ms"} />
      </div>
      <Card title="Payments checked before release" flush action={<select aria-label="Which payments" className="field w-auto" value={state} onChange={(e) => setState(e.target.value)}><option value="waiting">Waiting for a person</option><option value="held">All held</option><option value="step_up">Second step asked</option><option value="all">All payments</option></select>}>
        <TelemetryTable label="Checked payments" columns={columns} rows={list.rows} rowId={(d) => d.id} rowLabel={(d) => `${d.account_pseudonym}, ${money(d.amount, d.currency)}`} onRow={setOpen} query={list} empty={<EmptyState title="No payments here">{state === "waiting" ? "A payment shows up when the check puts it on hold." : "The bank asks for each payment before it releases it. The integration guide shows how."}</EmptyState>} />
      </Card>
      {open && <DecisionDrawer d={open} onClose={() => setOpen(null)} />}
    </div>
  );
}

function DecisionDrawer({ d, onClose }: { d: Decision; onClose: () => void }) {
  const review = usePermission("fraudsense:review");
  const [outcome, setOutcome] = useState("rejected");
  const [note, setNote] = useState("");
  const act = useAct(() => post(`/fraudsense/decisions/${d.id}/resolve`, { outcome, note }), { quiet: true, refresh: ["/fraudsense"], done: outcome === "released" ? "Released. The bank gets this answer when it asks again." : "Rejected. The payment stays on hold.", onSuccess: onClose });
  const waiting = d.decision === "HOLD_FOR_REVIEW" && !d.resolution;
  return (
    <Dialog side title="Payment check" onClose={onClose}>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center gap-2"><DecisionBadge d={d} />{d.is_synthetic && <SyntheticBadge />}{waiting && <span className="text-xs text-medium">A hold is a pause, not proof of fraud.</span>}</div>
        <Facts items={[["Amount", money(d.amount, d.currency)], ["Account", <code key="a" className="mono">{d.account_pseudonym}</code>], ["Beneficiary", d.beneficiary_pseudonym && <code key="b" className="mono">{d.beneficiary_pseudonym}</code>], ["Channel", words(d.channel)], ["Through", d.vendor_name ?? "Own channel"], ["Reference", <code key="r" className="mono break-all">{d.external_tx_ref}</code>], ["Checked", dateTime(d.decided_at, true)], ["Risk score", d.risk_score == null ? "Not finished in time" : num(Math.round(d.risk_score))]]} />
        <div><h3 className="mb-2 font-semibold">Why</h3>{d.reasons.length ? <ul className="list-disc space-y-1.5 pl-5">{d.reasons.map((r) => <li key={r.code + r.reason}>{r.reason}</li>)}</ul> : <p className="text-muted">Nothing unusual was found.</p>}</div>
        {d.resolution && <Facts items={[["Decided", dateTime(d.resolved_at)], ["Note", d.resolution_note]]} />}
        {waiting && review && (
          <form className="space-y-3 border-t border-line pt-5" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
            <Select label="Your decision" value={outcome} onChange={(e) => setOutcome(e.target.value)} options={[{ value: "rejected", label: "Keep it on hold" }, { value: "released", label: "Release the payment" }]} />
            <Textarea label="What you checked" required minLength={10} value={note} onChange={(e) => setNote(e.target.value)} hint="10 characters or more. Goes into the audit log." />
            <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Save decision</Button>
          </form>
        )}
      </div>
    </Dialog>
  );
}

export function BlockedBeneficiaries() {
  const q = useApi<Blocked[]>("/fraudsense/blocked-beneficiaries");
  const review = usePermission("fraudsense:review");
  const [adding, setAdding] = useState(false);
  const drop = useAct((id: string) => del(`/fraudsense/blocked-beneficiaries/${id}`), { refresh: ["/fraudsense/blocked"], done: "Taken off the list." });
  return (
    <Card title="Blocked beneficiaries" flush action={review && <Button tone="primary" onClick={() => setAdding(true)}>Block a beneficiary</Button>}>
      <Loaded query={q} empty={<EmptyState title="Nobody is blocked">Every payment to a blocked beneficiary is put on hold.</EmptyState>}>{(rows) => <ul>{rows.map((b) => <li key={b.id} className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-3 last:border-0"><div className="min-w-0 flex-1 basis-60"><code className="mono break-all">{b.beneficiary_ref}</code><p className="mt-1 text-xs text-muted">{b.reason}. {b.account_ref ? `Only for ${b.account_ref}` : "For every account"}{b.until ? `, until ${dateTime(b.until)}` : ""}.</p></div>{review && <ConfirmButton title={`Allow payments to ${b.beneficiary_ref} again?`} label="Unblock" confirm="Unblock" onConfirm={() => drop.mutate(b.id)}>Payments are then checked like any other.</ConfirmButton>}</li>)}</ul>}</Loaded>
      {adding && <BlockForm onClose={() => setAdding(false)} />}
    </Card>
  );
}

function BlockForm({ onClose }: { onClose: () => void }) {
  const [f, setF] = useState({ beneficiary: "", account: "", days: "", reason: "" });
  const act = useAct(() => post("/fraudsense/blocked-beneficiaries", { beneficiary_ref: f.beneficiary.trim(), reason: f.reason, ...(f.account.trim() ? { account_ref: f.account.trim() } : {}), ...(f.days ? { until: new Date(Date.now() + Number(f.days) * 86_400_000).toISOString() } : {}) }), { quiet: true, refresh: ["/fraudsense/blocked"], done: "Blocked. It applies to the next payment.", onSuccess: onClose });
  return (
    <Dialog title="Block a beneficiary" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <Input label="Beneficiary pseudonym" required value={f.beneficiary} onChange={(e) => setF({ ...f, beneficiary: e.target.value })} error={act.error?.field("beneficiary_ref")} />
      <Input label="Only for this account (optional)" value={f.account} onChange={(e) => setF({ ...f, account: e.target.value })} hint="Empty blocks it for every account." />
      <Input label="For how many days (optional)" type="number" min={1} max={3650} value={f.days} onChange={(e) => setF({ ...f, days: e.target.value })} hint="Empty means until somebody unblocks it." />
      <Input label="Reason" required minLength={5} value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} />
      <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Block</Button>
    </form></Dialog>
  );
}
