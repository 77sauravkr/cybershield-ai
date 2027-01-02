import { useState } from "react";
import { ago, day } from "@/components/format";
import { Button } from "@/components/ui/controls";
import { Card, EmptyState, RiskBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { useAct, useList } from "@/hooks/useApi";
import { patch, post } from "@/services/api";
import { usePermission } from "@/stores/session";
import type { Domain } from "@/types";

interface Lookalike { id: string; domain: string; imitates: string; reason: string; score: number; issuer: string | null; certificate_from: string | null; detected_at: string; takedown_status: string; is_synthetic: boolean }
const STATES: [string, string][] = [["new", "New"], ["reported", "Takedown asked"], ["taken_down", "Taken down"], ["ours", "Belongs to us"], ["harmless", "Harmless"]];

/** Addresses that imitate a verified domain. Shown as plain text on purpose: nobody should open them by accident. */
export function Lookalikes({ domains }: { domains: Domain[] }) {
  const manage = usePermission("leakwatch:manage");
  const [state, setState] = useState("new");
  const list = useList<Lookalike>(`/leakwatch/lookalike-domains?status=${state}&limit=50`);
  const real = domains.filter((d) => d.verification_status === "verified" && !d.is_synthetic);
  const look = useAct(() => Promise.all(real.map((d) => post(`/leakwatch/domains/${d.domain_id}/lookalikes`))), { refresh: ["/leakwatch/lookalike"], done: "Looking now. It can take a few minutes." });
  const mark = useAct((x: { id: string; takedown_status: string }) => patch(`/leakwatch/lookalike-domains/${x.id}`, { takedown_status: x.takedown_status }), { refresh: ["/leakwatch/lookalike"], done: "Saved." });
  const columns: Column<Lookalike>[] = [
    { id: "d", header: "Address", accessorKey: "domain", cell: ({ row }) => <span className="flex flex-wrap gap-1.5 break-all">{row.original.domain}{row.original.is_synthetic && <SyntheticBadge />}</span>, meta: { mono: true } }, { id: "o", header: "Imitates", accessorKey: "imitates", meta: { mono: true, className: "break-all" } },
    { id: "s", header: "Likeness", accessorKey: "score", cell: ({ row }) => <RiskBadge level={row.original.score >= 84 ? "critical" : row.original.score >= 75 ? "high" : "medium"} score={row.original.score} /> }, { id: "r", header: "Why", accessorKey: "reason", meta: { className: "min-w-56" } },
    { id: "c", header: "Certificate", cell: ({ row }) => row.original.issuer ? `${row.original.issuer}${row.original.certificate_from ? `, ${day(row.original.certificate_from, true)}` : ""}` : "None seen" }, { id: "t", header: "Found", accessorKey: "detected_at", cell: ({ row }) => <span className="whitespace-nowrap text-muted">{ago(row.original.detected_at)}</span> },
    { id: "x", header: "Status", cell: ({ row }) => manage ? <select aria-label={`Status of ${row.original.domain}`} className="field w-auto" value={row.original.takedown_status} onChange={(e) => mark.mutate({ id: row.original.id, takedown_status: e.target.value })}>{STATES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select> : STATES.find(([v]) => v === row.original.takedown_status)?.[1] },
  ];
  return (
    <Card title="Addresses that imitate yours" flush className="mb-4" action={<span className="flex flex-wrap gap-2"><select aria-label="Which addresses" className="field w-auto" value={state} onChange={(e) => setState(e.target.value)}>{STATES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}<option value="all">All</option></select>{manage && real.length > 0 && <Button busy={look.isPending} onClick={() => look.mutate(undefined)}>Look now</Button>}</span>}>
      <p className="px-4 pt-3 text-muted">Do not open these addresses. They are shown as text so that nobody clicks one by accident.</p>
      <TelemetryTable label="Addresses that imitate yours" columns={columns} rows={list.rows} rowId={(x) => x.id} query={list} empty={<EmptyState title="None here">{state === "new" ? "Verified domains are checked once a day." : "Choose another list."}</EmptyState>} />
    </Card>
  );
}
