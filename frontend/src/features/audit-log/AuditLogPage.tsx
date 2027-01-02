import { Download, ShieldCheck, ShieldX } from "lucide-react";
import { useState } from "react";
import { dateTime, num, words } from "@/components/format";
import { Button } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { JsonEvidenceDrawer } from "@/components/ui/JsonEvidenceDrawer";
import { EmptyState, PageHeader } from "@/components/ui/status";
import { TelemetryTable } from "@/components/ui/TelemetryTable";
import { useAct, useFilters } from "@/hooks/useApi";
import { download, get, query, request, type ApiError, type Reply } from "@/services/api";
import { useOrgId } from "@/stores/session";
import { useInfiniteQuery } from "@tanstack/react-query";

interface Entry { id: number; action: string; actor_type: string; actor_name: string | null; resource_type: string; resource_id: string | null; ip_address: string | null; details: Record<string, unknown>; entry_hash: string; occurred_at: string }
interface Check { valid: boolean; entries_checked: number; last_hash?: string; first_broken_id?: number }
const AREAS = ["auth", "org", "asset", "alert", "leakwatch", "api_guardian", "fraudsense", "auditor", "intelligence", "incident", "remediation", "soar", "payment", "vendor", "deception", "report", "integration", "agent", "sso", "admin"];

export default function AuditLogPage() {
  const f = useFilters(["action"] as const);
  const org = useOrgId();
  const path = `/audit-logs${query({ action: f.values.action, limit: 50 })}`;
  const q = useInfiniteQuery<Reply<Entry[]>, ApiError, { pages: Reply<Entry[]>[] }, unknown[], string>({ queryKey: [org, path, "list"], initialPageParam: "", queryFn: ({ pageParam }) => request<Entry[]>("GET", pageParam ? `${path}&before_id=${pageParam}` : path), getNextPageParam: (l) => (l.page?.has_more ? l.page.cursor : undefined) });
  const verify = useAct(() => get<Check>("/audit-logs/verify"));
  const save = useAct(() => download("/audit-logs/export", "audit-log.ndjson"));
  const [open, setOpen] = useState<Entry | null>(null);
  const v = verify.data;
  return (
    <>
      <PageHeader title="Audit Log" actions={<><Button busy={verify.isPending} onClick={() => verify.mutate(undefined)}><ShieldCheck aria-hidden className="size-4" />Check integrity</Button><Button busy={save.isPending} onClick={() => save.mutate(undefined)}><Download aria-hidden className="size-4" />Export</Button></>}>Every entry is hashed together with the one before it. A changed or deleted entry breaks the chain.</PageHeader>
      {v && <div role="status" className={`mb-4 flex items-start gap-3 rounded-control border px-4 py-3 ${v.valid ? "border-safe/50 bg-safe/14" : "border-critical/50 bg-critical/14"}`}>{v.valid ? <ShieldCheck aria-hidden className="size-5 shrink-0 text-safe" /> : <ShieldX aria-hidden className="size-5 shrink-0 text-critical" />}<div className="min-w-0">{v.valid ? <>All {num(v.entries_checked)} entries are intact.<code className="mono mt-0.5 block break-all text-muted">Last hash {v.last_hash}</code></> : <strong>The chain breaks at entry {v.first_broken_id}. Treat this as a security incident.</strong>}</div></div>}
      <div className="card"><div className="px-4 pt-4"><FilterToolbar values={f.values} onChange={(n, x) => f.set(n as "action", x)} onClear={f.clear} facets={[{ name: "action", label: "Area", options: AREAS.map((a) => ({ value: a, label: words(a) })) }]} /></div>
        <TelemetryTable label="Audit entries" rows={q.data?.pages.flatMap((p) => p.data) ?? []} rowId={(r) => String(r.id)} rowLabel={(r) => `${r.action}, ${dateTime(r.occurred_at)}`} onRow={setOpen} query={q} empty={<EmptyState title="No entries" />} columns={[
          { id: "w", header: "When", accessorKey: "occurred_at", cell: ({ row }) => <span className="whitespace-nowrap">{dateTime(row.original.occurred_at)}</span> }, { id: "a", header: "Action", accessorKey: "action", meta: { mono: true, className: "min-w-48" } }, { id: "p", header: "Who", cell: ({ row: { original: r } }) => r.actor_name ?? words(r.actor_type) }, { id: "r", header: "On", cell: ({ row }) => words(row.original.resource_type) }, { id: "i", header: "Address", accessorKey: "ip_address", meta: { mono: true }, cell: ({ row }) => row.original.ip_address ?? "—" }, { id: "h", header: "Hash", accessorKey: "entry_hash", meta: { mono: true }, cell: ({ row }) => `${row.original.entry_hash.slice(0, 12)}…` },
        ]} /></div>
      {open && <JsonEvidenceDrawer title={open.action} value={open} onClose={() => setOpen(null)} />}
    </>
  );
}
