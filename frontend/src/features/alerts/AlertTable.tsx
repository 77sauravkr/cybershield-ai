import { useState, type ReactNode } from "react";
import { ago, dateTime, engineName } from "@/components/format";
import { FilterToolbar, type Facet } from "@/components/ui/FilterToolbar";
import { EmptyState, RiskBadge, StatusBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { useApi, useFilters, useList } from "@/hooks/useApi";
import { query } from "@/services/api";
import type { Alert } from "@/types";
import { AlertDrawer } from "./AlertDrawer";

const opts = (list: string[]) => list.map((v) => ({ value: v, label: v.charAt(0).toUpperCase() + v.slice(1).replace(/_/g, " ") }));
export const SEVERITY_FACET: Facet = { name: "severity", label: "Severity", options: opts(["critical", "high", "medium", "low"]) };
export const STATUS_FACET: Facet = { name: "status", label: "Status", options: opts(["open", "acknowledged", "escalated", "suppressed", "resolved"]) };

export function AlertTable({ path, facets = [], fixed = {}, showEngine, empty }: { path: string; facets?: Facet[]; fixed?: Record<string, string>; showEngine?: boolean; empty?: ReactNode }) {
  const all = [SEVERITY_FACET, STATUS_FACET, ...facets];
  const f = useFilters([...all.map((x) => x.name), "alert"]);
  const { alert: chosen, ...values } = f.values as Record<string, string>;
  const list = useList<Alert>(`${path}${query({ ...values, ...fixed })}`);
  const [picked, setPicked] = useState<Alert | null>(null);
  const linked = useApi<Alert>(chosen && !picked ? `/intelligence/alerts/${chosen}` : null);
  const current = picked ?? (chosen ? linked.data : null);
  const columns: Column<Alert>[] = [
    { id: "title", header: "Alert", accessorKey: "title", cell: ({ row }) => <span className="break-words">{row.original.title}</span>, meta: { className: "min-w-60" } },
    { id: "risk", header: "Risk", accessorKey: "risk_score", cell: ({ row }) => <RiskBadge level={row.original.severity} score={row.original.risk_score} /> },
    ...(showEngine ? [{ id: "engine", header: "Engine", accessorKey: "source_engine", cell: ({ row }) => engineName(row.original.source_engine) } as Column<Alert>] : []),
    { id: "status", header: "Status", accessorKey: "status", cell: ({ row }) => <span className="flex flex-wrap gap-1"><StatusBadge status={row.original.status} />{row.original.is_synthetic && <SyntheticBadge />}</span> },
    { id: "count", header: "Count", accessorKey: "occurrence_count", meta: { className: "tnum" } },
    { id: "last", header: "Last seen", accessorKey: "last_seen_at", cell: ({ row }) => <time dateTime={row.original.last_seen_at} title={dateTime(row.original.last_seen_at, true)} className="whitespace-nowrap text-muted">{ago(row.original.last_seen_at)}</time> },
  ];
  return (
    <>
      <div className="px-4 pt-4"><FilterToolbar facets={all} values={values} onChange={f.set} onClear={f.clear} /></div>
      <TelemetryTable label="Alerts" columns={columns} rows={list.rows} rowId={(a) => a.id} rowLabel={(a) => a.title} onRow={(a) => setPicked(a)} query={list} empty={empty && !f.active ? empty : <EmptyState title="No alerts match">Change or clear the filters to see more.</EmptyState>} />
      {current && <AlertDrawer key={current.id} alert={list.rows.find((a) => a.id === current.id) ?? current} onClose={() => { setPicked(null); if (chosen) f.set("alert", ""); }} />}
    </>
  );
}
