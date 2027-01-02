import { useState } from "react";
import { ago, num, words } from "@/components/format";
import { Select } from "@/components/ui/controls";
import { EmptyState, RiskBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { useAct, useList } from "@/hooks/useApi";
import { patch } from "@/services/api";
import { usePermission } from "@/stores/session";

interface Shadow { id: string; host: string; method: string; path: string; kind: string; status: string; status_codes: number[]; hit_count: number; bola_suspect_count: number; last_seen_at: string }
const STATES = [["new", "New"], ["documented", "Added to inventory"], ["retired", "Retired"], ["ignored", "Not relevant"]].map(([value, label]) => ({ value, label }));

/** APIs that the gateway sees and the inventory does not know. */
export function ShadowApis() {
  const write = usePermission("api_guardian:write");
  const [state, setState] = useState("new");
  const list = useList<Shadow>(`/api-guardian/shadow-endpoints?status=${state}&limit=50`, { refetchInterval: 60_000 });
  const mark = useAct((x: { id: string; status: string }) => patch(`/api-guardian/shadow-endpoints/${x.id}`, { status: x.status }), { refresh: ["/api-guardian/shadow"], done: "Saved." });
  const columns: Column<Shadow>[] = [
    { id: "m", header: "Method", accessorKey: "method", meta: { mono: true } }, { id: "p", header: "Path", accessorKey: "path", cell: ({ row }) => <><span className="break-all">{row.original.path}</span><span className="block text-muted">{row.original.host || "Host not given"}</span></>, meta: { mono: true } },
    { id: "c", header: "Calls", accessorKey: "hit_count", cell: ({ row }) => num(row.original.hit_count), meta: { className: "tnum" } }, { id: "s", header: "Answers", cell: ({ row }) => row.original.status_codes.join(", "), meta: { mono: true } },
    { id: "w", header: "Warning", cell: ({ row }) => row.original.kind === "retired" ? <RiskBadge level="high" label="Retired, still answers" /> : row.original.bola_suspect_count ? <RiskBadge level="high" label="Ids were walked through" /> : "—" }, { id: "l", header: "Last seen", accessorKey: "last_seen_at", cell: ({ row }) => <span className="whitespace-nowrap text-muted">{ago(row.original.last_seen_at)}</span> },
    { id: "r", header: "Status", cell: ({ row }) => write ? <select aria-label={`Status of ${row.original.method} ${row.original.path}`} className="field w-auto" value={row.original.status} onChange={(e) => mark.mutate({ id: row.original.id, status: e.target.value })}>{STATES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}</select> : words(row.original.status) },
  ];
  return (
    <>
      <div className="max-w-xs px-4 pt-4"><Select label="Show" value={state} onChange={(e) => setState(e.target.value)} options={[...STATES, { value: "all", label: "All" }] as { value: string; label: string }[]} /></div>
      <TelemetryTable label="APIs missing from the inventory" columns={columns} rows={list.rows} rowId={(s) => s.id} query={list} empty={<EmptyState title="Nothing here">{state === "new" ? "Send your gateway's traffic metadata to find APIs that nobody wrote down. The integration guide shows how." : "Choose another list."}</EmptyState>} />
    </>
  );
}
