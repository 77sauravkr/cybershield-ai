import { Plus } from "lucide-react";
import { useState } from "react";
import { useNavigate, useParams } from "react-router";
import { ago, dateTime, SEVERITIES, words } from "@/components/format";
import { Button, Dialog, Input, Select, Tabs, Textarea } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { EmptyState, PageHeader, RiskBadge, StatusBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { AssetSelect } from "@/features/assets/AssetSelect";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useFilters, useList } from "@/hooks/useApi";
import { patch, post, query } from "@/services/api";
import { usePermission, useSession } from "@/stores/session";
import type { Incident } from "@/types";
import { AssigneeSelect } from "./AssigneeSelect";
import { CaseDetail } from "./CaseDetail";
import { Countdown } from "./Countdown";
import { TaskTable } from "./TaskTable";

const STATES = ["open", "triaging", "investigating", "contained", "resolved", "closed"];
type View = "table" | "board" | "tasks";

export default function IncidentsPage() {
  const { incidentId } = useParams();
  const navigate = useNavigate();
  const me = useSession((s) => s.me);
  const write = usePermission("incidents:write");
  const f = useFilters(["tab", "status", "priority", "assigned_to", "search"] as const);
  const view = (f.values.tab || "table") as View;
  const { status, priority, assigned_to, search: text } = f.values;
  const filters = { status, priority, assigned_to, search: text };
  const list = useList<Incident>(view === "tasks" ? null : `/incidents${query({ ...filters, limit: 50 })}`, { refetchInterval: 60_000 });
  const [adding, setAdding] = useState(false);
  const search = new URLSearchParams(Object.entries(f.values).filter(([, v]) => v)).toString();
  const go = (id: string | null) => navigate(`/incidents${id ? `/${id}` : ""}${search ? `?${search}` : ""}`);
  const columns: Column<Incident>[] = [
    { id: "t", header: "Case", accessorKey: "title", cell: ({ row }) => <><span className="mono block text-muted">{row.original.incident_number}</span><span className="break-words">{row.original.title}</span></>, meta: { className: incidentId ? "" : "min-w-52" } }, { id: "p", header: "Priority", accessorKey: "priority", cell: ({ row }) => <RiskBadge level={row.original.priority} label={`${row.original.priority} ${words(row.original.severity)}`} /> },
    ...(incidentId ? [] : [{ id: "s", header: "Status", accessorKey: "status", cell: ({ row }) => <span className="flex flex-wrap gap-1"><StatusBadge status={row.original.status} />{row.original.is_synthetic && <SyntheticBadge />}</span> }, { id: "sla", header: "First response", cell: ({ row }) => <Countdown incident={row.original} /> }, { id: "a", header: "Owner", accessorKey: "assignee_name", cell: ({ row }) => row.original.assignee_name ?? "Nobody" }, { id: "c", header: "Opened", accessorKey: "created_at", cell: ({ row }) => <span className="whitespace-nowrap text-muted" title={dateTime(row.original.created_at)}>{ago(row.original.created_at)}</span> }] as Column<Incident>[]),
  ];
  const queue = (
    <div className="card">
      <Tabs<View> label="Case views" value={view} onChange={(t) => f.set("tab", t === "table" ? "" : t)} tabs={[{ id: "table", label: "Cases" }, ...(incidentId ? [] : [{ id: "board" as View, label: "Board" }]), { id: "tasks", label: "Fix tasks" }]} />
      <div role="tabpanel" aria-label={words(view)}>
        {view === "tasks" ? <TaskTable /> : <>
          <div className="px-4 pt-4"><FilterToolbar search={{ name: "search", label: "Title or number" }} values={filters} onChange={(n, v) => f.set(n as "status", v)} onClear={() => (["status", "priority", "assigned_to", "search"] as const).forEach((n) => f.set(n, ""))} facets={[{ name: "status", label: "Status", options: [{ value: "active", label: "Not finished" }, ...STATES.map((s) => ({ value: s, label: words(s) }))] }, { name: "priority", label: "Priority", options: ["P1", "P2", "P3", "P4"].map((p) => ({ value: p, label: p })) }, { name: "assigned_to", label: "Owner", options: me ? [{ value: me.id, label: "Assigned to me" }] : [] }]} /></div>
          {view === "board" && !incidentId ? <Board cases={list.rows} onOpen={go} /> : <TelemetryTable label="Cases" columns={columns} rows={list.rows} rowId={(i) => i.id} rowLabel={(i) => `${i.incident_number} ${i.title}`} selected={incidentId} onRow={(i) => go(i.id)} height={incidentId ? 900 : 640} query={list} empty={<EmptyState title={f.active ? "No cases match" : "No cases yet"}>{f.active ? "Change or clear the filters." : "Linked signals open cases on their own. You can also create one."}</EmptyState>} />}
        </>}
      </div>
    </div>
  );
  return (
    <>
      <PageHeader title="Incidents" actions={write && <Button tone="primary" onClick={() => setAdding(true)}><Plus aria-hidden className="size-4" />New case</Button>}>Triage, investigate and close, with evidence kept as you go.</PageHeader>
      {incidentId ? <div className="grid items-start gap-4 xl:grid-cols-[minmax(340px,2fr)_5fr]"><div className="hidden xl:block">{queue}</div><CaseDetail key={incidentId} id={incidentId} onBack={() => go(null)} /></div> : queue}
      {adding && <NewCase onClose={() => setAdding(false)} onMade={go} />}
    </>
  );
}

function Board({ cases, onOpen }: { cases: Incident[]; onOpen: (id: string) => void }) {
  return <div className="flex gap-3 overflow-x-auto p-4" role="region" aria-label="Case board" tabIndex={0}>{STATES.map((s) => { const own = cases.filter((c) => c.status === s); return <section key={s} aria-label={words(s)} className="w-64 shrink-0"><h2 className="mb-2 flex justify-between text-xs font-medium text-muted"><span>{words(s)}</span><span>{own.length}</span></h2><ul className="space-y-2">{own.map((c) => <li key={c.id}><button type="button" onClick={() => onOpen(c.id)} className="w-full rounded-control border border-line bg-elevated p-3 text-left hover:border-line-strong"><span className="flex items-center justify-between"><RiskBadge level={c.priority} label={c.priority} /><span className="mono text-muted">{c.incident_number}</span></span><span className="mt-2 block break-words">{c.title}</span><span className="mt-2 flex justify-between text-xs text-muted"><span>{c.assignee_name ?? "Nobody"}</span><Countdown incident={c} /></span></button></li>)}</ul></section>; })}</div>;
}

function NewCase({ onClose, onMade }: { onClose: () => void; onMade: (id: string) => void }) {
  const [form, setForm] = useState({ title: "", summary: "", severity: "high", asset_id: "" });
  const [owner, setOwner] = useState("");
  const act = useAct(async () => {
    const made = await post<Incident>("/incidents", { ...form, asset_id: form.asset_id || null });
    if (owner) await patch(`/incidents/${made.id}/assign`, { assignee_id: owner, expected_version: made.version });
    return made;
  }, { quiet: true, refresh: ["/incidents"], onSuccess: (i) => { onClose(); onMade(i.id); } });
  return (
    <Dialog title="New case" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <Input label="Title" required minLength={3} maxLength={200} value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} error={act.error?.field("title")} /><Textarea label="What is known so far" value={form.summary} onChange={(e) => setForm({ ...form, summary: e.target.value })} />
      <div className="grid gap-4 sm:grid-cols-2"><Select label="Severity" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })} options={SEVERITIES.map((s) => ({ value: s, label: words(s) }))} /><AssetSelect optional="No asset" value={form.asset_id} onChange={(asset_id) => setForm({ ...form, asset_id })} /></div>
      <AssigneeSelect value={owner} onChange={setOwner} /><FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Create case</Button>
    </form></Dialog>
  );
}
