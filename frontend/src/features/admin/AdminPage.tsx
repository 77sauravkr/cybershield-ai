import { useState } from "react";
import { ago, dateTime, engineName, num, plural, words } from "@/components/format";
import { Button, ConfirmButton, Dialog, Input, Select, Tabs, Textarea } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { KpiStatCard } from "@/components/ui/KpiStatCard";
import { Card, Chip, EmptyState, Facts, Loaded, PageHeader, RiskBadge, StatusBadge } from "@/components/ui/status";
import { TelemetryTable } from "@/components/ui/TelemetryTable";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useFilters } from "@/hooks/useApi";
import { patch, post, query } from "@/services/api";

interface Tenant { id: string; name: string; slug: string; industry_type: string; plan_tier: string; status: string; eps_limit: number | null; created_at: string; members: number; assets: number; events_24h: number }
interface Health {
  status: string; problems: string[]; database: { status: string; size_mb: number; connections: number; event_partitions: string[] }; redis: { status: string; used_mb: number }; streams: { events_lag: number; transactions_lag: number; dead_letters: number };
  queues: Record<string, number>; workers: { name: string; last_seen_at: string }[]; feeds: { feed: string; stale: boolean; last_error: string | null; last_success_at: string | null }[]; tenants: Record<string, number>; checked_at: string;
}
interface Model {
  id: string; model_name: string; engine: string; version: string; algorithm: string; deployment_stage: string; artifact_sha256: string; metrics: Record<string, number>; training_data_note: string; failed_gates: string[]; promoted_at: string | null;
  drift: { checked_at: string; verdict: string; max_psi: number | null; samples: number; reviewed_7d: number; false_positive_share_7d: number | null } | null;
}
type Tab = "tenants" | "health" | "models" | "requests";
const PLANS = ["sandbox", "starter", "professional", "enterprise"].map((v) => ({ value: v, label: words(v) }));

export default function AdminPage() {
  const f = useFilters(["tab"] as const);
  const tab = (f.values.tab || "tenants") as Tab;
  return (
    <>
      <PageHeader title="Platform Admin">You see counts here, never a customer's alerts, cases or accounts.</PageHeader>
      <div className="mb-4"><Tabs<Tab> label="Admin console" value={tab} onChange={(t) => f.set("tab", t === "tenants" ? "" : t)} tabs={[{ id: "tenants", label: "Customers" }, { id: "health", label: "System health" }, { id: "models", label: "Models" }, { id: "requests", label: "Demo requests" }]} /></div>
      <div role="tabpanel" aria-label={words(tab)}>{tab === "tenants" ? <Tenants /> : tab === "health" ? <SystemHealth /> : tab === "models" ? <Models /> : <Requests />}</div>
    </>
  );
}

function Tenants() {
  const [f, setF] = useState<Record<string, string>>({ search: "", status: "" });
  const q = useApi<Tenant[]>(`/admin/tenants${query({ ...f, limit: 200 })}`);
  const [edit, setEdit] = useState<Tenant | null>(null);
  return (
    <div className="card"><div className="px-4 pt-4"><FilterToolbar search={{ name: "search", label: "Name" }} values={f} onChange={(n, v) => setF({ ...f, [n]: v })} onClear={() => setF({ search: "", status: "" })} facets={[{ name: "status", label: "Status", options: ["active", "sandbox", "suspended"].map((v) => ({ value: v, label: words(v) })) }]} /></div>
      <TelemetryTable label="Customers" rows={q.data ?? []} rowId={(t) => t.id} rowLabel={(t) => t.name} onRow={setEdit} query={q} empty={<EmptyState title="No customers match" />} columns={[
        { id: "n", header: "Organisation", accessorKey: "name", meta: { className: "min-w-44" }, cell: ({ row: { original: t } }) => <>{t.name}<span className="block text-xs text-muted">{t.slug} · {words(t.industry_type)}</span></> }, { id: "s", header: "Status", cell: ({ row }) => <StatusBadge status={row.original.status} /> }, { id: "p", header: "Plan", cell: ({ row }) => words(row.original.plan_tier) },
        { id: "m", header: "People", accessorKey: "members" }, { id: "a", header: "Assets", accessorKey: "assets" }, { id: "e", header: "Events, 24 h", cell: ({ row }) => num(row.original.events_24h) }, { id: "l", header: "Events per second", cell: ({ row }) => (row.original.eps_limit ? num(row.original.eps_limit) : "Plan default") }, { id: "c", header: "Since", cell: ({ row }) => dateTime(row.original.created_at) },
      ]} />
      {edit && <EditTenant t={edit} onClose={() => setEdit(null)} />}</div>
  );
}
function EditTenant({ t, onClose }: { t: Tenant; onClose: () => void }) {
  const [f, setF] = useState({ status: t.status, plan_tier: t.plan_tier, eps: t.eps_limit ? String(t.eps_limit) : "", reason: "" });
  const act = useAct(() => patch(`/admin/tenants/${t.id}`, { ...(f.status !== t.status ? { status: f.status } : {}), ...(f.plan_tier !== t.plan_tier ? { plan_tier: f.plan_tier } : {}), ...(f.eps && Number(f.eps) !== t.eps_limit ? { eps_limit: Number(f.eps) } : {}), reason: f.reason }), { quiet: true, refresh: ["/admin"], done: "Customer updated.", onSuccess: onClose });
  return <Dialog title={t.name} onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Select label="Status" value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })} options={["active", "sandbox", "suspended"].map((v) => ({ value: v, label: words(v) }))} hint={f.status === "suspended" ? "Everyone in this organisation loses access at once, and its events are refused." : undefined} /><Select label="Plan" value={f.plan_tier} onChange={(e) => setF({ ...f, plan_tier: e.target.value })} options={PLANS} /><Input label="Events per second limit" type="number" min={1} max={100000} value={f.eps} onChange={(e) => setF({ ...f, eps: e.target.value })} hint="Leave empty for the plan default." /><Textarea label="Reason" required minLength={5} value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} hint="Saved in the audit log." /><FormError error={act.error} /><Button type="submit" tone={f.status === "suspended" ? "danger" : "primary"} busy={act.isPending}>Save</Button></form></Dialog>;
}

function SystemHealth() {
  const q = useApi<Health>("/admin/system-health", { refetchInterval: 15_000 });
  return <Loaded query={q}>{(h) => <div className="space-y-4">
    <div className="card flex flex-wrap items-center gap-3 p-4"><StatusBadge status={h.status === "ok" ? "ok" : "degraded"} label={h.status === "ok" ? "Healthy" : "Needs attention"} />{h.problems.length ? <ul className="list-disc pl-5">{h.problems.map((p) => <li key={p}>{p}</li>)}</ul> : <span>No problems found.</span>}<span className="ml-auto text-xs text-muted">Checked {ago(h.checked_at)}</span></div>
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4"><KpiStatCard label="Events waiting" value={h.streams.events_lag} /><KpiStatCard label="Transactions waiting" value={h.streams.transactions_lag} /><KpiStatCard label="Rejected messages kept" value={h.streams.dead_letters} /><KpiStatCard label="Jobs waiting" value={Object.values(h.queues).reduce((a, b) => a + b, 0)} /></div>
    <div className="grid gap-4 lg:grid-cols-2"><Card title="Storage"><Facts items={[["Database", <StatusBadge key="d" status={h.database.status} />], ["Size", `${num(h.database.size_mb)} MB`], ["Connections", num(h.database.connections)], ["Event partitions", `${h.database.event_partitions.length}, up to ${h.database.event_partitions.at(-1)?.slice(-7).replace("_", "-")}`], ["Redis", <StatusBadge key="r" status={h.redis.status} />], ["Redis memory", `${num(h.redis.used_mb)} MB`], ["Queues", Object.entries(h.queues).map(([k, v]) => `${k} ${v}`).join(", ")]]} /></Card>
      <Card title="Workers and feeds"><ul className="space-y-2">{h.workers.map((w) => <li key={w.name} className="flex justify-between gap-3"><code className="mono break-all">{w.name}</code><span className="shrink-0 text-muted">{ago(w.last_seen_at)}</span></li>)}{!h.workers.length && <li>No worker has reported in.</li>}{h.feeds.map((x) => <li key={x.feed} className="flex justify-between gap-3"><span>{x.feed.toUpperCase()} feed{x.last_success_at ? `, ${ago(x.last_success_at)}` : ""}</span><StatusBadge status={x.stale ? "degraded" : "ok"} label={x.stale ? "Out of date" : "Up to date"} /></li>)}{!h.feeds.length && <li className="text-muted">No threat feed has been fetched yet.</li>}</ul></Card></div>
  </div>}</Loaded>;
}

const METRIC: Record<string, string> = { pr_auc: "PR-AUC", roc_auc: "ROC-AUC", recall_at_fpr_1pct: "Recall at 1% false alarms", recall_at_fpr_2pct: "Recall at 2% false alarms", precision_at_70: "Precision at score 70", recall_at_70: "Recall at score 70", inference_p95_ms: "Scoring time, 95th percentile (ms)" };
const ACTIONS: Record<string, [string, string, string][]> = {
  staged: [["shadow", "Start shadow run", "It scores real traffic next to the live model. Its scores raise no alerts."]],
  shadow: [["promote", "Make live", "It replaces the live model for every customer. You can roll back."], ["retire", "Retire", "It stops scoring."]], canary: [["promote", "Make live", "It replaces the live model for every customer. You can roll back."]], retired: [["rollback", "Restore", "It becomes the live model again, and the current one is retired."]],
};
function Models() {
  const q = useApi<Model[]>("/admin/ml-models");
  const act = useAct((x: { id: string; action: string; reason: string }) => post(`/admin/ml-models/${x.id}/stage`, { action: x.action, reason: x.reason }), { refresh: ["/admin/ml-models"], done: "Model stage updated." });
  const drift = useAct(() => post("/admin/ml-models/drift-check"), { refresh: ["/admin/ml-models"], done: "Drift check finished." });
  return <Loaded query={q}>{(rows) => <><div className="mb-3 flex flex-wrap items-center justify-between gap-3"><p className="max-w-2xl text-muted">A person always decides which model is live. Metrics come from synthetic test data, so expect lower numbers on real traffic.</p><Button busy={drift.isPending} onClick={() => drift.mutate(undefined)}>Check drift now</Button></div>
    <ul className="grid gap-4 xl:grid-cols-2">{rows.map((m) => <li key={m.id} className="card p-4"><div className="flex flex-wrap items-center gap-2"><strong className="break-all">{m.model_name} {m.version}</strong><StatusBadge status={m.deployment_stage} label={m.deployment_stage === "production" ? "Live" : undefined} /><Chip>{engineName(m.engine)}</Chip></div>
      <div className="my-4"><Facts items={[["Method", words(m.algorithm)], ...Object.entries(METRIC).filter(([k]) => m.metrics[k] != null).map(([k, label]) => [label, String(m.metrics[k])] as [string, string]), ["Drift", m.drift ? <span key="d" className="flex flex-wrap items-center gap-2"><RiskBadge level={m.drift.verdict === "stable" ? "safe" : m.drift.verdict === "not_enough_data" ? "neutral" : m.drift.verdict === "moderate_shift" ? "medium" : "high"} label={words(m.drift.verdict)} /><span className="text-xs text-muted">{plural(m.drift.samples, "sample")}, {ago(m.drift.checked_at)}</span></span> : "Not checked yet"], ["Trained on", m.training_data_note], ["File hash", <code key="h" className="mono break-all">{m.artifact_sha256}</code>], ["Live since", m.promoted_at ? dateTime(m.promoted_at) : undefined]]} /></div>
      {!!m.failed_gates.length && <p className="mb-3 text-medium">Can't go live: {m.failed_gates.join("; ")}.</p>}
      <div className="flex flex-wrap gap-2">{(ACTIONS[m.deployment_stage] ?? []).filter(([a]) => a !== "rollback" || m.promoted_at).map(([a, label, about]) => <ConfirmButton key={a} reason tone={a === "retire" ? "danger" : "primary"} title={`${label}: ${m.model_name} ${m.version}`} label={label} confirm={label} busy={act.isPending} onConfirm={(reason) => act.mutate({ id: m.id, action: a, reason })}>{about}</ConfirmButton>)}</div></li>)}</ul></>}</Loaded>;
}

function Requests() {
  const q = useApi<{ id: string; full_name: string; work_email: string; organization_name: string; industry_vertical: string; created_at: string }[]>("/admin/demo-requests");
  return <div className="card"><TelemetryTable label="Demo requests" rows={q.data ?? []} rowId={(r) => r.id} query={q} empty={<EmptyState title="No requests yet">They come from the form on the landing page.</EmptyState>} columns={[{ id: "n", header: "Name", accessorKey: "full_name" }, { id: "e", header: "Email", accessorKey: "work_email", meta: { className: "break-all" } }, { id: "o", header: "Organisation", accessorKey: "organization_name" }, { id: "i", header: "Industry", cell: ({ row }) => words(row.original.industry_vertical) }, { id: "c", header: "When", cell: ({ row }) => dateTime(row.original.created_at) }]} /></div>;
}
