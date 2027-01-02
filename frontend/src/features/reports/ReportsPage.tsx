import { CalendarClock, Download } from "lucide-react";
import { useState } from "react";
import { dateTime, day, words } from "@/components/format";
import { Button, Checkbox, ConfirmButton, CopyButton, Input, Select } from "@/components/ui/controls";
import { Card, EmptyState, Loaded, PageHeader, StatusBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable } from "@/components/ui/TelemetryTable";
import { AssetSelect } from "@/features/assets/AssetSelect";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useList } from "@/hooks/useApi";
import { del, get, post } from "@/services/api";
import { can, usePermission, useSession } from "@/stores/session";
import type { Incident } from "@/types";

interface Report { report_id: string; report_type: string; title: string; format: string; date_from: string; date_to: string; status: string; sha256: string | null; size_bytes: number | null; contains_synthetic: boolean; scheduled: boolean; error_summary: string | null; created_at: string }
interface Schedule { id: string; title: string; format: string; cadence: string; next_run_at: string; last_run_at: string | null }
const TYPES: [string, string, string, string][] = [
  ["executive_posture", "Executive posture", "Risk score, trend and open cases for leadership.", "intelligence:read"], ["bankshield_auth_threats", "Sign-in threats", "Takeover attempts, travel and spraying alerts.", "bankshield:read"], ["leakwatch_exposure", "Identity exposure", "Leaked accounts and their remediation status.", "leakwatch:read"],
  ["api_guardian_owasp", "API security (OWASP)", "Findings by OWASP API Top 10 category.", "api_guardian:read"], ["dependency_patch_compliance", "Patch compliance", "Known vulnerabilities, exploited ones first.", "auditor:read"], ["incident_audit_readiness", "Incident audit readiness", "Response times, evidence and closure records.", "incidents:read"], ["incident_closure", "Case closure", "One case with its timeline and evidence hashes.", "incidents:read"], ["certin_annex", "Draft for CERT-In and RBI", "What is known about one case, with the gaps marked. A person checks it, decides and sends it.", "incidents:read"],
];
const ONE_CASE = ["incident_closure", "certin_annex"];
const FORMATS = ["pdf", "csv", "json"].map((v) => ({ value: v, label: v.toUpperCase() }));
const iso = (daysAgo: number) => { const d = new Date(Date.now() - daysAgo * 86_400_000); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };
const WORKING = ["queued", "running"];

export default function ReportsPage() {
  const me = useSession((s) => s.me);
  const write = usePermission("reports:write");
  const [busy, setBusy] = useState(true);
  const list = useList<Report>("/reports/history", { refetchInterval: busy ? 3000 : undefined });
  const working = list.rows.some((r) => WORKING.includes(r.status));
  if (list.isSuccess && working !== busy) setBusy(working);
  const save = useAct(async (id: string) => { const { download_url } = await get<{ download_url: string }>(`/reports/${id}/export`); location.assign(download_url); });
  const types = TYPES.filter(([, , , p]) => can(me, p));
  return (
    <>
      <PageHeader title="Reports">Each file has a SHA-256, so a reader can check that nobody changed it.</PageHeader>
      <div className="grid items-start gap-4 xl:grid-cols-[2fr_3fr]">
        <div className="space-y-4">{write && <><NewReport types={types} onMade={() => setBusy(true)} /><Schedules types={types.filter(([t]) => !ONE_CASE.includes(t))} /></>}{!write && <Card title="Available reports"><ul className="space-y-3">{types.map(([id, name, about]) => <li key={id}><strong>{name}</strong><p className="text-muted">{about}</p></li>)}</ul></Card>}</div>
        <Card title="Generated reports" flush><TelemetryTable label="Generated reports" rows={list.rows} rowId={(r) => r.report_id} query={list} empty={<EmptyState title="No reports yet" />} columns={[
          { id: "t", header: "Report", accessorKey: "title", meta: { className: "min-w-52" }, cell: ({ row: { original: r } }) => <><span className="flex flex-wrap items-center gap-2">{r.title}{r.contains_synthetic && <SyntheticBadge />}</span><span className="block text-xs text-muted">{day(r.date_from, true)} to {day(r.date_to, true)}{r.scheduled ? " · scheduled" : ""}</span>{r.sha256 && <span className="mt-0.5 flex items-center text-xs text-muted"><code className="mono">SHA-256 {r.sha256.slice(0, 12)}…</code><CopyButton value={r.sha256} label="Copy hash" /></span>}{r.error_summary && <span className="block text-xs text-[#fda4af]">{r.error_summary}</span>}</> },
          { id: "f", header: "Format", cell: ({ row }) => row.original.format?.toUpperCase() }, { id: "c", header: "Created", accessorKey: "created_at", cell: ({ row }) => <span className="whitespace-nowrap">{dateTime(row.original.created_at)}</span> }, { id: "s", header: "Status", cell: ({ row }) => <StatusBadge status={row.original.status} /> },
          { id: "d", header: "File", cell: ({ row: { original: r } }) => r.status === "completed" && <Button busy={save.isPending && save.variables === r.report_id} onClick={() => save.mutate(r.report_id)} aria-label={`Download ${r.title}`}><Download aria-hidden className="size-4" />Download</Button> },
        ]} /></Card>
      </div>
    </>
  );
}

function NewReport({ types, onMade }: { types: typeof TYPES; onMade: () => void }) {
  const [f, setF] = useState({ report_type: types[0]?.[0] ?? "", format: "pdf", date_from: iso(30), date_to: iso(0), include_synthetic: false, asset: "", incident_id: "" });
  const closure = ONE_CASE.includes(f.report_type);
  const cases = useApi<Incident[]>(closure ? `/incidents?limit=100${f.report_type === "incident_closure" ? "&status=closed" : ""}` : null);
  const act = useAct(() => { const { asset, incident_id, ...rest } = f; return post("/reports", { ...rest, filter_asset_ids: asset ? [asset] : [], incident_id: closure ? incident_id || null : null }); }, { quiet: true, refresh: ["/reports"], done: "Report queued. It appears in the list when it is ready.", onSuccess: onMade });
  return (
    <Card title="New report"><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <Select label="Report" value={f.report_type} onChange={(e) => setF({ ...f, report_type: e.target.value })} options={types.map(([value, label]) => ({ value, label }))} hint={types.find((t) => t[0] === f.report_type)?.[2]} />
      {closure ? <Select label="Case" required value={f.incident_id} onChange={(e) => setF({ ...f, incident_id: e.target.value })} options={[{ value: "", label: cases.data?.length === 0 ? "No cases yet" : "Choose a case" }, ...(cases.data ?? []).map((c) => ({ value: c.id, label: `${c.incident_number} ${c.title}` }))]} /> : <AssetSelect label="Limit to one asset" optional="All assets" value={f.asset} onChange={(asset) => setF({ ...f, asset })} />}
      <div className="grid gap-4 sm:grid-cols-2"><Input label="From" type="date" required max={f.date_to} value={f.date_from} onChange={(e) => setF({ ...f, date_from: e.target.value })} /><Input label="To" type="date" required max={iso(0)} value={f.date_to} onChange={(e) => setF({ ...f, date_to: e.target.value })} /></div>
      <Select label="Format" value={f.format} onChange={(e) => setF({ ...f, format: e.target.value })} options={FORMATS} /><Checkbox label="Include demo data" hint="The report is then marked as containing synthetic data." checked={f.include_synthetic} onChange={(e) => setF({ ...f, include_synthetic: e.target.checked })} />
      <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Generate</Button>
    </form></Card>
  );
}

function Schedules({ types }: { types: typeof TYPES }) {
  const q = useApi<Schedule[]>("/reports/schedules");
  const [f, setF] = useState({ report_type: types[0]?.[0] ?? "", format: "pdf", cadence: "weekly" });
  const add = useAct(() => post("/reports/schedules", f), { refresh: ["/reports/schedules"], done: "Schedule added." });
  const drop = useAct((id: string) => del(`/reports/schedules/${id}`), { refresh: ["/reports/schedules"], done: "Schedule removed." });
  return (
    <Card title={<span className="flex items-center gap-2"><CalendarClock aria-hidden className="size-4 text-accent" />Schedules</span>}>
      <Loaded query={q} rows={2}>{(list) => list.length ? <ul className="mb-4 space-y-3">{list.map((s) => <li key={s.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-3"><span>{s.title}<span className="block text-xs text-muted">{words(s.cadence)}, {s.format.toUpperCase()}. Next {dateTime(s.next_run_at)}</span></span><ConfirmButton trigger="ghost" title={`Remove "${s.title}"?`} label="Remove" confirm="Remove" onConfirm={() => drop.mutate(s.id)}>Reports already made stay in the list.</ConfirmButton></li>)}</ul> : <p className="mb-4 text-muted">No recurring reports.</p>}</Loaded>
      <form className="grid gap-3 sm:grid-cols-2" onSubmit={(e) => { e.preventDefault(); add.mutate(undefined); }}><Select className="sm:col-span-2" label="Report to repeat" value={f.report_type} onChange={(e) => setF({ ...f, report_type: e.target.value })} options={types.map(([value, label]) => ({ value, label }))} /><Select label="How often" value={f.cadence} onChange={(e) => setF({ ...f, cadence: e.target.value })} options={[{ value: "weekly", label: "Weekly" }, { value: "monthly", label: "Monthly" }]} /><Select label="File format" value={f.format} onChange={(e) => setF({ ...f, format: e.target.value })} options={FORMATS} /><div><Button type="submit" busy={add.isPending}>Add schedule</Button></div></form>
    </Card>
  );
}
