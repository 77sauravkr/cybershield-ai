import { useState } from "react";
import { Link } from "react-router";
import { ago, dateTime, num } from "@/components/format";
import { Button, ConfirmButton, CopyField, Dialog, Input, Select, Tabs } from "@/components/ui/controls";
import { KpiStatCard } from "@/components/ui/KpiStatCard";
import { Card, EmptyState, Loaded, PageHeader, RiskBadge, StatusBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useFilters, useList } from "@/hooks/useApi";
import { del, get, post } from "@/services/api";
import { usePermission } from "@/stores/session";

interface Trap { id: string; trap_type: "api_key" | "url"; label: string; placed_at: string; hint: string; trigger_count: number; last_triggered_at: string | null; last_source_ip: string | null; created_at: string }
interface Result { code: string; title: string; area: string; caught: boolean; seen: string[]; error: string | null; ms: number }
interface Run { report_id: string; report_type: string; status: string; created_at: string; results?: Result[] | null; error_summary: string | null }

export default function ResiliencePage() {
  const f = useFilters(["tab"] as const);
  const decoys = usePermission("deception:read");
  const reports = usePermission("reports:read");
  const tab = f.values.tab || (decoys ? "decoys" : "simulation");
  return (
    <>
      <PageHeader title="Decoys and attack tests">Find intruders who touch what nobody should, and check that the alarms work.</PageHeader>
      <div className="mb-4"><Tabs label="Decoys and attack tests" value={tab} onChange={(t) => f.set("tab", t)} tabs={[...(decoys ? [{ id: "decoys", label: "Decoys" }] : []), ...(reports ? [{ id: "simulation", label: "Attack simulation" }] : [])]} /></div>
      <div role="tabpanel" aria-label={tab === "decoys" ? "Decoys" : "Attack simulation"}>{tab === "decoys" && decoys ? <Decoys /> : reports && <Simulation />}</div>
    </>
  );
}

function Decoys() {
  const q = useApi<Trap[]>("/deception/canaries", { refetchInterval: 30_000 });
  const manage = usePermission("deception:manage");
  const [adding, setAdding] = useState(false);
  const [value, setValue] = useState("");
  const drop = useAct((id: string) => del(`/deception/canaries/${id}`), { refresh: ["/deception"], done: "Decoy removed." });
  return (
    <Card title="Decoys" flush action={manage && <Button tone="primary" onClick={() => setAdding(true)}>New decoy</Button>}>
      <p className="px-4 pt-3 text-muted">A fake key or address, left where only an intruder would look. Real systems never use it, so each use opens a P1 case.</p>
      <Loaded query={q} empty={<EmptyState title="No decoys yet">Put one in an old wiki page, a shared drive or a configuration file.</EmptyState>}>{(rows) => <ul className="mt-3">{rows.map((t) => (
        <li key={t.id} className="flex flex-wrap items-center gap-3 border-t border-line px-4 py-3">
          <div className="min-w-0 flex-1 basis-60"><p className="break-words">{t.label}</p><p className="mt-1 text-xs text-muted">{t.trap_type === "api_key" ? "Fake API key" : "Fake address"} <code className="mono">{t.hint}…</code>, placed in {t.placed_at}</p></div>
          {t.trigger_count ? <span className="flex flex-col items-start gap-1"><RiskBadge level="critical" label={`Used ${num(t.trigger_count)} times`} /><span className="text-xs text-muted">{ago(t.last_triggered_at)}{t.last_source_ip && ` from ${t.last_source_ip}`}. <Link className="text-accent underline underline-offset-4" to="/intelligence?tab=alerts&rule_code=DECEPTION_TRIGGERED">Alerts</Link></span></span> : <RiskBadge level="safe" label="Untouched" />}
          {manage && <ConfirmButton title={`Remove ${t.label}?`} label="Remove" confirm="Remove" onConfirm={() => drop.mutate(t.id)}>Also delete it from the place where you put it.</ConfirmButton>}
        </li>
      ))}</ul>}</Loaded>
      {adding && <NewDecoy onClose={() => setAdding(false)} onMade={(v) => { setAdding(false); setValue(v); }} />}
      {value && <Dialog wide title="Copy the decoy now" onClose={() => setValue("")}><p className="mb-4 text-muted">It is not shown again. Do not test it yourself, unless you want to see the alarm.</p><CopyField label="Decoy" value={value} /></Dialog>}
    </Card>
  );
}

function NewDecoy({ onClose, onMade }: { onClose: () => void; onMade: (value: string) => void }) {
  const [f, setF] = useState({ trap_type: "api_key", label: "", placed_at: "" });
  const act = useAct(() => post<{ value: string }>("/deception/canaries", f), { quiet: true, refresh: ["/deception"], onSuccess: (r) => onMade(r.value) });
  return (
    <Dialog title="New decoy" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <Select label="Kind" value={f.trap_type} onChange={(e) => setF({ ...f, trap_type: e.target.value })} options={[{ value: "api_key", label: "Fake API key" }, { value: "url", label: "Fake address of a backup file" }]} />
      <Input label="Name" required minLength={3} value={f.label} onChange={(e) => setF({ ...f, label: e.target.value })} hint="Only your team sees it." /><Input label="Where you will put it" required minLength={3} placeholder="Old deployment page in the wiki" value={f.placed_at} onChange={(e) => setF({ ...f, placed_at: e.target.value })} hint="The alert repeats this, so you know at once which place was read." />
      <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Create</Button>
    </form></Dialog>
  );
}

function Simulation() {
  const write = usePermission("reports:write");
  const [watching, setWatching] = useState(true);
  const list = useList<Run>("/reports/history?limit=100", { refetchInterval: watching ? 2000 : undefined });
  const runs = list.rows.filter((r) => r.report_type === "attack_simulation");
  const working = runs.some((r) => ["queued", "running"].includes(r.status));
  if (list.isSuccess && working !== watching) setWatching(working);
  const last = runs.find((r) => r.status === "completed");
  const detail = useApi<Run>(last ? `/reports/${last.report_id}` : null);
  const [format, setFormat] = useState("pdf");
  const start = useAct(() => post("/reports/rbi-stress-test", { format }), { refresh: ["/reports"], done: "Started. It takes about a minute.", onSuccess: () => setWatching(true) });
  const save = useAct(async (id: string) => { const { download_url } = await get<{ download_url: string }>(`/reports/${id}/export`); location.assign(download_url); });
  const results = detail.data?.results ?? [];
  const caught = results.filter((r) => r.caught).length;
  const columns: Column<Result>[] = [
    { id: "c", header: "No.", accessorKey: "code", meta: { mono: true, className: "whitespace-nowrap" } }, { id: "t", header: "Attack", accessorKey: "title", meta: { className: "min-w-64" } }, { id: "a", header: "Area", accessorKey: "area" },
    { id: "r", header: "Result", cell: ({ row }) => row.original.caught ? <RiskBadge level="safe" label="Noticed" /> : <RiskBadge level="critical" label={row.original.error ? "Did not run" : "Missed"} /> }, { id: "s", header: "Signs seen", cell: ({ row }) => <code className="mono break-words">{row.original.seen.join(", ") || "none"}</code>, meta: { className: "min-w-56" } },
  ];
  return (
    <div className="space-y-4">
      <Card title="Play known attacks against your alarms" action={write && <span className="flex flex-wrap gap-2"><select aria-label="Format of the report" className="field w-auto" value={format} onChange={(e) => setFormat(e.target.value)}><option value="pdf">PDF</option><option value="csv">CSV</option><option value="json">JSON</option></select><Button tone="primary" busy={start.isPending || working} onClick={() => start.mutate(undefined)}>{working ? "Running" : "Start"}</Button></span>}>
        <p className="max-w-3xl text-muted">30 attacks that banks have seen, made up and marked as synthetic. Nobody is notified, no case is opened, and the made-up data is removed at the end. This tests the alarms of this platform, not the bank's own systems, and it is not a certificate.</p>
      </Card>
      {runs[0]?.status === "failed" && <p role="alert" className="rounded-control border border-critical/50 bg-critical/14 px-3 py-2">The last run did not finish. {runs[0].error_summary}</p>}
      {last ? (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-3"><KpiStatCard label="Attacks noticed" value={detail.data ? caught : null} note={detail.data ? `of ${results.length}` : ""} /><KpiStatCard label="Missed" value={detail.data ? results.length - caught : null} /><div className="card flex flex-col justify-between p-4"><span className="text-muted">{dateTime(last.created_at)}</span><span className="flex flex-wrap items-center gap-2"><StatusBadge status={last.status} /><Button busy={save.isPending} onClick={() => save.mutate(last.report_id)}>Download report</Button></span></div></div>
          <Card title="Results" flush><TelemetryTable label="Attack simulation results" columns={columns} rows={results} rowId={(r) => r.code} query={detail} /></Card>
        </>
      ) : !working && <Card><EmptyState title="Not run yet" /></Card>}
    </div>
  );
}
