import { Plus, RefreshCw } from "lucide-react";
import { useState } from "react";
import { SEVERITY_COLORS, SeverityDonut, TimeSeriesChart } from "@/components/charts";
import { ago, day, SEVERITIES, words } from "@/components/format";
import { Button, Dialog, Input, Select, Textarea } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { Card, Chip, EmptyState, Facts, Loaded, PageHeader, RiskBadge, StatusBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useFilters, useList } from "@/hooks/useApi";
import { del, patch, post, query } from "@/services/api";
import { usePermission } from "@/stores/session";
import type { Domain, Exposure } from "@/types";
import { DomainProof } from "./DomainProof";
import { Lookalikes } from "./Lookalikes";

interface Breach { breach_name: string; breach_date: string | null; accounts: number; open: number; score: number; detected_at: string }
const REMEDIATION = [["open", "Open"], ["notified_user", "User notified"], ["password_reset_confirmed", "Password reset confirmed"], ["false_positive", "False positive"]].map(([value, label]) => ({ value, label }));

export default function LeakWatchPage() {
  const f = useFilters(["severity", "remediation_status", "domain_id", "breach_name"] as const);
  const manageDomains = usePermission("domains:manage");
  const domains = useApi<Domain[]>("/leakwatch/domains");
  const history = useApi<Breach[]>("/leakwatch/breach-history");
  const open = useList<Exposure>("/leakwatch/exposures?remediation_status=open&limit=100");
  const list = useList<Exposure>(`/leakwatch/exposures${query({ ...f.values, limit: 50 })}`);
  const [adding, setAdding] = useState(false);
  const [domain, setDomain] = useState<Domain | null>(null);
  const [exposure, setExposure] = useState<Exposure | null>(null);
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, open.rows.filter((e) => e.severity === s).length]));
  const columns: Column<Exposure>[] = [
    { id: "who", header: "Identity", accessorKey: "exposed_identifier", meta: { mono: true, className: "break-all" } }, { id: "breach", header: "Breach", accessorKey: "breach_name", cell: ({ row }) => <span className="break-words">{row.original.breach_name.replace(/_/g, " ")}</span> },
    { id: "date", header: "Breach date", accessorKey: "breach_date", cell: ({ row }) => day(row.original.breach_date, true), meta: { className: "whitespace-nowrap" } }, { id: "data", header: "Exposed data", cell: ({ row }) => <span className="flex flex-wrap gap-1">{row.original.exposed_data_classes.map((c) => <Chip key={c}>{words(c)}</Chip>)}</span> },
    { id: "risk", header: "Severity", accessorKey: "exposure_score", cell: ({ row }) => <RiskBadge level={row.original.severity} score={row.original.exposure_score} /> }, { id: "state", header: "Status", accessorKey: "remediation_status", cell: ({ row }) => <span className="flex flex-wrap gap-1"><StatusBadge status={row.original.remediation_status} />{row.original.is_synthetic && <SyntheticBadge />}</span> },
  ];
  const months = Object.entries((history.data ?? []).reduce<Record<string, number>>((all, b) => { const k = (b.breach_date ?? b.detected_at).slice(0, 7); all[k] = (all[k] ?? 0) + b.accounts; return all; }, {})).sort(([a], [b]) => a.localeCompare(b));
  return (
    <>
      <PageHeader title="LeakWatch" actions={manageDomains && <Button tone="primary" onClick={() => setAdding(true)}><Plus aria-hidden className="size-4" />Add domain</Button>}>Your people's addresses in known breaches. Passwords are never collected or shown.</PageHeader>
      <Card title="Monitored domains" flush className="mb-4"><Loaded query={domains} empty={<EmptyState title="No domains yet" action={manageDomains && <Button onClick={() => setAdding(true)}>Add your first domain</Button>}>Prove that you own a domain to start monitoring.</EmptyState>}>{(all) => (
        <ul className="grid md:grid-cols-2 2xl:grid-cols-3">{all.map((d) => (
          <li key={d.domain_id} className="border-b border-line p-4 md:border-r">
            <div className="flex flex-wrap items-center justify-between gap-2"><button type="button" onClick={() => setDomain(d)} className="min-w-0 text-left font-medium break-all hover:text-accent">{d.domain_name}</button><span className="flex gap-1"><StatusBadge status={d.verification_status} />{d.is_synthetic && <SyntheticBadge />}</span></div>
            <p className="mt-1.5 text-xs text-muted">{d.open_exposures} open · checked {ago(d.last_checked_at).toLowerCase()}{d.monitoring_enabled ? ` · every ${d.scan_frequency_hours === 24 ? "day" : `${d.scan_frequency_hours / 24} days`}` : " · paused"}</p>
            {d.last_check_error && <p className="mt-1 text-xs text-medium">Source is stale. Last good check: {ago(d.last_checked_at).toLowerCase()}. {d.last_check_error}</p>}
          </li>
        ))}</ul>
      )}</Loaded></Card>
      <Lookalikes domains={domains.data ?? []} />
      <div className="mb-4 grid gap-4 lg:grid-cols-[2fr_3fr]">
        <Card title="Open exposures by severity">{open.isPending ? null : <SeverityDonut label="Open exposures by severity" counts={counts} />}</Card>
        <Card title="Breach timeline"><Loaded query={history}>{() => months.length ? <TimeSeriesChart kind="bar" height={170} xName="Month" label="Exposed identities by breach month" rows={months.map(([m, n]) => ({ x: new Date(`${m}-01T00:00:00Z`).toLocaleDateString("en-IN", { month: "short", year: "numeric", timeZone: "UTC" }), n }))} series={[{ key: "n", name: "Exposed identities", color: SEVERITY_COLORS.high }]} /> : <EmptyState title="No breaches found" />}</Loaded></Card>
      </div>
      <Card title="Exposed identities" flush>
        <div className="px-4 pt-4"><FilterToolbar search={{ name: "breach_name", label: "Breach name" }} values={f.values} onChange={(n, v) => f.set(n as "severity", v)} onClear={f.clear} facets={[{ name: "severity", label: "Severity", options: SEVERITIES.map((s) => ({ value: s, label: words(s) })) }, { name: "remediation_status", label: "Status", options: REMEDIATION }, { name: "domain_id", label: "Domain", options: (domains.data ?? []).map((d) => ({ value: d.domain_id, label: d.domain_name })) }]} /></div>
        <TelemetryTable label="Exposed identities" columns={columns} rows={list.rows} rowId={(e) => e.id} rowLabel={(e) => `${e.exposed_identifier} in ${e.breach_name}`} onRow={setExposure} query={list} empty={<EmptyState title={f.active ? "No exposures match" : "No exposures found"}>{f.active ? "Change or clear the filters." : "New findings show here after each check."}</EmptyState>} />
      </Card>
      {adding && <AddDomain onClose={() => setAdding(false)} />}
      {domain && <DomainDrawer domain={domains.data?.find((d) => d.domain_id === domain.domain_id) ?? domain} onClose={() => setDomain(null)} />}
      {exposure && <ExposureDrawer exposure={list.rows.find((e) => e.id === exposure.id) ?? exposure} onClose={() => setExposure(null)} />}
    </>
  );
}

function AddDomain({ onClose }: { onClose: () => void }) {
  const [name, setName] = useState("");
  const act = useAct(() => post<Domain>("/leakwatch/domains", { domain_name: name.trim() }), { quiet: true, refresh: ["/leakwatch/domains", "/assets"] });
  const all = useApi<Domain[]>("/leakwatch/domains");
  const made = act.data && (all.data?.find((d) => d.domain_id === act.data.domain_id) ?? act.data);
  return (
    <Dialog title={made ? "Prove ownership" : "Add a domain"} onClose={onClose}>
      {made ? <DomainProof domain={made} /> : <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Input label="Domain" placeholder="yourbank.co.in" required value={name} onChange={(e) => setName(e.target.value)} hint="Company domains only. Public mail domains such as gmail.com are refused." /><FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Add domain</Button></form>}
    </Dialog>
  );
}

function DomainDrawer({ domain: d, onClose }: { domain: Domain; onClose: () => void }) {
  const manage = usePermission("leakwatch:manage");
  const owner = usePermission("domains:manage");
  const refresh = useAct(() => post(`/leakwatch/domains/${d.domain_id}/refresh`), { refresh: ["/leakwatch"], done: "Check started. Results appear here when it finishes." });
  const config = useAct((body: object) => patch("/leakwatch/config", { domain_id: d.domain_id, ...body }), { refresh: ["/leakwatch"], done: "Monitoring updated." });
  const remove = useAct(() => del(`/leakwatch/domains/${d.domain_id}`), { refresh: ["/leakwatch", "/assets"], done: "Domain removed.", onSuccess: onClose });
  const [sure, setSure] = useState(false);
  return (
    <Dialog side title={d.domain_name} onClose={onClose}>
      <div className="space-y-6">
        <DomainProof domain={d} />
        <Facts items={[["Verified", d.verified_at ? ago(d.verified_at) : "Not yet"], ["Last checked", ago(d.last_checked_at)], ["Open exposures", d.open_exposures]]} />
        {d.verification_status === "verified" && manage && (
          <div className="space-y-3">
            <Select label="Check for new breaches" value={d.monitoring_enabled ? String(d.scan_frequency_hours) : "off"} onChange={(e) => config.mutate(e.target.value === "off" ? { monitoring_enabled: false } : { monitoring_enabled: true, scan_frequency_hours: Number(e.target.value) })} options={[{ value: "24", label: "Every day" }, { value: "168", label: "Every week" }, { value: "off", label: "Paused" }]} />
            <Button busy={refresh.isPending} onClick={() => refresh.mutate(undefined)}><RefreshCw aria-hidden className="size-4" />Check now</Button>
          </div>
        )}
        {owner && (sure ? <div className="space-y-2 rounded-control border border-critical/50 p-3"><p>Remove this domain and stop monitoring it?</p><div className="flex gap-2"><Button tone="danger" busy={remove.isPending} onClick={() => remove.mutate(undefined)}>Remove domain</Button><Button onClick={() => setSure(false)}>Keep it</Button></div></div> : <Button tone="danger" onClick={() => setSure(true)}>Remove domain</Button>)}
      </div>
    </Dialog>
  );
}

function ExposureDrawer({ exposure: e, onClose }: { exposure: Exposure; onClose: () => void }) {
  const manage = usePermission("leakwatch:manage");
  const [status, setStatus] = useState(e.remediation_status);
  const [note, setNote] = useState(e.remediation_notes ?? "");
  const act = useAct(() => patch(`/leakwatch/exposures/${e.id}`, { remediation_status: status, note: note || null }), { refresh: ["/leakwatch", "/intelligence"], done: "Exposure updated.", onSuccess: onClose });
  return (
    <Dialog side title={e.exposed_identifier} onClose={onClose}>
      <div className="mb-4 flex flex-wrap gap-2"><RiskBadge level={e.severity} score={e.exposure_score} /><StatusBadge status={e.remediation_status} />{e.is_synthetic && <SyntheticBadge />}</div>
      <Facts items={[["Breach", e.breach_name.replace(/_/g, " ")], ["Breach date", day(e.breach_date, true)], ["Exposed data", e.exposed_data_classes.map(words).join(", ")], ["Source", words(e.source_provider)], ["Domain", e.domain_name], ["Found", ago(e.detected_at)]]} />
      <p className="mt-4 text-sm text-muted">This is a record of a past disclosure. It does not prove that anyone used the account.</p>
      {manage && <form className="mt-6 space-y-4 border-t border-line pt-5" onSubmit={(x) => { x.preventDefault(); act.mutate(undefined); }}><Select label="Status" value={status} onChange={(x) => setStatus(x.target.value)} options={REMEDIATION} /><Textarea label="Note" value={note} onChange={(x) => setNote(x.target.value)} hint="How it was handled, for example a ticket number." /><FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Save</Button></form>}
    </Dialog>
  );
}
