import { Search } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link } from "react-router";
import { ago, dateTime, day, engineName, num, plural, words } from "@/components/format";
import { iocType } from "@/components/layout/CommandSearch";
import { Button, Checkbox, Dialog, Input, Select, Tabs } from "@/components/ui/controls";
import { Card, Chip, EmptyState, Facts, Loaded, PageHeader, RiskBadge } from "@/components/ui/status";
import { AlertTable } from "@/features/alerts/AlertTable";
import { AssetSelect } from "@/features/assets/AssetSelect";
import { FormError } from "@/features/auth/AuthCard";
import { BriefCard } from "@/features/incidents/BriefCard";
import { useAct, useApi, useFilters } from "@/hooks/useApi";
import { post, query } from "@/services/api";
import { usePermission } from "@/stores/session";
import type { Engine, Incident, Severity } from "@/types";
import { EntityGraph, type Graph } from "./EntityGraph";

interface Rule { code: string; title: string; meaning: string; engines: Engine[]; window_hours: number; linked_by: string; cases: number; last_case_at: string | null }
interface Ioc {
  ioc_type: string; value: string; verdict: string; reputation_score?: number | null; sources: string[]; tags?: string[]; geo?: { country?: string; asn?: number } | null; cvss_score?: number | null; is_kev_listed?: boolean; summary?: string | null;
  kev?: { name: string; vendor: string; product: string; date_added: string; due_date: string | null; known_ransomware: boolean } | null;
}
interface Cluster { rule: string; title: string; meaning: string; entity: string; severity: Severity; confidence: number; engines: Engine[]; incident_id: string | null; signals: { id: string; label: string; title: string; severity: Severity }[] }
type Tab = "graph" | "alerts" | "rules";
const VERDICT: Record<string, string> = { malicious: "critical", actively_exploited: "critical", suspicious: "high", known: "medium", low_risk: "low", unknown: "neutral" };

export default function IntelligencePage() {
  const f = useFilters(["tab", "asset", "entity", "ioc", "ioc_type"] as const);
  const tab = (f.values.tab || "graph") as Tab;
  const canRun = usePermission("intelligence:correlate");
  const [running, setRunning] = useState(false);
  const graph = useApi<Graph>(tab === "graph" ? `/intelligence/graph${query({ asset_id: f.values.asset, entity_ref: f.values.entity })}` : null);
  const cases = useApi<Incident[]>("/incidents?status=active&limit=10");
  const top = cases.data?.find((c) => c.correlation_rule);
  return (
    <>
      <PageHeader title="Intelligence Hub" actions={canRun && <Button tone="primary" onClick={() => setRunning(true)}>Run correlation</Button>}>How signals from different engines connect. A link is a lead to check, not proof of a breach.</PageHeader>
      <IocLookup value={f.values.ioc} type={f.values.ioc_type} onSearch={(value, type) => { f.set("ioc", value); f.set("ioc_type", type); }} />
      <div className="card mb-4">
        <Tabs<Tab> label="Intelligence views" value={tab} onChange={(t) => f.set("tab", t)} tabs={[{ id: "graph", label: "Entity graph" }, { id: "alerts", label: "All alerts" }, { id: "rules", label: "Correlation rules" }]} />
        <div role="tabpanel" aria-label={words(tab)}>
          {tab === "graph" && <><div className="flex flex-wrap items-end gap-3 border-b border-line p-4"><AssetSelect label="Around an asset" optional="Everything with recent alerts" value={f.values.asset} onChange={(v) => { f.set("asset", v); if (v) f.set("entity", ""); }} /><Entity value={f.values.entity} onSet={(v) => { f.set("entity", v); if (v) f.set("asset", ""); }} /></div>
            <Loaded query={graph} rows={8}>{(g) => (g.nodes.length ? <EntityGraph key={`${f.values.asset}${f.values.entity}`} graph={g} /> : <EmptyState title="Nothing linked here yet">Links appear when engines report alerts for the same asset or account.</EmptyState>)}</Loaded></>}
          {tab === "alerts" && <AlertTable path="/intelligence/alerts" showEngine facets={[{ name: "engine", label: "Engine", options: ["bankshield", "leakwatch", "api_guardian", "fraudsense", "securebank_auditor", "intelligence_hub"].map((e) => ({ value: e, label: engineName(e) })) }]} />}
          {tab === "rules" && <Rules />}
        </div>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Linked cases" flush><Loaded query={cases}>{(all) => { const list = all.filter((c) => c.correlation_rule); return list.length ? <ul>{list.map((c) => <li key={c.id} className="border-b border-line last:border-0"><Link to={`/incidents/${c.id}`} className="block px-4 py-3 hover:bg-elevated"><span className="flex flex-wrap items-center gap-2"><RiskBadge level={c.priority} label={c.priority} /><Chip mono>{c.correlation_rule}</Chip><span className="text-xs text-muted">{Math.round((c.correlation_confidence ?? 0) * 100)}% confidence · {ago(c.created_at)}</span></span><span className="mt-1.5 block break-words">{c.title}</span></Link></li>)}</ul> : <EmptyState title="No linked cases are open" />; }}</Loaded></Card>
        {top && <BriefCard incidentId={top.id} title={`Investigation brief: ${top.incident_number}`} />}
      </div>
      {running && <RunDialog onClose={() => setRunning(false)} />}
    </>
  );
}

function Entity({ value, onSet }: { value: string; onSet: (v: string) => void }) {
  const [text, setText] = useState(value);
  return <form className="flex items-end gap-2" onSubmit={(e) => { e.preventDefault(); onSet(text.trim()); }}><Input label="Or an account" placeholder="acct_…" value={text} onChange={(e) => setText(e.target.value)} /><Button type="submit">Show</Button></form>;
}

function IocLookup({ value, type, onSearch }: { value: string; type: string; onSearch: (value: string, type: string) => void }) {
  const [text, setText] = useState(value);
  const [bad, setBad] = useState(false);
  const q = useApi<Ioc>(value && type ? `/intelligence/threat-intel${query({ ioc_type: type, value: type === "cve" ? value.toUpperCase() : value })}` : null, { retry: false });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const found = iocType(text.trim());
    setBad(!!text.trim() && !found);
    onSearch(found ? text.trim() : "", found ?? "");
  };
  const d = q.data;
  return (
    <Card className="mb-4" title="Threat intelligence lookup">
      <form onSubmit={submit} className="flex flex-wrap items-start gap-2"><Input className="min-w-60 flex-1" hideLabel label="IP address, domain, CVE or file hash" placeholder="IP address, domain, CVE or file hash" value={text} onChange={(e) => setText(e.target.value)} error={bad ? "That is not an IP address, domain, CVE or MD5, SHA-1 or SHA-256 hash." : undefined} /><Button type="submit" busy={q.isFetching}><Search aria-hidden className="size-4" />Look up</Button></form>
      {q.error && <p role="alert" className="mt-3 text-[#fda4af]">{q.error.message}</p>}
      {d && value && <div className="mt-4 border-t border-line pt-4" role="status"><div className="mb-3 flex flex-wrap items-center gap-2"><code className="mono text-sm break-all">{d.value}</code><RiskBadge level={VERDICT[d.verdict] ?? "neutral"} label={words(d.verdict)} /></div>
        {d.verdict === "unknown" && <p className="mb-3 text-muted">None of the connected sources know this one. That does not mean it is safe.</p>}
        <Facts items={[["Reputation", d.reputation_score == null ? undefined : `${num(d.reputation_score)} / 100`], ["Country", d.geo ? [d.geo.country, d.geo.asn && `AS${d.geo.asn}`].filter(Boolean).join(" · ") : undefined], ["CVSS", d.cvss_score == null ? undefined : num(d.cvss_score)], ["Exploited", d.kev ? `Yes. Added ${day(d.kev.date_added, true)}${d.kev.known_ransomware ? ", used by ransomware" : ""}` : undefined], ["Product", d.kev ? `${d.kev.vendor} ${d.kev.product}` : undefined], ["Summary", d.summary ?? undefined], ["Tags", d.tags?.length ? d.tags.map(words).join(", ") : undefined], ["Sources", d.sources.length ? d.sources.map(words).join(", ") : "None"]]} /></div>}
    </Card>
  );
}

function Rules() {
  const q = useApi<Rule[]>("/intelligence/rules");
  return <Loaded query={q}>{(list) => <ul className="grid lg:grid-cols-2">{list.map((r) => <li key={r.code} className="border-b border-line p-4 lg:odd:border-r"><div className="flex flex-wrap items-center gap-2"><Chip mono>{r.code}</Chip><strong>{r.title}</strong></div><p className="mt-1.5 text-muted">{r.meaning}</p><p className="mt-2 text-xs text-muted">{r.engines.map(engineName).join(" + ")} within {r.window_hours} hours, same {r.linked_by} · {plural(r.cases, "case")}{r.last_case_at ? `, last ${dateTime(r.last_case_at)}` : ""}</p></li>)}</ul>}</Loaded>;
}

function RunDialog({ onClose }: { onClose: () => void }) {
  const [hours, setHours] = useState("24");
  const [asset, setAsset] = useState("");
  const [create, setCreate] = useState(false);
  const write = usePermission("incidents:write");
  const act = useAct(() => post<{ clusters: Cluster[]; disclaimer: string }>("/intelligence/correlate", { window_hours: Number(hours), asset_id: asset || null, auto_create_incident: create }), { quiet: true, refresh: ["/incidents", "/intelligence"] });
  return (
    <Dialog wide title="Run correlation" onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
        <div className="grid gap-4 sm:grid-cols-2"><Select label="Look back" value={hours} onChange={(e) => setHours(e.target.value)} options={[["6", "6 hours"], ["24", "24 hours"], ["72", "3 days"], ["168", "7 days"]].map(([value, label]) => ({ value, label }))} /><AssetSelect label="Limit to" optional="All assets" value={asset} onChange={setAsset} /></div>
        {write && <Checkbox label="Open a case for each strong match" checked={create} onChange={(e) => setCreate(e.target.checked)} />}
        <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Run</Button>
      </form>
      {act.data && <div className="mt-6 border-t border-line pt-4" role="status"><p className="mb-1 font-medium">{act.data.clusters.length ? plural(act.data.clusters.length, "match", "matches") : "No linked signals in this period."}</p><p className="mb-3 text-xs text-muted">{act.data.disclaimer}</p><ul className="space-y-3">{act.data.clusters.map((c, i) => <li key={i} className="rounded-control border border-line p-3"><div className="flex flex-wrap items-center gap-2"><RiskBadge level={c.severity} /><Chip mono>{c.rule}</Chip><span className="text-xs text-muted">{Math.round(c.confidence * 100)}% confidence</span>{c.incident_id && <Link className="ml-auto text-accent" to={`/incidents/${c.incident_id}`} onClick={onClose}>Open case</Link>}</div><p className="mt-1.5">{c.title}: <code className="mono break-all">{c.entity}</code></p><ul className="mt-2 space-y-1 text-xs text-muted">{c.signals.slice(0, 5).map((s) => <li key={s.id} className="break-words">{s.label}: {s.title}</li>)}{c.signals.length > 5 && <li>and {c.signals.length - 5} more</li>}</ul></li>)}</ul></div>}
    </Dialog>
  );
}
