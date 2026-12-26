import { Pause, Play } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { BarList, Sparkline } from "@/components/charts";
import { dateTime, engineName, ENGINES, num, plural, words } from "@/components/format";
import { Button } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { JsonEvidenceDrawer } from "@/components/ui/JsonEvidenceDrawer";
import { Card, EmptyState, PageHeader, RiskBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { useAct, useFilters } from "@/hooks/useApi";
import { post } from "@/services/api";
import { usePermission } from "@/stores/session";
import { MAX_EVENTS, useStream } from "@/stores/stream";
import type { Engine, Incident, SecurityEvent } from "@/types";

const LEVEL = ["info", "low", "medium", "high", "critical"];
export function matches(e: SecurityEvent, f: { engine: string; severity: string; q: string }): boolean {
  if (f.engine && e.source_engine !== f.engine) return false;
  if (f.severity && LEVEL.indexOf(e.severity) < LEVEL.indexOf(f.severity)) return false;
  const q = f.q.toLowerCase();
  return !q || [e.actor_ref, e.source_ip, e.event_type, e.geo_country].some((v) => v?.toLowerCase().includes(q));
}

export default function LiveMonitorPage() {
  const s = useStream();
  const f = useFilters(["engine", "severity", "q"] as const);
  const [open, setOpen] = useState<SecurityEvent | null>(null);
  const [now, setNow] = useState(Date.now());
  const write = usePermission("incidents:write");
  const navigate = useNavigate();
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, []);
  const rows = useMemo(() => s.events.filter((e) => matches(e, f.values)), [s.events, f.values]);
  const buckets = useMemo(() => Array.from({ length: 12 }, (_, i) => s.rates.filter((r) => { const age = now - r.at; return age >= (11 - i) * 5000 && age < (12 - i) * 5000; }).reduce((n, r) => n + r.count, 0) / 5), [s.rates, now]);
  const eps = s.rates.filter((r) => now - r.at < 10_000).reduce((n, r) => n + r.count, 0) / 10;
  const origins = useMemo(() => {
    const by = new Map<string, number>();
    rows.forEach((e) => e.geo_country && by.set(e.geo_country, (by.get(e.geo_country) ?? 0) + 1));
    return [...by].sort((a, b) => b[1] - a[1]).slice(0, 8);
  }, [rows]);
  const raise = useAct((e: SecurityEvent) => post<Incident>("/incidents", { title: `${words(e.event_type)}${e.actor_ref ? `: ${e.actor_ref}` : ""}`.slice(0, 200), severity: e.severity === "info" ? "low" : e.severity, asset_id: e.asset_id, event_id: e.id }), { refresh: ["/incidents"], onSuccess: (i) => navigate(`/incidents/${i.id}`) });
  const columns: Column<SecurityEvent>[] = [
    { id: "at", header: "Time", accessorKey: "occurred_at", cell: ({ row }) => dateTime(row.original.occurred_at, true), meta: { mono: true, className: "whitespace-nowrap" } },
    { id: "sev", header: "Severity", accessorKey: "severity", cell: ({ row }) => <RiskBadge level={row.original.severity} score={row.original.risk_score} /> },
    { id: "type", header: "Event", accessorKey: "event_type", cell: ({ row }) => <span className="flex flex-wrap gap-1.5">{words(row.original.event_type)}{row.original.is_synthetic && <SyntheticBadge />}</span> },
    { id: "engine", header: "Engine", accessorKey: "source_engine", cell: ({ row }) => engineName(row.original.source_engine) },
    { id: "actor", header: "Account", accessorKey: "actor_ref", meta: { mono: true } },
    { id: "ip", header: "Source", accessorKey: "source_ip", cell: ({ row }) => [row.original.source_ip, row.original.geo_country].filter(Boolean).join(" · ") || "—", meta: { mono: true } },
  ];
  return (
    <>
      <PageHeader title="Live Monitor">Events as they arrive. The newest {MAX_EVENTS} stay on this page; older ones are in each engine.</PageHeader>
      <div className="card sticky top-0 z-20 mb-4 flex flex-wrap items-center gap-x-6 gap-y-3 px-4 py-3">
        <Button tone={s.paused ? "primary" : "secondary"} onClick={() => s.setPaused(!s.paused)}>{s.paused ? <Play aria-hidden className="size-4" /> : <Pause aria-hidden className="size-4" />}{s.paused ? "Resume" : "Pause"}</Button>
        {s.paused && <span role="status" className="text-medium">{plural(s.held.length, "new event")} waiting{s.dropped ? `. ${num(s.dropped)} older ones left the buffer` : ""}</span>}
        <span className="flex items-center gap-2"><span className="text-muted">Events a second</span><strong className="tnum">{num(Math.round(eps * 10) / 10)}</strong><Sparkline values={buckets} /></span>
        <span className="text-muted">{s.status === "connected" ? "Connected" : "Reconnecting. Missed events load when the connection returns."}</span>
      </div>
      <FilterToolbar
        search={{ name: "q", label: "Account, IP or event" }} values={f.values} onChange={(n, v) => f.set(n as "q", v)} onClear={f.clear}
        facets={[{ name: "engine", label: "Engine", options: (Object.keys(ENGINES) as Engine[]).map((e) => ({ value: e, label: ENGINES[e].name })) }, { name: "severity", label: "Severity", options: [["low", "Low and above"], ["medium", "Medium and above"], ["high", "High and above"], ["critical", "Critical only"]].map(([value, label]) => ({ value, label })) }]}
      />
      <div className="grid gap-4 xl:grid-cols-[1fr_260px]">
        <Card flush><TelemetryTable label="Live events" columns={columns} rows={rows} rowId={(e) => e.id} rowLabel={(e) => `${words(e.event_type)} at ${dateTime(e.occurred_at, true)}`} onRow={setOpen} height={640} empty={<EmptyState title={f.active ? "No events match" : "Waiting for events"}>{f.active ? "Change or clear the filters." : "Events show here within seconds of being sent."}</EmptyState>} /></Card>
        <Card title="Origin countries">{origins.length ? <BarList label="Events by country" items={origins.map(([c, n]) => ({ key: c, name: c, value: n }))} /> : <p className="text-muted">No location data in view.</p>}</Card>
      </div>
      {open && <JsonEvidenceDrawer title={words(open.event_type)} value={open} onClose={() => setOpen(null)}>{write && <Button tone="primary" busy={raise.isPending} onClick={() => raise.mutate(open)}>Create a case from this event</Button>}</JsonEvidenceDrawer>}
    </>
  );
}
