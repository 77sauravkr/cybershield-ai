import { ArrowRight } from "lucide-react";
import { Link } from "react-router";
import { SEVERITY_COLORS, TimeSeriesChart } from "@/components/charts";
import { ago, day, dateTime, ENGINES, num, plural, words } from "@/components/format";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { KpiStatCard } from "@/components/ui/KpiStatCard";
import { Button } from "@/components/ui/controls";
import { Card, EmptyState, ErrorRetryCard, Loaded, Meter, PageHeader, RiskBadge, SkeletonBlock, StatusBadge } from "@/components/ui/status";
import { useApi, useFilters } from "@/hooks/useApi";
import { query } from "@/services/api";
import { can, useSession } from "@/stores/session";
import type { Engine, Incident, Severity } from "@/types";

interface Risk {
  window: string; enterprise_risk_score: number | null; risk_level: string; delta_7d: number | null; delta_30d: number | null; generated_at: string;
  engines: { engine: Engine; status: string; score: number | null; open_alerts?: number; critical?: number; high?: number; last_signal_at?: string | null; metric?: { label: string; value: number } }[];
  incidents: { open_by_priority: Record<string, number>; mean_hours_to_resolve: number | null; mean_minutes_to_acknowledge: number | null } | null;
  trend: ({ time: string; incidents: number } & Record<"critical" | "high" | "medium" | "low", number>)[] | null;
  high_risk_assets: { id: string; name: string; asset_type: string; criticality: Severity; kev: number; open_alerts: number; risk_score: number }[] | null;
  score_history: { date: string; score: number }[] | null;
}
interface Surface { total_assets: number; open_kev_vulnerabilities: number; internet_facing_assets: number }
const WINDOWS = [["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"], ["90d", "90 days"]];

export default function OverviewPage() {
  const me = useSession((s) => s.me);
  const f = useFilters(["window", "environment", "exclude_synthetic"] as const);
  const window = f.values.window || "30d";
  const args = query({ window, environment: f.values.environment, exclude_synthetic: f.values.exclude_synthetic });
  const risk = useApi<Risk>(`/intelligence/risk-posture${args}`, { refetchInterval: 60_000, placeholderData: (old) => old });
  const today = useApi<Risk>(`/intelligence/risk-posture${query({ window: "24h", environment: f.values.environment, exclude_synthetic: f.values.exclude_synthetic })}`, { refetchInterval: 60_000 });
  const surface = useApi<Surface>(`/assets/attack-surface${query({ exclude_synthetic: f.values.exclude_synthetic })}`);
  const cases = useApi<Incident[]>(can(me, "incidents:read") ? "/incidents?status=active&limit=5" : null, { refetchInterval: 60_000 });
  const d = risk.data;
  const openCases = Object.values(d?.incidents?.open_by_priority ?? {}).reduce((a, b) => a + b, 0);
  const alerts24 = today.data?.trend?.reduce((n, t) => n + t.critical + t.high + t.medium + t.low, 0);
  const label = (iso: string) => (window === "24h" ? dateTime(iso).split(", ").pop()! : day(iso));
  return (
    <>
      <PageHeader title="Overview" actions={<Button onClick={() => print()}>Print snapshot</Button>}>Risk across all five engines{d ? `, updated ${ago(d.generated_at).toLowerCase()}` : ""}.</PageHeader>
      <FilterToolbar
        facets={[{ name: "window", label: "Time range", all: "30 days", options: WINDOWS.filter(([v]) => v !== "30d").map(([value, l]) => ({ value, label: l })) }, { name: "environment", label: "Environment", options: ["production", "staging", "sandbox"].map((v) => ({ value: v, label: words(v) })) }]}
        toggles={[{ name: "exclude_synthetic", label: "Exclude synthetic" }]} values={f.values} onChange={(n, v) => f.set(n as "window", v)} onClear={f.clear}
      />
      {risk.error && !d ? <Card><ErrorRetryCard error={risk.error} retry={() => void risk.refetch()} /></Card> : (
        <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
          <KpiStatCard label="Enterprise risk" value={d?.enterprise_risk_score == null ? null : Math.round(d.enterprise_risk_score)} unit="/ 100" delta={d?.delta_7d == null ? null : Math.round(d.delta_7d)} deltaLabel="in 7 days" trend={d?.score_history?.map((s) => s.score)} />
          <KpiStatCard label="Open cases" value={d ? openCases : null} to="/incidents?status=active" note={d?.incidents?.open_by_priority.P1 ? `${d.incidents.open_by_priority.P1} at P1` : "None at P1"} />
          <KpiStatCard label="Exploited vulnerabilities (KEV)" value={surface.data?.open_kev_vulnerabilities} to={can(me, "auditor:read") ? "/auditor?kev_only=true" : undefined} note="Known to be used in attacks" />
          <KpiStatCard label="Alerts in 24 hours" value={alerts24} to="/intelligence?tab=alerts" note={surface.data ? `${plural(surface.data.internet_facing_assets, "internet-facing asset")}` : ""} />
        </div>
      )}
      <section aria-label="Security engines" className="my-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5">
        {d ? d.engines.map((e) => {
          const meta = ENGINES[e.engine];
          const open = can(me, meta.permission);
          const body = e.status !== "ok" ? <p className="py-4 text-muted">This engine did not answer. The other numbers are still current.</p> : <>
            <div className="mt-3 flex items-end justify-between gap-2"><p className="text-xl font-semibold">{num(e.score == null ? null : Math.round(e.score))}<span className="ml-1 text-xs font-normal text-muted">risk</span></p>{!!e.critical && <RiskBadge level="critical" label={`${e.critical} critical`} />}</div>
            <div className="mt-2"><Meter value={e.score ?? 0} label={`${meta.name} risk`} /></div>
            <p className="mt-3 text-xs text-muted">{plural(e.open_alerts ?? 0, "open alert")}{e.metric ? ` · ${e.metric.label}: ${num(e.metric.value)}` : ""}</p>
            <p className="mt-1 text-xs text-muted">Last signal: {ago(e.last_signal_at)}</p>
          </>;
          const title = <h2 className="flex items-center justify-between gap-2 text-sm font-semibold">{meta.name}{open && <ArrowRight aria-hidden className="size-4 text-muted" />}</h2>;
          return open ? <Link key={e.engine} to={`${meta.path}${query({ window })}`} className="card block p-4 hover:border-line-strong">{title}{body}</Link> : <div key={e.engine} className="card p-4">{title}{body}</div>;
        }) : Array.from({ length: 5 }, (_, i) => <div key={i} className="card"><SkeletonBlock rows={4} /></div>)}
      </section>
      <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
        <Card title="Alerts by severity"><Loaded query={risk}>{(r) => r.trend?.length ? <TimeSeriesChart kind="bar" label="Alerts by severity over time" rows={r.trend.map((t) => ({ x: label(t.time), critical: t.critical, high: t.high, medium: t.medium, low: t.low }))} series={["critical", "high", "medium", "low"].map((k) => ({ key: k, name: words(k), color: SEVERITY_COLORS[k] }))} /> : <EmptyState title="No alerts in this period" />}</Loaded></Card>
        <Card title="Enterprise risk, last 30 days"><Loaded query={risk}>{(r) => r.score_history?.length ? <TimeSeriesChart kind="area" max={100} label="Enterprise risk score by day" xName="Day" rows={r.score_history.map((s) => ({ x: day(s.date), score: s.score }))} series={[{ key: "score", name: "Risk score" }]} /> : <EmptyState title="Not enough history yet">The score is saved once a day.</EmptyState>}</Loaded></Card>
        <Card title="Top open cases" flush action={<Link to="/incidents?status=active" className="text-xs text-accent">All cases</Link>}>
          <Loaded query={cases} empty={<EmptyState title="No open cases" />}>{(list) => <ul>{list.map((i) => <li key={i.id} className="border-b border-line last:border-0"><Link to={`/incidents/${i.id}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 hover:bg-elevated"><RiskBadge level={i.priority} label={i.priority} /><span className="min-w-0 flex-1 basis-48 break-words">{i.title}</span><StatusBadge status={i.status} /><span className="mono text-muted">{i.incident_number}</span></Link></li>)}</ul>}</Loaded>
        </Card>
        <Card title="Highest-risk assets" flush action={<Link to="/assets" className="text-xs text-accent">All assets</Link>}>
          <Loaded query={risk}>{(r) => r.high_risk_assets?.length ? <ul>{r.high_risk_assets.map((a) => <li key={a.id} className="border-b border-line last:border-0"><Link to={`/assets?asset=${a.id}`} className="block px-4 py-3 hover:bg-elevated"><div className="mb-2 flex justify-between gap-3"><span className="min-w-0 break-words">{a.name}</span><span className="tnum font-medium">{Math.round(a.risk_score)}</span></div><Meter value={a.risk_score} label={`Risk of ${a.name}`} /><p className="mt-1.5 text-xs text-muted">{words(a.asset_type)} · {plural(a.open_alerts, "alert")}{a.kev ? ` · ${a.kev} exploited` : ""}</p></Link></li>)}</ul> : <EmptyState title="No assets yet" />}</Loaded>
        </Card>
      </div>
    </>
  );
}
