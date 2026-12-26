import { useState, type ReactNode } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ReferenceLine, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis } from "recharts";
import { num, words } from "@/components/format";
import { Button } from "@/components/ui/controls";

/** Series order is fixed and checked for colour-blind separation on the dark surface; severity colours are kept for severity. */
export const SERIES = ["#3987e5", "#199e70", "#c98500", "#9085e9", "#e66767"];
export const SEVERITY_COLORS: Record<string, string> = { critical: "#f43f5e", high: "#fb923c", medium: "#fbbf24", low: "#38bdf8", info: "#94a3b8" };
const GRID = "#1e293b";
const AXIS = { stroke: GRID, tick: { fill: "#94a3b8", fontSize: 11 }, tickLine: false } as const;
const still = () => typeof matchMedia !== "undefined" && matchMedia("(prefers-reduced-motion: reduce)").matches;

export interface Series { key: string; name: string; color?: string }
type Row = Record<string, string | number | null>;

function Tip({ active, payload, label }: { active?: boolean; payload?: { name: string; value: number; color?: string; fill?: string; payload?: { fill?: string } }[]; label?: string }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-control border border-line-strong bg-elevated px-3 py-2 text-xs shadow-lg">
      {label !== undefined && <p className="mb-1 text-muted">{label}</p>}
      {payload.map((p) => <p key={p.name} className="flex items-center gap-2"><span aria-hidden className="h-0.5 w-3 rounded" style={{ background: p.color ?? p.fill ?? p.payload?.fill }} /><strong className="tnum">{num(p.value)}</strong><span className="text-muted">{p.name}</span></p>)}
    </div>
  );
}
function Legend({ series }: { series: Series[] }) {
  return <ul className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">{series.map((s, i) => <li key={s.key} className="flex items-center gap-1.5"><span aria-hidden className="size-2.5 rounded-sm" style={{ background: s.color ?? SERIES[i] }} />{s.name}</li>)}</ul>;
}

/** Every chart carries the same numbers as a table, for screen readers and for anyone who prefers to read them. */
export function ChartFrame({ label, rows, series, xName, xKey, height = 220, children, legend = true }: { label: string; rows: Row[]; series: Series[]; xName: string; xKey: string; height?: number; children: ReactNode; legend?: boolean }) {
  const [table, setTable] = useState(false);
  return (
    <figure className="min-w-0">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">{legend && series.length > 1 && !table && <Legend series={series} />}</div>
        <Button tone="ghost" className="-mt-1 min-h-7 px-2 text-xs" aria-pressed={table} onClick={() => setTable(!table)}>{table ? "Chart" : "Table"}<span className="sr-only"> view of {label}</span></Button>
      </div>
      {table ? (
        <div className="overflow-auto" style={{ maxHeight: height }} role="region" aria-label={label} tabIndex={0}>
          <table className="w-full text-left text-xs">
            <caption className="sr-only">{label}</caption>
            <thead className="sticky top-0 bg-surface text-muted"><tr><th scope="col" className="py-1 pr-3 font-medium">{xName}</th>{series.map((s) => <th key={s.key} scope="col" className="py-1 pr-3 text-right font-medium">{s.name}</th>)}</tr></thead>
            <tbody>{rows.map((r, i) => <tr key={i} className="border-t border-line"><th scope="row" className="py-1 pr-3 font-normal">{String(r[xKey])}</th>{series.map((s) => <td key={s.key} className="tnum py-1 pr-3 text-right">{num(r[s.key] as number)}</td>)}</tr>)}</tbody>
          </table>
        </div>
      ) : <div role="img" aria-label={`${label}. Use the table button for the values.`} style={{ height }}>{children}</div>}
    </figure>
  );
}

export function TimeSeriesChart({ label, rows, series, xName = "Time", kind = "line", height = 220, max, markers = [] }: {
  label: string; rows: Row[]; series: Series[]; xName?: string; kind?: "line" | "bar" | "area"; height?: number; max?: number; markers?: { y: number; label: string }[];
}) {
  const common = [
    <CartesianGrid key="g" stroke={GRID} vertical={false} />, <XAxis key="x" dataKey="x" {...AXIS} minTickGap={28} />,
    <YAxis key="y" {...AXIS} axisLine={false} width={42} allowDecimals={false} domain={max ? [0, max] : undefined} tickFormatter={num} />,
    <Tooltip key="t" content={<Tip />} cursor={kind === "bar" ? { fill: "#1e293b66" } : { stroke: "#64748b" }} isAnimationActive={false} />,
    ...markers.map((m) => <ReferenceLine key={m.label} y={m.y} stroke="#94a3b8" strokeDasharray="6 4" strokeWidth={1.5} label={{ value: m.label, fill: "#94a3b8", fontSize: 11, position: "insideTopRight" }} />),
  ];
  const animate = !still();
  const margin = { top: 8, right: 8, bottom: 0, left: 0 };
  return (
    <ChartFrame label={label} rows={rows} series={series} xName={xName} xKey="x" height={height}>
      <ResponsiveContainer width="100%" height="100%">
        {kind === "bar" ? (
          <BarChart data={rows} margin={margin} accessibilityLayer={false}>{common}{series.map((s, i) => <Bar key={s.key} dataKey={s.key} name={s.name} stackId="a" fill={s.color ?? SERIES[i]} stroke="#0d1424" strokeWidth={1} maxBarSize={24} radius={i === series.length - 1 ? [4, 4, 0, 0] : 0} isAnimationActive={animate} />)}</BarChart>
        ) : kind === "area" ? (
          <AreaChart data={rows} margin={margin} accessibilityLayer={false}>{common}{series.map((s, i) => <Area key={s.key} dataKey={s.key} name={s.name} stroke={s.color ?? SERIES[i]} fill={s.color ?? SERIES[i]} fillOpacity={0.1} strokeWidth={2} dot={false} isAnimationActive={animate} />)}</AreaChart>
        ) : (
          <LineChart data={rows} margin={margin} accessibilityLayer={false}>{common}{series.map((s, i) => <Line key={s.key} dataKey={s.key} name={s.name} stroke={s.color ?? SERIES[i]} strokeWidth={2} dot={false} activeDot={{ r: 4, stroke: "#0d1424", strokeWidth: 2 }} isAnimationActive={animate} />)}</LineChart>
        )}
      </ResponsiveContainer>
    </ChartFrame>
  );
}

/** Parts of one whole. The numbers sit beside the ring, so the colour is never the only clue. */
export function SeverityDonut({ counts, label }: { counts: Record<string, number>; label: string }) {
  const rows = ["critical", "high", "medium", "low"].map((k) => ({ x: words(k), value: counts[k] ?? 0, fill: SEVERITY_COLORS[k] }));
  const total = rows.reduce((n, r) => n + r.value, 0);
  return (
    <figure className="flex flex-wrap items-center gap-5" aria-label={label}>
      <div className="relative size-32 shrink-0" aria-hidden>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart accessibilityLayer={false}><Pie data={total ? rows.filter((r) => r.value) : [{ x: "None", value: 1, fill: GRID }]} rootTabIndex={-1} dataKey="value" nameKey="x" innerRadius={44} outerRadius={60} paddingAngle={total ? 2 : 0} stroke="none" isAnimationActive={!still()}>{(total ? rows.filter((r) => r.value) : [{ x: "None", fill: GRID }]).map((r) => <Cell key={r.x} fill={r.fill} />)}</Pie></PieChart>
        </ResponsiveContainer>
        <div className="absolute inset-0 flex flex-col items-center justify-center"><span className="text-xl font-semibold">{num(total)}</span><span className="text-xs text-muted">total</span></div>
      </div>
      <dl className="min-w-32 flex-1 space-y-1.5 text-sm">{rows.map((r) => <div key={r.x} className="flex items-center gap-2"><span aria-hidden className="size-2.5 rounded-sm" style={{ background: r.fill }} /><dt className="flex-1 text-muted">{r.x}</dt><dd className="tnum">{num(r.value)}</dd></div>)}</dl>
    </figure>
  );
}

export function BarList({ label, items, unit }: { label: string; items: { name: ReactNode; key: string; value: number; color?: string }[]; unit?: string }) {
  const top = Math.max(1, ...items.map((i) => Math.abs(i.value)));
  return (
    <ul aria-label={label} className="space-y-2.5">
      {items.map((i) => (
        <li key={i.key}>
          <div className="mb-1 flex justify-between gap-3 text-xs"><span className="min-w-0 break-words text-muted">{i.name}</span><span className="tnum">{num(i.value)}{unit}</span></div>
          <div className="h-2 rounded-r bg-line/60"><div className="h-full rounded-r" style={{ width: `${(Math.abs(i.value) / top) * 100}%`, background: i.color ?? SERIES[0] }} /></div>
        </li>
      ))}
    </ul>
  );
}

export function MatrixChart({ label, rows }: { label: string; rows: { name: string; cvss: number; priority: number; group: string }[] }) {
  const groups = [...new Set(rows.map((r) => r.group))].sort();
  const flat = rows.map((r) => ({ x: r.name, cvss: r.cvss, priority: r.priority }));
  return (
    <ChartFrame label={label} rows={flat} series={[{ key: "cvss", name: "CVSS" }, { key: "priority", name: "Priority" }]} xKey="x" xName="Finding" legend={false} height={240}>
      <div className="flex h-full flex-col">
        <Legend series={groups.map((g) => ({ key: g, name: g, color: g.startsWith("Exploited") ? SERIES[4] : SERIES[0] }))} />
        <div className="min-h-0 flex-1">
          <ResponsiveContainer width="100%" height="100%">
            <ScatterChart margin={{ top: 8, right: 12, bottom: 14, left: 0 }} accessibilityLayer={false}>
              <CartesianGrid stroke={GRID} />
              <XAxis type="number" dataKey="cvss" name="CVSS" domain={[0, 10]} {...AXIS} label={{ value: "CVSS", position: "insideBottom", offset: -8, fill: "#94a3b8", fontSize: 11 }} />
              <YAxis type="number" dataKey="priority" name="Priority" domain={[0, 100]} {...AXIS} width={42} label={{ value: "Priority", angle: -90, position: "insideLeft", offset: 12, fill: "#94a3b8", fontSize: 11 }} />
              <Tooltip isAnimationActive={false} content={({ active, payload }) => active && payload?.length ? <div className="max-w-64 rounded-control border border-line-strong bg-elevated px-3 py-2 text-xs"><p>{payload[0].payload.name}</p><p className="mt-1 text-muted">CVSS {payload[0].payload.cvss}, priority {payload[0].payload.priority}</p></div> : null} />
              {groups.map((g) => <Scatter key={g} name={g} data={rows.filter((r) => r.group === g)} fill={g.startsWith("Exploited") ? SERIES[4] : SERIES[0]} stroke="#0d1424" strokeWidth={2} shape={g.startsWith("Exploited") ? "diamond" : "circle"} isAnimationActive={false} />)}
            </ScatterChart>
          </ResponsiveContainer>
        </div>
      </div>
    </ChartFrame>
  );
}

export function Sparkline({ values }: { values: number[] }) {
  const lo = Math.min(...values), hi = Math.max(...values), w = 88, h = 28;
  const at = values.map((v, i) => [3 + (i / (values.length - 1)) * (w - 6), h - 3 - ((v - lo) / (hi - lo || 1)) * (h - 6)] as const);
  const [x, y] = at[at.length - 1];
  return <svg aria-hidden viewBox={`0 0 ${w} ${h}`} className="h-7 w-22 shrink-0"><polyline points={at.map((p) => p.join(",")).join(" ")} fill="none" stroke="#64748b" strokeWidth="1.5" strokeLinejoin="round" /><circle cx={x} cy={y} r="2.5" fill="#38bdf8" /></svg>;
}
