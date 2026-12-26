import clsx from "clsx";
import { AlertCircle, AlertTriangle, CheckCircle2, CircleDashed, Flame, FlaskConical, Inbox, Info, RotateCw, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import type { ApiError } from "@/services/api";
import { words } from "@/components/format";
import { Button } from "./controls";

type Level = "critical" | "high" | "medium" | "low" | "safe" | "neutral";
const LOOK: Record<Level, { icon: LucideIcon; tone: string }> = {
  critical: { icon: Flame, tone: "border-critical/50 bg-critical/14 text-[#fb7185]" },
  high: { icon: AlertTriangle, tone: "border-high/50 bg-high/14 text-high" },
  medium: { icon: AlertCircle, tone: "border-medium/50 bg-medium/14 text-medium" },
  low: { icon: Info, tone: "border-low/50 bg-low/14 text-low" },
  safe: { icon: CheckCircle2, tone: "border-safe/50 bg-safe/14 text-safe" },
  neutral: { icon: CircleDashed, tone: "border-line-strong/60 bg-elevated text-muted" },
};
const PRIORITY: Record<string, Level> = { P1: "critical", P2: "high", P3: "medium", P4: "low", info: "neutral" };

/** Colour, icon and words together, so the level never depends on colour alone. */
export function RiskBadge({ level, score, label }: { level: string; score?: number | null; label?: string }) {
  const key = (level in LOOK ? level : PRIORITY[level] ?? "neutral") as Level;
  const { icon: Icon, tone } = LOOK[key];
  return (
    <span className={clsx("inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-xs font-medium whitespace-nowrap", tone)}>
      <Icon aria-hidden className="size-3" />
      {label ?? words(level)}{score != null && <span className="tnum">· {Math.round(score)}</span>}
    </span>
  );
}

const STATUS: Record<string, Level> = {
  open: "high", triaging: "medium", investigating: "medium", contained: "safe", resolved: "safe", closed: "neutral", completed: "safe", failed: "critical", timed_out: "critical", queued: "neutral", running: "low",
  active: "safe", verified: "safe", pending: "medium", suspended: "critical", disabled: "neutral", error: "critical", unhealthy: "critical", healthy: "safe", ok: "safe", degraded: "high", acknowledged: "low", suppressed: "neutral",
  escalated: "high", todo: "neutral", in_progress: "low", blocked: "high", done: "safe", cancelled: "neutral", production: "safe", shadow: "low", staged: "neutral", retired: "neutral", canary: "medium",
  executed: "safe", rejected: "neutral", expired: "neutral", pending_approval: "medium", password_reset_confirmed: "safe", notified_user: "low", false_positive: "neutral", accepted_risk: "neutral", stable: "safe", sandbox: "low",
};
export const StatusBadge = ({ status, label }: { status: string; label?: string }) => <RiskBadge level={STATUS[status] ?? "neutral"} label={label ?? words(status)} />;

export const SyntheticBadge = () => <span title="Demo data, not a real event" className="inline-flex items-center gap-1 rounded border border-dashed border-line-strong px-1.5 py-0.5 text-xs text-muted"><FlaskConical aria-hidden className="size-3" />Synthetic</span>;
export const Chip = ({ children, mono }: { children: ReactNode; mono?: boolean }) => <span className={clsx("inline-block max-w-full rounded border border-line bg-elevated px-1.5 py-0.5 text-xs break-words text-muted", mono && "font-mono")}>{children}</span>;

export function EmptyState({ title, children, action, icon: Icon = Inbox }: { title: string; children?: ReactNode; action?: ReactNode; icon?: LucideIcon }) {
  return (
    <div className="flex flex-col items-center px-6 py-10 text-center">
      <Icon aria-hidden className="mb-3 size-7 text-muted" />
      <p className="font-medium">{title}</p>
      {children && <div className="mt-1 max-w-md text-sm text-muted">{children}</div>}
      {action && <div className="mt-4 flex flex-wrap justify-center gap-2">{action}</div>}
    </div>
  );
}
export function SkeletonBlock({ rows = 4, className }: { rows?: number; className?: string }) {
  return (
    <div role="status" aria-label="Loading" className={clsx("space-y-2.5 p-4", className)}>
      {Array.from({ length: rows }, (_, i) => <div key={i} className="skeleton h-5 rounded" style={{ width: `${96 - (i % 3) * 14}%` }} />)}
    </div>
  );
}
export function ErrorRetryCard({ error, retry }: { error: ApiError | Error; retry?: () => void }) {
  return (
    <div role="alert" className="flex flex-col items-center px-6 py-8 text-center">
      <AlertTriangle aria-hidden className="mb-2 size-6 text-high" />
      <p className="text-sm">{error.message}</p>
      {retry && <Button onClick={retry} className="mt-3"><RotateCw aria-hidden className="size-4" />Try again</Button>}
    </div>
  );
}

/** Shows the loading, error or empty state of one query, and its content otherwise. One failed part never takes down the page. */
export function Loaded<T>({ query, children, rows, empty }: { query: { data?: T; error: ApiError | Error | null; isPending: boolean; refetch: () => unknown }; children: (data: T) => ReactNode; rows?: number; empty?: ReactNode }) {
  if (query.data !== undefined) return <>{empty && Array.isArray(query.data) && !query.data.length ? empty : children(query.data)}</>;
  if (query.error) return <ErrorRetryCard error={query.error} retry={() => void query.refetch()} />;
  return <SkeletonBlock rows={rows} />;
}

export function Card({ title, action, children, className, flush, id }: { title?: ReactNode; action?: ReactNode; children: ReactNode; className?: string; flush?: boolean; id?: string }) {
  return (
    <section id={id} className={clsx("card min-w-0", className)}>
      {title && <header className="flex min-h-12 flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-2"><h2 className="text-sm font-semibold">{title}</h2>{action}</header>}
      <div className={flush ? "" : "p-4"}>{children}</div>
    </section>
  );
}
export function PageHeader({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0"><h1>{title}</h1>{children && <div className="mt-1 max-w-3xl text-sm text-muted">{children}</div>}</div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}
export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-4 gap-y-2 text-sm">
      {items.filter(([, v]) => v !== undefined).map(([k, v]) => <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="min-w-0 break-words">{v === null || v === "" ? "—" : v}</dd></div>)}
    </dl>
  );
}
export function Meter({ value, label }: { value: number; label: string }) {
  const color = value >= 85 ? "bg-critical" : value >= 65 ? "bg-high" : value >= 40 ? "bg-medium" : "bg-low";
  return <div role="meter" aria-label={label} aria-valuenow={Math.round(value)} aria-valuemin={0} aria-valuemax={100} className="h-1.5 w-full rounded-full bg-line"><div className={clsx("h-full rounded-full", color)} style={{ width: `${Math.min(100, value)}%` }} /></div>;
}
export function Progress({ value, label }: { value: number; label: string }) {
  return <div role="progressbar" aria-label={label} aria-valuenow={value} aria-valuemin={0} aria-valuemax={100} className="h-1.5 w-full overflow-hidden rounded-full bg-line"><div className="h-full rounded-full bg-accent transition-[width]" style={{ width: `${value}%` }} /></div>;
}
