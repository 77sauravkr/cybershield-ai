import clsx from "clsx";
import { ArrowDownRight, ArrowUpRight, Minus } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { num } from "@/components/format";
import { Sparkline } from "@/components/charts";

/** `delta` is good or bad depending on what is measured: more risk is bad, more coverage is good. */
export function KpiStatCard({ label, value, unit, delta, deltaLabel, upIsGood = false, trend, to, note }: {
  label: string; value: number | null | undefined; unit?: string; delta?: number | null; deltaLabel?: string; upIsGood?: boolean; trend?: number[]; to?: string; note?: ReactNode;
}) {
  const Icon = !delta ? Minus : delta > 0 ? ArrowUpRight : ArrowDownRight;
  const good = !delta ? null : delta > 0 === upIsGood;
  const body = (
    <>
      <p className="text-xs text-muted">{label}</p>
      <div className="mt-1.5 flex items-end justify-between gap-3">
        <p className="text-[26px] leading-none font-semibold">{num(value)}{unit && <span className="ml-1 text-sm font-normal text-muted">{unit}</span>}</p>
        {trend && trend.length > 1 && <Sparkline values={trend} />}
      </div>
      <p className="mt-2 min-h-4 text-xs text-muted">
        {delta != null && <span className={clsx("mr-1 inline-flex items-center gap-0.5 font-medium", good === null ? "text-muted" : good ? "text-safe" : "text-high")}><Icon aria-hidden className="size-3.5" />{delta > 0 ? "+" : ""}{num(delta)}</span>}
        {delta != null ? deltaLabel : note}
      </p>
    </>
  );
  return to ? <Link to={to} className="card block p-4 hover:border-line-strong">{body}</Link> : <div className="card p-4">{body}</div>;
}
