import { FlaskConical } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { TimeSeriesChart } from "@/components/charts";
import { ago, dateTime, day, money, num, words } from "@/components/format";
import { Button, Dialog, Select, Tabs, Textarea } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { KpiStatCard } from "@/components/ui/KpiStatCard";
import { Card, EmptyState, Facts, Loaded, PageHeader, RiskBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { ScoreReasons } from "@/features/alerts/AlertDrawer";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useFilters, useList } from "@/hooks/useApi";
import { post, query } from "@/services/api";
import { usePermission } from "@/stores/session";
import type { FraudCase } from "@/types";
import { MuleRings } from "./MuleRings";
import { BlockedBeneficiaries, PaymentChecks } from "./PaymentChecks";

interface Summary { distribution: { from: number; to: number; count: number }[]; volume: { day: string; total: number; flagged: number }[]; waiting_review: number; waiting_critical: number; reviewed_precision: number | null }
const level = (score: number) => (score >= 85 ? "critical" : score >= 65 ? "high" : score >= 40 ? "medium" : "low");
const SCENARIOS = [["account_takeover", "Account takeover"], ["structuring", "Transfers just under a limit"], ["mule_fan_in", "Mule account collecting money"], ["velocity_burst", "Burst of transfers"], ["dormant_reactivation", "Dormant account wakes up"], ["normal", "Normal activity"]].map(([value, label]) => ({ value, label }));
const DECISIONS = [["false_positive", "False positive"], ["legitimate_exception", "Unusual but legitimate"], ["confirmed_fraud_by_analyst", "Fraud, confirmed by me"]].map(([value, label]) => ({ value, label }));

export default function FraudSensePage() {
  const f = useFilters(["state", "account", "min_score", "case", "tab"] as const);
  const tab = (f.values.tab || "review") as "review" | "payments" | "rings" | "blocked";
  const review = usePermission("fraudsense:review");
  const byAccount = !!(f.values.account || f.values.min_score);
  const summary = useApi<Summary>("/fraudsense/summary", { refetchInterval: 60_000 });
  const list = useList<FraudCase>(byAccount ? `/fraudsense/scores${query({ account_pseudonym: f.values.account, min_score: f.values.min_score, limit: 50 })}` : `/fraudsense/cases${query({ state: f.values.state || "open", limit: 50 })}`, { refetchInterval: 20_000 });
  const [simulating, setSimulating] = useState(false);
  const columns: Column<FraudCase>[] = [
    { id: "a", header: "Account", accessorKey: "account_pseudonym", meta: { mono: true } }, { id: "s", header: "Risk", accessorKey: "anomaly_risk_score", cell: ({ row }) => <RiskBadge level={level(row.original.anomaly_risk_score)} score={row.original.anomaly_risk_score} /> },
    { id: "m", header: "Amount", accessorKey: "amount", cell: ({ row }) => money(row.original.amount, row.original.currency), meta: { className: "tnum whitespace-nowrap" } }, { id: "w", header: "Strongest reason", cell: ({ row }) => row.original.explanation.top_features?.[0]?.label ?? "—", meta: { className: "min-w-56" } },
    { id: "c", header: "Channel", accessorKey: "channel", cell: ({ row }) => words(row.original.channel) }, { id: "t", header: "Time", accessorKey: "occurred_at", cell: ({ row }) => <span className="whitespace-nowrap text-muted">{ago(row.original.occurred_at)}</span> },
    { id: "d", header: "Review", cell: ({ row }) => <span className="flex flex-wrap gap-1">{row.original.analyst_disposition ? words(row.original.analyst_disposition) : "Waiting"}{row.original.is_synthetic && <SyntheticBadge />}</span> },
  ];
  return (
    <>
      <PageHeader title="FraudSense AI" actions={review && <Button onClick={() => setSimulating(true)}><FlaskConical aria-hidden className="size-4" />Simulate transactions</Button>}><span className="inline-block rounded border border-medium/50 bg-medium/14 px-2 py-1 text-medium">Requires human review. Not confirmed fraud.</span></PageHeader>
      <div className="mb-4"><Tabs label="FraudSense views" value={tab} onChange={(t) => f.set("tab", t === "review" ? "" : t)} tabs={[{ id: "review", label: "Review queue" }, { id: "payments", label: "Payment checks" }, { id: "rings", label: "Mule rings" }, { id: "blocked", label: "Blocked beneficiaries" }]} /></div>
      {tab === "payments" ? <PaymentChecks /> : tab === "rings" ? <MuleRings /> : tab === "blocked" ? <BlockedBeneficiaries /> : <div role="tabpanel" aria-label="Review queue">
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-3"><KpiStatCard label="Waiting for review" value={summary.data?.waiting_review} note={summary.data ? `${summary.data.waiting_critical} critical` : ""} /><KpiStatCard label="Flags that reviewers agreed with" value={summary.data?.reviewed_precision == null ? null : Math.round(summary.data.reviewed_precision * 100)} unit={summary.data?.reviewed_precision == null ? undefined : "%"} note={summary.data?.reviewed_precision == null ? "Needs reviewed cases" : ""} /><KpiStatCard label="Transactions, 30 days" value={summary.data?.volume.reduce((n, v) => n + v.total, 0)} /></div>
      <div className="mb-4 grid gap-4 lg:grid-cols-2">
        <Card title="How scores are spread"><Loaded query={summary}>{(s) => <TimeSeriesChart kind="bar" xName="Score" label="Transactions by risk score" rows={s.distribution.map((b) => ({ x: `${b.from}–${b.to}`, count: b.count }))} series={[{ key: "count", name: "Transactions" }]} />}</Loaded></Card>
        <Card title="Transactions a day"><Loaded query={summary}>{(s) => <TimeSeriesChart kind="bar" xName="Day" label="Transactions by day" rows={s.volume.map((v) => ({ x: day(v.day), normal: v.total - v.flagged, flagged: v.flagged }))} series={[{ key: "normal", name: "Not flagged" }, { key: "flagged", name: "Flagged", color: "#e66767" }]} />}</Loaded></Card>
      </div>
      <Card title={byAccount ? "Scored transactions" : "Review queue"} flush>
        <div className="px-4 pt-4"><FilterToolbar search={{ name: "account", label: "Account" }} values={{ state: f.values.state, account: f.values.account, min_score: f.values.min_score }} onChange={(n, v) => f.set(n as "state", v)} onClear={() => { (["state", "account", "min_score"] as const).forEach((n) => f.set(n, "")); }} facets={[...(byAccount ? [] : [{ name: "state", label: "Review", all: "Waiting for review", options: [{ value: "reviewed", label: "Reviewed" }, { value: "all", label: "All cases" }] }]), { name: "min_score", label: "Score", options: ["40", "65", "85"].map((v) => ({ value: v, label: `${v} and above` })) }]} /></div>
        <TelemetryTable label="Transactions to review" columns={columns} rows={list.rows} rowId={(c) => c.case_id} rowLabel={(c) => `${c.account_pseudonym}, ${money(c.amount, c.currency)}`} onRow={(c) => f.set("case", c.case_id)} query={list} empty={<EmptyState title={byAccount ? "No transactions match" : "The queue is empty"}>{byAccount ? "Change or clear the filters." : "Flagged transactions show up here."}</EmptyState>} />
      </Card>
      </div>}
      {f.values.case && <CaseDrawer id={f.values.case} onClose={() => f.set("case", "")} />}
      {simulating && <Simulator onClose={() => setSimulating(false)} />}
    </>
  );
}

function CaseDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useApi<FraudCase>(`/fraudsense/cases/${id}`);
  const review = usePermission("fraudsense:review");
  const [decision, setDecision] = useState("false_positive");
  const [why, setWhy] = useState("");
  const act = useAct(() => post(`/fraudsense/cases/${id}/feedback`, { disposition: decision, rationale: why }), { quiet: true, refresh: ["/fraudsense", "/intelligence"], done: "Review saved. It also feeds the next model training.", onSuccess: onClose });
  return (
    <Dialog side title="Transaction review" onClose={onClose}><Loaded query={q}>{(c) => (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center gap-2"><RiskBadge level={level(c.anomaly_risk_score)} score={c.anomaly_risk_score} />{c.is_synthetic && <SyntheticBadge />}<span className="text-xs text-medium">{c.confirmed_fraud ? "Confirmed as fraud by a reviewer" : "Requires human review. Not confirmed fraud."}</span></div>
        <Facts items={[["Amount", money(c.amount, c.currency)], ["Account", <code key="a" className="mono">{c.account_pseudonym}</code>], ["Beneficiary", c.beneficiary_pseudonym ? <code key="b" className="mono">{c.beneficiary_pseudonym}</code> : null], ["Beneficiary age", c.beneficiary_age_hours == null ? null : c.beneficiary_age_hours < 48 ? `${num(c.beneficiary_age_hours)} hours` : `${num(c.beneficiary_age_hours / 24)} days`], ["Channel", words(c.channel)], ["Country", c.geo_country], ["Time", dateTime(c.occurred_at, true)], ["Decision", c.analyst_disposition ? words(c.analyst_disposition) : "Waiting"]]} />
        <ScoreReasons e={c.explanation} />
        <div><h3 className="mb-2 font-semibold">Sign-in alerts for this account</h3>{c.linked_auth_alerts?.length ? <ul className="space-y-2">{c.linked_auth_alerts.map((a) => <li key={a.id}><Link className="flex items-center justify-between gap-2 rounded-control border border-line p-2.5 hover:bg-elevated" to={`/bankshield?alert=${a.id}`}><span className="min-w-0 break-words">{a.title}</span><RiskBadge level={a.severity} score={a.risk_score} /></Link></li>)}</ul> : <p className="text-muted">None near the time of this transaction.</p>}</div>
        {!!c.baseline?.length && <div><h3 className="mb-2 font-semibold">Earlier amounts</h3><TimeSeriesChart height={150} xName="Date" label="Earlier transaction amounts of this account" rows={[...c.baseline.map((b) => ({ x: day(b.occurred_at), amount: b.amount })), { x: "This one", amount: c.amount }]} series={[{ key: "amount", name: `Amount (${c.currency})` }]} /></div>}
        {review && <form className="space-y-3 border-t border-line pt-5" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Select label="Your decision" value={decision} onChange={(e) => setDecision(e.target.value)} options={DECISIONS} /><Textarea label="Why" required minLength={10} value={why} onChange={(e) => setWhy(e.target.value)} hint="What you checked. 10 characters or more." /><FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Save decision</Button></form>}
      </div>
    )}</Loaded></Dialog>
  );
}

function Simulator({ onClose }: { onClose: () => void }) {
  const [scenario, setScenario] = useState("account_takeover");
  const act = useAct(() => post<{ accepted_count: number; account_pseudonym: string }>("/fraudsense/simulate", { scenario }), { quiet: true, refresh: ["/fraudsense"], done: (r) => `${r.accepted_count} synthetic transactions sent for ${r.account_pseudonym}. Scores appear in a few seconds.`, onSuccess: onClose });
  return <Dialog title="Simulate transactions" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><p className="text-muted">Sends made-up transactions through the real scoring path. They are marked as synthetic.</p><Select label="Pattern" value={scenario} onChange={(e) => setScenario(e.target.value)} options={SCENARIOS} /><FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Send transactions</Button></form></Dialog>;
}
