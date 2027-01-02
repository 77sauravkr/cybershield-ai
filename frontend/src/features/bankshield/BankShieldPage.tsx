import { useState } from "react";
import { Link } from "react-router";
import { TimeSeriesChart } from "@/components/charts";
import { ago, dateTime, num, words } from "@/components/format";
import { CopyField, LinkButton, Tabs } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { JsonEvidenceDrawer } from "@/components/ui/JsonEvidenceDrawer";
import { Card, EmptyState, Loaded, PageHeader, RiskBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { AlertDrawer } from "@/features/alerts/AlertDrawer";
import { AlertTable } from "@/features/alerts/AlertTable";
import { useApi, useFilters, useList } from "@/hooks/useApi";
import { query } from "@/services/api";
import type { Alert, RuleHit, SecurityEvent } from "@/types";
import { Approvals } from "./Approvals";

interface Summary {
  velocity: { time: string; success: number; failed: number }[]; impossible_travel: Alert[];
  flagged_ips: { ip: string; country: string | null; asn: number | null; failed: number; accounts: number; reputation: number | null }[];
  risky_devices: { device: string; first_seen: string; accounts: number; events: number; risk: number }[];
}
interface Actor { entity_ref: string; score: number; risk_level: string; contributing_factors: RuleHit[]; calculated_at: string }
const BS_RULES = [
  ["BS_IMPOSSIBLE_TRAVEL", "Impossible travel"], ["BS_BRUTE_FORCE_ACCOUNT", "Brute force"], ["BS_CREDENTIAL_STUFFING_IP", "Credential stuffing"], ["BS_SUCCESS_AFTER_BURST", "Success after failures"],
  ["BS_UNSEEN_DEVICE_HIGH_RISK", "New device"], ["BS_DEVICE_FANOUT", "One device, many accounts"], ["BS_MALICIOUS_IP", "Known bad address"], ["BS_SESSION_HIJACK_INDICATOR", "Session hijack signs"],
  ["BS_MFA_DISABLED", "Two-step turned off"], ["BS_NO_MFA_PRIVILEGED_ASSET", "No two-step on a critical system"], ["BS_RISKY_PROFILE_CHANGE", "Risky profile change"],
  ["BS_REMOTE_ACCESS", "Remote access active"], ["BS_PASTED_WHILE_STEERED", "Pasted while steered"], ["BS_SCREEN_OVERLAY", "App over the screen"], ["BS_AUTOMATED_CLIENT", "Driven by a program"], ["BS_EDGE_BOT_FLOOD", "Bot flood at the firewall"], ["BS_MC_SAME_PERSON", "Same person made and approved"], ["BS_MC_SAME_DEVICE", "Made and approved on one device"], ["BS_MC_OTP_BYPASSED", "One-time code skipped"], ["BS_MC_NO_OTP", "One-time code missing"], ["BS_MC_DORMANT_PAYOUT", "Silent account pays out"], ["BS_MC_CHANGE_BEFORE_PAYOUT", "Limit changed before payout"],
].map(([value, label]) => ({ value, label }));

export default function BankShieldPage() {
  const f = useFilters(["window", "actor", "source_ip", "result", "tab"] as const);
  const window = ["24h", "7d", "30d"].includes(f.values.window) ? f.values.window : "7d";
  const tab = (f.values.tab || (f.values.actor ? "logins" : "alerts")) as "alerts" | "approvals" | "logins";
  const summary = useApi<Summary>(`/bankshield/summary?window=${window}`, { refetchInterval: 60_000, placeholderData: (o) => o });
  const actors = useApi<Actor[]>("/bankshield/risk-scores?limit=8");
  const [travel, setTravel] = useState<Alert | null>(null);
  const time = (iso: string) => (window === "30d" ? dateTime(iso).split(",")[0] : dateTime(iso));
  return (
    <>
      <PageHeader title="BankShield" actions={<select aria-label="Time range" value={window} onChange={(e) => f.set("window", e.target.value)} className="field w-auto"><option value="24h">24 hours</option><option value="7d">7 days</option><option value="30d">30 days</option></select>}>Sign-in attacks, unusual travel and risky devices.</PageHeader>
      <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
        <Card title="Sign-ins, successful and failed"><Loaded query={summary}>{(s) => s.velocity.length ? <TimeSeriesChart label="Sign-ins over time" rows={s.velocity.map((v) => ({ x: time(v.time), success: v.success, failed: v.failed }))} series={[{ key: "success", name: "Successful" }, { key: "failed", name: "Failed", color: "#e66767" }]} /> : <IngestHelp />}</Loaded></Card>
        <Card title="Impossible travel" flush><Loaded query={summary}>{(s) => s.impossible_travel.length ? <ul>{s.impossible_travel.map((a) => <li key={a.id} className="border-b border-line last:border-0"><button type="button" onClick={() => setTravel(a)} className="block w-full px-4 py-3 text-left hover:bg-elevated"><span className="flex items-start justify-between gap-2"><code className="mono">{a.entity_ref}</code><RiskBadge level={a.severity} score={a.risk_score} /></span><span className="mt-1 block text-muted">{a.description}</span></button></li>)}</ul> : <EmptyState title="None in this period" />}</Loaded></Card>
        <Card title="Flagged addresses" flush><Loaded query={summary}>{(s) => <TelemetryTable label="Flagged addresses" rows={s.flagged_ips} rowId={(r) => r.ip} height={280} empty={<EmptyState title="No flagged addresses" />} columns={[
          { id: "ip", header: "Address", accessorKey: "ip", cell: ({ row }) => <Link className="text-accent" to={`/intelligence?ioc_type=ip&ioc=${encodeURIComponent(row.original.ip)}`}>{row.original.ip}</Link>, meta: { mono: true } }, { id: "c", header: "Country", accessorKey: "country" }, { id: "asn", header: "ASN", accessorKey: "asn", meta: { mono: true } },
          { id: "f", header: "Failed", accessorKey: "failed", meta: { className: "tnum" } }, { id: "a", header: "Accounts", accessorKey: "accounts", meta: { className: "tnum" } }, { id: "r", header: "Reputation", accessorKey: "reputation", cell: ({ row }) => row.original.reputation == null ? "—" : <RiskBadge level={row.original.reputation >= 75 ? "critical" : row.original.reputation >= 40 ? "medium" : "low"} label={`${num(row.original.reputation)} / 100`} /> },
        ]} />}</Loaded></Card>
        <Card title="Accounts at risk" flush><Loaded query={actors} empty={<EmptyState title="No scored accounts yet" />}>{(list) => <ol>{list.map((a) => <li key={a.entity_ref} className="border-b border-line last:border-0"><button type="button" onClick={() => { f.set("actor", a.entity_ref); }} className="block w-full px-4 py-2.5 text-left hover:bg-elevated"><span className="flex justify-between gap-2"><code className="mono">{a.entity_ref}</code><RiskBadge level={a.risk_level} score={a.score} /></span><span className="mt-0.5 block text-xs text-muted">{a.contributing_factors[0]?.reason}</span></button></li>)}</ol>}</Loaded></Card>
        <Card title="Devices first seen in this period" flush className="xl:col-span-2"><Loaded query={summary}>{(s) => <TelemetryTable label="New devices" rows={s.risky_devices} rowId={(r) => r.device} height={260} empty={<EmptyState title="No new devices" />} columns={[
          { id: "d", header: "Device fingerprint", accessorKey: "device", cell: ({ row }) => `${row.original.device.slice(0, 16)}…`, meta: { mono: true } }, { id: "s", header: "First seen", accessorKey: "first_seen", cell: ({ row }) => ago(row.original.first_seen) }, { id: "n", header: "Accounts", accessorKey: "accounts", meta: { className: "tnum" } }, { id: "e", header: "Events", accessorKey: "events", meta: { className: "tnum" } }, { id: "r", header: "Highest risk", accessorKey: "risk", meta: { className: "tnum" } },
        ]} />}</Loaded></Card>
      </div>
      <div className="card mt-4">
        <Tabs label="BankShield lists" value={tab} onChange={(t) => f.set("tab", t)} tabs={[{ id: "alerts", label: "Alert queue" }, { id: "approvals", label: "Corporate approvals" }, { id: "logins", label: "Sign-in log" }]} />
        <div role="tabpanel" aria-label={{ alerts: "Alert queue", approvals: "Corporate approvals", logins: "Sign-in log" }[tab]}>{tab === "alerts" ? <AlertTable path="/bankshield/alerts" facets={[{ name: "rule_code", label: "Rule", options: BS_RULES }]} empty={<IngestHelp />} /> : tab === "approvals" ? <Approvals /> : <Logins />}</div>
      </div>
      {travel && <AlertDrawer alert={travel} onClose={() => setTravel(null)} />}
    </>
  );
}

function Logins() {
  const f = useFilters(["actor", "source_ip", "result"] as const);
  const list = useList<SecurityEvent>(`/bankshield/logins${query({ actor_ref: f.values.actor, source_ip: f.values.source_ip, status: f.values.result, limit: 50 })}`);
  const [open, setOpen] = useState<SecurityEvent | null>(null);
  const columns: Column<SecurityEvent>[] = [
    { id: "at", header: "Time", accessorKey: "occurred_at", cell: ({ row }) => dateTime(row.original.occurred_at, true), meta: { mono: true, className: "whitespace-nowrap" } }, { id: "t", header: "Result", accessorKey: "event_type", cell: ({ row }) => <span className="flex flex-wrap gap-1.5">{words(row.original.event_type)}{row.original.is_synthetic && <SyntheticBadge />}</span> },
    { id: "a", header: "Account", accessorKey: "actor_ref", meta: { mono: true } }, { id: "ip", header: "Source", accessorKey: "source_ip", cell: ({ row }) => [row.original.source_ip, row.original.geo_country].filter(Boolean).join(" · "), meta: { mono: true } },
    { id: "r", header: "Risk", accessorKey: "risk_score", cell: ({ row }) => <RiskBadge level={row.original.severity} score={row.original.risk_score} /> },
  ];
  return (
    <>
      <div className="px-4 pt-4"><FilterToolbar search={{ name: "actor", label: "Account" }} facets={[{ name: "result", label: "Result", options: [{ value: "success", label: "Successful" }, { value: "failed", label: "Failed" }] }]} values={f.values} onChange={(n, v) => f.set(n as "actor", v)} onClear={f.clear} /></div>
      <TelemetryTable label="Sign-in log" columns={columns} rows={list.rows} rowId={(e) => e.id} rowLabel={(e) => `${words(e.event_type)} for ${e.actor_ref}`} onRow={setOpen} query={list} empty={<EmptyState title="No sign-ins found">{f.active ? "Change or clear the filters." : "Send events to see them here."}</EmptyState>} />
      {open && <JsonEvidenceDrawer title={`${words(open.event_type)}: ${open.actor_ref}`} value={open} onClose={() => setOpen(null)} />}
    </>
  );
}

function IngestHelp() {
  const sample = `curl -X POST ${location.origin}/api/v1/bankshield/events -H "X-API-Key: $KEY" -H "Content-Type: application/json" -d '{"events":[{"external_event_id":"login-1","event_type":"login_failed","actor_ref":"usr_1","source_ip":"203.0.113.7","occurred_at":"${new Date().toISOString()}"}]}'`;
  return <EmptyState title="No sign-in events yet" action={<LinkButton to="/settings?tab=keys">Create an ingestion key</LinkButton>}><p className="mb-3">Send your sign-in events with an ingestion key. Up to 500 fit in one request.</p><div className="text-left"><CopyField label="Example" value={sample} /></div></EmptyState>;
}
