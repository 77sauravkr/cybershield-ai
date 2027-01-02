import { useState } from "react";
import { Link } from "react-router";
import { TimeSeriesChart } from "@/components/charts";
import { dateTime, day, money, num, words } from "@/components/format";
import { Button, ConfirmButton, Dialog, Input, Select, Textarea } from "@/components/ui/controls";
import { Card, EmptyState, Facts, Loaded, PageHeader, RiskBadge } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import type { Key } from "@/features/settings/IngestionKeys";
import { useAct, useApi, useFilters } from "@/hooks/useApi";
import { patch, post } from "@/services/api";
import { useOrgId, usePermission, useSession } from "@/stores/session";

interface Vendor {
  id: string; name: string; slug: string; risk_tier: string; risk_score: number; risk_factors: string[]; linked_key_id: string | null; hourly_payout_cap: number | null; hourly_api_cap: number | null;
  active_from_hour: number | null; active_to_hour: number | null; sla_attested_at: string | null; vapt_valid_until: string | null; status: string; limited: boolean; limited_until: string | null; limit_reason: string | null; suspended_at: string | null;
}
interface Detail extends Vendor {
  usage: { hour: string; calls: number; payout: number; payouts: number }[];
  pending_switch: { action_id: string; incident_id: string; requested_by: string; expires_at: string; justification: string } | null;
}
const level = (n: number) => (n >= 75 ? "critical" : n >= 55 ? "high" : n >= 30 ? "medium" : "low");
const TIERS = ["critical", "high", "medium", "low"].map((v) => ({ value: v, label: words(v) }));
const clock = (h: number) => `${String(h).padStart(2, "0")}:00`;

function State({ v }: { v: Vendor }) {
  if (v.status === "suspended") return <RiskBadge level="critical" label="Cut off" />;
  return v.limited ? <RiskBadge level="high" label="Payments paused" /> : <RiskBadge level="safe" label="Working" />;
}

export default function VendorsPage() {
  const q = useApi<Vendor[]>("/vendors", { refetchInterval: 30_000 });
  const write = usePermission("vendors:write");
  const f = useFilters(["vendor"] as const);
  const [adding, setAdding] = useState(false);
  return (
    <>
      <PageHeader title="Vendors" actions={write && <Button tone="primary" onClick={() => setAdding(true)}>Add a vendor</Button>}>Companies that reach your systems or pay out for you. Each gets its own limits and can be cut off by two people.</PageHeader>
      <Loaded query={q} empty={<Card><EmptyState title="No vendors yet">Add the partners that hold one of your keys.</EmptyState></Card>}>{(rows) => (
        <ul className="grid gap-4 lg:grid-cols-2">{rows.map((v) => (
          <li key={v.id} className="card p-4">
            <div className="mb-3 flex flex-wrap items-start justify-between gap-2"><h2 className="min-w-0 text-base font-semibold break-words">{v.name}</h2><span className="flex flex-wrap gap-1.5"><State v={v} /><RiskBadge level={level(v.risk_score)} score={v.risk_score} label="Risk" /></span></div>
            {v.limited && <p className="mb-3 text-medium">{v.limit_reason}. Until {dateTime(v.limited_until)}.</p>}
            <Facts items={[["Hourly payout limit", v.hourly_payout_cap == null ? "None" : money(v.hourly_payout_cap, "INR")], ["Hourly call limit", v.hourly_api_cap == null ? "None" : num(v.hourly_api_cap)], ["Working hours", v.active_from_hour == null ? "Around the clock" : `${clock(v.active_from_hour)} to ${clock(v.active_to_hour!)}`], ["Security test valid until", v.vapt_valid_until ? day(v.vapt_valid_until, true) : "Not on record"]]} />
            <div className="mt-3"><Button aria-label={`Open ${v.name}`} onClick={() => f.set("vendor", v.id)}>Open</Button></div>
          </li>
        ))}</ul>
      )}</Loaded>
      {adding && <VendorForm onClose={() => setAdding(false)} />}
      {f.values.vendor && <VendorDrawer id={f.values.vendor} onClose={() => f.set("vendor", "")} />}
    </>
  );
}

function VendorDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useApi<Detail>(`/vendors/${id}`, { refetchInterval: 15_000 });
  const write = usePermission("vendors:write"), ask = usePermission("soar:request"), approve = usePermission("soar:approve");
  const me = useSession((s) => s.me?.id);
  const [view, setView] = useState<"" | "edit" | "switch" | "back">("");
  const refresh = ["/vendors", "/soar", "/incidents"];
  const decide = useAct((decision: string) => post(`/soar/actions/${q.data!.pending_switch!.action_id}/decision`, { decision }), { refresh, done: (r) => (r as { status: string }).status === "rejected" ? "Rejected. Payments go through again." : "The vendor is cut off. Its key no longer works." });
  const lift = useAct(() => post(`/vendors/${id}/lift-limit`), { refresh, done: "Payments go through again." });
  return (
    <Dialog side title={q.data?.name ?? "Vendor"} onClose={onClose}><Loaded query={q}>{(v) => (
      <div className="space-y-6">
        <div className="flex flex-wrap gap-2"><State v={v} /><RiskBadge level={level(v.risk_score)} score={v.risk_score} label="Risk" /></div>
        {v.limited && <div role="status" className="rounded-control border border-medium/50 bg-medium/14 px-3 py-2">New payments are on hold until {dateTime(v.limited_until)}: {v.limit_reason}.{write && !v.pending_switch && <div className="mt-2"><ConfirmButton title="Let payments through again?" label="End the pause" confirm="End the pause" onConfirm={() => lift.mutate(undefined)}>Check first why it started.</ConfirmButton></div>}</div>}
        {v.pending_switch && (
          <section className="space-y-3 rounded-control border border-critical/50 p-3"><h3 className="font-semibold">Cut-off requested</h3><p className="break-words">{v.pending_switch.justification}</p>
            <p className="text-muted">A second person must decide before {dateTime(v.pending_switch.expires_at)}. <Link className="text-accent underline underline-offset-4" to={`/incidents/${v.pending_switch.incident_id}`}>Open the case</Link></p>
            {v.pending_switch.requested_by === me ? <p>You asked for this, so somebody else has to decide.</p> : approve && <div className="flex flex-wrap gap-2"><ConfirmButton title={`Cut off ${v.name}?`} label="Approve" confirm="Cut off" onConfirm={() => decide.mutate("approve")}>Its key stops working at once, and your gateway is told.</ConfirmButton><Button busy={decide.isPending} onClick={() => decide.mutate("reject")}>Reject</Button></div>}
          </section>
        )}
        <div><h3 className="mb-2 font-semibold">What the risk is made of</h3><ul className="list-disc space-y-1 pl-5">{v.risk_factors.map((r) => <li key={r}>{r}</li>)}</ul></div>
        <div><h3 className="mb-2 font-semibold">Paid out, last 24 hours</h3><TimeSeriesChart kind="bar" height={170} xName="Hour" label="Amount paid out through this vendor by hour" rows={v.usage.map((u) => ({ x: dateTime(u.hour).split(", ").pop()!, payout: u.payout }))} series={[{ key: "payout", name: "INR" }]} /><p className="mt-2 text-muted">{num(v.usage.reduce((n, u) => n + u.calls, 0))} calls and {num(v.usage.reduce((n, u) => n + u.payouts, 0))} payments in that time.</p></div>
        <div className="flex flex-wrap gap-2">
          {write && v.status === "active" && <Button onClick={() => setView("edit")}>Change limits</Button>}
          {ask && v.status === "active" && !v.pending_switch && <Button tone="danger" onClick={() => setView("switch")}>Cut off this vendor</Button>}
          {write && approve && v.status === "suspended" && <Button onClick={() => setView("back")}>Bring it back</Button>}
        </div>
        {view === "edit" && <VendorForm v={v} onClose={() => setView("")} />}
        {view === "switch" && <SwitchForm v={v} refresh={refresh} onClose={() => setView("")} />}
        {view === "back" && <BackForm v={v} refresh={refresh} onClose={() => setView("")} />}
      </div>
    )}</Loaded></Dialog>
  );
}

function SwitchForm({ v, refresh, onClose }: { v: Vendor; refresh: string[]; onClose: () => void }) {
  const [why, setWhy] = useState("");
  const act = useAct(() => post(`/vendors/${v.id}/circuit-breaker`, { justification: why }), { quiet: true, refresh, done: "Payments are paused. A second person must approve the cut-off.", onSuccess: onClose });
  return <Dialog title={`Cut off ${v.name}?`} onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><p>Its new payments go on hold at once, for up to 60 minutes. When a second person approves, its key is revoked and your gateway is told.</p><Textarea label="Why" required minLength={20} value={why} onChange={(e) => setWhy(e.target.value)} hint="20 characters or more. The second person reads this." /><FormError error={act.error} /><Button type="submit" tone="danger" busy={act.isPending}>Pause and ask for approval</Button></form></Dialog>;
}

function useKeyOptions(current: string | null) {
  const manage = usePermission("org:update");
  const org = useOrgId();
  const keys = useApi<Key[]>(manage ? `/organizations/${org}/ingestion-keys` : null);
  const rows = keys.data?.filter((k) => k.status === "active" || k.id === current).map((k) => ({ value: k.id, label: `${k.label} (${k.key_prefix}…)` })) ?? [];
  return manage ? rows : current ? [{ value: current, label: "The key it has now" }] : [];
}

function BackForm({ v, refresh, onClose }: { v: Vendor; refresh: string[]; onClose: () => void }) {
  const keys = useKeyOptions(null);
  const [f, setF] = useState({ key: "", reason: "" });
  const act = useAct(() => post(`/vendors/${v.id}/reinstate`, { linked_key_id: f.key, reason: f.reason }), { quiet: true, refresh, done: "The vendor is back with its new key.", onSuccess: onClose });
  return <Dialog title={`Bring ${v.name} back`} onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><p className="text-muted">The old key stays revoked. Make a new one under Org Settings first.</p><Select label="New key" required value={f.key} onChange={(e) => setF({ ...f, key: e.target.value })} options={[{ value: "", label: "Choose a key" }, ...keys]} error={act.error?.field("linked_key_id")} /><Input label="What changed" required minLength={10} value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} /><FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Bring back</Button></form></Dialog>;
}

const text = (n: number | string | null | undefined) => (n == null ? "" : String(n));
function VendorForm({ v, onClose }: { v?: Vendor; onClose: () => void }) {
  const keys = useKeyOptions(v?.linked_key_id ?? null);
  const [f, setF] = useState({ name: v?.name ?? "", tier: v?.risk_tier ?? "medium", key: v?.linked_key_id ?? "", payout: text(v?.hourly_payout_cap), api: text(v?.hourly_api_cap), from: text(v?.active_from_hour), to: text(v?.active_to_hour), sla: text(v?.sla_attested_at), vapt: text(v?.vapt_valid_until) });
  const n = (s: string) => (s === "" ? null : Number(s));
  const body = () => ({ name: f.name, risk_tier: f.tier, linked_key_id: f.key || null, hourly_payout_cap: n(f.payout), hourly_api_cap: n(f.api), active_from_hour: n(f.from), active_to_hour: n(f.to), sla_attested_at: f.sla || null, vapt_valid_until: f.vapt || null });
  const slug = () => f.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
  const act = useAct(() => (v ? patch(`/vendors/${v.id}`, body()) : post("/vendors", { ...body(), slug: slug() })), { quiet: true, refresh: ["/vendors"], done: v ? "Vendor updated." : "Vendor added.", onSuccess: onClose });
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  return (
    <Dialog title={v ? `Change ${v.name}` : "Add a vendor"} onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <Input label="Name" required minLength={2} value={f.name} onChange={set("name")} /><Select label="How much depends on it" value={f.tier} onChange={set("tier")} options={TIERS} />
      <Select label="The key it uses" value={f.key} onChange={set("key")} options={[{ value: "", label: "None" }, ...keys]} hint="Its calls and payouts are counted through this key." error={act.error?.field("linked_key_id")} />
      <div className="grid gap-4 sm:grid-cols-2"><Input label="Hourly payout limit (INR)" type="number" min={1} value={f.payout} onChange={set("payout")} hint="Empty means no limit." /><Input label="Hourly call limit" type="number" min={1} value={f.api} onChange={set("api")} hint="Empty means no limit." /><Input label="Working hours from" type="number" min={0} max={23} value={f.from} onChange={set("from")} required={f.to !== ""} /><Input label="Working hours to" type="number" min={0} max={23} value={f.to} onChange={set("to")} required={f.from !== ""} /><Input label="Compliance statement dated" type="date" value={f.sla} onChange={set("sla")} /><Input label="Security test valid until" type="date" value={f.vapt} onChange={set("vapt")} /></div>
      <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>{v ? "Save" : "Add"}</Button>
    </form></Dialog>
  );
}
