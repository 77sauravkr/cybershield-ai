import { useState } from "react";
import { dateTime, words } from "@/components/format";
import { Button, Checkbox, ConfirmButton, CopyField, Dialog, Input, Select, Tabs, Textarea } from "@/components/ui/controls";
import { Card, Chip, EmptyState, Facts, Loaded, PageHeader, StatusBadge } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useFilters } from "@/hooks/useApi";
import { del, patch, post } from "@/services/api";
import { useOrgId, usePermission, useSession } from "@/stores/session";
import type { Organisation } from "@/types";
import { SsoConnections } from "./SsoConnections";

type Tab = "general" | "security" | "sso" | "keys";
const ZONES = Intl.supportedValuesOf("timeZone");

export default function SettingsPage() {
  const org = useOrgId();
  const manage = usePermission("org:update");
  const f = useFilters(["tab"] as const);
  const tab = (f.values.tab || "general") as Tab;
  const q = useApi<Organisation>(`/organizations/${org}`);
  return (
    <>
      <PageHeader title="Org Settings">{!manage && "You can look, but only an owner or admin can change these."}</PageHeader>
      <div className="mb-4"><Tabs<Tab> label="Settings" value={tab} onChange={(t) => f.set("tab", t === "general" ? "" : t)} tabs={[{ id: "general", label: "General" }, { id: "security", label: "Security" }, { id: "sso", label: "Single sign-on" }, ...(manage ? [{ id: "keys" as Tab, label: "Ingestion keys" }] : [])]} /></div>
      <div role="tabpanel" aria-label={words(tab)} className="max-w-4xl">
        {tab === "sso" ? <SsoConnections /> : tab === "keys" && manage ? <Keys /> : <Loaded query={q}>{(o) => tab === "security" ? <Security key={o.id + JSON.stringify(o.settings)} o={o} manage={manage} /> : <General key={JSON.stringify(o)} o={o} manage={manage} />}</Loaded>}
      </div>
    </>
  );
}

function useSave(o: Organisation) {
  const reload = useSession((s) => s.reload);
  return useAct((body: object) => patch(`/organizations/${o.id}`, body), { quiet: true, refresh: [`/organizations/${o.id}`], done: "Settings saved.", onSuccess: () => void reload() });
}

function General({ o, manage }: { o: Organisation; manage: boolean }) {
  const escalate = usePermission("notifications:policy");
  const [f, setF] = useState({ name: o.name, default_timezone: o.default_timezone, event_retention_days: String(o.event_retention_days), audit_retention_days: String(o.audit_retention_days), p1: String(o.settings.escalation.p1_minutes), p2: String(o.settings.escalation.p2_minutes), synthetic: o.settings.show_synthetic, llm: !!o.settings.llm_brief_enabled });
  const act = useSave(o);
  return (
    <form onSubmit={(e) => { e.preventDefault(); act.mutate({ name: f.name, default_timezone: f.default_timezone, event_retention_days: Number(f.event_retention_days), audit_retention_days: Number(f.audit_retention_days), settings: { ...(escalate ? { escalation: { p1_minutes: Number(f.p1), p2_minutes: Number(f.p2) } } : {}), show_synthetic: f.synthetic, llm_brief_enabled: f.llm } }); }}>
      <fieldset disabled={!manage} className="space-y-4">
        <Card title="Organisation"><div className="grid gap-4 sm:grid-cols-2"><Input label="Name" required minLength={2} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /><Select label="Time zone" value={f.default_timezone} onChange={(e) => setF({ ...f, default_timezone: e.target.value })} options={[...new Set([f.default_timezone, ...ZONES])].map((z) => ({ value: z, label: z }))} hint="All times in the app use this zone." /></div><div className="mt-5"><Facts items={[["Address name", o.slug], ["Industry", words(o.industry_type)], ["Plan", words(o.plan_tier)], ["Created", dateTime(o.created_at)]]} /></div></Card>
        <Card title="How long data is kept"><div className="grid gap-4 sm:grid-cols-2"><Input label="Security events (days)" type="number" min={90} max={2555} required value={f.event_retention_days} onChange={(e) => setF({ ...f, event_retention_days: e.target.value })} hint="90 to 2,555. CERT-In expects at least 180 days of logs." /><Input label="Audit log (days)" type="number" min={180} max={2555} required value={f.audit_retention_days} onChange={(e) => setF({ ...f, audit_retention_days: e.target.value })} hint="180 to 2,555." /></div></Card>
        <Card title="Escalation"><div className="grid gap-4 sm:grid-cols-2"><Input label="Escalate an unanswered P1 after (minutes)" type="number" min={5} max={60} required value={f.p1} disabled={!escalate} onChange={(e) => setF({ ...f, p1: e.target.value })} /><Input label="Escalate an unanswered P2 after (minutes)" type="number" min={15} max={480} required value={f.p2} disabled={!escalate} onChange={(e) => setF({ ...f, p2: e.target.value })} /></div></Card>
        <Card title="Display and writing"><div className="space-y-4"><Checkbox label="Show demo data" hint="Turn this off once real data arrives. Demo data is always marked." checked={f.synthetic} onChange={(e) => setF({ ...f, synthetic: e.target.checked })} /><Checkbox label="Let a language model write investigation briefs" hint="Works only if the platform operator has connected a model. It gets masked evidence. Otherwise briefs come from fixed templates." checked={f.llm} onChange={(e) => setF({ ...f, llm: e.target.checked })} /></div></Card>
        <FormError error={act.error} />{manage && <Button type="submit" tone="primary" busy={act.isPending}>Save</Button>}
      </fieldset>
    </form>
  );
}

function Security({ o, manage }: { o: Organisation; manage: boolean }) {
  const s = o.settings;
  const [f, setF] = useState({ mfa: s.mfa_required_all, minutes: String(s.session_timeout_minutes), ips: (s.admin_ip_allowlist ?? []).join("\n"), mask: s.mask_identifiers_for_auditor !== false });
  const act = useSave(o);
  return (
    <form onSubmit={(e) => { e.preventDefault(); act.mutate({ settings: { mfa_required_all: f.mfa, session_timeout_minutes: Number(f.minutes), admin_ip_allowlist: f.ips.split(/[\n,]/).map((x) => x.trim()).filter(Boolean), mask_identifiers_for_auditor: f.mask } }); }}>
      <fieldset disabled={!manage} className="space-y-4">
        <Card title="Sign-in"><div className="space-y-4"><Checkbox label="Everyone must use two-step sign-in" hint="Owners, admins and security leads always must." checked={f.mfa} onChange={(e) => setF({ ...f, mfa: e.target.checked })} /><Input className="max-w-xs" label="Sign out after inactivity (minutes)" type="number" min={15} max={120} required value={f.minutes} onChange={(e) => setF({ ...f, minutes: e.target.value })} /></div></Card>
        <Card title="Where admins may work from"><Textarea label="Allowed networks, one per line" rows={4} placeholder="203.0.113.0/24" value={f.ips} onChange={(e) => setF({ ...f, ips: e.target.value })} hint="Empty means anywhere. Your own current address must be on the list, or you would lock yourself out." error={act.error?.field("admin_ip_allowlist")} /></Card>
        <Card title="Privacy"><Checkbox label="Hide personal identifiers from auditors" hint="Auditors see masked emails, and their reports are masked too." checked={f.mask} onChange={(e) => setF({ ...f, mask: e.target.checked })} /></Card>
        <FormError error={act.error} />{manage && <Button type="submit" tone="primary" busy={act.isPending}>Save</Button>}
      </fieldset>
    </form>
  );
}

interface Key { id: string; label: string; key_prefix: string; scopes: string[]; status: string; created_at: string }
const SCOPES: [string, string][] = [["bankshield:ingest", "Send sign-in events"], ["fraudsense:ingest", "Send transactions"], ["auditor:scan", "Start scans from CI"], ["auditor:read", "Read scan results from CI"]];
function Keys() {
  const path = `/organizations/${useOrgId()}/ingestion-keys`;
  const q = useApi<Key[]>(path);
  const [adding, setAdding] = useState(false);
  const [f, setF] = useState({ label: "", scopes: ["bankshield:ingest"] });
  const [made, setMade] = useState("");
  const add = useAct(() => post<{ api_key: string }>(path, f), { quiet: true, refresh: [path], onSuccess: (r) => { setAdding(false); setMade(r.api_key); } });
  const drop = useAct((id: string) => del(`${path}/${id}`), { refresh: [path], done: "Key revoked." });
  return (
    <Card title="Ingestion keys" action={<Button tone="primary" onClick={() => setAdding(true)}>New key</Button>} flush>
      <Loaded query={q} empty={<EmptyState title="No keys yet">Your systems use a key to send events or start scans.</EmptyState>}>{(rows) => <ul>{rows.map((k) => <li key={k.id} className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-3 last:border-0"><div className="min-w-0 flex-1 basis-60"><p className="break-words">{k.label}</p><p className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-muted"><code className="mono">{k.key_prefix}…</code>{k.scopes.map((s) => <Chip key={s} mono>{s}</Chip>)}<span>{dateTime(k.created_at)}</span></p></div><StatusBadge status={k.status} />{k.status === "active" && <ConfirmButton title={`Revoke ${k.label}?`} label="Revoke" confirm="Revoke" onConfirm={() => drop.mutate(k.id)}>Systems that use it are refused at once.</ConfirmButton>}</li>)}</ul>}</Loaded>
      {adding && <Dialog title="New key" onClose={() => setAdding(false)}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); add.mutate(undefined); }}><Input label="What uses it" required minLength={2} placeholder="Core banking sign-in feed" value={f.label} onChange={(e) => setF({ ...f, label: e.target.value })} /><fieldset className="space-y-2.5"><legend className="mb-2 text-xs font-medium text-muted">What it may do</legend>{SCOPES.map(([code, label]) => <Checkbox key={code} label={label} checked={f.scopes.includes(code)} onChange={(e) => setF({ ...f, scopes: e.target.checked ? [...f.scopes, code] : f.scopes.filter((s) => s !== code) })} />)}</fieldset><FormError error={add.error} /><Button type="submit" tone="primary" disabled={!f.scopes.length} busy={add.isPending}>Create</Button></form></Dialog>}
      {made && <Dialog wide title="Copy your key now" onClose={() => setMade("")}><p className="mb-4 text-muted">It is not shown again. Send it in the <code>X-API-Key</code> header.</p><CopyField label="Key" value={made} /></Dialog>}
    </Card>
  );
}
