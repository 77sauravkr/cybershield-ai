import { Plug } from "lucide-react";
import { useState, type ReactNode } from "react";
import { ago, plural, words } from "@/components/format";
import { Button, ConfirmButton, CopyField, Dialog, Input, Tabs } from "@/components/ui/controls";
import { Card, EmptyState, Facts, Loaded, PageHeader, StatusBadge } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useFilters } from "@/hooks/useApi";
import { del, patch, post } from "@/services/api";
import { toast } from "@/stores/ui";
import { usePermission } from "@/stores/session";
import { Incoming } from "./Incoming";
import { ScanAgents } from "./ScanAgents";

export interface Provider { provider_name: string; kind: string; label: string; credential_fields: string[]; optional_fields: string[]; config_fields: string[]; purpose: string }
interface Integration { id: string; provider_name: string; provider_label: string; kind: string; display_name: string; status: string; config: Record<string, unknown>; credentials: Record<string, string>; last_health_check_at: string | null; last_error: string | null; created_at: string }
const FIELD: Record<string, [string, string?]> = {
  webhook_url: ["Webhook address", "Must start with https:// and be reachable from the internet."], routing_key: ["Routing key"], hec_token: ["HEC token"], signing_secret: ["Signing secret", "Leave empty and we create one for you."], api_key: ["API key"],
  role_arn: ["Role ARN", "A read-only role in your AWS account."], region: ["AWS region"], services: ["Services"], external_id: ["External ID"], sync_interval_minutes: ["Checks every (minutes)"],
  org_url: ["Okta address", "Such as https://yourbank.okta.com."], api_token: ["API token"], tenant_id: ["Directory (tenant) ID"], client_id: ["Application (client) ID"], client_secret: ["Client secret"], account_id: ["Account ID"],
  ip_set_name: ["IP set name"], ip_set_id: ["IP set ID"], scope: ["Scope", "REGIONAL or CLOUDFRONT"], collection_url: ["Collection address", "The TAXII 2.1 collection, such as https://host/api/collections/<id>."], username: ["User name", "If the server asks for one."], password: ["Password"],
};
const REFRESH = ["/integrations"];

export default function IntegrationsPage() {
  const f = useFilters(["tab"] as const);
  const tab = f.values.tab || "services";
  return (
    <>
      <PageHeader title="Integrations">Secrets are encrypted when you save them and are never shown again.</PageHeader>
      <div className="mb-4"><Tabs label="Integrations" value={tab} onChange={(t) => f.set("tab", t === "services" ? "" : t)} tabs={[{ id: "services", label: "Services" }, { id: "incoming", label: "Incoming alerts and lists" }, { id: "agents", label: "Private network scanners" }]} /></div>
      <div role="tabpanel" aria-label={tab}>{tab === "agents" ? <ScanAgents /> : tab === "incoming" ? <Incoming /> : <Services />}</div>
    </>
  );
}

function Services() {
  const write = usePermission("integrations:write");
  const list = useApi<Integration[]>("/integrations");
  const catalog = useApi<Provider[]>("/integrations/catalog");
  const [add, setAdd] = useState<Provider | null>(null);
  const [edit, setEdit] = useState<Integration | null>(null);
  const [secret, setSecret] = useState<Record<string, string> | null>(null);
  const test = useAct((id: string) => post<{ ok: boolean; error: string | null; latency_ms: number }>(`/integrations/${id}/test`), { refresh: REFRESH, onSuccess: (r) => toast(r.ok ? "success" : "error", r.ok ? `It works. Answered in ${r.latency_ms} ms.` : r.error ?? "The test failed.") });
  const sync = useAct((id: string) => post<{ findings: number }>(`/integrations/${id}/sync`), { refresh: [...REFRESH, "/intelligence", "/auditor"], done: (r) => `${plural(r.findings, "finding")} fetched.` });
  const toggle = useAct((i: Integration) => patch(`/integrations/${i.id}`, { status: i.status === "disabled" ? "active" : "disabled" }), { refresh: REFRESH });
  const drop = useAct((id: string) => del(`/integrations/${id}`), { refresh: REFRESH, done: "Integration removed and its secrets erased." });
  const provider = (n: string) => catalog.data?.find((c) => c.provider_name === n);
  return (
    <div className="space-y-6">
      <Loaded query={list}>{(rows) => rows.length ? <ul className="grid gap-4 lg:grid-cols-2">{rows.map((i) => <li key={i.id} className="card flex flex-col p-4"><div className="flex flex-wrap items-center justify-between gap-2"><h2 className="text-sm font-semibold break-words">{i.display_name}</h2><StatusBadge status={i.status} /></div><p className="mt-0.5 text-xs text-muted">{i.provider_label}</p>
        <div className="my-4 flex-1"><Facts items={[...Object.entries(i.config).filter(([, v]) => typeof v !== "object" || Array.isArray(v)).map(([k, v]) => [FIELD[k]?.[0] ?? words(k), <span key={k} className="break-all">{String(v)}</span>] as [string, ReactNode]), ...Object.entries(i.credentials).map(([k, v]) => [FIELD[k]?.[0] ?? words(k), <code key={k} className="mono">{v}</code>] as [string, ReactNode]), ["Last check", i.last_health_check_at ? ago(i.last_health_check_at) : "Not yet"], ["Problem", i.last_error ? <span key="e" className="text-[#fda4af]">{i.last_error}</span> : undefined]]} /></div>
        {["aws", "aws_waf"].includes(i.provider_name) && <p className="mb-3 text-xs text-muted">Put the External ID in the trust policy of your role, so nobody else can use it.</p>}{write && <div className="flex flex-wrap gap-2"><Button busy={test.isPending && test.variables === i.id} onClick={() => test.mutate(i.id)}>Test</Button>{i.provider_name === "aws" && <Button busy={sync.isPending} onClick={() => sync.mutate(i.id)}>Fetch now</Button>}<Button onClick={() => setEdit(i)}>Edit</Button><Button tone="ghost" onClick={() => toggle.mutate(i)}>{i.status === "disabled" ? "Turn on" : "Turn off"}</Button><ConfirmButton trigger="ghost" title={`Remove ${i.display_name}?`} label="Remove" confirm="Remove" onConfirm={() => drop.mutate(i.id)}>Its secrets are erased at once. Alerts stop going there.</ConfirmButton></div>}
      </li>)}</ul> : <div className="card"><EmptyState icon={Plug} title="Nothing connected yet">{write ? "Pick a service below." : "Ask an organisation admin to connect one."}</EmptyState></div>}</Loaded>
      {write && <Card title="Connect a service"><Loaded query={catalog}>{(c) => <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">{c.map((p) => <li key={p.provider_name} className="flex flex-col items-start rounded-control border border-line p-3"><strong>{p.label}</strong><p className="mt-1 mb-3 flex-1 text-muted">{p.purpose}</p><Button onClick={() => setAdd(p)} aria-label={`Connect ${p.label}`}>Connect</Button></li>)}</ul>}</Loaded></Card>}
      {add && <IntegrationForm provider={add} onClose={() => setAdd(null)} onSecret={setSecret} />}
      {edit && provider(edit.provider_name) && <IntegrationForm provider={provider(edit.provider_name)!} current={edit} onClose={() => setEdit(null)} onSecret={setSecret} />}
      {secret && <Dialog title="Copy this now" onClose={() => setSecret(null)}><p className="mb-4 text-muted">It is not shown again. Your system uses it to check that a request really came from CYBERSHIELD AI.</p><div className="space-y-3">{Object.entries(secret).map(([k, v]) => <CopyField key={k} label={FIELD[k]?.[0] ?? words(k)} value={v} />)}</div></Dialog>}
    </div>
  );
}

function IntegrationForm({ provider: p, current, onClose, onSecret }: { provider: Provider; current?: Integration; onClose: () => void; onSecret: (s: Record<string, string>) => void }) {
  const [name, setName] = useState(current?.display_name ?? p.label);
  const [config, setConfig] = useState<Record<string, string>>(Object.fromEntries(p.config_fields.map((k) => [k, String(current?.config[k] ?? (k === "region" ? "ap-south-1" : k === "services" ? "securityhub,guardduty" : ""))])));
  const [creds, setCreds] = useState<Record<string, string>>({});
  const act = useAct(() => {
    const plain = Object.fromEntries(Object.entries(config).filter(([, v]) => v).map(([k, v]) => [k, k === "services" ? v.split(",").map((s) => s.trim()).filter(Boolean) : v]));
    const secret = Object.fromEntries(Object.entries(creds).filter(([, v]) => v));
    if (current) return patch<Integration & { shown_once?: Record<string, string> }>(`/integrations/${current.id}`, { display_name: name, ...(p.config_fields.length ? { config: plain } : {}), ...(Object.keys(secret).length ? { credentials: secret } : {}) });
    return post<Integration & { shown_once?: Record<string, string> }>("/integrations", { provider_name: p.provider_name, display_name: name, config: plain, credentials: secret });
  }, { quiet: true, refresh: REFRESH, done: "Saved.", onSuccess: (r) => { onClose(); if (r.shown_once && Object.keys(r.shown_once).length) onSecret(r.shown_once); } });
  return (
    <Dialog title={current ? `Edit ${current.display_name}` : `Connect ${p.label}`} onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <p className="text-muted">{p.purpose}</p><Input label="Name" required minLength={2} value={name} onChange={(e) => setName(e.target.value)} />
      {p.config_fields.map((k) => <Input key={k} label={FIELD[k]?.[0] ?? words(k)} required hint={k === "services" ? "securityhub, guardduty, or both" : FIELD[k]?.[1]} value={config[k]} onChange={(e) => setConfig({ ...config, [k]: e.target.value })} error={act.error?.field(`config.${k}`) ?? act.error?.field(k)} />)}
      {p.credential_fields.map((k) => <Input key={k} label={FIELD[k]?.[0] ?? words(k)} type={k === "webhook_url" ? "url" : "password"} autoComplete="off" required={!current && !p.optional_fields.includes(k)} placeholder={current?.credentials[k]} hint={current ? "Leave empty to keep the saved one." : FIELD[k]?.[1]} value={creds[k] ?? ""} onChange={(e) => setCreds({ ...creds, [k]: e.target.value })} error={act.error?.field(`credentials.${k}`) ?? act.error?.field(k)} />)}
      <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>{current ? "Save" : "Connect"}</Button>
    </form></Dialog>
  );
}
