import { Network } from "lucide-react";
import { useState } from "react";
import { ago, dateTime } from "@/components/format";
import { Button, Checkbox, ConfirmButton, CopyField, Dialog, Input, Textarea } from "@/components/ui/controls";
import { Card, EmptyState, Facts, Loaded, StatusBadge } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi } from "@/hooks/useApi";
import { del, post } from "@/services/api";
import { usePermission } from "@/stores/session";

interface Agent { id: string; name: string; key_prefix: string; mtls_pinned: boolean; signed: boolean; allowed_networks: string[]; allowed_hosts: string[]; scope_expires_at: string; status: string; last_seen_at: string | null; online: boolean }
const lines = (v: string) => v.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);

export function ScanAgents() {
  const write = usePermission("integrations:write");
  const q = useApi<Agent[]>("/agents", { refetchInterval: 30_000 });
  const [adding, setAdding] = useState(false);
  const [key, setKey] = useState("");
  const [signing, setSigning] = useState("");
  const drop = useAct((id: string) => del(`/agents/${id}`), { refresh: ["/agents"], done: "Scanner removed. Its key no longer works." });
  return (
    <Card title="Private network scanners" action={write && <Button tone="primary" onClick={() => setAdding(true)}>Add a scanner</Button>}>
      <p className="mb-4 max-w-3xl text-muted">A small program that you run inside your network to scan APIs that are not on the internet. It only calls out, so you open no inbound port. It scans only the networks and hosts listed here and in its own local settings.</p>
      <Loaded query={q}>{(rows) => rows.length ? <ul className="grid gap-4 lg:grid-cols-2">{rows.map((a) => <li key={a.id} className="rounded-control border border-line p-4"><div className="mb-3 flex items-center justify-between gap-2"><strong className="break-words">{a.name}</strong><StatusBadge status={a.status !== "active" ? a.status : a.online ? "active" : "disabled"} label={a.status !== "active" ? undefined : a.online ? "Online" : "Offline"} /></div><Facts items={[["Networks", a.allowed_networks.join(", ")], ["Hosts", a.allowed_hosts.join(", ")], ["Allowed until", dateTime(a.scope_expires_at)], ["Last seen", a.last_seen_at ? ago(a.last_seen_at) : "Never"], ["Key", <code key="k" className="mono">{a.key_prefix}…</code>], ["Client certificate", a.mtls_pinned ? "Pinned" : "Not used"], ["Signed calls", a.signed ? "Required" : "Not used"]]} />{write && a.status === "active" && <div className="mt-3"><ConfirmButton title={`Remove ${a.name}?`} label="Remove" confirm="Remove" onConfirm={() => drop.mutate(a.id)}>Its key stops working at once.</ConfirmButton></div>}</li>)}</ul> : <EmptyState icon={Network} title="No scanners yet" />}</Loaded>
      {adding && <AddAgent onClose={() => setAdding(false)} onKey={(k, secret) => { setAdding(false); setKey(k); setSigning(secret ?? ""); }} />}
      {key && <Dialog wide title="Start the scanner" onClose={() => setKey("")}><p className="mb-4 text-muted">Copy {signing ? "both values" : "the key"} now. {signing ? "They are" : "It is"} not shown again.</p><div className="space-y-4"><CopyField label="Scanner key" value={key} />{signing && <CopyField label="Signing secret" value={signing} />}<CopyField label="Run this on a machine in your network, with your own ranges" value={`docker run -d --restart unless-stopped -e CYBERSHIELD_URL=${location.origin} -e AGENT_KEY=${key}${signing && ` -e AGENT_SIGNING_SECRET=${signing}`} -e AGENT_ALLOWED_NETWORKS=10.0.0.0/16 cybershield-agent`} /></div></Dialog>}
    </Card>
  );
}

function AddAgent({ onClose, onKey }: { onClose: () => void; onKey: (k: string, secret: string | null) => void }) {
  const [f, setF] = useState({ name: "", networks: "", hosts: "", days: "30", cert: "", signed: false });
  const act = useAct(() => post<{ agent_key: string; signing_secret: string | null }>("/agents", { name: f.name, allowed_networks: lines(f.networks), allowed_hosts: lines(f.hosts), scope_days: Number(f.days), cert_fingerprint_sha256: f.cert.replace(/[:\s]/g, "").toLowerCase() || null, require_signature: f.signed }), { quiet: true, refresh: ["/agents"], onSuccess: (r) => onKey(r.agent_key, r.signing_secret) });
  return <Dialog title="Add a scanner" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Input label="Name" required minLength={3} placeholder="Mumbai data centre" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /><Textarea label="Networks it may scan, one per line" required placeholder="10.20.0.0/16" hint="Private ranges only, /16 or smaller." value={f.networks} onChange={(e) => setF({ ...f, networks: e.target.value })} error={act.error?.field("allowed_networks")} /><Textarea label="Hosts it may scan, one per line" required placeholder="payments.internal" value={f.hosts} onChange={(e) => setF({ ...f, hosts: e.target.value })} error={act.error?.field("allowed_hosts")} /><Input label="Allowed for how many days" type="number" min={1} max={90} required value={f.days} onChange={(e) => setF({ ...f, days: e.target.value })} /><Input label="Client certificate SHA-256 (optional)" hint="If set, the key works only together with this certificate." value={f.cert} onChange={(e) => setF({ ...f, cert: e.target.value })} error={act.error?.field("cert_fingerprint_sha256")} /><Checkbox label="Sign every call" hint="Stops a captured call from being changed or sent again. Needs a scanner image from this version or later." checked={f.signed} onChange={(e) => setF({ ...f, signed: e.target.checked })} /><FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Create</Button></form></Dialog>;
}
