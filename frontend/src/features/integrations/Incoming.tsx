import { useState } from "react";
import { ago, num, words } from "@/components/format";
import { Button, ConfirmButton, CopyField, Dialog, Input, LinkButton } from "@/components/ui/controls";
import { Card, EmptyState, Loaded } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi } from "@/hooks/useApi";
import { del, post } from "@/services/api";
import { usePermission } from "@/stores/session";

interface Source { source: string; label: string }
interface Feed { source: string; ioc_type: string; count: number; updated_at: string }

/** What other tools send to us: alerts, and lists of bad addresses. */
export function Incoming() {
  const write = usePermission("integrations:write");
  const intel = usePermission("intelligence:read");
  const sources = useApi<Source[]>("/integrations/external-sources");
  const feeds = useApi<Feed[]>(intel ? "/intelligence/feeds/own" : null);
  const [adding, setAdding] = useState(false);
  const drop = useAct((source: string) => del(`/intelligence/feeds/own?source=${encodeURIComponent(source)}`), { refresh: ["/intelligence/feeds"], done: "Feed removed." });
  const sample = `curl -X POST ${location.origin}/api/v1/integrations/waf-edr-cloud/ingest -H "X-API-Key: $KEY" -H "Content-Type: application/json" -d '{"source":"pam","events":[{"id":"1","at":"${new Date().toISOString()}","actor":"dba_7","action":"select","database":"core","rows":250000,"approved":false}]}'`;
  const byName = Object.entries((feeds.data ?? []).reduce<Record<string, Feed[]>>((all, f) => ({ ...all, [f.source]: [...(all[f.source] ?? []), f] }), {}));
  return (
    <div className="space-y-4">
      <Card title="Alerts from tools you already run" action={<LinkButton to="/settings?tab=keys">Make a key</LinkButton>}>
        <p className="mb-4 max-w-3xl text-muted">Forward records as the tool writes them. Use a key that may send alerts from other security tools. Only the fields an alert needs are read; the rest is not stored.</p>
        <Loaded query={sources}>{(rows) => <ul className="mb-4 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">{rows.map((s) => <li key={s.source} className="rounded-control border border-line px-3 py-2"><strong className="block">{s.label}</strong><code className="mono text-xs text-muted">{s.source}</code></li>)}</ul>}</Loaded>
        <CopyField label="Example" value={sample} />
      </Card>
      {intel && (
        <Card title="Your own lists of bad addresses" action={write && <Button onClick={() => setAdding(true)}>Upload a STIX file</Button>} flush>
          <Loaded query={feeds}>{() => byName.length ? <ul>{byName.map(([name, kinds]) => <li key={name} className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-3 last:border-0"><div className="min-w-0 flex-1 basis-60"><p className="break-words">{name}</p><p className="mt-1 text-xs text-muted">{kinds.map((k) => `${num(k.count)} ${words(k.ioc_type).toLowerCase()}`).join(", ")}, updated {ago(kinds[0]!.updated_at).toLowerCase()}</p></div>{write && <ConfirmButton title={`Remove ${name}?`} label="Remove" confirm="Remove" onConfirm={() => drop.mutate(name)}>Its addresses no longer raise the risk of a sign-in.</ConfirmButton>}</li>)}</ul> : <EmptyState title="No lists yet">Upload a file from CERT-In or your sector, or connect a TAXII server under Services. Only your organisation uses it.</EmptyState>}</Loaded>
        </Card>
      )}
      {adding && <Upload onClose={() => setAdding(false)} />}
    </div>
  );
}

function Upload({ onClose }: { onClose: () => void }) {
  const [name, setName] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const act = useAct(async () => post<{ stored: number; skipped: number }>(`/intelligence/feeds/stix-import?source=${encodeURIComponent(name)}`, JSON.parse(await file!.text())), { quiet: true, refresh: ["/intelligence/feeds"], done: (r) => `${num(r.stored)} stored, ${num(r.skipped)} left out because they are old or too complex.`, onSuccess: onClose });
  return (
    <Dialog title="Upload a STIX file" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <Input label="Name of the list" required minLength={2} placeholder="CERT-In advisories" value={name} onChange={(e) => setName(e.target.value)} /><Input label="STIX 2.1 file" type="file" accept=".json,.stix,application/json" onChange={(e) => setFile(e.target.files?.[0] ?? null)} hint="JSON, up to 20 MB. The same name replaces older values." />
      {act.error && (act.error as Error).name === "SyntaxError" ? <p role="alert">This file is not JSON.</p> : <FormError error={act.error} />}
      <Button type="submit" tone="primary" disabled={!file} busy={act.isPending}>Upload</Button>
    </form></Dialog>
  );
}
