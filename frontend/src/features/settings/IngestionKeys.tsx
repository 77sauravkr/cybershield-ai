import { useState } from "react";
import { dateTime, day } from "@/components/format";
import { Button, Checkbox, ConfirmButton, CopyField, Dialog, Input, Textarea } from "@/components/ui/controls";
import { Card, Chip, EmptyState, Loaded, RiskBadge, StatusBadge } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi } from "@/hooks/useApi";
import { del, patch, post, type ApiError } from "@/services/api";
import { useOrgId } from "@/stores/session";

export interface Key {
  id: string; label: string; key_prefix: string; scopes: string[]; status: string; created_at: string; expires_at: string | null;
  allowed_cidrs: string[]; cert_fingerprint_sha256: string | null; has_signing_secret: boolean; require_signature: boolean;
}
interface Secrets { api_key?: string; signing_secret?: string | null }
interface Form { label: string; scopes: string[]; networks: string; days: string; cert: string; signed: boolean }

const SCOPES: [string, string][] = [["bankshield:ingest", "Send sign-in events"], ["fraudsense:ingest", "Send transactions"], ["api_guardian:ingest", "Send API traffic metadata"], ["integrations:ingest", "Send alerts from other security tools"], ["auditor:scan", "Start scans from CI"], ["auditor:read", "Read scan results from CI"]];
const DAY = 86_400_000;
const SOON = 14;

const limits = (f: Form) => ({
  label: f.label,
  allowed_cidrs: f.networks.split(/[\n,]/).map((x) => x.trim()).filter(Boolean),
  cert_fingerprint_sha256: f.cert.replace(/[:\s]/g, "").toLowerCase() || null,
  require_signature: f.signed,
  ...(f.days ? { expires_at: new Date(Date.now() + Number(f.days) * DAY).toISOString() } : {}),
});

/** What an admin should notice about a working key. */
export function KeyWarnings({ k, now = Date.now() }: { k: Key; now?: number }) {
  if (k.status !== "active") return null;
  const left = k.expires_at ? Math.ceil((Date.parse(k.expires_at) - now) / DAY) : null;
  return (
    <>
      {left === null ? <RiskBadge level="medium" label="No end date" /> : left <= SOON && <RiskBadge level="medium" label={left <= 1 ? "Ends within a day" : `Ends in ${left} days`} />}
      {!k.allowed_cidrs.length && <RiskBadge level="low" label="Works from any network" />}
    </>
  );
}

export function IngestionKeys() {
  const path = `/organizations/${useOrgId()}/ingestion-keys`;
  const q = useApi<Key[]>(path);
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<Key | null>(null);
  const [made, setMade] = useState<Secrets | null>(null);
  const drop = useAct((id: string) => del(`${path}/${id}`), { refresh: [path], done: "Key revoked." });
  return (
    <Card title="Ingestion keys" action={<Button tone="primary" onClick={() => setAdding(true)}>New key</Button>} flush>
      <Loaded query={q} empty={<EmptyState title="No keys yet">Your systems use a key to send events or start scans.</EmptyState>}>{(rows) => (
        <ul>{rows.map((k) => (
          <li key={k.id} className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-3 last:border-0">
            <div className="min-w-0 flex-1 basis-60">
              <p className="break-words">{k.label}</p>
              <p className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-muted"><code className="mono">{k.key_prefix}…</code>{k.scopes.map((s) => <Chip key={s} mono>{s}</Chip>)}{k.allowed_cidrs.map((c) => <Chip key={c} mono>{c}</Chip>)}{k.require_signature && <Chip>Signed requests only</Chip>}{k.cert_fingerprint_sha256 && <Chip>Certificate pinned</Chip>}</p>
              <p className="mt-1 text-xs text-muted">Created {dateTime(k.created_at)}{k.expires_at && `, ${k.status === "expired" ? "ended" : "ends"} ${day(k.expires_at, true)}`}</p>
            </div>
            <KeyWarnings k={k} />
            <StatusBadge status={k.status} />
            {k.status !== "revoked" && <><Button aria-label={`Change ${k.label}`} onClick={() => setEditing(k)}>Change</Button><ConfirmButton title={`Revoke ${k.label}?`} label="Revoke" confirm="Revoke" onConfirm={() => drop.mutate(k.id)}>Systems that use it are refused at once.</ConfirmButton></>}
          </li>
        ))}</ul>
      )}</Loaded>
      {adding && <AddKey path={path} onClose={() => setAdding(false)} onMade={(s) => { setAdding(false); setMade(s); }} />}
      {editing && <EditKey path={path} k={editing} onClose={() => setEditing(null)} onMade={(s) => { setEditing(null); setMade(s); }} />}
      {made && (
        <Dialog wide title="Copy this now" onClose={() => setMade(null)}>
          <p className="mb-4 text-muted">It is not shown again.{made.api_key && <> Send the key in the <code>X-API-Key</code> header.</>}</p>
          <div className="space-y-4">{made.api_key && <CopyField label="Key" value={made.api_key} />}{made.signing_secret && <CopyField label="Signing secret" value={made.signing_secret} />}</div>
          {made.signing_secret && <p className="mt-4 text-muted">Never send the signing secret. Your system uses it to sign each request; the integration guide has an example.</p>}
        </Dialog>
      )}
    </Card>
  );
}

function Fields({ f, setF, error, editing }: { f: Form; setF: (f: Form) => void; error: ApiError | null; editing?: boolean }) {
  return (
    <>
      <Textarea label="Networks it may be used from, one per line (optional)" rows={3} placeholder="203.0.113.0/24" value={f.networks} onChange={(e) => setF({ ...f, networks: e.target.value })} hint="Empty means anywhere." error={error?.field("allowed_cidrs")} />
      <Input label={editing ? "Extend: days from today (optional)" : "Works for how many days"} type="number" min={1} max={365} required={!editing} value={f.days} onChange={(e) => setF({ ...f, days: e.target.value })} hint={editing ? "Empty keeps the current end date." : "365 at most."} error={error?.field("expires_at")} />
      <Input label="Client certificate SHA-256 (optional)" value={f.cert} onChange={(e) => setF({ ...f, cert: e.target.value })} hint="If set, the key works only together with this certificate." error={error?.field("cert_fingerprint_sha256")} />
    </>
  );
}

function AddKey({ path, onClose, onMade }: { path: string; onClose: () => void; onMade: (s: Secrets) => void }) {
  const [f, setF] = useState<Form>({ label: "", scopes: ["bankshield:ingest"], networks: "", days: "90", cert: "", signed: false });
  const add = useAct(() => post<Secrets>(path, { ...limits(f), scopes: f.scopes }), { quiet: true, refresh: [path], onSuccess: onMade });
  return (
    <Dialog title="New key" onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); add.mutate(undefined); }}>
        <Input label="What uses it" required minLength={2} placeholder="Core banking sign-in feed" value={f.label} onChange={(e) => setF({ ...f, label: e.target.value })} />
        <fieldset className="space-y-2.5"><legend className="mb-2 text-xs font-medium text-muted">What it may do</legend>{SCOPES.map(([code, label]) => <Checkbox key={code} label={label} checked={f.scopes.includes(code)} onChange={(e) => setF({ ...f, scopes: e.target.checked ? [...f.scopes, code] : f.scopes.filter((s) => s !== code) })} />)}</fieldset>
        <Fields f={f} setF={setF} error={add.error} />
        <Checkbox label="Accept signed requests only" hint="Stops a captured request from being changed or sent again. The sending system must support it." checked={f.signed} onChange={(e) => setF({ ...f, signed: e.target.checked })} />
        <FormError error={add.error} />
        <Button type="submit" tone="primary" disabled={!f.scopes.length} busy={add.isPending}>Create</Button>
      </form>
    </Dialog>
  );
}

function EditKey({ path, k, onClose, onMade }: { path: string; k: Key; onClose: () => void; onMade: (s: Secrets) => void }) {
  const [f, setF] = useState<Form>({ label: k.label, scopes: k.scopes, networks: k.allowed_cidrs.join("\n"), days: "", cert: k.cert_fingerprint_sha256 ?? "", signed: k.require_signature });
  const save = useAct(() => patch(`${path}/${k.id}`, limits(f)), { quiet: true, refresh: [path], done: "Key updated.", onSuccess: onClose });
  const secret = useAct(() => post<Secrets>(`${path}/${k.id}/signing-secret`), { refresh: [path], onSuccess: onMade });
  return (
    <Dialog title={`Change ${k.label}`} onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate(undefined); }}>
        <Input label="What uses it" required minLength={2} value={f.label} onChange={(e) => setF({ ...f, label: e.target.value })} />
        <Fields f={f} setF={setF} error={save.error} editing />
        <Checkbox label="Accept signed requests only" disabled={!k.has_signing_secret} hint={k.has_signing_secret ? "Turn this on once your system signs its requests." : "Create a signing secret first, and set it up in your system."} checked={f.signed} onChange={(e) => setF({ ...f, signed: e.target.checked })} />
        <FormError error={save.error} />
        <Button type="submit" tone="primary" busy={save.isPending}>Save</Button>
      </form>
      <div className="mt-5 border-t border-line pt-4">
        {k.has_signing_secret
          ? <ConfirmButton title="Replace the signing secret?" label="Replace signing secret" confirm="Replace" onConfirm={() => secret.mutate(undefined)}>Requests signed with the old secret are refused at once.</ConfirmButton>
          : <Button busy={secret.isPending} onClick={() => secret.mutate(undefined)}>Create signing secret</Button>}
      </div>
    </Dialog>
  );
}
