import { KeyRound } from "lucide-react";
import { useState } from "react";
import { Button, ConfirmButton, CopyField, Dialog, Input, Select, Textarea } from "@/components/ui/controls";
import { Card, EmptyState, Facts, Loaded, StatusBadge } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import { ROLE_LABELS } from "@/features/users/roles";
import { useAct, useApi } from "@/hooks/useApi";
import { del, post } from "@/services/api";
import { usePermission } from "@/stores/session";

interface Connection { id: string; protocol: "oidc" | "saml"; display_name: string; email_domain: string; default_role: string; enabled: boolean; issuer: string; callback_url?: string; acs_url?: string; entity_id?: string }

export function SsoConnections() {
  const manage = usePermission("org:update");
  const q = useApi<Connection[]>("/sso/connections");
  const [adding, setAdding] = useState(false);
  const drop = useAct((id: string) => del(`/sso/connections/${id}`), { refresh: ["/sso"], done: "Connection removed." });
  return (
    <Card title="Single sign-on" action={manage && <Button tone="primary" onClick={() => setAdding(true)}>Add a connection</Button>}>
      <p className="mb-4 text-muted">People with an email at your verified domain sign in through your identity provider. New people get the default role, never an admin role.</p>
      <Loaded query={q}>{(rows) => rows.length ? <ul className="space-y-4">{rows.map((c) => <li key={c.id} className="rounded-control border border-line p-4"><div className="mb-3 flex flex-wrap items-center justify-between gap-2"><strong>{c.display_name}</strong><StatusBadge status={c.enabled ? "active" : "disabled"} /></div><Facts items={[["Protocol", c.protocol === "oidc" ? "OpenID Connect" : "SAML 2.0"], ["Email domain", c.email_domain], ["Provider", c.issuer], ["Default role", ROLE_LABELS[c.default_role]]]} /><p className="mt-4 mb-2 text-xs text-muted">Enter this in your identity provider:</p><div className="space-y-3">{c.callback_url && <CopyField label="Redirect address" value={c.callback_url} />}{c.acs_url && <CopyField label="ACS address" value={c.acs_url} />}{c.entity_id && <CopyField label="Entity ID and metadata" value={c.entity_id} />}</div>{manage && <div className="mt-4"><ConfirmButton title={`Remove ${c.display_name}?`} label="Remove" confirm="Remove" onConfirm={() => drop.mutate(c.id)}>People can no longer sign in this way. They can still use a password if they set one.</ConfirmButton></div>}</li>)}</ul> : <EmptyState icon={KeyRound} title="No connections yet">Verify your domain in LeakWatch first. Then connect Okta, Microsoft Entra ID, Google Workspace or another provider.</EmptyState>}</Loaded>
      {adding && <AddConnection onClose={() => setAdding(false)} />}
    </Card>
  );
}

function AddConnection({ onClose }: { onClose: () => void }) {
  const [f, setF] = useState({ protocol: "oidc", display_name: "", email_domain: "", default_role: "security_analyst", issuer: "", client_id: "", client_secret: "", idp_entity_id: "", idp_sso_url: "", idp_certificate_pem: "" });
  const act = useAct(() => post("/sso/connections", Object.fromEntries(Object.entries(f).filter(([k, v]) => v && (f.protocol === "oidc" ? !k.startsWith("idp_") : !["issuer", "client_id", "client_secret"].includes(k))))), { quiet: true, refresh: ["/sso"], done: "Connection added.", onSuccess: onClose });
  const bind = (k: keyof typeof f) => ({ value: f[k], onChange: (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value }), error: act.error?.field(k) });
  return (
    <Dialog wide title="Add a connection" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <div className="grid gap-4 sm:grid-cols-2"><Input label="Name" required minLength={2} placeholder="Okta" {...bind("display_name")} /><Select label="Protocol" options={[{ value: "oidc", label: "OpenID Connect" }, { value: "saml", label: "SAML 2.0" }]} {...bind("protocol")} /><Input label="Email domain" required placeholder="yourbank.example" hint="Must be verified in LeakWatch." {...bind("email_domain")} /><Select label="Default role" options={["security_analyst", "fraud_analyst", "auditor_readonly"].map((v) => ({ value: v, label: ROLE_LABELS[v] }))} {...bind("default_role")} /></div>
      {f.protocol === "oidc" ? <><Input label="Issuer address" type="url" required {...bind("issuer")} /><Input label="Client ID" required {...bind("client_id")} /><Input label="Client secret" type="password" autoComplete="off" required {...bind("client_secret")} /></> : <><Input label="Provider entity ID" required {...bind("idp_entity_id")} /><Input label="Provider sign-in address" type="url" required {...bind("idp_sso_url")} /><Textarea label="Signing certificate (PEM)" required rows={6} {...bind("idp_certificate_pem")} /></>}
      <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Add</Button>
    </form></Dialog>
  );
}
