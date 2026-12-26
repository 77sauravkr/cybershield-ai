import { Fingerprint, MonitorSmartphone } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router";
import { ago, dateTime } from "@/components/format";
import { Button, ConfirmButton, Dialog, Input, LinkButton } from "@/components/ui/controls";
import { Card, Facts, Loaded, PageHeader, StatusBadge } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import { createPasskey, passkeysWork, type CreateOptions } from "@/features/auth/webauthn";
import { useAct, useApi } from "@/hooks/useApi";
import { del, post } from "@/services/api";
import { useSession } from "@/stores/session";

interface Session { id: string; ip_address: string | null; user_agent: string | null; last_active_at: string; current: boolean }
interface Passkey { id: string; label: string; created_at: string; last_used_at: string | null }

export function device(agent: string | null): string {
  if (!agent) return "Unknown device";
  const browser = /Edg\//.test(agent) ? "Edge" : /OPR\//.test(agent) ? "Opera" : /Firefox\//.test(agent) ? "Firefox" : /Chrome\//.test(agent) ? "Chrome" : /Safari\//.test(agent) ? "Safari" : agent.split(/[/ ]/)[0].slice(0, 30);
  const system = /iPhone|iPad/.test(agent) ? "iOS" : /Android/.test(agent) ? "Android" : /Windows/.test(agent) ? "Windows" : /Mac OS X/.test(agent) ? "macOS" : /Linux/.test(agent) ? "Linux" : "";
  return system ? `${browser} on ${system}` : browser;
}

export default function AccountPage() {
  const { me, signOut, reload } = useSession();
  const navigate = useNavigate();
  const sessions = useApi<Session[]>("/auth/sessions");
  const end = useAct((id: string) => del(`/auth/sessions/${id}`), { refresh: ["/auth/sessions"], done: "Signed out on that device." });
  const [off, setOff] = useState(false);
  if (!me) return null;
  return (
    <div className="max-w-4xl space-y-4">
      <PageHeader title="Your account" />
      <Card title="Profile"><Facts items={[["Name", me.full_name], ["Email", me.email], ["Last sign-in", me.last_login_at ? dateTime(me.last_login_at) : "—"]]} /><div className="mt-4"><LinkButton to="/forgot-password">Change password</LinkButton></div></Card>
      <Card title="Two-step sign-in" action={<StatusBadge status={me.mfa_enabled ? "active" : "pending"} label={me.mfa_enabled ? "On" : "Off"} />}>
        {me.mfa_enabled ? <><p className={me.backup_codes_left < 3 ? "text-medium" : "text-muted"}>{me.backup_codes_left} backup codes left.{me.backup_codes_left < 3 && " Turn two-step sign-in off and on again to get new ones."}</p><Button className="mt-4" onClick={() => setOff(true)}>Turn off</Button></> : <><p className="mb-4 text-muted">Add a code from your phone, so a stolen password is not enough.</p><Button tone="primary" onClick={() => navigate("/mfa-setup")}>Set up</Button></>}
      </Card>
      <Passkeys mfa={me.mfa_enabled} />
      <Card title="Where you are signed in" flush action={<ConfirmButton trigger="ghost" title="Sign out everywhere?" label="Sign out everywhere" confirm="Sign out everywhere" onConfirm={() => void signOut(true).then(() => navigate("/login"))}>This ends every session, including this one.</ConfirmButton>}>
        <Loaded query={sessions}>{(rows) => <ul>{rows.map((s) => <li key={s.id} className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-3 last:border-0"><MonitorSmartphone aria-hidden className="size-5 text-muted" /><div className="min-w-0 flex-1"><p>{device(s.user_agent)}{s.current && " (this one)"}</p><p className="text-xs text-muted">{s.ip_address ?? "Unknown address"} · active {ago(s.last_active_at)}</p></div>{!s.current && <Button busy={end.isPending && end.variables === s.id} onClick={() => end.mutate(s.id)}>Sign out</Button>}</li>)}</ul>}</Loaded>
      </Card>
      {off && <TurnOff onClose={() => setOff(false)} onDone={() => { setOff(false); void reload().catch(() => undefined); }} />}
    </div>
  );
}

function TurnOff({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [code, setCode] = useState("");
  const act = useAct(() => post("/auth/mfa/disable", /^\d{6}$/.test(code) ? { totp_code: code } : { backup_code: code }), { quiet: true, done: "Two-step sign-in is off.", onSuccess: onDone });
  return <Dialog title="Turn off two-step sign-in" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Input label="6-digit code or a backup code" required autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value.trim())} /><FormError error={act.error} /><Button type="submit" tone="danger" busy={act.isPending}>Turn off</Button></form></Dialog>;
}

function Passkeys({ mfa }: { mfa: boolean }) {
  const q = useApi<Passkey[]>("/auth/passkeys");
  const [label, setLabel] = useState("");
  const add = useAct(async () => {
    const options = await post<CreateOptions>("/auth/passkeys/register/options");
    let credential;
    try { credential = await createPasskey(options); } catch { throw Object.assign(new Error("The passkey was not created. You cancelled, or this device refused."), { field: () => undefined }); }
    return post("/auth/passkeys/register/verify", { label: label || "Passkey", credential });
  }, { refresh: ["/auth/passkeys"], done: "Passkey added.", onSuccess: () => setLabel("") });
  const drop = useAct((id: string) => del(`/auth/passkeys/${id}`), { refresh: ["/auth/passkeys"], done: "Passkey removed." });
  return (
    <Card title="Passkeys and security keys">
      <p className="mb-4 text-muted">Use a fingerprint, face or security key instead of typing a code after your password.</p>
      <Loaded query={q} rows={1}>{(rows) => <ul className="space-y-3">{rows.map((k) => <li key={k.id} className="flex flex-wrap items-center gap-3"><Fingerprint aria-hidden className="size-5 text-accent" /><div className="min-w-0 flex-1"><p className="break-words">{k.label}</p><p className="text-xs text-muted">Added {dateTime(k.created_at)}{k.last_used_at ? `, used ${ago(k.last_used_at)}` : ""}</p></div><ConfirmButton title={`Remove ${k.label}?`} label="Remove" confirm="Remove" onConfirm={() => drop.mutate(k.id)}>You can no longer sign in with it.</ConfirmButton></li>)}</ul>}</Loaded>
      {!mfa ? <p className="mt-3 text-muted">Turn on two-step sign-in first.</p> : passkeysWork() ? <form className="mt-4 flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); add.mutate(undefined); }}><Input label="Name of this device" placeholder="Work laptop" maxLength={80} value={label} onChange={(e) => setLabel(e.target.value)} /><Button type="submit" busy={add.isPending}>Add a passkey</Button></form> : <p className="mt-3 text-muted">This browser does not support passkeys.</p>}
    </Card>
  );
}
