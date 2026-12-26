import { Plus } from "lucide-react";
import { useState } from "react";
import { ago, dateTime, words } from "@/components/format";
import { Button, Checkbox, ConfirmButton, Dialog, Input, Tabs, Textarea } from "@/components/ui/controls";
import { Chip, EmptyState, Loaded, PageHeader, StatusBadge } from "@/components/ui/status";
import { TelemetryTable } from "@/components/ui/TelemetryTable";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useFilters } from "@/hooks/useApi";
import { del, patch, post } from "@/services/api";
import { useOrgId, usePermission, useSession } from "@/stores/session";
import type { Member, Members } from "@/types";
import { ROLE_LABELS } from "./roles";

interface Role { id: string; name: string; display_name: string; description: string; is_system_role: boolean; permissions: string[] }
interface Roles { roles: Role[]; permissions: { code: string; module: string; description: string }[] }
type Tab = "people" | "roles";
const LAST = (me: string | undefined, m: Member) => (m.user_id === me ? " (you)" : "");

export default function UsersPage() {
  const org = useOrgId();
  const me = useSession((s) => s.me);
  const write = usePermission("members:write");
  const f = useFilters(["tab"] as const);
  const tab = (f.values.tab || "people") as Tab;
  const base = `/organizations/${org}`;
  const members = useApi<Members>(`${base}/members`);
  const roles = useApi<Roles>(`${base}/roles`);
  const [modal, setModal] = useState<"" | "invite" | "role">("");
  const [edit, setEdit] = useState<Member | null>(null);
  const cancel = useAct((user: string) => del(`${base}/members/${user}`), { refresh: [base], done: "Removed." });
  const labels = Object.fromEntries((roles.data?.roles ?? []).map((r) => [r.name, r.display_name]));
  const name = (r: string) => labels[r] ?? ROLE_LABELS[r] ?? words(r);
  return (
    <>
      <PageHeader title="Users & RBAC" actions={write && <><Button onClick={() => setModal("role")}>New role</Button><Button tone="primary" onClick={() => setModal("invite")}><Plus aria-hidden className="size-4" />Invite someone</Button></>}>Who can get in, and what each role may do. Every change is in the audit log.</PageHeader>
      <div className="card"><Tabs<Tab> label="People and roles" value={tab} onChange={(t) => f.set("tab", t === "people" ? "" : t)} tabs={[{ id: "people", label: "People" }, { id: "roles", label: "Roles" }]} />
        <div role="tabpanel" aria-label={words(tab)}>
          {tab === "people" && <><TelemetryTable label="Members" rows={members.data?.members ?? []} rowId={(m) => m.user_id} rowLabel={(m) => m.full_name} onRow={write ? (m) => m.user_id !== me?.id && setEdit(m) : undefined} query={members} empty={<EmptyState title="No members" />} columns={[
            { id: "n", header: "Name", accessorKey: "full_name", meta: { className: "min-w-48" }, cell: ({ row: { original: m } }) => <>{m.full_name}{LAST(me?.id, m)}<span className="block break-all text-xs text-muted">{m.email}</span></> }, { id: "r", header: "Roles", cell: ({ row }) => <span className="flex flex-wrap gap-1">{row.original.roles.map((r) => <Chip key={r}>{name(r)}</Chip>)}</span> },
            { id: "m", header: "Two-step sign-in", cell: ({ row }) => <StatusBadge status={row.original.mfa_enabled ? "active" : "pending"} label={row.original.mfa_enabled ? "On" : "Off"} /> }, { id: "s", header: "Status", cell: ({ row }) => <StatusBadge status={row.original.status} /> }, { id: "l", header: "Last sign-in", cell: ({ row }) => <span className="whitespace-nowrap">{row.original.last_login_at ? ago(row.original.last_login_at) : "Never"}</span> },
          ]} />
            {!!members.data?.pending_invites.length && <div className="border-t border-line p-4"><h2 className="mb-3 font-semibold">Waiting to join</h2><ul className="space-y-3">{members.data.pending_invites.map((i) => <li key={i.membership_id} className="flex flex-wrap items-center gap-3"><span className="min-w-0 flex-1 break-all">{i.email}<span className="block text-xs text-muted">{i.roles.map(name).join(", ")}. Link valid until {dateTime(i.expires_at)}</span></span>{write && <Button tone="ghost" busy={cancel.isPending && cancel.variables === i.membership_id} onClick={() => cancel.mutate(i.membership_id)}>Cancel invitation</Button>}</li>)}</ul><p className="mt-3 text-xs text-muted">To send a new link, invite the same address again.</p></div>}</>}
          {tab === "roles" && <Loaded query={roles}>{(r) => <RoleList data={r} />}</Loaded>}
        </div></div>
      {modal === "invite" && <Invite roles={roles.data?.roles ?? []} base={base} onClose={() => setModal("")} />}
      {modal === "role" && roles.data && <NewRole data={roles.data} base={base} onClose={() => setModal("")} />}
      {edit && <EditMember m={edit} roles={roles.data?.roles ?? []} base={base} onClose={() => setEdit(null)} onRemove={() => { cancel.mutate(edit.user_id); setEdit(null); }} />}
    </>
  );
}

function RolePicker({ roles, value, onChange }: { roles: Role[]; value: string[]; onChange: (v: string[]) => void }) {
  return <fieldset><legend className="mb-2 text-xs font-medium text-muted">Roles</legend><div className="space-y-2.5">{roles.filter((r) => r.name !== "platform_super_admin").map((r) => <Checkbox key={r.name} label={r.display_name} hint={r.description} checked={value.includes(r.name)} onChange={(e) => onChange(e.target.checked ? [...value, r.name] : value.filter((v) => v !== r.name))} />)}</div></fieldset>;
}
function Invite({ roles, base, onClose }: { roles: Role[]; base: string; onClose: () => void }) {
  const [f, setF] = useState({ email: "", full_name: "" });
  const [picked, setPicked] = useState(["security_analyst"]);
  const act = useAct(() => post(`${base}/members`, { ...f, role_names: picked }), { quiet: true, refresh: [base], done: "Invitation sent. The link works for 72 hours.", onSuccess: onClose });
  return <Dialog title="Invite someone" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Input label="Work email" type="email" required value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} error={act.error?.field("email")} /><Input label="Full name" required minLength={2} value={f.full_name} onChange={(e) => setF({ ...f, full_name: e.target.value })} /><RolePicker roles={roles} value={picked} onChange={setPicked} /><FormError error={act.error} /><Button type="submit" tone="primary" disabled={!picked.length} busy={act.isPending}>Send invitation</Button></form></Dialog>;
}
function EditMember({ m, roles, base, onClose, onRemove }: { m: Member; roles: Role[]; base: string; onClose: () => void; onRemove: () => void }) {
  const [picked, setPicked] = useState(m.roles);
  const act = useAct((body: object) => patch(`${base}/members/${m.user_id}`, body), { quiet: true, refresh: [base], done: "Member updated.", onSuccess: onClose });
  const changed = [...picked].sort().join() !== [...m.roles].sort().join();
  return (
    <Dialog side title={m.full_name} onClose={onClose}><p className="mb-5 break-all text-muted">{m.email}</p>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate({ role_names: picked }); }}><RolePicker roles={roles} value={picked} onChange={setPicked} /><FormError error={act.error} /><Button type="submit" tone="primary" disabled={!changed || !picked.length} busy={act.isPending}>Save roles</Button><p className="text-xs text-muted">A role change takes effect at once.</p></form>
      <div className="mt-6 flex flex-wrap gap-2 border-t border-line pt-5">{m.status === "active" ? <ConfirmButton title={`Suspend ${m.full_name}?`} label="Suspend" confirm="Suspend" onConfirm={() => act.mutate({ status: "suspended" })}>They are signed out now and cannot sign in to this organisation until you reactivate them.</ConfirmButton> : <Button onClick={() => act.mutate({ status: "active" })}>Reactivate</Button>}<ConfirmButton title={`Remove ${m.full_name}?`} label="Remove" confirm="Remove" onConfirm={onRemove}>They lose access to this organisation. Their past actions stay in the audit log.</ConfirmButton></div>
    </Dialog>
  );
}
function RoleList({ data }: { data: Roles }) {
  const about = Object.fromEntries(data.permissions.map((p) => [p.code, p.description]));
  return <ul>{data.roles.map((r) => <li key={r.id} className="border-b border-line last:border-0"><details className="group"><summary className="cursor-pointer px-4 py-3 hover:bg-elevated"><strong>{r.display_name}</strong>{!r.is_system_role && <span className="ml-2"><Chip>Custom</Chip></span>}<span className="ml-2 text-xs text-muted">{r.permissions.length} permissions</span><span className="block text-muted">{r.description}</span></summary><ul className="grid gap-x-6 gap-y-1.5 px-4 pb-4 text-xs sm:grid-cols-2">{r.permissions.map((p) => <li key={p}><code className="mono">{p}</code> <span className="text-muted">{about[p]}</span></li>)}</ul></details></li>)}</ul>;
}
function NewRole({ data, base, onClose }: { data: Roles; base: string; onClose: () => void }) {
  const [f, setF] = useState({ display_name: "", description: "" });
  const [picked, setPicked] = useState<string[]>([]);
  const mine = useSession((s) => s.me?.permissions ?? []);
  const act = useAct(() => post(`${base}/roles`, { ...f, name: f.display_name.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^[^a-z]+|_+$/g, "").slice(0, 40), permissions: picked }), { quiet: true, refresh: [base], done: "Role created.", onSuccess: onClose });
  return <Dialog wide title="New role" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Input label="Name" required minLength={3} maxLength={40} value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} /><Textarea label="What it is for" rows={2} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /><fieldset><legend className="mb-2 text-xs font-medium text-muted">Permissions. You can only give out what you have.</legend><div className="grid gap-2.5 sm:grid-cols-2">{data.permissions.filter((p) => mine.includes(p.code)).map((p) => <Checkbox key={p.code} label={p.description} hint={<code>{p.code}</code>} checked={picked.includes(p.code)} onChange={(e) => setPicked(e.target.checked ? [...picked, p.code] : picked.filter((x) => x !== p.code))} />)}</div></fieldset><FormError error={act.error} /><Button type="submit" tone="primary" disabled={!picked.length} busy={act.isPending}>Create role</Button></form></Dialog>;
}
