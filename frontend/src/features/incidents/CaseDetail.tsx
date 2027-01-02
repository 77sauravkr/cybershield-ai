import { ArrowLeft, Download, FileUp, Plus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { ago, dateTime, engineName, SEVERITIES, words } from "@/components/format";
import { Button, Checkbox, Dialog, Input, LinkButton, Select, Tabs, Textarea } from "@/components/ui/controls";
import { IncidentTimeline } from "@/components/ui/IncidentTimeline";
import { JsonEvidenceDrawer } from "@/components/ui/JsonEvidenceDrawer";
import { Card, Chip, EmptyState, Facts, Loaded, RiskBadge, StatusBadge, SyntheticBadge } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useList } from "@/hooks/useApi";
import { get, patch, post } from "@/services/api";
import { usePermission, useSession } from "@/stores/session";
import type { Evidence, IncidentDetail } from "@/types";
import { AssigneeSelect } from "./AssigneeSelect";
import { BriefCard } from "./BriefCard";
import { RegulatoryClock } from "./Countdown";
import { TaskTable } from "./TaskTable";

const NEXT: Record<string, string> = { triaging: "Start triage", investigating: "Start investigation", contained: "Mark contained", resolved: "Mark resolved" };
const REFRESH = ["/incidents", "/intelligence", "/remediation-tasks"];
type Tab = "timeline" | "evidence" | "tasks" | "containment";

export function CaseDetail({ id, onBack }: { id: string; onBack: () => void }) {
  const q = useApi<IncidentDetail>(`/incidents/${id}`);
  return <div className="min-w-0"><Button tone="ghost" className="mb-2 xl:hidden" onClick={onBack}><ArrowLeft aria-hidden className="size-4" />All cases</Button><Loaded query={q} rows={8}>{(i) => <Detail i={i} />}</Loaded></div>;
}

function Detail({ i }: { i: IncidentDetail }) {
  const me = useSession((s) => s.me);
  const write = usePermission("incidents:write");
  const assign = usePermission("incidents:assign");
  const close = usePermission("incidents:close");
  const [tab, setTab] = useState<Tab>("timeline");
  const [modal, setModal] = useState<"" | "close" | "note" | "file" | "severity" | "task">("");
  const [evidence, setEvidence] = useState<Evidence | null>(null);
  const move = useAct((status: string) => patch(`/incidents/${i.id}/status`, { status, expected_version: i.version }), { refresh: REFRESH });
  const own = useAct((assignee: string) => patch(`/incidents/${i.id}/assign`, { assignee_id: assignee || null, expected_version: i.version }), { refresh: REFRESH, done: "Owner updated." });
  const fetchFile = useAct(async (e: Evidence) => { const { download_url } = await get<{ download_url: string }>(`/incidents/${i.id}/evidence/${e.id}/download`); location.assign(download_url); });
  const files = i.evidence;
  return (
    <div className="space-y-4">
      <div className="card p-5">
        <div className="flex flex-wrap items-center gap-2"><span className="mono text-muted">{i.incident_number}</span><RiskBadge level={i.priority} label={`${i.priority} ${words(i.severity)}`} /><StatusBadge status={i.status} />{i.is_synthetic && <SyntheticBadge />}{i.correlation_confidence != null && <Chip>{i.correlation_rule}, {Math.round(i.correlation_confidence * 100)}% confidence</Chip>}</div>
        <h2 className="mt-3 text-lg font-semibold break-words">{i.title}</h2><p className="mt-1.5 break-words text-muted">{i.summary}</p>
        <div className="mt-4"><RegulatoryClock incident={i} /></div>
        {write && <div className="mt-4 flex flex-wrap items-end gap-2">
          {i.allowed_next.filter((s) => s !== "closed").map((s) => <Button key={s} tone="primary" busy={move.isPending} onClick={() => move.mutate(s)}>{i.status === "closed" ? "Reopen" : NEXT[s]}</Button>)}
          {close && i.allowed_next.includes("closed") && <Button onClick={() => setModal("close")}>Close case</Button>}
          {!i.assigned_to && i.status !== "closed" && me && <Button busy={own.isPending} onClick={() => own.mutate(me.id)}>Take this case</Button>}
          {i.status !== "closed" && <Button onClick={() => setModal("severity")}>Change severity</Button>}
        </div>}
        <div className="mt-5 grid gap-5 border-t border-line pt-4 md:grid-cols-2">
          <div>{assign && i.status !== "closed" ? <AssigneeSelect label="Owner" value={i.assigned_to ?? ""} disabled={own.isPending} onChange={(v) => own.mutate(v)} /> : <Facts items={[["Owner", i.assignee_name ?? "Nobody"]]} />}</div>
          <Facts items={[["Opened", `${dateTime(i.created_at)} (${ago(i.created_at)})`], ["Account", i.primary_entity ? <code key="e" className="mono break-all">{i.primary_entity}</code> : undefined], ["Asset", i.asset_id ? <Link key="a" className="text-accent" to={`/assets?asset=${i.asset_id}`}>Open asset</Link> : undefined], ["Closed as", i.closing_disposition ? words(i.closing_disposition) : undefined], ["Resolution", i.resolution_summary ?? undefined]]} />
        </div>
        <div className="mt-4 flex flex-wrap gap-2">{i.primary_entity && <LinkButton tone="ghost" to={`/intelligence?entity=${encodeURIComponent(i.primary_entity)}`}>Show links</LinkButton>}{i.pivots.map((p) => <LinkButton key={p.href} tone="ghost" to={p.href}>{p.label}</LinkButton>)}</div>
      </div>
      <BriefCard incidentId={i.id} />
      <div className="card">
        <Tabs<Tab> label="Case content" value={tab} onChange={setTab} tabs={[{ id: "timeline", label: "Timeline" }, { id: "evidence", label: `Evidence (${files.length})` }, { id: "tasks", label: `Fix tasks (${i.tasks.length})` }, { id: "containment", label: "Containment" }]} />
        <div role="tabpanel" aria-label={words(tab)}>
          {tab === "timeline" && <div className="p-5">{write && i.status !== "closed" && <Button className="mb-5" onClick={() => setModal("note")}><Plus aria-hidden className="size-4" />Add note</Button>}<IncidentTimeline items={i.timeline} onOpen={(t) => setEvidence(i.evidence.find((e) => e.title === t.title) ?? null)} /></div>}
          {tab === "evidence" && <>{write && i.status !== "closed" && <div className="p-4"><Button onClick={() => setModal("file")}><FileUp aria-hidden className="size-4" />Attach a file</Button></div>}{files.length ? <ul>{files.map((e) => <li key={e.id} className="flex flex-wrap items-center gap-3 border-t border-line px-4 py-3"><button type="button" className="min-w-0 flex-1 basis-56 text-left break-words hover:text-accent" onClick={() => setEvidence(e)}>{e.title}<span className="block text-xs text-muted">{e.metadata.engine ? engineName(e.metadata.engine as string) : words(e.evidence_type)} · {e.added_by} · {dateTime(e.created_at)}</span>{e.sha256_digest && <span className="mono block truncate text-muted">SHA-256 {e.sha256_digest}</span>}</button>{e.has_file && <Button busy={fetchFile.isPending} onClick={() => fetchFile.mutate(e)}><Download aria-hidden className="size-4" />Download</Button>}</li>)}</ul> : <EmptyState title="No evidence yet" />}</>}
          {tab === "tasks" && <>{write && <div className="p-4"><Button onClick={() => setModal("task")}><Plus aria-hidden className="size-4" />Add a task</Button></div>}<TaskTable incidentId={i.id} /></>}
          {tab === "containment" && <Containment incident={i} />}
        </div>
      </div>
      {modal === "close" && <CloseCase i={i} onClose={() => setModal("")} />}
      {(modal === "note" || modal === "file") && <AddEvidence i={i} file={modal === "file"} onClose={() => setModal("")} />}
      {modal === "severity" && <ChangeSeverity i={i} onClose={() => setModal("")} />}
      {modal === "task" && <AddTask i={i} onClose={() => setModal("")} />}
      {evidence && <JsonEvidenceDrawer title={evidence.title} value={evidence} onClose={() => setEvidence(null)} />}
    </div>
  );
}

function CloseCase({ i, onClose }: { i: IncidentDetail; onClose: () => void }) {
  const [f, setF] = useState({ how: "", summary: "", override: "", suppress: false });
  const act = useAct(() => post(`/incidents/${i.id}/close`, { expected_version: i.version, closing_disposition: f.how || null, resolution_summary: f.summary, override_reason: f.override || null, suppress_rule_hours: f.how === "false_positive" && f.suppress ? 24 : null }), { quiet: true, refresh: REFRESH, done: "Case closed.", onSuccess: onClose });
  const pending = act.error?.code === "CRITICAL_TASKS_OPEN" || !!f.override;
  return <Dialog title="Close this case" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
    <Select label="How did it end?" required value={f.how} onChange={(e) => setF({ ...f, how: e.target.value })} error={act.error?.field("closing_disposition") && "Choose one."} options={[{ value: "", label: "Choose one" }, { value: "true_positive_contained", label: "Real incident, contained" }, { value: "false_positive", label: "False positive" }, { value: "benign_activity", label: "Real but harmless activity" }, { value: "duplicate", label: "Duplicate of another case" }]} />
    <Textarea label="What happened and what was done" required minLength={20} value={f.summary} onChange={(e) => setF({ ...f, summary: e.target.value })} hint="At least 20 characters. It goes into the closure report." />
    {f.how === "false_positive" && <Checkbox label="Silence this rule for this account for 24 hours" checked={f.suppress} onChange={(e) => setF({ ...f, suppress: e.target.checked })} />}
    {pending && <Textarea label="Why close with critical tasks open?" required minLength={10} value={f.override} onChange={(e) => setF({ ...f, override: e.target.value })} />}
    <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Close case</Button>
  </form></Dialog>;
}

function AddEvidence({ i, file, onClose }: { i: IncidentDetail; file: boolean; onClose: () => void }) {
  const [title, setTitle] = useState("");
  const [text, setText] = useState("");
  const [upload, setUpload] = useState<File | null>(null);
  const act = useAct(() => {
    if (!file) return post(`/incidents/${i.id}/evidence`, { evidence_type: "note", title: title || text.slice(0, 80), description: text });
    const form = new FormData();
    form.set("file", upload!);
    if (title) form.set("title", title);
    if (text) form.set("description", text);
    return post(`/incidents/${i.id}/evidence`, form);
  }, { quiet: true, refresh: REFRESH, done: file ? "File attached." : "Note added.", onSuccess: onClose });
  return <Dialog title={file ? "Attach a file" : "Add a note"} onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
    {file && <Input label="File" type="file" required accept=".json,.txt,.csv,.png,.pdf,.log" onChange={(e) => setUpload(e.target.files?.[0] ?? null)} hint="JSON, text, CSV, log, PNG or PDF, up to 10 MB. A SHA-256 is saved with it." />}
    <Input label="Title" maxLength={200} value={title} onChange={(e) => setTitle(e.target.value)} hint="Optional" /><Textarea label={file ? "Description" : "Note"} required={!file} rows={5} value={text} onChange={(e) => setText(e.target.value)} hint="Do not paste card numbers or passwords." />
    <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Save</Button>
  </form></Dialog>;
}

function ChangeSeverity({ i, onClose }: { i: IncidentDetail; onClose: () => void }) {
  const [severity, setSeverity] = useState<string>(i.severity);
  const [reason, setReason] = useState("");
  const act = useAct(() => patch(`/incidents/${i.id}/severity`, { severity, reason, expected_version: i.version }), { quiet: true, refresh: REFRESH, done: "Severity updated.", onSuccess: onClose });
  return <Dialog title="Change severity" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Select label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)} options={SEVERITIES.map((s) => ({ value: s, label: words(s) }))} /><Textarea label="Reason" required minLength={5} value={reason} onChange={(e) => setReason(e.target.value)} /><FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending} disabled={severity === i.severity}>Save</Button></form></Dialog>;
}

function AddTask({ i, onClose }: { i: IncidentDetail; onClose: () => void }) {
  const [f, setF] = useState({ title: "", instructions: "", priority: "high", assigned_to: "" });
  const act = useAct(() => post("/remediation-tasks", { ...f, assigned_to: f.assigned_to || null, incident_id: i.id, asset_id: i.asset_id }), { quiet: true, refresh: REFRESH, done: "Task added.", onSuccess: onClose });
  return <Dialog title="Add a task" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Input label="Task" required minLength={3} value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} /><Textarea label="Instructions" required value={f.instructions} onChange={(e) => setF({ ...f, instructions: e.target.value })} /><div className="grid gap-4 sm:grid-cols-2"><Select label="Priority" value={f.priority} onChange={(e) => setF({ ...f, priority: e.target.value })} options={SEVERITIES.map((s) => ({ value: s, label: words(s) }))} /><AssigneeSelect value={f.assigned_to} onChange={(assigned_to) => setF({ ...f, assigned_to })} /></div><FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Add task</Button></form></Dialog>;
}

interface Action { id: string; playbook: string; playbook_label: string; target_ref: string; target_label: string; justification: string; status: string; requested_by: string; expires_at: string; created_at: string; result: Record<string, unknown> | null }
function Containment({ incident: i }: { incident: IncidentDetail }) {
  const me = useSession((s) => s.me);
  const request = usePermission("soar:request");
  const approve = usePermission("soar:approve");
  const reads = usePermission("integrations:read");
  const list = useList<Action>(`/soar/actions?incident_id=${i.id}`);
  const playbooks = useApi<{ code: string; label: string; target: string; providers: string[] }[]>("/soar/playbooks");
  const hooks = useApi<{ id: string; display_name: string; provider_name: string }[]>(reads ? "/integrations" : null);
  const [f, setF] = useState({ playbook: "revoke_sessions", target_ref: i.primary_entity ?? "", justification: "", integration_id: "" });
  const play = playbooks.data?.find((p) => p.code === f.playbook);
  const tools = hooks.data?.filter((h) => playbooks.data?.some((p) => p.providers.includes(h.provider_name))) ?? [];
  const usable = tools.filter((h) => play?.providers.includes(h.provider_name));
  const ask = useAct(() => post("/soar/actions", { ...f, integration_id: usable.find((h) => h.id === f.integration_id)?.id ?? usable[0]?.id, incident_id: i.id }), { quiet: true, refresh: ["/soar", "/incidents"], done: "Request sent. A second person must approve it." });
  const decide = useAct((x: { id: string; decision: string }) => post(`/soar/actions/${x.id}/decision`, { decision: x.decision }), { refresh: ["/soar", "/incidents"] });
  const target = play?.target ?? "target";
  return (
    <div className="space-y-5 p-5">
      <p className="text-muted">Containment runs in your own systems: through a signed webhook, or directly in the tools you connected. One person asks and a different person approves. Requests expire after 4 hours.</p>
      {list.rows.length > 0 && <ul className="space-y-3">{list.rows.map((a) => <li key={a.id} className="rounded-control border border-line p-3"><div className="flex flex-wrap items-center gap-2"><strong>{a.playbook_label}</strong><code className="mono break-all">{a.target_label}</code><StatusBadge status={a.status} /></div><p className="mt-1 text-muted">{a.justification}</p>{["pending", "pending_approval", "requested"].includes(a.status) && approve && (a.requested_by === me?.id ? <p className="mt-2 text-xs text-medium">You asked for this, so someone else must approve it.</p> : <div className="mt-3 flex gap-2"><Button tone="danger" busy={decide.isPending} onClick={() => decide.mutate({ id: a.id, decision: "approve" })}>Approve and run</Button><Button onClick={() => decide.mutate({ id: a.id, decision: "reject" })}>Reject</Button></div>)}</li>)}</ul>}
      {request && i.status !== "closed" && (tools.length || !reads ? <Card title="Request an action"><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); ask.mutate(undefined); }}><div className="grid gap-4 sm:grid-cols-2"><Select label="Action" value={f.playbook} onChange={(e) => setF({ ...f, playbook: e.target.value })} options={(playbooks.data ?? []).map((p) => ({ value: p.code, label: p.label }))} /><Input label={`Which ${target}`} required value={f.target_ref} onChange={(e) => setF({ ...f, target_ref: e.target.value })} /></div>{usable.length > 1 && <Select label="Send to" value={f.integration_id} onChange={(e) => setF({ ...f, integration_id: e.target.value })} options={usable.map((h) => ({ value: h.id, label: h.display_name }))} />}<Textarea label="Why it is needed" required minLength={20} value={f.justification} onChange={(e) => setF({ ...f, justification: e.target.value })} />{reads && !usable.length && <p className="text-medium">None of your connected tools can do this.</p>}<FormError error={ask.error} /><Button type="submit" tone="primary" busy={ask.isPending} disabled={!usable.length}>Ask for approval</Button></form></Card> : <EmptyState title="No containment tool" action={<LinkButton to="/integrations">Open integrations</LinkButton>}>Connect a containment webhook, your identity provider or your firewall first.</EmptyState>)}
    </div>
  );
}
