import { useState } from "react";
import { Link } from "react-router";
import { ago, dateTime, num, SEVERITIES, words } from "@/components/format";
import { Button, Dialog, Input, Select, Textarea } from "@/components/ui/controls";
import { JsonBlock } from "@/components/ui/JsonEvidenceDrawer";
import { Chip, Facts, RiskBadge, StatusBadge, SyntheticBadge } from "@/components/ui/status";
import type { Column } from "@/components/ui/TelemetryTable";
import { AssigneeSelect } from "@/features/incidents/AssigneeSelect";
import { useAct } from "@/hooks/useApi";
import { patch, post } from "@/services/api";
import { usePermission } from "@/stores/session";
import type { Task, Vulnerability } from "@/types";

export const KevBadge = () => <span title="In CISA's Known Exploited Vulnerabilities catalogue"><RiskBadge level="critical" label="Exploited (KEV)" /></span>;
export const FINDING_STATUS = [["open", "Open"], ["in_progress", "In progress"], ["resolved", "Resolved"], ["accepted_risk", "Risk accepted"], ["false_positive", "False positive"]].map(([value, label]) => ({ value, label }));
export const FINDING_SEVERITY = SEVERITIES.map((s) => ({ value: s, label: words(s) }));

export const findingColumns = (extra: Column<Vulnerability>[] = []): Column<Vulnerability>[] => [
  { id: "title", header: "Finding", accessorKey: "title", meta: { className: "min-w-64 break-words" } },
  { id: "p", header: "Priority", accessorKey: "priority_score", cell: ({ row }) => <span className="flex flex-wrap gap-1"><RiskBadge level={row.original.severity} score={row.original.priority_score} />{row.original.is_kev_listed && <KevBadge />}</span> },
  ...extra,
  { id: "asset", header: "Asset", accessorKey: "asset_name" },
  { id: "state", header: "Status", accessorKey: "status", cell: ({ row }) => <span className="flex flex-wrap gap-1"><StatusBadge status={row.original.status} />{row.original.is_synthetic && <SyntheticBadge />}</span> },
  { id: "seen", header: "Last seen", accessorKey: "last_detected_at", cell: ({ row }) => <span className="whitespace-nowrap text-muted">{ago(row.original.last_detected_at)}</span> },
];

export function FindingDrawer({ finding: v, base, canEdit, onClose }: { finding: Vulnerability; base: string; canEdit: boolean; onClose: () => void }) {
  const write = usePermission("incidents:write");
  const [status, setStatus] = useState(v.status);
  const [reason, setReason] = useState("");
  const [task, setTask] = useState(false);
  const needs = ["accepted_risk", "false_positive"].includes(status);
  const act = useAct(() => patch(`${base}/${v.id}`, { status, reason: reason || null }), { refresh: ["/api-guardian", "/auditor", "/assets", "/intelligence"], done: "Finding updated.", onSuccess: onClose });
  return (
    <Dialog side title={v.title} onClose={onClose}>
      <div className="mb-4 flex flex-wrap gap-2"><RiskBadge level={v.severity} score={v.priority_score} />{v.is_kev_listed && <KevBadge />}<StatusBadge status={v.status} />{v.is_synthetic && <SyntheticBadge />}</div>
      <h3 className="mb-1 font-semibold">How to fix it</h3><p className="mb-5 break-words whitespace-pre-wrap">{v.remediation_text}</p>
      <Facts items={[
        ["CVE", v.cve_id ? <Link key="c" className="mono text-accent" to={`/intelligence?ioc_type=cve&ioc=${v.cve_id}`}>{v.cve_id}</Link> : undefined], ["OWASP", v.owasp_category ?? undefined], ["CVSS", num(v.cvss_score)],
        ["Package", v.package_name ? <Chip key="p" mono>{v.package_name} {v.installed_version}</Chip> : undefined], ["Fixed in", v.package_name ? v.fixed_version ?? "No fix published" : undefined], ["Endpoint", v.endpoint ? <code key="e" className="mono">{v.endpoint}</code> : undefined],
        ["Asset", <Link key="a" className="text-accent" to={`/assets?asset=${v.asset_id}`}>{v.asset_name ?? "Open asset"}</Link>], ["First seen", dateTime(v.first_detected_at)], ["Last seen", dateTime(v.last_detected_at)],
      ]} />
      {write && <div className="mt-5">{task ? <TaskForm finding={v} onDone={() => setTask(false)} /> : <Button tone="primary" onClick={() => setTask(true)}>Create a fix task</Button>}</div>}
      {canEdit && <form className="mt-5 space-y-3 border-t border-line pt-5" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Select label="Status" value={status} onChange={(e) => setStatus(e.target.value)} options={FINDING_STATUS} />{needs && <Textarea label="Reason" required minLength={10} value={reason} onChange={(e) => setReason(e.target.value)} hint="10 characters or more. It is kept in the audit log." />}<Button type="submit" busy={act.isPending} disabled={status === v.status}>Save status</Button></form>}
      <div className="mt-6"><h3 className="mb-2 font-semibold">Evidence</h3><p className="mb-2 text-xs text-muted">Secrets were removed before this was stored.</p><JsonBlock value={v.evidence_redacted} /></div>
    </Dialog>
  );
}

function TaskForm({ finding: v, onDone }: { finding: Vulnerability; onDone: () => void }) {
  const [form, setForm] = useState({ title: `Fix: ${v.title}`.slice(0, 200), assigned_to: "", due: "" });
  const act = useAct(() => post<Task>("/remediation-tasks", { title: form.title, instructions: v.remediation_text, priority: v.severity === "info" ? "low" : v.severity, vulnerability_id: v.id, asset_id: v.asset_id, assigned_to: form.assigned_to || null, due_at: form.due ? new Date(`${form.due}T18:00:00`).toISOString() : null }), { refresh: ["/remediation-tasks", "/incidents"], done: "Task created. It is in Incidents, under Fix tasks.", onSuccess: onDone });
  return (
    <form className="space-y-3 rounded-control border border-line p-3" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <Input label="Task" required value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
      <div className="grid gap-3 sm:grid-cols-2"><AssigneeSelect value={form.assigned_to} onChange={(assigned_to) => setForm({ ...form, assigned_to })} /><Input label="Due date" type="date" value={form.due} onChange={(e) => setForm({ ...form, due: e.target.value })} /></div>
      <div className="flex gap-2"><Button type="submit" tone="primary" busy={act.isPending}>Create task</Button><Button onClick={onDone}>Cancel</Button></div>
    </form>
  );
}
