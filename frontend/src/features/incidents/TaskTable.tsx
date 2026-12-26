import { useState } from "react";
import { day, words } from "@/components/format";
import { Button, Dialog, Input, Select } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { EmptyState, RiskBadge, StatusBadge } from "@/components/ui/status";
import { TelemetryTable } from "@/components/ui/TelemetryTable";
import { useAct, useList } from "@/hooks/useApi";
import { patch, query } from "@/services/api";
import { usePermission } from "@/stores/session";
import type { Task } from "@/types";
import { AssigneeSelect } from "./AssigneeSelect";

const STATES = ["todo", "in_progress", "blocked", "done", "cancelled"].map((v) => ({ value: v, label: words(v) }));

export function TaskTable({ incidentId }: { incidentId?: string }) {
  const [f, setF] = useState<Record<string, string>>({ status: "", priority: "" });
  const [open, setOpen] = useState<Task | null>(null);
  const list = useList<Task>(`/remediation-tasks${query({ ...f, incident_id: incidentId, limit: 50 })}`);
  return (
    <>
      {!incidentId && <div className="px-4 pt-4"><FilterToolbar values={f} onChange={(n, v) => setF({ ...f, [n]: v })} onClear={() => setF({ status: "", priority: "" })} facets={[{ name: "status", label: "Status", options: STATES }, { name: "priority", label: "Priority", options: ["critical", "high", "medium", "low"].map((v) => ({ value: v, label: words(v) })) }]} /></div>}
      <TelemetryTable label="Fix tasks" rows={list.rows} rowId={(t) => t.id} rowLabel={(t) => t.title} onRow={setOpen} query={list} empty={<EmptyState title="No tasks">Create one from a finding or a case.</EmptyState>} columns={[
        { id: "t", header: "Task", accessorKey: "title", meta: { className: "min-w-56 break-words" } }, { id: "p", header: "Priority", accessorKey: "priority", cell: ({ row }) => <RiskBadge level={row.original.priority} /> }, { id: "s", header: "Status", accessorKey: "status", cell: ({ row }) => <StatusBadge status={row.original.status} /> },
        { id: "a", header: "Owner", accessorKey: "assignee_name", cell: ({ row }) => row.original.assignee_name ?? "Nobody" }, { id: "d", header: "Due", accessorKey: "due_at", cell: ({ row }) => <span className={row.original.overdue ? "font-medium text-[#fb7185]" : ""}>{day(row.original.due_at)}{row.original.overdue ? " (late)" : ""}</span> },
      ]} />
      {open && <TaskDrawer task={open} onClose={() => setOpen(null)} />}
    </>
  );
}

function TaskDrawer({ task: t, onClose }: { task: Task; onClose: () => void }) {
  const write = usePermission("incidents:write");
  const [form, setForm] = useState({ status: t.status, assigned_to: t.assigned_to ?? "", due: t.due_at?.slice(0, 10) ?? "" });
  const act = useAct(() => patch(`/remediation-tasks/${t.id}`, { status: form.status, ...(form.assigned_to !== (t.assigned_to ?? "") ? { assigned_to: form.assigned_to || null } : {}), ...(form.due && form.due !== t.due_at?.slice(0, 10) ? { due_at: new Date(`${form.due}T18:00:00`).toISOString() } : {}) }), { refresh: ["/remediation-tasks", "/incidents"], done: "Task updated.", onSuccess: onClose });
  return (
    <Dialog side title={t.title} onClose={onClose}>
      <div className="mb-4 flex gap-2"><RiskBadge level={t.priority} /><StatusBadge status={t.status} /></div><p className="mb-6 break-words whitespace-pre-wrap">{t.instructions}</p>
      {write && <form className="space-y-4 border-t border-line pt-5" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Select label="Status" value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })} options={STATES} /><AssigneeSelect value={form.assigned_to} onChange={(assigned_to) => setForm({ ...form, assigned_to })} /><Input label="Due date" type="date" value={form.due} onChange={(e) => setForm({ ...form, due: e.target.value })} /><Button type="submit" tone="primary" busy={act.isPending}>Save</Button></form>}
    </Dialog>
  );
}
