import { Select } from "@/components/ui/controls";
import { useApi } from "@/hooks/useApi";
import { can, useSession } from "@/stores/session";
import type { Members } from "@/types";

/** People who can't see the directory may still take work for themselves. */
export function AssigneeSelect({ value, onChange, label = "Assign to", disabled }: { value: string; onChange: (id: string) => void; label?: string; disabled?: boolean }) {
  const me = useSession((s) => s.me);
  const q = useApi<Members>(can(me, "members:read") ? `/organizations/${me!.organization_id}/members` : null);
  const people = q.data?.members.filter((m) => m.status === "active").map((m) => ({ value: m.user_id, label: m.user_id === me?.id ? `${m.full_name} (you)` : m.full_name })) ?? (me ? [{ value: me.id, label: `${me.full_name} (you)` }] : []);
  const known = !value || people.some((p) => p.value === value);
  return <Select label={label} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)} options={[{ value: "", label: "Nobody" }, ...(known ? [] : [{ value, label: "Another member" }]), ...people]} />;
}
