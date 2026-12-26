import { useEffect } from "react";
import { Select } from "@/components/ui/controls";
import { words } from "@/components/format";
import { useApi } from "@/hooks/useApi";
import type { Asset } from "@/types";

export function AssetSelect({ value, onChange, types, label = "Asset", optional }: { value: string; onChange: (id: string) => void; types?: string[]; label?: string; optional?: string }) {
  const q = useApi<Asset[]>("/assets?limit=200");
  const list = (q.data ?? []).filter((a) => !types || types.includes(a.asset_type));
  const first = list[0]?.id;
  useEffect(() => { if (!optional && !value && first) onChange(first); }, [optional, value, first, onChange]);
  return <Select label={label} required={!optional} value={value} onChange={(e) => onChange(e.target.value)} hint={q.isSuccess && !list.length ? "Add an asset first, under Assets & ASM." : undefined} options={[...(optional ? [{ value: "", label: optional }] : list.length ? [] : [{ value: "", label: q.isPending ? "Loading…" : "No matching assets" }]), ...list.map((a) => ({ value: a.id, label: `${a.name} (${words(a.asset_type)})` }))]} />;
}
