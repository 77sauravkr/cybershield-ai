import { Search, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "./controls";

export interface Facet { name: string; label: string; options: { value: string; label: string }[]; all?: string }

/** One row of filters above the content they change. The caller keeps the values in the address bar. */
export function FilterToolbar({ facets, values, onChange, onClear, search, toggles = [] }: {
  facets: Facet[]; values: Record<string, string>; onChange: (name: string, value: string) => void; onClear: () => void;
  search?: { name: string; label: string }; toggles?: { name: string; label: string }[];
}) {
  const current = search ? values[search.name] ?? "" : "";
  const [text, setText] = useState(current);
  useEffect(() => setText(current), [current]);
  useEffect(() => {
    if (!search || text === current) return;
    const t = setTimeout(() => onChange(search.name, text.trim()), 350);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);
  const active = Object.values(values).some(Boolean);
  return (
    <div role="group" aria-label="Filters" className="mb-4 flex flex-wrap items-center gap-2">
      {search && (
        <div className="relative w-full sm:w-64">
          <Search aria-hidden className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted" />
          <input type="search" aria-label={search.label} placeholder={search.label} value={text} onChange={(e) => setText(e.target.value)} className="field pl-8" />
        </div>
      )}
      {facets.map((f) => (
        <select key={f.name} aria-label={f.label} value={values[f.name] ?? ""} onChange={(e) => onChange(f.name, e.target.value)} className="field w-auto">
          <option value="">{f.all ?? `${f.label}: all`}</option>
          {f.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
      ))}
      {toggles.map((t) => (
        <button key={t.name} type="button" aria-pressed={values[t.name] === "true"} onClick={() => onChange(t.name, values[t.name] === "true" ? "" : "true")} className="min-h-9 rounded-control border border-line-strong px-3 py-1.5 text-sm aria-pressed:border-accent aria-pressed:bg-accent/14 aria-pressed:text-accent">{t.label}</button>
      ))}
      {active && <Button tone="ghost" onClick={onClear}><X aria-hidden className="size-4" />Clear</Button>}
    </div>
  );
}
