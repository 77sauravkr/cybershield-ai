import clsx from "clsx";
import { useEffect, useMemo, useState, type KeyboardEvent } from "react";
import { useNavigate } from "react-router";
import { ALL_ITEMS } from "@/app/nav";
import { Dialog } from "@/components/ui/controls";
import { useApi } from "@/hooks/useApi";
import { can, useSession } from "@/stores/session";

interface Hit { kind: string; id: string; label: string; href: string }

/** Recognises an indicator so the lookup page opens with the right type. */
export function iocType(text: string): string | null {
  if (/^CVE-\d{4}-\d{4,7}$/i.test(text)) return "cve";
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(text) || (/^[0-9a-f:]{3,45}$/i.test(text) && text.includes(":"))) return "ip";
  if (/^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(text)) return "hash";
  return /^([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i.test(text) ? "domain" : null;
}

export function CommandSearch({ onClose }: { onClose: () => void }) {
  const [text, setText] = useState("");
  const [asked, setAsked] = useState("");
  const [at, setAt] = useState(0);
  const me = useSession((s) => s.me);
  const navigate = useNavigate();
  useEffect(() => {
    const t = setTimeout(() => setAsked(text.trim()), 200);
    return () => clearTimeout(t);
  }, [text]);
  const found = useApi<Hit[]>(asked.length >= 2 ? `/intelligence/search?q=${encodeURIComponent(asked)}` : null, { placeholderData: (old) => old });
  const hits = useMemo<Hit[]>(() => {
    const t = text.trim().toLowerCase();
    const pages = ALL_ITEMS.filter((i) => (!i.permission || can(me, i.permission)) && i.label.toLowerCase().includes(t)).map((i) => ({ kind: "Page", id: i.path, label: i.label, href: i.path }));
    const type = iocType(text.trim());
    const ioc = type ? [{ kind: "Look up", id: "ioc", label: `Threat intelligence for ${text.trim()}`, href: `/intelligence?ioc_type=${type}&ioc=${encodeURIComponent(text.trim())}` }] : [];
    return [...ioc, ...(t.length >= 2 ? found.data ?? [] : []), ...pages.slice(0, t ? 6 : 20)];
  }, [text, found.data, me]);
  useEffect(() => setAt(0), [text]);
  const open = (hit?: Hit) => {
    if (!hit) return;
    onClose();
    navigate(hit.href);
  };
  const keys = (e: KeyboardEvent) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const next = (at + (e.key === "ArrowDown" ? 1 : -1) + hits.length) % Math.max(1, hits.length);
      setAt(next);
      document.getElementById(`hit-${next}`)?.scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter") {
      e.preventDefault();
      open(hits[at]);
    }
  };
  return (
    <Dialog title="Search" onClose={onClose}>
      <input
        // eslint-disable-next-line jsx-a11y/no-autofocus
        autoFocus role="combobox" aria-label="Search" aria-expanded aria-controls="hits" aria-activedescendant={hits[at] ? `hit-${at}` : undefined} autoComplete="off" value={text} onChange={(e) => setText(e.target.value)} onKeyDown={keys} placeholder="Case, asset, account, IP, domain or CVE" className="field"
      />
      <ul id="hits" role="listbox" aria-label="Results" className="mt-3 max-h-80 overflow-y-auto">
        {hits.map((h, i) => (
          // eslint-disable-next-line jsx-a11y/click-events-have-key-events
          <li key={`${h.kind}:${h.id}`} id={`hit-${i}`} role="option" aria-selected={i === at} onClick={() => open(h)} onMouseMove={() => setAt(i)} className={clsx("flex cursor-pointer items-center gap-3 rounded px-3 py-2", i === at && "bg-line")}>
            <span className="w-20 shrink-0 text-xs text-muted">{h.kind}</span><span className="min-w-0 truncate">{h.label}</span>
          </li>
        ))}
      </ul>
      {!hits.length && <p role="status" className="py-6 text-center text-muted">{found.isFetching ? "Searching…" : found.error ? found.error.message : "No matches."}</p>}
    </Dialog>
  );
}
