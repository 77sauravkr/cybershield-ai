import { useEffect, useState, type ReactNode } from "react";
import { CopyButton, Dialog } from "./controls";

const TOKEN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;

/** Colours JSON as text nodes. Nothing is ever turned into markup, so hostile log lines stay text. */
export function highlight(json: string): ReactNode[] {
  const out: ReactNode[] = [];
  let at = 0;
  for (const m of json.matchAll(TOKEN)) {
    if (m.index > at) out.push(json.slice(at, m.index));
    const tone = m[2] ? "text-[#7dd3fc]" : m[1] ? "text-[#6ee7b7]" : m[3] ? "text-[#c4b5fd]" : "text-[#fcd34d]";
    out.push(<span key={m.index} className={tone}>{m[1] ?? m[0]}</span>);
    if (m[2]) out.push(m[2]);
    at = m.index + m[0].length;
  }
  out.push(json.slice(at));
  return out;
}

export function JsonBlock({ value }: { value: unknown }) {
  const text = JSON.stringify(value, null, 2) ?? "null";
  const [sha, setSha] = useState("");
  useEffect(() => {
    let live = true;
    void crypto.subtle?.digest("SHA-256", new TextEncoder().encode(text)).then((d) => {
      if (live) setSha([...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join(""));
    });
    return () => { live = false; };
  }, [text]);
  return (
    <div>
      <div className="mb-2 flex items-center justify-between gap-2">
        <span className="mono min-w-0 truncate text-muted" title={sha}>SHA-256 {sha ? `${sha.slice(0, 16)}…` : "…"}</span>
        <CopyButton value={text} label="Copy JSON" />
      </div>
      <pre tabIndex={0} role="region" aria-label="JSON" className="mono overflow-auto rounded-control border border-line bg-canvas p-3 leading-relaxed break-words whitespace-pre-wrap">{highlight(text)}</pre>
    </div>
  );
}
export function JsonEvidenceDrawer({ title, value, onClose, children }: { title: ReactNode; value: unknown; onClose: () => void; children?: ReactNode }) {
  return <Dialog side title={title} onClose={onClose}>{children && <div className="mb-5">{children}</div>}<JsonBlock value={value} /></Dialog>;
}
