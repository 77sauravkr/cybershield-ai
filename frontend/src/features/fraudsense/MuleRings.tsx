import { useMemo, useState } from "react";
import { ago, dateTime, money, num, plural } from "@/components/format";
import { Button, CopyField, Dialog, Select, Textarea } from "@/components/ui/controls";
import { Card, EmptyState, RiskBadge, StatusBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { FormError } from "@/features/auth/AuthCard";
import { EntityGraph, type Graph } from "@/features/intelligence/EntityGraph";
import { useAct, useList } from "@/hooks/useApi";
import { post } from "@/services/api";
import { usePermission } from "@/stores/session";

interface Ring {
  id: string; hops: number; nodes: string[]; edges: { from: string; to: string; amount: number; count: number }[]; signals: { kind: string; reason: string }[]; total_amount: number; risk_score: number;
  status: "open" | "confirmed_by_analyst" | "dismissed"; status_note: string | null; export_status: string; first_seen_at: string; last_seen_at: string; is_synthetic: boolean;
}
interface Export { filename: string; content: string; sha256: string; signature: string }
const KINDS: Record<string, string> = { circle: "Money went in a circle", chain: "Passed on quickly", device: "Shared device", address: "Shared address" };
const level = (n: number) => (n >= 85 ? "critical" : n >= 65 ? "high" : "medium");

export const ringGraph = (r: Pick<Ring, "nodes" | "edges">): Graph => ({ nodes: r.nodes.map((n) => ({ id: `account:${n}`, kind: "account", label: n })), edges: r.edges.map((e) => ({ source: `account:${e.from}`, target: `account:${e.to}`, kind: "paid" })), truncated: false });

export function MuleRings() {
  const review = usePermission("fraudsense:review");
  const [state, setState] = useState("open");
  const [open, setOpen] = useState<Ring | null>(null);
  const list = useList<Ring>(`/fraudsense/mule-clusters?state=${state}&limit=50`, { refetchInterval: 60_000 });
  const scan = useAct(() => post<{ new: number; transactions: number }>("/fraudsense/mule-clusters/scan"), { refresh: ["/fraudsense/mule-clusters"], done: (r) => `${plural(r.new, "new group")} in ${num(r.transactions)} transactions.` });
  const columns: Column<Ring>[] = [
    { id: "s", header: "Risk", accessorKey: "risk_score", cell: ({ row }) => <RiskBadge level={level(row.original.risk_score)} score={row.original.risk_score} /> }, { id: "n", header: "Accounts", cell: ({ row }) => <span className="flex flex-wrap gap-1">{num(row.original.nodes.length)}{row.original.is_synthetic && <SyntheticBadge />}</span>, meta: { className: "tnum" } },
    { id: "m", header: "Moved between them", accessorKey: "total_amount", cell: ({ row }) => money(row.original.total_amount, "INR"), meta: { className: "tnum whitespace-nowrap" } }, { id: "w", header: "Why", cell: ({ row }) => [...new Set(row.original.signals.map((s) => KINDS[s.kind] ?? s.kind))].join(", "), meta: { className: "min-w-56" } },
    { id: "t", header: "Last transfer", accessorKey: "last_seen_at", cell: ({ row }) => <span className="whitespace-nowrap text-muted">{ago(row.original.last_seen_at)}</span> }, { id: "d", header: "Review", cell: ({ row }) => <StatusBadge status={row.original.status} /> },
  ];
  return (
    <Card title="Possible mule rings" flush action={<span className="flex flex-wrap gap-2"><select aria-label="Which groups" className="field w-auto" value={state} onChange={(e) => setState(e.target.value)}><option value="open">Waiting for review</option><option value="confirmed_by_analyst">Confirmed</option><option value="dismissed">Dismissed</option><option value="all">All</option></select>{review && <Button busy={scan.isPending} onClick={() => scan.mutate(undefined)}>Look now</Button>}</span>}>
      <p className="px-4 pt-3 text-muted">Groups of your accounts that pass money on for each other. Transfers inside other banks are not visible here.</p>
      <TelemetryTable label="Possible mule rings" columns={columns} rows={list.rows} rowId={(r) => r.id} rowLabel={(r) => `${r.nodes.length} accounts, ${money(r.total_amount, "INR")}`} onRow={setOpen} query={list} empty={<EmptyState title="No groups here">{state === "open" ? "New ones are looked for every 15 minutes." : "Choose another list."}</EmptyState>} />
      {open && <RingDialog ring={list.rows.find((r) => r.id === open.id) ?? open} review={review} onClose={() => setOpen(null)} />}
    </Card>
  );
}

function save(file: Export) {
  const url = URL.createObjectURL(new Blob([file.content], { type: "text/plain" }));
  Object.assign(document.createElement("a"), { href: url, download: file.filename }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

function RingDialog({ ring: r, review, onClose }: { ring: Ring; review: boolean; onClose: () => void }) {
  const graph = useMemo(() => ringGraph(r), [r]);
  const [f, setF] = useState({ status: "confirmed_by_analyst", note: "" });
  const [file, setFile] = useState<Export | null>(null);
  const decide = useAct(() => post(`/fraudsense/mule-clusters/${r.id}/decision`, f), { quiet: true, refresh: ["/fraudsense/mule-clusters"], done: "Decision saved.", onSuccess: onClose });
  const share = useAct((format: string) => post<Export>(`/fraudsense/mule-clusters/${r.id}/export`, { format }), { refresh: ["/fraudsense/mule-clusters"], onSuccess: (x) => { save(x); setFile(x); } });
  return (
    <Dialog wide title={`${plural(r.nodes.length, "account")}, ${money(r.total_amount, "INR")}`} onClose={onClose}>
      <div className="space-y-5">
        <div className="flex flex-wrap items-center gap-2"><RiskBadge level={level(r.risk_score)} score={r.risk_score} /><StatusBadge status={r.status} /><span className="text-xs text-medium">A lead to check. It does not prove that anybody is a mule.</span></div>
        <ul className="list-disc space-y-1 pl-5">{r.signals.map((s) => <li key={s.reason} className="break-words">{s.reason}</li>)}</ul>
        <p className="text-muted">From {dateTime(r.first_seen_at)} to {dateTime(r.last_seen_at)}.</p>
        <div className="overflow-hidden rounded-control border border-line"><EntityGraph graph={graph} /></div>
        {r.status_note && <p className="text-muted">Note: {r.status_note}</p>}
        {review && r.status === "confirmed_by_analyst" && (
          <section className="space-y-3 border-t border-line pt-4"><h3 className="font-semibold">Share with another bank</h3><p className="text-muted">The file holds pseudonyms, amounts and times. It is signed, so that the other side can tell that it came from you.</p>
            <div className="flex flex-wrap gap-2"><Button busy={share.isPending} onClick={() => share.mutate("json")}>Save as JSON</Button><Button busy={share.isPending} onClick={() => share.mutate("csv")}>Save as CSV</Button></div>
            {file && <><CopyField label="SHA-256 of the file" value={file.sha256} /><CopyField label="Signature" value={file.signature} /></>}
          </section>
        )}
        {review && (
          <form className="space-y-3 border-t border-line pt-4" onSubmit={(e) => { e.preventDefault(); decide.mutate(undefined); }}>
            <Select label="Your decision" value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })} options={[{ value: "confirmed_by_analyst", label: "Confirmed by me" }, { value: "dismissed", label: "Harmless" }, { value: "open", label: "Needs another look" }]} />
            <Textarea label="What you checked" required minLength={10} value={f.note} onChange={(e) => setF({ ...f, note: e.target.value })} /><FormError error={decide.error} /><Button type="submit" tone="primary" busy={decide.isPending}>Save decision</Button>
          </form>
        )}
      </div>
    </Dialog>
  );
}
