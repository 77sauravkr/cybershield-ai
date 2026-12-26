import "@xyflow/react/dist/style.css";
import { Background, Controls, Handle, Position, ReactFlow, type Edge, type Node, type NodeProps } from "@xyflow/react";
import clsx from "clsx";
import { Boxes, Bug, Globe, ShieldAlert, Siren, UserRound, Webhook } from "lucide-react";
import { useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { SEVERITY_COLORS } from "@/components/charts";
import { words } from "@/components/format";
import { Button } from "@/components/ui/controls";
import { RiskBadge } from "@/components/ui/status";

export interface GraphNode { id: string; kind: string; label: string; severity?: string; criticality?: string; [k: string]: unknown }
export interface Graph { nodes: GraphNode[]; edges: { source: string; target: string; kind: string }[]; truncated: boolean }

const ICON: Record<string, typeof Bug> = { asset: Boxes, domain: Globe, endpoint: Webhook, account: UserRound, alert: ShieldAlert, vulnerability: Bug, incident: Siren };
const COLUMN: Record<string, number> = { domain: 0, asset: 1, endpoint: 2, account: 2, vulnerability: 3, alert: 3, incident: 4 };
const HREF: Record<string, (id: string) => string> = { asset: (id) => `/assets?asset=${id}`, alert: (id) => `/intelligence?tab=alerts&alert=${id}`, incident: (id) => `/incidents/${id}` };

/** Everything within `depth` steps of a node: what one compromised thing can touch. */
export function reach(edges: Graph["edges"], start: string, depth = 2): Set<string> {
  const near = new Map<string, string[]>();
  for (const e of edges) {
    near.set(e.source, [...(near.get(e.source) ?? []), e.target]);
    near.set(e.target, [...(near.get(e.target) ?? []), e.source]);
  }
  let edge = [start];
  const seen = new Set(edge);
  for (let i = 0; i < depth; i++) {
    edge = edge.flatMap((n) => near.get(n) ?? []).filter((n) => !seen.has(n) && seen.add(n));
  }
  return seen;
}

/** Kinds run left to right. A long kind wraps into more columns, so the whole graph keeps a readable shape. */
export function layout(items: GraphNode[]) {
  const perColumn = Math.max(5, Math.ceil(Math.sqrt(items.length)));
  let x = 0;
  return [0, 1, 2, 3, 4].flatMap((band) => {
    const own = items.filter((n) => (COLUMN[n.kind] ?? 2) === band);
    const left = x;
    if (own.length) x += Math.ceil(own.length / perColumn) * 212 + 60;
    return own.map((item, i) => ({ item, position: { x: left + Math.floor(i / perColumn) * 212, y: (i % perColumn) * 88 } }));
  });
}

function Entity({ data, selected }: NodeProps<Node<{ item: GraphNode; dim: boolean }>>) {
  const Icon = ICON[data.item.kind] ?? Boxes;
  return (
    <div className={clsx("w-48 rounded-control border bg-elevated px-2.5 py-2 text-xs", selected ? "border-accent" : "border-line-strong/70", data.dim && "opacity-25")}>
      <Handle type="target" position={Position.Left} className="!border-0 !bg-line-strong" />
      <div className="flex items-center gap-1.5 text-muted"><Icon aria-hidden className="size-3.5" style={{ color: SEVERITY_COLORS[data.item.severity ?? ""] }} />{words(data.item.kind)}{data.item.severity && ` · ${words(data.item.severity)}`}</div>
      <p className="mt-1 line-clamp-2 break-words text-ink">{data.item.label}</p>
      <Handle type="source" position={Position.Right} className="!border-0 !bg-line-strong" />
    </div>
  );
}
const TYPES = { entity: Entity };

export function EntityGraph({ graph }: { graph: Graph }) {
  const [picked, setPicked] = useState<string | null>(null);
  const [list, setList] = useState(false);
  const navigate = useNavigate();
  const lit = useMemo(() => (picked ? reach(graph.edges, picked) : null), [graph, picked]);
  const { nodes, edges } = useMemo(() => {
    const nodes = layout(graph.nodes).map(({ item, position }): Node => ({ id: item.id, type: "entity", position, data: { item, dim: !!lit && !lit.has(item.id) }, selected: item.id === picked, ariaLabel: `${words(item.kind)}: ${item.label}` }));
    const edges: Edge[] = graph.edges.map((e) => {
      const on = lit ? lit.has(e.source) && lit.has(e.target) : false;
      return { id: `${e.source}>${e.target}>${e.kind}`, source: e.source, target: e.target, style: { stroke: on ? "#38bdf8" : "#475569", opacity: lit && !on ? 0.15 : 1 } };
    });
    return { nodes, edges };
  }, [graph, lit, picked]);
  const item = graph.nodes.find((n) => n.id === picked);
  const key = picked?.split(":").slice(1).join(":") ?? "";
  return (
    <div>
      <div className="flex min-h-12 flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-2 text-sm">
        <div role="status" className="min-w-0 flex-1">{item ? <span className="flex flex-wrap items-center gap-2"><strong className="break-words">{item.label}</strong>{item.severity && <RiskBadge level={item.severity} />}<span className="text-muted">{lit!.size - 1} linked items within two steps</span></span> : <span className="text-muted">Choose an item to see what it can reach.{graph.truncated ? " Only the first 200 items are shown." : ""}</span>}</div>
        <div className="flex gap-2">{item && HREF[item.kind] && <Button onClick={() => navigate(HREF[item.kind](key))}>Open</Button>}{item && <Button tone="ghost" onClick={() => setPicked(null)}>Clear</Button>}<Button tone="ghost" aria-pressed={list} onClick={() => setList(!list)}>{list ? "Graph" : "List"}</Button></div>
      </div>
      {list ? (
        <ul className="max-h-[520px] overflow-auto">{graph.nodes.map((n) => { const linked = graph.edges.filter((e) => e.source === n.id || e.target === n.id); return <li key={n.id} className="border-b border-line px-4 py-2.5"><button type="button" onClick={() => setPicked(n.id)} className="text-left hover:text-accent"><span className="text-muted">{words(n.kind)}: </span>{n.label}</button><span className="ml-2 text-xs text-muted">{linked.length} links</span></li>; })}</ul>
      ) : (
        <div style={{ height: 520 }}><ReactFlow nodes={nodes} edges={edges} nodeTypes={TYPES} fitView minZoom={0.15} colorMode="dark" nodesConnectable={false} nodesDraggable={false} edgesFocusable={false} onNodeClick={(_, n) => setPicked(n.id)} onPaneClick={() => setPicked(null)} onNodesChange={(changes) => { const chosen = changes.find((c) => c.type === "select" && c.selected); if (chosen?.type === "select") setPicked(chosen.id); }}><Background color="#1e293b" gap={24} /><Controls showInteractive={false} /></ReactFlow></div>
      )}
    </div>
  );
}
