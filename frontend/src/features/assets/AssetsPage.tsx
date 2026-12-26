import { ChevronRight, FileUp, ListTree, Plus, Table2 } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { ago, engineName, num, plural, words } from "@/components/format";
import { Button, ConfirmButton, Dialog, Input, LinkButton, Select, Textarea } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { KpiStatCard } from "@/components/ui/KpiStatCard";
import { Chip, EmptyState, Facts, Loaded, Meter, PageHeader, RiskBadge, SyntheticBadge } from "@/components/ui/status";
import { TelemetryTable } from "@/components/ui/TelemetryTable";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useFilters } from "@/hooks/useApi";
import { del, patch, post, query } from "@/services/api";
import { usePermission } from "@/stores/session";
import type { Asset, AssetDetail } from "@/types";
import { readAssets, type AssetInput } from "./importer";

const TYPES = ["domain", "application", "api_service", "container_image", "repository", "identity_group", "cloud_account"];
const LEVELS = ["critical", "high", "medium", "low"];
const PLACES = ["production", "staging", "sandbox"];
const EXPOSURE = ["internet_facing", "partner_facing", "internal"];
const opts = (list: string[]) => list.map((v) => ({ value: v, label: words(v) }));
const REFRESH = ["/assets", "/intelligence"];

interface Surface {
  total_assets: number; internet_facing_assets: number; critical_assets: number; critical_assets_with_kev: number; verified_domains: number; unmonitored_domains: number; api_endpoints: number;
  internet_facing_endpoints: number; open_kev_vulnerabilities: number; open_critical_vulnerabilities: number; open_exposures: number;
}

export default function AssetsPage() {
  const f = useFilters(["asset_type", "criticality", "environment", "search", "asset", "view"] as const);
  const { asset, view, ...filters } = f.values;
  const write = usePermission("assets:write");
  const surface = useApi<Surface>("/assets/attack-surface");
  const list = useApi<Asset[]>(`/assets${query({ ...filters, limit: 500 })}`);
  const [modal, setModal] = useState<"" | "add" | "import">("");
  const s = surface.data;
  return (
    <>
      <PageHeader title="Assets & ASM" actions={write && <><Button onClick={() => setModal("import")}><FileUp aria-hidden className="size-4" />Import</Button><Button tone="primary" onClick={() => setModal("add")}><Plus aria-hidden className="size-4" />Add asset</Button></>}>What you run, how exposed it is, and where the risk sits.</PageHeader>
      <div className="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiStatCard label="Reachable from the internet" value={s?.internet_facing_assets} note={s && `of ${plural(s.total_assets, "asset")}`} />
        <KpiStatCard label="Critical assets with an exploited flaw" value={s?.critical_assets_with_kev} note={s && `of ${plural(s.critical_assets, "critical asset")}`} to="/auditor" />
        <KpiStatCard label="Domains not monitored" value={s?.unmonitored_domains} note={s && `${num(s.verified_domains)} verified`} to="/leakwatch" />
        <KpiStatCard label="Open identity exposures" value={s?.open_exposures} note={s && `${plural(s.internet_facing_endpoints, "public API endpoint")}`} to="/leakwatch" />
      </div>
      <div className="card">
        <div className="flex flex-wrap items-start gap-3 px-4 pt-4"><div className="min-w-0 flex-1"><FilterToolbar search={{ name: "search", label: "Name or owner" }} values={filters} onChange={(n, v) => f.set(n as "search", v)} onClear={() => (["asset_type", "criticality", "environment", "search"] as const).forEach((n) => f.set(n, ""))} facets={[{ name: "asset_type", label: "Type", options: opts(TYPES) }, { name: "criticality", label: "Criticality", options: opts(LEVELS) }, { name: "environment", label: "Environment", options: opts(PLACES) }]} /></div>
          <Button aria-pressed={view === "tree"} onClick={() => f.set("view", view === "tree" ? "" : "tree")}>{view === "tree" ? <Table2 aria-hidden className="size-4" /> : <ListTree aria-hidden className="size-4" />}{view === "tree" ? "Table" : "Tree"}</Button></div>
        {view === "tree" ? <Loaded query={list} empty={<EmptyState title="No assets match" />}>{(rows) => <Tree rows={rows} onOpen={(id) => f.set("asset", id)} />}</Loaded> : (
          <TelemetryTable label="Assets" rows={list.data ?? []} rowId={(a) => a.id} rowLabel={(a) => a.name} selected={asset} onRow={(a) => f.set("asset", a.id)} query={{ isPending: list.isPending, error: list.error, refetch: list.refetch }}
            empty={<EmptyState title={Object.values(filters).some(Boolean) ? "No assets match" : "No assets yet"}>{write && "Add one, or import a CSV or JSON file."}</EmptyState>} columns={[
              { id: "n", header: "Asset", accessorKey: "name", cell: ({ row: { original: a } }) => <span className="flex flex-wrap items-center gap-2"><span className="break-words">{a.name}</span>{a.is_synthetic && <SyntheticBadge />}</span>, meta: { className: "min-w-48" } }, { id: "t", header: "Type", accessorKey: "asset_type", cell: ({ row }) => words(row.original.asset_type) },
              { id: "c", header: "Criticality", accessorKey: "criticality", cell: ({ row }) => <RiskBadge level={row.original.criticality} /> }, { id: "e", header: "Exposure", accessorKey: "exposure", cell: ({ row }) => words(row.original.exposure) }, { id: "env", header: "Environment", accessorKey: "environment", cell: ({ row }) => words(row.original.environment) }, { id: "o", header: "Owner", accessorKey: "owner_team", cell: ({ row }) => row.original.owner_team ?? "—" },
              { id: "r", header: "Risk", accessorFn: (a) => a.posture.risk_score, cell: ({ row: { original: a } }) => <div className="w-24"><span className="tnum">{Math.round(a.posture.risk_score)}</span><Meter value={a.posture.risk_score} label={`Risk of ${a.name}`} /></div> }, { id: "op", header: "Open", cell: ({ row: { original: { posture: p } } }) => <span className="text-xs text-muted">{[p.open_alerts && plural(p.open_alerts, "alert"), p.open_vulnerabilities && plural(p.open_vulnerabilities, "flaw"), p.open_exposures && plural(p.open_exposures, "exposure")].filter(Boolean).join(", ") || "Nothing"}</span> },
            ]} />
        )}
      </div>
      {asset && <AssetDrawer key={asset} id={asset} all={list.data ?? []} onOpen={(id) => f.set("asset", id)} onClose={() => f.set("asset", "")} />}
      {modal === "add" && <Dialog title="Add an asset" onClose={() => setModal("")}><AssetForm all={list.data ?? []} onDone={() => setModal("")} /></Dialog>}
      {modal === "import" && <ImportDialog onClose={() => setModal("")} />}
    </>
  );
}

function Tree({ rows, onOpen }: { rows: Asset[]; onOpen: (id: string) => void }) {
  const kids = useMemo(() => {
    const ids = new Set(rows.map((r) => r.id));
    const map = new Map<string, Asset[]>();
    for (const r of rows) {
      const parent = r.parent_asset_id && ids.has(r.parent_asset_id) ? r.parent_asset_id : "";
      map.set(parent, [...(map.get(parent) ?? []), r]);
    }
    return map;
  }, [rows]);
  const branch = (parent: string, seen: string[]) => (
    <ul className={parent ? "ml-3 border-l border-line pl-3" : ""}>{(kids.get(parent) ?? []).filter((a) => !seen.includes(a.id)).map((a) => <li key={a.id}><button type="button" onClick={() => onOpen(a.id)} className="flex w-full flex-wrap items-center gap-2 rounded px-2 py-2 text-left hover:bg-elevated"><ChevronRight aria-hidden className="size-3.5 text-muted" /><span className="break-words">{a.name}</span><span className="text-xs text-muted">{words(a.asset_type)}</span><RiskBadge level={a.criticality} />{a.exposure === "internet_facing" && <Chip>Internet facing</Chip>}</button>{branch(a.id, [...seen, a.id])}</li>)}</ul>
  );
  return <div className="p-3">{branch("", [])}</div>;
}

function AssetDrawer({ id, all, onOpen, onClose }: { id: string; all: Asset[]; onOpen: (id: string) => void; onClose: () => void }) {
  const q = useApi<AssetDetail>(`/assets/${id}`);
  const write = usePermission("assets:write");
  const tag = usePermission("assets:tag");
  const [edit, setEdit] = useState(false);
  const archive = useAct(() => del(`/assets/${id}`), { refresh: REFRESH, done: "Asset archived.", onSuccess: onClose });
  return (
    <Dialog side title={q.data?.name ?? "Asset"} onClose={onClose}>
      <Loaded query={q}>{(a) => edit ? (write ? <AssetForm asset={a} all={all} onDone={() => setEdit(false)} /> : <TagForm asset={a} onDone={() => setEdit(false)} />) : <div className="space-y-6">
        <div className="flex flex-wrap gap-2"><RiskBadge level={a.criticality} /><Chip>{words(a.exposure)}</Chip>{a.is_synthetic && <SyntheticBadge />}{a.tags.map((t) => <Chip key={t}>{t}</Chip>)}</div>
        <div><p className="mb-1 flex justify-between"><span>Risk score</span><strong className="tnum">{Math.round(a.posture.risk_score)} / 100</strong></p><Meter value={a.posture.risk_score} label="Risk score" /><p className="mt-2 text-xs text-muted">{plural(a.posture.open_alerts, "open alert")}, {plural(a.posture.open_vulnerabilities, "open flaw")} ({num(a.posture.critical_vulnerabilities)} critical, {num(a.posture.kev)} known exploited), {plural(a.posture.open_exposures, "open exposure")}</p></div>
        <Facts items={[["Type", words(a.asset_type)], ["Environment", words(a.environment)], ["Owner", a.owner_team], ["Part of", a.parent_asset_id ? <button key="p" type="button" className="text-accent" onClick={() => onOpen(a.parent_asset_id!)}>{all.find((x) => x.id === a.parent_asset_id)?.name ?? "Open parent"}</button> : undefined], ["Members", a.members.length ? <span key="m" className="mono break-all">{a.members.join(", ")}</span> : undefined]]} />
        {!!a.children.length && <div><h3 className="mb-2 font-semibold">Contains</h3><ul className="space-y-1">{a.children.map((c) => <li key={c.id}><button type="button" className="text-accent" onClick={() => onOpen(c.id)}>{c.name}</button> <span className="text-xs text-muted">{words(c.asset_type)}</span></li>)}</ul></div>}
        <div><h3 className="mb-2 font-semibold">Findings</h3>{a.timeline.length ? <ul className="space-y-2.5">{a.timeline.map((t, i) => <li key={i} className="border-b border-line pb-2.5"><div className="flex flex-wrap items-center gap-2 text-xs text-muted">{t.severity && <RiskBadge level={t.severity} />}{t.engine && engineName(t.engine)}<span>{ago(t.at)}</span></div><p className="mt-1 break-words">{t.title}</p></li>)}</ul> : <p className="text-muted">Nothing found on this asset yet.</p>}</div>
        <div className="flex flex-wrap gap-2 border-t border-line pt-4"><LinkButton to={`/intelligence?asset=${a.id}`}>Show links</LinkButton>{a.asset_type === "domain" && <Link to="/leakwatch" className="px-3 py-1.5 text-accent">Open in LeakWatch</Link>}{(write || tag) && <Button onClick={() => setEdit(true)}>{write ? "Edit" : "Edit tags"}</Button>}{write && <ConfirmButton title={`Archive ${a.name}?`} label="Archive" confirm="Archive" busy={archive.isPending} onConfirm={() => archive.mutate(undefined)}>It leaves the inventory. Its past findings and cases stay.</ConfirmButton>}</div>
      </div>}</Loaded>
    </Dialog>
  );
}

const split = (v: string) => [...new Set(v.split(/[,\n]/).map((t) => t.trim()).filter(Boolean))];
function TagForm({ asset, onDone }: { asset: Asset; onDone: () => void }) {
  const [tags, setTags] = useState(asset.tags.join(", "));
  const act = useAct(() => patch(`/assets/${asset.id}`, { tags: split(tags) }), { quiet: true, refresh: REFRESH, done: "Tags saved.", onSuccess: onDone });
  return <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}><Input label="Tags, separated by commas" value={tags} onChange={(e) => setTags(e.target.value)} /><FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Save</Button> <Button onClick={onDone}>Cancel</Button></form>;
}
function AssetForm({ asset, all, onDone }: { asset?: Asset; all: Asset[]; onDone: () => void }) {
  const [f, setF] = useState({ name: asset?.name ?? "", asset_type: asset?.asset_type ?? "application", environment: asset?.environment ?? "production", criticality: asset?.criticality ?? "medium", exposure: asset?.exposure ?? "internal", owner_team: asset?.owner_team ?? "", parent_asset_id: asset?.parent_asset_id ?? "" });
  const [tags, setTags] = useState(asset?.tags.join(", ") ?? "");
  const [members, setMembers] = useState(asset?.members.join("\n") ?? "");
  const act = useAct(() => {
    const { asset_type, ...rest } = f;
    const body = { ...rest, owner_team: f.owner_team || null, parent_asset_id: f.parent_asset_id || null, tags: split(tags), members: split(members) };
    return asset ? patch(`/assets/${asset.id}`, body) : post("/assets", { ...body, asset_type });
  }, { quiet: true, refresh: REFRESH, done: asset ? "Asset saved." : "Asset added.", onSuccess: onDone });
  const bind = (k: keyof typeof f) => ({ value: f[k], onChange: (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value }) });
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <Input label="Name" required maxLength={200} {...bind("name")} error={act.error?.field("name")} hint={f.asset_type === "domain" && !asset ? "To monitor a domain for leaks, add it in LeakWatch instead." : undefined} />
      <div className="grid gap-4 sm:grid-cols-2"><Select label="Type" disabled={!!asset} options={opts(TYPES)} {...bind("asset_type")} /><Select label="Criticality" options={opts(LEVELS)} {...bind("criticality")} /><Select label="Exposure" options={opts(EXPOSURE)} {...bind("exposure")} /><Select label="Environment" options={opts(PLACES)} {...bind("environment")} /></div>
      <Input label="Owner team" maxLength={120} {...bind("owner_team")} /><Select label="Part of" options={[{ value: "", label: "Nothing" }, ...all.filter((a) => a.id !== asset?.id).map((a) => ({ value: a.id, label: a.name }))]} {...bind("parent_asset_id")} />
      <Input label="Tags, separated by commas" value={tags} onChange={(e) => setTags(e.target.value)} />{f.asset_type === "identity_group" && <Textarea label="Accounts in this group, one per line" value={members} onChange={(e) => setMembers(e.target.value)} hint="Account pseudonyms or work emails. Used to link leaks and sign-ins to this team." />}
      <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending}>Save</Button>
    </form>
  );
}

function ImportDialog({ onClose }: { onClose: () => void }) {
  const [rows, setRows] = useState<AssetInput[] | null>(null);
  const [bad, setBad] = useState("");
  const act = useAct(() => post<{ created: string[] }>("/assets/import", { assets: rows }), { quiet: true, refresh: REFRESH, done: (r) => `${plural(r.created.length, "asset")} imported.`, onSuccess: onClose });
  const pick = async (file?: File) => {
    setRows(null); setBad("");
    if (!file) return;
    try { setRows(readAssets(await file.text(), file.name.toLowerCase().endsWith(".json"))); } catch (e) { setBad((e as Error).message); }
  };
  return (
    <Dialog wide title="Import assets" onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <p className="text-muted">The file needs the columns <code className="mono">name</code> and <code className="mono">asset_type</code>. Optional: environment, criticality, exposure, owner_team, tags and members (separated by semicolons). If one row is wrong, nothing is imported.</p>
      <Input label="CSV or JSON file" type="file" accept=".csv,.json" onChange={(e) => void pick(e.target.files?.[0])} error={bad || undefined} />
      {rows && <div role="status"><p className="mb-2">{plural(rows.length, "asset")} ready to import.</p><ul className="max-h-48 overflow-auto rounded-control border border-line p-3 text-xs">{rows.slice(0, 50).map((r, i) => <li key={i} className="break-words">{r.name} <span className="text-muted">{words(r.asset_type)}</span></li>)}</ul></div>}
      <FormError error={act.error} /><Button type="submit" tone="primary" disabled={!rows} busy={act.isPending}>Import</Button>
    </form></Dialog>
  );
}
