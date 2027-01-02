import { FileUp, Play } from "lucide-react";
import { useState } from "react";
import { BarList, SeverityDonut } from "@/components/charts";
import { ago, plural, words } from "@/components/format";
import { Button, Checkbox, Dialog, Input, Select, Tabs } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { KpiStatCard } from "@/components/ui/KpiStatCard";
import { Card, EmptyState, Loaded, PageHeader, Progress, StatusBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { AssetSelect } from "@/features/assets/AssetSelect";
import { FormError } from "@/features/auth/AuthCard";
import { FindingDrawer, findingColumns, FINDING_SEVERITY, FINDING_STATUS } from "@/features/findings/FindingDrawer";
import { useAct, useApi, useFilters, useList } from "@/hooks/useApi";
import { post, query } from "@/services/api";
import { usePermission } from "@/stores/session";
import type { Endpoint, ScanJob, Vulnerability } from "@/types";
import { ShadowApis } from "./ShadowApis";

interface Summary { endpoints: number; endpoints_scanned: number; open_by_severity: Record<string, number>; owasp: { category: string; count: number; worst_cvss: number }[] }
interface Agent { id: string; name: string; status: string; online: boolean }
const PROFILES = [
  { value: "passive_headers", label: "Passive: TLS and headers", hint: "Reads a few pages. Safe for production." },
  { value: "auth_and_cors", label: "Sign-in and CORS checks", hint: "Also tries requests without a token and from other origins." },
  { value: "full_owasp_authorised", label: "Full OWASP API Top 10", hint: "Adds access-control and rate-limit checks. Use a test system." },
];
export const RUNNING = ["queued", "running"];

export default function ApiGuardianPage() {
  const f = useFilters(["tab", "severity", "status", "search"] as const);
  const tab = (f.values.tab || "findings") as "findings" | "endpoints" | "shadow" | "scans";
  const write = usePermission("api_guardian:write");
  const scan = usePermission("api_guardian:scan");
  const [modal, setModal] = useState<"" | "import" | "scan">("");
  const [finding, setFinding] = useState<Vulnerability | null>(null);
  const summary = useApi<Summary>("/api-guardian/summary");
  const scans = useList<ScanJob>("/api-guardian/scans?limit=20", { refetchInterval: 15_000 });
  const running = scans.rows.filter((s) => RUNNING.includes(s.status));
  const endpoints = useList<Endpoint>(tab === "endpoints" ? `/api-guardian/endpoints${query({ search: f.values.search, limit: 50 })}` : null);
  const findings = useList<Vulnerability>(tab === "findings" ? `/api-guardian/vulnerabilities${query({ severity: f.values.severity, status: f.values.status, limit: 50 })}` : null);
  const endpointColumns: Column<Endpoint>[] = [
    { id: "m", header: "Method", accessorKey: "method", meta: { mono: true } }, { id: "p", header: "Path", accessorKey: "path_pattern", cell: ({ row }) => <><span className="break-all">{row.original.path_pattern}</span><span className="block text-muted">{row.original.base_url}</span></>, meta: { mono: true } },
    { id: "a", header: "Service", accessorKey: "asset_name" }, { id: "s", header: "Sign-in", accessorKey: "auth_scheme", cell: ({ row }) => words(row.original.auth_scheme) }, { id: "v", header: "Domain", cell: ({ row }) => <StatusBadge status={row.original.domain_verified ? "verified" : "pending"} label={row.original.domain_verified ? "Verified" : "Not verified"} /> },
    { id: "l", header: "Last scan", accessorKey: "last_scanned_at", cell: ({ row }) => ago(row.original.last_scanned_at) }, { id: "f", header: "Open findings", accessorKey: "open_findings", meta: { className: "tnum" } },
  ];
  return (
    <>
      <PageHeader title="API Guardian" actions={<>{write && <Button onClick={() => setModal("import")}><FileUp aria-hidden className="size-4" />Import API file</Button>}{scan && <Button tone="primary" onClick={() => setModal("scan")}><Play aria-hidden className="size-4" />New scan</Button>}</>}>Authorised tests of your own APIs against the OWASP API Security Top 10 (2023).</PageHeader>
      {running.map((s) => <div key={s.job_id} className="card mb-3 px-4 py-3" role="status"><div className="mb-2 flex justify-between gap-3"><span className="min-w-0 break-words">{words(s.status)}: {s.target_summary}</span><span className="tnum">{s.progress}%</span></div><Progress value={s.progress} label={`Scan of ${s.target_summary}`} /></div>)}
      <div className="mb-4 grid gap-4 lg:grid-cols-[1fr_1.4fr_2fr]">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-1"><KpiStatCard label="Endpoints" value={summary.data?.endpoints} /><KpiStatCard label="Scanned" value={summary.data?.endpoints_scanned} note={summary.data ? `of ${summary.data.endpoints}` : ""} /></div>
        <Card title="Open findings"><Loaded query={summary}>{(s) => <SeverityDonut label="Open API findings by severity" counts={s.open_by_severity} />}</Loaded></Card>
        <Card title="OWASP API Top 10"><Loaded query={summary}>{(s) => s.owasp.length ? <BarList label="Open findings by OWASP category" items={s.owasp.map((o) => ({ key: o.category, name: o.category, value: o.count }))} /> : <EmptyState title="Nothing open">Run a scan to test your endpoints.</EmptyState>}</Loaded></Card>
      </div>
      <div className="card">
        <Tabs label="API Guardian lists" value={tab} onChange={(t) => f.set("tab", t)} tabs={[{ id: "findings", label: "Findings" }, { id: "endpoints", label: "Endpoints" }, { id: "shadow", label: "Missing from inventory" }, { id: "scans", label: "Scans" }]} />
        <div role="tabpanel" aria-label={words(tab)}>
          {tab === "findings" && <><div className="px-4 pt-4"><FilterToolbar values={{ severity: f.values.severity, status: f.values.status }} onChange={(n, v) => f.set(n as "severity", v)} onClear={() => { f.set("severity", ""); f.set("status", ""); }} facets={[{ name: "severity", label: "Severity", options: FINDING_SEVERITY }, { name: "status", label: "Status", all: "Status: open", options: FINDING_STATUS.slice(1) }]} /></div>
            <TelemetryTable label="API findings" columns={findingColumns([{ id: "owasp", header: "OWASP", accessorKey: "owasp_category", cell: ({ row }) => row.original.owasp_category?.split(" ")[0], meta: { mono: true } }])} rows={findings.rows} rowId={(v) => v.id} rowLabel={(v) => v.title} onRow={setFinding} query={findings} empty={<EmptyState title="No findings">Import your API file, then run a scan.</EmptyState>} /></>}
          {tab === "endpoints" && <><div className="px-4 pt-4"><FilterToolbar search={{ name: "search", label: "Path" }} facets={[]} values={{ search: f.values.search }} onChange={(_, v) => f.set("search", v)} onClear={() => f.set("search", "")} /></div><TelemetryTable label="API endpoints" columns={endpointColumns} rows={endpoints.rows} rowId={(e) => e.id} query={endpoints} empty={<EmptyState title="No endpoints" action={write && <Button onClick={() => setModal("import")}>Import API file</Button>}>Upload an OpenAPI 3 or Postman file to build the inventory.</EmptyState>} /></>}
          {tab === "shadow" && <ShadowApis />}
          {tab === "scans" && <ScanTable scans={scans} />}
        </div>
      </div>
      {modal === "import" && <ImportDialog onClose={() => setModal("")} />}
      {modal === "scan" && <ScanDialog onClose={() => setModal("")} />}
      {finding && <FindingDrawer finding={finding} base="/api-guardian/vulnerabilities" canEdit={write} onClose={() => setFinding(null)} />}
    </>
  );
}

export function ScanTable({ scans }: { scans: ReturnType<typeof useList<ScanJob>> }) {
  return <TelemetryTable label="Scans" rows={scans.rows} rowId={(s) => s.job_id} query={scans} empty={<EmptyState title="No scans yet" />} columns={[
    { id: "t", header: "Target", accessorKey: "target_summary", meta: { className: "break-all" } }, { id: "k", header: "Type", accessorKey: "job_type", cell: ({ row }) => words(row.original.job_type) },
    { id: "s", header: "Status", accessorKey: "status", cell: ({ row }) => <><StatusBadge status={row.original.status} />{row.original.error_summary && <span className="mt-1 block max-w-sm text-xs text-muted">{row.original.error_summary}</span>}</> },
    { id: "f", header: "Findings", accessorKey: "findings_count", meta: { className: "tnum" } }, { id: "c", header: "Started", accessorKey: "created_at", cell: ({ row }) => ago(row.original.created_at) },
  ]} />;
}

function ImportDialog({ onClose }: { onClose: () => void }) {
  const [asset, setAsset] = useState("");
  const [base, setBase] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const act = useAct(() => {
    const form = new FormData();
    form.set("asset_id", asset);
    if (base) form.set("base_url", base);
    form.set("file", file!);
    return post<{ registered_count: number; domain_verified: boolean }>("/api-guardian/endpoints", form);
  }, { quiet: true, refresh: ["/api-guardian", "/assets"], onSuccess: onClose, done: (r) => `${plural(r.registered_count, "endpoint")} added.${r.domain_verified ? "" : " Verify the domain before scanning."}` });
  return (
    <Dialog title="Import an API file" onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
        <AssetSelect value={asset} onChange={setAsset} types={["api_service", "application"]} label="Service" />
        <Input label="File" type="file" accept=".json,.yaml,.yml" required onChange={(e) => setFile(e.target.files?.[0] ?? null)} hint="OpenAPI 3 or Postman, JSON or YAML, up to 5 MB." />
        <Input label="Base URL" type="url" placeholder="https://api.yourbank.co.in" value={base} onChange={(e) => setBase(e.target.value)} hint="Leave empty to use the address in the file." />
        <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending} disabled={!asset || !file}>Import</Button>
      </form>
    </Dialog>
  );
}

function ScanDialog({ onClose }: { onClose: () => void }) {
  const [f, setF] = useState({ asset_id: "", base_url: "", scan_profile: "passive_headers", rate_limit_rps: "5", role_a: "", role_b: "", expired: "", objects: "", agent_id: "" });
  const [agreed, setAgreed] = useState(false);
  const endpoints = useApi<Endpoint[]>(f.asset_id ? `/api-guardian/endpoints?asset_id=${f.asset_id}&limit=100` : null);
  const agents = useApi<Agent[]>(usePermission("api_guardian:scan") ? "/agents" : null);
  const bases = [...new Set(endpoints.data?.map((e) => e.base_url) ?? [])];
  const base = bases.includes(f.base_url) ? f.base_url : bases[0] ?? "";
  const full = f.scan_profile === "full_owasp_authorised";
  const act = useAct(() => post("/api-guardian/scans", {
    asset_id: f.asset_id, base_url: base, scan_profile: f.scan_profile, rate_limit_rps: Number(f.rate_limit_rps), authorization_confirmed: agreed, agent_id: f.agent_id || null,
    ...(full && (f.role_a || f.role_b || f.expired) ? { test_auth_headers: { role_a: f.role_a || null, role_b: f.role_b || null, expired: f.expired || null } } : {}),
    ...(full && f.objects ? { test_object_ids: Object.fromEntries(f.objects.split("\n").map((l) => l.split("=").map((x) => x.trim())).filter((p) => p.length === 2 && p[0])) } : {}),
  }), { quiet: true, refresh: ["/api-guardian"], done: "Scan queued.", onSuccess: onClose });
  return (
    <Dialog title="Start an authorised scan" onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
        <AssetSelect value={f.asset_id} onChange={(asset_id) => setF((o) => ({ ...o, asset_id }))} types={["api_service", "application"]} label="Service" />
        <Select label="Address" value={base} onChange={(e) => setF({ ...f, base_url: e.target.value })} options={bases.length ? bases.map((b) => ({ value: b, label: b })) : [{ value: "", label: endpoints.isFetching ? "Loading…" : "No endpoints. Import a file first." }]} />
        <Select label="Depth" value={f.scan_profile} onChange={(e) => setF({ ...f, scan_profile: e.target.value })} options={PROFILES} hint={PROFILES.find((p) => p.value === f.scan_profile)!.hint} />
        <Select label="Speed limit" value={f.rate_limit_rps} onChange={(e) => setF({ ...f, rate_limit_rps: e.target.value })} options={["1", "2", "5", "10"].map((v) => ({ value: v, label: `${v} requests a second` }))} />
        {!!agents.data?.length && <Select label="Run from" value={f.agent_id} onChange={(e) => setF({ ...f, agent_id: e.target.value })} options={[{ value: "", label: "Cloud, for public addresses" }, ...agents.data.filter((a) => a.status === "active").map((a) => ({ value: a.id, label: `${a.name}${a.online ? "" : " (offline)"}` }))]} />}
        {full && <fieldset className="space-y-3 rounded-control border border-line p-3"><legend className="px-1 text-xs text-muted">Test accounts, optional</legend><p className="text-xs text-muted">Tokens are encrypted, used for this scan only, and then deleted. Use test accounts, never real customers.</p><Input label="Token of test user A" type="password" autoComplete="off" value={f.role_a} onChange={(e) => setF({ ...f, role_a: e.target.value })} /><Input label="Token of test user B" type="password" autoComplete="off" value={f.role_b} onChange={(e) => setF({ ...f, role_b: e.target.value })} /><Input label="An expired token" type="password" autoComplete="off" value={f.expired} onChange={(e) => setF({ ...f, expired: e.target.value })} />
          <Input label="An object that belongs to user A" placeholder="accountId=1001" value={f.objects} onChange={(e) => setF({ ...f, objects: e.target.value })} hint="Path parameter and value. It is used to check that user B can't read it." /></fieldset>}
        <Checkbox required checked={agreed} onChange={(e) => setAgreed(e.target.checked)} label="I am authorised to test this system" hint="The domain must be verified. Your name and this confirmation are written to the audit log." />
        <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending} disabled={!agreed || !base}>Start scan</Button>
      </form>
    </Dialog>
  );
}
