import { Upload } from "lucide-react";
import { useState, type DragEvent } from "react";
import { MatrixChart } from "@/components/charts";
import { dateTime, num, plural, words } from "@/components/format";
import { Button, Dialog, Input, Select, Tabs } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { KpiStatCard } from "@/components/ui/KpiStatCard";
import { Card, Chip, EmptyState, Loaded, PageHeader, Progress, StatusBadge } from "@/components/ui/status";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { RUNNING, ScanTable } from "@/features/api-guardian/ApiGuardianPage";
import { AssetSelect } from "@/features/assets/AssetSelect";
import { FormError } from "@/features/auth/AuthCard";
import { FindingDrawer, findingColumns, FINDING_SEVERITY, KevBadge } from "@/features/findings/FindingDrawer";
import { useAct, useApi, useFilters, useList } from "@/hooks/useApi";
import { post, query } from "@/services/api";
import { usePermission } from "@/stores/session";
import type { ScanJob, Vulnerability } from "@/types";

interface Tls { host: string; grade: string; protocols: string[] | Record<string, boolean>; negotiated: string; cipher: string; issuer: string; expires_at: string; days_left: number; chain_trusted: boolean; checked_at: string }
interface Summary {
  open_by_severity: Record<string, number>; kev: number; kev_catalogue: number; tls: Partial<Tls>[]; feeds: { feed: string; last_success_at: string | null; record_count: number; last_error: string | null }[];
  patch_list: { package_name: string; priority: number; cves: number; kev: boolean; installed: string; fixed: string | null }[]; matrix: { cvss_score: number | null; priority_score: number; is_kev_listed: boolean; title: string }[];
}
interface Packages { created_at: string; format: string; total_packages: number; vulnerable_packages: number; packages: { ecosystem: string; name: string; version: string; advisories: string[]; upgrade_to: string | null }[] }
type Tab = "cves" | "misconfig" | "packages" | "jobs";

export default function AuditorPage() {
  const f = useFilters(["tab", "severity", "kev_only", "scanner"] as const);
  const tab = (f.values.tab || "cves") as Tab;
  const scan = usePermission("auditor:scan");
  const [adding, setAdding] = useState(false);
  const [finding, setFinding] = useState<Vulnerability | null>(null);
  const summary = useApi<Summary>("/auditor/summary");
  const jobs = useList<ScanJob>("/auditor/jobs?limit=20", { refetchInterval: 15_000 });
  const cves = useList<Vulnerability>(tab === "cves" ? `/auditor/findings/cves${query({ severity: f.values.severity, kev_only: f.values.kev_only, limit: 50 })}` : null);
  const misconfig = useList<Vulnerability>(tab === "misconfig" ? `/auditor/findings/misconfigurations${query({ severity: f.values.severity, scanner: f.values.scanner, limit: 50 })}` : null);
  const extra: Column<Vulnerability>[] = [{ id: "cve", header: "CVE", accessorKey: "cve_id", meta: { mono: true, className: "whitespace-nowrap" } }, { id: "fix", header: "Fixed in", accessorKey: "fixed_version", cell: ({ row }) => row.original.fixed_version ?? "No fix yet", meta: { mono: true } }];
  const s = summary.data;
  const stale = s?.feeds.filter((x) => x.last_error) ?? [];
  return (
    <>
      <PageHeader title="SecureBank Auditor" actions={scan && <Button tone="primary" onClick={() => setAdding(true)}><Upload aria-hidden className="size-4" />New audit</Button>}>Known vulnerabilities in your software, cloud code and TLS. Actively exploited ones come first.</PageHeader>
      {jobs.rows.filter((j) => RUNNING.includes(j.status)).map((j) => <div key={j.job_id} role="status" className="card mb-3 px-4 py-3"><p className="mb-2">{words(j.status)}: {j.target_summary}</p><Progress value={j.progress} label={`Audit of ${j.target_summary}`} /></div>)}
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4"><KpiStatCard label="Exploited in the wild (KEV)" value={s?.kev} to="/auditor?kev_only=true" note="Fix these first" /><KpiStatCard label="Critical, open" value={s ? s.open_by_severity.critical ?? 0 : null} /><KpiStatCard label="High, open" value={s ? s.open_by_severity.high ?? 0 : null} /><KpiStatCard label="KEV catalogue" value={s?.kev_catalogue} note={stale.length ? `${plural(stale.length, "feed")} out of date` : "Refreshed every 6 hours"} /></div>
      <div className="mb-4 grid gap-4 xl:grid-cols-[1.2fr_1fr_1fr]">
        <Card title="Fix order: severity and priority"><Loaded query={summary}>{(d) => d.matrix.length ? <MatrixChart label="Vulnerabilities by CVSS and priority" rows={d.matrix.map((m) => ({ name: m.title, cvss: m.cvss_score ?? 0, priority: m.priority_score, group: m.is_kev_listed ? "Exploited (KEV)" : "Not known to be exploited" }))} /> : <EmptyState title="No vulnerabilities">Upload an SBOM or lockfile to check it.</EmptyState>}</Loaded></Card>
        <Card title="Upgrade these packages" flush><Loaded query={summary}>{(d) => d.patch_list.length ? <ol>{d.patch_list.slice(0, 5).map((p) => <li key={p.package_name} className="border-b border-line px-4 py-2.5 last:border-0"><div className="flex flex-wrap items-center gap-2"><code className="mono min-w-0 break-all">{p.package_name}</code>{p.kev && <KevBadge />}</div><p className="mt-0.5 text-xs text-muted">{p.installed} to {p.fixed ?? "no fix yet"} · {plural(p.cves, "CVE")}</p></li>)}</ol> : <EmptyState title="Nothing to upgrade" />}</Loaded></Card>
        <Card title="TLS grades" flush><Loaded query={summary}>{(d) => d.tls.length ? <ul>{d.tls.map((t, i) => <li key={i} className="flex items-center gap-3 border-b border-line px-4 py-2.5 last:border-0"><span className="flex size-9 shrink-0 items-center justify-center rounded border border-line-strong text-lg font-semibold">{t.grade ?? "?"}</span><div className="min-w-0"><p className="break-all">{t.host}</p><p className="text-xs text-muted">{t.negotiated} · {t.days_left != null && t.days_left < 0 ? "certificate expired" : `certificate ends in ${plural(t.days_left ?? 0, "day")}`}</p></div></li>)}</ul> : <EmptyState title="No TLS checks yet">Check a verified domain from New audit.</EmptyState>}</Loaded></Card>
      </div>
      <div className="card">
        <Tabs<Tab> label="Audit results" value={tab} onChange={(t) => f.set("tab", t)} tabs={[{ id: "cves", label: "Vulnerabilities" }, { id: "misconfig", label: "Misconfigurations" }, { id: "packages", label: "Dependencies" }, { id: "jobs", label: "Audits" }]} />
        <div role="tabpanel" aria-label={words(tab)}>
          {tab === "cves" && <><div className="px-4 pt-4"><FilterToolbar values={{ severity: f.values.severity, kev_only: f.values.kev_only }} onChange={(n, v) => f.set(n as "severity", v)} onClear={() => { f.set("severity", ""); f.set("kev_only", ""); }} facets={[{ name: "severity", label: "Severity", options: FINDING_SEVERITY }]} toggles={[{ name: "kev_only", label: "Exploited only (KEV)" }]} /></div><TelemetryTable label="Vulnerabilities" columns={findingColumns(extra)} rows={cves.rows} rowId={(v) => v.id} rowLabel={(v) => v.title} onRow={setFinding} query={cves} empty={<EmptyState title="No vulnerabilities found" />} /></>}
          {tab === "misconfig" && <><div className="px-4 pt-4"><FilterToolbar values={{ severity: f.values.severity, scanner: f.values.scanner }} onChange={(n, v) => f.set(n as "severity", v)} onClear={() => { f.set("severity", ""); f.set("scanner", ""); }} facets={[{ name: "severity", label: "Severity", options: FINDING_SEVERITY }, { name: "scanner", label: "Check", options: [["bandit", "Python code"], ["builtin_config", "Cloud and container files"], ["trivy_config", "Trivy config"], ["tls", "TLS"], ["eol", "Unsupported versions"]].map(([value, label]) => ({ value, label })) }]} /></div><TelemetryTable label="Misconfigurations" columns={findingColumns()} rows={misconfig.rows} rowId={(v) => v.id} rowLabel={(v) => v.title} onRow={setFinding} query={misconfig} empty={<EmptyState title="No misconfigurations found" />} /></>}
          {tab === "packages" && <PackageReport />}
          {tab === "jobs" && <><ScanTable scans={jobs} /><Drift jobs={jobs.rows} /></>}
        </div>
      </div>
      {adding && <NewAudit onClose={() => setAdding(false)} />}
      {finding && <FindingDrawer finding={finding} base="/auditor/findings" canEdit={scan} onClose={() => setFinding(null)} />}
    </>
  );
}

function PackageReport() {
  const q = useApi<Packages>("/auditor/reports/dependencies", { retry: false });
  if (q.error?.status === 404) return <EmptyState title="No dependency report yet">Upload an SBOM or lockfile from New audit.</EmptyState>;
  return <Loaded query={q}>{(r) => <><p className="px-4 pt-4 text-muted">{plural(r.vulnerable_packages, "package")} of {num(r.total_packages)} need an upgrade. {words(r.format)}, checked {dateTime(r.created_at)}.</p><div className="mt-3"><TelemetryTable label="Dependencies" rows={[...r.packages].sort((a, b) => b.advisories.length - a.advisories.length)} rowId={(p) => `${p.ecosystem}:${p.name}:${p.version}`} columns={[
    { id: "n", header: "Package", accessorKey: "name", meta: { mono: true, className: "break-all" } }, { id: "v", header: "Version", accessorKey: "version", meta: { mono: true } }, { id: "e", header: "Ecosystem", accessorKey: "ecosystem" }, { id: "a", header: "Advisories", accessorFn: (p) => p.advisories.length, cell: ({ row }) => row.original.advisories.length ? <span className="flex flex-wrap gap-1">{row.original.advisories.slice(0, 6).map((a) => <Chip key={a} mono>{a}</Chip>)}</span> : <StatusBadge status="ok" label="None known" /> }, { id: "u", header: "Upgrade to", accessorKey: "upgrade_to", cell: ({ row }) => row.original.upgrade_to ?? (row.original.advisories.length ? "No fix yet" : "—"), meta: { mono: true } },
  ]} /></div></>}</Loaded>;
}

function Drift({ jobs }: { jobs: ScanJob[] }) {
  const done = jobs.filter((j) => j.status === "completed");
  const [id, setId] = useState("");
  const q = useApi<{ new: string[]; fixed: string[]; unchanged: number }>(id ? `/auditor/jobs/${id}/compare` : null, { retry: false });
  if (!done.length) return null;
  return (
    <div className="border-t border-line p-4">
      <Select className="max-w-md" label="What changed since the audit before" value={id} onChange={(e) => setId(e.target.value)} options={[{ value: "", label: "Choose an audit" }, ...done.map((j) => ({ value: j.job_id, label: `${j.target_summary}, ${dateTime(j.created_at)}` }))]} />
      {q.error && <p role="status" className="mt-3 text-muted">{q.error.message}</p>}
      {q.data && <div className="mt-4 grid gap-4 md:grid-cols-2"><div><h3 className="mb-2 font-semibold">New ({q.data.new.length})</h3><ul className="space-y-1 text-sm">{q.data.new.map((x) => <li key={x} className="break-words">{x}</li>)}</ul></div><div><h3 className="mb-2 font-semibold">Fixed ({q.data.fixed.length})</h3><ul className="space-y-1 text-sm">{q.data.fixed.map((x) => <li key={x} className="break-words">{x}</li>)}</ul></div><p className="text-muted">{plural(q.data.unchanged, "finding")} unchanged.</p></div>}
    </div>
  );
}

const KINDS = [
  { value: "sbom", label: "SBOM (CycloneDX or SPDX)", accept: ".json,.xml,.spdx" }, { value: "dependencies", label: "Lockfile or manifest", accept: "" }, { value: "iac_code", label: "Code, Terraform, Kubernetes or Dockerfile", accept: "" },
  { value: "container_image", label: "Container image" }, { value: "tls_check", label: "TLS of a verified domain" },
];
function NewAudit({ onClose }: { onClose: () => void }) {
  const [kind, setKind] = useState("dependencies");
  const [asset, setAsset] = useState("");
  const [target, setTarget] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [over, setOver] = useState(false);
  const upload = ["sbom", "dependencies", "iac_code"].includes(kind);
  const act = useAct(() => {
    if (!upload) return post("/auditor/jobs", { asset_id: asset, job_type: kind, target_ref: target.trim() });
    const form = new FormData();
    form.set("asset_id", asset);
    form.set("job_type", kind);
    form.set("file", file!);
    return post("/auditor/jobs", form);
  }, { quiet: true, refresh: ["/auditor", "/assets"], done: "Audit queued.", onSuccess: onClose });
  const drop = (e: DragEvent) => { e.preventDefault(); setOver(false); if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0]); };
  return (
    <Dialog title="New audit" onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
        <Select label="What to check" value={kind} onChange={(e) => { setKind(e.target.value); setFile(null); }} options={KINDS} />
        <AssetSelect value={asset} onChange={setAsset} label="Belongs to" />
        {upload ? (
          <div onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={drop} className={`rounded-control border border-dashed p-4 ${over ? "border-accent bg-accent/14" : "border-line-strong"}`}>
            <Input label="Drop a file here or choose one" type="file" accept={KINDS.find((k) => k.value === kind)?.accept || undefined} onChange={(e) => setFile(e.target.files?.[0] ?? null)} hint="Up to 20 MB. Files are read, never run." />
            {file && <p className="mt-2 text-sm break-all">Selected: {file.name}</p>}
          </div>
        ) : <Input label={kind === "container_image" ? "Image" : "Host"} required placeholder={kind === "container_image" ? "ghcr.io/yourbank/app:1.4" : "www.yourbank.co.in"} value={target} onChange={(e) => setTarget(e.target.value)} />}
        <FormError error={act.error} /><Button type="submit" tone="primary" busy={act.isPending} disabled={!asset || (upload ? !file : !target)}>Start audit</Button>
      </form>
    </Dialog>
  );
}
