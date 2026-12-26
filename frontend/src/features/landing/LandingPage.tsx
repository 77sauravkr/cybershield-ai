import { ArrowRight, Bug, KeyRound, Lock, Radar, ScrollText, ShieldCheck, UserCheck, Webhook } from "lucide-react";
import { useState } from "react";
import { Link, Navigate } from "react-router";
import { Logo } from "@/components/layout/AppShell";
import { Button, Dialog, Input, LinkButton, Select, Tabs } from "@/components/ui/controls";
import { RiskBadge } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi } from "@/hooks/useApi";
import { DEMO, post } from "@/services/api";
import { useSession } from "@/stores/session";

const ENGINES = [
  { id: "bankshield", name: "BankShield", icon: KeyRound, line: "Sign-in attacks and account takeover", body: "Finds password spraying, impossible travel and new devices from your sign-in events. Rules and a model score every sign-in, and each score lists its reasons.", rows: [["Impossible travel: Mumbai to Lagos in 58 minutes", "critical"], ["14 accounts failed from one address", "high"], ["First sign-in from a new device", "medium"]] },
  { id: "leakwatch", name: "LeakWatch", icon: Radar, line: "Breach exposure of your own domains", body: "Watches domains you have proven you own. It stores which address appeared in which breach, never a password.", rows: [["Finance mailbox in a payroll portal breach", "high"], ["Support address in a newsletter breach", "low"]] },
  { id: "api_guardian", name: "API Guardian", icon: Webhook, line: "Authorised API testing", body: "Imports OpenAPI or Postman files, then checks access control, rate limits, CORS and headers against the OWASP API Top 10. It scans only what you own and allow.", rows: [["Another customer's account can be read", "high"], ["No rate limit on a public path", "medium"]] },
  { id: "fraudsense", name: "FraudSense AI", icon: ShieldCheck, line: "Transaction anomalies for human review", body: "Ranks unusual transfers and shows the five strongest reasons. A person decides. A score is never called confirmed fraud.", rows: [["Amount far above the 30-day average", "critical"], ["Several transfers just under a reporting limit", "high"]] },
  { id: "auditor", name: "SecureBank Auditor", icon: Bug, line: "Dependencies, images, cloud code and TLS", body: "Reads lockfiles and SBOMs, matches known vulnerabilities, and puts the ones under active attack first.", rows: [["log4j-core 2.14.1, exploited in the wild", "critical"], ["Storage bucket allows public reads", "high"]] },
];
const TRUST = [
  { icon: Lock, title: "Separate by design", text: "Every row is locked to its organisation inside the database." },
  { icon: ScrollText, title: "Tamper-evident audit log", text: "Each entry is chained to the one before it, and you can check the chain." },
  { icon: UserCheck, title: "People decide", text: "Containment needs two people. Fraud findings need a reviewer." },
];
const PLANS = [
  { name: "Starter", text: "One team, all five engines", items: ["5 members", "10 events a second", "180 days of events"] },
  { name: "Professional", text: "For a bank or NBFC security team", items: ["50 members", "100 events a second", "SSO and scheduled reports"] },
  { name: "Enterprise", text: "For groups and regulated scale", items: ["Unlimited members", "500 events a second and more", "Private-network scan agent"] },
];

export default function LandingPage() {
  const [tab, setTab] = useState("bankshield");
  const [asking, setAsking] = useState(false);
  const status = useSession((s) => s.status);
  const health = useApi<{ status: string }>("/health", { retry: 0 });
  if (status === "ready") return <Navigate to="/dashboard" replace />;
  const engine = ENGINES.find((e) => e.id === tab)!;
  return (
    <div className="min-h-dvh bg-canvas">
      <header className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-4 py-4 sm:px-6"><Logo /><nav aria-label="Account" className="flex gap-2"><LinkButton to="/login" tone={DEMO ? "primary" : "ghost"}>{DEMO ? "Open the demo" : "Sign in"}</LinkButton>{!DEMO && <LinkButton to="/register" tone="primary" className="hidden sm:inline-flex">Start sandbox</LinkButton>}</nav></header>
      <main>
        <section className="mx-auto max-w-6xl px-4 pt-14 pb-12 sm:px-6 sm:pt-20">
          <p className="mb-4 text-4xl font-semibold tracking-tight text-balance sm:text-5xl" role="heading" aria-level={1}>See the breach, the sign-in and the transfer as one case.</p>
          <p className="max-w-2xl text-lg text-muted">CYBERSHIELD AI joins five security engines for banks and fintechs, links their signals, and gives your analysts one place to act.</p>
          <div className="mt-7 flex flex-wrap gap-3"><LinkButton to={DEMO ? "/login" : "/register"} tone="primary">{DEMO ? "Open the live demo" : "Start sandbox"}<ArrowRight aria-hidden className="size-4" /></LinkButton><Button onClick={() => setAsking(true)}>Request a demo</Button></div>
        </section>
        <section aria-label="Security engines" className="mx-auto max-w-6xl px-4 sm:px-6">
          <Tabs label="Security engines" value={tab} onChange={setTab} tabs={ENGINES.map((e) => ({ id: e.id, label: e.name }))} />
          <div role="tabpanel" aria-label={engine.name} className="grid gap-8 py-8 md:grid-cols-2">
            <div><h2 className="flex items-center gap-2 text-xl font-semibold"><engine.icon aria-hidden className="size-5 text-accent" />{engine.line}</h2><p className="mt-3 text-base leading-relaxed text-muted">{engine.body}</p></div>
            <div className="card self-start"><p className="border-b border-line px-4 py-2.5 text-xs text-muted">Sample alerts, made-up data</p><ul>{engine.rows.map(([t, s]) => <li key={t} className="flex items-center justify-between gap-3 border-b border-line px-4 py-3 last:border-0"><span>{t}</span><RiskBadge level={s} /></li>)}</ul></div>
          </div>
        </section>
        <section aria-labelledby="trust" className="border-y border-line bg-surface">
          <div className="mx-auto max-w-6xl px-4 py-12 sm:px-6"><h2 id="trust" className="text-xl font-semibold">Built to be checked</h2>
            <div className="mt-6 grid gap-8 md:grid-cols-3">{TRUST.map((t) => <div key={t.title}><t.icon aria-hidden className="mb-3 size-5 text-accent" /><h3 className="font-semibold">{t.title}</h3><p className="mt-1 text-muted">{t.text}</p></div>)}</div>
            <p className="mt-8 max-w-3xl text-muted">Controls follow the OWASP Top 10 and ASVS. Retention, breach timing and evidence exports are designed to support CERT-In and DPDPA readiness. They do not replace legal advice or certification.</p>
          </div>
        </section>
        <section aria-labelledby="plans" className="mx-auto max-w-6xl px-4 py-12 sm:px-6">
          <h2 id="plans" className="text-xl font-semibold">Plans</h2><p className="mt-1 text-muted">Limits are illustrative until pricing is announced.</p>
          <div className="mt-6 grid gap-4 md:grid-cols-3">{PLANS.map((p) => <div key={p.name} className="card p-5"><h3 className="font-semibold">{p.name}</h3><p className="mt-1 text-muted">{p.text}</p><ul className="mt-4 space-y-2">{p.items.map((i) => <li key={i} className="border-t border-line pt-2">{i}</li>)}</ul></div>)}</div>
        </section>
      </main>
      <footer className="border-t border-line"><div className="mx-auto flex max-w-6xl flex-wrap justify-between gap-3 px-4 py-6 text-muted sm:px-6"><span>CYBERSHIELD AI</span><span>Service status: {health.isPending || health.error ? "Checking" : health.data?.status === "ok" ? "Operational" : "Degraded"}</span><Link to="/login" className="hover:text-ink">Sign in</Link></div></footer>
      {asking && <DemoDialog onClose={() => setAsking(false)} />}
    </div>
  );
}

const FREE_MAIL = /@(gmail|yahoo|outlook|hotmail|rediffmail|proton|protonmail)\./i;
function DemoDialog({ onClose }: { onClose: () => void }) {
  const [f, setF] = useState({ full_name: "", work_email: "", organization_name: "", industry_vertical: "bank", estimated_assets: "" });
  const act = useAct(() => post("/public/demo-request", { ...f, estimated_assets: f.estimated_assets || null }), { quiet: true });
  const bind = (k: keyof typeof f) => ({ value: f[k], onChange: (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value }), error: act.error?.field(k) });
  return (
    <Dialog title="Request a demo" onClose={onClose}>
      {act.isSuccess ? <div role="status" className="space-y-4"><p>Thank you. The team will be in touch.</p><LinkButton to="/register" tone="primary">Try the sandbox now</LinkButton></div> : (
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
          <Input label="Full name" required minLength={2} maxLength={150} autoComplete="name" {...bind("full_name")} />
          <Input label="Work email" type="email" required maxLength={200} autoComplete="email" {...bind("work_email")} hint={FREE_MAIL.test(f.work_email) ? "A company address helps us find the right person faster." : undefined} />
          <Input label="Organisation" required minLength={2} maxLength={200} autoComplete="organization" {...bind("organization_name")} />
          <div className="grid gap-4 sm:grid-cols-2">
            <Select label="Industry" {...bind("industry_vertical")} options={[["bank", "Bank"], ["nbfc", "NBFC"], ["fintech", "Fintech"], ["insurance", "Insurance"], ["payments", "Payments"], ["other", "Other"]].map(([value, label]) => ({ value, label }))} />
            <Select label="Systems to protect" {...bind("estimated_assets")} options={["", "1-50", "51-500", "500+"].map((v) => ({ value: v, label: v || "Not sure" }))} />
          </div>
          <FormError error={act.error} />
          <Button type="submit" tone="primary" busy={act.isPending}>Send request</Button>
        </form>
      )}
    </Dialog>
  );
}
