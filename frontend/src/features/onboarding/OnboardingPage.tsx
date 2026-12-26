import clsx from "clsx";
import { Check } from "lucide-react";
import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { FormError } from "@/features/auth/AuthCard";
import { DomainProof } from "@/features/leakwatch/DomainProof";
import { ROLE_OPTIONS } from "@/features/users/roles";
import { Logo } from "@/components/layout/AppShell";
import { Button, Checkbox, CopyField, Input, Select } from "@/components/ui/controls";
import { useAct, useApi } from "@/hooks/useApi";
import { patch, post } from "@/services/api";
import { useSession } from "@/stores/session";
import type { Domain } from "@/types";

const STEPS = ["Organisation", "Domain", "Team", "Data"];
const INDUSTRIES = [{ value: "bank", label: "Bank" }, { value: "nbfc", label: "NBFC" }, { value: "fintech", label: "Fintech" }, { value: "saas", label: "SaaS" }, { value: "enterprise", label: "Enterprise" }];
const slugOf = (name: string) => name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48);

export default function OnboardingPage() {
  const [params] = useSearchParams();
  const me = useSession((s) => s.me);
  const [step, setStep] = useState(me?.organization_id && params.get("new") !== "1" ? 1 : 0);
  return (
    <div className="mx-auto max-w-2xl px-4 py-10">
      <Logo />
      <h1 className="mt-8">Set up your organisation</h1>
      <ol className="my-6 grid grid-cols-4 gap-2">
        {STEPS.map((s, i) => <li key={s} aria-current={i === step ? "step" : undefined} className={clsx("border-t-2 pt-2 text-xs", i <= step ? "border-accent text-ink" : "border-line text-muted")}>{i < step ? <Check aria-hidden className="mr-1 inline size-3 text-safe" /> : `${i + 1}. `}{s}{i < step && <span className="sr-only"> done</span>}</li>)}
      </ol>
      <div className="card p-6">
        {step === 0 && <OrgStep next={() => setStep(1)} />}
        {step === 1 && <DomainStep next={() => setStep(2)} />}
        {step === 2 && <TeamStep next={() => setStep(3)} />}
        {step === 3 && <DataStep />}
      </div>
    </div>
  );
}

function OrgStep({ next }: { next: () => void }) {
  const switchOrg = useSession((s) => s.switchOrg);
  const [form, setForm] = useState({ name: "", slug: "", industry_type: "bank", default_timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "Asia/Kolkata" });
  const [own, setOwn] = useState(false);
  const act = useAct(async () => {
    const made = await post<{ organization_id?: string; id: string }>("/organizations", { ...form, seed_sandbox: false });
    await switchOrg(made.organization_id ?? made.id);
  }, { quiet: true, onSuccess: next });
  const taken = act.error?.code === "SLUG_EXISTS";
  return (
    <form onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }} className="space-y-4">
      <Input label="Organisation name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value, slug: own ? form.slug : slugOf(e.target.value) })} required minLength={2} maxLength={150} />
      <Input label="Short name for links" value={form.slug} onChange={(e) => { setOwn(true); setForm({ ...form, slug: e.target.value }); }} required pattern="[a-z0-9]([a-z0-9\-]{1,46})[a-z0-9]" hint="3 to 48 lowercase letters, numbers and hyphens." error={taken ? `${act.error?.message} Try ${act.error?.details[0]?.suggestions?.join(" or ")}.` : act.error?.field("slug")} />
      <div className="grid gap-4 sm:grid-cols-2">
        <Select label="Industry" value={form.industry_type} onChange={(e) => setForm({ ...form, industry_type: e.target.value })} options={INDUSTRIES} />
        <Select label="Time zone" value={form.default_timezone} onChange={(e) => setForm({ ...form, default_timezone: e.target.value })} options={[...new Set([form.default_timezone, "Asia/Kolkata", ...Intl.supportedValuesOf("timeZone")])].map((z) => ({ value: z, label: z.replace(/_/g, " ") }))} />
      </div>
      <FormError error={taken ? null : act.error} />
      <Button type="submit" tone="primary" busy={act.isPending}>Create and continue</Button>
    </form>
  );
}

function DomainStep({ next }: { next: () => void }) {
  const [name, setName] = useState("");
  const domains = useApi<Domain[]>("/leakwatch/domains");
  const act = useAct(() => post<Domain>("/leakwatch/domains", { domain_name: name.trim() }), { quiet: true, refresh: ["/leakwatch/domains"] });
  const current = domains.data?.find((d) => !d.is_synthetic);
  return (
    <div className="space-y-4">
      <p className="text-muted">Prove that you own your main domain. Breach monitoring and API scans only run on domains you have proven.</p>
      {current ? <DomainProof domain={current} /> : (
        <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
          <Input className="min-w-56 flex-1" label="Primary domain" placeholder="yourbank.co.in" value={name} onChange={(e) => setName(e.target.value)} required />
          <Button type="submit" busy={act.isPending}>Add domain</Button>
        </form>
      )}
      <FormError error={act.error} />
      <Button tone="primary" onClick={next}>{current?.verification_status === "verified" ? "Continue" : "Continue and verify later"}</Button>
    </div>
  );
}

function TeamStep({ next }: { next: () => void }) {
  const org = useSession((s) => s.me?.organization_id);
  const [form, setForm] = useState({ full_name: "", email: "", role: "security_analyst" });
  const [sent, setSent] = useState<string[]>([]);
  const act = useAct(() => post(`/organizations/${org}/members`, { email: form.email.trim(), full_name: form.full_name, role_names: [form.role] }), { quiet: true, onSuccess: () => { setSent([...sent, form.email]); setForm({ ...form, full_name: "", email: "" }); } });
  return (
    <div className="space-y-4">
      <p className="text-muted">Invite the people who will work here. You can add more at any time.</p>
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
        <div className="grid gap-3 sm:grid-cols-2"><Input label="Full name" value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} required minLength={2} /><Input label="Work email" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required /></div>
        <Select label="Role" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })} options={ROLE_OPTIONS} />
        <FormError error={act.error} />
        <Button type="submit" busy={act.isPending} disabled={sent.length >= 25}>Send invitation</Button>
      </form>
      {sent.length > 0 && <p role="status" className="text-sm text-safe">Invited: {sent.join(", ")}</p>}
      <Button tone="primary" onClick={next}>Continue</Button>
    </div>
  );
}

function DataStep() {
  const org = useSession((s) => s.me?.organization_id);
  const navigate = useNavigate();
  const [seed, setSeed] = useState(true);
  const key = useAct(() => post<{ api_key: string }>(`/organizations/${org}/ingestion-keys`, { label: "First ingestion key", scopes: ["bankshield:ingest", "fraudsense:ingest"] }));
  const finish = useAct(() => patch(`/organizations/${org}/onboarding`, { completed: true, ...(seed ? { seed_sandbox: true } : {}) }), { onSuccess: () => navigate("/dashboard", { replace: true }), done: seed ? "Demo data is loading. Pages fill in within a few seconds." : undefined });
  return (
    <div className="space-y-5">
      <Checkbox label="Load a synthetic demo workspace" hint="Every engine gets sample activity. It is marked as synthetic and stays out of compliance reports." checked={seed} onChange={(e) => setSeed(e.target.checked)} />
      <div>
        <p className="mb-2 font-medium">Ingestion key</p>
        <p className="mb-3 text-sm text-muted">Your systems use this key to send sign-in events and transactions.</p>
        {key.data ? <><CopyField label="API key" value={key.data.api_key} /><p className="mt-2 text-sm text-medium">Copy it now. It is shown only once.</p></> : <Button busy={key.isPending} onClick={() => key.mutate(undefined)}>Create a key</Button>}
      </div>
      <Button tone="primary" busy={finish.isPending} onClick={() => finish.mutate(undefined)}>Open the dashboard</Button>
    </div>
  );
}
