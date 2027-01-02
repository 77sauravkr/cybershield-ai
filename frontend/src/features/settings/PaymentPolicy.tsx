import { useState } from "react";
import { Button, Input, Select } from "@/components/ui/controls";
import { Card } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import type { Organisation, PaymentPolicy as Policy } from "@/types";
import { useSave } from "./useSave";

const DEFAULTS: Policy = { step_up_amount: 50_000, hold_amount: 500_000, cooldown_hours: 24, max_transfers_per_hour: 10, step_up_score: 70, hold_score: 85, on_timeout: "step_up" };
type Numbers = Exclude<keyof Policy, "on_timeout">;

/** The bank's own limits for the check before a payment is released. */
export function PaymentPolicy({ o, manage }: { o: Organisation; manage: boolean }) {
  const saved = { ...DEFAULTS, ...o.settings.payment_policy };
  const [f, setF] = useState<Record<string, string>>(() => Object.fromEntries(Object.entries(saved).map(([k, v]) => [k, String(v)])));
  const act = useSave(o);
  const field = (name: Numbers, label: string, hint: string, min: number, max: number) => <Input label={label} hint={hint} type="number" required min={min} max={max} value={f[name]} onChange={(e) => setF({ ...f, [name]: e.target.value })} />;
  return (
    <form onSubmit={(e) => { e.preventDefault(); act.mutate({ settings: { payment_policy: { ...Object.fromEntries((Object.keys(DEFAULTS) as (keyof Policy)[]).filter((k) => k !== "on_timeout").map((k) => [k, Number(f[k])])), on_timeout: f.on_timeout } } }); }}>
      <fieldset disabled={!manage} className="space-y-4">
        <Card title="Payments to a new beneficiary"><div className="grid gap-4 sm:grid-cols-2">
          {field("cooldown_hours", "A beneficiary counts as new for (hours)", "0 switches this rule off.", 0, 720)}{field("step_up_amount", "Ask for a second step from (INR)", "Other currencies always count as above this.", 0, 1e12)}{field("hold_amount", "Put on hold from (INR)", "A person then decides.", 0, 1e12)}
        </div></Card>
        <Card title="Any payment"><div className="grid gap-4 sm:grid-cols-2">
          {field("max_transfers_per_hour", "Transfers an hour before a second step", "Twice as many put the next one on hold.", 1, 1000)}{field("step_up_score", "Risk score that asks for a second step", "0 to 100.", 1, 100)}{field("hold_score", "Risk score that puts it on hold", "0 to 100.", 1, 100)}
        </div></Card>
        <Card title="If the check cannot finish in time"><Select label="From the second-step amount on" value={f.on_timeout} onChange={(e) => setF({ ...f, on_timeout: e.target.value })} options={[{ value: "step_up", label: "Ask for a second step" }, { value: "hold", label: "Put it on hold" }, { value: "allow", label: "Let it through" }]} hint="Smaller payments go through. Your gateway needs the same rule for when it gets no answer at all." /></Card>
        <FormError error={act.error} />{manage && <Button type="submit" tone="primary" busy={act.isPending}>Save</Button>}
      </fieldset>
    </form>
  );
}
