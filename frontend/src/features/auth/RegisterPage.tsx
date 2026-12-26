import { useState } from "react";
import { Link } from "react-router";
import { Button, Input } from "@/components/ui/controls";
import { useAct } from "@/hooks/useApi";
import { post } from "@/services/api";
import { AuthCard, FormError, LINK } from "./AuthCard";
import { PasswordInput } from "./PasswordInput";

export default function RegisterPage() {
  const [form, setForm] = useState({ full_name: "", email: "", password: "" });
  const act = useAct(() => post("/auth/register", { ...form, email: form.email.trim() }), { quiet: true });
  const set = (k: keyof typeof form) => (v: string) => setForm({ ...form, [k]: v });
  if (act.isSuccess) return <AuthCard title="Check your email"><p className="text-muted">We sent a link to <strong className="text-ink">{form.email}</strong>. Open it to confirm the address, then sign in. The link works for 24 hours.</p></AuthCard>;
  return (
    <AuthCard title="Create your account" footer={<>Already registered? <Link className={LINK} to="/login">Sign in</Link></>}>
      <form onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }} className="space-y-4">
        <Input label="Full name" value={form.full_name} onChange={(e) => set("full_name")(e.target.value)} required minLength={2} maxLength={150} autoComplete="name" error={act.error?.field("full_name")} />
        <Input label="Work email" type="email" value={form.email} onChange={(e) => set("email")(e.target.value)} required autoComplete="username" error={act.error?.field("email")} />
        <PasswordInput fresh value={form.password} onChange={set("password")} error={act.error?.field("password")} />
        <FormError error={act.error} />
        <Button type="submit" tone="primary" className="w-full" busy={act.isPending}>Create account</Button>
      </form>
    </AuthCard>
  );
}
