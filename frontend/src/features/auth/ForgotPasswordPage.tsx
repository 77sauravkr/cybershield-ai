import { useState } from "react";
import { Link } from "react-router";
import { Button, Input } from "@/components/ui/controls";
import { useAct } from "@/hooks/useApi";
import { post } from "@/services/api";
import { AuthCard, FormError, LINK } from "./AuthCard";

export default function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const act = useAct(() => post("/auth/password-reset/request", { email: email.trim() }), { quiet: true });
  return (
    <AuthCard title="Reset your password" footer={<Link className={LINK} to="/login">Back to sign in</Link>}>
      {act.isSuccess ? <p className="text-muted">If an account exists for that address, a reset link is on its way. It works for 15 minutes.</p> : (
        <form onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }} className="space-y-4">
          <Input label="Work email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="username" />
          <FormError error={act.error} />
          <Button type="submit" tone="primary" className="w-full" busy={act.isPending}>Send reset link</Button>
        </form>
      )}
    </AuthCard>
  );
}
