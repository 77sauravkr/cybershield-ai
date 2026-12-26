import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { Button } from "@/components/ui/controls";
import { useAct } from "@/hooks/useApi";
import { post } from "@/services/api";
import { AuthCard, FormError, LINK } from "./AuthCard";
import { PasswordInput } from "./PasswordInput";

export default function ResetPasswordPage() {
  const [params] = useSearchParams();
  const [password, setPassword] = useState("");
  const act = useAct(() => post("/auth/password-reset/confirm", { token: params.get("token") ?? "", new_password: password }), { quiet: true });
  return (
    <AuthCard title="Choose a new password" footer={<Link className={LINK} to={act.error ? "/forgot-password" : "/login"}>{act.error ? "Ask for a new link" : "Back to sign in"}</Link>}>
      {act.isSuccess ? <p className="text-muted">Your password is changed and every device was signed out. You can sign in now.</p> : (
        <form onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }} className="space-y-4">
          <PasswordInput fresh label="New password" value={password} onChange={setPassword} error={act.error?.field("new_password")} />
          <FormError error={act.error} />
          <Button type="submit" tone="primary" className="w-full" busy={act.isPending}>Save password</Button>
        </form>
      )}
    </AuthCard>
  );
}
