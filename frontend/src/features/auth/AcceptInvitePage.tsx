import { useState } from "react";
import { useSearchParams } from "react-router";
import { Button, Checkbox, Input, LinkButton } from "@/components/ui/controls";
import { useAct } from "@/hooks/useApi";
import { post } from "@/services/api";
import { AuthCard, FormError } from "./AuthCard";
import { PasswordInput } from "./PasswordInput";

export default function AcceptInvitePage() {
  const [params] = useSearchParams();
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [existing, setExisting] = useState(false);
  const act = useAct(() => post<{ email: string }>("/auth/accept-invite", { token: params.get("token") ?? "", ...(existing ? {} : { full_name: name, password }) }), { quiet: true });
  if (act.isSuccess) return <AuthCard title="You're in"><p className="mb-4 text-muted">Sign in as {act.data.email} to open the workspace.</p><LinkButton to="/login" tone="primary" className="w-full">Sign in</LinkButton></AuthCard>;
  return (
    <AuthCard title="Join your team">
      <form onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }} className="space-y-4">
        <Checkbox label="I already have an account with this email" checked={existing} onChange={(e) => setExisting(e.target.checked)} />
        {!existing && <><Input label="Full name" value={name} onChange={(e) => setName(e.target.value)} required minLength={2} autoComplete="name" /><PasswordInput fresh value={password} onChange={setPassword} error={act.error?.field("password")} /></>}
        <FormError error={act.error} />
        <Button type="submit" tone="primary" className="w-full" busy={act.isPending}>Join</Button>
      </form>
    </AuthCard>
  );
}
