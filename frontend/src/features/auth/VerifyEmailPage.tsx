import { useSearchParams } from "react-router";
import { Button, LinkButton } from "@/components/ui/controls";
import { useAct } from "@/hooks/useApi";
import { post } from "@/services/api";
import { AuthCard, FormError } from "./AuthCard";

/** Asks for a click, because mail scanners open links and would use up the token. */
export default function VerifyEmailPage() {
  const [params] = useSearchParams();
  const act = useAct(() => post("/auth/verify-email", { token: params.get("token") ?? "" }), { quiet: true });
  return (
    <AuthCard title={act.isSuccess ? "Email confirmed" : "Confirm your email"}>
      {act.isSuccess ? <LinkButton to="/login" tone="primary" className="w-full">Continue to sign in</LinkButton> : (
        <div className="space-y-4"><p className="text-muted">Confirm that this address is yours to finish creating the account.</p><FormError error={act.error} /><Button tone="primary" className="w-full" busy={act.isPending} onClick={() => act.mutate(undefined)}>Confirm email</Button></div>
      )}
    </AuthCard>
  );
}
