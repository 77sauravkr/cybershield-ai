import { useState, type FormEvent } from "react";
import { Link, Navigate, useNavigate, useSearchParams } from "react-router";
import { Button, Input } from "@/components/ui/controls";
import { SkeletonBlock } from "@/components/ui/status";
import { useAct } from "@/hooks/useApi";
import { DEMO, post, type SessionTokens } from "@/services/api";
import { useSession } from "@/stores/session";
import { AuthCard, FormError, LINK } from "./AuthCard";
import { PasswordInput } from "./PasswordInput";
import { answerPasskey, passkeysWork, type GetOptions } from "./webauthn";

const SSO_ERRORS: Record<string, string> = {
  SSO_STATE_INVALID: "That sign-in attempt expired. Start again.", SSO_DOMAIN_MISMATCH: "Your company account uses a different email domain than this connection allows.",
  SSO_NOT_ALLOWED: "This account can't sign in through your company. Use your password.",
};
/** Only paths inside this app are followed, so a crafted link can't send people elsewhere. */
export const safeNext = (next: string | null) => (next && /^\/(?![/\\])/.test(next) ? next : "/dashboard");

export default function LoginPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const { status, accept } = useSession();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [challenge, setChallenge] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [backup, setBackup] = useState(false);
  const next = safeNext(params.get("next"));

  const finish = async (tokens: SessionTokens) => {
    if (tokens.mfa_challenge_token) return setChallenge(tokens.mfa_challenge_token);
    await accept(tokens);
    navigate(next, { replace: true });
  };
  const login = useAct(async () => finish(await post<SessionTokens>("/auth/login", { email: email.trim(), password })), { quiet: true });
  const verify = useAct(async () => finish(await post<SessionTokens>("/auth/mfa/verify", { mfa_challenge_token: challenge, [backup ? "backup_code" : "totp_code"]: code.trim() })), { quiet: true });
  const passkey = useAct(async () => {
    const options = await post<GetOptions>("/auth/passkeys/login/options", { mfa_challenge_token: challenge });
    await finish(await post<SessionTokens>("/auth/passkeys/login/verify", { mfa_challenge_token: challenge, credential: await answerPasskey(options) }));
  });
  const sso = useAct(async () => {
    const { redirect_url } = await post<{ redirect_url: string }>("/auth/sso/start", { email: email.trim() });
    location.assign(redirect_url);
  }, { quiet: true });
  const demo = useAct(async () => finish(await post<SessionTokens>("/auth/demo", {})), { quiet: true });
  const submit = (run: () => void) => (e: FormEvent) => { e.preventDefault(); run(); };

  if (status === "loading") return <SkeletonBlock className="mx-auto max-w-md pt-40" />;
  if (status === "ready" && !login.isPending && !verify.isPending && !demo.isPending) return <Navigate to={next} replace />;
  const ssoError = params.get("sso_error");

  if (challenge) {
    const expired = verify.error?.code === "MFA_CHALLENGE_EXPIRED" || verify.error?.code === "UNAUTHENTICATED";
    return (
      <AuthCard title="Two-step verification">
        <form onSubmit={submit(() => verify.mutate(undefined))} className="space-y-4">
          <Input
            // eslint-disable-next-line jsx-a11y/no-autofocus
            autoFocus key={String(backup)} label={backup ? "Backup code" : "6-digit code from your authenticator app"} value={code} onChange={(e) => setCode(e.target.value)} required inputMode={backup ? "text" : "numeric"} autoComplete="one-time-code" maxLength={backup ? 20 : 6} pattern={backup ? undefined : "[0-9]{6}"}
          />
          <FormError error={verify.error} />
          <Button type="submit" tone="primary" className="w-full" busy={verify.isPending}>Verify</Button>
          <div className="flex flex-wrap justify-between gap-2 text-sm">
            <button type="button" className={LINK} onClick={() => { setBackup(!backup); setCode(""); }}>{backup ? "Use the app instead" : "Use a backup code"}</button>
            {passkeysWork() && <button type="button" className={LINK} onClick={() => passkey.mutate(undefined)}>Use a passkey</button>}
          </div>
          {expired && <button type="button" className={LINK} onClick={() => { setChallenge(null); verify.reset(); }}>Start again</button>}
        </form>
      </AuthCard>
    );
  }
  if (DEMO) {
    return (
      <AuthCard title="Try the live demo">
        <div className="space-y-4">
          <p className="text-muted">You enter as the owner of Demo Bank. Every person, payment and attack in it is made up. Other visitors share this workspace, and it resets often, so don't type anything private.</p>
          <FormError error={demo.error} />
          <Button tone="primary" className="w-full" busy={demo.isPending} onClick={() => demo.mutate(undefined)}>Open the demo</Button>
        </div>
      </AuthCard>
    );
  }
  return (
    <AuthCard title="Sign in" footer={<>New here? <Link className={LINK} to="/register">Create an account</Link></>}>
      <form onSubmit={submit(() => login.mutate(undefined))} className="space-y-4">
        {ssoError && <div role="alert" className="rounded-control border border-critical/50 bg-critical/14 px-3 py-2 text-sm">{SSO_ERRORS[ssoError] ?? "Company sign-in did not work. Try again or ask your admin."}</div>}
        <Input label="Work email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="username" />
        <PasswordInput value={password} onChange={setPassword} />
        <FormError error={login.error ?? sso.error} />
        <Button type="submit" tone="primary" className="w-full" busy={login.isPending}>Sign in</Button>
        <Button className="w-full" busy={sso.isPending} disabled={!email.includes("@")} onClick={() => sso.mutate(undefined)}>Sign in with your company</Button>
        <p className="text-sm"><Link className={LINK} to="/forgot-password">Forgot your password?</Link></p>
      </form>
    </AuthCard>
  );
}
