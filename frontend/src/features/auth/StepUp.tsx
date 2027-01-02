import { useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { Button, Dialog, Input } from "@/components/ui/controls";
import { Loaded } from "@/components/ui/status";
import { useAct, useApi } from "@/hooks/useApi";
import { post, setToken, whenStepUpNeeded, type SessionTokens } from "@/services/api";
import { useSession } from "@/stores/session";
import { FormError, LINK } from "./AuthCard";
import { answerPasskey, passkeysWork, type GetOptions } from "./webauthn";

export const RETURN_TO = "cs-return-to";

/** Opens when the server wants a fresh second step. Afterwards the action that needed it carries on by itself. */
export function StepUp() {
  const [answer, setAnswer] = useState<((ok: boolean) => void) | null>(null);
  useEffect(() => {
    whenStepUpNeeded(() => new Promise<boolean>((resolve) => setAnswer(() => resolve)));
    return () => whenStepUpNeeded(null);
  }, []);
  if (!answer) return null;
  const finish = (ok: boolean) => { setAnswer(null); answer(ok); };
  return <Dialog title="Confirm it's you" onClose={() => finish(false)}><Confirm finish={finish} /></Dialog>;
}

function Confirm({ finish }: { finish: (ok: boolean) => void }) {
  const q = useApi<{ methods: string[] }>("/auth/mfa/step-up", { staleTime: 0, gcTime: 0 });
  const email = useSession((s) => s.me?.email);
  const navigate = useNavigate();
  const [backup, setBackup] = useState(false);
  const [code, setCode] = useState("");
  const pass = (t: SessionTokens) => { setToken(t.access_token); finish(true); };
  const check = useAct(() => post<SessionTokens>("/auth/mfa/step-up", backup ? { backup_code: code.trim() } : { totp_code: code.trim() }), { quiet: true, onSuccess: pass });
  const passkey = useAct(async () => post<SessionTokens>("/auth/passkeys/step-up/verify", { credential: await answerPasskey(await post<GetOptions>("/auth/passkeys/step-up/options")) }), { quiet: true, onSuccess: pass });
  const company = useAct(async () => {
    const { redirect_url } = await post<{ redirect_url: string }>("/auth/sso/start", { email, reauthenticate: true });
    sessionStorage.setItem(RETURN_TO, location.pathname + location.search);
    location.assign(redirect_url);
  }, { quiet: true });
  return (
    <Loaded query={q}>{({ methods }) => {
      const codes = methods.includes("totp");
      const key = methods.includes("passkey") && passkeysWork();
      return (
        <div className="space-y-4">
          <p className="text-muted">This action needs a second step from the last 15 minutes.</p>
          {codes && (
            <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); check.mutate(undefined); }}>
              {backup
                ? <Input key="backup" label="Backup code" required value={code} onChange={(e) => setCode(e.target.value)} autoComplete="off" pattern="[A-Za-z0-9]{5}-?[A-Za-z0-9]{5}" hint="Each backup code works once." />
                : <Input key="totp" label="6-digit code" required value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} hint="From your authenticator app. If you just used a code, wait for the next one." />}
              <FormError error={check.error} />
              <div className="flex flex-wrap items-center gap-4"><Button type="submit" tone="primary" busy={check.isPending}>Confirm</Button><button type="button" className={LINK} onClick={() => { setBackup(!backup); setCode(""); check.reset(); }}>{backup ? "Use the app instead" : "Use a backup code"}</button></div>
            </form>
          )}
          {key && <Button busy={passkey.isPending} onClick={() => passkey.mutate(undefined)}>Use a passkey</Button>}
          <FormError error={passkey.error} />
          {!codes && methods.includes("sso") && <><p>You will leave this page to sign in again, and then do this action once more.</p><Button tone="primary" busy={company.isPending} onClick={() => company.mutate(undefined)}>Sign in again with your company</Button><FormError error={company.error} /></>}
          {!codes && !key && <><p>{methods.includes("sso") ? "If your company's sign-in has no second step, set one up here." : "Your account has no second step yet. Set one up first."}</p><Button onClick={() => { finish(false); void navigate("/mfa-setup"); }}>Set up two-step verification</Button></>}
        </div>
      );
    }}</Loaded>
  );
}
