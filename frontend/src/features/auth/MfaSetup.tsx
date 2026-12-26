import QRCode from "qrcode";
import { useEffect, useRef, useState } from "react";
import { Button, Checkbox, CopyButton, CopyField, Input } from "@/components/ui/controls";
import { useAct } from "@/hooks/useApi";
import { post, type SessionTokens } from "@/services/api";
import { useSession } from "@/stores/session";
import { FormError } from "./AuthCard";

interface Enrolment { secret: string; otpauth_uri: string; backup_codes: string[] }

/** Scan, confirm a code, keep the backup codes. */
export function MfaSetup({ onDone }: { onDone: () => void }) {
  const { accept } = useSession();
  const canvas = useRef<HTMLCanvasElement>(null);
  const [code, setCode] = useState("");
  const [kept, setKept] = useState(false);
  const start = useAct(() => post<Enrolment>("/auth/mfa/enroll"), { quiet: true });
  const tokens = useRef<SessionTokens | null>(null);
  const verify = useAct(async () => { tokens.current = await post<SessionTokens>("/auth/mfa/verify", { totp_code: code }); }, { quiet: true });
  const enter = useAct(() => accept(tokens.current!), { quiet: true, onSuccess: onDone });
  const uri = start.data?.otpauth_uri;
  useEffect(() => { if (uri && canvas.current) void QRCode.toCanvas(canvas.current, uri, { width: 180, margin: 2 }); }, [uri]);
  if (!start.data) return <div className="space-y-4"><p className="text-muted">You need an authenticator app on your phone, such as Google Authenticator, Microsoft Authenticator or 1Password.</p><FormError error={start.error} /><Button tone="primary" busy={start.isPending} onClick={() => start.mutate(undefined)}>Start setup</Button></div>;
  if (verify.isSuccess) return (
    <div className="space-y-4">
      <p>Two-step verification is on. Keep these backup codes somewhere safe. Each works once, if you lose your phone.</p>
      <ul className="mono grid grid-cols-2 gap-2 rounded-control border border-line bg-canvas p-3 text-sm">{start.data.backup_codes.map((c) => <li key={c}>{c}</li>)}</ul>
      <CopyButton value={start.data.backup_codes.join("\n")} label="Copy codes" />
      <Checkbox label="I have saved my backup codes" checked={kept} onChange={(e) => setKept(e.target.checked)} />
      <FormError error={enter.error} />
      <Button tone="primary" disabled={!kept} busy={enter.isPending} onClick={() => enter.mutate(undefined)}>Continue</Button>
    </div>
  );
  return (
    <form onSubmit={(e) => { e.preventDefault(); verify.mutate(undefined); }} className="space-y-4">
      <p className="text-muted">Scan this code with your authenticator app, then enter the 6 digits it shows.</p>
      <canvas ref={canvas} role="img" aria-label="QR code for your authenticator app. The same key is written below." className="rounded-control bg-white" />
      <CopyField label="Or type this key" value={start.data.secret} />
      <Input label="6-digit code" value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} required />
      <FormError error={verify.error} />
      <Button type="submit" tone="primary" busy={verify.isPending}>Turn on</Button>
    </form>
  );
}
