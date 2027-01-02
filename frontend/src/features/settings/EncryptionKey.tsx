import { useState } from "react";
import { Button, Input } from "@/components/ui/controls";
import { Card, Loaded } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi } from "@/hooks/useApi";
import { put } from "@/services/api";
import { useOrgId } from "@/stores/session";

interface State { key_arn: string | null; available: boolean }

/** The customer's own AWS KMS key for the secrets that are stored here. */
export function EncryptionKey() {
  const path = `/organizations/${useOrgId()}/encryption-key`;
  const q = useApi<State>(path);
  return <Card title="Your own encryption key"><Loaded query={q} rows={2}>{(s) => s.available ? <Form key={s.key_arn} path={path} saved={s.key_arn} /> : <p className="text-muted">Connector passwords and signing secrets are encrypted with this installation's key. Your own key is possible when the platform runs on AWS.</p>}</Loaded></Card>;
}

function Form({ path, saved }: { path: string; saved: string | null }) {
  const [arn, setArn] = useState(saved ?? "");
  const act = useAct(() => put<{ moved: number }>(path, { key_arn: arn.trim() || null }), { quiet: true, refresh: [path], done: (r) => `Saved. ${r.moved} secrets were encrypted again.` });
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      <Input label="KMS key ARN" placeholder="arn:aws:kms:ap-south-1:123456789012:key/…" value={arn} onChange={(e) => setArn(e.target.value)} hint="Allow our role kms:GenerateDataKey and kms:Decrypt in the key policy. Empty means our key." error={act.error?.field("key_arn")} />
      <p className="text-medium">If you switch the key off, connectors and signed requests stop at once, until you switch it on again. Codes of your people's authenticator apps stay on our key, because people can belong to several organisations.</p>
      <FormError error={act.error} /><Button type="submit" busy={act.isPending}>Save key</Button>
    </form>
  );
}
