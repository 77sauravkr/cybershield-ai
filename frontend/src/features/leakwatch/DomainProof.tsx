import { Button, CopyField } from "@/components/ui/controls";
import { StatusBadge } from "@/components/ui/status";
import { useAct } from "@/hooks/useApi";
import { post } from "@/services/api";
import type { Domain } from "@/types";

/** How to prove ownership of a domain, and the check itself. */
export function DomainProof({ domain }: { domain: Domain }) {
  const act = useAct((method: string) => post<Domain>(`/leakwatch/domains/${domain.domain_id}/verify`, { verification_method: method }), { quiet: true, refresh: ["/leakwatch/domains", "/organizations", "/assets"] });
  return (
    <div className="space-y-4">
      <p className="flex flex-wrap items-center gap-2 font-medium">{domain.domain_name}<StatusBadge status={act.data?.verification_status ?? domain.verification_status} /></p>
      {domain.verification_status !== "verified" && (
        <>
          <div className="space-y-2"><p className="text-sm">Add this TXT record at your DNS provider.</p><CopyField label="Host" value={domain.txt_record_host} /><CopyField label="Value" value={domain.txt_record_value} /></div>
          <details><summary className="text-sm text-accent">Or publish a file on the website</summary><div className="mt-2 space-y-2"><CopyField label="Address" value={domain.http_url} /><CopyField label="File content" value={domain.txt_record_value} /></div></details>
          <div role="status" className="text-sm text-medium">{act.error ? `${act.error.message}` : act.data && act.data.verification_status !== "verified" ? "The record is not visible yet. DNS changes can take a few minutes. Check again in 60 seconds." : ""}</div>
          <div className="flex flex-wrap gap-2"><Button busy={act.isPending} onClick={() => act.mutate("dns_txt")}>Verify now</Button><Button tone="ghost" disabled={act.isPending} onClick={() => act.mutate("http_well_known")}>Check the website file</Button></div>
        </>
      )}
    </div>
  );
}
