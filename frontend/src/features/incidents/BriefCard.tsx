import { Bot } from "lucide-react";
import { Button } from "@/components/ui/controls";
import { Card, Chip, Loaded } from "@/components/ui/status";
import { useAct, useApi } from "@/hooks/useApi";
import { post } from "@/services/api";
import { usePermission } from "@/stores/session";
import type { Brief } from "@/types";

export function BriefCard({ incidentId, title = "Investigation brief" }: { incidentId: string; title?: string }) {
  const q = useApi<Brief>(`/intelligence/investigations/${incidentId}/summary`);
  const write = usePermission("incidents:write");
  const act = useAct(() => post(`/intelligence/investigations/${incidentId}/summary`), { refresh: [`/intelligence/investigations/${incidentId}`, "/incidents"], done: "Brief updated." });
  return (
    <Card title={<span className="flex items-center gap-2"><Bot aria-hidden className="size-4 text-accent" />{title}</span>} action={write && <Button tone="ghost" className="text-xs" busy={act.isPending} onClick={() => act.mutate(undefined)}>Write again</Button>}>
      <Loaded query={q}>{(b) => <div className="space-y-4"><p className="break-words whitespace-pre-wrap">{b.narrative}</p>{!!b.recommended_next_steps.length && <div><h3 className="mb-1.5 font-semibold">Next steps</h3><ol className="list-decimal space-y-1 pl-5">{b.recommended_next_steps.map((s) => <li key={s} className="break-words">{s}</li>)}</ol></div>}{!!b.cited_evidence_ids.length && <div className="flex flex-wrap items-center gap-1.5"><span className="text-xs text-muted">Based on</span>{b.cited_evidence_ids.map((c) => <Chip key={c} mono>{c}</Chip>)}</div>}<p className="text-xs text-muted">{b.status_disclaimer} {b.summary_source === "deterministic_engine" ? "Written from fixed templates, without a language model." : "Written by a language model from the listed evidence only."}</p></div>}</Loaded>
    </Card>
  );
}
