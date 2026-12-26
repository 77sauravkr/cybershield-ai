import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { BarList } from "@/components/charts";
import { dateTime, engineName, num, plural, words } from "@/components/format";
import { Button, Checkbox, Dialog, Select, Textarea } from "@/components/ui/controls";
import { JsonBlock } from "@/components/ui/JsonEvidenceDrawer";
import { Facts, RiskBadge, StatusBadge, SyntheticBadge } from "@/components/ui/status";
import { useAct } from "@/hooks/useApi";
import { patch, post } from "@/services/api";
import { usePermission } from "@/stores/session";
import type { Alert, Explanation, Incident } from "@/types";

/** Why the score is what it is: the rules that fired and what pushed the model. */
export function ScoreReasons({ e }: { e: Explanation }) {
  return (
    <div className="space-y-5">
      {!!e.rule_hits?.length && <div><h3 className="mb-2 text-sm font-semibold">Rules that fired</h3><ul className="space-y-2">{e.rule_hits.map((r) => <li key={r.code} className="rounded-control border border-line p-2.5"><p>{r.reason}</p><p className="mono mt-1 text-muted">{r.code} · {num(r.score)}</p></li>)}</ul></div>}
      {!!e.top_features?.length && <div><h3 className="mb-2 text-sm font-semibold">Strongest drivers</h3><BarList label="Points each driver added to the score" items={e.top_features.slice(0, 5).map((f) => ({ key: f.feature, name: f.label, value: f.contribution }))} unit=" pts" /></div>}
      {e.components && Object.keys(e.components).length > 0 && <p className="text-xs text-muted">Score = {Object.entries(e.components).map(([k, v]) => `${k === "ml" ? "model" : k} ${num(v)}`).join(" + ")}{e.model_version ? ` · ${e.model_version}` : ""}{e.scoring_mode && e.scoring_mode !== "hybrid" ? ` · ${words(e.scoring_mode)}` : ""}</p>}
    </div>
  );
}

const REFRESH = ["/intelligence", "/bankshield", "/incidents", "/leakwatch"];

export function AlertDrawer({ alert, onClose }: { alert: Alert; onClose: () => void }) {
  const triage = usePermission("alerts:triage");
  const write = usePermission("incidents:write");
  const navigate = useNavigate();
  const [mode, setMode] = useState<"" | "suppress" | "verdict">("");
  const [reason, setReason] = useState("");
  const [hours, setHours] = useState("24");
  const [verdict, setVerdict] = useState("false_positive");
  const [whole, setWhole] = useState(false);
  const act = useAct((body: Record<string, unknown>) => patch(`/intelligence/alerts/${alert.id}`, body), { refresh: REFRESH, done: "Alert updated.", onSuccess: onClose });
  const escalate = useAct(() => post<Incident>("/incidents", { title: alert.title.slice(0, 200), summary: alert.description, severity: alert.severity === "info" ? "low" : alert.severity, asset_id: alert.asset_id, threat_alert_ids: [alert.id] }), { refresh: REFRESH, onSuccess: (i) => navigate(`/incidents/${i.id}`) });
  const open = ["open", "acknowledged", "escalated"].includes(alert.status);
  return (
    <Dialog side title={alert.title} onClose={onClose}>
      <div className="mb-4 flex flex-wrap gap-2"><RiskBadge level={alert.severity} score={alert.risk_score} /><StatusBadge status={alert.status} />{alert.is_synthetic && <SyntheticBadge />}</div>
      <p className="mb-4 break-words">{alert.description}</p>
      {triage && (
        <div className="mb-5 space-y-3">
          <div className="flex flex-wrap gap-2">
            {alert.incident_id ? <Button tone="primary" onClick={() => navigate(`/incidents/${alert.incident_id}`)}>Open the case</Button> : write && open && <Button tone="primary" busy={escalate.isPending} onClick={() => escalate.mutate(undefined)}>Escalate to a case</Button>}
            {alert.status === "open" && <Button busy={act.isPending} onClick={() => act.mutate({ action: "acknowledge" })}>Acknowledge</Button>}
            {open ? <><Button aria-pressed={mode === "verdict"} onClick={() => setMode(mode === "verdict" ? "" : "verdict")}>Give a verdict</Button><Button aria-pressed={mode === "suppress"} onClick={() => setMode(mode === "suppress" ? "" : "suppress")}>Suppress</Button></> : <Button busy={act.isPending} onClick={() => act.mutate({ action: "reopen" })}>Reopen</Button>}
          </div>
          {mode && (
            <form className="space-y-3 rounded-control border border-line p-3" onSubmit={(e) => { e.preventDefault(); act.mutate(mode === "suppress" ? { action: "suppress", reason, suppress_hours: Number(hours), whole_rule: whole } : { action: verdict, reason }); }}>
              {mode === "verdict" ? <Select label="What was it?" value={verdict} onChange={(e) => setVerdict(e.target.value)} options={[{ value: "false_positive", label: "False positive: nothing happened" }, { value: "benign_positive", label: "Real but allowed" }, { value: "true_positive", label: "Real threat" }]} /> : <>
                <Select label="For how long" value={hours} onChange={(e) => setHours(e.target.value)} options={[["4", "4 hours"], ["24", "1 day"], ["168", "7 days"]].map(([value, label]) => ({ value, label }))} />
                <Checkbox label="Suppress this rule for every account and asset" hint="Use with care. Critical alerts always come through." checked={whole} onChange={(e) => setWhole(e.target.checked)} />
              </>}
              <Textarea label="Reason" value={reason} onChange={(e) => setReason(e.target.value)} required minLength={10} hint="10 characters or more. It is kept in the audit log." error={act.error?.field("reason")} />
              <Button type="submit" tone="primary" busy={act.isPending}>Save</Button>
            </form>
          )}
        </div>
      )}
      <div className="mb-5"><Facts items={[
        ["Engine", engineName(alert.source_engine)], ["Rule", <code key="r" className="mono">{alert.rule_code}</code>], ["Entity", <code key="e" className="mono">{alert.entity_ref}</code>], ["Confidence", `${Math.round(alert.confidence * 100)}%`],
        ["First seen", dateTime(alert.first_seen_at, true)], ["Last seen", dateTime(alert.last_seen_at, true)], ["Seen", plural(alert.occurrence_count, "time")], ["Asset", alert.asset_id ? <Link key="a" className="text-accent" to={`/assets?asset=${alert.asset_id}`}>Open asset</Link> : null],
      ]} /></div>
      <ScoreReasons e={alert.explanation} />
      <details className="mt-5"><summary className="mb-2 text-sm text-accent">Full record</summary><JsonBlock value={alert} /></details>
    </Dialog>
  );
}
