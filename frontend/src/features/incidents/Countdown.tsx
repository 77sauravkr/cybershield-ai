import { useEffect, useState } from "react";
import { span } from "@/components/format";
import { RiskBadge } from "@/components/ui/status";
import type { Incident } from "@/types";

const useNow = () => {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 15_000); return () => clearInterval(t); }, []);
  return now;
};
export function Countdown({ incident: i }: { incident: Incident }) {
  const now = useNow();
  if (!i.sla?.triage_due_at || i.status !== "open") return <span className="text-xs text-muted">{i.sla?.breached ? "Answered late" : "Answered"}</span>;
  const left = (Date.parse(i.sla.triage_due_at) - now) / 1000;
  return left > 0 ? <RiskBadge level={left < 300 ? "high" : "medium"} label={`${span(left)} left`} /> : <RiskBadge level="critical" label={`${span(-left)} late`} />;
}
export function RegulatoryClock({ incident: i }: { incident: Incident }) {
  const now = useNow();
  if (!i.regulatory || i.status === "closed") return null;
  const left = (Date.parse(i.regulatory.assessment_due_at) - now) / 1000;
  return <div className="rounded-control border border-medium/50 bg-medium/14 px-3 py-2 text-sm"><strong>CERT-In assessment: {left > 0 ? `${span(left)} left` : `due ${span(-left)} ago`}.</strong> {i.regulatory.note}</div>;
}
