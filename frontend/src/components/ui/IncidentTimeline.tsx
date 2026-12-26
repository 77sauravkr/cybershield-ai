import { Bot, FileText, GitCommitVertical, ShieldAlert, StickyNote, UserRound } from "lucide-react";
import { dateTime, engineName, words } from "@/components/format";
import type { TimelineItem } from "@/types";
import { Chip, RiskBadge } from "./status";

const ICONS: Record<string, typeof Bot> = { threat_alert: ShieldAlert, note: StickyNote, assignment: UserRound, status_change: GitCommitVertical, escalation: ShieldAlert, file: FileText, log_snippet: FileText };

export function IncidentTimeline({ items, onOpen }: { items: TimelineItem[]; onOpen?: (item: TimelineItem) => void }) {
  return (
    <ol className="relative ml-3 space-y-5 border-l border-line pl-6">
      {items.map((i, n) => {
        const Icon = ICONS[i.kind] ?? FileText;
        return (
          <li key={`${i.at}-${n}`} className="relative">
            <span aria-hidden className="absolute top-0 -left-[37px] flex size-6 items-center justify-center rounded-full border border-line bg-elevated text-muted"><Icon className="size-3.5" /></span>
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
              <time dateTime={i.at} className="tnum">{dateTime(i.at, true)}</time>
              <Chip>{i.engine ? engineName(i.engine) : words(i.kind)}</Chip>
              {i.severity && <RiskBadge level={i.severity} />}
              <span>{i.by}</span>
            </div>
            <p className="mt-1 text-sm break-words">{onOpen ? <button type="button" className="text-left hover:text-accent" onClick={() => onOpen(i)}>{i.title}</button> : i.title}</p>
            {i.description && <p className="mt-1 text-sm break-words whitespace-pre-wrap text-muted">{i.description}</p>}
          </li>
        );
      })}
    </ol>
  );
}
