import clsx from "clsx";
import { useState } from "react";
import { useNavigate } from "react-router";
import { ago, dateTime, words } from "@/components/format";
import { Button, Checkbox, Input, Select, Tabs } from "@/components/ui/controls";
import { Card, EmptyState, Loaded, PageHeader, RiskBadge } from "@/components/ui/status";
import { FormError } from "@/features/auth/AuthCard";
import { useAct, useApi, useFilters } from "@/hooks/useApi";
import { patch, post, put, request } from "@/services/api";
import { useOrgId } from "@/stores/session";
import { useInfiniteQuery } from "@tanstack/react-query";
import type { ApiError, Reply } from "@/services/api";
import type { Notification } from "@/types";

interface Inbox { items: Notification[]; unread_count: number; failed_email_count: number }
interface Pref { channel: string; min_severity: string; digest_mode: string; enabled: boolean; quiet_hours: { start: string; end: string } | null }
const CHANNEL: Record<string, [string, string]> = { in_app: ["This inbox", "Keeps a list you can come back to."], websocket: ["Pop-up while you work", "Shows a message at once when the app is open."], email: ["Email", "Goes to your sign-in address."] };

export default function NotificationsPage() {
  const f = useFilters(["show"] as const);
  const show = f.values.show || "all";
  const org = useOrgId();
  const navigate = useNavigate();
  const path = `/notifications?limit=30${show === "unread" ? "&unread=true" : ""}`;
  const q = useInfiniteQuery<Reply<Inbox>, ApiError, { pages: Reply<Inbox>[] }, unknown[], string>({ queryKey: [org, path, "inbox"], initialPageParam: "", queryFn: ({ pageParam }) => request<Inbox>("GET", pageParam ? `${path}&cursor=${encodeURIComponent(pageParam)}` : path), getNextPageParam: (l) => (l.page?.has_more ? l.page.cursor : undefined) });
  const read = useAct((id: string) => patch(`/notifications/${id}/read`, {}), { refresh: ["/notifications"] });
  const all = useAct(() => post("/notifications/read-all"), { refresh: ["/notifications"] });
  const items = q.data?.pages.flatMap((p) => p.data.items) ?? [];
  const head = q.data?.pages[0].data;
  const open = (n: Notification) => { if (!n.read_at) read.mutate(n.id); if (n.deep_link?.startsWith("/")) navigate(n.deep_link); };
  return (
    <>
      <PageHeader title="Notifications" actions={<Button disabled={!head?.unread_count} busy={all.isPending} onClick={() => all.mutate(undefined)}>Mark all as read</Button>} />
      {!!head?.failed_email_count && <p role="alert" className="mb-4 rounded-control border border-high/50 bg-high/14 px-4 py-2.5">{head.failed_email_count} email{head.failed_email_count === 1 ? "" : "s"} could not be delivered after several tries. The messages are in this inbox.</p>}
      <div className="grid items-start gap-4 xl:grid-cols-[3fr_2fr]">
        <div className="card"><Tabs label="Which notifications" value={show} onChange={(v) => f.set("show", v === "all" ? "" : v)} tabs={[{ id: "all", label: "All" }, { id: "unread", label: `Unread${head ? ` (${head.unread_count})` : ""}` }]} />
          <div role="tabpanel" aria-label={show}><Loaded query={{ data: q.data, error: q.error, isPending: q.isPending, refetch: q.refetch }}>{() => items.length ? <ul>{items.map((n) => <li key={n.id} className="border-b border-line last:border-0"><button type="button" onClick={() => open(n)} className={clsx("block w-full px-4 py-3 text-left hover:bg-elevated", n.read_at && "opacity-75")}><span className="flex flex-wrap items-center gap-2"><RiskBadge level={n.priority} />{!n.read_at && <span className="rounded bg-accent px-1.5 text-xs font-semibold text-canvas">New</span>}<span className="ml-auto text-xs text-muted" title={dateTime(n.created_at)}>{ago(n.created_at)}</span></span><span className="mt-1.5 block font-medium break-words">{n.title}</span>{n.body_preview && <span className="mt-0.5 block break-words text-muted">{n.body_preview}</span>}</button></li>)}</ul> : <EmptyState title={show === "unread" ? "You're up to date" : "No notifications yet"} />}</Loaded>{q.hasNextPage && <div className="p-3 text-center"><Button busy={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>Show more</Button></div>}</div>
        </div>
        <Preferences />
      </div>
    </>
  );
}

function Preferences() {
  const q = useApi<Pref[]>("/notifications/preferences");
  return <Card title="How you hear about things"><Loaded query={q}>{(p) => <PreferenceForm key={JSON.stringify(p)} initial={p} />}</Loaded></Card>;
}
function PreferenceForm({ initial }: { initial: Pref[] }) {
  const [prefs, setPrefs] = useState(initial);
  const act = useAct(() => put("/notifications/preferences", { preferences: prefs }), { quiet: true, refresh: ["/notifications/preferences"], done: "Preferences saved." });
  const set = (channel: string, change: Partial<Pref>) => setPrefs(prefs.map((p) => (p.channel === channel ? { ...p, ...change } : p)));
  return (
    <form onSubmit={(e) => { e.preventDefault(); act.mutate(undefined); }}>
      {prefs.map((p) => <fieldset key={p.channel} className="mb-5 border-b border-line pb-5"><legend className="sr-only">{CHANNEL[p.channel][0]}</legend><Checkbox label={<strong>{CHANNEL[p.channel][0]}</strong>} hint={CHANNEL[p.channel][1]} checked={p.enabled} onChange={(e) => set(p.channel, { enabled: e.target.checked })} />
        {p.enabled && <div className="mt-3 grid gap-3 sm:grid-cols-2"><Select label="From severity" value={p.min_severity} onChange={(e) => set(p.channel, { min_severity: e.target.value })} options={["critical", "high", "medium", "low"].map((v) => ({ value: v, label: words(v) }))} />{p.channel === "email" && <Select label="When" value={p.digest_mode} onChange={(e) => set(p.channel, { digest_mode: e.target.value })} options={[{ value: "immediate", label: "At once" }, { value: "daily", label: "Daily summary" }]} />}
          {p.channel !== "in_app" && <div className="sm:col-span-2"><Checkbox label="Quiet hours" hint="Critical messages still come through." checked={!!p.quiet_hours} onChange={(e) => set(p.channel, { quiet_hours: e.target.checked ? { start: "22:00", end: "07:00" } : null })} />{p.quiet_hours && <div className="mt-3 grid grid-cols-2 gap-3"><Input label="From" type="time" required value={p.quiet_hours.start.slice(0, 5)} onChange={(e) => set(p.channel, { quiet_hours: { ...p.quiet_hours!, start: e.target.value } })} /><Input label="Until" type="time" required value={p.quiet_hours.end.slice(0, 5)} onChange={(e) => set(p.channel, { quiet_hours: { ...p.quiet_hours!, end: e.target.value } })} /></div>}</div>}
        </div>}</fieldset>)}
      <FormError error={act.error} /><Button type="submit" tone="primary" className="mt-2" busy={act.isPending} disabled={JSON.stringify(prefs) === JSON.stringify(initial)}>Save</Button>
    </form>
  );
}
