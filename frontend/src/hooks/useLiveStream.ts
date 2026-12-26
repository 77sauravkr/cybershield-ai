import { useEffect } from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { post, query, request, type Reply } from "@/services/api";
import { useOrgId, useSession } from "@/stores/session";
import { useStream } from "@/stores/stream";
import { toast, useUi } from "@/stores/ui";
import type { Alert, SecurityEvent } from "@/types";
import { refreshPaths } from "./useApi";

export const backoff = (attempt: number) => Math.min(30_000, 1000 * 2 ** attempt);
const PING_TIMEOUT = 45_000;

/** Many alerts can land at once; each group of screens is refreshed at most every two seconds. */
function throttledRefresh(client: QueryClient) {
  const waiting = new Set<string>();
  let timer: ReturnType<typeof setTimeout> | null = null;
  const run = (paths: string[]) => {
    paths.forEach((p) => waiting.add(p));
    timer ??= setTimeout(() => {
      timer = null;
      refreshPaths(client, [...waiting]);
      waiting.clear();
    }, 2000);
  };
  return { run, stop: () => { if (timer) clearTimeout(timer); } };
}

const SCREENS: Record<string, string[]> = {
  threat_alert: ["/intelligence", "/bankshield", "/leakwatch", "/fraudsense"],
  incident: ["/incidents", "/intelligence"],
  notification: ["/notifications"],
  scan_progress: ["/api-guardian", "/auditor", "/leakwatch", "/reports"],
};

/** Keeps one socket per signed-in organisation. Reconnects with backoff and fetches what was missed. */
export function useLiveStream() {
  const org = useOrgId();
  const ready = useSession((s) => s.status === "ready" && !!s.me?.organization_id);
  const client = useQueryClient();

  useEffect(() => {
    if (!ready || !org) return;
    const stream = useStream.getState();
    stream.reset();
    const refresh = throttledRefresh(client);
    let socket: WebSocket | null = null;
    let attempt = 0;
    let closed = false;
    let retry: ReturnType<typeof setTimeout>;
    let watchdog: ReturnType<typeof setTimeout>;
    let lastSeen: string | null = null;

    const alive = () => {
      clearTimeout(watchdog);
      watchdog = setTimeout(() => socket?.close(), PING_TIMEOUT);
    };
    // The overlap picks up events that happened earlier but were stored late; doubles are dropped by id.
    const backfill = async () => {
      const since = lastSeen ? new Date(Date.parse(lastSeen) - 10 * 60_000).toISOString() : null;
      let cursor: string | null = null;
      for (let page = 0; page < (since ? 5 : 1) && !closed; page++) {
        const reply: Reply<SecurityEvent[]> | null = await request<SecurityEvent[]>("GET", `/intelligence/events${query({ limit: 100, since, cursor })}`).catch(() => null);
        if (!reply || closed) return;
        note(reply.data);
        cursor = reply.page?.has_more ? reply.page.cursor : null;
        if (!cursor) return;
      }
    };
    const note = (events: SecurityEvent[]) => {
      useStream.getState().add(events);
      for (const e of events) if (!lastSeen || e.ingested_at > lastSeen) lastSeen = e.ingested_at;
    };

    const connect = async () => {
      useStream.getState().setStatus(attempt ? "reconnecting" : "connecting");
      let ticket: string;
      try {
        ({ ticket } = await post<{ ticket: string }>("/auth/ws-ticket"));
      } catch {
        return again();
      }
      if (closed) return;
      const mine = new WebSocket(`${location.origin.replace(/^http/, "ws")}/ws/v1/live-events?ticket=${encodeURIComponent(ticket)}`);
      socket = mine;
      mine.onmessage = (message) => {
        if (closed || socket !== mine) return;
        alive();
        const { type, payload } = JSON.parse(message.data as string);
        if (type === "ready") {
          attempt = 0;
          useStream.getState().setStatus("connected");
          void backfill();
        } else if (type === "security_event") note([payload as SecurityEvent]);
        else if (type === "ingest_rate") useStream.getState().addRate(payload.count);
        if (type === "threat_alert" && payload.is_new && (payload as Alert).severity === "critical") {
          useUi.getState().announce(`Critical alert: ${payload.title}`);
        }
        if (type === "notification") toast(payload.severity === "critical" ? "critical" : "info", payload.title, payload.deep_link);
        if (SCREENS[type]) refresh.run(SCREENS[type]);
      };
      mine.onclose = () => { if (!closed && socket === mine) again(); };
    };
    const again = () => {
      if (closed) return;
      clearTimeout(watchdog);
      useStream.getState().setStatus("reconnecting");
      retry = setTimeout(() => void connect(), backoff(attempt++));
    };

    void connect();
    return () => {
      closed = true;
      clearTimeout(retry);
      clearTimeout(watchdog);
      refresh.stop();
      socket?.close();
    };
  }, [org, ready, client]);
}
