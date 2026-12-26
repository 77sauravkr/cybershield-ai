import { act, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useAct, useApi, useFilters, useList } from "@/hooks/useApi";
import { backoff, useLiveStream } from "@/hooks/useLiveStream";
import { useSession } from "@/stores/session";
import { useStream } from "@/stores/stream";
import { useUi } from "@/stores/ui";
import { client, event, ME, Providers, server, signIn } from "../helpers";

const wrap = (at = "/", query = client()) => ({ wrapper: ({ children }: { children: React.ReactNode }) => <Providers at={at} query={query}>{children}</Providers> });

describe("reading and changing data", () => {
  it("never shows one organisation's data in another", async () => {
    signIn();
    let n = 0;
    server({ "GET /assets": () => ({ data: `answer ${++n}` }) });
    const { result } = renderHook(() => useApi<string>("/assets"), wrap());
    await waitFor(() => expect(result.current.data).toBe("answer 1"));
    act(() => useSession.setState({ me: { ...ME, organization_id: "o2" } }));
    expect(result.current.data).toBeUndefined();
    await waitFor(() => expect(result.current.data).toBe("answer 2"));
  });

  it("asks nothing without a path", () => {
    const calls = server({});
    const { result } = renderHook(() => useApi(null), wrap());
    expect(result.current.fetchStatus).toBe("idle");
    expect(calls).toHaveLength(0);
  });

  it("follows the cursor and joins the pages", async () => {
    const calls = server({ "GET /alerts?limit=2": { data: [1, 2], page: { cursor: "n/2", has_more: true } }, "GET /alerts?limit=2&cursor=n%2F2": { data: [3], page: { cursor: null, has_more: false } } });
    const { result } = renderHook(() => useList<number>("/alerts?limit=2"), wrap());
    await waitFor(() => expect(result.current.rows).toEqual([1, 2]));
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.rows).toEqual([1, 2, 3]));
    expect(result.current.hasNextPage).toBe(false);
    expect(calls).toHaveLength(2);
  });

  it("says how a change went and reloads what it touched", async () => {
    let n = 0;
    server({ "GET /incidents/1": () => ({ data: ++n }), "GET /assets": { data: 0 } });
    const seen = vi.fn();
    const { result } = renderHook(() => ({
      read: useApi<number>("/incidents/1"),
      good: useAct(async (x: number) => x * 2, { refresh: ["/incidents"], done: (r) => `Saved ${r}`, onSuccess: seen }),
      bad: useAct(async () => { throw new Error("Not allowed"); }),
      quiet: useAct(async () => { throw new Error("Hidden"); }, { quiet: true }),
    }), wrap());
    await waitFor(() => expect(result.current.read.data).toBe(1));
    await act(() => result.current.good.mutateAsync(21));
    expect(seen).toHaveBeenCalledWith(42, 21);
    await waitFor(() => expect(result.current.read.data).toBe(2));
    await act(async () => { await result.current.bad.mutateAsync(undefined).catch(() => {}); await result.current.quiet.mutateAsync(undefined).catch(() => {}); });
    expect(useUi.getState().toasts.map((t) => t.text)).toEqual(["Saved 42", "Not allowed"]);
  });

  it("keeps filters in the address bar and leaves the rest of it alone", () => {
    const { result } = renderHook(() => useFilters(["severity", "status"] as const), wrap("/x?tab=alerts&severity=high"));
    expect(result.current).toMatchObject({ values: { severity: "high", status: "" }, active: 1 });
    act(() => result.current.set("status", "open"));
    expect(screen.getByTestId("where")).toHaveTextContent("/x?tab=alerts&severity=high&status=open");
    act(() => result.current.set("status", ""));
    act(() => result.current.clear());
    expect(screen.getByTestId("where")).toHaveTextContent("/x?tab=alerts");
  });
});

describe("live stream", () => {
  const sockets: Socket[] = [];
  class Socket {
    onmessage: ((m: { data: string }) => void) | null = null;
    onclose: (() => void) | null = null;
    closed = false;
    constructor(readonly url: string) { sockets.push(this); }
    close() { if (!this.closed) { this.closed = true; this.onclose?.(); } }
    say(type: string, payload: unknown = {}) { this.onmessage?.({ data: JSON.stringify({ type, payload }) }); }
  }
  beforeEach(() => {
    sockets.length = 0;
    vi.stubGlobal("WebSocket", Socket);
    vi.useFakeTimers();
    signIn();
  });
  afterEach(() => { vi.useRealTimers(); });
  const settle = (ms = 0) => act(() => vi.advanceTimersByTimeAsync(ms));

  it("connects with a one-time ticket, loads recent events and adds new ones", async () => {
    server({ "POST /auth/ws-ticket": { data: { ticket: "a/b" } }, "GET /intelligence/events": { data: [event(1)] } });
    const { unmount } = renderHook(() => useLiveStream(), wrap());
    expect(useStream.getState().status).toBe("connecting");
    await settle();
    expect(sockets[0].url).toMatch(/^ws:.*\/ws\/v1\/live-events\?ticket=a%2Fb$/);
    act(() => sockets[0].say("ready"));
    await settle();
    act(() => { sockets[0].say("security_event", event(2)); sockets[0].say("security_event", event(2)); sockets[0].say("ingest_rate", { count: 9 }); });
    expect(useStream.getState()).toMatchObject({ status: "connected", rates: [{ count: 9 }] });
    expect(useStream.getState().events.map((e) => e.id)).toEqual(["e2", "e1"]);
    unmount();
    expect(sockets[0].closed).toBe(true);
    await settle(60_000);
    expect(sockets).toHaveLength(1);
  });

  it("comes back after a drop and asks only for what it missed", async () => {
    const calls = server({ "POST /auth/ws-ticket": { data: { ticket: "t" } }, "GET /intelligence/events": { data: [event(5)] } });
    renderHook(() => useLiveStream(), wrap());
    await settle();
    act(() => sockets[0].say("ready"));
    await settle();
    act(() => sockets[0].close());
    expect(useStream.getState().status).toBe("reconnecting");
    await settle(1000);
    expect(sockets).toHaveLength(2);
    act(() => sockets[1].say("ready"));
    await settle();
    const since = new Date(Date.parse(event(5).ingested_at) - 600_000).toISOString();
    expect(new URLSearchParams(calls.at(-1)!.path.split("?")[1]).get("since")).toBe(since);
  });

  it("closes a silent connection, and keeps trying when no ticket is given", async () => {
    let ok = true;
    const calls = server({ "POST /auth/ws-ticket": () => (ok ? { data: { ticket: "t" } } : { status: 503, error: {} }), "GET /intelligence/events": { data: [] } });
    renderHook(() => useLiveStream(), wrap());
    await settle();
    act(() => sockets[0].say("ready"));
    ok = false;
    await settle(45_000);
    expect(sockets[0].closed).toBe(true);
    await settle(1000 + 2000 + 4000);
    expect(calls.filter((c) => c.path === "/auth/ws-ticket").length).toBe(4);
    expect([0, 3, 20].map(backoff)).toEqual([1000, 8000, 30_000]);
  });

  it("reads out critical alerts, shows notifications and refreshes the screens they change once", async () => {
    let reads = 0;
    server({ "POST /auth/ws-ticket": { data: { ticket: "t" } }, "GET /intelligence/events": { data: [] }, "GET /intelligence/summary": () => ({ data: ++reads }) });
    renderHook(() => { useLiveStream(); useApi("/intelligence/summary"); }, wrap());
    await settle();
    act(() => {
      sockets[0].say("ready");
      for (let i = 0; i < 20; i++) sockets[0].say("threat_alert", { is_new: true, severity: "critical", title: "Takeover" });
      sockets[0].say("notification", { severity: "critical", title: "Case opened", deep_link: "/incidents/1" });
    });
    await settle(2100);
    expect(useUi.getState().announcement).toBe("Critical alert: Takeover");
    expect(useUi.getState().toasts).toMatchObject([{ tone: "critical", text: "Case opened", href: "/incidents/1" }]);
    expect(reads).toBe(2);
  });
});
