import { describe, expect, it, vi } from "vitest";
import { hasToken, setToken } from "@/services/api";
import { can, useSession } from "@/stores/session";
import { MAX_EVENTS, merge, useStream } from "@/stores/stream";
import { toast, useUi } from "@/stores/ui";
import { event, ME, server } from "../helpers";

describe("live events", () => {
  it("joins without doubles, newest first, and keeps a fixed number", () => {
    const { events, dropped } = merge([event(3), event(1)], [event(2), event(3), event(2)]);
    expect(events.map((e) => e.id)).toEqual(["e3", "e2", "e1"]);
    expect(dropped).toBe(0);
    const full = merge([], Array.from({ length: MAX_EVENTS + 5 }, (_, i) => event(i)));
    expect(full.events).toHaveLength(MAX_EVENTS);
    expect(full.dropped).toBe(5);
    expect(full.events[0].id).toBe(`e${MAX_EVENTS + 4}`);
  });

  it("holds events while paused and lets them in afterwards", () => {
    const s = useStream.getState();
    s.add([event(1)]);
    s.setPaused(true);
    s.add([event(1), event(2)]);
    expect(useStream.getState().events).toHaveLength(1);
    expect(useStream.getState().held.map((e) => e.id)).toEqual(["e2"]);
    s.setPaused(false);
    expect(useStream.getState()).toMatchObject({ held: [], dropped: 0 });
    expect(useStream.getState().events.map((e) => e.id)).toEqual(["e2", "e1"]);
  });

  it("keeps one minute of rates and clears everything on reset", () => {
    vi.useFakeTimers();
    const s = useStream.getState();
    s.addRate(5);
    vi.advanceTimersByTime(61_000);
    s.addRate(7);
    expect(useStream.getState().rates.map((r) => r.count)).toEqual([7]);
    s.add([event(1)]);
    s.reset();
    expect(useStream.getState()).toMatchObject({ events: [], rates: [], status: "off" });
  });
});

describe("session", () => {
  it("is anonymous without a cookie, ready with a token, and offline when the server is down", async () => {
    server({});
    await useSession.getState().boot();
    expect(useSession.getState().status).toBe("anonymous");
    setToken("t");
    server({ "GET /auth/me": { data: ME } });
    await useSession.getState().boot();
    expect(useSession.getState()).toMatchObject({ status: "ready", me: { email: ME.email } });
    server({ "GET /auth/me": { status: 503, error: {} } });
    await useSession.getState().boot();
    expect(useSession.getState().status).toBe("offline");
  });

  it("switches organisation with a new token, and signs out even if the server fails", async () => {
    const calls = server({ "POST /auth/switch-org": { data: { access_token: "t2" } }, "GET /auth/me": { data: { ...ME, organization_id: "o2" } }, "POST /auth/logout": { status: 500, error: {} } });
    await useSession.getState().switchOrg("o2");
    expect(useSession.getState().me?.organization_id).toBe("o2");
    expect(calls[1].headers.Authorization).toBe("Bearer t2");
    await useSession.getState().signOut(true); // the server gives no good answer here: signed out on this side, and the person is told
    expect(useUi.getState().toasts.at(-1)?.text).toMatch(/session may still be open/);
    expect(calls[2].body).toEqual({ revoke_all_sessions: true });
    expect(useSession.getState()).toMatchObject({ status: "anonymous", me: null });
    expect(hasToken()).toBe(false);
  });

  it("knows what a person may do", () => {
    expect(can(ME, "incidents:read")).toBe(true);
    expect(can(ME, "incidents:write")).toBe(false);
    expect(can(null, "incidents:read")).toBe(false);
  });
});

describe("messages and sidebar", () => {
  it("shows four at most, drops old ones by itself and keeps errors until dismissed", () => {
    vi.useFakeTimers();
    for (const n of [1, 2, 3, 4, 5]) toast("info", `m${n}`);
    expect(useUi.getState().toasts.map((t) => t.text)).toEqual(["m2", "m3", "m4", "m5"]);
    toast("error", "bad");
    vi.advanceTimersByTime(60_000);
    expect(useUi.getState().toasts.map((t) => t.text)).toEqual(["bad"]);
    useUi.getState().dismiss(useUi.getState().toasts[0].id);
    expect(useUi.getState().toasts).toEqual([]);
  });

  it("remembers the sidebar", () => {
    useUi.getState().toggleSidebar();
    expect(useUi.getState().collapsed).toBe(true);
    expect(localStorage.getItem("cs.sidebar")).toBe("1");
  });
});
