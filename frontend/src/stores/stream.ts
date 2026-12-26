import { create } from "zustand";
import type { SecurityEvent } from "@/types";

export const MAX_EVENTS = 500;

interface StreamState {
  status: "connecting" | "connected" | "reconnecting" | "off";
  events: SecurityEvent[];
  held: SecurityEvent[];
  dropped: number;
  paused: boolean;
  rates: { at: number; count: number }[];
  setStatus: (status: StreamState["status"]) => void;
  add: (events: SecurityEvent[]) => void;
  addRate: (count: number) => void;
  setPaused: (paused: boolean) => void;
  reset: () => void;
}

const newestFirst = (a: SecurityEvent, b: SecurityEvent) => b.occurred_at.localeCompare(a.occurred_at);

/** Joins two lists without doubles, newest first, and says how many fell off the end. */
export function merge(current: SecurityEvent[], added: SecurityEvent[]): { events: SecurityEvent[]; dropped: number } {
  const seen = new Set(current.map((e) => e.id));
  const fresh = added.filter((e) => !seen.has(e.id) && seen.add(e.id));
  if (!fresh.length) return { events: current, dropped: 0 };
  const all = [...fresh, ...current].sort(newestFirst);
  return { events: all.slice(0, MAX_EVENTS), dropped: Math.max(0, all.length - MAX_EVENTS) };
}

export const useStream = create<StreamState>((set) => ({
  status: "off",
  events: [],
  held: [],
  dropped: 0,
  paused: false,
  rates: [],
  setStatus: (status) => set({ status }),
  add: (added) =>
    set((s) => {
      if (!s.paused) return { events: merge(s.events, added).events };
      const known = new Set(s.events.map((e) => e.id));
      const next = merge(s.held, added.filter((e) => !known.has(e.id)));
      return { held: next.events, dropped: s.dropped + next.dropped };
    }),
  addRate: (count) => set((s) => ({ rates: [...s.rates.filter((r) => r.at > Date.now() - 60_000), { at: Date.now(), count }] })),
  setPaused: (paused) => set((s) => (paused ? { paused } : { paused, events: merge(s.events, s.held).events, held: [], dropped: 0 })),
  reset: () => set({ events: [], held: [], dropped: 0, rates: [], paused: false, status: "off" }),
}));
