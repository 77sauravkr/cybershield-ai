import { create } from "zustand";

export interface Toast { id: number; tone: "info" | "success" | "error" | "critical"; text: string; href?: string }

interface UiState {
  collapsed: boolean;
  drawer: boolean;
  command: boolean;
  toasts: Toast[];
  announcement: string;
  toggleSidebar: () => void;
  setDrawer: (open: boolean) => void;
  setCommand: (open: boolean) => void;
  toast: (tone: Toast["tone"], text: string, href?: string) => void;
  dismiss: (id: number) => void;
  announce: (text: string) => void;
}

const KEY = "cs.sidebar";
const saved = () => { try { return localStorage.getItem(KEY) === "1"; } catch { return false; } };
let next = 1;

export const useUi = create<UiState>((set, get) => ({
  collapsed: saved(),
  drawer: false,
  command: false,
  toasts: [],
  announcement: "",
  toggleSidebar: () => {
    const collapsed = !get().collapsed;
    try { localStorage.setItem(KEY, collapsed ? "1" : "0"); } catch { /* private mode: the choice lasts for this visit */ }
    set({ collapsed });
  },
  setDrawer: (drawer) => set({ drawer }),
  setCommand: (command) => set({ command }),
  toast: (tone, text, href) => {
    const id = next++;
    set((s) => ({ toasts: [...s.toasts.slice(-3), { id, tone, text, href }] }));
    if (tone !== "error") setTimeout(() => get().dismiss(id), tone === "critical" ? 12_000 : 6_000);
  },
  dismiss: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
  announce: (announcement) => set({ announcement }),
}));

export const toast = (tone: Toast["tone"], text: string, href?: string) => useUi.getState().toast(tone, text, href);
