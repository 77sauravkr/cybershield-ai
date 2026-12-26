import { create } from "zustand";
import { ApiError, get as apiGet, hasToken, post, refreshSession, setToken, whenSignedOut, type SessionTokens } from "@/services/api";
import type { Me } from "@/types";
import { toast } from "./ui";

interface SessionState {
  status: "loading" | "anonymous" | "ready" | "offline";
  me: Me | null;
  boot: () => Promise<void>;
  accept: (tokens: SessionTokens) => Promise<Me>;
  reload: () => Promise<Me>;
  switchOrg: (id: string) => Promise<void>;
  signOut: (everywhere?: boolean) => Promise<void>;
}

export const useSession = create<SessionState>((set, get) => ({
  status: "loading",
  me: null,
  boot: async () => {
    set({ status: "loading" });
    try {
      if (hasToken() || (await refreshSession())) await get().reload();
      else set({ status: "anonymous", me: null });
    } catch {
      set({ status: "offline" }); // the session may still be good, so do not send the person to the login page
    }
  },
  accept: async (tokens) => {
    setToken(tokens.access_token);
    return get().reload();
  },
  reload: async () => {
    const me = await apiGet<Me>("/auth/me");
    set({ me, status: "ready" });
    return me;
  },
  switchOrg: async (id) => {
    await get().accept(await post<SessionTokens>("/auth/switch-org", { organization_id: id }));
  },
  signOut: async (everywhere = false) => {
    try {
      await post("/auth/logout", { revoke_all_sessions: everywhere });
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 401)) toast("error", "The server could not be reached, so your session may still be open there. Sign in again and sign out once more.");
    } finally {
      setToken(null);
      set({ status: "anonymous", me: null });
    }
  },
}));

whenSignedOut(() => useSession.setState({ status: "anonymous", me: null }));

export const can = (me: Me | null, permission: string) => !!me?.permissions.includes(permission);
export const usePermission = (permission: string) => useSession((s) => can(s.me, permission));
export const useOrgId = () => useSession((s) => s.me?.organization_id ?? null);
