import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { ReactElement, ReactNode } from "react";
import { MemoryRouter, useLocation } from "react-router";
import { vi } from "vitest";
import { axe } from "vitest-axe";
import { useSession } from "@/stores/session";
import type { Me, SecurityEvent } from "@/types";

export const ME: Me = {
  id: "u1", email: "asha@example.com", full_name: "Asha Rao", mfa_enabled: true, backup_codes_left: 8, is_platform_admin: false, last_login_at: null,
  organizations: [{ id: "o1", name: "Alpha Bank", slug: "alpha", status: "active", plan_tier: "enterprise", roles: ["ORG_ADMIN"], timezone: "Asia/Kolkata" }, { id: "o2", name: "Beta NBFC", slug: "beta", status: "active", plan_tier: "starter", roles: ["VIEWER"], timezone: "UTC" }],
  organization_id: "o1", roles: ["ORG_ADMIN"], permissions: ["intelligence:read", "incidents:read", "bankshield:read"], mfa_verified: true,
};
export const signIn = (change: Partial<Me> = {}) => useSession.setState({ me: { ...ME, ...change }, status: "ready" });

export const event = (n: number, change: Partial<SecurityEvent> = {}): SecurityEvent => ({
  id: `e${n}`, source_engine: "bankshield", event_category: "auth", event_type: "login_failed", severity: "low", actor_ref: null, asset_id: null, source_ip: null, geo_country: null, geo_asn: null,
  device_fingerprint_hash: null, occurred_at: new Date(1_700_000_000_000 + n * 1000).toISOString(), ingested_at: new Date(1_700_000_000_000 + n * 1000).toISOString(), risk_score: null, normalized_attributes: {}, is_synthetic: false, ...change,
});

export interface Call { method: string; path: string; headers: Record<string, string>; body: unknown }
type Answer = { status?: number; data?: unknown; page?: unknown; error?: unknown; headers?: Record<string, string>; blob?: string };
/** Answers API calls from a table of "METHOD /path" keys and keeps a list of what was asked. */
export function server(answers: Record<string, Answer | ((call: Call) => Answer | Promise<Answer>)>) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    const call: Call = { method: init.method ?? "GET", path: url.replace("/api/v1", ""), headers: init.headers as Record<string, string>, body: typeof init.body === "string" ? JSON.parse(init.body) : init.body };
    calls.push(call);
    const found = answers[`${call.method} ${call.path}`] ?? answers[`${call.method} ${call.path.split("?")[0]}`];
    if (!found) return new Response(JSON.stringify({ error: { code: "NOT_FOUND", message: `No answer for ${call.path}` } }), { status: 404 });
    const a = typeof found === "function" ? await found(call) : found;
    const body = a.blob ?? JSON.stringify(a.error ? { error: a.error } : { data: a.data ?? null, meta: { pagination: a.page } });
    return new Response(body, { status: a.status ?? 200, headers: a.headers });
  }));
  return calls;
}

function Where() {
  const { pathname, search } = useLocation();
  return <output data-testid="where">{pathname + search}</output>;
}
export const client = () => new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
export function Providers({ children, at = "/", query = client() }: { children: ReactNode; at?: string; query?: QueryClient }) {
  return <QueryClientProvider client={query}><MemoryRouter initialEntries={[at]}>{children}<Where /></MemoryRouter></QueryClientProvider>;
}
export const show = (ui: ReactElement, at = "/") => render(ui, { wrapper: ({ children }) => <Providers at={at}>{children}</Providers> });

/** jsdom has no colours or layout, so contrast is left to the browser tests. */
export async function a11y(node: Element): Promise<string[]> {
  const { violations } = await axe(node, { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } });
  return violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.html).join(" | ")}`);
}
