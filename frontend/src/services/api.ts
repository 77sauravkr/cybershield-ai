/** The one way the app talks to the server. The access token lives in memory only; the refresh token is an HttpOnly cookie. */

/** Set only when the public demo is built. Visitors then enter without an account. */
export const DEMO = import.meta.env.VITE_DEMO === "1";

export interface FieldIssue { field: string; issue: string; suggestions?: string[] }
export interface Page { cursor: string | null; has_more: boolean; limit?: number; total?: number }
export interface Reply<T> { data: T; page?: Page }

export class ApiError extends Error {
  constructor(readonly status: number, readonly code: string, message: string, readonly details: FieldIssue[] = [], readonly retryAfter?: number) {
    super(message);
    this.name = "ApiError";
  }
  /** The message for one form field, if the server named it. */
  field(name: string): string | undefined {
    return this.details.find((d) => d.field === name || d.field.endsWith(`.${name}`))?.issue;
  }
}

export interface SessionTokens {
  access_token?: string; organization_id?: string | null; roles?: string[];
  mfa_required?: boolean; mfa_challenge_token?: string; mfa_enrollment_required?: boolean; mfa_methods?: string[]; passkey_available?: boolean;
}

let token: string | null = null;
let onSignedOut: () => void = () => {};
let refreshing: Promise<boolean> | null = null;
let askToConfirm: (() => Promise<boolean>) | null = null;
let confirming: Promise<boolean> | null = null;

export const setToken = (value: string | null | undefined) => { token = value ?? null; };
export const hasToken = () => token !== null;
export const whenSignedOut = (fn: () => void) => { onSignedOut = fn; };
/** `fn` asks the person for a fresh second step, and says whether it worked. */
export const whenStepUpNeeded = (fn: (() => Promise<boolean>) | null) => { askToConfirm = fn; };
export const csrf = () => document.cookie.split("; ").find((c) => c.startsWith("cs_csrf="))?.slice(8) ?? "";

async function send(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<Response> {
  const form = body instanceof FormData;
  const headers: Record<string, string> = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined && !form) headers["Content-Type"] = "application/json";
  if (path.startsWith("/auth/refresh") || path.startsWith("/auth/logout")) headers["X-CSRF-Token"] = decodeURIComponent(csrf());
  try {
    return await fetch(`/api/v1${path}`, { method, headers, credentials: "same-origin", signal, body: form ? (body as FormData) : body === undefined ? undefined : JSON.stringify(body) });
  } catch (error) {
    if ((error as Error).name === "AbortError") throw error;
    throw new ApiError(0, "NETWORK", "The server can't be reached. Check your connection and try again.");
  }
}

async function read<T>(reply: Response): Promise<Reply<T>> {
  const body = await reply.json().catch(() => null);
  if (reply.ok) return { data: body?.data as T, page: body?.meta?.pagination };
  const e = body?.error;
  const retry = Number(reply.headers.get("Retry-After")) || undefined;
  // For a fault on our side, the reference lets support find the exact log line.
  const reference = reply.status >= 500 && body?.meta?.request_id ? ` Reference: ${body.meta.request_id}` : "";
  throw new ApiError(reply.status, e?.code ?? "UNKNOWN", (e?.message ?? "Something went wrong. Try again.") + reference, e?.details ?? [], retry);
}

/** One refresh at a time, also across browser tabs: a refresh token works only once. */
export function refreshSession(): Promise<boolean> {
  if (!csrf()) return Promise.resolve(false);
  const run = async () => {
    try {
      const { data } = await read<SessionTokens>(await send("POST", "/auth/refresh"));
      setToken(data.access_token);
      return true;
    } catch (error) {
      if (error instanceof ApiError && (error.status === 0 || error.status === 429 || error.status >= 500)) throw error;
      return false;
    }
  };
  refreshing ??= (navigator.locks ? navigator.locks.request("cs-refresh", run) : run()).finally(() => { refreshing = null; }) as Promise<boolean>;
  return refreshing;
}

const NO_RETRY = ["/auth/login", "/auth/refresh", "/auth/logout", "/auth/register", "/auth/passkeys/login", "/auth/password-reset"];

/** Critical actions need a recent second step. Ask once, then send the same request again. */
async function confirmed(reply: Response, again: () => Promise<Response>): Promise<Response> {
  if (reply.status !== 403 || !askToConfirm) return reply;
  const body = await reply.clone().json().catch(() => null);
  if (body?.error?.code !== "STEP_UP_REQUIRED") return reply;
  confirming ??= askToConfirm().finally(() => { confirming = null; });
  return (await confirming) ? again() : reply;
}

export async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<Reply<T>> {
  const used = token;
  let reply = await send(method, path, body, signal);
  if (reply.status === 401 && used && !NO_RETRY.some((p) => path.startsWith(p))) {
    if (token !== used || (await refreshSession())) reply = await send(method, path, body, signal);
    if (reply.status === 401) {
      setToken(null);
      onSignedOut();
    }
  }
  return read<T>(await confirmed(reply, () => send(method, path, body, signal)));
}

export const get = <T,>(path: string, signal?: AbortSignal) => request<T>("GET", path, undefined, signal).then((r) => r.data);
export const post = <T,>(path: string, body?: unknown) => request<T>("POST", path, body).then((r) => r.data);
export const patch = <T,>(path: string, body: unknown) => request<T>("PATCH", path, body).then((r) => r.data);
export const put = <T,>(path: string, body: unknown) => request<T>("PUT", path, body).then((r) => r.data);
export const del = <T,>(path: string) => request<T>("DELETE", path).then((r) => r.data);

export function query(params: Record<string, string | number | boolean | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
}

/** Files need the Authorization header, so they are fetched and then handed to the browser. */
export async function download(path: string, name: string): Promise<void> {
  const reply = await confirmed(await send("GET", path), () => send("GET", path));
  if (!reply.ok) await read(reply);
  const url = URL.createObjectURL(await reply.blob());
  const link = Object.assign(document.createElement("a"), { href: url, download: name });
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
