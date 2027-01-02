import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it, vi } from "vitest";
import { returnPath } from "@/features/auth/SsoCompletePage";
import { RETURN_TO, StepUp } from "@/features/auth/StepUp";
import { IngestionKeys, KeyWarnings, type Key } from "@/features/settings/IngestionKeys";
import { ApiError, del, download, post, setToken } from "@/services/api";
import { a11y, server, show, signIn } from "../helpers";

const ASK = { status: 403, error: { code: "STEP_UP_REQUIRED", message: "Confirm it is you to continue." } };
const KEY: Key = { id: "k1", label: "Core banking", key_prefix: "cs_live_ab", scopes: ["bankshield:ingest"], status: "active", created_at: "2026-12-01T00:00:00Z", expires_at: "2027-01-05T00:00:00Z", allowed_cidrs: [], cert_fingerprint_sha256: null, has_signing_secret: false, require_signature: false };
const KEYS = "/organizations/o1/ingestion-keys";

beforeEach(() => { signIn({ permissions: ["org:update"] }); setToken("old"); sessionStorage.clear(); });

/** Refuses until the new token is used. */
const guarded = (data: unknown) => ({ headers }: { headers: Record<string, string> }) => (headers.Authorization === "Bearer fresh" ? { data } : ASK);

it("asks for a code and then finishes the action by itself", async () => {
  const calls = server({ "GET /auth/mfa/step-up": { data: { methods: ["totp", "backup_code"] } }, "POST /auth/mfa/step-up": ({ body }) => ((body as { totp_code: string }).totp_code === "123456" ? { data: { access_token: "fresh" } } : { status: 400, error: { code: "INVALID_TOTP_CODE", message: "That code is not valid." } }), "POST /x": guarded("done") });
  const { container } = show(<StepUp />);
  const first = post("/x", { a: 1 });
  const second = post("/x", { a: 2 });
  const dialog = await screen.findByRole("dialog", { name: "Confirm it's you" });
  const box = await within(dialog).findByLabelText("6-digit code");
  expect(await a11y(container)).toEqual([]);
  await userEvent.type(box, "000000");
  await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("not valid");
  await userEvent.clear(box);
  await userEvent.type(box, "123456");
  await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
  await expect(first).resolves.toBe("done");
  await expect(second).resolves.toBe("done"); // both waited for one dialog
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(calls.filter((c) => c.path === "/x").map((c) => c.body)).toEqual([{ a: 1 }, { a: 2 }, { a: 1 }, { a: 2 }]);
});

it("closing the dialog cancels the action, and the next try asks again", async () => {
  const calls = server({ "GET /auth/mfa/step-up": { data: { methods: ["totp", "backup_code"] } }, "GET /file": ASK, "DELETE /x": ASK });
  show(<StepUp />);
  for (const act of [() => del("/x"), () => download("/file", "a.txt")]) {
    const result = act().catch((e: ApiError) => e.code);
    await userEvent.click(await screen.findByRole("button", { name: "Close" }));
    expect(await result).toBe("STEP_UP_REQUIRED");
  }
  expect(calls.filter((c) => c.path === "/x")).toHaveLength(1);
});

it("takes a backup code", async () => {
  const calls = server({ "GET /auth/mfa/step-up": { data: { methods: ["totp", "backup_code"] } }, "POST /auth/mfa/step-up": { data: { access_token: "fresh" } }, "DELETE /x": guarded(1) });
  show(<StepUp />);
  const result = del("/x");
  await userEvent.click(await screen.findByRole("button", { name: "Use a backup code" }));
  await userEvent.type(screen.getByLabelText("Backup code"), "ABCDE-23456");
  await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
  await expect(result).resolves.toBe(1);
  expect(calls.find((c) => c.method === "POST")?.body).toEqual({ backup_code: "ABCDE-23456" });
});

it("people without a second step are sent to set one up", async () => {
  server({ "GET /auth/mfa/step-up": { data: { methods: [] } }, "DELETE /x": ASK });
  show(<StepUp />);
  const result = del("/x").catch((e: ApiError) => e.code);
  await userEvent.click(await screen.findByRole("button", { name: "Set up two-step verification" }));
  expect(await result).toBe("STEP_UP_REQUIRED");
  expect(screen.getByTestId("where")).toHaveTextContent("/mfa-setup");
});

it("company sign-in goes to the provider and comes back to the same page", async () => {
  const calls = server({ "GET /auth/mfa/step-up": { data: { methods: ["sso"] } }, "POST /auth/sso/start": { data: { redirect_url: "#idp" } }, "DELETE /x": ASK });
  show(<StepUp />);
  void del("/x").catch(() => undefined);
  await userEvent.click(await screen.findByRole("button", { name: "Sign in again with your company" }));
  await waitFor(() => expect(sessionStorage.getItem(RETURN_TO)).toBe("/"));
  expect(calls.find((c) => c.path === "/auth/sso/start")?.body).toEqual({ email: "asha@example.com", reauthenticate: true });
  for (const [kept, next] of [["/settings?tab=keys", "/settings?tab=keys"], ["//evil.example", "/dashboard"], ["/\\evil.example", "/dashboard"], ["https://evil.example", "/dashboard"]]) {
    sessionStorage.setItem(RETURN_TO, kept!);
    expect(returnPath()).toBe(next);
  }
});

it("a new key sends its limits and shows both secrets once", async () => {
  const calls = server({ [`GET ${KEYS}`]: { data: [] }, [`POST ${KEYS}`]: { data: { api_key: "cs_live_1", signing_secret: "css_1" } } });
  const { container } = show(<IngestionKeys />);
  await userEvent.click(screen.getByRole("button", { name: "New key" }));
  await userEvent.type(screen.getByLabelText("What uses it"), "Core feed");
  await userEvent.type(screen.getByLabelText(/^Networks it may be used from/), "203.0.113.0/24\n198.51.100.7");
  await userEvent.click(screen.getByLabelText("Accept signed requests only"));
  expect(await a11y(container)).toEqual([]);
  await userEvent.click(screen.getByRole("button", { name: "Create" }));
  expect(await screen.findByText("css_1")).toBeInTheDocument();
  expect(screen.getByText("cs_live_1")).toBeInTheDocument();
  const body = calls.find((c) => c.method === "POST")?.body as Record<string, string>;
  expect(body).toMatchObject({ label: "Core feed", scopes: ["bankshield:ingest"], allowed_cidrs: ["203.0.113.0/24", "198.51.100.7"], require_signature: true, cert_fingerprint_sha256: null });
  expect(Math.round((Date.parse(body.expires_at!) - Date.now()) / 86_400_000)).toBe(90);
});

it("changing a key keeps its end date unless a new one is given", async () => {
  const calls = server({ [`GET ${KEYS}`]: { data: [KEY, { ...KEY, id: "k2", label: "Old", status: "revoked" }] }, [`PATCH ${KEYS}/k1`]: { data: KEY }, [`POST ${KEYS}/k1/signing-secret`]: { data: { signing_secret: "css_2" } } });
  show(<IngestionKeys />);
  await userEvent.click(await screen.findByRole("button", { name: "Change Core banking" }));
  expect(screen.queryByRole("button", { name: "Change Old" })).toBeNull();
  expect(screen.getByLabelText("Accept signed requests only")).toBeDisabled(); // no secret yet
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(calls.find((c) => c.method === "PATCH")?.body).not.toHaveProperty("expires_at");
  await userEvent.click(screen.getByRole("button", { name: "Change Core banking" }));
  await userEvent.click(screen.getByRole("button", { name: "Create signing secret" }));
  expect(await screen.findByText("css_2")).toBeInTheDocument();
});

it.each([
  [{ expires_at: null }, ["No end date", "Works from any network"]],
  [{ expires_at: "2027-01-05T00:00:00Z", allowed_cidrs: ["10.0.0.0/8"] }, ["Ends in 4 days"]],
  [{ expires_at: "2027-03-05T00:00:00Z", allowed_cidrs: ["10.0.0.0/8"] }, []],
  [{ status: "expired" }, []],
])("warns about %o", (change, expected) => {
  vi.useFakeTimers();
  const { container } = show(<KeyWarnings k={{ ...KEY, ...change }} now={Date.parse("2027-01-01T00:00:00Z")} />);
  expect([...container.querySelectorAll("span")].map((s) => s.textContent)).toEqual(expected);
});
