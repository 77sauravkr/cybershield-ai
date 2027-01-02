import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it } from "vitest";
import ResiliencePage from "@/features/resilience/ResiliencePage";
import { EncryptionKey } from "@/features/settings/EncryptionKey";
import { a11y, server, show, signIn } from "../helpers";

beforeEach(() => signIn({ permissions: ["deception:read", "deception:manage", "reports:read", "reports:write", "org:update"] }));
const TRAP = { id: "t1", trap_type: "api_key", label: "Old CI key", placed_at: "the wiki", hint: "cs_live_ab", trigger_count: 2, last_triggered_at: "2027-01-02T05:00:00Z", last_source_ip: "203.0.113.9", created_at: "2027-01-01T05:00:00Z" };

it("a used decoy stands out, and a new one is shown once", async () => {
  const calls = server({ "GET /deception/canaries": { data: [TRAP] }, "POST /deception/canaries": { data: { value: "cs_live_decoy" } } });
  const { container } = show(<ResiliencePage />);
  expect(await screen.findByText("Used 2 times")).toBeInTheDocument();
  expect(await a11y(container)).toEqual([]);
  await userEvent.click(screen.getByRole("button", { name: "New decoy" }));
  await userEvent.type(screen.getByLabelText(/^Name/), "Backup key");
  await userEvent.type(screen.getByLabelText(/^Where you will put it/), "Shared drive");
  await userEvent.click(screen.getByRole("button", { name: "Create" }));
  expect(await screen.findByText("cs_live_decoy")).toBeInTheDocument();
  expect(calls.find((c) => c.method === "POST")?.body).toEqual({ trap_type: "api_key", label: "Backup key", placed_at: "Shared drive" });
});

it("a missed attack is never shown as noticed", async () => {
  const run = { report_id: "r1", report_type: "attack_simulation", status: "completed", created_at: "2027-01-02T05:00:00Z", error_summary: null };
  const results = [{ code: "SIM-01", title: "Password guessing", area: "Sign-in", caught: true, seen: ["BS_BRUTE_FORCE_ACCOUNT"], error: null, ms: 5 }, { code: "SIM-02", title: "Impossible travel", area: "Sign-in", caught: false, seen: [], error: null, ms: 5 }];
  server({ "GET /reports/history": { data: [run], page: { has_more: false } }, "GET /reports/r1": { data: { ...run, results } } });
  const { container } = show(<ResiliencePage />, "/?tab=simulation");
  expect(await screen.findByText("Missed", { selector: "span" })).toBeInTheDocument();
  expect(screen.getByText("of 2")).toBeInTheDocument();
  expect(await a11y(container)).toEqual([]);
});

it("an own key is offered only where it can work", async () => {
  server({ "GET /organizations/o1/encryption-key": { data: { key_arn: null, available: false } } });
  show(<EncryptionKey />);
  expect(await screen.findByText(/possible when the platform runs on AWS/)).toBeInTheDocument();
});

it("saves and clears an own key", async () => {
  const calls = server({ "GET /organizations/o1/encryption-key": { data: { key_arn: "arn:aws:kms:x", available: true } }, "PUT /organizations/o1/encryption-key": { data: { moved: 3 } } });
  show(<EncryptionKey />);
  await userEvent.clear(await screen.findByLabelText(/^KMS key ARN/));
  await userEvent.click(screen.getByRole("button", { name: "Save key" }));
  await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ key_arn: null }));
});
