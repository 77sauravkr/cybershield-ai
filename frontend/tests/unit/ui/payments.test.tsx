import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it } from "vitest";
import { Approvals } from "@/features/bankshield/Approvals";
import { BlockedBeneficiaries, PaymentChecks } from "@/features/fraudsense/PaymentChecks";
import { PaymentPolicy } from "@/features/settings/PaymentPolicy";
import VendorsPage from "@/features/vendors/VendorsPage";
import type { Organisation } from "@/types";
import { a11y, server, show, signIn } from "../helpers";

const HELD = { id: "d1", external_tx_ref: "p-1", account_pseudonym: "acct_1", beneficiary_pseudonym: "ben_1", amount: 700000, currency: "INR", channel: "imps_api", vendor_name: null, decision: "HOLD_FOR_REVIEW", risk_score: 40, reasons: [{ code: "PAY_NEW_BENEFICIARY", reason: "Large transfer to a new beneficiary", effect: "HOLD_FOR_REVIEW" }], degraded: false, latency_ms: 9, resolution: null, resolved_at: null, resolution_note: null, is_synthetic: false, decided_at: "2027-01-02T05:00:00Z" };
const TOTALS = { allowed: 90, step_up: 4, held: 2, waiting: 1, p95_ms: 12.5, incomplete: 0 };
const VENDOR = { id: "v1", name: "Pay Partner", slug: "pay-partner", risk_tier: "high", risk_score: 60, risk_factors: ["High tier", "No payout limit"], linked_key_id: "k1", hourly_payout_cap: 500000, hourly_api_cap: null, active_from_hour: 9, active_to_hour: 18, sla_attested_at: null, vapt_valid_until: null, status: "active", limited: false, limited_until: null, limit_reason: null, suspended_at: null };
const USAGE = [{ hour: "2027-01-02T05:00:00Z", calls: 10, payout: 5000, payouts: 2 }];

beforeEach(() => signIn({ permissions: ["fraudsense:read", "fraudsense:review", "bankshield:read", "vendors:read", "vendors:write", "soar:request", "soar:approve", "org:update"] }));

it("a held payment is released with a reason", async () => {
  const calls = server({ "GET /fraudsense/decisions/summary": { data: TOTALS }, "GET /fraudsense/decisions": { data: [HELD], page: { has_more: false } }, "POST /fraudsense/decisions/d1/resolve": { data: { ...HELD, resolution: "released" } } });
  const { container } = show(<PaymentChecks />);
  await userEvent.click(await screen.findByRole("button", { name: /acct_1/ }));
  const dialog = screen.getByRole("dialog");
  expect(within(dialog).getByText("A hold is a pause, not proof of fraud.")).toBeInTheDocument();
  expect(await a11y(container)).toEqual([]);
  await userEvent.selectOptions(screen.getByLabelText("Your decision"), "released");
  await userEvent.type(screen.getByLabelText(/^What you checked/), "Called the customer back.");
  await userEvent.click(screen.getByRole("button", { name: "Save decision" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(calls.find((c) => c.method === "POST")?.body).toEqual({ outcome: "released", note: "Called the customer back." });
});

it("blocks a beneficiary for every account unless one is named", async () => {
  const calls = server({ "GET /fraudsense/blocked-beneficiaries": { data: [] }, "POST /fraudsense/blocked-beneficiaries": { data: {} } });
  show(<BlockedBeneficiaries />);
  await userEvent.click(screen.getByRole("button", { name: "Block a beneficiary" }));
  await userEvent.type(screen.getByLabelText("Beneficiary pseudonym"), "ben_bad");
  await userEvent.type(screen.getByLabelText("Reason"), "Reported by a bank");
  await userEvent.click(screen.getByRole("button", { name: "Block" }));
  await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ beneficiary_ref: "ben_bad", reason: "Reported by a bank" }));
});

it("approval steps show warnings first and everything on request", async () => {
  const step = { id: "s1", tx_ref: "pay-1", step_type: "checker_approved", actor_ref: "chk", account_ref: "corp", source_ip: null, amount: 100, currency: "INR", item_count: null, findings: [{ code: "BS_MC_SAME_DEVICE", reason: "Both used the same device" }], occurred_at: "2027-01-02T05:00:00Z", is_synthetic: false };
  const calls = server({ "GET /bankshield/workflow-events": { data: [step], page: { has_more: false } } });
  show(<Approvals />);
  expect(await screen.findByText("Both used the same device")).toBeInTheDocument();
  await userEvent.click(screen.getByLabelText("Only steps with a warning"));
  await waitFor(() => expect(calls.some((c) => c.path.includes("flagged=false"))).toBe(true));
});

it("the policy form sends numbers, with defaults for a new organisation", async () => {
  const calls = server({ "PATCH /organizations/o1": { data: {} }, "GET /auth/me": { data: {} } });
  show(<PaymentPolicy o={{ id: "o1", settings: {} } as Organisation} manage />);
  const amount = screen.getByLabelText(/^Ask for a second step from/);
  await userEvent.clear(amount);
  await userEvent.type(amount, "25000");
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ settings: { payment_policy: { step_up_amount: 25000, hold_amount: 500000, cooldown_hours: 24, max_transfers_per_hour: 10, step_up_score: 70, hold_score: 85, on_timeout: "step_up" } } }));
});

it("asking for a cut-off needs a reason, and the same person cannot approve it", async () => {
  let pending: unknown = null;
  const calls = server({ "GET /vendors": { data: [VENDOR] }, "GET /vendors/v1": () => ({ data: { ...VENDOR, usage: USAGE, pending_switch: pending } }), "POST /vendors/v1/circuit-breaker": () => { pending = { action_id: "a1", incident_id: "i1", requested_by: "u1", expires_at: "2027-01-02T09:00:00Z", justification: "Payouts to unknown accounts tonight." }; return { data: {} }; } });
  const { container } = show(<VendorsPage />);
  await userEvent.click(await screen.findByRole("button", { name: "Open Pay Partner" }));
  await userEvent.click(await screen.findByRole("button", { name: "Cut off this vendor" }));
  await userEvent.type(screen.getByLabelText(/^Why/), "Payouts to unknown accounts tonight.");
  await userEvent.click(screen.getByRole("button", { name: "Pause and ask for approval" }));
  expect(await screen.findByText("You asked for this, so somebody else has to decide.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  expect(await a11y(container)).toEqual([]);
  expect(calls.find((c) => c.method === "POST")?.body).toEqual({ justification: "Payouts to unknown accounts tonight." });
});

it("a second person approves the cut-off", async () => {
  const pending = { action_id: "a1", incident_id: "i1", requested_by: "someone-else", expires_at: "2027-01-02T09:00:00Z", justification: "Payouts to unknown accounts tonight." };
  const calls = server({ "GET /vendors": { data: [VENDOR] }, "GET /vendors/v1": { data: { ...VENDOR, usage: USAGE, pending_switch: pending } }, "POST /soar/actions/a1/decision": { data: { status: "executed" } } });
  show(<VendorsPage />, "/vendors?vendor=v1");
  await userEvent.click(await screen.findByRole("button", { name: "Approve" }));
  await userEvent.click(screen.getByRole("button", { name: "Cut off" }));
  await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ decision: "approve" }));
});

it("a new vendor gets a short name made from its name", async () => {
  const calls = server({ "GET /vendors": { data: [] }, "GET /organizations/o1/ingestion-keys": { data: [] }, "POST /vendors": { data: VENDOR } });
  show(<VendorsPage />);
  await userEvent.click(screen.getByRole("button", { name: "Add a vendor" }));
  await userEvent.type(screen.getByLabelText("Name"), "ACME Pay (India)");
  await userEvent.type(screen.getByLabelText(/^Hourly payout limit/), "1000");
  await userEvent.click(screen.getByRole("button", { name: "Add" }));
  await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({ name: "ACME Pay (India)", slug: "acme-pay-india", hourly_payout_cap: 1000, hourly_api_cap: null, linked_key_id: null }));
});
