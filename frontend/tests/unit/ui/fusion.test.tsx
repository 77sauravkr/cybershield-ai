import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it } from "vitest";
import { ShadowApis } from "@/features/api-guardian/ShadowApis";
import { MuleRings, ringGraph } from "@/features/fraudsense/MuleRings";
import { Incoming } from "@/features/integrations/Incoming";
import { Lookalikes } from "@/features/leakwatch/Lookalikes";
import { a11y, server, show, signIn } from "../helpers";

const RING = { id: "r1", hops: 3, nodes: ["a", "b", "c"], edges: [{ from: "a", to: "b", amount: 50000, count: 1 }, { from: "b", to: "c", amount: 48000, count: 1 }], signals: [{ kind: "circle", reason: "Money went round a, b and c" }], total_amount: 98000, risk_score: 90, status: "confirmed_by_analyst", status_note: "Checked", export_status: "none", first_seen_at: "2027-01-02T05:00:00Z", last_seen_at: "2027-01-02T06:00:00Z", is_synthetic: false };

beforeEach(() => signIn({ permissions: ["fraudsense:read", "fraudsense:review", "api_guardian:read", "api_guardian:write", "leakwatch:read", "leakwatch:manage", "integrations:read", "integrations:write", "intelligence:read"] }));

it("a confirmed ring can be shared as a signed file", async () => {
  const calls = server({ "GET /fraudsense/mule-clusters": { data: [RING], page: { has_more: false } }, "POST /fraudsense/mule-clusters/r1/export": { data: { filename: "ring.csv", content: "x", sha256: "abc123", signature: "sig456" } } });
  const { container } = show(<MuleRings />);
  await userEvent.click(await screen.findByRole("button", { name: /3 accounts/ }));
  expect(screen.getByText(/does not prove/)).toBeInTheDocument();
  expect(await a11y(container)).toEqual([]);
  await userEvent.click(screen.getByRole("button", { name: "Save as CSV" }));
  expect(await screen.findByText("sig456")).toBeInTheDocument();
  expect(calls.find((c) => c.method === "POST")?.body).toEqual({ format: "csv" });
  expect(ringGraph(RING).edges[0]).toEqual({ source: "account:a", target: "account:b", kind: "paid" });
});

it("an unconfirmed ring cannot be shared", async () => {
  const calls = server({ "GET /fraudsense/mule-clusters": { data: [{ ...RING, status: "open" }], page: { has_more: false } }, "POST /fraudsense/mule-clusters/r1/decision": { data: {} } });
  show(<MuleRings />);
  await userEvent.click(await screen.findByRole("button", { name: /3 accounts/ }));
  expect(screen.queryByRole("button", { name: "Save as CSV" })).toBeNull();
  await userEvent.selectOptions(screen.getByLabelText("Your decision"), "dismissed");
  await userEvent.type(screen.getByLabelText("What you checked"), "One family, known to us.");
  await userEvent.click(screen.getByRole("button", { name: "Save decision" }));
  await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ status: "dismissed", note: "One family, known to us." }));
});

it("a shadow API is marked as retired", async () => {
  const api = { id: "s1", host: "api.x.in", method: "GET", path: "/internal/debug", kind: "undocumented", status: "new", status_codes: [200], hit_count: 4, bola_suspect_count: 0, last_seen_at: "2027-01-02T05:00:00Z" };
  const calls = server({ "GET /api-guardian/shadow-endpoints": { data: [api], page: { has_more: false } }, "PATCH /api-guardian/shadow-endpoints/s1": { data: api } });
  const { container } = show(<ShadowApis />);
  await userEvent.selectOptions(await screen.findByLabelText("Status of GET /internal/debug"), "retired");
  await waitFor(() => expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ status: "retired" }));
  expect(await a11y(container)).toEqual([]);
});

it("imitated addresses are never links", async () => {
  const x = { id: "l1", domain: "examp1ebank.in", imitates: "examplebank.in", reason: "Looks like your name", score: 90, issuer: "Free CA", certificate_from: null, detected_at: "2027-01-02T05:00:00Z", takedown_status: "new", is_synthetic: false };
  server({ "GET /leakwatch/lookalike-domains": { data: [x], page: { has_more: false } } });
  show(<Lookalikes domains={[]} />);
  expect((await screen.findByText("examp1ebank.in")).closest("a")).toBeNull();
  expect(screen.queryByRole("button", { name: "Look now" })).toBeNull(); // no verified domain of their own
});

it("a STIX file is sent as it is, and a wrong file is explained", async () => {
  const calls = server({ "GET /integrations/external-sources": { data: [{ source: "pam", label: "Database access control" }] }, "GET /intelligence/feeds/own": { data: [] }, "POST /intelligence/feeds/stix-import": { data: { stored: 1, skipped: 0 } } });
  show(<Incoming />);
  await userEvent.click(await screen.findByRole("button", { name: "Upload a STIX file" }));
  await userEvent.type(screen.getByLabelText("Name of the list"), "CERT-In");
  const box = screen.getByLabelText(/^STIX 2.1 file/);
  await userEvent.upload(box, new File(["nope"], "a.json", { type: "application/json" }));
  await userEvent.click(screen.getByRole("button", { name: "Upload" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("not JSON");
  await userEvent.upload(box, new File(['{"type":"bundle","objects":[]}'], "b.json", { type: "application/json" }));
  await userEvent.click(screen.getByRole("button", { name: "Upload" }));
  await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ type: "bundle", objects: [] }));
});
