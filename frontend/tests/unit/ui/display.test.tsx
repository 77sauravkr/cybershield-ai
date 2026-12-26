import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { BarList, MatrixChart, SeverityDonut, Sparkline, TimeSeriesChart } from "@/components/charts";
import { IncidentTimeline } from "@/components/ui/IncidentTimeline";
import { highlight, JsonEvidenceDrawer } from "@/components/ui/JsonEvidenceDrawer";
import { KpiStatCard } from "@/components/ui/KpiStatCard";
import { Card, Chip, EmptyState, ErrorRetryCard, Facts, Loaded, Meter, PageHeader, Progress, RiskBadge, StatusBadge, SyntheticBadge } from "@/components/ui/status";
import type { TimelineItem } from "@/types";
import { a11y, show } from "../helpers";

const HOSTILE = `<img src=x onerror="alert(1)"><script>alert(1)</script>`;

describe("badges and states", () => {
  it("always says the level in words", () => {
    render(<><RiskBadge level="critical" score={91.6} /><RiskBadge level="P2" /><RiskBadge level="mystery" /><StatusBadge status="pending_approval" /><StatusBadge status="open" label="Needs work" /><SyntheticBadge /><Chip mono>x</Chip></>);
    for (const text of ["Critical", "P2", "Mystery", "Pending approval", "Needs work", "Synthetic"]) expect(screen.getByText(text, { exact: false })).toBeInTheDocument();
    expect(screen.getByText("· 92")).toBeInTheDocument();
  });

  it("shows loading, then an error with a retry, then the data or an empty note", async () => {
    const refetch = vi.fn();
    const q = { error: null, isPending: true, refetch };
    const view = (query: Parameters<typeof Loaded<number[]>>[0]["query"]) => <Loaded query={query} empty={<EmptyState title="No cases" action={<button>New</button>}>All quiet.</EmptyState>}>{(d) => <p>{d.length} rows</p>}</Loaded>;
    const { rerender } = render(view(q));
    expect(screen.getByRole("status", { name: "Loading" })).toBeInTheDocument();
    rerender(view({ ...q, error: new Error("The server can't be reached.") }));
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(refetch).toHaveBeenCalledOnce();
    rerender(view({ ...q, data: [] }));
    expect(screen.getByText("All quiet.")).toBeInTheDocument();
    rerender(view({ ...q, data: [1, 2], error: new Error("later refresh failed") }));
    expect(screen.getByText("2 rows")).toBeInTheDocument();
    render(<ErrorRetryCard error={new Error("No access")} />);
    expect(within(screen.getByRole("alert")).queryByRole("button")).toBeNull();
  });

  it("lays out headers, facts and meters that a screen reader can follow", async () => {
    const { container } = render(<main><PageHeader title="Assets" actions={<button>Add</button>}>All systems</PageHeader><Card title="Facts" action={<button>Edit</button>}><Facts items={[["Owner", null], ["Hidden", undefined], ["Zone", "dmz"]]} /></Card><Card flush>x</Card>{[90, 70, 50, 10].map((v) => <Meter key={v} value={v} label={`Risk ${v}`} />)}<Progress value={40} label="Scan" /></main>);
    expect(screen.queryByText("Hidden")).toBeNull();
    expect(screen.getByText("—")).toBeInTheDocument();
    expect(screen.getByRole("meter", { name: "Risk 90" })).toHaveAttribute("aria-valuenow", "90");
    expect(screen.getByRole("progressbar", { name: "Scan" })).toHaveAttribute("aria-valuenow", "40");
    expect(await a11y(container)).toEqual([]);
  });
});

describe("KPI card", () => {
  it("colours a rise by whether it is good", () => {
    show(<><KpiStatCard label="Risk" value={70} delta={5} deltaLabel="vs last week" trend={[1, 3, 2]} /><KpiStatCard label="Coverage" value={70} unit="%" delta={5} upIsGood to="/x" /><KpiStatCard label="Flat" value={null} delta={0} /><KpiStatCard label="Plain" value={1} note="Since Monday" /></>);
    const [risk, coverage] = screen.getAllByText("+5");
    expect(risk).toHaveClass("text-high");
    expect(coverage).toHaveClass("text-safe");
    expect(screen.getByRole("link")).toHaveAttribute("href", "/x");
    expect(screen.getByText("—")).toBeInTheDocument();
    expect(screen.getByText("Since Monday")).toBeInTheDocument();
  });
});

describe("hostile text stays text", () => {
  it("in JSON evidence", async () => {
    const value = { log: HOSTILE, n: -1.5, ok: true, none: null, quote: 'a"b' };
    const close = vi.fn();
    const { container } = render(<JsonEvidenceDrawer title={HOSTILE} value={value} onClose={close}><p>Context</p></JsonEvidenceDrawer>);
    expect(container.querySelector("script, img")).toBeNull();
    expect(screen.getByRole("region", { name: "JSON" }).textContent).toBe(JSON.stringify(value, null, 2));
    expect(await screen.findByText(/^SHA-256 [0-9a-f]{16}…$/)).toBeInTheDocument();
    expect(await a11y(container)).toEqual([]);
    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(close).toHaveBeenCalledOnce();
  });
  it("and highlighting loses no character", () => {
    const { container } = render(<>{highlight('{"a": [1e5, "x:\\"y\\"", false]}')}</>);
    expect(container.textContent).toBe('{"a": [1e5, "x:\\"y\\"", false]}');
  });
  it("in a case timeline", async () => {
    const items: TimelineItem[] = [{ at: "2026-01-01T00:00:00Z", kind: "note", title: HOSTILE, engine: null, severity: null, by: "Asha", description: HOSTILE }, { at: "2026-01-01T00:01:00Z", kind: "threat_alert", title: "Spray", engine: "bankshield", severity: "high", by: "System", description: null }];
    const open = vi.fn();
    const { container, rerender } = render(<IncidentTimeline items={items} onOpen={open} />);
    expect(container.querySelector("script, img")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Spray" }));
    expect(open).toHaveBeenCalledWith(items[1]);
    expect(screen.getByText("BankShield")).toBeInTheDocument();
    rerender(<IncidentTimeline items={items} />);
    expect(screen.queryByRole("button")).toBeNull();
  });
});

describe("charts", () => {
  it("offers every number as a table", async () => {
    const rows = [{ x: "Mon", a: 1, b: 1500 }, { x: "Tue", a: 2, b: null }];
    const series = [{ key: "a", name: "Alerts" }, { key: "b", name: "Events" }];
    const { container } = render(<>{(["line", "bar", "area"] as const).map((kind) => <TimeSeriesChart key={kind} kind={kind} label={`Activity ${kind}`} rows={rows} series={series} max={10} markers={[{ y: 5, label: "Limit" }]} />)}</>);
    expect(screen.getByRole("img", { name: /^Activity line/ })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /view of Activity bar/ }));
    const table = screen.getByRole("table", { name: "Activity bar" });
    expect(within(table).getAllByRole("row").map((r) => [...r.children].map((c) => c.textContent))).toEqual([["Time", "Alerts", "Events"], ["Mon", "1", "1,500"], ["Tue", "2", "—"]]);
    expect(await a11y(container)).toEqual([]);
  });
  it("lists severity counts beside the ring, even when there are none", () => {
    render(<><SeverityDonut label="Open alerts" counts={{ critical: 2, low: 1 }} /><SeverityDonut label="Nothing" counts={{}} /></>);
    expect(within(screen.getByRole("figure", { name: "Open alerts" })).getAllByRole("definition").map((d) => d.textContent)).toEqual(["2", "0", "0", "1"]);
    expect(within(screen.getByRole("figure", { name: "Nothing" })).getAllByRole("definition").map((d) => d.textContent)).toEqual(["0", "0", "0", "0"]);
  });
  it("draws bars to scale, a finding matrix and a flat sparkline", async () => {
    const { container } = render(<><BarList label="Factors" unit="%" items={[{ key: "a", name: "Speed", value: 40 }, { key: "b", name: "Amount", value: -20, color: "red" }]} /><MatrixChart label="Findings" rows={[{ name: "CVE-1", cvss: 9.8, priority: 95, group: "Exploited now" }, { name: "CVE-2", cvss: 5, priority: 30, group: "Not exploited" }]} /><Sparkline values={[3, 3]} /></>);
    expect([...container.querySelectorAll<HTMLElement>("li .h-full")].map((b) => b.style.width)).toEqual(["100%", "50%"]);
    await userEvent.click(screen.getByRole("button", { name: /Table/ }));
    expect(screen.getByRole("row", { name: "CVE-1 9.8 95" })).toBeInTheDocument();
    expect(container.querySelector("polyline")!.getAttribute("points")).not.toContain("NaN");
  });
});
