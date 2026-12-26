import { describe, expect, it } from "vitest";
import { ago, dateTime, day, engineName, fullTime, localZone, money, num, plural, setZone, span, words, zones } from "@/components/format";
import { iocType } from "@/components/layout/CommandSearch";
import { device } from "@/features/account/AccountPage";
import { parseCsv, readAssets } from "@/features/assets/importer";
import { layout, reach, type GraphNode } from "@/features/intelligence/EntityGraph";

describe("format", () => {
  it("writes codes as words", () => {
    expect(words("api_service")).toBe("API service");
    expect(words("mfa-reset")).toBe("MFA reset");
    expect(engineName("fraudsense")).toBe("FraudSense AI");
    expect(engineName("other_tool")).toBe("Other tool");
    expect(engineName(null)).toBe("—");
  });
  it("writes numbers the Indian way", () => {
    expect(num(null)).toBe("—");
    expect(num(12_345.67)).toBe("12,345.7");
    expect(num(250_000)).toMatch(/^2\.5\s?L$/);
    expect(money(150_000, "INR")).toContain("1,50,000");
    expect(plural(1, "case")).toBe("1 case");
    expect(plural(2, "entry", "entries")).toBe("2 entries");
  });
  it("shows times in the organisation's zone", () => {
    const at = "2026-01-01T20:00:00Z";
    setZone("Asia/Kolkata");
    expect(dateTime(at)).toMatch(/2 Jan.*01:30/);
    expect(day(at, true)).toMatch(/2 Jan 2026/);
    setZone("UTC");
    expect(dateTime(at, true)).toMatch(/1 Jan.*20:00:00/);
    expect(fullTime(at)).toContain("2026");
    expect(dateTime(null)).toBe("—");
    expect(day(undefined)).toBe("—");
    setZone(undefined);
  });
  it("writes ages and lengths", () => {
    const now = Date.parse("2026-01-02T00:00:00Z");
    expect(ago(null)).toBe("Never");
    expect(ago("2026-01-01T23:59:50Z", now)).toBe("Just now");
    expect(ago("2026-01-01T22:30:00Z", now)).toBe("1h 30m ago");
    expect(ago("2026-01-02T00:05:00Z", now)).toBe("in 5m");
    expect([span(9), span(200_000)]).toEqual(["9s", "2d"]);
  });
  it("offers current zone names only", () => {
    expect(zones()).toContain("Asia/Kolkata");
    expect(zones()).not.toContain("Asia/Calcutta");
    expect(localZone()).toBeTruthy();
  });
});

describe("asset import", () => {
  it("reads quotes, commas, line breaks and a byte order mark", () => {
    expect(parseCsv('\uFEFFName,Asset_Type\r\n"Core, ""main""",server\r\n\r\n"two\nlines",api\n')).toEqual([{ name: 'Core, "main"', asset_type: "server" }, { name: "two\nlines", asset_type: "api" }]);
    expect(parseCsv("")).toEqual([]);
  });
  it("splits lists and drops empty or unknown columns", () => {
    expect(readAssets("name,asset_type,tags,owner_team,extra\nUPI,api_service,a; b;,,x", false)).toEqual([{ name: "UPI", asset_type: "api_service", tags: ["a", "b"] }]);
    expect(readAssets('{"assets":[{"name":"A","asset_type":"server","tags":["x"]}]}', true)).toEqual([{ name: "A", asset_type: "server", tags: ["x"] }]);
  });
  it("says what is wrong with a file", () => {
    expect(() => readAssets("{", true)).toThrow("not valid JSON");
    expect(() => readAssets("[]", true)).toThrow("No assets");
    expect(() => readAssets("name,asset_type\nA,server\nB,", false)).toThrow("Row 2");
    expect(() => readAssets(`name,asset_type\n${"A,server\n".repeat(501)}`, false)).toThrow("500");
  });
});

describe("entity graph", () => {
  const edges = [["a", "b"], ["b", "c"], ["c", "d"], ["x", "y"]].map(([source, target]) => ({ source, target, kind: "k" }));
  it("reaches two steps in both directions", () => {
    expect([...reach(edges, "a")].sort()).toEqual(["a", "b", "c"]);
    expect([...reach(edges, "d", 1)].sort()).toEqual(["c", "d"]);
    expect([...reach(edges, "alone")]).toEqual(["alone"]);
  });
  it("gives every node its own place", () => {
    const nodes = Array.from({ length: 40 }, (_, i): GraphNode => ({ id: `${i}`, kind: ["asset", "alert", "incident", "new_kind"][i % 4], label: "" }));
    const placed = layout(nodes);
    expect(placed).toHaveLength(40);
    expect(new Set(placed.map((p) => `${p.position.x},${p.position.y}`)).size).toBe(40);
  });
});

it("recognises indicators", () => {
  expect(["cve-2024-12345", "10.0.0.1", "2001:db8::1", "a".repeat(64), "login.bank.example", "hello", "a b.com"].map(iocType)).toEqual(["cve", "ip", "ip", "hash", "domain", null, null]);
});

it("names a device from its browser line", () => {
  expect(device(null)).toBe("Unknown device");
  expect(device("Mozilla/5.0 (Windows NT 10.0) AppleWebKit Chrome/130 Safari/537 Edg/130")).toBe("Edge on Windows");
  expect(device("Mozilla/5.0 (iPhone; CPU iPhone OS 18 like Mac OS X) Version/18 Safari/604")).toBe("Safari on iOS");
  expect(device("python-httpx/0.28")).toBe("python-httpx");
});
