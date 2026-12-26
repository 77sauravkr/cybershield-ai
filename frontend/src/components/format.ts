import type { Engine, Severity } from "@/types";

export const ENGINES: Record<Engine, { name: string; path: string; color: string; permission: string }> = {
  bankshield: { name: "BankShield", path: "/bankshield", color: "#3987e5", permission: "bankshield:read" },
  leakwatch: { name: "LeakWatch", path: "/leakwatch", color: "#199e70", permission: "leakwatch:read" },
  api_guardian: { name: "API Guardian", path: "/api-guardian", color: "#c98500", permission: "api_guardian:read" },
  fraudsense: { name: "FraudSense AI", path: "/fraudsense", color: "#9085e9", permission: "fraudsense:read" },
  securebank_auditor: { name: "SecureBank Auditor", path: "/auditor", color: "#e66767", permission: "auditor:read" },
  intelligence_hub: { name: "Intelligence Hub", path: "/intelligence", color: "#94a3b8", permission: "intelligence:read" },
};
export const engineName = (e: string | null | undefined) => (e && ENGINES[e as Engine]?.name) || words(e ?? "—");
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

const ACRONYMS: Record<string, string> = { api: "API", cve: "CVE", tls: "TLS", iac: "IaC", mfa: "MFA", ip: "IP", sbom: "SBOM", cors: "CORS", owasp: "OWASP", pdf: "PDF", csv: "CSV", json: "JSON", nbfc: "NBFC", saas: "SaaS", dns: "DNS", http: "HTTP" };
/** `api_service` → `API service` */
export function words(code: string): string {
  const parts = code.replace(/[_-]+/g, " ").trim().split(" ").map((w) => ACRONYMS[w.toLowerCase()] ?? w);
  const text = parts.join(" ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const compact = new Intl.NumberFormat("en-IN", { notation: "compact", maximumFractionDigits: 1 });
const full = new Intl.NumberFormat("en-IN", { maximumFractionDigits: 1 });
export const num = (n: number | null | undefined) => (n == null ? "—" : Math.abs(n) >= 100_000 ? compact.format(n) : full.format(n));
export const money = (n: number, currency: string) => new Intl.NumberFormat("en-IN", { style: "currency", currency, maximumFractionDigits: 2 }).format(n);
export const plural = (n: number, one: string, many = `${one}s`) => `${num(n)} ${n === 1 ? one : many}`;

let zone = "Asia/Kolkata";
export const setZone = (tz: string | undefined) => { zone = tz || "Asia/Kolkata"; };
export const dateTime = (iso: string | null | undefined, seconds = false) =>
  iso ? new Intl.DateTimeFormat("en-IN", { timeZone: zone, day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: seconds ? "2-digit" : undefined, hour12: false }).format(new Date(iso)) : "—";
export const day = (iso: string | null | undefined, year = false) =>
  iso ? new Intl.DateTimeFormat("en-IN", { timeZone: zone, day: "numeric", month: "short", year: year ? "numeric" : undefined }).format(new Date(iso)) : "—";
export const fullTime = (iso: string) => new Intl.DateTimeFormat("en-IN", { timeZone: zone, dateStyle: "medium", timeStyle: "long" }).format(new Date(iso));

export function ago(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "Never";
  const s = Math.round((now - Date.parse(iso)) / 1000);
  if (s < 0) return `in ${span(-s)}`;
  return s < 45 ? "Just now" : `${span(s)} ago`;
}
export function span(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86_400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86_400)}d`;
}

const OLD_ZONES: Record<string, string> = { "Asia/Calcutta": "Asia/Kolkata", "Asia/Katmandu": "Asia/Kathmandu", "Asia/Rangoon": "Asia/Yangon", "Asia/Saigon": "Asia/Ho_Chi_Minh" };
const current = (z: string) => OLD_ZONES[z] ?? z;
/** Chrome still reports some zones by a name that was replaced long ago. */
export const localZone = () => current(Intl.DateTimeFormat().resolvedOptions().timeZone || "Asia/Kolkata");
export const zones = () => [...new Set(Intl.supportedValuesOf("timeZone").map(current))].sort();
