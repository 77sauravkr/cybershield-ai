import { Activity, Bell, Boxes, Bug, Building2, FileText, Gauge, Handshake, KeyRound, Network, Plug, Radar, ScrollText, ServerCog, ShieldCheck, Siren, Target, Users, Webhook, type LucideIcon } from "lucide-react";

export interface NavItem { path: string; label: string; icon: LucideIcon; permission?: string }

/** The menu and the route guards read the same list, so a hidden page is also a blocked page. */
export const NAV: { group: string; items: NavItem[] }[] = [
  { group: "Command", items: [{ path: "/dashboard", label: "Overview", icon: Gauge, permission: "intelligence:read" }, { path: "/live", label: "Live Monitor", icon: Activity, permission: "intelligence:read" }] },
  {
    group: "Security engines",
    items: [
      { path: "/bankshield", label: "BankShield", icon: KeyRound, permission: "bankshield:read" }, { path: "/leakwatch", label: "LeakWatch", icon: Radar, permission: "leakwatch:read" },
      { path: "/api-guardian", label: "API Guardian", icon: Webhook, permission: "api_guardian:read" }, { path: "/fraudsense", label: "FraudSense AI", icon: ShieldCheck, permission: "fraudsense:read" },
      { path: "/auditor", label: "SecureBank Auditor", icon: Bug, permission: "auditor:read" },
    ],
  },
  {
    group: "Intelligence and response",
    items: [{ path: "/intelligence", label: "Intelligence Hub", icon: Network, permission: "intelligence:read" }, { path: "/incidents", label: "Incidents", icon: Siren, permission: "incidents:read" }, { path: "/vendors", label: "Vendors", icon: Handshake, permission: "vendors:read" }, { path: "/assets", label: "Assets & ASM", icon: Boxes, permission: "assets:read" }],
  },
  {
    group: "Governance",
    items: [
      { path: "/resilience", label: "Decoys & Attack Tests", icon: Target, permission: "reports:read" }, { path: "/reports", label: "Reports", icon: FileText, permission: "reports:read" }, { path: "/notifications", label: "Notifications", icon: Bell }, { path: "/integrations", label: "Integrations", icon: Plug, permission: "integrations:read" },
      { path: "/users", label: "Users & RBAC", icon: Users, permission: "members:read" }, { path: "/settings", label: "Org Settings", icon: Building2, permission: "org:read" }, { path: "/audit-log", label: "Audit Log", icon: ScrollText, permission: "audit:read" },
    ],
  },
];
export const ADMIN: NavItem = { path: "/admin", label: "Platform Admin", icon: ServerCog };
export const ALL_ITEMS = NAV.flatMap((g) => g.items);
