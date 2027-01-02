import { lazy, Suspense, useEffect, type ComponentType, type ReactNode } from "react";
import { createBrowserRouter, Navigate, Outlet, useLocation, useRouteError } from "react-router";
import { ALL_ITEMS } from "@/app/nav";
import { ErrorBoundary, queryClient } from "@/app/providers";
import { AppShell, Toasts } from "@/components/layout/AppShell";
import { Button, LinkButton } from "@/components/ui/controls";
import { EmptyState, SkeletonBlock } from "@/components/ui/status";
import { StepUp } from "@/features/auth/StepUp";
import { can, useSession } from "@/stores/session";

const page = (load: () => Promise<{ default: ComponentType }>) => {
  const Page = lazy(load);
  return <ErrorBoundary><Suspense fallback={<SkeletonBlock rows={6} />}><Page /></Suspense></ErrorBoundary>;
};

const PRIVILEGED = ["org_owner", "org_admin", "security_lead"];

/** Sends people to sign in, to two-step setup, or to onboarding, whichever comes first. The server checks all of it again. */
function RequireSession({ children }: { children: ReactNode }) {
  const { status, me, boot } = useSession();
  const { pathname, search } = useLocation();
  if (status === "loading") return <SkeletonBlock rows={6} className="mx-auto max-w-3xl pt-24" />;
  if (status === "offline") return <div className="pt-24"><EmptyState title="The server can't be reached" action={<Button onClick={() => void boot()}>Try again</Button>}>You are still signed in. Check your connection.</EmptyState></div>;
  if (status === "anonymous" || !me) return <Navigate to={`/login?next=${encodeURIComponent(pathname + search)}`} replace />;
  const needsMfa = !me.mfa_enabled && (me.is_platform_admin || me.roles.some((r) => PRIVILEGED.includes(r)));
  if (needsMfa && pathname !== "/mfa-setup") return <Navigate to="/mfa-setup" replace />;
  if (!me.organization_id && !me.is_platform_admin && !["/onboarding", "/account", "/mfa-setup"].includes(pathname)) return <Navigate to="/onboarding" replace />;
  return children;
}

function RequirePage() {
  const me = useSession((s) => s.me);
  const { pathname } = useLocation();
  const item = ALL_ITEMS.find((i) => pathname === i.path || pathname.startsWith(`${i.path}/`));
  if (me?.is_platform_admin && !me.organization_id && pathname !== "/admin" && pathname !== "/account") return <Navigate to="/admin" replace />;
  if (pathname === "/admin" ? !me?.is_platform_admin : item?.permission && !can(me, item.permission)) {
    const first = ALL_ITEMS.find((i) => i.permission && can(me, i.permission));
    return <EmptyState title="You don't have access to this page" action={first && <LinkButton to={first.path}>Go to {first.label}</LinkButton>}>Ask an organisation admin if you need it for your work.</EmptyState>;
  }
  return <Outlet />;
}

const NAMES: Record<string, string> = { "/": "CYBERSHIELD AI", "/login": "Sign in", "/register": "Create account", "/onboarding": "Set up your organisation", "/account": "Your account", "/admin": "Platform Admin", "/mfa-setup": "Two-step verification" };
function Root() {
  const { pathname } = useLocation();
  const org = useSession((s) => s.me?.organization_id);
  const user = useSession((s) => s.me?.id);
  useEffect(() => { void useSession.getState().boot(); }, []);
  useEffect(() => () => { queryClient.clear(); }, [org, user]);
  useEffect(() => {
    const name = NAMES[pathname] ?? ALL_ITEMS.find((i) => pathname.startsWith(i.path))?.label;
    document.title = name && name !== "CYBERSHIELD AI" ? `${name} · CYBERSHIELD AI` : "CYBERSHIELD AI";
  }, [pathname]);
  return <><Outlet /><StepUp /></>;
}
function PublicFrame() {
  return <><Outlet /><Toasts /></>;
}
/** After a release the old page chunks are gone; one reload fetches the new ones. */
function RouteError() {
  const error = useRouteError();
  console.error("route_failed", error);
  return <div className="pt-24"><EmptyState title="This page could not be opened" action={<Button onClick={() => location.reload()}>Reload</Button>}>A new version may have been released.</EmptyState></div>;
}

export const router = createBrowserRouter([
  {
    element: <Root />, errorElement: <RouteError />,
    children: [
      {
        element: <PublicFrame />,
        children: [
          { path: "/", element: page(() => import("@/features/landing/LandingPage")) },
          { path: "/login", element: page(() => import("@/features/auth/LoginPage")) },
          { path: "/register", element: page(() => import("@/features/auth/RegisterPage")) },
          { path: "/forgot-password", element: page(() => import("@/features/auth/ForgotPasswordPage")) },
          { path: "/reset-password", element: page(() => import("@/features/auth/ResetPasswordPage")) },
          { path: "/verify-email", element: page(() => import("@/features/auth/VerifyEmailPage")) },
          { path: "/accept-invite", element: page(() => import("@/features/auth/AcceptInvitePage")) },
          { path: "/sso-complete", element: page(() => import("@/features/auth/SsoCompletePage")) },
          { path: "/mfa-setup", element: <RequireSession>{page(() => import("@/features/auth/MfaSetupPage"))}</RequireSession> },
          { path: "/onboarding", element: <RequireSession>{page(() => import("@/features/onboarding/OnboardingPage"))}</RequireSession> },
        ],
      },
      {
        element: <RequireSession><AppShell /></RequireSession>,
        children: [{
          element: <RequirePage />,
          children: [
            { path: "/dashboard", element: page(() => import("@/features/overview/OverviewPage")) },
            { path: "/live", element: page(() => import("@/features/live/LiveMonitorPage")) },
            { path: "/bankshield", element: page(() => import("@/features/bankshield/BankShieldPage")) },
            { path: "/leakwatch", element: page(() => import("@/features/leakwatch/LeakWatchPage")) },
            { path: "/api-guardian", element: page(() => import("@/features/api-guardian/ApiGuardianPage")) },
            { path: "/fraudsense", element: page(() => import("@/features/fraudsense/FraudSensePage")) },
            { path: "/auditor", element: page(() => import("@/features/auditor/AuditorPage")) },
            { path: "/intelligence", element: page(() => import("@/features/intelligence/IntelligencePage")) },
            { path: "/incidents/:incidentId?", element: page(() => import("@/features/incidents/IncidentsPage")) },
            { path: "/vendors", element: page(() => import("@/features/vendors/VendorsPage")) },
            { path: "/assets", element: page(() => import("@/features/assets/AssetsPage")) },
            { path: "/resilience", element: page(() => import("@/features/resilience/ResiliencePage")) },
            { path: "/reports", element: page(() => import("@/features/reports/ReportsPage")) },
            { path: "/notifications", element: page(() => import("@/features/notifications/NotificationsPage")) },
            { path: "/integrations", element: page(() => import("@/features/integrations/IntegrationsPage")) },
            { path: "/users", element: page(() => import("@/features/users/UsersPage")) },
            { path: "/settings", element: page(() => import("@/features/settings/SettingsPage")) },
            { path: "/audit-log", element: page(() => import("@/features/audit-log/AuditLogPage")) },
            { path: "/account", element: page(() => import("@/features/account/AccountPage")) },
            { path: "/admin", element: page(() => import("@/features/admin/AdminPage")) },
          ],
        }],
      },
      { path: "*", element: <div className="pt-24"><EmptyState title="Page not found" action={<LinkButton to="/">Go to the start</LinkButton>}>The link may be old or mistyped.</EmptyState></div> },
    ],
  },
]);
