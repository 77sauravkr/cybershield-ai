import clsx from "clsx";
import { Bell, ChevronsLeft, ChevronsRight, LogOut, Menu, Search, ShieldAlert, ShieldCheck, UserRound, X } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { ADMIN, NAV, type NavItem } from "@/app/nav";
import { setZone } from "@/components/format";
import { Dialog, IconButton } from "@/components/ui/controls";
import { useAct, useApi } from "@/hooks/useApi";
import { useLiveStream } from "@/hooks/useLiveStream";
import { DEMO } from "@/services/api";
import { can, useSession } from "@/stores/session";
import { useStream } from "@/stores/stream";
import { useUi } from "@/stores/ui";
import type { Notification } from "@/types";
import { CommandSearch } from "./CommandSearch";

export function Logo({ compact }: { compact?: boolean }) {
  return <span className="flex items-center gap-2 font-semibold tracking-tight"><img src="/shield.svg" alt="" className="size-7" />{!compact && <span>CYBERSHIELD <span className="text-accent">AI</span></span>}{compact && <span className="sr-only">CYBERSHIELD AI</span>}</span>;
}

function Item({ item, compact }: { item: NavItem; compact: boolean }) {
  const Icon = item.icon;
  return (
    <NavLink to={item.path} title={compact ? item.label : undefined} className={({ isActive }) => clsx("flex min-h-9 items-center gap-3 rounded-control px-3 text-sm", compact && "justify-center px-0", isActive ? "bg-elevated text-ink" : "text-muted hover:bg-elevated hover:text-ink")}>
      {({ isActive }) => <><Icon aria-hidden className={clsx("size-[18px] shrink-0", isActive && "text-accent")} /><span className={compact ? "sr-only" : "truncate"}>{item.label}</span></>}
    </NavLink>
  );
}

function SidebarNav({ compact }: { compact: boolean }) {
  const me = useSession((s) => s.me);
  return (
    <nav aria-label="Main" className="flex-1 space-y-5 overflow-y-auto px-3 py-4">
      {me?.organization_id && NAV.map((g) => {
        const items = g.items.filter((i) => !i.permission || can(me, i.permission));
        return items.length ? <div key={g.group}><p className={compact ? "sr-only" : "mb-1.5 px-3 text-xs text-muted"}>{g.group}</p><div className="space-y-0.5">{items.map((i) => <Item key={i.path} item={i} compact={compact} />)}</div></div> : null;
      })}
      {me?.is_platform_admin && <div><p className={compact ? "sr-only" : "mb-1.5 px-3 text-xs text-muted"}>Platform</p><Item item={ADMIN} compact={compact} /></div>}
    </nav>
  );
}

/** A small menu: closes on Escape, on an outside click and after a choice. */
export function Menu2({ label, trigger, children }: { label: string; trigger: ReactNode; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const outside = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", outside);
    return () => document.removeEventListener("mousedown", outside);
  }, [open]);
  return (
    // eslint-disable-next-line jsx-a11y/no-static-element-interactions
    <div ref={box} className="relative" onKeyDown={(e) => { if (e.key === "Escape" && open) { setOpen(false); button.current?.focus(); } }} onBlur={(e) => { if (open && e.relatedTarget && !box.current?.contains(e.relatedTarget as Node)) setOpen(false); }}>
      <button ref={button} type="button" aria-label={label} aria-expanded={open} onClick={() => setOpen(!open)} className="flex min-h-9 items-center gap-2 rounded-control px-2 text-sm hover:bg-elevated">{trigger}</button>
      {/* eslint-disable-next-line jsx-a11y/no-static-element-interactions, jsx-a11y/click-events-have-key-events */}
      {open && <div onClick={(e) => { if ((e.target as HTMLElement).closest("a,button")) setOpen(false); }} className="absolute right-0 z-30 mt-1 min-w-60 rounded-card border border-line-strong bg-elevated p-1.5 shadow-xl">{children}</div>}
    </div>
  );
}
const MENU_ITEM = "flex w-full items-center gap-2 rounded px-2.5 py-2 text-left text-sm hover:bg-line";

function OrgSwitcher() {
  const { me, switchOrg } = useSession();
  const navigate = useNavigate();
  const act = useAct((id: string) => switchOrg(id), { onSuccess: () => navigate("/dashboard") });
  const current = me?.organizations.find((o) => o.id === me.organization_id);
  if (!me) return null;
  return (
    <Menu2 label={`Organisation: ${current?.name ?? "none"}`} trigger={<><span className="max-w-40 truncate rounded border border-line-strong px-2 py-0.5">{act.isPending ? "Switching…" : current?.name ?? "No organisation"}</span></>}>
      <p className="px-2.5 py-1 text-xs text-muted">Organisations</p>
      {me.organizations.map((o) => <button key={o.id} type="button" className={MENU_ITEM} aria-current={o.id === me.organization_id || undefined} onClick={() => o.id !== me.organization_id && act.mutate(o.id)}><span className="min-w-0 flex-1 truncate">{o.name}</span>{o.id === me.organization_id && <span className="text-xs text-accent">Current</span>}</button>)}
      <Link to="/onboarding?new=1" className={clsx(MENU_ITEM, "text-accent")}>Create organisation</Link>
    </Menu2>
  );
}

const STREAM: Record<string, [string, string]> = { connected: ["Connected", "bg-safe"], connecting: ["Connecting", "bg-medium"], reconnecting: ["Reconnecting", "bg-medium"], off: ["Off", "bg-line-strong"] };

function TopHeader({ showStream }: { showStream: boolean }) {
  const { me, signOut } = useSession();
  const ui = useUi();
  const status = useStream((s) => s.status);
  const navigate = useNavigate();
  const inbox = useApi<{ items: Notification[]; unread_count: number }>(me?.organization_id ? "/notifications?limit=5" : null);
  const unread = inbox.data?.unread_count ?? 0;
  const [text, dot] = STREAM[status];
  return (
    <header className="flex h-14 shrink-0 items-center gap-1 border-b border-line bg-surface px-3 sm:gap-2 sm:px-4">
      <IconButton label="Open menu" className="lg:hidden" onClick={() => ui.setDrawer(true)}><Menu aria-hidden className="size-5" /></IconButton>
      <OrgSwitcher />
      {showStream && (
        <button type="button" onClick={() => ui.setCommand(true)} className="ml-auto flex min-h-9 items-center gap-2 rounded-control border border-line-strong px-3 text-sm text-muted hover:text-ink md:mx-auto md:w-80">
          <Search aria-hidden className="size-4" /><span className="sr-only md:not-sr-only md:flex-1 md:text-left">Search cases, assets, IPs, CVEs</span><kbd className="mono hidden md:inline" aria-hidden>{/Mac/.test(navigator.platform) ? "⌘K" : "Ctrl K"}</kbd>
        </button>
      )}
      {showStream && <span className={clsx("flex items-center gap-1.5 px-1 text-xs text-muted", !showStream && "ml-auto")} role="status"><span aria-hidden className={clsx("size-2 rounded-full", dot)} /><span className="sr-only">Live updates: </span><span className="sr-only xl:not-sr-only">{text}</span></span>}
      <div className={clsx("flex items-center gap-1", !showStream && "ml-auto")}>
        {me?.organization_id && (
          <Menu2 label={`Notifications, ${unread} unread`} trigger={<span className="relative"><Bell aria-hidden className="size-5 text-muted" />{unread > 0 && <span aria-hidden className="tnum absolute -top-1.5 -right-2 min-w-4 rounded-full bg-critical px-1 text-center text-[10px] leading-4 font-bold text-[#1a0308]">{unread > 99 ? "99+" : unread}</span>}</span>}>
            <div className="w-72 max-w-[80vw]">
              {inbox.data?.items.length ? inbox.data.items.map((n) => <Link key={n.id} to={n.deep_link ?? "/notifications"} className={clsx(MENU_ITEM, "items-start")}><span aria-hidden className={clsx("mt-1.5 size-1.5 shrink-0 rounded-full", n.read_at ? "bg-transparent" : "bg-accent")} /><span className="min-w-0 break-words">{!n.read_at && <span className="sr-only">Unread: </span>}{n.title}</span></Link>) : <p className="px-2.5 py-3 text-sm text-muted">No notifications yet.</p>}
              <Link to="/notifications" className={clsx(MENU_ITEM, "text-accent")}>Open notification center</Link>
            </div>
          </Menu2>
        )}
        <Menu2 label={`Your account: ${me?.full_name ?? ""}`} trigger={<><UserRound aria-hidden className="size-5 text-muted" /><span className="hidden max-w-32 truncate xl:inline">{me?.full_name}</span></>}>
          <div className="px-2.5 py-1.5"><p className="truncate font-medium">{me?.full_name}</p><p className="truncate text-xs text-muted">{me?.email}</p></div>
          <Link to="/account" className={MENU_ITEM}>{me?.mfa_enabled ? <ShieldCheck aria-hidden className="size-4 text-safe" /> : <ShieldAlert aria-hidden className="size-4 text-high" />}{me?.mfa_enabled ? "Two-step verification is on" : "Turn on two-step verification"}</Link>
          <Link to="/account" className={MENU_ITEM}><UserRound aria-hidden className="size-4 text-muted" />Account and sessions</Link>
          <button type="button" className={MENU_ITEM} onClick={() => void signOut().finally(() => navigate("/login"))}><LogOut aria-hidden className="size-4 text-muted" />Sign out</button>
        </Menu2>
      </div>
    </header>
  );
}

const TOAST: Record<string, string> = { info: "border-low/60", success: "border-safe/60", error: "border-critical/70", critical: "border-critical bg-[#2a0f1a]" };
export function Toasts() {
  const { toasts, dismiss, announcement } = useUi();
  return (
    <>
      <div aria-live="polite" className="sr-only">{announcement}</div>
      <div aria-live="polite" className="pointer-events-none fixed right-4 bottom-4 z-50 flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2">
        {toasts.map((t) => (
          <div key={t.id} className={clsx("pointer-events-auto flex items-start gap-3 rounded-card border bg-elevated px-3.5 py-3 text-sm shadow-xl", TOAST[t.tone])}>
            <p className="min-w-0 flex-1 break-words">{t.tone === "error" && <span className="sr-only">Error: </span>}{t.text}{t.href && <Link to={t.href} onClick={() => dismiss(t.id)} className="mt-1 block text-accent">Open</Link>}</p>
            <button type="button" aria-label="Dismiss" onClick={() => dismiss(t.id)} className="text-muted hover:text-ink"><X aria-hidden className="size-4" /></button>
          </div>
        ))}
      </div>
    </>
  );
}

export function AppShell() {
  const ui = useUi();
  const me = useSession((s) => s.me);
  const { pathname } = useLocation();
  const main = useRef<HTMLElement>(null);
  const org = me?.organizations.find((o) => o.id === me.organization_id);
  setZone(org?.timezone);
  useLiveStream();
  const search = can(me, "intelligence:read");
  useEffect(() => {
    useUi.getState().setDrawer(false);
    main.current?.scrollTo(0, 0);
  }, [pathname]);
  useEffect(() => {
    if (!search) return;
    const open = (e: globalThis.KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        useUi.getState().setCommand(true);
      }
    };
    addEventListener("keydown", open);
    return () => removeEventListener("keydown", open);
  }, [search]);
  return (
    <div className="flex h-dvh">
      <a href="#main" className="sr-only z-50 rounded bg-accent px-3 py-2 text-canvas focus:not-sr-only focus:absolute focus:top-2 focus:left-2">Skip to content</a>
      <aside className={clsx("hidden shrink-0 flex-col border-r border-line bg-surface lg:flex", ui.collapsed ? "w-[68px]" : "w-[68px] xl:w-60")}>
        <div className="flex h-14 items-center border-b border-line px-5"><Link to="/dashboard"><span className={ui.collapsed ? "" : "xl:hidden"}><Logo compact /></span>{!ui.collapsed && <span className="hidden xl:inline"><Logo /></span>}</Link></div>
        <div className={clsx("flex min-h-0 flex-1", !ui.collapsed && "xl:hidden")}><SidebarNav compact /></div>
        {!ui.collapsed && <div className="hidden min-h-0 flex-1 xl:flex"><SidebarNav compact={false} /></div>}
        <button type="button" onClick={ui.toggleSidebar} aria-label={ui.collapsed ? "Expand sidebar" : "Collapse sidebar"} className="hidden h-11 items-center justify-center border-t border-line text-muted hover:text-ink xl:flex">{ui.collapsed ? <ChevronsRight aria-hidden className="size-4" /> : <ChevronsLeft aria-hidden className="size-4" />}</button>
      </aside>
      {ui.drawer && <Dialog side title={<Logo />} onClose={() => ui.setDrawer(false)}><SidebarNav compact={false} /></Dialog>}
      <div className="flex min-w-0 flex-1 flex-col">
        {DEMO && <p className="border-b border-line bg-elevated px-4 py-1.5 text-center text-xs text-muted">Shared demo with made-up data. It resets often, and some actions are switched off.</p>}
        <TopHeader showStream={search} />
        {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- a page with nothing to click must still scroll from the keyboard */}
        <main id="main" ref={main} tabIndex={0} className="min-h-0 flex-1 overflow-y-auto p-4 outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-inset sm:p-6">
          <div className="mx-auto max-w-[1500px]"><Outlet /></div>
        </main>
      </div>
      {ui.command && <CommandSearch onClose={() => ui.setCommand(false)} />}
      <Toasts />
    </div>
  );
}
