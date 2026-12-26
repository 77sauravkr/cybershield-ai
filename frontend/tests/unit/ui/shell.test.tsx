import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AppShell } from "@/components/layout/AppShell";
import { CommandSearch } from "@/components/layout/CommandSearch";
import { useSession } from "@/stores/session";
import { useStream } from "@/stores/stream";
import { toast, useUi } from "@/stores/ui";
import { a11y, ME, server, show, signIn } from "../helpers";

const shell = (at = "/dashboard") => show(<Routes><Route element={<AppShell />}><Route path="*" element={<h1>Page</h1>} /></Route></Routes>, at);
const where = () => screen.getByTestId("where").textContent;
const inbox = { data: { unread_count: 120, items: [{ id: "n1", title: "Case opened", read_at: null, deep_link: "/incidents/1" }, { id: "n2", title: "Report ready", read_at: "2026-01-01T00:00:00Z", deep_link: null }] } };

beforeEach(() => { vi.stubGlobal("WebSocket", class { close() {} }); });

describe("shell", () => {
  it("lists only the pages this person may open", async () => {
    signIn();
    server({ "GET /notifications": inbox });
    const { container } = shell();
    const nav = screen.getAllByRole("navigation", { name: "Main" })[0];
    expect(within(nav).getAllByRole("link").map((l) => l.textContent)).toEqual(["Overview", "Live Monitor", "BankShield", "Intelligence Hub", "Incidents", "Notifications"]);
    expect(screen.queryByRole("link", { name: "Platform Admin" })).toBeNull();
    await screen.findByRole("button", { name: "Notifications, 120 unread" });
    // Desktop CSS shows one of the two sidebars at a time; jsdom sees both, so their repeated landmark is expected.
    expect((await a11y(container)).filter((v) => !v.startsWith("landmark-unique"))).toEqual([]);
  });

  it("gives a platform admin without an organisation the admin page only", () => {
    signIn({ is_platform_admin: true, organization_id: null, organizations: [], permissions: [] });
    server({});
    shell();
    expect(within(screen.getAllByRole("navigation", { name: "Main" })[0]).getAllByRole("link").map((l) => l.textContent)).toEqual(["Platform Admin"]);
    expect(screen.queryByText("Live updates:")).toBeNull();
    expect(screen.getByRole("button", { name: "Organisation: none" })).toBeInTheDocument();
  });

  it("opens notifications, and a menu closes on Escape, outside clicks and a choice", async () => {
    const user = userEvent.setup();
    signIn();
    server({ "GET /notifications": inbox });
    shell();
    const bell = await screen.findByRole("button", { name: /120 unread/ });
    await user.click(bell);
    expect(screen.getByRole("link", { name: /^Unread:.*Case opened/ })).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(bell).toHaveAttribute("aria-expanded", "false");
    expect(bell).toHaveFocus();
    await user.click(bell);
    await user.click(screen.getByRole("heading", { name: "Page" }));
    expect(bell).toHaveAttribute("aria-expanded", "false");
    await user.click(bell);
    await user.click(screen.getByRole("link", { name: /^Unread:.*Case opened/ }));
    expect(where()).toBe("/incidents/1");
    expect(bell).toHaveAttribute("aria-expanded", "false");
  });

  it("switches organisation and signs out", async () => {
    const user = userEvent.setup();
    signIn();
    server({ "GET /notifications": inbox, "POST /auth/switch-org": { data: { access_token: "t2" } }, "GET /auth/me": { data: { ...ME, organization_id: "o2" } }, "POST /auth/logout": {} });
    shell("/incidents/1");
    await user.click(screen.getByRole("button", { name: "Organisation: Alpha Bank" }));
    await user.click(screen.getByRole("button", { name: /Alpha Bank.*Current/ }));
    await user.click(screen.getByRole("button", { name: "Organisation: Alpha Bank" }));
    await user.click(screen.getByRole("button", { name: "Beta NBFC" }));
    await screen.findByRole("button", { name: "Organisation: Beta NBFC" });
    await waitFor(() => expect(where()).toBe("/dashboard"));
    await user.click(screen.getByRole("button", { name: /Your account/ }));
    expect(screen.getByText("Two-step verification is on")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(where()).toBe("/login"));
    expect(useSession.getState().status).toBe("anonymous");
  });

  it("shows the stream state, the drawer, the sidebar switch and toasts", async () => {
    const user = userEvent.setup();
    signIn({ mfa_enabled: false });
    server({ "GET /notifications": { data: { items: [], unread_count: 0 } } });
    shell();
    useStream.getState().setStatus("reconnecting");
    await screen.findByText("Reconnecting");
    await user.click(screen.getByRole("button", { name: "Open menu" }));
    await user.click(within(screen.getByRole("dialog")).getByRole("link", { name: "Incidents" }));
    expect(where()).toBe("/incidents");
    expect(screen.queryByRole("dialog")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Collapse sidebar" }));
    expect(screen.getByRole("button", { name: "Expand sidebar" })).toBeInTheDocument();
    toast("error", "Scan failed", "/auditor");
    toast("success", "Saved");
    await user.click((await screen.findAllByRole("button", { name: "Dismiss" }))[1]);
    await user.click(screen.getByRole("link", { name: "Open" }));
    expect(where()).toBe("/auditor");
    expect(useUi.getState().toasts).toEqual([]);
  });

  it("opens search with Ctrl K", async () => {
    signIn();
    server({ "GET /notifications": inbox });
    shell();
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(await screen.findByRole("combobox", { name: "Search" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("combobox")).toBeNull();
  });
});

describe("search", () => {
  it("finds pages and cases, moves with the arrows and opens with Enter", async () => {
    const user = userEvent.setup();
    const close = vi.fn();
    signIn();
    server({ "GET /intelligence/search?q=inc": { data: [{ kind: "Case", id: "c1", label: "INC-1 Takeover", href: "/incidents/c1" }] } });
    const { container } = show(<CommandSearch onClose={close} />);
    const box = screen.getByRole("combobox");
    await user.type(box, "inc");
    const hit = await screen.findByRole("option", { name: /INC-1/ });
    expect(await a11y(container)).toEqual([]);
    expect(hit).toHaveAttribute("aria-selected", "true");
    await user.keyboard("{ArrowDown}");
    expect(screen.getByRole("option", { name: /Page.*Incidents/ })).toHaveAttribute("aria-selected", "true");
    expect(box).toHaveAttribute("aria-activedescendant", "hit-1");
    await user.keyboard("{ArrowDown}{Enter}");
    expect(close).toHaveBeenCalledOnce();
    expect(where()).toBe("/incidents/c1");
  });

  it("sends an indicator to threat intelligence and says when nothing matches", async () => {
    const user = userEvent.setup();
    signIn();
    server({ "GET /intelligence/search": { data: [] } });
    show(<CommandSearch onClose={vi.fn()} />);
    await user.type(screen.getByRole("combobox"), "zzzz");
    expect(await screen.findByText("No matches.")).toBeInTheDocument();
    await user.keyboard("{Enter}");
    expect(where()).toBe("/");
    await user.clear(screen.getByRole("combobox"));
    await user.type(screen.getByRole("combobox"), "10.0.0.1");
    await user.click(await screen.findByRole("option", { name: /Threat intelligence for 10.0.0.1/ }));
    expect(where()).toBe("/intelligence?ioc_type=ip&ioc=10.0.0.1");
  });
});
