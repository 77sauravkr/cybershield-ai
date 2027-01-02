import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { Button, Checkbox, ConfirmButton, CopyField, Dialog, IconButton, Input, LinkButton, Select, Tabs, Textarea } from "@/components/ui/controls";
import { FilterToolbar } from "@/components/ui/FilterToolbar";
import { useUi } from "@/stores/ui";
import { a11y, show } from "../helpers";

it("a busy button says so and can't be pressed twice", async () => {
  const click = vi.fn();
  show(<><Button busy onClick={click}>Save</Button><LinkButton to="/x">Go</LinkButton><IconButton label="Close" /></>);
  const save = screen.getByRole("button", { name: "Save" });
  await userEvent.click(save);
  expect(click).not.toHaveBeenCalled();
  expect(save).toHaveAttribute("aria-busy", "true");
  expect(screen.getByRole("link", { name: "Go" })).toHaveAttribute("href", "/x");
  expect(screen.getByRole("button", { name: "Close" })).toBeInTheDocument();
});

it("fields carry their label, hint and error to a screen reader", async () => {
  const { container } = render(<><Input label="Email" hint="Work address" error="Taken" /><Textarea label="Note" /><Select label="Role" options={[{ value: "a", label: "Admin" }]} /><Checkbox label="Agree" hint="Required" /></>);
  const email = screen.getByLabelText("Email");
  expect(email).toBeInvalid();
  expect(email).toHaveAccessibleDescription("Work address Taken");
  expect(screen.getByRole("alert")).toHaveTextContent("Taken");
  expect(screen.getByLabelText("Role")).toHaveValue("a");
  expect(screen.getByLabelText("Agree")).toHaveAccessibleDescription("Required");
  expect(await a11y(container)).toEqual([]);
});

it("a dialog closes from its button, Escape and the backdrop, but not from a click inside", async () => {
  const close = vi.fn();
  const { container } = render(<Dialog title="Details" onClose={close}><p>Body</p></Dialog>);
  const dialog = screen.getByRole("dialog", { name: "Details" });
  fireEvent.mouseDown(screen.getByText("Body"));
  expect(close).not.toHaveBeenCalled();
  await userEvent.click(within(dialog).getByRole("button", { name: "Close" }));
  fireEvent(dialog, new Event("cancel", { cancelable: true }));
  fireEvent.mouseDown(dialog);
  expect(close).toHaveBeenCalledTimes(3);
  expect(await a11y(container)).toEqual([]);
});

it("tabs move with the arrow keys and wrap round", async () => {
  function Demo() {
    const [tab, setTab] = useState<"a" | "b" | "c">("a");
    return <Tabs label="Views" tabs={[{ id: "a", label: "A" }, { id: "b", label: "B" }, { id: "c", label: "C" }]} value={tab} onChange={setTab} />;
  }
  render(<Demo />);
  const chosen = () => screen.getByRole("tab", { selected: true });
  await userEvent.click(chosen());
  for (const [key, tab] of [["ArrowLeft", "C"], ["ArrowRight", "A"], ["End", "C"], ["Home", "A"], ["x", "A"]]) {
    await userEvent.keyboard(key.length > 1 ? `{${key}}` : key);
    expect(chosen()).toHaveTextContent(tab);
    expect(chosen()).toHaveFocus();
  }
});

it("a risky action asks first and needs a reason", async () => {
  const user = userEvent.setup();
  const run = vi.fn();
  render(<ConfirmButton title="Block the account?" label="Block" confirm="Block it" reason onConfirm={run}>This signs the person out.</ConfirmButton>);
  await user.click(screen.getByRole("button", { name: "Block" }));
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("dialog")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Block" }));
  await user.click(screen.getByRole("button", { name: "Block it" }));
  expect(run).not.toHaveBeenCalled();
  await user.type(screen.getByLabelText("Reason"), "Takeover confirmed");
  await user.click(screen.getByRole("button", { name: "Block it" }));
  expect(run).toHaveBeenCalledExactlyOnceWith("Takeover confirmed");
});

it("copies, and explains when the browser refuses", async () => {
  const user = userEvent.setup();
  render(<CopyField label="Key" value="csk_1" />);
  await user.click(screen.getByRole("button", { name: /Copy/ }));
  expect(await navigator.clipboard.readText()).toBe("csk_1");
  expect(screen.getByText("Copied")).toBeInTheDocument();
  vi.spyOn(navigator.clipboard, "writeText").mockRejectedValueOnce(new Error("blocked"));
  await user.click(screen.getByRole("button", { name: /Copy/ }));
  expect(useUi.getState().toasts[0].text).toContain("copy it by hand");
});

describe("filters", () => {
  const facets = [{ name: "severity", label: "Severity", options: [{ value: "high", label: "High" }] }];
  const search = { name: "q", label: "Search cases" };
  it("waits for the typing to stop, then searches once", () => {
    vi.useFakeTimers();
    const change = vi.fn();
    render(<FilterToolbar facets={facets} values={{}} onChange={change} onClear={vi.fn()} search={search} />);
    for (const value of ["u", "up", "upi "]) fireEvent.change(screen.getByRole("searchbox"), { target: { value } });
    vi.advanceTimersByTime(349);
    expect(change).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(change).toHaveBeenCalledExactlyOnceWith("q", "upi");
    expect(screen.queryByRole("button", { name: "Clear" })).toBeNull();
  });
  it("changes, toggles and clears", async () => {
    const change = vi.fn(), clear = vi.fn();
    const { container } = render(<FilterToolbar facets={facets} values={{ kev: "true", q: "x" }} onChange={change} onClear={clear} search={search} toggles={[{ name: "kev", label: "Exploited" }, { name: "mine", label: "Mine" }]} />);
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "high");
    await userEvent.click(screen.getByRole("button", { name: "Exploited", pressed: true }));
    await userEvent.click(screen.getByRole("button", { name: "Mine", pressed: false }));
    await userEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(change.mock.calls).toEqual([["severity", "high"], ["kev", ""], ["mine", "true"]]);
    expect(clear).toHaveBeenCalledOnce();
    expect(await a11y(container)).toEqual([]);
  });
});

it("Escape closes only the dialog on top", () => {
  const outer = vi.fn(), inner = vi.fn();
  show(<Dialog title="Outer" onClose={outer}><Dialog title="Inner" onClose={inner}>x</Dialog></Dialog>);
  fireEvent(screen.getByRole("dialog", { name: "Inner" }), new Event("cancel", { cancelable: true }));
  expect(inner).toHaveBeenCalledOnce();
  expect(outer).not.toHaveBeenCalled();
});
