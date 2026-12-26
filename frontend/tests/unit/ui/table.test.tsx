import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { expect, it, vi } from "vitest";
import { TelemetryTable, type Column } from "@/components/ui/TelemetryTable";
import { a11y, show } from "../helpers";

interface Row { id: string; name: string; risk: number }
const rows: Row[] = [{ id: "1", name: "UPI", risk: 20 }, { id: "2", name: "Cards", risk: 90 }];
const columns: Column<Row>[] = [{ accessorKey: "name", header: "Name" }, { accessorKey: "risk", header: "Risk", meta: { mono: true, className: "r" } }, { id: "act", header: "", enableSorting: false, cell: ({ row }) => <button>Fix {row.original.name}</button> }];
const base = { label: "Systems", columns, rowId: (r: Row) => r.id };
const idle = { isPending: false, error: null, refetch: vi.fn() };

it("sorts from the header and says which way", async () => {
  const { container } = show(<TelemetryTable {...base} rows={rows} />);
  const names = () => screen.getAllByRole("row").slice(1).map((r) => r.children[0].textContent);
  await userEvent.click(screen.getByRole("button", { name: "Risk" }));
  expect(names()).toEqual(["Cards", "UPI"]);
  expect(screen.getByRole("columnheader", { name: "Risk" })).toHaveAttribute("aria-sort", "descending");
  await userEvent.click(screen.getByRole("button", { name: "Risk" }));
  expect(names()).toEqual(["UPI", "Cards"]);
  expect(await a11y(container)).toEqual([]);
});

it("opens a row by mouse and keyboard, but not from a button inside it", async () => {
  const open = vi.fn();
  show(<TelemetryTable {...base} rows={rows} onRow={open} rowLabel={(r) => r.name} selected="2" />);
  await userEvent.click(screen.getByRole("button", { name: "Fix UPI" }));
  expect(open).not.toHaveBeenCalled();
  await userEvent.click(screen.getByText("20"));
  screen.getByRole("button", { name: /Open Cards/ }).focus();
  await userEvent.keyboard("{Enter}");
  expect(open.mock.calls.map(([r]) => r.id)).toEqual(["1", "2"]);
});

it("picks rows and lets the page own the sorting", async () => {
  const sort = vi.fn();
  function Demo() {
    const [picked, setPicked] = useState({});
    return <><TelemetryTable {...base} rows={rows} rowLabel={(r) => r.name} selection={picked} onSelection={setPicked} sorting={[]} onSorting={sort} /><p data-testid="picked">{Object.keys(picked).join()}</p></>;
  }
  show(<Demo />);
  await userEvent.click(screen.getByRole("checkbox", { name: "Select Cards" }));
  expect(screen.getByTestId("picked")).toHaveTextContent(/^2$/);
  await userEvent.click(screen.getByRole("checkbox", { name: "Select all loaded rows" }));
  expect(screen.getByTestId("picked")).toHaveTextContent("1,2");
  await userEvent.click(screen.getByRole("button", { name: "Name" }));
  expect(sort).toHaveBeenCalledWith([{ id: "name", desc: false }]);
});

it("shows loading, error, empty and more rows", async () => {
  const more = vi.fn();
  const { rerender } = show(<TelemetryTable {...base} rows={[]} query={{ ...idle, isPending: true }} />);
  expect(screen.getByRole("status", { name: "Loading" })).toBeInTheDocument();
  rerender(<TelemetryTable {...base} rows={[]} query={{ ...idle, error: new Error("Down") }} />);
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(idle.refetch).toHaveBeenCalledOnce();
  rerender(<TelemetryTable {...base} rows={[]} query={idle} />);
  expect(screen.getByText("Nothing to show.")).toBeInTheDocument();
  rerender(<TelemetryTable {...base} rows={rows} query={{ ...idle, error: new Error("Down"), hasNextPage: true, fetchNextPage: more }} />);
  await userEvent.click(screen.getByRole("button", { name: "Load more" }));
  expect(more).toHaveBeenCalledOnce();
});

it("draws only the visible part of a long list but reports its full length", () => {
  const many = Array.from({ length: 5000 }, (_, i) => ({ id: `${i}`, name: `S${i}`, risk: i }));
  show(<TelemetryTable {...base} rows={many} />);
  const table = screen.getByRole("table", { name: "Systems" });
  expect(table).toHaveAttribute("aria-rowcount", "5001");
  expect(within(table).getAllByRole("row").length).toBeLessThan(100);
});
