import { flexRender, getCoreRowModel, getSortedRowModel, useReactTable, type ColumnDef, type RowSelectionState, type SortingState, type Updater } from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import clsx from "clsx";
import { ArrowDown, ArrowUp, ChevronsUpDown } from "lucide-react";
import { useRef, type ReactNode } from "react";
import { Button } from "./controls";
import { ErrorRetryCard, SkeletonBlock } from "./status";

export type Column<T> = ColumnDef<T> & { meta?: { className?: string; mono?: boolean } };

interface Props<T> {
  label: string;
  columns: Column<T>[];
  rows: T[];
  rowId: (row: T) => string;
  onRow?: (row: T) => void;
  /** What a screen reader hears for the button that opens a row. */
  rowLabel?: (row: T) => string;
  selected?: string | null;
  empty?: ReactNode;
  height?: number;
  query?: { isPending: boolean; error: Error | null; refetch: () => unknown; hasNextPage?: boolean; isFetchingNextPage?: boolean; fetchNextPage?: () => unknown };
  sorting?: SortingState;
  onSorting?: (s: SortingState) => void;
  selection?: RowSelectionState;
  onSelection?: (s: RowSelectionState) => void;
}

const VIRTUAL_FROM = 60;

/** Sorting applies to the rows that are loaded; "Load more" follows the server's cursor. Long lists render only what is in view. */
export function TelemetryTable<T>({ label, columns, rows, rowId, onRow, rowLabel, selected, empty, height = 560, query, sorting, onSorting, selection, onSelection }: Props<T>) {
  const box = useRef<HTMLDivElement>(null);
  const all: Column<T>[] = onSelection
    ? [{ id: "pick", enableSorting: false, header: ({ table }) => <input type="checkbox" aria-label="Select all loaded rows" checked={table.getIsAllRowsSelected()} onChange={table.getToggleAllRowsSelectedHandler()} className="size-4 accent-[#38bdf8]" />, cell: ({ row }) => <input type="checkbox" aria-label={`Select ${rowLabel?.(row.original) ?? "row"}`} checked={row.getIsSelected()} onChange={row.getToggleSelectedHandler()} className="size-4 accent-[#38bdf8]" /> }, ...columns]
    : columns;
  const table = useReactTable({
    data: rows, columns: all, getRowId: rowId, getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel(),
    state: { ...(sorting ? { sorting } : {}), ...(selection ? { rowSelection: selection } : {}) }, enableRowSelection: !!onSelection,
    // Left out, not set to undefined: undefined would switch off the table's own sorting.
    ...(onSorting && sorting ? { onSortingChange: (u: Updater<SortingState>) => onSorting(typeof u === "function" ? u(sorting) : u) } : {}),
    ...(onSelection && selection ? { onRowSelectionChange: (u: Updater<RowSelectionState>) => onSelection(typeof u === "function" ? u(selection) : u) } : {}),
  });
  const model = table.getRowModel().rows;
  const virtual = model.length > VIRTUAL_FROM;
  const v = useVirtualizer({ count: model.length, getScrollElement: () => box.current, estimateSize: () => 44, overscan: 12, enabled: virtual });
  const items = virtual ? v.getVirtualItems() : model.map((_, index) => ({ index, start: 0, end: 0 }));
  const before = virtual && items.length ? items[0].start : 0;
  const after = virtual && items.length ? v.getTotalSize() - items[items.length - 1].end : 0;

  if (query?.error && !rows.length) return <ErrorRetryCard error={query.error} retry={() => void query.refetch()} />;
  if (query?.isPending) return <SkeletonBlock rows={5} />;
  if (!rows.length) return <>{empty ?? <p className="p-6 text-center text-sm text-muted">Nothing to show.</p>}</>;
  return (
    <>
      <div ref={box} className="overflow-auto" style={{ maxHeight: height }} role="region" aria-label={label} tabIndex={0}>
        <table className="w-full border-collapse text-left text-sm" aria-rowcount={virtual ? model.length + 1 : undefined}>
          <caption className="sr-only">{label}</caption>
          <thead className="sticky top-0 z-10 bg-elevated text-xs text-muted">
            {table.getHeaderGroups().map((g) => (
              <tr key={g.id}>
                {g.headers.map((h) => {
                  const dir = h.column.getIsSorted();
                  const text = flexRender(h.column.columnDef.header, h.getContext());
                  return (
                    <th key={h.id} scope="col" aria-sort={dir ? (dir === "asc" ? "ascending" : "descending") : undefined} className="px-3 py-2 font-medium whitespace-nowrap">
                      {h.column.getCanSort() && h.column.columnDef.header
                        ? <button type="button" onClick={h.column.getToggleSortingHandler()} className="inline-flex items-center gap-1 hover:text-ink">{text}{dir === "asc" ? <ArrowUp aria-hidden className="size-3" /> : dir === "desc" ? <ArrowDown aria-hidden className="size-3" /> : <ChevronsUpDown aria-hidden className="size-3 opacity-50" />}</button>
                        : text || <span className="sr-only">Actions</span>}
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {before > 0 && <tr aria-hidden><td colSpan={all.length} style={{ height: before }} /></tr>}
            {items.map(({ index }) => {
              const row = model[index];
              const cells = row.getVisibleCells();
              const firstData = cells.findIndex((c) => c.column.id !== "pick");
              return (
                <tr
                  key={row.id} data-index={index} ref={virtual ? v.measureElement : undefined} aria-rowindex={virtual ? index + 2 : undefined}
                  onClick={onRow ? (e) => { if (!(e.target as HTMLElement).closest("a,button,input,select,label")) onRow(row.original); } : undefined}
                  className={clsx("border-t border-line", onRow && "cursor-pointer hover:bg-elevated", selected === row.id && "bg-elevated")}
                >
                  {cells.map((c, i) => {
                    const meta = (c.column.columnDef as Column<T>).meta;
                    const content = flexRender(c.column.columnDef.cell, c.getContext());
                    return (
                      <td key={c.id} className={clsx("px-3 py-2.5 align-top", meta?.mono && "font-mono text-xs", meta?.className)}>
                        {onRow && i === firstData ? <button type="button" className="text-left hover:text-accent" onClick={() => onRow(row.original)}>{content}{rowLabel && <span className="sr-only">. Open {rowLabel(row.original)}</span>}</button> : content}
                      </td>
                    );
                  })}
                </tr>
              );
            })}
            {after > 0 && <tr aria-hidden><td colSpan={all.length} style={{ height: after }} /></tr>}
          </tbody>
        </table>
      </div>
      {query?.hasNextPage && <div className="border-t border-line p-2 text-center"><Button tone="ghost" busy={query.isFetchingNextPage} onClick={() => query.fetchNextPage?.()}>Load more</Button></div>}
    </>
  );
}
