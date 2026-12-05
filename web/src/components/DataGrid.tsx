// List table with sorting and paging: sorting, virtual rows (thousands stay smooth), sticky header,
// "n of total" footer, row click. Cells are rendered per column because NET OPS values are not flat console fields.
import * as React from 'react';
import { getCoreRowModel, getSortedRowModel, useReactTable, type ColumnDef, type SortingState } from '@tanstack/react-table';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowDown, ArrowUp } from 'lucide-react';
import type { J } from '@/lib/api';
import { cn, rowKeys } from '@/lib/utils';
import { Skeleton } from '@/components/ui';

export type Column = {
  key: string; label: string; cell: (r: J) => React.ReactNode;
  /** Sort value; leave out for a column that cannot be sorted. */
  sort?: (r: J) => string | number; right?: boolean; className?: string;
};

export function DataGrid({ rows, cols, label, total, loading, empty = 'No items', onRowClick, rowTone, height = 'calc(100vh - 320px)' }: {
  rows: J[]; cols: Column[]; label: string; total?: number; loading?: boolean; empty?: React.ReactNode;
  onRowClick?: (r: J) => void; rowTone?: (r: J) => string | undefined; height?: string;
}) {
  const [sorting, setSorting] = React.useState<SortingState>([]);
  const columns = React.useMemo<ColumnDef<J>[]>(() => cols.map(c => ({ id: c.key, header: c.label, accessorFn: c.sort ?? (() => ''), enableSorting: Boolean(c.sort) })), [cols]);
  const table = useReactTable({ data: rows, columns, state: { sorting }, onSortingChange: setSorting, getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel() });
  const scroller = React.useRef<HTMLDivElement>(null);
  const model = table.getRowModel().rows;
  const virt = useVirtualizer({ count: model.length, getScrollElement: () => scroller.current, estimateSize: () => 48, overscan: 12 });
  const items = virt.getVirtualItems();
  const padTop = items.length ? items[0].start : 0;
  const padBottom = items.length ? virt.getTotalSize() - items[items.length - 1].end : 0;

  return (
    <div className="mt-3 border-t border-border/60">
      <div ref={scroller} role="region" aria-label={label} tabIndex={0} className="overflow-auto" style={{ maxHeight: height }}>
        <table className="w-full text-left text-[13px]" aria-rowcount={rows.length}>
          <thead className="sticky top-0 z-10 bg-panel-2">
            <tr>{cols.map(c => {
              const col = table.getColumn(c.key)!;
              const dir = col.getIsSorted();
              return (
                <th key={c.key} scope="col" aria-sort={dir === 'asc' ? 'ascending' : dir === 'desc' ? 'descending' : undefined}
                  className={cn('whitespace-nowrap px-4 py-2 text-2xs font-semibold uppercase tracking-wider text-muted', c.right && 'text-right')}>
                  {c.sort ? (
                    <button type="button" className="inline-flex min-h-6 items-center gap-1 uppercase hover:text-fg" onClick={col.getToggleSortingHandler()}>
                      {c.label}{dir === 'asc' ? <ArrowUp className="size-3" /> : dir === 'desc' ? <ArrowDown className="size-3" /> : null}
                    </button>
                  ) : c.label}
                </th>
              );
            })}</tr>
          </thead>
          <tbody className="[&_td]:px-4 [&_td]:py-2 [&_td]:align-top">
            {loading && Array.from({ length: 6 }, (_, i) => <tr key={i} className="border-t border-border/50">{cols.map(c => <td key={c.key}><Skeleton className="h-4" /></td>)}</tr>)}
            {!loading && <>
              {padTop > 0 && <tr aria-hidden><td style={{ height: padTop, padding: 0 }} colSpan={cols.length} /></tr>}
              {items.map(vi => {
                const r = model[vi.index];
                return (
                  <tr key={r.id} data-index={vi.index} aria-rowindex={vi.index + 1} ref={virt.measureElement}
                    onClick={onRowClick ? () => onRowClick(r.original) : undefined} {...(onRowClick ? rowKeys : {})}
                    className={cn('border-t border-border/50', onRowClick && 'cursor-pointer', rowTone?.(r.original) || 'hover:bg-panel-2/60')}>
                    {cols.map(c => <td key={c.key} className={cn(c.right && 'text-right tabular-nums', c.className)}>{c.cell(r.original)}</td>)}
                  </tr>
                );
              })}
              {padBottom > 0 && <tr aria-hidden><td style={{ height: padBottom, padding: 0 }} colSpan={cols.length} /></tr>}
              {!rows.length && <tr><td colSpan={cols.length} className="text-muted">{empty}</td></tr>}
            </>}
          </tbody>
        </table>
      </div>
      {!loading && rows.length > 0 && (
        <div className="border-t border-border/50 px-4 py-2 text-xs text-muted" aria-live="polite">
          {rows.length.toLocaleString('en-US')} of {Math.max(total ?? 0, rows.length).toLocaleString('en-US')}
        </div>
      )}
    </div>
  );
}
