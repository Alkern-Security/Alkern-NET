// Search box + one popover per facet + chips to clear. Filters rows already in the browser.
import * as React from 'react';
import * as Popover from '@radix-ui/react-popover';
import { ChevronDown, Search, X } from 'lucide-react';
import type { J } from '@/lib/api';
import { cn } from '@/lib/utils';
import { Input } from '@/components/ui';

export type Facet = { key: string; label: string; value: (r: J) => string };

export function useFilter(rows: J[], facets: Facet[], text: (r: J) => string) {
  const [q, setQ] = React.useState('');
  const [picked, setPicked] = React.useState<Record<string, string[]>>({});
  const shown = React.useMemo(() => {
    const needle = q.trim().toLowerCase();
    return rows.filter(r => facets.every(f => !picked[f.key]?.length || picked[f.key].includes(f.value(r))) && (!needle || text(r).toLowerCase().includes(needle)));
  }, [rows, q, picked]); // eslint-disable-line react-hooks/exhaustive-deps
  return { q, setQ, picked, setPicked, shown, rows, facets };
}

export function FilterBar({ filter: f, placeholder = 'Search', tools }: { filter: ReturnType<typeof useFilter>; placeholder?: string; tools?: React.ReactNode }) {
  const active = f.facets.filter(x => f.picked[x.key]?.length);
  return (
    <div className="space-y-2 px-4 pt-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-2 size-4 text-muted" />
          <Input type="search" className="w-64 pl-8" placeholder={placeholder} aria-label={placeholder} value={f.q} onChange={e => f.setQ(e.target.value)} />
        </div>
        {f.facets.map(x => <FacetPopover key={x.key} facet={x} rows={f.rows} picked={f.picked[x.key] || []} onPick={v => f.setPicked(p => ({ ...p, [x.key]: v }))} />)}
        {tools && <span className="ml-auto flex items-center gap-2">{tools}</span>}
      </div>
      {active.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          {active.map(x => (
            <button key={x.key} type="button" aria-label={`Clear ${x.label}`} onClick={() => f.setPicked(p => ({ ...p, [x.key]: [] }))}
              className="inline-flex min-h-6 items-center gap-1 rounded bg-primary/15 px-2 text-2xs text-primary-text hover:bg-primary/25">{x.label}: {f.picked[x.key].join(' or ')}<X className="size-3" /></button>
          ))}
          <button type="button" onClick={() => { f.setQ(''); f.setPicked({}); }} className="min-h-6 px-1 text-2xs text-muted hover:text-fg">Clear all</button>
        </div>
      )}
    </div>
  );
}

function FacetPopover({ facet, rows, picked, onPick }: { facet: Facet; rows: J[]; picked: string[]; onPick: (v: string[]) => void }) {
  const counts = new Map<string, number>();
  for (const r of rows) { const v = facet.value(r); if (v) counts.set(v, (counts.get(v) || 0) + 1); }
  const values = [...counts].sort((a, b) => b[1] - a[1]);
  return (
    <Popover.Root>
      <Popover.Trigger asChild>
        <button type="button" className={cn('inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-xs', picked.length ? 'border-primary bg-primary/15 text-primary-text' : 'border-dashed border-border-strong text-fg-2 hover:text-fg')}>
          {facet.label}{picked.length > 0 && <span className="rounded-full bg-primary px-1.5 text-2xs text-primary-fg">{picked.length}</span>}<ChevronDown className="size-3.5" />
        </button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content align="start" sideOffset={6} aria-label={facet.label} className="z-50 max-h-80 w-72 overflow-y-auto rounded-md border border-border bg-elevated p-2 shadow-xl">
          {values.map(([v, n]) => (
            <label key={v} className="flex min-h-6 cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-[13px] text-fg-2 hover:bg-panel hover:text-fg">
              <input type="checkbox" className="accent-primary" checked={picked.includes(v)} onChange={e => onPick(e.target.checked ? [...picked, v] : picked.filter(x => x !== v))} />
              <span className="flex-1 truncate">{v}</span><span className="text-2xs text-muted">{n}</span>
            </label>
          ))}
          {!values.length && <div className="px-2 py-3 text-xs text-muted">No values</div>}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}
