// BGP Monitor: what needs action, route leaks, ROA quality and customers, each in its own list; and the RPKI check that
// compares the present with a saved baseline.
import * as React from 'react';
import { RefreshCw, ShieldCheck, Save } from 'lucide-react';
import { cn } from '@/lib/utils';
import { fmtWib } from '@/lib/format';
import type { J } from '@/lib/api';
import { store, can, runBgpMonitor, ackMonitor, runRpkiCheck, saveRpkiBaseline } from '@/lib/netops';
import { Button, Card, CardTitle, Pill, Sub, Table, Tag, TEXT, type Tone } from '@/components/ui';
import { DataGrid, type Column } from '@/components/DataGrid';
import { FilterBar, useFilter, type Facet } from '@/components/FilterBar';
import { Fields, SourceLine, type ResultState } from '@/components/result';
import { Sheet } from '@/components/Sheet';

const NONE: J[] = [];
const SEV: Record<string, [string, Tone]> = { invalid: ['RPKI INVALID', 'bad'], unknown: ['VERIFY', 'bad'], leak: ['LEAK', 'warn'], downstream: ['DOWNSTREAM', 'policy'] };
const sevText = (s: string) => SEV[s]?.[0] || s;
const FACETS: Facet[] = [
  { key: 'sev', label: 'Severity', value: r => sevText(r.severity) },
  { key: 'origin', label: 'Announced by', value: r => r.origin },
  { key: 'rel', label: 'Relation', value: r => r.relation },
];
const COLS: Column[] = [
  { key: 'sev', label: 'Severity', sort: r => ['invalid', 'unknown', 'leak', 'downstream'].indexOf(r.severity), cell: r => <Pill tone={SEV[r.severity]?.[1] || 'neutral'}>{sevText(r.severity)}</Pill> },
  { key: 'prefix', label: 'Prefix', sort: r => r.prefix, cell: r => <><strong className="font-mono">{r.prefix}</strong>{r.block !== r.prefix && <Sub>in {r.block}</Sub>}</> },
  { key: 'origin', label: 'Announced by', sort: r => r.origin, cell: r => <><Tag>{r.origin}</Tag><Sub>{r.name || ''}</Sub></> },
  { key: 'peers', label: 'RIS peers', right: true, sort: r => r.peers ?? -1, cell: r => (r.peers === undefined ? '-' : r.peers === null ? 'Not confirmed' : r.peers) },
  { key: 'rel', label: 'Relation', sort: r => r.relation, className: 'text-xs', cell: r => r.relation },
];

const KIND: Record<string, [string, Tone]> = {
  typo: ['WRONG ASN?', 'bad'], missing: ['NO ROA', 'warn'], other: ['OTHER ASN', 'neutral'], loose: ['TOO LOOSE', 'warn'], as0: ['AS0', 'neutral'], unused: ['UNUSED', 'neutral'],
};
const ROA_FACETS: Facet[] = [{ key: 'kind', label: 'Issue', value: r => KIND[r.kind]?.[0] || r.kind }, { key: 'asn', label: 'ASN', value: r => r.asn }];
const ROA_COLS: Column[] = [
  { key: 'kind', label: 'Issue', sort: r => Object.keys(KIND).indexOf(r.kind), cell: r => <Pill tone={KIND[r.kind]?.[1] || 'neutral'}>{KIND[r.kind]?.[0] || r.kind}</Pill> },
  { key: 'prefix', label: 'Prefix', sort: r => r.prefix, className: 'font-mono', cell: r => r.prefix },
  { key: 'asn', label: 'ASN', sort: r => r.asn, cell: r => <Tag>{r.asn}</Tag> },
  { key: 'detail', label: 'Detail', className: 'text-xs text-fg-2', cell: r => r.detail },
];

const RESULT: Record<string, [string, Tone]> = {
  worse: ['WORSE', 'bad'], new: ['NEW', 'bad'], open: ['OPEN', 'warn'], unknown: ['NOT CHECKED', 'warn'], fixed: ['FIXED', 'good'], stopped: ['STOPPED', 'good'],
};

type View = 'action' | 'leak' | 'roa' | 'downstream';

const TileBox = ({ label, value, sub, tone }: { label: string; value: React.ReactNode; sub: string; tone: Tone }) => (
  <div className="rounded border border-border/70 bg-surface px-3 py-2.5"><div className="text-2xs uppercase tracking-wider text-muted">{label}</div><div className={cn('mt-1 text-[18px] font-semibold tabular-nums', TEXT[tone])}>{value}</div><div className="text-2xs text-fg-2">{sub}</div></div>
);

/** One row per origin and exit; the routes themselves open in the panel. */
function groupLeaks(list: J[]) {
  const groups = new Map<string, J>();
  for (const a of list) {
    const via = a.exit ? `${a.exit.asn}${a.exit.to ? ` to ${a.exit.to}` : ''}` : 'Not known';
    const key = `${a.origin}|${via}`;
    if (!groups.has(key)) groups.set(key, { key, origin: a.origin, name: a.name, via, routes: [] });
    groups.get(key)!.routes.push(a);
  }
  return [...groups.values()].sort((a, b) => b.routes.length - a.routes.length);
}

function RpkiCheck({ d }: { d: J }) {
  const { rpkiCheck: c } = store.use();
  const cmp = d?.compare;
  const r = d?.rpki;
  const total = r ? r.VALID + r.INVALID + r.NOT_FOUND : 0;
  const state: ResultState = c.running ? 'loading' : c.error ? 'error' : !d ? 'notrun' : !r ? 'error' : d.blockErrors || d.radarFailed ? 'partial' : 'ok';
  return (
    <Card className="pb-1">
      <CardTitle title="RPKI check" sub={cmp ? `Compared with ${fmtWib(cmp.baselineAt)}` : 'No baseline'}
        right={<div className="flex gap-2">
          <Button onClick={saveRpkiBaseline} disabled={!d || c.running || !can('AUDIT')}><Save />Save baseline</Button>
          <Button variant="default" onClick={runRpkiCheck} disabled={c.running || !can('AUDIT')}><ShieldCheck />Check RPKI</Button>
        </div>} />
      <SourceLine state={state} source={c.running ? `Checking: ${c.step || ''}` : 'Cloudflare VRPs, RIPE RIS'} at={c.running ? null : d?.checkedAt} message={c.error || (d && !r ? 'ROA list not loaded' : null)} onRetry={runRpkiCheck} />
      {r && (
        <div className="grid gap-3 px-4 pt-3 sm:grid-cols-2 xl:grid-cols-4">
          <TileBox label="Valid" value={`${r.VALID} of ${total}`} sub="announced routes" tone={r.VALID === total ? 'good' : 'warn'} />
          <TileBox label="Invalid" value={r.INVALID} sub="announced routes" tone={r.INVALID ? 'bad' : 'good'} />
          <TileBox label="No ROA" value={r.NOT_FOUND} sub="announced routes" tone={r.NOT_FOUND ? 'warn' : 'good'} />
          <TileBox label="Since baseline" value={cmp ? `${cmp.counts.fixed + cmp.counts.stopped} of ${cmp.rows.length}` : '-'} sub={cmp ? (cmp.counts.worse + cmp.counts.new ? `${cmp.counts.worse + cmp.counts.new} worse or new` : 'done') : 'save a baseline first'} tone={cmp ? (cmp.counts.worse + cmp.counts.new ? 'bad' : cmp.done ? 'good' : 'warn') : 'neutral'} />
        </div>
      )}
      {cmp && cmp.rows.length > 0 && (
        <Table head={['Result', 'Item', 'Type', 'Baseline', 'Now']}>
          {cmp.rows.map((x: J) => (
            <tr key={x.what + x.item} className="hover:bg-panel-2/60">
              <td><Pill tone={RESULT[x.result]?.[1] || 'neutral'}>{RESULT[x.result]?.[0] || x.result}</Pill></td>
              <td className="font-mono">{x.item}</td><td className="text-xs">{x.what}</td><td className="text-xs">{x.from}</td><td className="text-xs">{x.to}</td>
            </tr>
          ))}
        </Table>
      )}
    </Card>
  );
}

export function BgpMonitor() {
  const { monitor, notif } = store.use();
  const [view, setView] = React.useState<View>('action');
  const [open, setOpen] = React.useState<J | null>(null);
  React.useEffect(() => { if (!store.get().monitor.loaded) runBgpMonitor(); }, []);
  const d = monitor.data?.configured ? monitor.data : null;
  const of = React.useCallback((...s: string[]) => (d ? d.alerts.filter((a: J) => s.includes(a.severity)) : NONE), [d]);
  const action = React.useMemo(() => of('invalid', 'unknown'), [of]);
  const downstream = React.useMemo(() => of('downstream'), [of]);
  const leaks = React.useMemo(() => groupLeaks(of('leak')), [of]);
  const leakCount = leaks.reduce((n, g) => n + g.routes.length, 0);
  const f = useFilter(view === 'downstream' ? downstream : action, FACETS, r => [r.prefix, r.origin, r.name, r.relation].join(' '));
  const h = useFilter(d?.hygiene || NONE, ROA_FACETS, r => [r.prefix, r.asn, r.detail].join(' '));
  const count = (s: string) => of(s).length;
  const partial = d && (d.blockErrors > 0 || !d.vrpReady || d.neighboursFailed || d.radarFailed);
  const state: ResultState = monitor.running ? 'loading' : monitor.error ? 'error' : monitor.data && !monitor.data.configured ? 'disabled' : !d ? 'notrun' : partial ? 'partial' : 'ok';
  const withdrawn: string[] = notif?.monitor?.withdrawn || [];
  const tab = (v: View, label: string, n: number | string, tone: Tone) => (
    <button key={v} type="button" onClick={() => setView(v)} aria-pressed={view === v}
      className={cn('inline-flex h-8 items-center gap-2 rounded px-3 text-xs', view === v ? 'bg-elevated text-fg' : 'text-fg-2 hover:text-fg')}>{label}<Pill tone={tone}>{n}</Pill></button>
  );
  const empty = !d ? 'No check yet' : partial ? 'No findings in what could be checked' : 'No findings';
  return (
    <>
      <RpkiCheck d={d} />
      <Card>
        <CardTitle title="Prefix origin monitor" sub={d ? `Watched ASNs (.env) · ${d.watched.map((w: J) => `${w.asn}: ${w.prefixes} IPv4, ${w.v6} IPv6`).join(' · ')}` : undefined}
          right={<Button onClick={() => runBgpMonitor(true)} disabled={monitor.running || !can('AUDIT')}><RefreshCw className={cn(monitor.running && 'animate-spin')} />Run check</Button>} />
        <SourceLine state={state} source={`RIPE RIS${d?.dataTime ? `, data of ${fmtWib(d.dataTime)}` : ''}`} at={d?.checkedAt}
          message={monitor.error || (monitor.data && !monitor.data.configured ? monitor.data.error : [d?.neighboursFailed && 'Downstream list incomplete', d?.radarFailed && 'Cloudflare Radar unavailable'].filter(Boolean).join(' · '))} onRetry={() => runBgpMonitor(true)} />
        {d && (
          <div className="grid gap-3 px-4 pt-3 sm:grid-cols-2 xl:grid-cols-4">
            <TileBox label="RPKI invalid" value={d.vrpReady || count('invalid') ? count('invalid') : '-'} sub={d.vrpReady ? (d.radarFailed ? 'Radar unavailable' : 'own announcements') : 'VRP export not loaded'} tone={count('invalid') ? 'bad' : d.vrpReady && !d.radarFailed ? 'good' : 'warn'} />
            <TileBox label="Unknown origin" value={count('unknown')} sub={d.blockErrors ? 'in what was checked' : 'to verify'} tone={count('unknown') ? 'bad' : d.blockErrors ? 'warn' : 'good'} />
            <TileBox label="Blocks checked" value={`${d.blocks - d.blockErrors} of ${d.blocks}`} sub="IPv4 and IPv6" tone={d.blockErrors ? 'warn' : 'good'} />
            <TileBox label="Withdrawn" value={notif?.monitor ? withdrawn.length : '-'} sub={withdrawn.length ? withdrawn.slice(0, 2).join(', ') : 'last scheduled check'} tone={withdrawn.length ? 'bad' : 'neutral'} />
          </div>
        )}
        <div role="group" aria-label="List" className="mx-4 mt-4 inline-flex flex-wrap gap-0.5 rounded border border-border bg-surface p-0.5">
          {tab('action', 'Action', action.length, action.length ? 'bad' : partial ? 'warn' : 'good')}
          {tab('leak', 'Leaks', d ? leakCount : '-', leakCount ? 'warn' : 'neutral')}
          {tab('roa', 'ROA quality', d?.hygiene ? d.hygiene.length : '-', d?.hygiene?.some((x: J) => x.kind === 'typo') ? 'bad' : 'neutral')}
          {tab('downstream', 'Downstream', d ? downstream.length : '-', 'neutral')}
        </div>
        {(view === 'action' || view === 'downstream') && <>
          <FilterBar filter={f} placeholder="Search prefix or ASN" tools={view === 'action' && notif?.monitor?.newFindings && can('AUDIT') ? <Button onClick={ackMonitor}>Mark {notif.monitor.newFindings} new as known</Button> : undefined} />
          <DataGrid label="BGP Monitor findings" rows={f.shown} total={f.rows.length} cols={COLS} loading={monitor.running && !d} onRowClick={setOpen} height="480px"
            empty={f.rows.length ? 'No findings match' : empty} rowTone={r => (r.severity === 'downstream' ? undefined : 'bg-critical/10')} />
        </>}
        {view === 'leak' && (
          <Table head={['Origin', 'Routes', 'Leaves at', 'Example', '']} right={[1]} empty={!leaks.length && (!d ? 'No check yet' : d.radarFailed || !d.vrpReady ? 'No leaks in what could be checked' : 'No leaks')}>
            {leaks.map(g => (
              <tr key={g.key} className="hover:bg-panel-2/60">
                <td><Tag>{g.origin}</Tag><Sub>{g.name || ''}</Sub></td><td className="text-right tabular-nums">{g.routes.length}</td><td>{g.via}</td>
                <td className="font-mono">{g.routes[0].prefix}</td><td className="text-right"><Button onClick={() => setOpen({ leak: true, ...g })}>Show</Button></td>
              </tr>
            ))}
          </Table>
        )}
        {view === 'roa' && <>
          <FilterBar filter={h} placeholder="Search prefix or ASN" />
          <DataGrid label="ROA quality" rows={h.shown} total={h.rows.length} cols={ROA_COLS} loading={monitor.running && !d} height="480px"
            empty={!d ? 'No check yet' : !d.hygiene ? 'ROA list not loaded' : h.rows.length ? 'No rows match' : 'No issues'} rowTone={r => (r.kind === 'typo' ? 'bg-critical/10' : undefined)} />
        </>}
        <Sheet open={Boolean(open)} onClose={() => setOpen(null)} title={open?.leak ? `${open.origin}: ${open.routes.length} routes` : open?.prefix || 'Finding'}>
          {open?.leak && <>
            <Fields rows={[['Leaves at', open.via], ['Action', open.routes[0].note.replace(/^.*Action: (.*?)\. Source:.*$/, '$1')]]} />
            <ul className="mt-4 space-y-1 font-mono text-xs text-fg-2">{open.routes.map((r: J) => <li key={r.prefix}>{r.prefix}{r.peers === null ? ' · not confirmed' : ` · ${r.peers} RIS peer${r.peers === 1 ? '' : 's'}`}</li>)}</ul>
          </>}
          {open && !open.leak && <Fields rows={[
            ['Severity', <Pill tone={SEV[open.severity]?.[1] || 'neutral'}>{sevText(open.severity)}</Pill>], ['Announced by', `${open.origin} ${open.name || ''}`],
            ['Relation', open.relation], ['Watched block', <span className="font-mono">{open.block}</span>], ['Leaves at', open.exit ? `${open.exit.asn}${open.exit.to ? ` to ${open.exit.to}` : ''}` : ''],
            ['RIS peers now', open.severity !== 'invalid' ? '' : open.peers === null ? 'Not confirmed' : String(open.peers)], ['Detail', open.note],
          ]} />}
        </Sheet>
      </Card>
    </>
  );
}
