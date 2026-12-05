// ASN Profile, Domain Health and Bulk Lookup pages. Each lookup starts on a
// click; results stay in the store, keyed by kind, with the target they belong to.
import * as React from 'react';
import { Search, Download } from 'lucide-react';
import { downloadCsv, fmtWib, shortDate, wibDay } from '@/lib/format';
import type { J } from '@/lib/api';
import { store, runLookup } from '@/lib/netops';
import { Src, useLookup } from '@/pages/Registration';
import { Button, Card, CardTitle, Input, Pill, Sub, Table, Tag, type Tone } from '@/components/ui';
import { DataGrid, type Column } from '@/components/DataGrid';
import { FilterBar, useFilter, type Facet } from '@/components/FilterBar';
import { Fields, SourceLine, StatePill } from '@/components/result';

const NONE: J[] = [];
const RPKI_TONE = (s: string): Tone => (s === 'VALID' ? 'good' : s === 'INVALID' ? 'bad' : s === 'NOT_FOUND' ? 'neutral' : 'warn');
function TargetForm({ value, onChange, onRun, label, button, busy }: { value: string; onChange: (v: string) => void; onRun: () => void; label: string; button: string; busy: boolean }) {
  return (
    <form className="flex flex-wrap gap-2 px-4 pt-3" onSubmit={e => { e.preventDefault(); if (value.trim()) onRun(); }}>
      <Input className="w-64" value={value} onChange={e => onChange(e.target.value)} placeholder={label} aria-label={label} spellCheck={false} autoComplete="off" />
      <Button type="submit" variant="default" size="default" disabled={busy}><Search />{button}</Button>
    </form>
  );
}

// ---------- ASN Profile ----------
const PFX_FACETS: Facet[] = [{ key: 'rpki', label: 'RPKI', value: r => r.rpki }, { key: 'v', label: 'Family', value: r => (r.prefix.includes(':') ? 'IPv6' : 'IPv4') }];
const PFX_COLS: Column[] = [
  { key: 'prefix', label: 'Prefix', sort: r => r.prefix, className: 'font-mono', cell: r => r.prefix },
  { key: 'rpki', label: 'RPKI', sort: r => r.rpki, cell: r => <Pill tone={RPKI_TONE(r.rpki)}>{r.rpki}</Pill> },
  { key: 'roas', label: 'Covering ROAs', className: 'font-mono text-xs', cell: r => r.roas.join(', ') || '-' },
];
const NB_FACETS: Facet[] = [{ key: 'kind', label: 'Relation', value: r => r.kind }];
const NB_COLS: Column[] = [
  { key: 'asn', label: 'ASN', sort: r => Number(r.asn.slice(2)), cell: r => <><Tag>{r.asn}</Tag>{r.name && <Sub>{r.name}</Sub>}</> },
  { key: 'kind', label: 'Relation', sort: r => r.kind, cell: r => r.kind },
  { key: 'power', label: 'Power', right: true, sort: r => r.power, cell: r => r.power },
  { key: 'v4', label: 'IPv4 peers', right: true, sort: r => r.v4, cell: r => r.v4 },
  { key: 'v6', label: 'IPv6 peers', right: true, sort: r => r.v6, cell: r => r.v6 },
];

export function AsnProfile() {
  const { asn } = store.use();
  const l = useLookup('asn');
  const [v, setV] = React.useState(l.target || (asn && asn !== 'UNKNOWN' ? asn : ''));
  const run = () => runLookup('asn', v.trim());
  const d = l.data;
  const px = useFilter(d?.prefixes?.data || NONE, PFX_FACETS, r => r.prefix);
  const nb = useFilter(d?.neighbours?.data || NONE, NB_FACETS, r => `${r.asn} ${r.name}`);
  const ix: J[] = d?.exchanges?.data || NONE;
  const pdb = d?.peeringdb?.data;
  const reg = d?.registration?.data;
  const bad = px.rows.filter(r => r.rpki === 'INVALID').length;
  const totals = ['Upstream', 'Downstream', 'Uncertain'].map(k => `${nb.rows.find(r => r.kind === k)?.total ?? 0} ${k.toLowerCase()}`).join(', ');
  return (
    <>
      <Card className="pb-4">
        <CardTitle title={d?.overview?.data ? `${d.overview.data.asn} · ${d.overview.data.holder || ''}` : 'ASN profile'} right={d?.overview?.data && !d.overview.data.announced ? <Pill tone="warn">NOT ANNOUNCED</Pill> : undefined} />
        <TargetForm value={v} onChange={setV} onRun={run} label="ASN" button="Look up" busy={l.state === 'loading'} />
        {!d && l.state !== 'notrun' && <SourceLine state={l.state} source="ASN profile" message={l.error} onRetry={run} />}
        {d && <>
          <div className="px-4 pt-4"><Fields rows={[
            ['Registered name', reg ? [reg.name, reg.description?.join(', ')].filter(Boolean).join(' · ') : ''], ['Country', reg?.country], ['Registered', reg?.registered ? shortDate(reg.registered) : ''],
            ['Abuse contact', (d.abuse?.data || []).join(', ')], ['Type', pdb?.type], ['Traffic', [pdb?.traffic, pdb?.ratio].filter(Boolean).join(', ')], ['Scope', pdb?.scope],
            ['Peering policy', pdb?.policy], ['AS-SET', pdb?.asSet], ['Exchanges', pdb ? String(pdb.ix) : ''], ['Facilities', pdb ? String(pdb.facilities) : ''],
          ]} /></div>
          <Src s={d.overview} retry={run} /><Src s={d.registration} retry={run} /><Src s={d.abuse} retry={run} /><Src s={d.peeringdb} retry={run} />
        </>}
      </Card>
      {d && <>
        <Card><CardTitle title="Announced prefixes" right={bad ? <Pill tone="bad">{bad} RPKI INVALID</Pill> : undefined} /><Src s={d.prefixes} retry={run} />
          <FilterBar filter={px} placeholder="Search prefix" /><DataGrid label="Announced prefixes" rows={px.shown} total={px.rows.length} cols={PFX_COLS} height="420px" empty="No prefixes" rowTone={r => (r.rpki === 'INVALID' ? 'bg-critical/10' : undefined)} /></Card>
        <Card><CardTitle title="Neighbours" sub={nb.rows.length ? totals : undefined} /><Src s={d.neighbours} retry={run} />
          <FilterBar filter={nb} placeholder="Search ASN" /><DataGrid label="Neighbours" rows={nb.shown} total={nb.rows.length} cols={NB_COLS} height="420px" empty="No neighbours" /></Card>
        <Card className="pb-1"><CardTitle title="Internet exchanges" /><Src s={d.exchanges} retry={run} />
          <Table head={['Exchange', 'Speed', 'IPv4', 'IPv6', 'State']} right={[1]} empty={!ix.length && (d.exchanges?.status === 'error' ? 'Not loaded' : 'None listed on PeeringDB')}>
            {ix.map((x, i) => <tr key={x.name + i}><td>{x.name}</td><td className="text-right tabular-nums">{x.speed >= 1000 ? `${x.speed / 1000} Gbps` : `${x.speed} Mbps`}</td><td className="font-mono text-xs">{x.ipv4 || '-'}</td><td className="font-mono text-xs">{x.ipv6 || '-'}</td><td>{x.operational ? 'Operational' : 'Not operational'}</td></tr>)}
          </Table></Card>
      </>}
    </>
  );
}

// ---------- Domain Health ----------
const CHECKS: [string, string][] = [['spf', 'SPF'], ['dmarc', 'DMARC'], ['dkim', 'DKIM'], ['mx', 'MX'], ['dnssec', 'DNSSEC'], ['caa', 'CAA'], ['ns', 'Name servers']];
const WORD: Record<string, string> = { good: 'OK', warn: 'REVIEW', bad: 'ISSUE', neutral: 'INFO' };
const DNS_STATE: Record<string, [string, Tone]> = { ok: ['CONSISTENT', 'good'], differs: ['DIFFERS', 'warn'], partial: ['PARTIAL', 'warn'], error: ['ERROR', 'warn'], empty: ['NO DATA', 'neutral'] };

export function DomainHealth() {
  const { lastAudit } = store.use();
  const h = useLookup('domain');
  const c = useLookup('dns');
  const o = useLookup('ooni');
  const [v, setV] = React.useState(h.target || (lastAudit?.type === 'domain' ? lastAudit.target : ''));
  const run = () => { for (const k of ['domain', 'dns', 'ooni']) runLookup(k, v.trim()); };
  const m = o.data?.measurements;
  const days: J[] = m?.data || NONE;
  const sum = (k: string) => days.reduce((a, x) => a + x[k], 0);
  return (
    <>
      <Card className="pb-1">
        <CardTitle title={h.target && h.data ? `Domain health · ${h.target}` : 'Domain health'} />
        <TargetForm value={v} onChange={setV} onRun={run} label="Domain" button="Check" busy={h.state === 'loading'} />
        {!h.data && h.state !== 'notrun' && <SourceLine state={h.state} source="DNS" message={h.error} onRetry={() => runLookup('domain', h.target)} />}
        {h.data && <Table head={['Check', 'Result', 'Detail', 'Records', 'Source']}>
          {CHECKS.map(([k, label]) => {
            const s = h.data[k];
            return (
              <tr key={k}>
                <td className="font-semibold">{label}</td>
                <td>{s.status === 'error' ? <StatePill state="error" /> : <Pill tone={s.data.verdict}>{WORD[s.data.verdict]}</Pill>}</td>
                <td>{s.status === 'error' ? s.error : s.data.text}{s.status === 'error' && <Button className="ml-2" onClick={() => runLookup('domain', h.target)}>Retry</Button>}</td>
                <td className="max-w-[420px] break-all font-mono text-xs">{s.data?.records?.length ? s.data.records.map((r: string, i: number) => <div key={i}>{r}</div>) : '-'}</td>
                <td className="whitespace-nowrap text-xs text-muted">{s.source}<Sub>{fmtWib(s.at)}</Sub></td>
              </tr>
            );
          })}
        </Table>}
      </Card>
      {c.state !== 'notrun' && (
        <Card className="pb-1">
          <CardTitle title="DNS answers" sub={c.data?.verdict?.text} right={c.data ? <Pill tone={DNS_STATE[c.data.verdict.state][1]}>{DNS_STATE[c.data.verdict.state][0]}</Pill> : undefined} />
          {!c.data && <SourceLine state={c.state} source="DNS" message={c.error} onRetry={() => runLookup('dns', c.target)} />}
          {c.data && <Table head={['Resolver', 'State', 'IPv4', 'Time']} right={[3]}>
            {c.data.rows.map((r: J) => <tr key={r.name}><td>{r.name}<Sub className="font-mono">{r.source}</Sub></td><td><StatePill state={r.status} /></td><td className="font-mono text-xs">{r.status === 'error' ? r.error : r.data?.join(', ') || '-'}</td><td className="text-right tabular-nums">{r.ms} ms</td></tr>)}
          </Table>}
        </Card>
      )}
      {o.state !== 'notrun' && (
        <Card>
          <CardTitle title="OONI, Indonesia" sub={days.length ? `${sum('total')} tests in 30 days: ${sum('confirmed')} confirmed blocked, ${sum('anomaly')} anomalies, ${sum('ok')} reachable, ${sum('failure')} failed` : undefined} />
          {m ? <Src s={m} retry={() => runLookup('ooni', o.target)} /> : <SourceLine state={o.state} source="OONI" message={o.error} onRetry={() => runLookup('ooni', o.target)} />}
          {m && <DataGrid label="OONI measurements" rows={days} cols={OONI_COLS} height="320px" empty={m.status === 'error' ? 'Not loaded' : 'Not measured in the last 30 days'} rowTone={r => (r.confirmed ? 'bg-critical/10' : undefined)} />}
        </Card>
      )}
    </>
  );
}
const num = (k: string, label: string): Column => ({ key: k, label, right: true, sort: r => r[k], cell: r => r[k] });
const OONI_COLS: Column[] = [
  { key: 'day', label: 'Day (UTC)', sort: r => r.day, cell: r => r.day },
  { key: 'host', label: 'Host', sort: r => r.host, className: 'font-mono text-xs', cell: r => r.host },
  num('total', 'Tests'), num('confirmed', 'Confirmed'), num('anomaly', 'Anomaly'), num('ok', 'Reachable'), num('failure', 'Failed'),
];

// ---------- Bulk Lookup ----------
const BULK_FACETS: Facet[] = [{ key: 'asn', label: 'ASN', value: r => [r.asn, r.name].filter(Boolean).join(' ') }, { key: 'cc', label: 'Country', value: r => r.country }, { key: 'rpki', label: 'RPKI', value: r => r.rpki }];
const BULK_COLS: Column[] = [
  { key: 'ip', label: 'IP', sort: r => r.ip, className: 'font-mono', cell: r => r.ip },
  { key: 'asn', label: 'ASN', sort: r => r.asn, cell: r => (r.status === 'error' ? <StatePill state="error" /> : r.asn ? <><Tag>{r.asn}</Tag><Sub>{r.name}</Sub></> : 'Not announced') },
  { key: 'prefix', label: 'Prefix', sort: r => r.prefix, className: 'font-mono text-xs', cell: r => r.prefix || '-' },
  { key: 'rpki', label: 'RPKI', sort: r => r.rpki, cell: r => (r.rpki ? <Pill tone={RPKI_TONE(r.rpki)}>{r.rpki}</Pill> : '-') },
  { key: 'country', label: 'Country', sort: r => r.country, cell: r => r.country || '-' },
  { key: 'registry', label: 'Registry', sort: r => r.registry, cell: r => r.registry || '-' },
];

export function BulkLookup() {
  const l = useLookup('bulk');
  const [text, setText] = React.useState('');
  const d = l.data;
  const f = useFilter(d?.rows || NONE, BULK_FACETS, r => `${r.ip} ${r.asn} ${r.name} ${r.prefix}`);
  const failed = f.rows.filter(r => r.status === 'error').length;
  const run = () => runLookup('bulk', text);
  return (
    <>
      <Card className="pb-4">
        <CardTitle title="Bulk lookup" sub="Up to 200 public IPs" />
        <form className="space-y-2 px-4 pt-3" onSubmit={e => { e.preventDefault(); if (text.trim()) run(); }}>
          <textarea value={text} onChange={e => setText(e.target.value)} rows={6} aria-label="IPs or log lines" placeholder="IPs or log lines" spellCheck={false}
            className="w-full rounded border border-border bg-surface px-2.5 py-2 font-mono text-xs text-fg placeholder:text-muted focus:border-primary" />
          <Button type="submit" variant="default" size="default" disabled={l.state === 'loading'}><Search />Look up</Button>
        </form>
        {!d && l.state !== 'notrun' && <SourceLine state={l.state} source="Team Cymru" message={l.error} />}
      </Card>
      {d && (
        <Card>
          <CardTitle title={`${d.rows.length} of ${d.found} public IPs`} sub={d.skipped ? `${d.skipped} private or reserved skipped` : undefined}
            right={<Button onClick={() => downloadCsv(`netops-bulk-${wibDay(new Date())}.csv`, BULK_CSV, f.shown)}><Download />Export CSV</Button>} />
          <SourceLine state={failed ? 'partial' : 'ok'} source={d.source} at={d.at} message={failed ? `${failed} lookups failed` : d.found > d.limit ? `First ${d.limit} only` : null} />
          <FilterBar filter={f} placeholder="Search IP, ASN or prefix" />
          <DataGrid label="Bulk lookup results" rows={f.shown} total={f.rows.length} cols={BULK_COLS} empty="No rows match" />
        </Card>
      )}
    </>
  );
}
const BULK_CSV: [string, string][] = [['ip', 'IP'], ['status', 'Status'], ['asn', 'ASN'], ['name', 'Name'], ['prefix', 'Prefix'], ['rpki', 'RPKI'], ['country', 'Country'], ['registry', 'Registry'], ['allocated', 'Allocated']];
