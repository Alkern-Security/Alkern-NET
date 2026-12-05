// Looking Glass and Cloudflare View pages.
import * as React from 'react';
import { RefreshCw } from 'lucide-react';
import { cn } from '@/lib/utils';
import { fmtWib, shortDate } from '@/lib/format';
import type { J } from '@/lib/api';
import { store, loadLookingGlass, loadCloudflare, loadCfPop, loadCfRadar, cfAsns } from '@/lib/netops';
import { Button, Card, CardTitle, Pill, Sub, Table, Tag, TEXT, type Tone } from '@/components/ui';
import { DataGrid, type Column } from '@/components/DataGrid';
import { FilterBar, useFilter, type Facet } from '@/components/FilterBar';
import { Fields, SourceLine, type ResultState } from '@/components/result';
import { Sheet } from '@/components/Sheet';

const Subhead = ({ children, right }: { children: React.ReactNode; right?: React.ReactNode }) =>
  <div className="flex flex-wrap items-center justify-between gap-2 px-4 pt-4 text-2xs font-semibold uppercase tracking-wider text-muted"><span>{children}</span>{right}</div>;

// ---------- Looking Glass (RIS route collectors) ----------
const NONE: J[] = [];
const LG_FACETS: Facet[] = [
  { key: 'rrc', label: 'Collector', value: r => `${r.rrc} ${r.location || ''}`.trim() },
  { key: 'origin', label: 'Origin', value: r => r.origin || '' },
  { key: 'rpki', label: 'RPKI', value: r => r.rpki || '' },
];
const RPKI_TONE = (s: string): Tone => (s === 'VALID' ? 'good' : s === 'INVALID' ? 'bad' : s === 'NOT_FOUND' ? 'neutral' : 'warn');
const LG_COLS: Column[] = [
  { key: 'rrc', label: 'Collector', sort: r => r.rrc, className: 'whitespace-nowrap', cell: r => <><strong>{r.rrc}</strong><Sub>{r.location || ''}</Sub></> },
  { key: 'peer', label: 'Peer', sort: r => r.peerAsn || '', cell: r => <>{r.peerAsn || '-'}<Sub className="font-mono">{r.peer || ''}</Sub></> },
  { key: 'rpki', label: 'RPKI', sort: r => r.rpki || '', cell: r => <Pill tone={RPKI_TONE(r.rpki)}>{r.rpki || 'UNKNOWN'}</Pill> },
  { key: 'path', label: 'AS path', sort: r => r.asPath.length, className: 'font-mono text-xs', cell: r => r.asPath.join(' ') },
  { key: 'comm', label: 'Communities', className: 'max-w-[340px]', cell: r => <Communities r={r} max={4} /> },
  { key: 'upd', label: 'Updated', sort: r => r.lastUpdated || '', className: 'whitespace-nowrap text-xs', cell: r => shortDate(r.lastUpdated) },
];

function Communities({ r, max }: { r: J; max?: number }) {
  const list: J[] = r.communities || [];
  if (!list.length) return <span className="text-muted">-</span>;
  // Named ones first: those are the ones that say something
  const sorted = [...list].sort((a, b) => Number(Boolean(b.name)) - Number(Boolean(a.name)));
  const shown = max ? sorted.slice(0, max) : sorted;
  return <span className="flex flex-wrap gap-1">{shown.map((c, i) => <Tag key={c.value + i}>{c.name ? `${c.name} (${c.value})` : c.value}</Tag>)}{sorted.length > shown.length && <span className="text-2xs text-muted">+{sorted.length - shown.length}</span>}</span>;
}

export function LookingGlass() {
  const { lg, prefix, lastAudit } = store.use();
  const [open, setOpen] = React.useState<J | null>(null);
  React.useEffect(() => { if (lg.state === 'idle' && lastAudit) loadLookingGlass(); }, [lg.state, prefix, lastAudit]);
  const d = lg.data;
  const f = useFilter(lg.state === 'ok' ? d.routes : NONE, LG_FACETS, r => [r.rrc, r.location, r.peer, r.asPath.join(' '), r.community].join(' '));
  const state: ResultState = lg.state === 'ok' ? (d.routes.length ? 'ok' : 'empty') : lg.state === 'loading' || lg.state === 'error' ? lg.state : lastAudit ? 'empty' : 'notrun';
  return (
    <Card>
      <CardTitle title={`RIS looking glass · ${prefix || '-'}`} sub={lg.state === 'ok' ? `${d.collectors} collectors · ${d.routes.length} routes · ${d.uniquePaths} AS paths` : lg.state === 'none' ? 'No routed prefix for this target' : undefined}
        right={lg.state === 'ok' && d.origins.length > 1 ? <Pill tone="bad">MULTIPLE ORIGINS</Pill> : undefined} />
      <SourceLine state={state} source="RIPE RIS" at={d?.fetchedAt} message={lg.error} onRetry={lastAudit ? loadLookingGlass : undefined} />
      {lg.state === 'ok' && (
        <div className="flex flex-wrap items-center gap-1.5 px-4 pt-2 text-2xs text-muted">
          <span>Origin</span>{d.origins.map((o: string) => <Tag key={o}>{o}</Tag>)}
          {d.upstreamsSeen.length > 0 && <><span className="ml-2">Upstreams</span>{d.upstreamsSeen.slice(0, 8).map((u: J) => <Tag key={u.asn}>{u.asn} · {u.paths}</Tag>)}</>}
        </div>
      )}
      <FilterBar filter={f} placeholder="Search path, peer or community" />
      <DataGrid label="Looking glass routes" rows={f.shown} total={f.rows.length} cols={LG_COLS} loading={lg.state === 'loading'} onRowClick={setOpen}
        empty={lg.state === 'ok' && f.rows.length ? 'No routes match' : 'No routes'} rowTone={r => (r.rpki === 'INVALID' ? 'bg-critical/10' : undefined)} />
      <Sheet open={Boolean(open)} onClose={() => setOpen(null)} title={prefix || 'Route'}>
        {open && <Fields rows={[
          ['Collector', `${open.rrc} ${open.location || ''}`], ['Peer', `${open.peerAsn || '-'} ${open.peer || ''}`], ['Origin', open.origin],
          ['RPKI', <Pill tone={RPKI_TONE(open.rpki)}>{open.rpki || 'UNKNOWN'}</Pill>], ['AS path', <span className="font-mono">{open.asPath.join(' ')}</span>],
          ['Next hop', open.nextHop], ['Communities', <Communities r={open} />], ['Updated', open.lastUpdated ? fmtWib(`${open.lastUpdated}Z`.replace('ZZ', 'Z')) : ''],
        ]} />}
      </Sheet>
    </Card>
  );
}

// ---------- Cloudflare View: edge PoP from this host + Cloudflare Radar per ASN ----------
const dur = (s: number) => (s < 3600 ? `${Math.round(s / 60)} min` : s < 86400 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} days`);

function Tile({ k, v, s }: { k: string; v: string; s: string }) {
  return <div className="rounded border border-border/70 bg-surface px-3 py-2.5"><div className="text-2xs uppercase tracking-wider text-muted">{k}</div><div className="mt-1 text-[18px] font-semibold tabular-nums">{v}</div><div className="text-2xs text-fg-2">{s}</div></div>;
}

function Radar() {
  const { radar, cfAsn, cfConfig, asn } = store.use();
  const [showAll, setShowAll] = React.useState(false);
  React.useEffect(() => setShowAll(false), [cfAsn]);
  const asns = cfAsns();
  const d = radar.data;
  const cfState: ResultState = cfConfig && !cfConfig.radarConfigured ? 'disabled' : radar.state === 'ok' ? ([d.quality, d.routes, d.hijacks, d.leaks].some((x: J) => x.error || x.invalidError) ? 'partial' : 'ok') : radar.state === 'loading' || radar.state === 'error' ? radar.state : 'notrun';
  const note = cfConfig && !cfConfig.radarConfigured ? 'Radar is not configured: set CLOUDFLARE_API_TOKEN in .env (Cloudflare API token with Read Radar).'
    : radar.state === 'loading' ? `Loading Cloudflare Radar for ${cfAsn}...`
      : radar.state === 'error' ? `Cloudflare Radar unavailable: ${radar.error}`
        : radar.state === 'ok' ? (d.entity ? `${d.entity.name}${d.entity.aka ? ` (${d.entity.aka})` : ''} · ${d.entity.country || ''}${d.entity.related.length ? ` · related: ${d.entity.related.map((r: J) => r.asn).join(', ')}` : ''}` : 'No Radar entity data for this ASN.')
          : 'Cloudflare statistics per ASN';
  const ok = radar.state === 'ok';
  const q = ok ? d.quality : null;
  const st = q?.speedTests;
  const ct = q?.countrySpeedTests;
  const range = (x: J) => (x && x.from ? `${shortDate(x.from)} to ${shortDate(x.to)}` : '');
  const r = ok ? d.routes : null;
  const inv: J[] = r && !r.error ? r.invalid : [];
  const h = ok ? d.hijacks : null;
  const l = ok ? d.leaks : null;
  return (
    <Card className="pb-3">
      <div className="flex flex-wrap items-start gap-3 px-4 pt-3.5">
        <div className="min-w-0 flex-1"><h3 className="text-[13px] font-semibold">Cloudflare Radar · <span className="font-mono">{cfAsn || '-'}</span></h3><p className="mt-0.5 text-2xs text-muted">{note}</p></div>
        <div className="flex flex-wrap gap-1.5">
          {asns.map(a => <Button key={a} variant={a === cfAsn ? 'default' : 'outline'} onClick={() => loadCfRadar(a)}>{a}{a === asn ? ' (target)' : ''}</Button>)}
        </div>
      </div>
      <SourceLine state={cfState} source="Cloudflare Radar" at={ok ? d.checkedAt : null} message={radar.error} onRetry={cfAsn ? () => loadCfRadar(cfAsn) : undefined} />
      {ok && <>
        {q.latency7d || st ? (
          <div className="grid gap-3 px-4 pt-3 sm:grid-cols-2 xl:grid-cols-4">
            {q.latency7d && <Tile k="Latency p50 (7 days)" v={`${q.latency7d.p50} ms`} s={`p25 ${q.latency7d.p25} · p75 ${q.latency7d.p75} ms`} />}
            {q.bandwidth7d && <Tile k="Bandwidth p50 (7 days)" v={`${q.bandwidth7d.p50} Mbps`} s={`p25 ${q.bandwidth7d.p25} · p75 ${q.bandwidth7d.p75} Mbps`} />}
            {st && <Tile k="Speed test idle latency" v={`${st.latencyIdle} ms`} s={ct ? `country ${ct.latencyIdle} ms · jitter ${st.jitterIdle} ms` : `jitter ${st.jitterIdle} ms`} />}
            {st && <Tile k="Speed test download" v={`${st.bandwidthDownload} Mbps`} s={ct ? `country ${ct.bandwidthDownload} Mbps · loss ${st.packetLoss}%` : `loss ${st.packetLoss}%`} />}
            <p className="text-2xs text-muted sm:col-span-2 xl:col-span-4">{st
              ? `Speed tests: ${Number(st.tests).toLocaleString('en-US')} tests on speed.cloudflare.com, ${range(st)}${ct ? ` (country: ${Number(ct.tests).toLocaleString('en-US')} tests)` : ''}. Latency/bandwidth: ${range(q.latency7d)}.`
              : `Latency/bandwidth: ${range(q.latency7d)}.`}</p>
          </div>
        ) : <p className="px-4 pt-3 text-xs text-muted">No quality data for this ASN{q.error ? `: ${q.error}` : ''}.</p>}

        <Subhead right={<span className="normal-case tracking-normal">{r.error ? <span className={TEXT.warn}>{r.error}</span> : <>{r.routes_total} routes · <span className={TEXT.good}>{r.routes_valid} valid</span> · <span className={r.routes_invalid ? TEXT.bad : TEXT.good}>{r.routes_invalid} invalid</span> · {r.routes_unknown} unknown</>}</span>}>Routes seen by Cloudflare</Subhead>
        {/* First 5 rows, the rest behind a toggle so the hijack / leak tables stay in view */}
        <Table head={['RPKI-invalid route originated by this ASN', 'Cloudflare peers seeing it']} right={[1]} empty={!inv.length && (r.error || r.invalidError ? <span className={TEXT.warn}>Not loaded: {r.error || r.invalidError}</span> : 'No RPKI-invalid routes originated by this ASN')}>
          {(showAll ? inv : inv.slice(0, 5)).map((p, i) => <tr key={p.prefix + i} className="bg-critical/10"><td className="font-mono text-xs">{p.prefix}</td><td className="text-right tabular-nums">{p.peers}</td></tr>)}
          {!showAll && inv.length > 5 && <tr><td colSpan={2}><Button onClick={() => setShowAll(true)}>Show all {inv.length}</Button></td></tr>}
        </Table>

        <Subhead>BGP hijack detections (latest 10)</Subhead>
        <Table head={['When', 'Role of this ASN', 'Flagged origin', 'Prefixes', 'Confidence']} right={[4]} empty={h.error ? <span className={TEXT.warn}>{h.error}</span> : !h.events.length && 'No hijack detections'}>
          {!h.error && h.events.map((e: J, i: number) => (
            <tr key={i} className="hover:bg-panel-2/60">
              <td className="whitespace-nowrap text-xs">{shortDate(e.from)}<Sub>lasted {dur(e.durationSec)}</Sub></td>
              <td className="text-xs">{e.role}</td>
              <td><Tag>{e.hijacker}</Tag>{e.victims > 1 && <Sub>{e.victims} affected ASNs</Sub>}</td>
              <td className="font-mono text-xs">{e.prefixes.join(', ')}{e.prefixCount > e.prefixes.length ? ` +${e.prefixCount - e.prefixes.length} more` : ''}</td>
              <td className="text-right tabular-nums">{e.confidence}</td>
            </tr>
          ))}
        </Table>

        <Subhead>Route leak detections (latest 10)</Subhead>
        <Table head={['Detected', 'Leaking AS', 'Path segment', 'Prefixes', 'Peers']} right={[3, 4]} empty={l.error ? <span className={TEXT.warn}>{l.error}</span> : !l.events.length && 'No leak detections'}>
          {!l.error && l.events.map((e: J, i: number) => (
            <tr key={i} className="hover:bg-panel-2/60">
              <td className="whitespace-nowrap text-xs">{shortDate(e.detected)}</td><td><Tag>{e.leaker}</Tag></td>
              <td className="font-mono text-xs">{e.segment.join(' → ')}</td><td className="text-right tabular-nums">{e.prefixes}</td><td className="text-right tabular-nums">{e.peers}</td>
            </tr>
          ))}
        </Table>
        <p className="px-4 pt-3 text-2xs text-muted">Automated detections by Cloudflare</p>
      </>}
    </Card>
  );
}

export function Cloudflare() {
  const { cfPop, cfPopLoading, cfPopError } = store.use();
  React.useEffect(() => { loadCloudflare(); }, []);
  return (
    <>
      <Card className="pb-1">
        <CardTitle title="Cloudflare edge serving this host" sub="DNS CHAOS id.server from this host"
          right={<Button variant="default" onClick={loadCfPop} disabled={cfPopLoading}><RefreshCw className={cn(cfPopLoading && 'animate-spin')} />Check again</Button>} />
        <Table head={['Anycast', 'PoP', 'City', 'RTT']} right={[3]} empty={cfPopLoading ? 'Querying Cloudflare...' : cfPopError ? <span className={TEXT.warn}>{cfPopError}</span> : !cfPop?.results?.length && 'No answer'}>
          {!cfPopLoading && cfPop?.results?.map((r: J) => (r.error
            ? <tr key={r.server}><td className="font-mono">{r.server}</td><td colSpan={3} className={TEXT.warn}>{r.error}</td></tr>
            : <tr key={r.server} className="hover:bg-panel-2/60"><td className="font-mono">{r.server}</td><td><strong>{r.pop.toUpperCase()}</strong></td><td>{r.city || 'Unknown code'}</td><td className="text-right tabular-nums">{r.rttMs} ms</td></tr>))}
        </Table>
      </Card>
      <Radar />
    </>
  );
}
