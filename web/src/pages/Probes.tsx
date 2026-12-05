// Dual-View Trace, MTR Probe and TCP Port Check pages. Every run starts on a click (CONTRIBUTING rule 2); remote runs spend
// Globalping quota or RIPE Atlas credits.
import * as React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Play, List, Terminal as TermIcon, Network, GitFork } from 'lucide-react';
import { cn } from '@/lib/utils';
import { getJson, type J } from '@/lib/api';
import { T, type Seg } from '@/lib/hops';
import { store, can, runDualTrace, runMtr, runTcpTrace } from '@/lib/netops';
import { Button, Card, Pill, Sub, Table, TermBlock, TEXT, type Tone } from '@/components/ui';
import { Segs, TermView } from '@/components/Term';

const fmtMs = (v: unknown) => (v ? `${v} ms` : '-');

// ---------- Dual-View Trace: Outbound (LOCAL -> target) vs Inbound (target -> LOCAL) ----------
function PathStrip({ p }: { p: J }) {
  if (!p || (!p.lanGateway && !p.edge && !p.destination)) return <span className="text-xs text-muted">Transit path unavailable</span>;
  const nodes: [string, string, string, boolean][] = [];
  if (p.lanGateway) nodes.push(['LAN Core', p.lanGateway.ip, p.lanGateway.label, false]);
  if (p.edge) nodes.push([`${p.edge.asn} Edge`, p.edge.ip, p.edge.label || 'Uplink WAN', false]);
  if (p.peering) {
    // An IXP seen only on the return path is not on our route to the target: say so
    const kicker = p.peering.type === 'IXP' ? (p.peering.direction === 'return' ? 'IXP (return path only)' : 'Peering / IXP') : `Transit ${p.peering.asn}`;
    nodes.push([kicker, p.peering.ip, p.peering.label || '', p.peering.direction === 'return']);
  }
  if (p.destination) nodes.push(['Destination', p.destination.ip, fmtMs(p.destination.rttMs), false]);
  return (
    <div className="flex flex-wrap items-stretch gap-2">
      {nodes.map(([k, main, sub, ret], i) => (
        <React.Fragment key={k + i}>
          {i > 0 && <span className="self-center text-muted">→</span>}
          <div className={cn('min-w-[150px] max-w-[220px] rounded border bg-surface px-3 py-2', ret ? 'border-dashed border-border-strong' : 'border-border/70')}>
            <div className="text-2xs font-semibold uppercase tracking-wider text-muted">{k}</div>
            <div className="font-mono text-[13px] text-fg">{main}</div>
            <div className="truncate text-2xs text-fg-2" title={sub}>{sub}</div>
          </div>
        </React.Fragment>
      ))}
    </div>
  );
}

const lossCls = (l: string) => (l === '0%' ? '' : l === '100%' ? T.danger : T.warn);

function TraceSide({ side, view }: { side: J; view: 'gui' | 'cli' }) {
  if (side.status === 'PENDING') return <p className="px-4 py-3 text-xs text-muted">{side.source || 'Remote probe'} is measuring the return path to {side.destination || 'LOCAL'}...</p>;
  if (side.status !== 'COMPLETE') return <p className="px-4 py-3 text-xs text-muted"><Pill tone="warn">{side.status}</Pill> {side.reason || ''}</p>;
  if (view === 'cli') {
    const segs: Seg[] = [{ t: `# SOURCE: ${side.source || 'Remote probe'}\nHOP IP                LOSS  SNT    AVG   BEST   WRST  STDEV  HOSTNAME\n` }];
    for (const h of side.hops) {
      segs.push({ t: `${String(h.hop).padEnd(3)} ${String(h.ip).padEnd(16)} ` });
      segs.push({ t: String(h.loss).padStart(5), c: lossCls(h.loss) });
      segs.push({ t: ` ${String(h.snt).padStart(4)} ${String(h.avg || '-').padStart(6)} ${String(h.best || '-').padStart(6)} ${String(h.wrst || '-').padStart(6)} ${String(h.stdev ?? '-').padStart(6)}  ${h.hostname || ''}\n` });
    }
    return <TermBlock className="mx-3 my-3 min-h-0"><Segs list={segs} /></TermBlock>;
  }
  return (
    <Table head={['Hop', 'IP / hostname', 'Loss', 'Avg']} right={[2, 3]}>
      {side.hops.map((h: J, i: number) => (
        <tr key={i} className="hover:bg-panel-2/60">
          <td className="tabular-nums">{h.hop}</td>
          <td><strong className="font-mono text-xs">{h.ip}</strong><Sub className="break-all">{h.hostname || '-'}</Sub></td>
          <td className={cn('text-right tabular-nums', lossCls(h.loss))}>{h.loss}</td>
          <td className="whitespace-nowrap text-right tabular-nums">{fmtMs(h.avg)}</td>
        </tr>
      ))}
    </Table>
  );
}

export function DualTrace() {
  const { dual: s, dualRunning, dualError, dualView, resolvedIp } = store.use();
  let symText = dualRunning ? 'MEASURING' : 'IDLE';
  let symTone: Tone = 'neutral';
  let badge: [string, Tone] | null = null; // one state label is enough until there is a result
  let summary: React.ReactNode;
  if (!s) {
    summary = dualRunning ? 'Running outbound trace (up to 20s)...'
      : dualError || (!resolvedIp ? 'No target'
        : 'Uses one probe measurement per run');
  } else {
    const c = s.comparison;
    if (c && c.proxy) {
      // Another network's route back to LOCAL: compare side by side, no symmetry verdict
      symText = 'PROXY: NOT ASSESSED';
      badge = ['PROXY', 'warn'];
      summary = <><strong>Symmetry not assessed</strong>: return path measured from a proxy probe, not from {s.targetAsn}. Outbound: {c.outbound.hops} hops ({fmtMs(c.outbound.rttMs)}) → Proxy return: <span className="text-brand">{c.inbound.hops} hops ({fmtMs(c.inbound.rttMs)})</span></>;
    } else if (c) {
      symText = c.symmetric ? 'SYMMETRIC' : 'ASYMMETRIC';
      symTone = c.symmetric ? 'good' : 'warn';
      badge = [symText, c.symmetric ? 'good' : 'warn'];
      const why = c.symmetric ? 'Symmetric route' : `Asymmetric route detected (${c.hopDiff ? `${c.hopDiff} hop difference` : 'different AS path'})`;
      // Anycast networks may only have probes abroad; that return path says little about the local route
      const pc = s.inbound.probeCountry;
      const abroad = pc && pc !== 'ID';
      if (abroad) badge = [symText, 'warn'];
      summary = <><strong>{why}</strong>: Outbound: {c.outbound.hops} hops ({fmtMs(c.outbound.rttMs)}) → Return: <span className="text-brand">{c.inbound.hops} hops ({fmtMs(c.inbound.rttMs)})</span>
        {abroad && <span className={TEXT.warn}> · Probe is outside Indonesia ({s.inbound.probeLocation || pc}): indicative only</span>}</>;
    } else {
      const st = s.inbound.status;
      symText = st === 'PENDING' ? 'AWAITING INBOUND' : 'NOT COMPARABLE';
      badge = [st, 'warn'];
      summary = st === 'PENDING' ? `Outbound done (${s.outbound.hops.length} hops). Waiting for ${s.inbound.source || 'remote probe'}...` : `Inbound ${st}: ${s.inbound.reason || ''}`;
    }
  }
  const inBadge = !s ? '' : s.inbound.proxy ? `PROXY · ${s.inbound.probeAsn || 'Indonesia'}` : s.targetAsn !== 'UNKNOWN' ? `${s.targetAsn} (${s.targetAsName})` : 'ASN UNKNOWN';
  const view = (v: 'gui' | 'cli', label: string, Icon: typeof List) => (
    <button type="button" onClick={() => store.set({ dualView: v })} aria-pressed={dualView === v}
      className={cn('inline-flex h-7 items-center gap-1.5 px-2.5 text-xs [&_svg]:size-3.5', dualView === v ? 'bg-elevated text-fg' : 'text-fg-2 hover:text-fg')}><Icon />{label}</button>
  );
  return (
    <>
      <Card className="pb-4">
        <div className="flex items-center gap-3 px-4 pt-3.5">
          <h3 className="flex flex-1 items-center gap-2 text-[13px] font-semibold"><Network className="size-4 text-muted" />BGP peering &amp; transit path</h3>
          {badge && <Pill tone={badge[1]}>{badge[0]}</Pill>}
        </div>
        <div className="px-4 pt-3">{s ? <PathStrip p={s.path} /> : <span className="text-xs text-muted">{dualRunning ? 'Tracing outbound path from local gateway...' : 'No trace yet.'}</span>}</div>
        <div className="flex flex-wrap items-center gap-2 px-4 pt-4">
          <Pill tone="info"><GitFork className="mr-1 size-3" />DUAL-VIEW TRACE</Pill>
          <span className="text-xs text-fg-2">{summary}</span>
        </div>
        <div className="flex flex-wrap items-center gap-2 px-4 pt-3">
          <Pill tone={symTone} className="text-xs">{symText}</Pill>
          <div className="ml-auto flex overflow-hidden rounded border border-border">{view('gui', 'Table', List)}{view('cli', 'Text', TermIcon)}</div>
          <Button variant="default" onClick={() => runDualTrace(resolvedIp)} disabled={dualRunning || !can('PROBE')}><Play />Run Trace</Button>
        </div>
      </Card>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card className="pb-1">
          <div className="flex items-center gap-2 px-4 pt-3.5"><span className="size-2 rounded-full bg-primary" /><h3 className="flex-1 text-[13px] font-semibold">Outbound (LOCAL → target)</h3><span className="font-mono text-2xs text-fg-2">{s ? s.target : resolvedIp}</span></div>
          {s ? <TraceSide side={s.outbound} view={dualView} /> : <p className="px-4 py-3 text-xs text-muted">{dualRunning ? 'Waiting for tracert...' : 'Not run'}</p>}
        </Card>
        <Card className="pb-1">
          <div className="flex items-center gap-2 px-4 pt-3.5"><span className="size-2 rounded-full bg-brand" /><h3 className="flex-1 text-[13px] font-semibold">Inbound (target → LOCAL)</h3><span className="font-mono text-2xs text-fg-2">{inBadge}</span></div>
          {s?.inbound.proxy && <p className="mx-4 mt-3 rounded border border-medium/40 bg-medium/10 px-3 py-2 text-xs text-medium">Proxy probe: {s.inbound.probeAsn || 'another network'}, not {s.targetAsn}</p>}
          {s ? <TraceSide side={s.inbound} view={dualView} /> : <p className="px-4 py-3 text-xs text-muted">{dualRunning ? 'Waiting for outbound trace...' : '-'}</p>}
        </Card>
      </div>
    </>
  );
}

// ---------- Vantage select (filled from the server's list of real probes) ----------
type Vantage = { id: string; label: string; group: string };
function VantageSelect({ value, onChange, tcp, label }: { value: string; onChange: (v: string) => void; tcp?: boolean; label: string }) {
  const q = useQuery({ queryKey: ['vantages'], queryFn: () => getJson<Vantage[]>('/api/mtr/vantages'), staleTime: Infinity });
  const list = q.data || [];
  const groups = [...new Set(list.map(v => v.group))];
  return (
    <select value={value} onChange={e => onChange(e.target.value)} aria-label={label}
      className="h-8 max-w-[340px] rounded border border-border bg-surface px-2 text-[13px] text-fg-2 focus:border-primary focus:outline-none">
      {!list.length && <option value="local" className="bg-surface text-fg">This host</option>}
      {groups.map(g => (
        <optgroup key={g} label={g} className="bg-surface text-muted">
          {list.filter(v => v.group === g).map(v => <option key={v.id} value={v.id} className="bg-surface text-fg">{v.id === 'local' && tcp ? 'This host (TCP connect)' : v.label}</option>)}
        </optgroup>
      ))}
    </select>
  );
}

const Label = ({ children }: { children: React.ReactNode }) => <span className="text-2xs font-semibold uppercase tracking-wider text-muted">{children}</span>;

export function Mtr() {
  const { mtr, vantage, resolvedIp } = store.use();
  // Only Run MTR starts a run: a remote vantage spends Globalping quota
  const pick = (v: string) => store.set({ vantage: v });
  return (
    <Card className="pb-1">
      <div className="flex flex-wrap items-center gap-3 px-4 pt-3.5">
        <h3 className="flex flex-1 items-center gap-2 text-[13px] font-semibold"><TermIcon className="size-4 text-muted" />MTR multi-hop probe</h3>
        <Button variant="default" onClick={() => runMtr(resolvedIp)} disabled={!can('PROBE')}><Play />Run MTR</Button>
      </div>
      <div className="flex flex-wrap items-center gap-2 px-4 pt-3">
        <Label>Vantage point</Label>
        <VantageSelect value={vantage} onChange={pick} label="MTR vantage point" />
      </div>
      <TermView term={mtr} />
    </Card>
  );
}

export function Tcp() {
  const { tcp, tcpVantage, port, resolvedIp } = store.use();
  const [p, setP] = React.useState(String(port));
  React.useEffect(() => setP(String(port)), [port]);
  return (
    <Card className="pb-1">
      <div className="flex flex-wrap items-center gap-2 px-4 pt-3.5">
        <h3 className="flex flex-1 items-center gap-2 text-[13px] font-semibold"><TermIcon className="size-4 text-muted" />TCP port check &amp; traceroute</h3>
        <Label>From</Label>
        <VantageSelect value={tcpVantage} onChange={v => store.set({ tcpVantage: v })} tcp label="TCP vantage point" />
        <Label>Port</Label>
        <input type="number" min={1} max={65535} value={p} onChange={e => setP(e.target.value)} onBlur={() => store.set({ port: Number(p) || 80 })} aria-label="TCP port"
          className="h-8 w-20 rounded border border-border bg-surface px-2 text-[13px] text-fg focus:border-primary focus:outline-none" />
        <Button variant="default" onClick={() => runTcpTrace(resolvedIp, Number(p) || 80)} disabled={!can('PROBE')}><Play />Trace TCP</Button>
      </div>
      <TermView term={tcp} />
    </Card>
  );
}
