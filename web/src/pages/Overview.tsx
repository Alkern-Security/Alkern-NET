import * as React from 'react';
import { RefreshCw, Eye, FileJson, Printer, Network, GitFork, ShieldCheck, ListChecks, Landmark, RotateCw } from 'lucide-react';
import { cn } from '@/lib/utils';
import { fmtWibTime } from '@/lib/format';
import {
  store, runAudit, auditFromInput, requireTarget, watchCurrentTarget, exportJson, exportReport, isPrivateIpv4, publicCheckNote,
} from '@/lib/netops';
import { dnsblVerdict, routingText, routingVerdict } from '@/lib/verdict';
import { Registration } from '@/pages/Registration';
import { Button, Card, Pill, TEXT, type Tone } from '@/components/ui';

const PRESETS: [string, string][] = [
  ['1.1.1.1', '1.1.1.1 (Cloudflare)'], ['8.8.8.8', '8.8.8.8 (Google)'], ['detik.com', 'detik.com'], ['kominfo.go.id', 'kominfo.go.id'],
];

// "fresh" for data fetched in this audit, otherwise how long ago the cached result was fetched
function ageLabel(sec?: number) {
  if (sec === undefined || sec === null) return '';
  if (sec < 5) return 'fresh';
  return sec < 60 ? `cached ${sec}s ago` : `cached ${Math.round(sec / 60)} min ago`;
}

function Kpi({ href, label, icon: Icon, checking, value, sub, age, fresh }: {
  href: string; label: string; icon: React.ComponentType<{ className?: string }>; checking?: boolean; value: React.ReactNode; sub: string; age: string; fresh?: string;
}) {
  const recheck = () => { const a = store.get().lastAudit; if (a) runAudit(a.target, fresh); else requireTarget(''); };
  return (
    <Card className="relative transition-colors hover:border-border-strong">
      <a href={href} className="block px-4 pb-8 pt-3.5">
        <div className="flex items-center justify-between text-2xs font-semibold uppercase tracking-wider text-muted">{label}<Icon className="size-4" /></div>
        <div className="mt-2 min-h-7 break-all text-[20px] font-semibold leading-7 text-fg">{checking ? <span className="loading animate-pulse text-sm font-normal text-muted">checking...</span> : value}</div>
        <div className="mt-1 min-h-4 break-words text-xs text-fg-2">{checking ? '' : sub}</div>
      </a>
      <div className="absolute inset-x-4 bottom-2.5 flex items-center justify-between gap-2 text-2xs text-muted">
        <span className="truncate">{age}</span>
        {fresh && <button type="button" onClick={recheck} title="Re-check without cache" aria-label={`Re-check ${label} without cache`}
          className="rounded p-0.5 text-muted hover:bg-elevated hover:text-fg"><RotateCw className="size-3.5" /></button>}
      </div>
    </Card>
  );
}

function Kpis() {
  const { kpi, checking } = store.use();
  const priv = isPrivateIpv4(kpi.ip);
  const rp = kpi.rpki;
  const bl = kpi.bl;
  const tp = kpi.tp;
  const rpTone: Tone = rp?.status === 'VALID' ? 'good' : rp?.status === 'INVALID' ? 'bad' : 'warn';
  const blNames = bl ? [...bl.providers.filter((p: { status: string }) => p.status === 'LISTED').map((p: { name: string }) => p.name),
    ...bl.providers.filter((p: { status: string }) => p.status === 'POLICY').map((p: { name: string }) => `${p.name} (policy)`)] : [];
  const tpTone: Tone = priv || tp?.clean === null ? 'warn' : tp?.clean ? 'good' : 'bad';
  return (
    <div className="grid grid-cols-[repeat(auto-fit,minmax(190px,1fr))] gap-3">
      <Kpi href="#/overview" label="IP & Host" icon={Network} checking={checking.ip} value={kpi.ip || '-'} sub={kpi.rdns ? `rDNS: ${kpi.rdns}` : '-'} age={kpi.rdns ? 'live lookup' : ''} />
      <Kpi href="#/rpki" label="BGP Origin" icon={GitFork} checking={checking.bgp} fresh="bgp,rpki" value={kpi.bgp?.asn || '-'} sub={kpi.bgp ? kpi.bgp.asName || kpi.bgp.name || '' : '-'}
        age={kpi.bgp ? `RIPE Stat · ${ageLabel(kpi.bgpAge)}` : ''} />
      <Kpi href="#/rpki" label="RPKI Validation" icon={ShieldCheck} checking={checking.rpki} fresh="rpki" value={rp ? <Pill tone={rpTone} className="text-xs">{rp.status}</Pill> : '-'}
        sub={rp ? (rp.prefix ? `Prefix: ${rp.prefix}${rp.maxLength ? ` (ROA max /${rp.maxLength})` : ''}` : 'Not announced in BGP') : '-'} age={rp ? `RIPE + Cloudflare · ${ageLabel(kpi.rpkiAge)}` : ''} />
      <Kpi href="#/dnsbl" label="IP Blacklist" icon={ListChecks} checking={checking.dnsbl} fresh="dnsbl"
        value={bl ? <Pill tone={priv ? 'warn' : dnsblVerdict(bl).tone} className="text-xs">{priv ? 'N/A' : dnsblVerdict(bl).text}</Pill> : '-'}
        sub={bl ? (priv ? publicCheckNote : blNames.length ? blNames.join(', ') : bl.summary) : '-'} age={bl ? (priv ? 'RFC1918 private address' : `${bl.providers.length} lists · ${ageLabel(kpi.blAge)}`) : ''} />
      <Kpi href="#/trustpositif" label="TrustPositif" icon={Landmark} checking={checking.tp} value={tp ? <Pill tone={tpTone} className="text-xs">{priv ? 'N/A' : tp.badge}</Pill> : '-'}
        sub={tp ? (priv ? publicCheckNote : tp.matched ? `Matched: ${tp.matched}` : `Compliance: ${tp.badge}`) : '-'} age={tp ? (priv ? 'RFC1918 private address' : 'local copy of the Komdigi list') : ''} />
    </div>
  );
}

// Path, routing and edge summary for the audited IP. Every card says when and from where it was measured.
function Extras() {
  const s = store.use();
  const a = s.lastAudit;
  if (!a) return null;
  const at = (iso?: string) => (iso ? fmtWibTime(iso) : '');
  const cards: [string, string, string, Tone | '', string][] = [];
  const ctx = s.ctx.data;

  // Routing context (loads in the background after each audit)
  if (a.bgp.error) cards.push(['#/rpki', 'Routing', 'ERROR', 'warn', a.bgp.error]);
  else if (!a.bgp.prefix) cards.push(['#/rpki', 'Routing', 'NOT ANNOUNCED', 'warn', 'No BGP route for this IP']);
  else if (s.ctx.state !== 'ok') cards.push(['#/rpki', 'Routing', s.ctx.state === 'error' ? 'ERROR' : 'LOADING', s.ctx.state === 'error' ? 'warn' : '', s.ctx.state === 'error' ? s.ctx.error || '' : 'Origin history and ASN neighbours...']);
  else cards.push(['#/rpki', 'Routing', routingVerdict(ctx).text, routingVerdict(ctx).tone,
    ctx.verdict === 'unknown' ? routingText(ctx) : `${ctx.upstreams.length ? `ASN neighbours: ${ctx.upstreams.slice(0, 3).map((u: { asn: string }) => u.asn).join(', ')}` : ctx.upstreamsError ? 'Neighbours unavailable' : 'No neighbour data'} · RIPE Stat · ${at(a.auditedAt)}`]);

  // Cloudflare edge serving this host (host-level, not per target)
  const pop = (s.cfPop?.results || []).find((r: { error?: string }) => !r.error);
  if (!s.cfPop) cards.push(['#/cloudflare', 'Cloudflare edge', 'LOADING', '', 'DNS CHAOS id.server']);
  else if (pop) cards.push(['#/cloudflare', 'Cloudflare edge', pop.pop.toUpperCase(), 'good', `${pop.city || 'Unknown city'} · ${pop.rttMs} ms from this host · ${at(s.cfPop.checkedAt)}`]);
  else cards.push(['#/cloudflare', 'Cloudflare edge', 'NO ANSWER', 'warn', `Cloudflare did not answer · ${at(s.cfPop.checkedAt)}`]);

  // Latest MTR for this IP
  const m = s.measurements;
  const mtrRun = m.mtr[m.mtr.length - 1];
  const mtr = mtrRun?.data;
  const lastHop = mtr && [...mtr.hops].reverse().find((h: { ip: string }) => h.ip !== '???');
  const reached = Boolean(lastHop && lastHop.ip === mtr.target);
  if (!mtr) cards.push(s.mtr.kind === 'running' ? ['#/mtr', 'Path (MTR)', 'RUNNING', '', s.mtr.text] : ['#/mtr', 'Path (MTR)', 'NOT RUN', '', 'Run an MTR on the MTR Probe page']);
  else cards.push(['#/mtr', 'Path (MTR)', reached ? `REACHED · ${lastHop.avg} ms` : 'NOT REACHED', reached ? 'good' : 'bad',
    `${mtr.hops.length} hops · from ${mtr.vantage === 'local' ? 'this host' : String(mtr.probeLabel).split(':')[0]} · ${at(mtrRun.at)}`]);

  // Latest of the automatic multi-port check and a manual TCP check
  const tcpRun = m.tcp[m.tcp.length - 1];
  const portsRun = m.ports[m.ports.length - 1];
  if (tcpRun && (!portsRun || tcpRun.at > portsRun.at)) {
    const t = tcpRun.data;
    cards.push(['#/tcp', `TCP port ${t.port}`, t.status, ['OPEN', 'REACHED'].includes(t.status) ? 'good' : 'bad',
      `${t.connectMs !== null ? `${t.connectMs} ms` : 'no answer'} · from ${t.vantage === 'local' ? 'this host' : String(t.probeLabel).split(':')[0]} · ${at(tcpRun.at)}`]);
  } else if (portsRun) {
    const ps: { port: number; status: string }[] = portsRun.data.ports;
    cards.push(['#/tcp', 'TCP ports', ps.map(p => `${p.port} ${p.status === 'OPEN' ? 'OPEN' : p.status === 'CLOSED' ? 'CLOSED' : 'FILT'}`).join(' · '),
      ps.some(p => p.status === 'OPEN') ? 'good' : 'bad', `from this host · ${at(portsRun.at)}`]);
  } else {
    const ap = s.settings.autoPorts;
    cards.push(['#/tcp', 'TCP ports', ap.length ? 'CHECKING' : 'NOT RUN', '', ap.length ? `${ap.join(', ')} from this host` : 'Run a check on the TCP Port Check page']);
  }

  // Dual-view (manual: spends probe quota)
  const own = s.dual && s.dual.target === a.resolvedIp;
  const c = own ? s.dual.comparison : null;
  if (!own) cards.push(['#/dualtrace', 'Dual-view', 'NOT RUN', '', 'Outbound vs return path']);
  else if (!c) cards.push(['#/dualtrace', 'Dual-view', s.dual.inbound.status, '', 'Waiting for the return path']);
  else if (c.proxy) cards.push(['#/dualtrace', 'Dual-view', 'PROXY', 'policy', 'Return path from another network']);
  else cards.push(['#/dualtrace', 'Dual-view', c.symmetric ? 'SYMMETRIC' : 'ASYMMETRIC', c.symmetric ? 'good' : 'warn', `${c.outbound.hops} hops out · ${c.inbound.hops} hops back`]);

  return (
    <div className="grid grid-cols-[repeat(auto-fit,minmax(220px,1fr))] gap-3">
      {cards.map(([href, label, value, tone, sub]) => (
        <a key={label} href={href} className="rounded-lg border border-border/70 bg-panel px-4 py-3 transition-colors hover:border-border-strong">
          <div className="text-2xs font-semibold uppercase tracking-wider text-muted">{label}</div>
          <div className={cn('mt-1 break-words font-mono text-[15px] font-semibold', tone ? TEXT[tone] : 'text-fg')}>{value}</div>
          <div className="mt-1 text-2xs text-fg-2">{sub}</div>
        </a>
      ))}
    </div>
  );
}

export function Overview() {
  const { busy, input, status } = store.use();
  const presets: [string, string][] = status?.demo?.presets || PRESETS;
  const recheck = () => { const a = store.get().lastAudit; if (a) runAudit(a.target, 'all'); else requireTarget(''); };
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <Button onClick={recheck} title="Run every engine again, ignoring cached results"><RefreshCw />Re-check (no cache)</Button>
        <Button onClick={watchCurrentTarget} title="Re-audit this target on a schedule and notify on changes"><Eye />Watch target</Button>
        <Button onClick={exportJson} disabled={busy.json}><FileJson />{busy.json ? 'Preparing...' : 'Export JSON'}</Button>
        <Button variant="default" onClick={exportReport} disabled={busy.report} title="Opens the print dialog: choose Save as PDF"><Printer />{busy.report ? 'Preparing report...' : 'Print / Save as PDF'}</Button>
      </div>
      <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
        <span className="mr-1">Presets</span>
        {presets.map(([t, l]) => (
          <button key={t} type="button" onClick={() => auditFromInput(t)}
            className={cn('rounded-full border border-border bg-surface px-2.5 py-0.5 text-xs text-fg-2 hover:border-primary hover:text-fg', input === t && 'border-primary/60 text-fg')}>{l}</button>
        ))}
      </div>
      <Kpis />
      <Extras />
      <Registration />
    </>
  );
}
