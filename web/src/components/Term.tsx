// Terminal output for MTR and TCP runs: segments from lib/hops.ts in a monospace block, plus a running-seconds timer.
import * as React from 'react';
import type { Seg } from '@/lib/hops';
import { formatHops, T } from '@/lib/hops';
import type { Term } from '@/lib/netops';
import { fmtWibTime } from '@/lib/format';
import { TermBlock } from '@/components/ui';

export const Segs = ({ list }: { list: Seg[] }) => <>{list.map((s, i) => (s.c ? <span key={i} className={s.c}>{s.t}</span> : <React.Fragment key={i}>{s.t}</React.Fragment>))}</>;

function Elapsed({ started, text }: { started: number; text: string }) {
  const [, tick] = React.useState(0);
  React.useEffect(() => { const t = setInterval(() => tick(n => n + 1), 1000); return () => clearInterval(t); }, []);
  return <span className={`loading ${T.comment}`}># {text}... {Math.round((Date.now() - started) / 1000)}s</span>;
}

const portCls = (s: string) => (s === 'OPEN' ? T.open : T.closed);
const tcpCls = (s: string) => ({ OPEN: T.open, REACHED: T.open, CLOSED: T.closed, FILTERED: T.closed, 'NOT REACHED': T.closed, UNREACHABLE: T.closed } as Record<string, string>)[s];

export function TermView({ term }: { term: Term }) {
  if (term.kind === 'idle') return <TermBlock><span className={T.comment}>{term.text}</span></TermBlock>;
  if (term.kind === 'running') return <TermBlock><Elapsed started={term.started} text={term.text} /></TermBlock>;
  if (term.kind === 'error') return <TermBlock><span className={T.danger}>{term.text}</span></TermBlock>;
  const d = term.data;
  const segs: Seg[] = [];
  const add = (t: string, c?: string) => segs.push({ t, c });
  if (term.kind === 'mtr') {
    add(`# PROBE SOURCE: ${d.probeLabel}\n# TARGET: ${d.target}\n`);
    add(d.mode === 'LIVE_MEASUREMENT' ? '# TELEMETRY: LIVE TRACEROUTE FROM THIS HOST\n' : '# TELEMETRY: LIVE MTR FROM GLOBALPING PROBE\n');
    segs.push(...formatHops(d.hops));
  } else if (term.kind === 'tcp') {
    add(`# SOURCE: ${d.probeLabel}\n# PORT ${d.target}:${d.port}  `);
    add(`[${d.status}]`, tcpCls(d.status));
    add(d.connectMs !== null ? `  ${d.connectMs} ms\n` : '  (no timing: no answer)\n');
    if (d.detail) add(`# ${d.detail}\n`);
    add(`# ROUTE: ${d.routeKind}\n`);
    if (d.hops.length) segs.push(...formatHops(d.hops)); else add(`# ${d.routeError || 'no route data'}\n`);
  } else {
    add(`# AUTOMATIC CHECK FROM THIS HOST · ${fmtWibTime(d.checkedAt)}\n`);
    for (const p of d.ports as { port: number; status: string; connectMs: number | null; detail?: string }[]) {
      add(`# PORT ${String(p.port).padEnd(5, ' ')} `);
      add(`[${p.status}]`, portCls(p.status));
      add(` ${p.connectMs !== null ? `${p.connectMs} ms` : `(${p.detail || 'no answer'})`}\n`);
    }
    add('# Route: see the MTR Probe page. Use Trace TCP for a TCP SYN traceroute from a chosen vantage.');
  }
  return <TermBlock><Segs list={segs} /></TermBlock>;
}
