// Terminal hop table shared by MTR and TCP output (same rules as the old js/app.js formatHops):
// - a hop that does not answer ICMP while later hops do is "n/r" (no reply), not packet loss (neutral);
// - loss on a middle hop that does not carry on to later hops is ICMP rate-limiting ("*", neutral, noted);
// - trailing hops that never answered collapse into one line; SNT 0 shows "-", 0 ms is a value.
// Output is a list of text segments; React escapes them, so no HTML is built here.
import type { J } from '@/lib/api';

export type Seg = { t: string; c?: string };
export const T = { comment: 'text-muted', danger: 'text-critical-text', warn: 'text-medium', open: 'text-healthy', closed: 'text-critical-text' } as const;

export function formatHops(hops: J[]): Seg[] {
  const out: Seg[] = [];
  const add = (t: string, c?: string) => out.push({ t, c });
  add('HOP IP               LOSS SNT     LAST    AVG  BEST  WRST STDEV  ASN       RPKI       HOSTNAME\n');
  add(`${'-'.repeat(123)}\n`);
  const num = (v: unknown, w: number) => (v === null || v === undefined || v === '' ? '-' : String(v)).padStart(w, ' ');
  const pct = (l: unknown) => (l === null || l === undefined ? null : parseInt(String(l), 10));
  let lastAnswer = -1;
  hops.forEach((h, i) => { if (h.ip !== '???') lastAnswer = i; });
  let rateLimited = false;

  hops.forEach((h, i) => {
    if (i > lastAnswer && lastAnswer >= 0) return; // trailing silence, summarised below
    const silent = h.ip === '???';
    const loss = pct(h.loss);
    const laterClean = hops.slice(i + 1).some(x => x.ip !== '???' && pct(x.loss) === 0);
    let lossClass: string | undefined;
    let lossText = h.loss ?? '-';
    if (silent) { lossClass = T.comment; lossText = 'n/r'; }
    else if (loss !== null && loss > 0 && laterClean) { lossClass = T.comment; lossText = `${h.loss}*`; rateLimited = true; }
    else if (loss !== null && loss >= 100) lossClass = T.danger;
    else if (loss !== null && loss > 0) lossClass = T.warn;
    const hasRtt = !silent && h.avg !== undefined;
    const label = h.ixp ? 'IXP' : (h.asn || '');
    const host = h.ixp ? `[${h.ixp}] ${h.hostname || ''}` : (h.hostname || '');
    add(`${String(h.hop).padEnd(2, ' ')}  ${String(silent ? '(no reply)' : h.ip).padEnd(16, ' ')} `);
    add(String(lossText).padStart(4, ' '), lossClass);
    add(` ${String(h.snt || '-').padStart(3, ' ')} ${String(silent ? '-' : (h.last ?? '-')).padStart(8, ' ')} ${hasRtt ? num(h.avg, 6) : '     -'} ${hasRtt ? num(h.best, 5) : '    -'} ${hasRtt ? num(h.wrst, 5) : '    -'} ${hasRtt ? num(h.stdev, 5) : '    -'}  ${String(label).padEnd(9, ' ')} `);
    const rpki = h.rpki === 'NOT_FOUND' ? 'no ROA' : h.rpki === 'VALID' || h.rpki === 'INVALID' ? h.rpki.toLowerCase() : '-';
    add(rpki.padEnd(10, ' '), h.rpki === 'INVALID' ? T.danger : undefined);
    add(` ${host}\n`);
  });

  const trailing = lastAnswer >= 0 ? hops.length - 1 - lastAnswer : hops.length;
  if (trailing > 0) {
    const from = hops[hops.length - trailing].hop;
    add(`${`${from}${trailing > 1 ? `-${hops[hops.length - 1].hop}` : ''}`.padEnd(4, ' ')}(no reply from ${trailing} hop${trailing > 1 ? 's' : ''}: filtered, or the target drops probes)\n`, T.comment);
  }
  add(`# n/r = hop did not answer ICMP while later hops did (normal for many routers)${rateLimited ? '\n# * = loss that does not carry on to later hops: ICMP rate-limiting on that router, not real packet loss' : ''}\n`, T.comment);
  return out;
}
