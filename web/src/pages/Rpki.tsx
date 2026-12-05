import { shortDate } from '@/lib/format';
import { store, runAudit } from '@/lib/netops';
import { SourceLine } from '@/components/result';
import { routingText, routingVerdict } from '@/lib/verdict';
import { Card, CardTitle, Pill, Sub, Table, Tag, TEXT, type Tone } from '@/components/ui';

const engineTone = (s: string): Tone => (s === 'VALID' ? 'good' : String(s).startsWith('INVALID') ? 'bad' : 'warn');

function Engine({ name, sub, status }: { name: string; sub: string; status?: string }) {
  return (
    <div className="flex items-center justify-between gap-3 rounded border border-border/70 bg-surface px-4 py-3">
      <div className="min-w-0"><div className="text-[13px] font-semibold text-fg">{name}</div><Sub className="break-words">{sub}</Sub></div>
      {status ? <Pill tone={engineTone(status)} className="text-xs">{status}</Pill> : <span className="text-muted">-</span>}
    </div>
  );
}

function RoutingContext() {
  const { ctx, prefix, lastAudit } = store.use();
  const d = ctx.data;
  const badge = ctx.state === 'ok' ? <Pill tone={routingVerdict(d).tone}>{routingVerdict(d).text}</Pill>
    : ctx.state === 'loading' ? <Pill tone="neutral">LOADING</Pill> : ctx.state === 'error' ? <Pill tone="warn">ERROR</Pill> : <Pill>-</Pill>;
  const desc = ctx.state === 'ok'
    ? routingText(d)
    : ctx.state === 'loading' ? `Loading upstreams and origin history for ${prefix}...`
      : ctx.state === 'error' ? `Routing context unavailable: ${ctx.error}`
        : ctx.state === 'none' || lastAudit ? 'No routed prefix for this target' : undefined;
  return (
    <Card className="pb-1">
      <CardTitle title="Routing context" sub={desc} right={badge} />
      {ctx.state === 'ok' && (
        <div className="grid gap-x-4 xl:grid-cols-2">
          <div>
            <p className="px-4 pt-3 text-2xs font-semibold uppercase tracking-wider text-muted">Neighbours of the origin ASN</p>
            <Table head={['ASN', 'Name', 'Power']} right={[2]} empty={!d.upstreams.length && (d.upstreamsError ? `Unavailable: ${d.upstreamsError}` : 'No upstream data')}>
              {d.upstreams.map((u: { asn: string; name: string; power: number }) => (
                <tr key={u.asn} className="hover:bg-panel-2/60"><td><Tag>{u.asn}</Tag></td><td>{u.name}</td><td className="text-right tabular-nums">{u.power}</td></tr>
              ))}
            </Table>
          </div>
          <div>
            <p className="px-4 pt-3 text-2xs font-semibold uppercase tracking-wider text-muted">Origin history of this prefix</p>
            <Table head={['Origin', 'First seen', 'Last seen', 'State']} empty={!d.originHistory.length && (d.historyError ? `Unavailable: ${d.historyError}` : 'No origin history')}>
              {[...d.originHistory].reverse().map((o: { origin: string; name?: string; firstSeen: string; lastSeen: string; active: boolean; recent: boolean }, i: number) => (
                <tr key={o.origin + i} className={o.recent && o.origin !== d.origin ? 'bg-critical/10' : 'hover:bg-panel-2/60'}>
                  <td><Tag>{o.origin}</Tag><Sub>{o.name || ''}</Sub></td>
                  <td className="whitespace-nowrap text-xs">{shortDate(o.firstSeen)}</td><td className="whitespace-nowrap text-xs">{shortDate(o.lastSeen)}</td>
                  <td>{o.active ? <Pill tone="good">ACTIVE</Pill> : o.recent ? <Pill tone="bad">RECENT</Pill> : <Pill tone="neutral">HISTORIC</Pill>}</td>
                </tr>
              ))}
            </Table>
          </div>
        </div>
      )}
    </Card>
  );
}

export function Rpki() {
  const { kpi, lastAudit } = store.use();
  const r = kpi.rpki;
  const src = lastAudit?.sources;
  const retry = () => runAudit(lastAudit.target, 'bgp,rpki');
  const tas = r ? [...new Set(r.relatedPrefixes.map((p: { ta: string }) => p.ta.toUpperCase()))] : [];
  return (
    <>
      <Card className="pb-1">
        <CardTitle title="RPKI ROA validation" />
        {src && [src.bgp, src.rpkiRipe, src.rpkiCloudflare].map((s: { status: 'ok' | 'empty' | 'error'; source: string; error: string | null }) => <SourceLine key={s.source} state={s.status} source={s.source} at={lastAudit.auditedAt} message={s.error} onRetry={retry} />)}
        <div className="px-4 pt-3 text-[13px] text-fg-2">Results for <strong className="font-mono text-fg">{r ? (r.prefix ? `${r.prefix} - ${r.asn}` : 'not announced in BGP') : '-'}</strong></div>
        <p className={`px-4 pt-1 text-xs ${r?.disagree ? TEXT.warn : 'text-muted'}`}>{r ? (r.disagree
          ? `RIPE says ${r.ripe.status}, Cloudflare says ${r.cloudflare.status}: validators disagree (often a ROA change still propagating).`
          : r.ripe.message) : '-'}</p>
        <div className="grid gap-3 px-4 pt-3 md:grid-cols-2">
          <Engine name="RIPE NCC Validator" sub="RIPE Stat rpki-validation" status={r?.ripe.status} />
          <Engine name="Cloudflare" sub={r?.cloudflare.message || 'rpki-client VRP export'} status={r?.cloudflare.status} />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 px-4 pt-4 text-2xs font-semibold uppercase tracking-wider text-muted">
          <span>Covering ROAs</span>{tas.length > 0 && <Tag>TRUST ANCHOR {tas.join(', ')}</Tag>}
        </div>
        <Table head={['ROA prefix', 'Max length', 'Authorised ASN', 'Match']}
          empty={r ? !r.relatedPrefixes.length && (r.cloudflare.status === 'NOT_FOUND' ? 'No ROA covers this prefix' : r.cloudflare.message) : 'Not run'}>
          {r?.relatedPrefixes.map((p: { prefix: string; maxLength: number; asn: string; status: string }, i: number) => (
            <tr key={p.prefix + p.asn + i} className="hover:bg-panel-2/60">
              <td className="font-mono font-semibold">{p.prefix}</td><td>/{p.maxLength}</td><td><Tag>{p.asn}</Tag></td>
              <td><Pill tone={p.status === 'MATCH' ? 'good' : r.status === 'VALID' ? 'neutral' : 'bad'}>{p.status}</Pill></td>
            </tr>
          ))}
        </Table>
      </Card>
      <RoutingContext />
    </>
  );
}
