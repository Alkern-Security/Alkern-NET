// DNSBL Reputation and TrustPositif pages. A failed or missing check is ERROR / NOT SYNCED / N/A, never clean (CONTRIBUTING rule 1).
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { RefreshCw, ShieldCheck } from 'lucide-react';
import { getJson, postJson, type J } from '@/lib/api';
import { wibDay } from '@/lib/format';
import { toast } from '@/lib/toast';
import { SourceLine } from '@/components/result';
import { store, runAudit, isPrivateIpv4, publicCheckNote } from '@/lib/netops';
import { dnsblVerdict } from '@/lib/verdict';
import { Button, Card, CardTitle, Pill, Sub, Table, Tag, type Tone } from '@/components/ui';

// Listed first, then policy entries (PBL), then lists that could not be checked, then clean
const ORDER: Record<string, number> = { LISTED: 0, POLICY: 1, ERROR: 2, OK: 3 };
const STATUS_TONE: Record<string, Tone> = { LISTED: 'bad', POLICY: 'policy', ERROR: 'warn', OK: 'good' };

export function Dnsbl() {
  const { kpi, lastAudit } = store.use();
  const bl = kpi.bl;
  const src = lastAudit?.sources?.dnsbl;
  const priv = isPrivateIpv4(kpi.ip);
  const badge = bl ? <Pill tone={priv ? 'warn' : dnsblVerdict(bl).tone}>{priv ? publicCheckNote : bl.summary}</Pill> : <Pill>-</Pill>;
  return (
    <Card className="pb-1">
      <CardTitle title="IP blacklist & RBL reputation" sub={bl ? `${bl.providers.length} lists` : undefined} right={badge} />
      {src && !priv && <SourceLine state={src.status} source={src.source} at={lastAudit.auditedAt} message={src.error} onRetry={() => runAudit(lastAudit.target, 'dnsbl')} />}
      <Table head={['Status', 'Blacklist', 'Reason', 'Action']} empty={!bl && 'Not run'}>
        {bl && [...bl.providers].sort((x: J, y: J) => ORDER[x.status] - ORDER[y.status]).map((p: J) => (
          <tr key={p.zone || p.name} className={p.status === 'LISTED' ? 'bg-critical/10' : 'hover:bg-panel-2/60'}>
            <td><Pill tone={STATUS_TONE[p.status] || 'neutral'}>{p.status}</Pill></td>
            <td><strong>{p.name}</strong><Sub className="font-mono">{p.zone || ''}</Sub></td>
            <td className="text-xs text-muted">{p.reason}</td>
            <td className="text-xs">{p.action}</td>
          </tr>
        ))}
      </Table>
    </Card>
  );
}

// TrustPositif list status and manual sync (the download is ~224 MB, so it is never automatic the first time)
type TpStatus = { running: boolean; progress?: number; synced: boolean; listModified?: string; syncedAt: string; entries: number; error?: string };

export function TrustPositif() {
  const { kpi, lastAudit } = store.use();
  const src = lastAudit?.sources?.trustPositif;
  const qc = useQueryClient();
  const st = useQuery({ queryKey: ['tpStatus'], queryFn: () => getJson<TpStatus>('/api/trustpositif/status'), refetchInterval: q => (q.state.data?.running ? 2000 : false), staleTime: 0 });
  const s = st.data;
  let listText = 'Checking list status...';
  if (st.isError) listText = `List status unavailable: ${(st.error as Error).message}`;
  else if (s?.running) listText = `Syncing official list... ${s.progress ?? 0}%`;
  else if (s) {
    const listDate = s.listModified ? wibDay(s.listModified) : null;
    listText = s.synced
      ? `List of ${listDate || wibDay(s.syncedAt)} · ${Number(s.entries).toLocaleString('en-US')} entries · last checked ${new Date(s.syncedAt).toLocaleString('en-GB', { timeZone: 'Asia/Jakarta' })} WIB`
      : 'Not synced (download ~224 MB)';
    if (s.error) listText += ` · Last sync failed: ${s.error}`;
  }
  const sync = async () => {
    try {
      await postJson('/api/trustpositif/sync', {});
      toast('TrustPositif sync started', 'info');
      qc.invalidateQueries({ queryKey: ['tpStatus'] });
    } catch (e) { toast(`Sync failed: ${(e as Error).message}`, 'error'); }
  };

  // clean: true / false, or null when the list has not been synced yet
  const tp = kpi.tp;
  const priv = isPrivateIpv4(kpi.ip);
  const tone: Tone = priv || tp?.clean === null ? 'warn' : tp?.clean ? 'good' : 'bad';
  return (
    <Card className="pb-1">
      <div className="flex items-start gap-3 px-4 pt-3.5">
        <span className="rounded bg-primary/15 p-2 text-primary-text"><ShieldCheck className="size-5" /></span>
        <div className="min-w-0 flex-1">
          <h3 className="text-[13px] font-semibold">TrustPositif</h3>
          <p className="mt-0.5 text-2xs text-muted">Official Komdigi list, local copy</p>
        </div>
        {tp ? <Pill tone={tone} className="text-xs">{tp.badge}</Pill> : <Pill>-</Pill>}
      </div>
      <div className="mx-4 mt-3 flex flex-wrap items-center gap-3 rounded border border-border/70 bg-surface px-3 py-2">
        <span className="flex-1 text-xs text-fg-2">{listText}</span>
        <Button variant="default" onClick={sync} disabled={!!s?.running}><RefreshCw className={s?.running ? 'animate-spin' : ''} />Sync list</Button>
      </div>
      {src && !priv && <SourceLine state={src.status} source={src.source} at={lastAudit.auditedAt} message={src.error} />}
      <Table head={['Target type', 'Entity', 'Status', 'Detail']} empty={!tp && 'Not run'}>
        {tp && (
          <tr>
            <td><Tag>{tp.targetType}</Tag></td>
            <td><strong className="font-mono">{tp.entity}</strong></td>
            <td><Pill tone={tone}>{priv ? 'NOT APPLICABLE' : tp.statusText}</Pill></td>
            <td className="text-xs text-fg-2">{priv ? `${publicCheckNote}. ${tp.diagnosis}` : tp.diagnosis}</td>
          </tr>
        )}
      </Table>
    </Card>
  );
}
