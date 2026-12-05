// Registration and abuse contact of the audited address (Overview), and the small parts the lookup pages share.
import { Search } from 'lucide-react';
import { shortDate } from '@/lib/format';
import type { J } from '@/lib/api';
import { store, runLookup } from '@/lib/netops';
import { Button, Card, CardTitle } from '@/components/ui';
import { Fields, SourceLine, StatePill, type ResultState } from '@/components/result';

type Lookup = { state: ResultState; target: string; data: J; error: string };
export const useLookup = (kind: string): Lookup => store.use().lookups[kind] || { state: 'notrun', target: '', data: null, error: '' };

/** State line of one source, with Retry on error. */
export const Src = ({ s, retry }: { s: J; retry?: () => void }) => (s ? <SourceLine state={s.status} source={s.source} at={s.at} message={s.error} onRetry={retry} /> : null);

export function Registration() {
  const { lastAudit } = store.use();
  const l = useLookup('registration');
  if (!lastAudit) return null;
  const run = () => runLookup('registration', lastAudit.resolvedIp);
  const r = l.data?.rdap?.data;
  const abuse: string[] = [...new Set([...(l.data?.abuse?.data || []), ...(r?.abuse || [])])] as string[];
  return (
    <Card className="pb-4">
      <CardTitle title="Registration and abuse contact" right={l.state === 'notrun' ? <Button onClick={run}><Search />Look up</Button> : undefined} />
      {!l.data && l.state !== 'notrun' && <SourceLine state={l.state} source="RDAP, RIPE Stat" message={l.error} onRetry={run} />}
      {l.data && <>
        <div className="px-4 pt-3"><Fields rows={[
          ['Abuse contact', abuse.length ? <span className="font-mono text-fg">{abuse.join(', ')}</span> : l.data.abuse?.status === 'error' ? <StatePill state="error" /> : 'None published'],
          ['Network', r ? [r.name, r.description?.join(', ')].filter(Boolean).join(' · ') : ''], ['Range', r?.range], ['Country', r?.country],
          ['Registered', r?.registered ? shortDate(r.registered) : ''], ['Changed', r?.changed ? shortDate(r.changed) : ''],
          ['Remarks', r?.remarks?.length ? r.remarks.map((x: string, i: number) => <div key={i}>{x}</div>) : ''],
        ]} /></div>
        <Src s={l.data.rdap} retry={run} /><Src s={l.data.abuse} retry={run} />
      </>}
    </Card>
  );
}
