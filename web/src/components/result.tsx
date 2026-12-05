// Result states shared by every page, and the target bar.
// States: loading, ok, empty, partial, error, stale, not run. Always a word plus a color.
import * as React from 'react';
import { Link2, RotateCw } from 'lucide-react';
import { fmtWib } from '@/lib/format';
import { toast } from '@/lib/toast';
import { store, runAudit } from '@/lib/netops';
import { Button, Pill, type Tone } from '@/components/ui';

export type ResultState = 'loading' | 'ok' | 'empty' | 'partial' | 'error' | 'stale' | 'disabled' | 'notrun';
const STATE: Record<ResultState, [string, Tone]> = {
  loading: ['LOADING', 'neutral'], ok: ['OK', 'good'], empty: ['NO DATA', 'neutral'], partial: ['PARTIAL', 'warn'],
  error: ['ERROR', 'warn'], stale: ['STALE', 'warn'], disabled: ['NOT CONFIGURED', 'neutral'], notrun: ['NOT RUN', 'neutral'],
};
export const StatePill = ({ state }: { state: ResultState }) => <Pill tone={STATE[state][1]}>{STATE[state][0]}</Pill>;

/** Source line of a result: state, source, time, and Retry when it failed. */
export function SourceLine({ state, source, at, message, onRetry }: { state: ResultState; source: string; at?: string | null; message?: string | null; onRetry?: () => void }) {
  return (
    <div className="flex flex-wrap items-center gap-2 px-4 pt-2 text-2xs text-muted" role={state === 'error' ? 'alert' : undefined}>
      <StatePill state={state} /><span>{source}{at ? ` · ${fmtWib(at)}` : ''}</span>
      {message && <span className="text-fg-2">{message}</span>}
      {onRetry && state !== 'loading' && state !== 'ok' && state !== 'empty' && state !== 'disabled' && <Button onClick={onRetry}><RotateCw />Retry</Button>}
    </div>
  );
}

const STALE_MS = 30 * 60_000;

/** Which target the page shows and when it was audited. A failed audit stays here until the next one. */
export function TargetBar({ route }: { route: string }) {
  const { lastAudit: a, auditing, auditTarget, auditError, resolvedIp } = store.use();
  const [, tick] = React.useState(0);
  React.useEffect(() => { const t = setInterval(() => tick(n => n + 1), 60_000); return () => clearInterval(t); }, []);
  const shown = a?.target || auditTarget;
  const state: ResultState = auditing ? 'loading' : auditError ? 'error' : !a ? 'notrun' : Date.now() - Date.parse(a.auditedAt) > STALE_MS ? 'stale' : 'ok';
  const copy = async () => {
    const link = `${location.origin}/#/${route}?target=${encodeURIComponent(shown)}`;
    try { await navigator.clipboard.writeText(link); toast('Link copied', 'success'); } catch { toast('The browser blocked the clipboard', 'error'); }
  };
  return (
    <div className="flex min-h-9 flex-wrap items-center gap-2 rounded-lg border border-border/70 bg-surface px-3 py-1.5 text-xs text-fg-2" aria-live="polite" role="status">
      <strong className="font-mono text-fg">{shown || 'No target'}</strong>
      {resolvedIp && resolvedIp !== shown && <span className="font-mono">{resolvedIp}</span>}
      <StatePill state={state} />
      {a && <span className="text-muted">{fmtWib(a.auditedAt)}</span>}
      {auditError && <span className="text-medium">{auditError}</span>}
      {shown && (
        <span className="ml-auto flex gap-1.5">
          {!auditing && (state === 'error' || state === 'stale') && <Button onClick={() => runAudit(auditTarget || shown, 'all')}><RotateCw />Audit again</Button>}
          <Button variant="ghost" onClick={copy}><Link2 />Copy link</Button>
        </span>
      )}
    </div>
  );
}

/** Label / value list in a sheet or card. Empty values are left out. */
export function Fields({ rows }: { rows: [string, React.ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[150px_1fr] gap-x-4 gap-y-2 text-[13px]">
      {rows.filter(([, v]) => v !== null && v !== undefined && v !== '' && v !== false).map(([k, v]) => (
        <React.Fragment key={k}><dt className="text-muted">{k}</dt><dd className="min-w-0 break-words text-fg-2">{v}</dd></React.Fragment>
      ))}
    </dl>
  );
}
