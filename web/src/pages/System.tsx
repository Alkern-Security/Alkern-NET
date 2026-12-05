// Audit History (with watchlist), Operators and Settings pages.
import * as React from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { RefreshCw, Download, Trash2, Save } from 'lucide-react';
import { fmtWib, saveBlob, wibDay } from '@/lib/format';
import { getJson, postJson, type J } from '@/lib/api';
import { toast } from '@/lib/toast';
import { store, runAudit, changeLabel, fmtVal, operatorRole, can, type Settings } from '@/lib/netops';
import { dnsblRecordVerdict } from '@/lib/verdict';
import { Button, Card, CardTitle, Input, Pill, Sub, Table, Tag, TEXT } from '@/components/ui';
import { DataGrid, type Column } from '@/components/DataGrid';
import { FilterBar, useFilter, type Facet } from '@/components/FilterBar';
import { Fields, SourceLine } from '@/components/result';
import { Sheet } from '@/components/Sheet';

// ---------- Watchlist + Audit History ----------
function Watchlist() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['watchlist'], queryFn: () => getJson('/api/watchlist'), staleTime: 0 });
  const d = q.data;
  const run = async () => {
    try { await postJson('/api/watchlist', { action: 'run' }); toast('Audit of the watchlist started', 'info'); } catch (e) { toast((e as Error).message, 'error'); }
  };
  const remove = async (target: string) => {
    try { await postJson('/api/watchlist', { action: 'remove', target }); qc.invalidateQueries({ queryKey: ['watchlist'] }); } catch (e) { toast((e as Error).message, 'error'); }
  };
  const sub = d ? (d.settings.watchlistEnabled ? `Every ${d.settings.watchlistIntervalHours} h` : 'Schedule off') : undefined;
  return (
    <Card className="pb-1">
      <CardTitle title="Watchlist" sub={sub} right={<Button onClick={run}><RefreshCw />Audit now</Button>} />
      <Table head={['Target', 'Added', 'Last automatic audit', '']}
        empty={q.isError ? <span className={TEXT.warn}>{(q.error as Error).message}</span> : d ? !d.watchlist.length && 'No targets' : 'Loading...'}>
        {d?.watchlist.map((w: J) => (
          <tr key={w.target} className="hover:bg-panel-2/60">
            <td className="font-mono font-semibold">{w.target}</td>
            <td className="whitespace-nowrap text-xs">{fmtWib(w.addedAt)}</td>
            <td className="text-xs">{w.lastAudit ? fmtWib(w.lastAudit) : <span className="text-muted">not yet</span>}{w.lastError && <Sub className={TEXT.warn}>{w.lastError}</Sub>}</td>
            <td className="text-right"><Button onClick={() => remove(w.target)}>Remove</Button></td>
          </tr>
        ))}
      </Table>
    </Card>
  );
}

const HIST_COLS = ['at', 'target', 'resolvedIp', 'rDns', 'asn', 'asName', 'prefix', 'rpki', 'dnsblListed', 'dnsblPolicy', 'dnsblErrors', 'trustPositif', 'changes'];

function exportHistoryCsv(records: J[]) {
  if (!records.length) return toast('No audits to export', 'info');
  // Quote every cell; neutralise leading = + - @ so spreadsheets do not run them as formulas
  const cell = (v: unknown) => {
    let s = Array.isArray(v) ? (v.length && typeof v[0] === 'object' ? v.map((c: J) => `${c.field}: ${fmtVal(c.from)} -> ${fmtVal(c.to)}`).join('; ') : v.join('; ')) : String(v ?? '');
    if (/^[=+\-@]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
  };
  const csv = [HIST_COLS.join(','), ...records.map(r => HIST_COLS.map(c => cell(r[c])).join(','))].join('\r\n');
  saveBlob(new Blob([csv], { type: 'text/csv;charset=utf-8' }), `netops-history-${wibDay(new Date())}.csv`);
}

const HIST_FACETS: Facet[] = [
  { key: 'rpki', label: 'RPKI', value: r => r.rpki || '' },
  { key: 'dnsbl', label: 'DNSBL', value: r => dnsblRecordVerdict(r).text },
  { key: 'tp', label: 'TrustPositif', value: r => r.trustPositif || '' },
  { key: 'chg', label: 'Changes', value: r => (r.changes === null ? 'First audit' : r.changes.length ? 'Changed' : 'No change') },
];
const changeText = (c: J) => `${changeLabel[c.field] || c.field}: ${String(fmtVal(c.from))} → ${String(fmtVal(c.to))}`;
const HIST_COLS_UI: Column[] = [
  { key: 'at', label: 'Time', sort: r => r.at, className: 'whitespace-nowrap text-xs', cell: r => fmtWib(r.at) },
  { key: 'target', label: 'Target', sort: r => r.target, cell: r => <><strong>{r.target}</strong><Sub className="font-mono">{r.resolvedIp}</Sub></> },
  { key: 'asn', label: 'ASN / prefix', sort: r => r.asn, cell: r => <><Tag>{r.asn}</Tag><Sub className="font-mono">{r.prefix}</Sub></> },
  { key: 'rpki', label: 'RPKI', sort: r => r.rpki, className: 'text-xs', cell: r => r.rpki },
  { key: 'dnsbl', label: 'DNSBL', cell: r => <Pill tone={dnsblRecordVerdict(r).tone}>{dnsblRecordVerdict(r).text}</Pill> },
  { key: 'tp', label: 'TrustPositif', sort: r => r.trustPositif, className: 'text-xs', cell: r => r.trustPositif },
  { key: 'chg', label: 'Changes', sort: r => r.changes?.length ?? -1, className: 'text-xs', cell: r => (r.changes === null ? <Pill tone="policy">First audit</Pill>
    : r.changes.length ? <span className={TEXT.warn}>{r.changes.map((c: J) => changeLabel[c.field] || c.field).join(', ')}</span> : 'No change') },
];
const NO_ROWS: J[] = [];

export const WatchlistPage = () => <Watchlist />;

export function HistoryPage() {
  const h = useQuery({ queryKey: ['history'], queryFn: () => getJson('/api/history'), staleTime: 0 });
  const [open, setOpen] = React.useState<J | null>(null);
  const d = h.data;
  const f = useFilter(d?.records || NO_ROWS, HIST_FACETS, r => [r.target, r.resolvedIp, r.asn, r.asName, r.prefix].join(' '));
  const reaudit = (target: string) => { store.set({ input: target }); location.hash = '#/overview'; runAudit(target); };
  return (
    <Card>
      <CardTitle title="Audit history" right={<Button onClick={() => exportHistoryCsv(f.shown)}><Download />Export CSV</Button>} />
      {h.isError && <SourceLine state="error" source="Audit history" message={(h.error as Error).message} onRetry={() => h.refetch()} />}
      <FilterBar filter={f} placeholder="Search target, IP, ASN or prefix" />
      <DataGrid label="Audit history" rows={f.shown} total={d?.total} cols={HIST_COLS_UI} loading={h.isLoading} onRowClick={setOpen}
        empty={f.rows.length ? 'No audits match' : 'No audits'} rowTone={r => (r.changes?.length ? 'bg-medium/5' : undefined)} />
      <Sheet open={Boolean(open)} onClose={() => setOpen(null)} title={open?.target || 'Audit'}>
        {open && <>
          <Fields rows={[
            ['Time', fmtWib(open.at)], ['IP address', open.resolvedIp], ['rDNS', open.rDns], ['Origin', `${open.asn} ${open.asName || ''}`], ['Prefix', open.prefix], ['RPKI', open.rpki],
            ['DNSBL', open.dnsblSummary], ['Listed on', (open.dnsblListed || []).join(', ')], ['Not answered', (open.dnsblErrors || []).join(', ')], ['TrustPositif', open.trustPositif],
            ['Changes', open.changes === null ? 'First audit' : open.changes.length ? open.changes.map((c: J, i: number) => <div key={i}>{changeText(c)}</div>) : 'No change'],
          ]} />
          <Button variant="default" className="mt-4" onClick={() => reaudit(open.target)}><RefreshCw />Audit again</Button>
        </>}
      </Sheet>
    </Card>
  );
}

// ---------- Operators (directory only: there is no login) ----------
const ROLES = ['Threat Hunter', 'NOC Engineer', 'Viewer', 'Administrator'];

export function Operators() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['users'], queryFn: () => getJson<J[]>('/api/users'), staleTime: 0 });
  const [name, setName] = React.useState('');
  const [email, setEmail] = React.useState('');
  const [username, setUsername] = React.useState('');
  const { status: st } = store.use();
  const login = Boolean(st?.session?.login);
  const [role, setRole] = React.useState(ROLES[0]);
  // CSRF: JSON content type + X-Requested-With (postJson) and the operator role header, as before (CONTRIBUTING rule 4)
  const add = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !email.trim()) return;
    try {
      const d = await postJson('/api/users', { name: name.trim(), email: email.trim(), role, username: username.trim() }, { 'X-Operator-Role': operatorRole() });
      setName(''); setEmail(''); setUsername('');
      toast(`Operator ${d.name} added`, 'success');
      qc.invalidateQueries({ queryKey: ['users'] });
    } catch (err) { toast(`Operator not added: ${(err as Error).message}`, 'error'); }
  };
  const del = async (id: number) => {
    if (!confirm('Remove this operator?')) return;
    try {
      await postJson('/api/users/delete', { id }, { 'X-Operator-Role': operatorRole() });
      toast('Operator removed', 'info');
      qc.invalidateQueries({ queryKey: ['users'] });
    } catch (err) { toast(`Operator not removed: ${(err as Error).message}`, 'error'); }
  };
  return (
    <Card className="pb-4">
      <CardTitle title="Operator directory" />
      {!login && <p className="mx-4 mt-3 rounded border border-medium/40 bg-medium/10 px-3 py-2 text-xs text-medium">Roles are not enforced until login is enabled.</p>}
      <Table head={['Operator', 'User name', 'Email', 'Security role', 'State', '']} empty={q.isError ? <span className={TEXT.bad}>Error: {(q.error as Error).message}</span> : !q.data && 'Loading operators...'}>
        {q.data?.map(u => (
          <tr key={u.id} className="hover:bg-panel-2/60">
            <td><strong>{u.name}</strong></td><td className="font-mono text-xs">{u.username || '-'}</td><td className="text-xs">{u.email}</td><td><Tag>{u.role}</Tag></td>
            <td><Pill tone="neutral">{u.status}</Pill></td>
            <td className="text-right">{u.role !== 'Administrator' && can('MANAGE')
              ? <Button onClick={() => del(u.id)} title="Remove operator" aria-label={`Remove ${u.name}`}><Trash2 /></Button>
              : u.role === 'Administrator' && <span className="text-2xs text-muted">Primary</span>}</td>
          </tr>
        ))}
      </Table>
      {can('MANAGE') && <form onSubmit={add} className="px-4 pt-4">
        <h4 className="pb-2 text-2xs font-semibold uppercase tracking-wider text-muted">Add operator</h4>
        <div className="flex flex-wrap gap-2">
          <Input value={name} onChange={e => setName(e.target.value)} placeholder="Full Name" required className="w-56" aria-label="Full name" />
          <Input value={username} onChange={e => setUsername(e.target.value)} placeholder="User name" required={login} className="w-40" aria-label="Directory user name" />
          <Input type="email" value={email} onChange={e => setEmail(e.target.value)} placeholder="user@example.org" required className="w-64" aria-label="Email" />
          <select value={role} onChange={e => setRole(e.target.value)} aria-label="Security role" className="h-8 rounded border border-border bg-surface px-2 text-[13px] text-fg-2 focus:border-primary focus:outline-none">
            {ROLES.map(r => <option key={r} value={r} className="bg-surface text-fg">{r}</option>)}
          </select>
          <Button type="submit" variant="default" size="default">Add</Button>
        </div>
      </form>}
    </Card>
  );
}

// ---------- Settings: what runs automatically ----------
export function SettingsPage() {
  const { settings, notif, status: app } = store.use();
  const config: J[] | undefined = app?.config;
  const mail = notif?.email;
  const testMail = async () => {
    try { await postJson('/api/email/test', {}); toast('Test email sent', 'success'); } catch (e) { toast(`Email not sent: ${(e as Error).message}`, 'error'); }
  };
  const [f, setF] = React.useState({ ...settings, autoPorts: settings.autoPorts.join(',') as string });
  const [status, setStatus] = React.useState('');
  React.useEffect(() => { setF({ ...settings, autoPorts: settings.autoPorts.join(',') }); }, [settings]);
  const upd = (p: Partial<typeof f>) => setF(v => ({ ...v, ...p }));
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const d = await postJson<{ settings: Settings }>('/api/settings', {
        autoTracert: f.autoTracert, autoPorts: f.autoPorts, monitorEnabled: f.monitorEnabled, monitorIntervalMin: Number(f.monitorIntervalMin),
        watchlistEnabled: f.watchlistEnabled, watchlistIntervalHours: Number(f.watchlistIntervalHours),
      });
      store.set({ settings: d.settings });
      setStatus('Saved');
      toast('Settings saved', 'success');
    } catch (err) {
      setStatus((err as Error).message);
      toast(`Settings not saved: ${(err as Error).message}`, 'error');
    }
  };
  const row = 'flex flex-wrap items-center gap-2 py-1.5 text-[13px] text-fg-2';
  const box = 'size-4 accent-primary';
  const num = 'h-8 w-20 rounded border border-border bg-surface px-2 text-[13px] text-fg focus:border-primary focus:outline-none';
  return (
    <Card className="pb-4">
      <CardTitle title="Automation" />
      <form onSubmit={save} className="px-4 pt-3">
        <h4 className="pb-1 text-2xs font-semibold uppercase tracking-wider text-muted">After every audit</h4>
        <label className={row}><input type="checkbox" className={box} checked={f.autoTracert} onChange={e => upd({ autoTracert: e.target.checked })} />Traceroute from this host</label>
        <label className={row}>TCP ports checked from this host <Input value={f.autoPorts} onChange={e => upd({ autoPorts: e.target.value })} placeholder="80,443" className="w-40" /></label>
        <h4 className="pb-1 pt-4 text-2xs font-semibold uppercase tracking-wider text-muted">In the background</h4>
        <label className={row}><input type="checkbox" className={box} checked={f.monitorEnabled} onChange={e => upd({ monitorEnabled: e.target.checked })} />BGP Monitor for the watched ASNs, every
          <input type="number" min={15} max={1440} className={num} value={f.monitorIntervalMin} onChange={e => upd({ monitorIntervalMin: e.target.value as unknown as number })} aria-label="BGP Monitor interval in minutes" />minutes</label>
        <label className={row}><input type="checkbox" className={box} checked={f.watchlistEnabled} onChange={e => upd({ watchlistEnabled: e.target.checked })} />Audit the watchlist every
          <input type="number" min={1} max={168} className={num} value={f.watchlistIntervalHours} onChange={e => upd({ watchlistIntervalHours: e.target.value as unknown as number })} aria-label="Watchlist interval in hours" />hours</label>
        <div className="flex items-center gap-3 pt-3">
          <Button type="submit" variant="default" size="default" disabled={!can('MANAGE')}><Save />Save settings</Button>
          <span className="text-xs text-fg-2">{status}</span>
        </div>
        {config && <>
          <h4 className="pb-1 pt-5 text-2xs font-semibold uppercase tracking-wider text-muted">Configuration</h4>
          {config.length ? config.map((c, i) => <div key={i} className="flex flex-wrap items-center gap-2 py-0.5 text-[13px] text-fg-2"><Pill tone="warn">CHECK</Pill><span className="font-mono text-xs">{c.name}</span>{c.problem}</div>)
            : <Pill tone="good">OK</Pill>}
        </>}
        <h4 className="pb-1 pt-5 text-2xs font-semibold uppercase tracking-wider text-muted">Email notifications</h4>
        <div className="flex flex-wrap items-center gap-3 text-[13px] text-fg-2">
          <Pill tone={mail?.lastError ? 'warn' : mail?.configured ? 'good' : 'neutral'}>{mail?.lastError ? 'ERROR' : mail?.configured ? 'ON' : 'NOT CONFIGURED'}</Pill>
          {mail?.lastError && <span>{mail.lastError}</span>}
          {mail?.lastSent && <span>Last sent {fmtWib(mail.lastSent)}</span>}
          {mail?.configured && can('MANAGE') && <Button onClick={testMail}>Send test</Button>}
        </div>
      </form>
    </Card>
  );
}
