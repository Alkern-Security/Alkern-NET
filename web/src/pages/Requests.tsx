// NOC Request page: the questions NOC teams send to SOC (port blocked?, open a port to these hosts, whitelist an IP
// listed on a dial-up list) answered with live checks, plus a reply draft. Port Policy page: the Port policy as
// entered by the network team (never guessed). Every check starts on a click (CONTRIBUTING rule 2).
import * as React from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, Copy, Plus, Trash2, Save } from 'lucide-react';
import { getJson, postJson, type J } from '@/lib/api';
import { can } from '@/lib/netops';
import { fmtWib } from '@/lib/format';
import { toast } from '@/lib/toast';
import { Button, Card, CardTitle, ErrorNote, Input, Meta, Pill, Select, Skeleton, Sub, Table, Tag, TEXT, type Tone } from '@/components/ui';

const STATE_TONE: Record<string, Tone> = { OPEN: 'good', CLOSED: 'warn', FILTERED: 'warn', UNREACHABLE: 'bad' };
const PRESETS: [string, string][] = [['Mail', '25, 465, 587'], ['Web', '80, 443, 8443'], ['Remote', '22, 23, 3389'], ['File', '21, 22, 445']];
const Label = ({ children, htmlFor }: { children: React.ReactNode; htmlFor?: string }) => <label htmlFor={htmlFor} className="text-2xs font-semibold uppercase tracking-wider text-muted">{children}</label>;
const Area = (p: React.TextareaHTMLAttributes<HTMLTextAreaElement>) =>
  <textarea {...p} className="min-h-[76px] w-full rounded border border-border bg-surface px-2.5 py-1.5 font-mono text-[12px] text-fg placeholder:text-muted focus:border-primary focus:outline-none" />;

function usePolicy() {
  return useQuery({ queryKey: ['port-policy'], queryFn: () => getJson<J>('/api/port-policy') });
}

// ---------- Reply draft (Indonesian: it is pasted back into the NOC chat) ----------
function portReply(r: J, ticket: string) {
  const lines = [`Dear rekan NOC${ticket ? `, terkait ${ticket}` : ''}:`, '', `Hasil cek dari server SOC (${fmtWib(r.checkedAt)} WIB, TCP connect):`];
  for (const row of r.rows) {
    if (row.error) { lines.push(`- ${row.target}: ${row.error}`); continue; }
    for (const a of row.addresses) {
      const name = row.target !== a.ip ? `${row.target} (${a.ip})` : a.ip;
      lines.push(`- ${name}: ${a.ports.map((p: J) => `${p.port} ${p.status}`).join(', ')}`);
    }
  }
  const all = r.rows.flatMap((row: J) => row.addresses.flatMap((a: J) => a.ports));
  const has = (s: string) => all.some((p: J) => p.status === s);
  lines.push('');
  if (has('OPEN')) lines.push('OPEN: port terjangkau dan service menjawab, tidak ada blok di jalur ini.');
  if (has('CLOSED')) lines.push('CLOSED: IP menjawab tapi tidak ada service di port tsb (cek service / firewall server customer).');
  if (has('FILTERED')) lines.push('FILTERED: tidak ada jawaban, kemungkinan di-drop firewall di sisi tujuan atau di jalur. Kami cek juga dari luar.');
  const pol = r.ports.filter((p: J) => p.policy.length);
  if (pol.length) lines.push('', 'Kebijakan port jaringan:', ...pol.flatMap((p: J) => p.policy.map((e: J) => `- ${p.port}/${e.direction}: ${e.action}${e.scope ? ` (${e.scope})` : ''}${e.note ? `, ${e.note}` : ''}`)));
  lines.push('', 'Terima kasih.');
  return lines.join('\n');
}

function repReply(r: J, ticket: string) {
  const listed = r.dnsbl.listed.map((p: J) => `${p.name} (${p.status === 'POLICY' ? 'policy' : 'listed'})`);
  return [
    `Dear rekan NOC${ticket ? `, terkait ${ticket}` : ''}:`, '',
    `IP ${r.ip} (${r.asn}${r.holder ? ` ${r.holder}` : ''}), cek ${fmtWib(r.checkedAt)} WIB:`,
    `- PTR: ${r.ptr || 'tidak ada'}${r.ptr ? (r.forwardConfirmed ? ' (forward cocok)' : ' (forward tidak cocok)') : ''}`,
    `- DNSBL: ${r.dnsbl.summary}${listed.length ? `: ${listed.join(', ')}` : ''}`, '',
    'Trend Micro Dial-up User List (DUL) bukan temuan abuse: range IP tsb tercatat sebagai alamat end-user/dinamis. Ini tidak bisa di-whitelist oleh SOC.',
    r.ptrKind.kind === 'NAMED' && r.forwardConfirmed
      ? `Langkah: PTR sudah bernama (${r.ptr}) dan forward cocok, jadi syarat IP statis terpenuhi. Pemegang IP (ISP) mengajukan removal ke Trend Micro ERS (tombol Remove di halaman lookup) dengan menyebut PTR tsb; sementara itu email customer bisa lewat relay / smarthost.`
      : 'Langkah: pemegang IP (ISP) memasang PTR yang menyebut nama customer/mail server (contoh mail.<domain-customer>, forward harus cocok), lalu mengajukan removal ke Trend Micro ERS; sementara itu email customer dikirim lewat relay / smarthost.',
    '', 'Terima kasih.'
  ].join('\n');
}

function Reply({ text }: { text: string }) {
  const [v, setV] = React.useState(text);
  React.useEffect(() => setV(text), [text]);
  const copy = () => navigator.clipboard.writeText(v).then(() => toast('Reply copied', 'success'), () => toast('Copy failed', 'error'));
  return (
    <Card className="pb-4">
      <CardTitle title="Reply draft" sub="Edit before sending; Indonesian, for the NOC chat" right={<Button onClick={copy}><Copy />Copy</Button>} />
      <div className="px-4 pt-3"><Area value={v} onChange={e => setV(e.target.value)} rows={Math.min(18, v.split('\n').length + 1)} aria-label="Reply draft" /></div>
    </Card>
  );
}

// ---------- Port reachability ----------
function PortResult({ r }: { r: J }) {
  return (
    <>
      <Meta>{r.vantage.label}{r.vantage.publicIp ? ` · from ${r.vantage.publicIp}` : ''} · {fmtWib(r.checkedAt)} WIB · the view from this server, not from the customer network</Meta>
      <Table head={['Target', 'Address', ...r.ports.map((p: J) => `${p.port}${p.name ? ` ${p.name.split(' ')[0]}` : ''}`)]}>
        {r.rows.flatMap((row: J) => row.error
          ? [<tr key={row.target}><td className="font-mono">{row.target}</td><td colSpan={r.ports.length + 1} className={TEXT.warn}>{row.error}</td></tr>]
          : row.addresses.map((a: J, i: number) => (
            <tr key={row.target + a.ip}>
              <td className="font-mono">{i === 0 ? row.target : ''}{i === 0 && row.more ? <Sub>+{row.more} more addresses not checked</Sub> : null}</td>
              <td><span className="font-mono">{a.ip}</span><Sub>{a.ptr || 'no PTR'}</Sub><Sub>{a.asn}{a.holder ? ` · ${a.holder}` : ''}</Sub></td>
              {a.ports.map((p: J) => <td key={p.port}><Pill tone={STATE_TONE[p.status] || 'warn'} title={p.meaning || p.detail}>{p.status}</Pill>{p.connectMs ? <Sub>{p.connectMs} ms</Sub> : null}</td>)}
            </tr>
          )))}
      </Table>
      <div className="space-y-1 px-4 pt-3 text-xs text-fg-2">
        {(['OPEN', 'CLOSED', 'FILTERED'] as const).filter(s => r.rows.some((row: J) => row.addresses.some((a: J) => a.ports.some((p: J) => p.status === s))))
          .map(s => <p key={s}><Pill tone={STATE_TONE[s]}>{s}</Pill> {r.rows.flatMap((row: J) => row.addresses.flatMap((a: J) => a.ports)).find((p: J) => p.status === s)?.meaning}</p>)}
      </div>
      <div className="px-4 pt-3">
        <h4 className="text-2xs font-semibold uppercase tracking-wider text-muted">Port policy</h4>
        {r.ports.map((p: J) => (
          <p key={p.port} className="mt-1 text-xs text-fg-2"><Tag>{p.port}</Tag>{' '}
            {p.policy.length
              ? p.policy.map((e: J, i: number) => <span key={i}><Pill tone={e.action === 'BLOCKED' ? 'bad' : e.action === 'ALLOWED' ? 'good' : 'info'}>{e.action}</Pill> {e.direction}{e.scope ? ` · ${e.scope}` : ''}{e.note ? ` · ${e.note}` : ''} </span>)
              : <span className="text-muted">{r.policyEntered ? 'No policy entry for this port.' : 'No port policy entered yet (System › Port Policy): confirm with the network team.'}</span>}
          </p>
        ))}
      </div>
    </>
  );
}

function PortCheck({ ticket }: { ticket: string }) {
  const [targets, setTargets] = React.useState('');
  const [ports, setPorts] = React.useState('');
  const [state, setState] = React.useState<{ busy?: boolean; error?: string; r?: J }>({});
  const run = async () => {
    setState({ busy: true });
    try { setState({ r: await postJson('/api/request/ports', { targets, ports }) }); } catch (e) { setState({ error: (e as Error).message }); }
  };
  return (
    <Card className="pb-4">
      <CardTitle title="Port reachability" sub="Is the port blocked? Open a port to these hosts? One TCP connect per address and port, at most 40" />
      <div className="grid gap-3 px-4 pt-3 md:grid-cols-[1fr_260px]">
        <div><Label htmlFor="rq-targets">Destination IPs or host names (max 10)</Label>
          <Area id="rq-targets" value={targets} onChange={e => setTargets(e.target.value)} placeholder={'203.0.113.10\nbackup.example.com'} /></div>
        <div className="space-y-2"><Label htmlFor="rq-ports">Ports (max 10)</Label>
          <Input id="rq-ports" value={ports} onChange={e => setPorts(e.target.value)} placeholder="25, 443" />
          <div className="flex flex-wrap gap-1">{PRESETS.map(([l, v]) => <Button key={l} variant="ghost" onClick={() => setPorts(v)} title={v}>{l}</Button>)}</div>
          <Button variant="default" onClick={run} disabled={!can('PROBE') || state.busy || !targets.trim() || !ports.trim()} title={can('PROBE') ? undefined : 'Your role cannot run probes'}><Play />{state.busy ? 'Checking...' : 'Check ports'}</Button>
        </div>
      </div>
      {state.busy && <div className="px-4 pt-3"><Skeleton className="h-24" /></div>}
      {state.error && <ErrorNote error={state.error} />}
      {state.r && <PortResult r={state.r} />}
      {state.r && <div className="px-0 pt-4"><Reply text={portReply(state.r, ticket)} /></div>}
    </Card>
  );
}

// ---------- IP reputation (whitelist / delist requests) ----------
function Reputation({ ticket }: { ticket: string }) {
  const [ip, setIp] = React.useState('');
  const [state, setState] = React.useState<{ busy?: boolean; error?: string; r?: J }>({});
  const run = async () => {
    setState({ busy: true });
    try { setState({ r: await getJson(`/api/request/reputation?target=${encodeURIComponent(ip.trim())}`) }); } catch (e) { setState({ error: (e as Error).message }); }
  };
  const r = state.r;
  return (
    <Card className="pb-4">
      <CardTitle title="IP reputation" sub="Whitelist / delist requests (Trend Micro DUL, Spamhaus PBL, other DNSBLs): PTR, holder, 28 DNSBLs" />
      <div className="flex flex-wrap items-end gap-2 px-4 pt-3">
        <div className="w-64"><Label htmlFor="rq-ip">Customer IPv4</Label><Input id="rq-ip" value={ip} onChange={e => setIp(e.target.value)} placeholder="198.51.100.25" onKeyDown={e => { if (e.key === 'Enter' && ip.trim()) run(); }} /></div>
        <Button variant="default" onClick={run} disabled={!can('AUDIT') || state.busy || !ip.trim()}><Play />{state.busy ? 'Checking...' : 'Check IP'}</Button>
      </div>
      {state.busy && <div className="px-4 pt-3"><Skeleton className="h-24" /></div>}
      {state.error && <ErrorNote error={state.error} />}
      {r && <>
        <Table head={['Item', 'Result']}>
          <tr><td>PTR</td><td><span className="font-mono">{r.ptr || 'none'}</span>{r.ptr && <Sub>{r.forwardConfirmed ? 'forward lookup matches' : 'forward lookup does not match'}</Sub>}
            <div className="mt-1"><Pill tone={r.ptrKind.kind === 'NAMED' ? 'good' : 'warn'}>{r.ptrKind.kind}</Pill> <span className="text-xs text-fg-2">{r.ptrKind.note}</span></div></td></tr>
          <tr><td>Holder</td><td>{r.asn}{r.holder ? ` · ${r.holder}` : ''}{r.prefix ? <Sub>{r.prefix}</Sub> : null}{r.bgpError && <Sub className={TEXT.warn}>{r.bgpError}</Sub>}</td></tr>
          <tr><td>DNSBL</td><td><Pill tone={r.dnsbl.clean === null ? 'warn' : r.dnsbl.listed.some((p: J) => p.status === 'LISTED') ? 'bad' : r.dnsbl.listed.length ? 'policy' : r.dnsbl.complete ? 'good' : 'warn'}>{r.dnsbl.summary}</Pill>
            {r.dnsbl.listed.map((p: J) => <Sub key={p.zone}>{p.name}: {p.status} · {p.reason}</Sub>)}</td></tr>
          {r.delist.map((d: J) => <tr key={d.list}><td>{d.list}</td><td className="text-xs text-fg-2">{d.how}</td></tr>)}
        </Table>
        <div className="pt-4"><Reply text={repReply(r, ticket)} /></div>
      </>}
    </Card>
  );
}

export function NocRequests() {
  const [ticket, setTicket] = React.useState('');
  return (
    <div className="space-y-4">
      <Card className="pb-4">
        <CardTitle title="Ticket" sub="Only used in the reply draft; not saved" />
        <div className="px-4 pt-3 sm:w-80"><Input value={ticket} onChange={e => setTicket(e.target.value)} placeholder="ENT-00000000" aria-label="Ticket number" /></div>
      </Card>
      <PortCheck ticket={ticket} />
      <Reputation ticket={ticket} />
    </div>
  );
}

// ---------- Port Policy (System) ----------
type Entry = { port: number | string; direction: string; action: string; scope: string; note: string; source: string; updatedBy?: string; updatedAt?: string };
const blank = (): Entry => ({ port: '', direction: 'outbound', action: 'BLOCKED', scope: '', note: '', source: '' });

export function PortPolicy() {
  const q = usePolicy();
  const qc = useQueryClient();
  const [rows, setRows] = React.useState<Entry[] | null>(null);
  React.useEffect(() => { if (q.data) setRows(q.data.policy); }, [q.data]);
  const edit = can('MANAGE');
  const set = (i: number, patch: Partial<Entry>) => setRows(r => r!.map((e, k) => (k === i ? { ...e, ...patch } : e)));
  const save = async () => {
    try { await postJson('/api/port-policy', { policy: rows }); toast('Port policy saved', 'success'); qc.invalidateQueries({ queryKey: ['port-policy'] }); } catch (e) { toast((e as Error).message, 'error'); }
  };
  if (q.error) return <Card><ErrorNote error={q.error} /></Card>;
  if (!rows) return <Skeleton className="h-40" />;
  const dirs: [string, string][] = (q.data.directions as string[]).map(d => [d, d]);
  const acts: [string, string][] = (q.data.actions as string[]).map(a => [a, a]);
  return (
    <Card className="pb-4">
      <CardTitle title="Port policy" sub="Entered by the network team; NOC Request shows it next to each checked port. Nothing here is guessed."
        right={edit && <div className="flex gap-2"><Button onClick={() => setRows(r => [...r!, blank()])}><Plus />Add</Button><Button variant="default" onClick={save}><Save />Save</Button></div>} />
      <Table head={['Port', 'Direction', 'Action', 'Scope', 'Note', 'Source', 'Updated', '']} empty={!rows.length && 'No entries yet. Ask the network team which ports the network blocks or opens on request, and for which services.'}>
        {rows.map((e, i) => (
          <tr key={i}>
            <td>{edit ? <Input className="w-20" type="number" min={1} max={65535} value={e.port} onChange={x => set(i, { port: x.target.value })} aria-label="Port" /> : <Tag>{e.port}</Tag>}</td>
            <td>{edit ? <Select value={e.direction} onChange={v => set(i, { direction: v })} options={dirs} label="Direction" /> : e.direction}</td>
            <td>{edit ? <Select value={e.action} onChange={v => set(i, { action: v })} options={acts} label="Action" /> : <Pill tone={e.action === 'BLOCKED' ? 'bad' : e.action === 'ALLOWED' ? 'good' : 'info'}>{e.action}</Pill>}</td>
            {(['scope', 'note', 'source'] as const).map(k => <td key={k}>{edit ? <Input value={e[k]} maxLength={300} onChange={x => set(i, { [k]: x.target.value })} aria-label={k} placeholder={k === 'scope' ? 'e.g. broadband / all' : k === 'source' ? 'who confirmed' : ''} /> : e[k] || '-'}</td>)}
            <td className="whitespace-nowrap text-2xs text-muted">{e.updatedAt ? `${fmtWib(e.updatedAt)}${e.updatedBy ? ` · ${e.updatedBy}` : ''}` : 'unsaved'}</td>
            <td>{edit && <Button variant="ghost" onClick={() => setRows(r => r!.filter((_, k) => k !== i))} aria-label={`Remove port ${e.port}`}><Trash2 /></Button>}</td>
          </tr>
        ))}
      </Table>
    </Card>
  );
}
