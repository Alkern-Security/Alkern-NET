// NET OPS client logic, ported from the old js/app.js: the audit stream, automatic local checks after an audit,
// MTR / TCP / dual-view runs, routing context, looking glass, BGP monitor, Cloudflare, notifications and exports.
// State lives in one global store so results survive page changes. Probes run only when the user starts them
// (CONTRIBUTING rule 2): the only automatic runs are the free local tracert + port check after an audit, per Settings.
import { getJson, postJson, type J } from '@/lib/api';
import { createStore } from '@/lib/store';
import { toast } from '@/lib/toast';
import { saveBlob, wibDay } from '@/lib/format';

export type Settings = { autoTracert: boolean; autoPorts: number[]; monitorEnabled: boolean; monitorIntervalMin: number; watchlistEnabled: boolean; watchlistIntervalHours: number };
export type Term =
  | { kind: 'idle'; text: string }
  | { kind: 'running'; text: string; started: number }
  | { kind: 'error'; text: string }
  | { kind: 'mtr' | 'tcp' | 'ports'; data: J };
type Load = { state: 'idle' | 'none' | 'loading' | 'ok' | 'error'; data?: J; error?: string };
type Run = { at: string; data: J };

const NO_TARGET = '# No target yet: enter one in the top bar and run an audit.';

export const store = createStore({
  input: '',
  auditing: false,
  auditTarget: '',
  auditError: '',
  checking: {} as Record<string, boolean>,
  kpi: {} as { ip?: string; rdns?: string; bgp?: J; bgpAge?: number; rpki?: J; rpkiAge?: number; bl?: J; blAge?: number; tp?: J },
  lastAudit: null as J | null,
  resolvedIp: '',
  prefix: '',
  asn: '',
  ctx: { state: 'idle' } as Load,
  lg: { state: 'idle' } as Load,
  measurements: { ip: '', mtr: [] as Run[], tcp: [] as Run[], ports: [] as Run[] },
  cfPop: null as J | null,
  cfPopLoading: false,
  cfPopError: '',
  cfConfig: null as J | null,
  cfAsn: '',
  radar: { state: 'idle' } as Load,
  mtr: { kind: 'idle', text: NO_TARGET } as Term,
  tcp: { kind: 'idle', text: NO_TARGET } as Term,
  vantage: 'local',
  tcpVantage: 'local',
  port: 80,
  dual: null as J | null,
  dualRunning: false,
  dualError: '',
  dualView: 'gui' as 'gui' | 'cli',
  settings: { autoTracert: true, autoPorts: [80, 443], monitorEnabled: true, monitorIntervalMin: 60, watchlistEnabled: true, watchlistIntervalHours: 6 } as Settings,
  rpkiCheck: { running: false, step: '', error: '' } as { running: boolean; step: string; error: string },
  monitor: { loaded: false, running: false } as { loaded: boolean; running: boolean; data?: J; error?: string },
  notif: null as J | null,
  lookups: {} as Record<string, { state: 'loading' | 'ok' | 'error'; target: string; data: J; error: string }>,
  status: null as J | null,
  busy: {} as Record<string, boolean>,
});
const { get, set } = store;

export const changeLabel: Record<string, string> = { resolvedIp: 'IP address', asn: 'Origin ASN', prefix: 'Prefix', rpki: 'RPKI', dnsblListed: 'DNSBL listings', dnsblPolicy: 'DNSBL policy', trustPositif: 'TrustPositif', rDns: 'rDNS' };
export const fmtVal = (v: unknown) => (Array.isArray(v) ? (v.length ? v.join(', ') : 'none') : v ?? '-');
export const isPrefix = (p: string) => /^[\da-f.:]+\/\d{1,3}$/i.test(p || '');

// Public reputation and BGP checks are not meaningful for RFC1918/private IPv4 targets.
export function isPrivateIpv4(ip: string | undefined) {
  const p = String(ip || '').split('.').map(Number);
  if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  return p[0] === 10 || p[0] === 127 || (p[0] === 169 && p[1] === 254) || (p[0] === 192 && p[1] === 168) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31);
}
export const publicCheckNote = 'Private IP · public reputation check not applicable';

export function requireTarget(ip: string) {
  if (ip) return true;
  toast('Enter a target and run an audit first', 'info');
  document.getElementById('targetInput')?.focus();
  return false;
}

// ---------- Status, settings, notifications ----------
export async function loadStatus() {
  try { set({ status: await getJson('/api/status') }); } catch { /* sidebar shows "-" */ }
}

/** DEMO=1: open with a finished audit of the sample target (or of a shared link's target), then the dual-view trace. */
export function startDemo() {
  const s = get();
  if (!s.status?.demo || s.lastAudit || s.auditing) return;
  auditFromInput(s.input || s.status.demo.target);
  const wait = setInterval(() => {
    const now = get();
    if (now.auditing) return;
    clearInterval(wait);
    if (now.lastAudit && now.resolvedIp) runDualTrace(now.resolvedIp);
  }, 200);
}
/** What the signed-in role may do. The server enforces it; this only keeps the page from offering it. */
export const can = (p: 'AUDIT' | 'PROBE' | 'MANAGE') => (get().status?.session?.permissions || []).includes(p);
export async function signOut() {
  try { await postJson('/auth/logout'); } catch { /* the sign-in page follows either way */ }
  location.assign('/login?m=out');
}
export const operatorRole = () => get().status?.session?.role || 'Administrator';

export async function loadSettings() {
  try { set({ settings: await getJson<Settings>('/api/settings') }); } catch { /* keep the defaults */ }
}

const seenNotifications = new Set<string>();
let notificationsPrimed = false;
export async function refreshNotifications() {
  let d: J;
  try { d = await getJson('/api/notifications'); } catch { return; }
  set({ notif: d });
  // Toast only for findings that arrive while the page is open, not the backlog on first load
  for (const n of d.notifications) {
    if (!seenNotifications.has(n.id)) {
      seenNotifications.add(n.id);
      if (notificationsPrimed && !n.read) toast(n.title, 'info');
    }
  }
  notificationsPrimed = true;
}
/** One notification, or all without an id. */
export async function markNotificationsRead(id?: string) {
  try { await postJson('/api/notifications/read', id ? { id } : {}); } catch { /* shown again on the next poll */ }
  setTimeout(refreshNotifications, 300);
}

// ---------- Audit: results stream in per engine, so each card fills as soon as it is ready ----------
let auditStream: EventSource | null = null;
const ENGINES = ['ip', 'bgp', 'rpki', 'dnsbl', 'tp'];

/** fresh: '' (use cache), 'all', or engines like 'dnsbl' / 'bgp,rpki' (re-check those without cache). */
export function runAudit(target: string, fresh = '') {
  if (!target) return;
  // The server refuses it anyway; without this the refused stream reads as a lost connection
  if (!can('AUDIT')) {
    set({ auditTarget: target, auditError: `Your role (${get().status?.session?.role || 'Viewer'}) cannot run audits. An admin can give you a role on Operators.` });
    return;
  }
  auditStream?.close();
  if (get().lastAudit?.target !== target) clearTarget();
  const all = !fresh || fresh === 'all';
  const list = fresh.split(',');
  const checking: Record<string, boolean> = {};
  for (const e of ENGINES) if (all ? true : list.includes(e)) checking[e] = true;
  set({ auditing: true, auditTarget: target, auditError: '', checking });

  const es = new EventSource(`/api/audit/stream?target=${encodeURIComponent(target)}${fresh ? `&fresh=${encodeURIComponent(fresh)}` : ''}`);
  auditStream = es;
  const end = () => {
    es.close();
    auditStream = null;
    set(s => {
      // Cards still "checking" when the audit stops have no result: clear them instead of showing the previous target
      const kpi = { ...s.kpi };
      if (s.checking.ip) { delete kpi.ip; delete kpi.rdns; }
      if (s.checking.bgp) delete kpi.bgp;
      if (s.checking.rpki) delete kpi.rpki;
      if (s.checking.dnsbl) delete kpi.bl;
      if (s.checking.tp) delete kpi.tp;
      return { auditing: false, checking: {}, kpi };
    });
  };
  es.addEventListener('part', ev => onPart(JSON.parse((ev as MessageEvent).data)));
  es.addEventListener('done', ev => { end(); finishAudit(JSON.parse((ev as MessageEvent).data), target); });
  es.addEventListener('fail', ev => { end(); set({ auditError: JSON.parse((ev as MessageEvent).data).error }); });
  es.onerror = () => {
    if (auditStream !== es) return; // already finished
    end();
    set({ auditError: 'Connection to Alkern NET lost' });
    loadStatus(); // an ended session goes to the sign-in page
  };
}

// A new target starts empty: whatever fails next, nothing of the previous target can be probed, exported or shown
function clearTarget() {
  mtrRunId++;
  tcpRunId++;
  lookupRun.registration = (lookupRun.registration || 0) + 1;
  set(s => { const { registration: _old, ...lookups } = s.lookups; return { lookups }; });
  set({
    kpi: {}, lastAudit: null, resolvedIp: '', prefix: '', asn: '', ctx: { state: 'idle' }, lg: { state: 'idle' },
    measurements: { ip: '', mtr: [], tcp: [], ports: [] }, mtr: { kind: 'idle', text: NO_TARGET }, tcp: { kind: 'idle', text: NO_TARGET },
  });
  resetDualTrace();
}

function onPart(d: J) {
  const done = (k: string) => (s: ReturnType<typeof get>) => { const c = { ...s.checking }; delete c[k]; return c; };
  if (d.part === 'target') set(s => ({ kpi: { ...s.kpi, ip: d.resolvedIp, rdns: undefined }, checking: done('ip')(s) }));
  else if (d.part === 'rdns') set(s => ({ kpi: { ...s.kpi, rdns: d.rDns } }));
  else if (d.part === 'bgp') set(s => ({ kpi: { ...s.kpi, bgp: d.bgp, bgpAge: d.age }, checking: done('bgp')(s) }));
  else if (d.part === 'rpki') set(s => ({ kpi: { ...s.kpi, rpki: d.rpki, rpkiAge: d.age }, checking: done('rpki')(s) }));
  else if (d.part === 'dnsbl') set(s => ({ kpi: { ...s.kpi, bl: d.blacklist, blAge: d.age }, checking: done('dnsbl')(s) }));
  else if (d.part === 'trustpositif') set(s => ({ kpi: { ...s.kpi, tp: d.trustPositif }, checking: done('tp')(s) }));
}

// Everything that needs the complete audit: history, routing context, automatic checks
function finishAudit(data: J, target: string) {
  const s = get();
  const targetChanged = data.resolvedIp !== s.resolvedIp;
  const measurements = targetChanged || s.measurements.ip !== data.resolvedIp ? { ip: data.resolvedIp, mtr: [], tcp: [], ports: [] } : s.measurements;
  set({ lastAudit: data, resolvedIp: data.resolvedIp, measurements, prefix: data.bgp.prefix || '', asn: data.bgp.asn || '', ctx: { state: 'idle' }, lg: { state: 'idle' } });
  // A dual-view trace belongs to the previous target; reset it rather than auto-spending probe quota
  if (targetChanged || !s.dual) resetDualTrace();

  const changes: J[] = data.changes || [];
  toast(changes.length
    ? `Audit of ${target} done. Changed since last audit: ${changes.map(c => changeLabel[c.field] || c.field).join(', ')}`
    : `Audit completed for target ${target}`, changes.length ? 'info' : 'success');

  // Routing context loads in the background; the looking glass loads when its page is open (see LookingGlass)
  loadRoutingContext();
  // Abuse contact of the audited address; private addresses never leave this host (the server refuses them too)
  if (!isPrivateIpv4(data.resolvedIp)) runLookup('registration', data.resolvedIp);
  // Automatic checks: only the free, local ones (remote vantages always need a click)
  loadCfPop();
  const st = get().settings;
  if (!can('PROBE')) return;
  if (st.autoTracert) runMtr(data.resolvedIp, 'local');
  if (st.autoPorts.length) runAutoPorts(data.resolvedIp);
}

export function auditFromInput(value: string, fresh = '') {
  const v = value.trim();
  if (!v) return;
  set({ input: v });
  runAudit(v, fresh);
}

// ---------- Routing context and looking glass (RIPE Stat) ----------
export async function loadRoutingContext() {
  const { prefix, asn } = get();
  if (!isPrefix(prefix)) return set({ ctx: { state: 'none' } });
  set({ ctx: { state: 'loading' } });
  try {
    const d = await getJson(`/api/bgp/context?prefix=${encodeURIComponent(prefix)}&asn=${encodeURIComponent(asn || '')}`);
    if (prefix !== get().prefix) return; // a newer audit replaced this one
    set({ ctx: { state: 'ok', data: d } });
  } catch (e) {
    if (prefix === get().prefix) set({ ctx: { state: 'error', error: (e as Error).message } });
  }
}

export async function loadLookingGlass() {
  const { prefix, lg } = get();
  if (!isPrefix(prefix)) return set({ lg: { state: 'none' } });
  if (lg.data && lg.data.prefix === prefix && lg.state === 'ok') return;
  set({ lg: { state: 'loading' } });
  try {
    const d = await getJson(`/api/lookingglass?prefix=${encodeURIComponent(prefix)}`);
    if (prefix !== get().prefix) return;
    set({ lg: { state: 'ok', data: d } });
  } catch (e) {
    if (prefix === get().prefix) set({ lg: { state: 'error', error: (e as Error).message } });
  }
}

// ---------- Measurements: local tracert, MTR, TCP, dual-view ----------
function recordMeasurement(kind: 'mtr' | 'tcp', data: J) {
  const m = get().measurements;
  if (data.target !== m.ip) return; // a result for a previous target
  set({ measurements: { ...m, [kind]: [...m[kind], { at: new Date().toISOString(), data }] } });
}

// TCP connect to the configured ports from this host (no second traceroute)
async function runAutoPorts(ip: string) {
  try {
    const d = await getJson(`/api/ports?target=${encodeURIComponent(ip)}&ports=${encodeURIComponent(get().settings.autoPorts.join(','))}`);
    if (ip !== get().resolvedIp) return;
    const m = get().measurements;
    set({ tcp: { kind: 'ports', data: d }, measurements: { ...m, ports: [...m.ports, { at: d.checkedAt, data: d }] } });
  } catch (e) {
    set({ tcp: { kind: 'error', text: `# Automatic port check failed: ${(e as Error).message}` } });
  }
}

let mtrRunId = 0;
/** vantage defaults to the one selected on the MTR page; the automatic check after an audit passes 'local'. */
export async function runMtr(targetIp: string, vantage = get().vantage) {
  if (!requireTarget(targetIp)) return;
  const runId = ++mtrRunId;
  // Running timer (rendered by the page): remote probes take 5-30 s and should not look stuck
  set({ mtr: { kind: 'running', text: vantage === 'local' ? 'Running tracert from this host' : 'Waiting for the Globalping probe', started: Date.now() } });
  try {
    const data = await getJson(`/api/mtr?target=${encodeURIComponent(targetIp)}&vantage=${encodeURIComponent(vantage)}`);
    if (runId !== mtrRunId) return; // a newer run replaced this one
    if (data.mode === 'UNAVAILABLE') throw new Error(`${data.probeLabel}: ${data.error}`);
    set({ mtr: { kind: 'mtr', data } });
    recordMeasurement('mtr', data);
  } catch (e) {
    if (runId === mtrRunId) set({ mtr: { kind: 'error', text: `# Probe failure: ${(e as Error).message}` } });
  }
}

let tcpRunId = 0;
/** TCP port check (this host) or TCP SYN traceroute (remote Globalping probe). */
export async function runTcpTrace(targetIp: string, port: number) {
  if (!requireTarget(targetIp)) return;
  const runId = ++tcpRunId;
  const v = get().tcpVantage;
  set({ port, tcp: { kind: 'running', started: Date.now(), text: v === 'local'
    ? `TCP connect to ${targetIp}:${port} from this host, plus ICMP route (up to 20s)`
    : `TCP SYN traceroute to ${targetIp}:${port} from a Globalping probe (5-20s)` } });
  try {
    const data = await getJson(`/api/tcptrace?target=${encodeURIComponent(targetIp)}&port=${encodeURIComponent(port)}&vantage=${encodeURIComponent(v)}`);
    if (runId !== tcpRunId) return;
    if (data.mode === 'UNAVAILABLE') throw new Error(`${data.probeLabel}: ${data.error}`);
    set({ tcp: { kind: 'tcp', data } });
    recordMeasurement('tcp', data);
  } catch (e) {
    if (runId === tcpRunId) set({ tcp: { kind: 'error', text: `# TCP probe error: ${(e as Error).message}` } });
  }
}

// Dual-View Trace: outbound (local tracert) + inbound (Globalping or RIPE Atlas probe, polled). Manual start only.
const DUAL_POLL_MS = 4000;
const DUAL_POLL_MAX = 45; // ~3 minutes for the Globalping / RIPE Atlas probe to report
let dualRunId = 0;
let dualPollTimer: ReturnType<typeof setTimeout> | undefined;

export async function runDualTrace(targetIp: string) {
  if (!requireTarget(targetIp)) return;
  const runId = ++dualRunId;
  clearTimeout(dualPollTimer);
  set({ dual: null, dualRunning: true, dualError: '' });
  try {
    const data = await postJson('/api/dualtrace', { target: targetIp });
    if (runId !== dualRunId) return;
    set({ dual: data, dualRunning: false });
    if (data.inbound.status === 'PENDING') pollDualInbound(runId, data.inbound.provider, data.inbound.measurementId, 0);
  } catch (e) {
    if (runId !== dualRunId) return;
    const msg = (e as Error).message;
    set({ dualRunning: false, dualError: `Trace failed: ${msg}` });
    toast(`Dual-view trace failed: ${msg}`, 'error');
  }
}

function pollDualInbound(runId: number, provider: string, id: string, attempt: number) {
  dualPollTimer = setTimeout(async () => {
    if (runId !== dualRunId) return;
    try {
      const data = await getJson(`/api/dualtrace/inbound?provider=${encodeURIComponent(provider)}&id=${encodeURIComponent(id)}`);
      if (runId !== dualRunId) return;
      const cur = get().dual;
      if (data.inbound.status === 'PENDING') {
        if (attempt + 1 >= DUAL_POLL_MAX) {
          set({ dual: { ...cur, inbound: { ...cur.inbound, status: 'UNAVAILABLE', reason: 'Probe did not report within 3 minutes' } } });
          return;
        }
        return pollDualInbound(runId, provider, id, attempt + 1);
      }
      set({ dual: { ...cur, inbound: { ...cur.inbound, ...data.inbound }, path: data.path || cur.path, comparison: data.comparison } });
    } catch {
      // Transient network error: keep polling until the attempt budget runs out
      if (attempt + 1 < DUAL_POLL_MAX) pollDualInbound(runId, provider, id, attempt + 1);
    }
  }, DUAL_POLL_MS);
}

export function resetDualTrace() {
  dualRunId++;
  clearTimeout(dualPollTimer);
  set({ dual: null, dualRunning: false, dualError: '' });
}

// ---------- BGP monitor ----------
export async function runBgpMonitor(fresh = false) {
  set(s => ({ monitor: { ...s.monitor, loaded: true, running: true, error: undefined } }));
  try {
    const d = await getJson(`/api/bgp/monitor${fresh ? '?fresh=1' : ''}`);
    set({ monitor: { loaded: true, running: false, data: d } });
  } catch (e) {
    set(s => ({ monitor: { ...s.monitor, running: false, error: (e as Error).message } }));
  }
}

// ---------- RPKI check: newest ROA list, fresh run, compared with the baseline. Runs on the server; the page polls ----------
export async function runRpkiCheck() {
  if (get().rpkiCheck.running) return;
  set({ rpkiCheck: { running: true, step: '', error: '' } });
  try {
    let s = await postJson('/api/rpki/check', {}).catch(e => { throw e; });
    for (let i = 0; s.running && i < 300; i++) {
      set({ rpkiCheck: { running: true, step: s.step || '', error: '' } });
      await new Promise(r => setTimeout(r, 2000));
      s = await getJson('/api/rpki/check');
    }
    if (s.running) throw new Error('Still running after 10 minutes');
    if (s.error) throw new Error(s.error);
    set({ rpkiCheck: { running: false, step: '', error: '' } });
    await runBgpMonitor();
    refreshNotifications();
  } catch (e) {
    set({ rpkiCheck: { running: false, step: '', error: (e as Error).message } });
  }
}
export async function saveRpkiBaseline() {
  try {
    await postJson('/api/rpki/baseline', {});
    toast('Baseline saved', 'success');
    runBgpMonitor();
  } catch (e) { toast((e as Error).message, 'error'); }
}

export async function ackMonitor() {
  try { await postJson('/api/bgp/monitor/known'); } catch (e) { toast((e as Error).message, 'error'); }
  refreshNotifications();
}

// ---------- Cloudflare ----------
export async function loadCfPop() {
  set({ cfPopLoading: true, cfPopError: '' });
  try {
    set({ cfPop: await getJson('/api/cloudflare/pop'), cfPopLoading: false });
  } catch (e) {
    set({ cfPop: { results: [] }, cfPopLoading: false, cfPopError: (e as Error).message });
  }
}

/** Buttons: the audited ASN first, then the watched ASNs from MONITOR_ASNS. */
export function cfAsns() {
  const { asn, cfConfig } = get();
  return [...new Set([asn && asn !== 'UNKNOWN' ? asn : null, ...(cfConfig?.watched || [])].filter(Boolean))] as string[];
}

export async function loadCloudflare() {
  loadCfPop();
  let cfg = get().cfConfig;
  if (!cfg) {
    try { cfg = await getJson('/api/cloudflare/config'); } catch { cfg = { radarConfigured: false, watched: [] }; }
    set({ cfConfig: cfg });
  }
  if (!cfg.radarConfigured) return;
  const asns = cfAsns();
  const cur = get().cfAsn;
  const pick = cur && asns.includes(cur) ? cur : asns[0];
  if (pick) loadCfRadar(pick);
}

export async function loadCfRadar(asn: string) {
  set({ cfAsn: asn, radar: { state: 'loading' } });
  try {
    const r = await fetch(`/api/cloudflare/radar?asn=${encodeURIComponent(asn)}`);
    const d = await r.json().catch(() => ({}));
    if (!r.ok || d.configured === false) throw new Error(d.error || `HTTP ${r.status}`);
    if (asn === get().cfAsn) set({ radar: { state: 'ok', data: d } });
  } catch (e) {
    if (asn === get().cfAsn) set({ radar: { state: 'error', error: (e as Error).message } });
  }
}

// ---------- Lookups (registration, ASN, domain, DNS, OONI, bulk): the newest run of a kind wins ----------
const lookupRun: Record<string, number> = {};
export async function runLookup(kind: string, target: string) {
  const id = (lookupRun[kind] = (lookupRun[kind] || 0) + 1);
  const put = (v: { state: 'loading' | 'ok' | 'error'; data: J; error: string }) => { if (id === lookupRun[kind]) set(s => ({ lookups: { ...s.lookups, [kind]: { target, ...v } } })); };
  put({ state: 'loading', data: null, error: '' });
  try {
    put({ state: 'ok', data: await postJson('/api/lookup', { kind, target }), error: '' });
  } catch (e) {
    put({ state: 'error', data: null, error: (e as Error).message });
  }
}

// ---------- Watchlist ----------
export async function watchCurrentTarget() {
  const a = get().lastAudit;
  if (!a) return requireTarget('');
  try {
    await postJson('/api/watchlist', { action: 'add', target: a.target });
    toast(`${a.target} added to the watchlist`, 'success');
  } catch (e) {
    toast(`Not added: ${(e as Error).message}`, 'error');
  }
}

// ---------- Export: report (print / PDF) and JSON ----------
async function collectBundle() {
  const s = get();
  const a = s.lastAudit;
  const prefix = a.bgp.prefix;
  let ctx = s.ctx.state === 'ok' ? s.ctx.data : null;
  let lg = s.lg.state === 'ok' && s.lg.data?.prefix === prefix ? s.lg.data : null;
  if (isPrefix(prefix)) {
    [ctx, lg] = await Promise.all([
      ctx || getJson(`/api/bgp/context?prefix=${encodeURIComponent(prefix)}&asn=${encodeURIComponent(a.bgp.asn || '')}`).catch(() => null),
      lg || getJson(`/api/lookingglass?prefix=${encodeURIComponent(prefix)}`).catch(() => null),
    ]);
  }
  return {
    generatedAt: new Date().toISOString(),
    audit: a,
    routingContext: ctx,
    lookingGlass: lg,
    mtr: s.measurements.mtr,
    tcp: s.measurements.tcp,
    dualTrace: s.dual && s.dual.target === a.resolvedIp ? s.dual : null,
  };
}

async function withBusy(key: string, job: () => Promise<void>) {
  if (get().busy[key]) return;
  set(s => ({ busy: { ...s.busy, [key]: true } }));
  try { await job(); } catch (e) { toast(`Export failed: ${(e as Error).message}`, 'error'); }
  finally { set(s => ({ busy: { ...s.busy, [key]: false } })); }
}

const today = () => wibDay(new Date());

/** Printable report (lib/report.ts); the browser print dialog saves it as PDF. */
export function exportReport() {
  const a = get().lastAudit;
  if (!a) return requireTarget('');
  return withBusy('report', async () => {
    const { buildAuditReport, printReportHtml } = await import('@/lib/report');
    const { html, ref } = buildAuditReport(await collectBundle(), location.origin);
    printReportHtml(`Alkern NET audit ${a.target} - ${today()}`, html, ref);
  });
}

/** Raw data for the audited IP: everything in the report, untruncated. */
export function exportJson() {
  const a = get().lastAudit;
  if (!a) return requireTarget('');
  return withBusy('json', async () => {
    const bundle = await collectBundle();
    saveBlob(new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' }), `netops-audit-${a.resolvedIp}-${today()}.json`);
  });
}
