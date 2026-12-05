'use strict';
// Alkern NET: Network Intelligence, BGP Origin & Cyber Threat Diagnostic Engine
// Runs locally on port 3500 without external runtime dependencies.

const http = require('http');
const fs = require('fs');
const path = require('path');
const net = require('net');

const demo = require('./demo.js');

// Parse .env if present. With DEMO=1 only PORT and HOST are taken from it: no real setting mixes with the sample data.
try {
  const vars = require('util').parseEnv(fs.readFileSync(path.join(__dirname, '.env'), 'utf8'));
  const demoOnly = demo.enabled(process.env.DEMO || vars.DEMO);
  for (const [k, v] of Object.entries(vars)) if (v && (!demoOnly || ['DEMO', 'PORT', 'HOST'].includes(k))) process.env[k] = v;
} catch { /* no .env: continue */ }
if (demo.on) {
  // Sample files in a folder of their own, written fresh at every start: the real cache is never touched
  process.env.NETOPS_CACHE_DIR = path.join(process.env.NETOPS_CACHE_DIR || path.join(__dirname, 'cache'), 'demo');
  process.env.MONITOR_ASNS = demo.OWN_ASN;
  demo.prepare();
}
require('./config-check.js').applyTls();

const intel = require('./intel.js');
const trustpositifList = require('./trustpositif.js');
const bgp = require('./bgp.js');
const history = require('./history.js');
const audit = require('./audit.js');
const scheduler = require('./scheduler.js');

// ?fresh=all or ?fresh=dnsbl,rpki: engines whose cache is dropped before the audit
const parseFresh = v => (v === 'all' ? 'all' : String(v || '').split(',').filter(e => audit.FRESH_ENGINES.includes(e)));
const cloudflare = require('./cloudflare.js');
const lookups = require('./lookups.js');
const mailer = require('./mailer.js');
const metrics = require('./metrics.js');
const guard = require('./guard.js');
const auth = require('./auth.js');
const access = require('./access.js');
const configCheck = require('./config-check.js');
const staticFiles = require('./static-files.js');
const rpkiCheck = require('./rpki-check.js');
const rpkiCloudflare = require('./rpki-cloudflare.js');
const requests = require('./requests.js');

// Port checks per user per minute (each one is up to 40 TCP connects)
const REQUEST_LIMIT = 6;
const requestHits = new Map();
function requestLimit(user) {
  const now = Date.now(), hits = (requestHits.get(user) || []).filter(t => now - t < 60000);
  if (hits.length >= REQUEST_LIMIT) { requestHits.set(user, hits); return false; }
  hits.push(now); requestHits.set(user, hits); return true;
}
const zlib = require('zlib');

const { isPrefix, isPublicIp } = require('./prefix.js');
const MONITOR_ASNS = (process.env.MONITOR_ASNS || '').split(',').map(s => s.trim().replace(/^AS/i, '')).filter(s => /^\d{1,10}$/.test(s));
const VERSION = require('./package.json').version;
const PORT = Number(process.env.PORT) || 3500;
const HOST = process.env.HOST || '127.0.0.1';

// React front end (web/), built into public/next/ and committed.
const STATIC = { '/': 'public/next/index.html', '/index.html': 'public/next/index.html', '/next/app.js': 'public/next/app.js', '/next/app.css': 'public/next/app.css' };

const MIME = {
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8'
};

// RBAC Operator store, persisted in cache/ (local data, not committed)
const ALLOWED_ROLES = ['Administrator', 'NOC Engineer', 'Threat Hunter', 'Viewer'];
const CACHE_DIR = process.env.NETOPS_CACHE_DIR || path.join(__dirname, 'cache');
const OPERATORS_FILE = path.join(CACHE_DIR, 'operators.json');
const SEED_OPERATORS = [
  { id: 1, name: 'Administrator', role: 'Administrator', email: 'admin@example.org', status: 'ACTIVE' }
];

function loadOperators() {
  try {
    const list = JSON.parse(fs.readFileSync(OPERATORS_FILE, 'utf8'));
    if (Array.isArray(list)) return list;
  } catch { /* first run or unreadable: start from the seed list */ }
  return SEED_OPERATORS.map(o => ({ ...o }));
}

// Write to a temp file then rename, so a crash never leaves a half-written store
function saveOperators() {
  fs.mkdirSync(CACHE_DIR, { recursive: true });
  const tmp = `${OPERATORS_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(operators, null, 2));
  fs.renameSync(tmp, OPERATORS_FILE);
}

let operators = loadOperators();

const SECURITY_HEADERS = {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': guard.CSP,
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
};

function send(res, code, body, type = 'application/json; charset=utf-8') {
  const headers = { 'Content-Type': type, 'Cache-Control': 'no-store', ...SECURITY_HEADERS };
  let data = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  if (res.acceptsGzip && typeof data === 'string' && data.length > 2048) {
    data = zlib.gzipSync(data, { level: 5 });
    headers['Content-Encoding'] = 'gzip';
    headers.Vary = 'Accept-Encoding';
  }
  res.writeHead(code, headers);
  res.end(data);
}

function sendFile(req, res, file, immutable = false) {
  try {
    const a = staticFiles.answer(req, path.join(__dirname, file), MIME[path.extname(file)] || 'application/octet-stream', immutable);
    res.writeHead(a.code, { ...SECURITY_HEADERS, ...a.headers });
    return res.end(a.body);
  } catch (e) {
    return send(res, e.code === 'ENOENT' ? 404 : 500, 'Not found', 'text/plain');
  }
}

const loopback = HOST === '127.0.0.1' || HOST === 'localhost' || HOST === '::1';

// First non-internal IPv4 of this host (what other machines on the LAN see)
function lanIpv4() {
  for (const addrs of Object.values(require('os').networkInterfaces())) {
    for (const a of addrs || []) if (a.family === 'IPv4' && !a.internal) return a.address;
  }
  return null;
}

// JSON body of a state-changing request (Content-Type already checked by the caller)
function readJsonBody(req, limit = 5000) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', c => {
      if (body.length + c.length > limit) { body = ''; reject(new Error('Request too large')); limit = -1; return; }
      body += c;
    });
    req.on('error', reject);
    req.on('end', () => {
      try { const v = body ? JSON.parse(body) : {}; if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('object expected'); resolve(v); } catch (e) { reject(new Error(`Invalid JSON payload: ${e.message}`)); }
    });
  });
}
const { isJson } = guard;

// What the page gets of a monitor result: the per-route maps stay on the server
function monitorView({ seen, statuses, ...result }) {
  const base = rpkiCheck.load();
  return { configured: true, ...result, baselineAt: base ? base.at : null, compare: rpkiCheck.compare(base, { ...result, statuses }) };
}

// No request may end the process: whatever a handler throws becomes an answer
const isLocalSocket = req => ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress);

function redirect(res, location, setCookie = []) {
  res.writeHead(302, { Location: location, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', ...(setCookie.length ? { 'Set-Cookie': setCookie } : {}) });
  res.end();
}

const PUBLIC_FILES = { '/login.css': 'public/login.css', '/assets/logo.svg': 'assets/logo.svg' };

// The only paths that work without a session. True when the request was answered.
async function signIn(req, res, url) {
  const file = req.method === 'GET' && PUBLIC_FILES[url.pathname];
  if (file) { sendFile(req, res, file); return true; }
  if (req.method === 'GET' && url.pathname === '/login') {
    const html = fs.readFileSync(path.join(__dirname, 'public/login.html'), 'utf8');
    const text = { failed: 'Sign-in failed. Try again.', out: 'Signed out.' }[url.searchParams.get('m')];
    send(res, 200, html.replace('<!--message-->', text ? `<p class="message" role="status">${text}</p>` : ''), MIME['.html']);
    return true;
  }
  if (req.method === 'GET' && url.pathname === '/auth/start') {
    try {
      const b = await auth.begin();
      redirect(res, b.location, b.setCookie);
    } catch (e) {
      access.log({ user: '-', action: 'sign-in unavailable', reason: e.message });
      redirect(res, '/login?m=failed');
    }
    return true;
  }
  if (req.method === 'GET' && url.pathname === '/auth/callback') {
    try {
      const f = await auth.finish(req, url);
      access.log({ user: f.user, action: 'sign-in' });
      redirect(res, '/', f.setCookie);
    } catch (e) {
      access.log({ user: '-', action: 'sign-in refused', reason: e.message });
      redirect(res, '/login?m=failed');
    }
    return true;
  }
  if (req.method === 'POST' && url.pathname === '/auth/logout') {
    const s = auth.session(req, false);
    if (s) access.log({ user: s.user, action: 'sign-out' });
    res.setHeader('Set-Cookie', auth.end(req));
    send(res, 200, { ok: true });
    return true;
  }
  return false;
}

async function handle(req, res) {
  res.acceptsGzip = /\bgzip\b/.test(req.headers['accept-encoding'] || '');
  try {
    await route(req, res);
  } catch (e) {
    console.warn('Request failed:', e.message);
    if (!res.headersSent) send(res, 500, { error: 'Internal error' });
    else res.end();
  }
}

async function route(req, res) {
  const login = auth.enabled();
  // Container health check, from this machine only: no data
  if (req.url === '/healthz' && isLocalSocket(req)) return send(res, 200, 'ok', 'text/plain');
  if (login) {
    if (req.headers.host !== new URL(auth.config().publicUrl).host) return send(res, 403, { error: 'Forbidden host' });
  } else if (!/^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(req.headers.host || '')) {
    return send(res, 403, { error: 'Forbidden host' });
  }

  const url = guard.parseUrl(req);
  if (!url) return send(res, 400, { error: 'Bad request' });
  if (!guard.sameOrigin(req)) return send(res, 403, { error: 'Cross-origin request rejected' });

  let session = { user: 'local', name: 'Local operator (no login)', role: 'Administrator' };
  // Without login a request may lower its role, never raise it: it already has every permission
  if (!login && Object.hasOwn(access.ROLES, req.headers['x-operator-role'] || '')) session.role = req.headers['x-operator-role'];
  if (login) {
    if (await signIn(req, res, url)) return undefined;
    // Polling must not keep an unattended browser signed in
    const s = auth.session(req, url.pathname !== '/api/notifications' && url.pathname !== '/api/trustpositif/status');
    if (!s) return url.pathname.startsWith('/api/') ? send(res, 401, { error: 'Sign in' }) : redirect(res, '/login');
    session = { user: s.user, name: s.name, role: access.roleOf(s.user, operators, auth.config().admins) };
    if (url.pathname === '/metrics') return send(res, 404, 'Not found', 'text/plain');
  }
  if (url.pathname.startsWith('/api/')) {
    const need = access.needed(req.method, url);
    const allowed = access.permissions(session.role).includes(need);
    if (login && (!allowed || need !== 'READ')) {
      access.log({ user: session.user, role: session.role, action: `${req.method} ${url.pathname}`, target: (url.searchParams.get('target') || '').slice(0, 253) || undefined, allowed });
    }
    if (!allowed) return send(res, 403, { error: 'Not permitted for your role' });
    // On a shared server probes must not become a way into the internal network
    if (login && need === 'PROBE' && url.searchParams.has('target') && !isPublicIp(url.searchParams.get('target'))) return send(res, 400, { error: 'Public IP only' });
  }

  // Client IP detection
  const clientIp = req.socket.remoteAddress || '';
  const cleanClientIp = clientIp.replace(/^::ffff:/, '');

  // 1. Status API
  if (req.method === 'GET' && url.pathname === '/api/status') {
    return send(res, 200, {
      name: 'NET-OPS',
      version: VERSION,
      status: 'ONLINE',
      ct: 700,
      // Opened on this host: show the host's own addresses instead of 127.0.0.1
      clientIp: cleanClientIp,
      host: { lanIp: demo.on ? demo.LAN_IP : lanIpv4(), egressIp: await intel.getPublicIp() },
      // Sample data (DEMO=1): the page says so, and opens with an audit of this target
      demo: demo.on ? { target: demo.TARGET, presets: demo.PRESETS } : undefined,
      session: {
        login,
        user: session.user,
        operator: session.name,
        role: session.role,
        permissions: access.permissions(session.role)
      },
      // Names of wrong settings, for those who can change them
      config: access.permissions(session.role).includes('MANAGE') ? configCheck.problems() : undefined
    });
  }

  // 2. Full Target Audit API
  if (req.method === 'GET' && url.pathname === '/api/audit') {
    const r = await audit.runAudit(url.searchParams.get('target'), { fresh: parseFresh(url.searchParams.get('fresh')) });
    return send(res, r.status, r.body);
  }

  // Same audit, streamed as Server-Sent Events: one "part" per engine as it finishes, then "done"
  if (req.method === 'GET' && url.pathname === '/api/audit/stream') {
    res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-store' });
    const event = (name, data) => res.write(`event: ${name}\ndata: ${JSON.stringify(data)}\n\n`);
    const r = await audit.runAudit(url.searchParams.get('target'), {
      fresh: parseFresh(url.searchParams.get('fresh')),
      onPart: (part, data) => event('part', { part, ...data })
    });
    event(r.status === 200 ? 'done' : 'fail', r.body);
    return res.end();
  }

  // 2b. TrustPositif list status / sync. Sync is POST: it downloads ~224 MB from Komdigi.
  if (req.method === 'GET' && url.pathname === '/api/trustpositif/status') {
    return send(res, 200, trustpositifList.status());
  }
  if (req.method === 'POST' && url.pathname === '/api/trustpositif/sync') {
    if (!isJson(req)) {
      return send(res, 415, { error: 'Invalid media type: application/json required' });
    }
    trustpositifList.sync(); // runs in the background; the page polls /status
    return send(res, 202, trustpositifList.status());
  }

  // 3. MTR Probe API: local tracert or a real Globalping probe in the chosen network
  if (req.method === 'GET' && url.pathname === '/api/mtr/vantages') {
    return send(res, 200, Object.entries(intel.MTR_VANTAGES).map(([id, v]) => ({ id, label: v.label, group: v.group })));
  }
  if (req.method === 'GET' && url.pathname === '/api/mtr') {
    const target = url.searchParams.get('target') || '';
    if (!net.isIP(target)) {
      return send(res, 400, { error: 'MTR requires an IP target' });
    }
    const vantage = url.searchParams.get('vantage') || 'local';
    if (!intel.MTR_VANTAGES[vantage]) {
      return send(res, 400, { error: 'Unknown vantage point' });
    }

    const data = await intel.generateMtrHops(target, vantage);
    return send(res, 200, data);
  }

  // 2c. Audit history (newest first, with changes versus the previous audit of the same IP)
  if (req.method === 'GET' && url.pathname === '/api/history') {
    const q = (url.searchParams.get('q') || '').slice(0, 100);
    return send(res, 200, history.list({ q }));
  }

  // 2e. Lookups the user starts (POST: each one queries outside services)
  if (req.method === 'POST' && url.pathname === '/api/lookup') {
    if (!isJson(req)) return send(res, 415, { error: 'Invalid media type: application/json required' });
    try {
      const { kind, target } = await readJsonBody(req, 200000);
      if (!Object.hasOwn(lookups.RUN, kind) || typeof target !== 'string') return send(res, 400, { error: 'Unknown lookup' });
      const r = await lookups.RUN[kind](target);
      return send(res, r.error ? 400 : 200, r);
    } catch (e) { return send(res, 400, { error: e.message }); }
  }
  if (req.method === 'POST' && url.pathname === '/api/email/test') {
    if (!isJson(req)) return send(res, 415, { error: 'Invalid media type: application/json required' });
    try {
      await mailer.send('Alkern NET: test', 'Test email from Alkern NET.');
      return send(res, 200, { ok: true });
    } catch (e) { return send(res, 400, { error: e.message }); }
  }
  // Prometheus format, for a monitoring agent on this host (the Host check above applies)
  if (req.method === 'GET' && url.pathname === '/metrics') {
    return send(res, 200, metrics.render(), 'text/plain; version=0.0.4; charset=utf-8');
  }

  // 3b. BGP intelligence (RIPE Stat): routing context, RIS looking glass, monitor
  if (req.method === 'GET' && url.pathname === '/api/bgp/context') {
    const prefix = url.searchParams.get('prefix');
    const asn = (url.searchParams.get('asn') || '').toUpperCase();
    if (!isPrefix(prefix) || (asn && !/^AS\d{1,10}$|^UNKNOWN$/.test(asn))) {
      return send(res, 400, { error: 'Valid prefix and ASN required' });
    }
    try {
      return send(res, 200, await bgp.targetContext(prefix, asn || null));
    } catch (e) {
      return send(res, 502, { error: `RIPE Stat: ${e.message}` });
    }
  }
  if (req.method === 'GET' && url.pathname === '/api/lookingglass') {
    const prefix = url.searchParams.get('prefix');
    if (!isPrefix(prefix)) return send(res, 400, { error: 'Valid prefix required' });
    try {
      return send(res, 200, await bgp.lookingGlass(prefix));
    } catch (e) {
      return send(res, 502, { error: `RIPE Stat: ${e.message}` });
    }
  }
  if (req.method === 'GET' && url.pathname === '/api/bgp/monitor') {
    if (!MONITOR_ASNS.length) {
      return send(res, 200, { configured: false, error: 'Set MONITOR_ASNS in .env (e.g. 64611,64947)' });
    }
    try {
      // fresh=1 (Run check) skips the 5-minute cache
      if (url.searchParams.get('fresh') === '1') intel.clearCache(k => k.startsWith('bgpmon:') || k.startsWith('radar:'));
      return send(res, 200, monitorView(await bgp.monitor(MONITOR_ASNS)));
    } catch (e) {
      return send(res, 502, { error: `RIPE Stat: ${e.message}` });
    }
  }

  // "Check RPKI": newest ROA list, fresh monitor run, compared with the saved baseline. Takes a minute; the page polls.
  if (req.method === 'GET' && url.pathname === '/api/rpki/check') return send(res, 200, rpkiCheck.state);
  if (req.method === 'POST' && url.pathname === '/api/rpki/check') {
    if (!isJson(req)) return send(res, 415, { error: 'Invalid media type: application/json required' });
    if (!MONITOR_ASNS.length) return send(res, 400, { error: 'Set MONITOR_ASNS in .env' });
    rpkiCheck.run({ refresh: rpkiCloudflare.refresh, status: rpkiCloudflare.status, monitor: () => { intel.clearCache(k => k.startsWith('bgpmon:') || k.startsWith('radar:')); return bgp.monitor(MONITOR_ASNS); } });
    return send(res, 202, rpkiCheck.state);
  }
  if (req.method === 'POST' && url.pathname === '/api/rpki/baseline') {
    if (!isJson(req)) return send(res, 415, { error: 'Invalid media type: application/json required' });
    try {
      const saved = rpkiCheck.save(await bgp.monitor(MONITOR_ASNS));
      return saved ? send(res, 200, { at: saved.at }) : send(res, 409, { error: 'The last check was incomplete: run it again first' });
    } catch (e) { return send(res, 502, { error: e.message }); }
  }
  if (req.method === 'POST' && url.pathname === '/api/bgp/monitor/known') {
    if (!isJson(req)) return send(res, 415, { error: 'Invalid media type: application/json required' });
    scheduler.acknowledge();
    return send(res, 200, { ok: true });
  }

  // 3c. Cloudflare view: edge PoP from this host (CHAOS id.server) and Radar per ASN
  if (req.method === 'GET' && url.pathname === '/api/cloudflare/config') {
    return send(res, 200, { radarConfigured: cloudflare.configured(), watched: MONITOR_ASNS.map(a => `AS${a}`) });
  }
  if (req.method === 'GET' && url.pathname === '/api/cloudflare/pop') {
    return send(res, 200, await cloudflare.edgePop());
  }
  if (req.method === 'GET' && url.pathname === '/api/cloudflare/radar') {
    const asn = (url.searchParams.get('asn') || '').toUpperCase();
    if (!/^AS\d{1,10}$/.test(asn)) return send(res, 400, { error: 'Valid ASN required (e.g. AS64611)' });
    if (!cloudflare.configured()) return send(res, 200, { configured: false, error: 'Set CLOUDFLARE_API_TOKEN in .env (Cloudflare API token with Read Radar)' });
    try {
      return send(res, 200, { configured: true, ...(await cloudflare.asnReport(asn)) });
    } catch (e) {
      return send(res, 502, { error: `Cloudflare Radar: ${e.message}` });
    }
  }

  // 2d. Automation: settings, watchlist, notifications (state-changing calls are JSON POSTs)
  if (url.pathname === '/api/settings') {
    if (req.method === 'GET') return send(res, 200, scheduler.getSettings());
    if (req.method === 'POST') {
      if (!isJson(req)) return send(res, 415, { error: 'Invalid media type: application/json required' });
      try {
        const r = scheduler.saveSettings(await readJsonBody(req));
        return send(res, r.error ? 400 : 200, r);
      } catch (e) { return send(res, 400, { error: e.message }); }
    }
  }
  if (url.pathname === '/api/watchlist') {
    if (req.method === 'GET') return send(res, 200, { watchlist: scheduler.getWatchlist(), settings: scheduler.getSettings() });
    if (req.method === 'POST') {
      if (!isJson(req)) return send(res, 415, { error: 'Invalid media type: application/json required' });
      try {
        const b = await readJsonBody(req);
        if (b.action === 'run') { scheduler.runWatchlist(); return send(res, 202, { started: true }); }
        const r = b.action === 'remove' ? scheduler.removeWatch(b.target) : scheduler.addWatch(b.target);
        return send(res, r.error ? 400 : 200, r);
      } catch (e) { return send(res, 400, { error: e.message }); }
    }
  }
  if (req.method === 'GET' && url.pathname === '/api/notifications') {
    return send(res, 200, { ...scheduler.status(), email: mailer.status() });
  }
  if (req.method === 'POST' && url.pathname === '/api/notifications/read') {
    if (!isJson(req)) return send(res, 415, { error: 'Invalid media type: application/json required' });
    try {
      const { id } = await readJsonBody(req);
      scheduler.markRead(id ? String(id) : undefined);
    } catch (e) { return send(res, 400, { error: e.message }); }
    return send(res, 200, { ok: true });
  }

  // 4c. NOC request check: port reachability for several targets / host names, IP reputation for a delist request,
  // and the Port policy entered by the network team (requests.js)
  if (req.method === 'POST' && url.pathname === '/api/request/ports') {
    if (!isJson(req)) return send(res, 415, { error: 'Invalid media type: application/json required' });
    if (!requestLimit(session.user)) return send(res, 429, { error: 'Too many port checks: wait a minute' });
    try {
      const b = await readJsonBody(req, 4000);
      const r = await requests.portCheck({ targets: b.targets, ports: b.ports });
      if (login) access.log({ user: session.user, role: session.role, action: 'port check', target: String(b.targets || '').slice(0, 253), ports: String(b.ports || '').slice(0, 80), allowed: !r.error });
      return send(res, r.error ? 400 : 200, r);
    } catch (e) { return send(res, 400, { error: e.message }); }
  }
  if (req.method === 'GET' && url.pathname === '/api/request/reputation') {
    const r = await requests.reputation(url.searchParams.get('target'));
    return send(res, r.error ? 400 : 200, r);
  }
  if (url.pathname === '/api/port-policy') {
    if (req.method === 'GET') return send(res, 200, { policy: requests.getPolicy(), directions: requests.DIRECTIONS, actions: requests.ACTIONS });
    if (req.method === 'POST') {
      if (!isJson(req)) return send(res, 415, { error: 'Invalid media type: application/json required' });
      try {
        const r = requests.savePolicy((await readJsonBody(req, 60000)).policy, session.user);
        return send(res, r.error ? 400 : 200, r);
      } catch (e) { return send(res, 400, { error: e.message }); }
    }
  }

  // 4a. Quick port states from this host (no traceroute): the automatic check after an audit
  if (req.method === 'GET' && url.pathname === '/api/ports') {
    const target = url.searchParams.get('target') || '';
    const ports = String(url.searchParams.get('ports') || '80,443').split(',').map(Number);
    if (!net.isIP(target)) return send(res, 400, { error: 'Port check requires an IP target' });
    if (!ports.length || ports.length > 10 || ports.some(p => !Number.isInteger(p) || p < 1 || p > 65535)) {
      return send(res, 400, { error: 'Ports must be 1-10 values between 1 and 65535' });
    }
    return send(res, 200, await intel.checkPorts(target, ports));
  }

  // 4. TCP SYN Trace API
  if (req.method === 'GET' && url.pathname === '/api/tcptrace') {
    const target = url.searchParams.get('target') || '';
    if (!net.isIP(target)) {
      return send(res, 400, { error: 'TCP trace requires an IP target' });
    }
    const port = Number(url.searchParams.get('port') || 80);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return send(res, 400, { error: 'Port must be 1-65535' });
    }
    const vantage = url.searchParams.get('vantage') || 'local';
    if (!intel.MTR_VANTAGES[vantage]) {
      return send(res, 400, { error: 'Unknown vantage point' });
    }

    const data = await intel.probeTcpTrace(target, port, vantage);
    return send(res, 200, data);
  }

  // 4b. Dual-View Trace API. POST because it launches a RIPE Atlas measurement
  // (spends credits), so it goes through the same Content-Type/Origin CSRF defense.
  if (req.method === 'POST' && url.pathname === '/api/dualtrace') {
    if (!isJson(req)) {
      return send(res, 415, { error: 'Invalid media type: application/json required' });
    }

    let body = '';
    req.on('data', c => { body += c; if (body.length > 2000) req.destroy(); });
    req.on('end', async () => {
      let target;
      try {
        target = JSON.parse(body).target;
      } catch (e) {
        return send(res, 400, { error: 'Invalid JSON payload: ' + e.message });
      }
      if (login && !isPublicIp(target)) return send(res, 400, { error: 'Public IP only' });
      if (typeof target !== 'string' || !net.isIPv4(target)) {
        return send(res, 400, { error: 'Dual-view trace requires an IPv4 target' });
      }
      try {
        return send(res, 200, await intel.runDualTrace(target));
      } catch (e) { return send(res, 502, { error: e.message }); }
    });
    return;
  }

  if (req.method === 'GET' && url.pathname === '/api/dualtrace/inbound') {
    const provider = url.searchParams.get('provider') || '';
    const id = url.searchParams.get('id') || '';
    const ID_FORMAT = { atlas: /^\d{1,12}$/, globalping: /^[A-Za-z0-9]{1,64}$/ };
    if (!ID_FORMAT[provider] || !ID_FORMAT[provider].test(id)) {
      return send(res, 400, { error: 'Invalid provider or measurement ID' });
    }
    const data = await intel.pollDualTrace(provider, provider === 'atlas' ? Number(id) : id);
    return send(res, 200, data);
  }

  // 5. Operator Management APIs (Protected with Content-Type check, CSRF defense, and RBAC)
  if (req.method === 'GET' && url.pathname === '/api/users') {
    return send(res, 200, operators);
  }

  if (req.method === 'POST' && url.pathname === '/api/users') {
    // 1. Strict Content-Type check
    if (!isJson(req)) {
      return send(res, 415, { error: 'Invalid media type: application/json required' });
    }

    let body = '';
    req.on('data', c => { body += c; if (body.length > 50000) req.destroy(); });
    req.on('end', () => {
      try {
        const u = JSON.parse(body);

        // Input validation & sanitization
        if (typeof u.name !== 'string' || u.name.trim().length < 2 || u.name.trim().length > 60) {
          return send(res, 400, { error: 'Operator name must be between 2 and 60 characters' });
        }
        const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
        if (typeof u.email !== 'string' || !emailRegex.test(u.email.trim()) || u.email.trim().length > 80) {
          return send(res, 400, { error: 'Invalid operator email format' });
        }
        const username = typeof u.username === 'string' ? u.username.trim().toLowerCase() : '';
        if (username && !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(username)) return send(res, 400, { error: 'Invalid user name' });
        if (login && !username) return send(res, 400, { error: 'User name required' });
        if (username && operators.some(o => o.username === username)) return send(res, 400, { error: 'User name already listed' });
        if (!ALLOWED_ROLES.includes(u.role)) {
          return send(res, 400, { error: `Invalid role: must be one of ${ALLOWED_ROLES.join(', ')}` });
        }

        // Strip HTML tags to ensure stored data is safe
        const cleanName = u.name.trim().replace(/<[^>]*>/g, '');
        const cleanEmail = u.email.trim().replace(/<[^>]*>/g, '');

        const newOp = {
          id: Date.now(),
          name: cleanName,
          role: u.role,
          email: cleanEmail,
          ...(username ? { username } : {}),
          status: 'ACTIVE'
        };

        operators.push(newOp);
        saveOperators();
        return send(res, 201, newOp);
      } catch (e) {
        return send(res, 400, { error: 'Invalid JSON payload: ' + e.message });
      }
    });
    return;
  }

  // Delete operator
  if (req.method === 'POST' && url.pathname === '/api/users/delete') {
    if (!isJson(req)) {
      return send(res, 415, { error: 'Invalid media type: application/json required' });
    }
    let body = '';
    req.on('data', c => { body += c; if (body.length > 50000) req.destroy(); });
    req.on('end', () => {
      try {
        const { id } = JSON.parse(body);
        const op = operators.find(o => o.id === Number(id));
        if (!op) return send(res, 404, { error: 'Operator not found' });
        if (op.role === 'Administrator' && operators.filter(o => o.role === 'Administrator').length <= 1) {
          return send(res, 400, { error: 'Cannot remove the primary Administrator operator' });
        }
        operators = operators.filter(o => o.id !== Number(id));
        saveOperators();
        return send(res, 200, { success: true, removedId: id });
      } catch (e) {
        return send(res, 400, { error: 'Invalid request: ' + e.message });
      }
    });
    return;
  }

  // Static Assets handler
  const asset = url.pathname.match(/^\/assets\/([a-z0-9-_]+\.(?:png|svg|ico))$/i);
  const file = req.method === 'GET' && (STATIC[url.pathname] || (asset && 'assets/' + asset[1]));
  // Page parts built by esbuild: the name holds a hash of the content
  const chunk = req.method === 'GET' && url.pathname.match(/^\/next\/(c-[A-Z0-9]{8}\.js)$/);
  if (chunk) return sendFile(req, res, `public/next/${chunk[1]}`, true);
  if (!file) return send(res, 404, 'Not found', 'text/plain');
  return sendFile(req, res, file);
}

// Start server
if (require.main === module) {
  const openBrowser = u => {
    if (process.env.OPEN_BROWSER === '1' && process.platform === 'win32') {
      require('child_process').spawn('cmd', ['/c', 'start', '', u], { detached: true, stdio: 'ignore' }).unref();
    }
  };

  const problem = auth.startProblem(HOST);
  if (problem) {
    console.error(`Not started: ${problem}`);
    process.exit(1);
  }

  const appUrl = auth.enabled() ? auth.config().publicUrl : `http://${loopback ? 'localhost' : HOST}:${PORT}`;
  const server = http.createServer(handle);
  // Longer than the two minutes Caddy keeps an idle connection, or it meets a closed one (502)
  server.keepAliveTimeout = 130000;
  server.headersTimeout = 135000;
  server.on('error', e => {
    if (e.code === 'EADDRINUSE') {
      console.log(`Alkern NET is already running on port ${PORT}.`);
      openBrowser(appUrl);
      process.exit(0);
    }
    throw e;
  }).listen(PORT, HOST, () => {
    console.log(`Alkern NET v${VERSION} running at ${appUrl}`);
    if (demo.on) console.log(`Demo mode: sample data for Acme Networks (AS${demo.OWN_ASN}), no outside connections. Files in ${process.env.NETOPS_CACHE_DIR}`);
    for (const p of configCheck.problems()) console.warn(`Setting ${p.name}: ${p.problem}`);
    trustpositifList.startAutoSync();
    rpkiCloudflare.start();
    scheduler.start({
      monitor: bgp.monitor,
      monitorAsns: MONITOR_ASNS,
      runAudit: audit.runAudit,
      clearMonitorCache: () => intel.clearCache(k => k.startsWith('bgpmon:') || k.startsWith('radar:'))
    });
    // The demo has its monitor findings and notifications right away, not after the first scheduled minute
    if (demo.on) rpkiCloudflare.refresh().then(() => scheduler.runMonitor());
    openBrowser(appUrl);
  });
}

module.exports = { handle, STATIC, ALLOWED_ROLES };
