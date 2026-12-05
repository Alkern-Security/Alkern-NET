'use strict';
// Company sign-in against a fake identity provider on this machine: the whole flow over real sockets, every way a
// token can be wrong, what is reachable without a session, and what each role may do.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

process.env.NETOPS_CACHE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-auth-'));
fs.writeFileSync(path.join(process.env.NETOPS_CACHE_DIR, 'operators.json'), JSON.stringify([
  { id: 1, name: 'A', username: 'noc', email: 'a@example.org', role: 'NOC Engineer', status: 'ACTIVE' },
  { id: 2, name: 'B', username: 'hunter', email: 'b@example.org', role: 'Threat Hunter', status: 'ACTIVE' },
  { id: 3, name: 'C', username: 'gone', email: 'c@example.org', role: 'NOC Engineer', status: 'DISABLED' },
  { id: 4, name: 'D', username: 'odd', email: 'd@example.org', role: 'constructor', status: 'ACTIVE' }
]));
const auth = require('../auth.js');
const access = require('../access.js');
const { handle } = require('../server.js');

const good = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const b = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const sign = (claims, { header = { alg: 'RS256', kid: 'k1' }, key = good.privateKey, raw } = {}) => {
  const body = `${b(header)}.${b(claims)}`;
  return `${body}.${raw !== undefined ? raw(body) : crypto.sign('RSA-SHA256', Buffer.from(body), key).toString('base64url')}`;
};

let idp, app, issuer, port, idpState;
test.before(async () => {
  idp = http.createServer(async (req, res) => {
    const u = new URL(req.url, issuer);
    const json = o => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
    if (u.pathname === '/.well-known/openid-configuration') return json({ issuer, authorization_endpoint: `${issuer}/authz`, token_endpoint: `${issuer}/token`, userinfo_endpoint: `${issuer}/userinfo`, jwks_uri: `${issuer}/jwks`, ...idpState.doc });
    if (u.pathname === '/jwks') return json({ keys: [{ ...good.publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig' }] });
    if (u.pathname === '/token') {
      let body = '';
      for await (const c of req) body += c;
      idpState.token = { auth: req.headers.authorization, body: new URLSearchParams(body) };
      const claims = { iss: issuer, aud: 'xnet', sub: 's1', iat: Date.now() / 1000, exp: Date.now() / 1000 + 300, nonce: idpState.nonce, ...idpState.claims };
      return json({ access_token: 'at', id_token: idpState.sign ? idpState.sign(claims) : sign(claims) });
    }
    if (u.pathname === '/userinfo') return json({ sub: 's1', preferred_username: idpState.user, name: 'Name', ...idpState.info });
    res.writeHead(404); res.end();
  });
  await new Promise(r => idp.listen(0, '127.0.0.1', r));
  issuer = `http://127.0.0.1:${idp.address().port}`;
  app = http.createServer(handle);
  await new Promise(r => app.listen(0, '127.0.0.1', r));
  port = app.address().port;
  Object.assign(process.env, { AUTH_ISSUER: issuer, AUTH_CLIENT_ID: 'xnet', AUTH_CLIENT_SECRET: 's3cret&=', PUBLIC_URL: 'https://network.example', AUTH_ADMINS: 'Lead, other' });
});
test.after(() => { idp.close(); app.close(); idp.closeAllConnections(); app.closeAllConnections(); });
test.beforeEach(() => { auth.reset(); idpState = { user: 'someone', claims: {}, info: {}, doc: {} }; });

function call(method, p, headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: p, headers: { host: 'network.example', ...headers } }, res => {
      let text = '';
      res.on('data', d => { text += d; });
      res.on('end', () => resolve({ code: res.statusCode, h: res.headers, text }));
    });
    req.on('error', reject);
    req.setTimeout(8000, () => req.destroy(new Error('no answer')));
    req.end(body);
  });
}
const J = { 'content-type': 'application/json', origin: 'https://network.example' };
const jar = r => (r.h['set-cookie'] || []).map(c => c.split(';')[0]).filter(c => !c.endsWith('=')).join('; ');

async function start() {
  const r = await call('GET', '/auth/start');
  const u = new URL(r.h.location);
  idpState.nonce = u.searchParams.get('nonce');
  return { r, u, pre: jar(r), state: u.searchParams.get('state') };
}
async function login(user) {
  if (user) idpState.user = user;
  const s = await start();
  const r = await call('GET', `/auth/callback?code=c&state=${s.state}`, { cookie: s.pre });
  return { r, cookie: jar(r) };
}

test('sign-in works and sends PKCE, state, nonce and the encoded secret', async () => {
  const s = await start();
  for (const k of ['state', 'nonce', 'code_challenge']) assert.ok(s.u.searchParams.get(k).length >= 43, k);
  assert.equal(s.u.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(s.u.searchParams.get('redirect_uri'), 'https://network.example/auth/callback');
  const r = await call('GET', `/auth/callback?code=c&state=${s.state}`, { cookie: s.pre });
  assert.equal(r.h.location, '/');
  const verifier = idpState.token.body.get('code_verifier');
  assert.equal(crypto.createHash('sha256').update(verifier).digest('base64url'), s.u.searchParams.get('code_challenge'));
  assert.equal(Buffer.from(idpState.token.auth.slice(6), 'base64').toString(), 'xnet:s3cret%26%3D');
  const set = r.h['set-cookie'].find(c => c.startsWith('__Host-xnet='));
  for (const flag of ['Secure', 'HttpOnly', 'SameSite=Lax', 'Path=/']) assert.ok(set.includes(flag), flag);
  assert.ok(!/Domain/i.test(set));
  assert.equal((await call('GET', '/api/settings', { cookie: jar(r) })).code, 200);
});

const now = () => Date.now() / 1000;
const bad = {
  'wrong issuer': { claims: { iss: 'https://evil.example' } },
  'other client': { claims: { aud: 'other' } },
  'several audiences without azp': { claims: { aud: ['xnet', 'other'] } },
  'no audience': { claims: { aud: undefined } },
  expired: { claims: { exp: now() - 3600 } },
  'no expiry': { claims: { exp: undefined } },
  'expiry as text': { claims: { exp: '9999999999' } },
  'issued in the future': { claims: { iat: now() + 3600 } },
  'wrong nonce': { claims: { nonce: 'x' } },
  'no nonce': { claims: { nonce: undefined } },
  'no subject': { claims: { sub: undefined }, info: { sub: undefined } },
  'userinfo of someone else': { info: { sub: 's2' } },
  'no user name': { info: { preferred_username: '' } },
  'user name with markup': { info: { preferred_username: '<b>x</b>' } },
  'signed by another key': { sign: c => sign(c, { key: other.privateKey }) },
  'unknown key id': { sign: c => sign(c, { header: { alg: 'RS256', kid: 'k2' } }) },
  'alg none': { sign: c => sign(c, { header: { alg: 'none', kid: 'k1' }, raw: () => '' }) },
  'HMAC with the public key': { sign: c => sign(c, { header: { alg: 'HS256', kid: 'k1' }, raw: x => crypto.createHmac('sha256', good.publicKey.export({ type: 'spki', format: 'pem' })).update(x).digest('base64url') }) },
  'another algorithm name on a valid signature': { sign: c => sign(c, { header: { alg: 'PS256', kid: 'k1' } }) },
  'empty signature': { sign: c => sign(c, { raw: () => '' }) },
  'changed after signing': { sign: c => { const [h, , s] = sign(c).split('.'); return `${h}.${b({ ...c, sub: 's1', extra: 1 })}.${s}`; } },
  'not a JWT': { sign: () => 'x' },
  'no ID token': { sign: () => undefined }
};
for (const [name, state] of Object.entries(bad)) {
  test(`refused: ${name}`, async () => {
    Object.assign(idpState, state);
    const { r, cookie } = await login();
    assert.equal(r.h.location, '/login?m=failed');
    assert.ok(!cookie.includes('__Host-xnet='));
    assert.equal(auth.sessions.size, 0);
  });
}

test('refused: other browser, no pre-cookie, unknown state, reused state, provider error', async () => {
  const s = await start();
  assert.equal((await call('GET', `/auth/callback?code=c&state=${s.state}`)).h.location, '/login?m=failed');
  assert.equal((await call('GET', `/auth/callback?code=c&state=${s.state}`, { cookie: s.pre })).h.location, '/login?m=failed'); // burnt by the first try
  const s2 = await start();
  assert.equal((await call('GET', `/auth/callback?code=c&state=${s2.state}`, { cookie: s.pre })).h.location, '/login?m=failed');
  assert.equal((await call('GET', '/auth/callback?code=c&state=x', { cookie: s.pre })).h.location, '/login?m=failed');
  const s3 = await start();
  assert.equal((await call('GET', `/auth/callback?error=access_denied&state=${s3.state}`, { cookie: s3.pre })).h.location, '/login?m=failed');
  const s5 = await start(); // an error wins over a code
  assert.equal((await call('GET', `/auth/callback?error=x&code=c&state=${s5.state}`, { cookie: s5.pre })).h.location, '/login?m=failed');
  const s4 = await start();
  assert.equal((await call('GET', `/auth/callback?code=c&state=${s4.state}`, { cookie: s4.pre })).h.location, '/');
  assert.equal((await call('GET', `/auth/callback?code=c&state=${s4.state}`, { cookie: s4.pre })).h.location, '/login?m=failed');
  assert.equal(auth.sessions.size, 1);
});

test('a provider document of another issuer or with foreign endpoints is refused', async () => {
  for (const doc of [{ issuer: 'https://evil.example' }, { token_endpoint: 'https://evil.example/token' }, { jwks_uri: 'http://127.0.0.1:1/jwks' }]) {
    auth.reset();
    idpState.doc = doc;
    assert.equal((await call('GET', '/auth/start')).h.location, '/login?m=failed', JSON.stringify(doc));
  }
});

const everyRoute = [...fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8').matchAll(/url\.pathname === '(\/(?:api\/[^']+|metrics))'/g)].map(m => m[1]);

test('nothing but the sign-in page works without a session', async () => {
  assert.ok(everyRoute.length > 20);
  for (const p of everyRoute) {
    for (const method of ['GET', 'POST']) {
      const r = await call(method, p, method === 'POST' ? J : {}, method === 'POST' ? '{}' : undefined);
      assert.ok(p === '/metrics' ? r.code === 302 : r.code === 401, `${method} ${p} ${r.code}`);
    }
  }
  for (const p of ['/', '/index.html', '/next/app.js', '/next/app.css', '/assets/logo.png', '/unknown', '/API/settings']) assert.equal((await call('GET', p)).h.location, '/login', p);
  for (const c of ['__Host-xnet=x', '__Host-xnet=', '__Host-xnet=__proto__', 'xnet=1']) assert.equal((await call('GET', '/api/settings', { cookie: c })).code, 401, c);
  assert.equal((await call('GET', '/login')).code, 200);
  assert.equal((await call('GET', '/login.css')).code, 200);
  assert.equal((await call('GET', '/login?m=%3Cscript%3E')).text.includes('<script'), false);
});

test('a role header, another Host or X-Forwarded-Host gives nothing', async () => {
  const { cookie } = await login('someone');
  assert.equal((await call('POST', '/api/settings', { ...J, cookie, 'x-operator-role': 'Administrator' }, '{}')).code, 403);
  assert.equal((await call('GET', '/api/settings', { cookie, host: 'localhost' })).code, 403);
  assert.equal((await call('GET', '/api/settings', { cookie, host: 'evil.example', 'x-forwarded-host': 'network.example' })).code, 403);
  assert.equal((await call('POST', '/api/notifications/read', { ...J, cookie, origin: 'https://evil.example' }, '{}')).code, 403);
});

test('roles come from the directory list and AUTH_ADMINS; unknown and disabled users can only read', async () => {
  for (const [user, role] of [['Lead', 'Administrator'], ['NOC', 'NOC Engineer'], ['hunter', 'Threat Hunter'], ['gone', 'Viewer'], ['odd', 'Viewer'], ['someone', 'Viewer']]) {
    const { cookie } = await login(user);
    const s = JSON.parse((await call('GET', '/api/status', { cookie })).text).session;
    assert.deepEqual([s.role, s.login, s.permissions], [role, true, access.ROLES[role]], user);
  }
});

test('each role can do exactly what it should', async () => {
  const probe = { READ: ['GET', '/api/settings'], AUDIT: ['POST', '/api/notifications/read'], PROBE: ['GET', '/api/ports?target=10.0.0.1&ports=80'], MANAGE: ['POST', '/api/settings'] };
  for (const [user, role] of [['lead', 'Administrator'], ['noc', 'NOC Engineer'], ['hunter', 'Threat Hunter'], ['someone', 'Viewer']]) {
    const { cookie } = await login(user);
    for (const [perm, [method, p]] of Object.entries(probe)) {
      const r = await call(method, p, { ...(method === 'POST' ? J : {}), cookie }, method === 'POST' ? '{}' : undefined);
      assert.equal(r.code === 403, !access.ROLES[role].includes(perm), `${user} ${perm} ${r.code}`);
    }
  }
});

test('every API route is listed with a permission or needs MANAGE', () => {
  const listed = new Set(Object.values(access.ROUTES).flat().map(r => r.split(' ')[1]));
  const manageOnly = ['/api/trustpositif/sync', '/api/email/test', '/api/users/delete'];
  for (const p of everyRoute.filter(x => x.startsWith('/api/'))) assert.ok(listed.has(p) || manageOnly.includes(p), p);
  const need = (m, p) => access.needed(m, new URL(p, 'http://x'));
  for (const p of manageOnly) assert.equal(need('POST', p), 'MANAGE');
  assert.equal(need('POST', '/api/settings'), 'MANAGE');
  assert.equal(need('POST', '/api/users'), 'MANAGE');
  assert.equal(need('DELETE', '/api/settings'), 'MANAGE');
  assert.equal(need('GET', '/api/new'), 'MANAGE');
  assert.equal(need('GET', '/api/bgp/monitor'), 'READ');
  assert.equal(need('GET', '/api/bgp/monitor?fresh=1'), 'AUDIT');
});

test('metrics are not for users, settings problems only for those who can fix them', async () => {
  const lead = (await login('lead')).cookie;
  assert.equal((await call('GET', '/metrics', { cookie: lead })).code, 404);
  assert.ok(Array.isArray(JSON.parse((await call('GET', '/api/status', { cookie: lead })).text).config));
  const noc = (await login('noc')).cookie;
  assert.equal(JSON.parse((await call('GET', '/api/status', { cookie: noc })).text).config, undefined);
});

test('with login on, probes cannot reach internal addresses', async () => {
  const { cookie } = await login('noc');
  for (const t of ['10.0.0.1', '127.0.0.1', '169.254.169.254', '192.168.1.1', '100.64.0.1', '::1', '64:ff9b::a00:1']) {
    for (const p of [`/api/ports?ports=80&target=${t}`, `/api/tcptrace?port=80&target=${t}`, `/api/mtr?target=${t}`]) {
      const r = await call('GET', p, { cookie });
      assert.equal(r.code, 400, `${p} ${r.code}`);
      assert.match(r.text, /Public IP only/);
    }
    assert.equal((await call('POST', '/api/dualtrace', { ...J, cookie }, JSON.stringify({ target: t }))).code, 400, t);
  }
});

test('sessions end: sign-out, 30 minutes idle, 8 hours at most; polling does not extend them', async () => {
  const a = await login('someone');
  assert.equal((await call('POST', '/auth/logout', { ...J, cookie: a.cookie }, '{}')).code, 200);
  assert.equal((await call('GET', '/api/settings', { cookie: a.cookie })).code, 401);
  const { cookie } = await login('someone');
  const s = [...auth.sessions.values()][0];
  s.seen = Date.now() - auth.IDLE_MS + 5000;
  const before = s.seen;
  await call('GET', '/api/notifications', { cookie });
  assert.equal(s.seen, before);
  await call('GET', '/api/settings', { cookie });
  assert.ok(s.seen > before);
  s.created = Date.now() - auth.MAX_MS - 1;
  assert.equal((await call('GET', '/api/settings', { cookie })).code, 401);
  const c = await login('someone');
  [...auth.sessions.values()].pop().seen = Date.now() - auth.IDLE_MS - 1;
  assert.equal((await call('GET', '/api/settings', { cookie: c.cookie })).code, 401);
});

test('the session id is not stored, and another site cannot sign a user out', async () => {
  const { cookie } = await login('someone');
  const id = /__Host-xnet=([^;]+)/.exec(cookie)[1];
  assert.ok(id.length >= 43);
  assert.ok(![...auth.sessions.keys()].includes(id));
  assert.equal((await call('POST', '/auth/logout', { ...J, cookie, origin: 'https://evil.example' }, '{}')).code, 403);
  assert.equal((await call('GET', '/api/settings', { cookie })).code, 200);
});

test('the access log names the user and the action, and holds no secret', async () => {
  const { cookie } = await login('hunter');
  await call('POST', '/api/settings', { ...J, cookie }, '{}');
  const text = fs.readFileSync(access.file(), 'utf8');
  const rows = text.trim().split('\n').map(l => JSON.parse(l));
  assert.ok(rows.some(r => r.user === 'hunter' && r.action === 'sign-in'));
  assert.ok(rows.some(r => r.user === 'hunter' && r.action === 'POST /api/settings' && r.allowed === false));
  for (const s of ['s3cret', /__Host-xnet=([^;]+)/.exec(cookie)[1], 'id_token', 'code=']) assert.ok(!text.includes(s), s);
});

test('fails closed: no login means this machine only, half a configuration does not start', () => {
  const full = { issuer: 'https://login.example', clientId: 'x', secret: 's', publicUrl: 'https://network.example' };
  const none = { issuer: '', clientId: '', secret: '', publicUrl: '' };
  assert.equal(auth.startProblem('127.0.0.1', none), null);
  for (const h of ['0.0.0.0', '::', '10.0.0.5', '', undefined]) assert.ok(auth.startProblem(h, none), String(h));
  assert.equal(auth.startProblem('0.0.0.0', full), null);
  for (const k of Object.keys(full)) assert.match(auth.startProblem('127.0.0.1', { ...full, [k]: '' }), /partly configured/);
  for (const u of ['http://login.example', 'https://login.example/path', 'login.example']) assert.match(auth.startProblem('0.0.0.0', { ...full, issuer: u }), /https/);
  assert.match(auth.startProblem('0.0.0.0', { ...full, publicUrl: 'http://network.example' }), /https/);
});

test('health check answers this machine only and shows nothing', async () => {
  assert.deepEqual([(await call('GET', '/healthz')).code, (await call('GET', '/healthz')).text], [200, 'ok']);
  const out = {};
  await handle({ method: 'GET', url: '/healthz', headers: { host: 'network.example' }, socket: { remoteAddress: '10.0.0.9' } }, { writeHead(c, h) { out.code = c; out.h = h; }, end() {} });
  assert.equal(out.h.Location, '/login');
});
