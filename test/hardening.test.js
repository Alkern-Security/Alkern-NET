'use strict';
// Request protection over a real socket, Radar and empty-answer handling, notification view, audit source states.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

process.env.NETOPS_CACHE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-hard-'));
const { handle } = require('../server.js');
const { next } = require('../monitor-state.js');
const notifications = require('../notifications.js');
const audit = require('../audit.js');
const L = require('../lookups.js');
const { isPublicIp, isPrefix } = require('../prefix.js');

let server;
let port;
test.before(() => new Promise(r => { server = http.createServer(handle).listen(0, '127.0.0.1', () => { port = server.address().port; r(); }); }));
test.after(() => server.close());

function call(method, p, headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: p, headers: { host: `localhost:${port}`, ...headers } }, res => {
      let text = '';
      res.on('data', d => { text += d; });
      res.on('end', () => resolve({ code: res.statusCode, headers: res.headers, text }));
    });
    req.on('error', reject);
    req.setTimeout(5000, () => req.destroy(new Error('no answer')));
    req.end(body);
  });
}
const own = () => ({ 'content-type': 'application/json', origin: `http://localhost:${port}` });

test('malformed paths get an answer and never stop the server', async () => {
  for (const p of ['//', '///', '//x:y', '/%', '/api/%zz']) assert.ok((await call('GET', p)).code >= 400, p);
  assert.equal((await call('GET', '//evil/api/status')).code, 400);
  assert.equal((await call('GET', '/')).code, 200);
});

test('a handler that throws gives a 500 without details', async () => {
  const scheduler = require('../scheduler.js');
  const real = scheduler.getSettings;
  scheduler.getSettings = () => { throw new Error('secret detail'); };
  try {
    const r = await call('GET', '/api/settings');
    assert.equal(r.code, 500);
    assert.ok(!r.text.includes('secret detail'));
  } finally { scheduler.getSettings = real; }
  assert.equal((await call('GET', '/api/settings')).code, 200);
});

test('null, array and oversized bodies get a 4xx', async () => {
  for (const b of ['null', '[]', '"x"', '{', 'a'.repeat(300000)]) {
    const r = await call('POST', '/api/lookup', own(), b);
    assert.equal(r.code, 400, b.slice(0, 5));
  }
  for (const p of ['/api/settings', '/api/watchlist', '/api/users', '/api/users/delete', '/api/dualtrace', '/api/notifications/read']) {
    const r = await call('POST', p, own(), 'null');
    assert.ok(r.code >= 400 && r.code < 500, `${p} ${r.code}`);
  }
  assert.equal((await call('GET', '/')).code, 200);
});

test('other sites and other local apps cannot call the API, not even with GET', async () => {
  for (const site of ['cross-site', 'same-site']) assert.equal((await call('GET', '/api/settings', { 'sec-fetch-site': site })).code, 403, site);
  assert.equal((await call('GET', '/api/settings', { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' })).code, 403);
  assert.equal((await call('GET', '/metrics', { 'sec-fetch-site': 'cross-site' })).code, 403);
  for (const origin of ['https://evil.example', 'null', 'http://localhost:9999']) {
    assert.equal((await call('POST', '/api/settings', { 'content-type': 'application/json', origin }, '{}')).code, 403, origin);
  }
  assert.equal((await call('GET', '/api/settings', { host: 'evil.example' })).code, 403);
  // Own page, typed address and a link from another site still work
  assert.equal((await call('GET', '/api/settings', { 'sec-fetch-site': 'same-origin' })).code, 200);
  assert.equal((await call('GET', '/', { 'sec-fetch-site': 'none' })).code, 200);
  assert.equal((await call('GET', '/', { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' })).code, 200);
  assert.equal((await call('POST', '/api/settings', own(), '{}')).code, 200);
});

test('JSON means the media type, not a substring', async () => {
  for (const t of ['text/plain', 'text/plain; application/json', 'application/jsonp', '']) {
    for (const p of ['/api/lookup', '/api/settings', '/api/users', '/api/dualtrace', '/api/trustpositif/sync', '/api/bgp/monitor/known']) {
      assert.equal((await call('POST', p, { ...own(), 'content-type': t }, '{}')).code, 415, `${t} ${p}`);
    }
  }
  assert.equal((await call('POST', '/api/settings', { ...own(), 'content-type': 'application/json; charset=utf-8' }, '{}')).code, 200);
});

test('pages carry a content security policy without inline or foreign scripts', async () => {
  const csp = (await call('GET', '/')).headers['content-security-policy'];
  assert.match(csp, /script-src 'self';/);
  assert.match(csp, /default-src 'none'/);
});

const inv = { severity: 'invalid', prefix: '2001:db8:1::/64', origin: 'AS64500', block: 'IPv6', note: '' };
const res = r => ({ checkedAt: new Date().toISOString(), blocks: 1, blockErrors: 0, failedBlocks: [], vrpReady: true, seen: {}, alerts: [], ...r });

test('a Radar outage keeps RPKI-invalid findings and raises nothing afterwards', () => {
  const a = next(null, res({ alerts: [inv] })).state;
  const down = next(a, res({ radarFailed: true })).state;
  assert.equal(down.invalid, 1);
  assert.equal(down.radarFailed, true);
  const back = next(down, res({ alerts: [inv] }));
  assert.equal(back.notices.length, 0);
  assert.equal(next(back.state, res({})).state.invalid, 0);
});

test('several new findings are one notification with their keys', () => {
  const a = next(null, res({})).state;
  const r = next(a, res({ alerts: [inv, { ...inv, prefix: '2001:db8:2::/64' }, { ...inv, severity: 'unknown' }] }));
  assert.deepEqual(r.notices.map(n => n[0]), ['2 RPKI-invalid announcements', 'Unknown origin for 2001:db8:1::/64']);
  assert.equal(r.notices[0][2].length, 2);
});

test('known findings: the first check and an upgrade are known, later ones are new, a returning one is new again', () => {
  const key = 'invalid|2001:db8:1::/64|AS64500';
  assert.deepEqual(next(null, res({ alerts: [inv] })).state.known, [key]);
  assert.deepEqual(next({ keys: [key], findings: [inv] }, res({ alerts: [inv] })).state.known, [key]);
  const empty = next(null, res({})).state;
  assert.deepEqual(next(empty, res({ alerts: [inv] })).state.known, []);
  const gone = next(next(null, res({ alerts: [inv] })).state, res({})).state;
  assert.deepEqual(next(gone, res({ alerts: [inv] })).state.known, []);
});

const old = (id, p, read = false) => ({ id, at: `2026-11-07T10:21:2${id}.000Z`, kind: 'bgp', title: `RPKI-invalid announcement: ${p}`, detail: 'x', read });

test('old notifications are grouped; only those still active count', () => {
  const list = [old('1', '2001:db8:1::/64'), old('2', '2001:db8:2::/64'), old('3', '2001:db8:3::/64')];
  const v = notifications.view(list, ['invalid|2001:db8:2::/64|AS64500']);
  assert.equal(v.length, 1);
  assert.equal(v[0].title, '3 RPKI-invalid announcements');
  assert.deepEqual([v[0].active, v[0].total, v[0].resolved, v[0].read], [1, 3, false, false]);
  assert.deepEqual([notifications.view(list, [])[0].resolved, notifications.view(list, [])[0].read], [true, true]);
  assert.equal(notifications.view(list, null)[0].resolved, false); // no state: nothing can be called resolved
  // A prefix that only starts the same is not the same finding
  assert.equal(notifications.view([old('1', '1.2.3.0/2')], ['invalid|1.2.3.0/24|AS1'])[0].resolved, true);
  assert.ok(notifications.markRead(list, '1').every(n => n.read));
  assert.ok(notifications.markRead(list).every(n => n.read));
  assert.ok(notifications.markRead(list, 'nope').every(n => !n.read));
});

test('notifications that are not findings are never resolved or merged', () => {
  const v = notifications.view([{ id: 'a', at: '2026-11-30T00:00:00Z', kind: 'bgp', title: '1 prefix withdrawn', read: false }, { id: 'b', at: '2026-11-30T00:00:00Z', kind: 'bgp', title: 'BGP Monitor check failed', read: false }], []);
  assert.deepEqual(v.map(n => [n.resolved, n.read]), [[false, false], [false, false]]);
});

test('audit sources: a failed lookup is an error everywhere that depends on it', () => {
  const rpki = { ripe: { status: 'VALID' }, cloudflare: { status: 'VALID' } };
  const dnsbl = { checked: 28, total: 28, complete: true };
  const tp = { clean: true };
  const s = o => audit.sources({ bgpInfo: { prefix: '1.1.1.0/24' }, rpki, dnsbl, trustPositif: tp, ...o });
  assert.deepEqual(Object.values(s({})).map(x => x.status), ['ok', 'ok', 'ok', 'ok', 'ok']);
  assert.deepEqual(Object.values(s({ bgpInfo: { error: 'down', prefix: null } })).slice(0, 3).map(x => x.status), ['error', 'error', 'error']);
  assert.equal(s({ bgpInfo: { prefix: null } }).rpkiRipe.status, 'empty');
  assert.equal(s({ rpki: { ...rpki, ripe: { status: 'UNKNOWN', message: 'x' } } }).rpkiRipe.status, 'error');
  assert.equal(s({ rpki: { ...rpki, cloudflare: { status: 'LOADING', message: 'x' } } }).rpkiCloudflare.status, 'error');
  assert.equal(s({ dnsbl: { checked: 20, total: 28, complete: false } }).dnsbl.status, 'partial');
  assert.equal(s({ dnsbl: { checked: 0, total: 28, complete: false, summary: 'x' } }).dnsbl.status, 'error');
  assert.equal(s({ trustPositif: { clean: null, statusText: 'x' } }).trustPositif.status, 'disabled');
});

test('addresses that carry a private IPv4 are not public', () => {
  for (const ip of ['64:ff9b::a00:1', '2002:a00:1::1', '2001:0:a00:1::', '::ffff:10.0.0.1']) assert.ok(!isPublicIp(ip), ip);
  assert.ok(isPublicIp('2001:4860:4860::8888'));
  assert.ok(!isPrefix('1.2.3.4/024'));
});

test('DNS comparison: a CDN is not suspicious, a block answer is', () => {
  const ok = (name, ...data) => ({ name, status: 'ok', data });
  const cdn = [ok('a', '104.16.1.1'), ok('b', '172.66.1.1'), ok('Cloudflare (HTTPS)', '104.16.2.2')];
  assert.equal(L.compareAnswers([ok('This host', '104.16.1.9'), ...cdn]).state, 'ok');
  assert.match(L.compareAnswers([ok('This host', '1.34.63.185'), ...cdn]).text, /This host gets/);
  assert.match(L.compareAnswers([ok('This host', '127.0.0.1'), ...cdn]).text, /not public from This host/);
  // Every plain resolver rewritten on the way: only DNS over HTTPS shows it
  assert.match(L.compareAnswers([ok('This host', '1.34.63.185'), ok('a', '1.34.63.185'), ok('Cloudflare (HTTPS)', '104.16.2.2')]).text, /HTTPS/);
  assert.equal(L.compareAnswers([{ name: 'This host', status: 'error' }, ...cdn]).state, 'partial');
});
