'use strict';
// DEMO=1: the main pages get full results from demo.js while every way out of this process is blocked.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { Readable } = require('stream');

process.env.DEMO = '1';
process.env.NETOPS_CACHE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-demo-'));

// Blocked before the app loads (intel.js keeps its own reference to spawn): any attempt is recorded and fails
const attempts = [];
const block = what => function blocked() {
  attempts.push(what);
  throw new Error(`Blocked in this test: ${what}`);
};
const net = require('net');
const tls = require('tls');
const dgram = require('dgram');
const dns = require('dns');
const childProcess = require('child_process');
net.Socket.prototype.connect = block('TCP connect');
tls.connect = block('TLS connect');
dgram.Socket.prototype.send = block('UDP send');
for (const m of [require('http'), require('https')]) { m.request = block('HTTP request'); m.get = block('HTTP request'); }
globalThis.fetch = block('fetch');
for (const k of ['lookup', 'resolve', 'resolve4', 'resolve6', 'resolveTxt', 'resolveMx', 'resolveNs', 'resolveCaa', 'reverse']) {
  dns[k] = block(`DNS ${k}`);
  dns.promises[k] = block(`DNS ${k}`);
  dns.promises.Resolver.prototype[k] = block(`DNS ${k}`);
}
for (const k of ['spawn', 'exec', 'execFile', 'fork']) childProcess[k] = block(k);

const { handle } = require('../server.js');
const rpki = require('../rpki-cloudflare.js');

function call(method, url, body) {
  const req = Readable.from(body === undefined ? [] : [JSON.stringify(body)]);
  Object.assign(req, {
    method, url, socket: { remoteAddress: '127.0.0.1' },
    headers: { host: 'localhost:3500', ...(body === undefined ? {} : { 'content-type': 'application/json', origin: 'http://localhost:3500' }) }
  });
  return new Promise(resolve => {
    let code = 0;
    let out = '';
    const res = {
      headersSent: false,
      writeHead(c) { code = c; this.headersSent = true; },
      setHeader() {},
      write(d) { out += d; },
      end(d) {
        if (d) out += d;
        let json = null;
        try { json = JSON.parse(out); } catch { /* event stream or text */ }
        resolve({ code, json, text: out });
      }
    };
    handle(req, res);
  });
}

test.before(() => rpki.refresh());
test.after(() => assert.deepEqual(attempts, [], 'nothing may leave the process in demo mode'));

test('status says demo and shows the sample host, never the real one', async () => {
  const r = await call('GET', '/api/status');
  assert.equal(r.code, 200);
  assert.equal(r.json.demo.target, '1.32.210.66');
  assert.equal(r.json.session.login, false);
  assert.equal(r.json.host.egressIp, '1.33.155.137');
  assert.equal(r.json.host.lanIp, '192.168.10.24');
  assert.deepEqual(r.json.config, []);
});

test('audit of the demo target: BGP, both RPKI validators, DNSBL and TrustPositif', async () => {
  const r = await call('GET', '/api/audit?target=1.32.210.66');
  assert.equal(r.code, 200);
  const a = r.json;
  assert.equal(a.rDns, 'web-01.acme.example.net');
  assert.equal(a.bgp.asn, 'AS64500');
  assert.equal(a.bgp.prefix, '1.32.210.0/24');
  assert.equal(a.rpki.ripe.status, 'VALID');
  assert.equal(a.rpki.cloudflare.status, 'VALID');
  assert.ok(a.rpki.relatedPrefixes.length >= 2);
  assert.equal(a.blacklist.complete, true);
  assert.equal(a.blacklist.listedCount, 1);
  assert.equal(a.trustPositif.status, 'CLEAN');
  assert.ok(Object.values(a.sources).every(s => s.status === 'ok'), JSON.stringify(a.sources));
});

test('a domain resolves and the streamed audit ends with done', async () => {
  const r = await call('GET', '/api/audit/stream?target=acme.example.net');
  assert.match(r.text, /event: done/);
  assert.match(r.text, /"resolvedIp":"1\.32\.210\.66"/);
});

test('routing context, looking glass and BGP monitor', async () => {
  const ctx = await call('GET', '/api/bgp/context?prefix=1.32.210.0/24&asn=AS64500');
  assert.equal(ctx.json.verdict, 'stable');
  assert.ok(ctx.json.upstreams.length && ctx.json.originHistory.length);
  const lg = await call('GET', '/api/lookingglass?prefix=1.32.210.0/24');
  assert.ok(lg.json.routes.length > 3);
  const m = await call('GET', '/api/bgp/monitor');
  assert.equal(m.json.configured, true);
  assert.equal(m.json.vrpReady, true);
  assert.deepEqual([...new Set(m.json.alerts.map(x => x.severity))].sort(), ['downstream', 'leak', 'unknown']);
  assert.ok(m.json.hygiene.length);
  assert.ok(m.json.compare.rows.length, 'compared with the sample baseline');
});

test('probes: tracert, Globalping MTR, TCP and the dual-view trace', async () => {
  const local = await call('GET', '/api/mtr?target=1.32.210.66&vantage=local');
  assert.equal(local.json.mode, 'LIVE_MEASUREMENT');
  assert.equal(local.json.hops.at(-1).ip, '1.32.210.66');
  const remote = await call('GET', '/api/mtr?target=1.32.210.66&vantage=aws');
  assert.equal(remote.json.mode, 'GLOBALPING_MTR');
  const tcp = await call('GET', '/api/tcptrace?target=1.32.210.66&port=443&vantage=google');
  assert.equal(tcp.json.status, 'REACHED');
  const ports = await call('GET', '/api/ports?target=1.32.210.66&ports=80,22');
  assert.deepEqual(ports.json.ports.map(p => p.status), ['OPEN', 'FILTERED']);
  const dual = await call('POST', '/api/dualtrace', { target: '1.32.210.66' });
  assert.equal(dual.json.inbound.status, 'COMPLETE');
  assert.equal(dual.json.comparison.symmetric, false);
  assert.equal(dual.json.path.peering.label, 'Harbor IX');
});

test('lookups, NOC request checks and the other pages', async () => {
  for (const [kind, target] of [['registration', '1.32.210.66'], ['asn', 'AS64500'], ['domain', 'acme.example.net'], ['dns', 'acme.example.net'], ['ooni', 'acme.example.net'], ['bulk', '1.32.210.66 1.33.155.137']]) {
    const r = await call('POST', '/api/lookup', { kind, target });
    assert.equal(r.code, 200, kind);
    assert.ok(!JSON.stringify(r.json).includes('"status":"error"'), `${kind}: ${r.text.slice(0, 300)}`);
  }
  assert.equal((await call('GET', '/api/request/reputation?target=1.32.212.6')).json.dnsbl.clean, false);
  const ports = await call('POST', '/api/request/ports', { targets: 'acme.example.net', ports: '443' });
  assert.equal(ports.json.rows[0].addresses[0].ports[0].status, 'OPEN');
  assert.ok((await call('GET', '/api/cloudflare/pop')).json.results.every(x => x.pop));
  assert.equal((await call('GET', '/api/cloudflare/radar?asn=AS64500')).json.hijacks.events.length, 1);
  assert.equal((await call('GET', '/api/trustpositif/status')).json.synced, true);
  assert.ok((await call('GET', '/api/history')).json.total >= 6);
  assert.equal((await call('POST', '/api/email/test', {})).code, 400);
});
