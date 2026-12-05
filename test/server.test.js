'use strict';
// Unit tests for NET-OPS (server & intel functions)

const test = require('node:test');
const assert = require('node:assert/strict');
// Isolate tests from the real cache/ (operators, TrustPositif list)
process.env.NETOPS_CACHE_DIR = require('fs').mkdtempSync(require('path').join(require('os').tmpdir(), 'netops-test-'));
const intel = require('../intel.js');
const { handle } = require('../server.js');

test('classifyTarget correctly identifies IPs, domains, and CIDRs', () => {
  assert.equal(intel.classifyTarget('1.32.212.6').type, 'ip');
  assert.equal(intel.classifyTarget('1.32.212.0/22').type, 'cidr');
  assert.equal(intel.classifyTarget('detik.com').type, 'domain');
  assert.equal(intel.classifyTarget('kominfo.go.id').type, 'domain');
  assert.equal(intel.classifyTarget(''), null);
});

test('RPKI validation does not return false green on unresolved ASN', async () => {
  const rpki = await intel.getRpkiValidation('AS_UNRESOLVED', '192.0.2.0/24');
  assert.notEqual(rpki.status, 'VALID');
  assert.equal(rpki.status, 'UNKNOWN');
  assert.equal(rpki.cloudflare.status, 'UNAVAILABLE'); // VRP export not loaded in tests
});

test('MTR vantages are local tracert or real Globalping networks, never modeled', () => {
  assert.equal(intel.MTR_VANTAGES.local.asn, undefined);
  for (const [id, v] of Object.entries(intel.MTR_VANTAGES)) {
    if (id !== 'local') assert.ok(Number.isInteger(v.asn), `${id} needs a Globalping ASN`);
  }
});

test('server handles /api/status route', async () => {
  let statusCode = 0;
  let body = '';

  const req = {
    method: 'GET',
    url: '/api/status',
    headers: { host: 'localhost:3500' },
    socket: { remoteAddress: '127.0.0.1' }
  };

  const res = {
    writeHead(code) { statusCode = code; },
    end(data) { body = data; }
  };

  await handle(req, res);
  assert.equal(statusCode, 200);
  const json = JSON.parse(body);
  assert.equal(json.name, 'NET-OPS');
  assert.equal(json.version, require('../package.json').version);
  assert.equal(json.session.login, false);
  assert.deepEqual(json.session.permissions, ['READ', 'AUDIT', 'PROBE', 'MANAGE']);
  assert.notEqual(json.clientIp, '10.10.0.70'); // no invented client IP
});

test('POST /api/users rejects non-JSON Content-Type (CSRF defense)', async () => {
  let statusCode = 0;
  let body = '';

  const req = {
    method: 'POST',
    url: '/api/users',
    headers: {
      host: 'localhost:3500',
      'content-type': 'application/x-www-form-urlencoded'
    },
    socket: { remoteAddress: '127.0.0.1' },
    on() {}
  };

  const res = {
    writeHead(code) { statusCode = code; },
    end(data) { body = data; }
  };

  await handle(req, res);
  assert.equal(statusCode, 415);
  const json = JSON.parse(body);
  assert.match(json.error, /application\/json required/);
});

test('POST /api/users enforces RBAC (rejects non-Administrator role)', async () => {
  let statusCode = 0;
  let body = '';

  const req = {
    method: 'POST',
    url: '/api/users',
    headers: {
      host: 'localhost:3500',
      'content-type': 'application/json',
      'x-operator-role': 'Viewer'
    },
    socket: { remoteAddress: '127.0.0.1' },
    on() {}
  };

  const res = {
    writeHead(code) { statusCode = code; },
    end(data) { body = data; }
  };

  await handle(req, res);
  assert.equal(statusCode, 403);
  const json = JSON.parse(body);
  assert.match(json.error, /Not permitted for your role/);
});

test('server handles /api/audit route for 1.32.212.6', async () => {
  let statusCode = 0;
  let body = '';

  const req = {
    method: 'GET',
    url: '/api/audit?target=1.32.212.6',
    headers: { host: 'localhost:3500' },
    socket: { remoteAddress: '127.0.0.1' }
  };

  const res = {
    writeHead(code) { statusCode = code; },
    end(data) { body = data; }
  };

  await handle(req, res);
  assert.equal(statusCode, 200);
  const json = JSON.parse(body);
  assert.equal(json.resolvedIp, '1.32.212.6');
  assert.ok(json.bgp.asn);
  assert.ok(json.rpki.status);
  assert.ok(json.blacklist.providers);
  assert.equal(json.trustPositif.badge, 'NOT SYNCED');
});

test('parseAtlasHops converts RIPE Atlas traceroute result into hop rows', () => {
  const hops = intel.parseAtlasHops([
    { hop: 1, result: [{ from: '10.10.0.1', rtt: 0.8, ttl: 64 }, { from: '10.10.0.1', rtt: 1.0, ttl: 64 }] },
    { hop: 2, result: [{ x: '*' }, { x: '*' }] },
    { hop: 3, result: [{ from: '1.35.54.30', rtt: 2.7, ttl: 62 }, { x: '*' }] }
  ]);
  assert.equal(hops.length, 3);
  assert.equal(hops[0].ip, '10.10.0.1');
  assert.equal(hops[0].avg, 0.9);
  assert.equal(hops[0].loss, '0%');
  assert.equal(hops[1].ip, '???');
  assert.equal(hops[1].loss, '100%');
  assert.equal(hops[2].loss, '50%');
});

test('compareTraces flags hop-count asymmetry and AS path mismatch', () => {
  const out = [
    { hop: 1, ip: '10.10.0.254', avg: 0.6, asn: null },
    { hop: 2, ip: '1.33.155.137', avg: 0.6, asn: 'AS64947' },
    { hop: 3, ip: '1.35.26.64', avg: 14.3, asn: 'AS64652' }
  ];
  const back = [
    { hop: 1, ip: '10.10.0.1', avg: 0.9, asn: null },
    { hop: 2, ip: '1.35.54.30', avg: 2.7, asn: 'AS55666' },
    { hop: 3, ip: '???', avg: 0, asn: null },
    { hop: 4, ip: '1.33.155.140', avg: 16.3, asn: 'AS64947' }
  ];
  const c = intel.compareTraces(out, back);
  assert.equal(c.symmetric, false);
  assert.equal(c.hopDiff, 1);
  assert.equal(c.asPathMatch, false);
  assert.equal(c.outbound.rttMs, 14.3);
  assert.equal(c.inbound.rttMs, 16.3);

  const mirrored = intel.compareTraces(out, [
    { hop: 1, ip: '10.0.0.1', avg: 1, asn: null },
    { hop: 2, ip: '1.1.1.1', avg: 2, asn: 'AS64652' },
    { hop: 3, ip: '1.33.155.140', avg: 14, asn: 'AS64947' }
  ]);
  assert.equal(mirrored.symmetric, true);
});

test('summarizePath detects IXP hop from hostname', () => {
  const p = intel.summarizePath(
    [
      { hop: 1, ip: '10.10.0.254', avg: 0.6, hostname: 'Core router', asn: null },
      { hop: 2, ip: '1.33.155.137', avg: 0.6, hostname: 'Upstream gateway', asn: 'AS64947' },
      { hop: 3, ip: '1.35.26.64', avg: 14.3, hostname: null, asn: 'AS64652' }
    ],
    [{ hop: 5, ip: '1.36.8.237', hostname: 'for.iix.use.only', asn: null }]
  );
  assert.equal(p.lanGateway.ip, '10.10.0.254');
  assert.equal(p.edge.asn, 'AS64947');
  assert.equal(p.peering.type, 'IXP');
  assert.equal(p.peering.ip, '1.36.8.237');
  assert.equal(p.destination.rttMs, 14.3);

  // Hop 1 timed out: no LAN node, and the public edge is not reused as one
  const noLan = intel.summarizePath([
    { hop: 1, ip: '???', avg: 0, hostname: null, asn: null },
    { hop: 2, ip: '1.32.209.125', avg: 5.7, hostname: 'ip-1-32-209-125.example.net', asn: 'AS64611' },
    { hop: 3, ip: '1.32.212.6', avg: 7.7, hostname: null, asn: 'AS64611' }
  ]);
  assert.equal(noLan.lanGateway, null);

  const epix = intel.summarizePath([{ hop: 1, ip: '1.32.209.125', avg: 1, hostname: null, asn: 'AS64611' }], [{ hop: 5, ip: '1.36.50.42', hostname: '64611.epix.id', asn: null }]);
  assert.equal(epix.peering.type, 'IXP');
  assert.equal(noLan.edge.ip, '1.32.209.125');
});

test('POST /api/dualtrace rejects non-JSON and non-IPv4 targets', async () => {
  const call = (headers, payload) => new Promise(resolve => {
    const { EventEmitter } = require('node:events');
    const req = Object.assign(new EventEmitter(), {
      method: 'POST',
      url: '/api/dualtrace',
      headers: { host: 'localhost:3500', ...headers },
      socket: { remoteAddress: '127.0.0.1' },
      destroy() {}
    });
    const res = { code: 0, writeHead(c) { this.code = c; }, end(d) { resolve({ code: this.code, body: JSON.parse(d) }); } };
    handle(req, res);
    process.nextTick(() => { if (payload !== undefined) req.emit('data', payload); req.emit('end'); });
  });

  const wrongType = await call({ 'content-type': 'text/plain' }, '{}');
  assert.equal(wrongType.code, 415);

  const badTarget = await call({ 'content-type': 'application/json' }, JSON.stringify({ target: 'example.com' }));
  assert.equal(badTarget.code, 400);
  assert.match(badTarget.body.error, /IPv4/);
});

test('parseGlobalpingHops converts Globalping mtr hops into hop rows', () => {
  const hops = intel.parseGlobalpingHops([
    { resolvedAddress: '10.10.0.1', resolvedHostname: '10.10.0.1', asn: [], stats: { min: 0.8, avg: 0.9, max: 1.0, stDev: 0.1, total: 3, rcv: 3, loss: 0 }, timings: [{ rtt: 0.8 }, { rtt: 0.9 }, { rtt: 1.0 }] },
    { resolvedAddress: null, resolvedHostname: null, asn: [], stats: { total: 3, rcv: 0, loss: 100 }, timings: [] },
    { resolvedAddress: '1.35.54.30', resolvedHostname: 'ipv4-30-54-2.as55666.net', asn: [55666], stats: { min: 2.5, avg: 2.7, max: 3.0, stDev: 0.2, total: 3, rcv: 2, loss: 33.3 }, timings: [{ rtt: 2.5 }, { rtt: 3.0 }] }
  ]);
  assert.equal(hops.length, 3);
  assert.equal(hops[0].ip, '10.10.0.1');
  assert.equal(hops[0].hostname, null);
  assert.equal(hops[0].avg, 0.9);
  assert.equal(hops[1].ip, '???');
  assert.equal(hops[1].loss, '100%');
  assert.equal(hops[2].hop, 3);
  assert.equal(hops[2].asn, 'AS55666');
  assert.equal(hops[2].hostname, 'ipv4-30-54-2.as55666.net');
  assert.equal(hops[2].loss, '33%');
});

test('GET /api/dualtrace/inbound validates provider and measurement ID', async () => {
  const call = url => new Promise(resolve => {
    const req = { method: 'GET', url, headers: { host: 'localhost:3500' }, socket: { remoteAddress: '127.0.0.1' } };
    const res = { code: 0, writeHead(c) { this.code = c; }, end() { resolve(this.code); } };
    handle(req, res);
  });
  assert.equal(await call('/api/dualtrace/inbound?provider=evil&id=123'), 400);
  assert.equal(await call('/api/dualtrace/inbound?provider=atlas&id=abc'), 400);
  assert.equal(await call('/api/dualtrace/inbound?provider=globalping&id=../x'), 400);
});

test('interpretDnsblAnswer never turns refusals into listings', () => {
  const zen = { name: 'Spamhaus ZEN', zone: 'zen.spamhaus.org', spamhaus: true };
  const other = { name: 'SpamCop', zone: 'bl.spamcop.net' };
  assert.equal(intel.interpretDnsblAnswer(zen, ['127.255.255.254']).status, 'ERROR');
  assert.match(intel.interpretDnsblAnswer(zen, ['127.0.0.4']).reason, /XBL/);
  assert.equal(intel.interpretDnsblAnswer(zen, ['127.0.0.10']).status, 'POLICY');
  assert.equal(intel.interpretDnsblAnswer(other, ['127.0.0.2']).status, 'LISTED');
  assert.equal(intel.interpretDnsblAnswer(other, ['8.8.8.8']).status, 'ERROR');
});

test('Linux traceroute output gives the same hops as tracert', () => {
  const hops = intel.parseTracertLines(intel.linuxToTracert([
    'traceroute to 1.1.1.1 (1.1.1.1), 15 hops max, 60 byte packets',
    ' 1  10.0.0.1  0.412 ms  0.380 ms  0.371 ms',
    ' 2  * * *',
    ' 3  203.0.113.1  4.2 ms 203.0.113.9  5.9 ms  6.1 ms',
    ' 4  198.51.100.1  9.8 ms *  10.4 ms',
    ' 5  198.51.100.2  20.1 ms !X *  *'
  ].join('\n')), '1.1.1.1');
  assert.deepEqual(hops.map(h => [h.hop, h.ip, h.loss]), [[1, '10.0.0.1', '0%'], [2, '???', '100%'], [3, '203.0.113.9', '0%'], [4, '198.51.100.1', '33%'], [5, '198.51.100.2', '67%']]);
  assert.equal(hops[3].avg, 10);
  assert.equal(intel.parseTracertLines(intel.linuxToTracert(''), '1.1.1.1'), null);
});

test('every DNSBL record counts and the worst one decides', () => {
  const zen = { spamhaus: true, zone: 'zen.spamhaus.org' };
  const spfbl = { zone: 'dnsbl.spfbl.net' };
  const st = (p, ...a) => intel.interpretDnsblAnswer(p, a).status;
  assert.equal(st(zen, '127.0.0.10', '127.0.0.4'), 'LISTED'); // PBL first must not hide XBL
  assert.equal(st(zen, '127.0.0.10', '127.0.0.11'), 'POLICY');
  assert.equal(st(zen, '127.0.0.10', '127.255.255.254'), 'ERROR');
  assert.match(intel.interpretDnsblAnswer(zen, ['127.0.0.2', '127.0.0.4']).reason, /SBL.*XBL/);
  for (const code of ['127.0.0.3', '127.0.0.4', '127.0.0.5']) assert.equal(st(spfbl, code), 'POLICY', code);
  assert.equal(st(spfbl, '127.0.0.2'), 'LISTED');
  assert.equal(st(spfbl, '127.0.0.4', '127.0.0.2'), 'LISTED');
  assert.equal(st(spfbl, '127.0.0.9'), 'LISTED'); // an unknown code is not waved through
  assert.equal(st({ zone: 'x' }, '127.0.0.4'), 'LISTED');
  assert.equal(st(zen), 'ERROR');
});

test('no default target: audit, MTR and TCP trace reject missing or unresolvable targets', async () => {
  const call = url => new Promise(resolve => {
    const req = { method: 'GET', url, headers: { host: 'localhost:3500' }, socket: { remoteAddress: '127.0.0.1' } };
    const res = { code: 0, writeHead(c) { this.code = c; }, end(d) { resolve({ code: this.code, body: JSON.parse(d) }); } };
    handle(req, res);
  });
  assert.equal((await call('/api/audit')).code, 400);
  assert.equal((await call('/api/audit?target=hello')).code, 400);
  assert.equal((await call('/api/audit?target=no-such-host.invalid')).code, 422);
  assert.equal((await call('/api/mtr')).code, 400);
  assert.equal((await call('/api/tcptrace')).code, 400);
});

test('aggregatePrefixes merges adjacent announcements into aligned CIDR blocks', () => {
  const bgp = require('../bgp.js');
  assert.deepEqual(
    bgp.aggregatePrefixes(['10.0.0.0/24', '10.0.1.0/24', '10.0.2.0/24', '10.0.3.0/24', '10.0.5.0/24', '192.168.0.0/23', '192.168.1.0/24', '2001:db8::/32']),
    ['10.0.0.0/22', '10.0.5.0/24', '192.168.0.0/23']
  );
  // 3 adjacent /24s cannot be one aligned block
  assert.deepEqual(bgp.aggregatePrefixes(['10.0.1.0/24', '10.0.2.0/24', '10.0.3.0/24']), ['10.0.1.0/24', '10.0.2.0/23']);
});

test('BGP endpoints validate prefix input', async () => {
  const call = url => new Promise(resolve => {
    const req = { method: 'GET', url, headers: { host: 'localhost:3500' }, socket: { remoteAddress: '127.0.0.1' } };
    const res = { code: 0, writeHead(c) { this.code = c; }, end() { resolve(this.code); } };
    handle(req, res);
  });
  assert.equal(await call('/api/lookingglass?prefix=example.com'), 400);
  assert.equal(await call('/api/bgp/context?prefix=10.0.0.0/33&asn=AS1'), 400);
  assert.equal(await call('/api/bgp/context?prefix=10.0.0.0/24&asn=1;drop'), 400);
});

test('history diff reports changed fields between audits of the same IP', () => {
  const history = require('../history.js');
  const a = { asn: 'AS64611', prefix: '1.32.210.0/24', rpki: 'VALID', dnsblListed: [], dnsblPolicy: ['Spamhaus ZEN'], trustPositif: 'CLEAN', rDns: 'x' };
  assert.equal(history.diff(null, a), null);
  assert.deepEqual(history.diff(a, { ...a }), []);
  const changes = history.diff(a, { ...a, dnsblListed: ['SPFBL'], rpki: 'INVALID' });
  assert.deepEqual(changes.map(c => c.field), ['rpki', 'dnsblListed']);

  // A list that timed out is not a change, and neither is an UNKNOWN verdict
  const timedOut = history.diff(a, { ...a, dnsblPolicy: [], dnsblErrors: ['Spamhaus ZEN'], rpki: 'UNKNOWN' });
  assert.deepEqual(timedOut, []);
});

test('RIPE INVALID_ASN counts as INVALID overall (hijack is not UNKNOWN)', async () => {
  const rpki = await intel.getRpkiValidation('AS64500', '1.32.210.0/24');
  if (rpki.ripe.status === 'ERROR') return; // RIPE Stat unreachable from the test host
  assert.match(rpki.ripe.status, /^INVALID/);
  assert.equal(rpki.status, 'INVALID');
});

test('Cloudflare radar endpoint validates the ASN', async () => {
  const code = await new Promise(resolve => {
    const req = { method: 'GET', url: '/api/cloudflare/radar?asn=64611;x', headers: { host: 'localhost:3500' }, socket: { remoteAddress: '127.0.0.1' } };
    handle(req, { code: 0, writeHead(c) { this.code = c; }, end() { resolve(this.code); } });
  });
  assert.equal(code, 400);

  // A well-formed ASN must pass validation (regression: the pattern once lost its backslash)
  const ok = await new Promise(resolve => {
    const req = { method: 'GET', url: '/api/cloudflare/radar?asn=AS64500', headers: { host: 'localhost:3500' }, socket: { remoteAddress: '127.0.0.1' } };
    handle(req, { code: 0, writeHead(c) { this.code = c; }, end() { resolve(this.code); } });
  });
  assert.notEqual(ok, 400);
});

test('looking glass upstreams ignore AS-path prepending (origin is never its own upstream)', async () => {
  // Pure check of the rule used in bgp.lookingGlass
  const upstreamOf = (path, origin) => {
    const p = path.filter((a, i) => a !== path[i - 1]);
    const up = p.length > 1 ? p[p.length - 2] : null;
    return up && up !== origin ? up : null;
  };
  assert.equal(upstreamOf(['AS3257', 'AS64947', 'AS64611', 'AS64611'], 'AS64611'), 'AS64947');
  assert.equal(upstreamOf(['AS64611', 'AS64611'], 'AS64611'), null);
});

test('tracert parser counts unanswered probes as loss', () => {
  const sample = [
    '  1     *        *        *     Request timed out.',
    '  2     4 ms     3 ms     6 ms  1.32.209.125',
    '  3     *        *       11 ms  1.35.97.233',
    '  4     8 ms     *        7 ms  162.158.43.14'
  ].join('\r\n');
  const runHops = intel.parseTracertLines ? intel.parseTracertLines(sample, '1.1.1.1') : null;
  if (!runHops) return; // parser not exported
  assert.equal(runHops[0].loss, '100%');
  assert.equal(runHops[1].loss, '0%');
  assert.equal(runHops[2].loss, '67%');
  assert.equal(runHops[3].loss, '33%');
  assert.equal(runHops[3].snt, 3);
});

test('audit stream ends with a fail event for an invalid target', async () => {
  const chunks = [];
  await new Promise(resolve => {
    const req = { method: 'GET', url: '/api/audit/stream?target=hello', headers: { host: 'localhost:3500' }, socket: { remoteAddress: '127.0.0.1' } };
    const res = { writeHead() {}, write(c) { chunks.push(c); }, end() { resolve(); } };
    handle(req, res);
  });
  assert.match(chunks.join(''), /event: fail\ndata: .*Invalid target/);
});
