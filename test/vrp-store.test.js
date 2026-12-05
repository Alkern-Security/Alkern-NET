'use strict';
// The indexed VRP store and the export refresh: what validation stands on.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const https = require('https');
const { PassThrough } = require('stream');
const { EventEmitter } = require('events');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-vrp-'));
process.env.NETOPS_CACHE_DIR = dir;
const { VrpStore, ip6Text, ip4Text } = require('../vrp-store.js');
const { parse } = require('../prefix.js');
const cf = require('../rpki-cloudflare.js');

test('IPv6 text follows RFC 5952', () => {
  assert.equal(ip6Text([0x20010db8, 0, 0, 1]), '2001:db8::1');
  assert.equal(ip6Text([0, 0, 0, 0]), '::');
  assert.equal(ip6Text([0x20010db8, 0x00000001, 0x00010001, 0x00010001]), '2001:db8:0:1:1:1:1:1'); // one zero group stays
  assert.equal(ip6Text([0x20010000, 0x00000001, 0, 1]), '2001:0:0:1::1'); // the longest run is shortened
  assert.equal(ip6Text([0x20010db8, 0, 0x00010000, 1]), '2001:db8::1:0:0:1'); // equal runs: the first one
  assert.equal(ip6Text([0x20010db8, 0, 0, 0]), '2001:db8::');
  assert.equal(ip4Text(0xc0000201), '192.0.2.1');
});

test('IPv4 and IPv6: every covering VRP, shortest first, nothing else', async () => {
  const s = new VrpStore();
  assert.equal(s.add('10.0.0.0/8', 64500, 24, 'apnic'), true);
  s.add('10.1.0.0/16', 64501, 16, 'apnic');
  s.add('10.1.0.0/16', 64502, 24, 'ripe');
  s.add('10.2.0.0/16', 64503, 16, 'apnic');
  s.add('2001:db8::/32', 64500, 48, 'apnic');
  s.add('2001:db8:1::/48', 64504, 48, 'apnic');
  s.add('2001:db8:1:2::/64', 64505, 64, 'apnic');
  assert.equal(s.add('10.0.0.0/8', 64500, 7, 'apnic'), false); // max shorter than the prefix
  assert.equal(s.add('not a prefix', 1, 24, 'apnic'), false);
  await s.finish();
  assert.equal(s.count4, 4);
  assert.equal(s.count6, 3);

  const four = s.covering(parse('10.1.2.0/24'));
  assert.deepEqual(four.map(v => `${v.prefix} ${v.asn} ${v.max} ${v.ta}`), ['10.0.0.0/8 64500 24 apnic', '10.1.0.0/16 64501 16 apnic', '10.1.0.0/16 64502 24 ripe']);
  assert.deepEqual(s.covering(parse('11.0.0.0/24')), []);
  const six = s.covering(parse('2001:db8:1:2::/64'));
  assert.deepEqual(six.map(v => v.prefix), ['2001:db8::/32', '2001:db8:1::/48', '2001:db8:1:2::/64']);
  assert.deepEqual(s.covering(parse('2001:db8:2::/48')).map(v => v.prefix), ['2001:db8::/32']);
  assert.deepEqual(s.ofAsns(new Set([64500])).map(v => v.prefix), ['10.0.0.0/8', '2001:db8::/32']);
});

// ---------- Refresh of the export ----------
const roa = (asn, prefix, max) => `\t\t{ "asn": ${asn}, "prefix": "${prefix}", "maxLength": ${max}, "ta": "apnic" },`;
const exportOf = rows => ['{', '\t"metadata": { "buildtime": "2026-11-30T00:00:00Z" },', '\t"roas": [', ...rows, '\t]', '}'].join('\n');
const FOUR = exportOf([roa(64500, '192.0.2.0/24', 24), roa(64501, '198.51.100.0/24', 24), roa(64502, '203.0.113.0/24', 24), roa(64503, '2001:db8::/32', 48)]);

let reply;
const seen = [];
const realGet = https.get;
test.before(() => {
  https.get = (url, options, cb) => {
    seen.push(options.headers);
    const req = new EventEmitter();
    req.setTimeout = () => {};
    const res = new PassThrough();
    Object.assign(res, { statusCode: reply.code, headers: reply.headers || {} });
    setImmediate(() => { cb(res); res.end(reply.body || ''); });
    return req;
  };
});
test.after(() => { https.get = realGet; fs.rmSync(dir, { recursive: true, force: true }); });

const dataFile = path.join(dir, 'rpki', 'rpki.json');

test('a gzip download is unpacked, loaded and kept with its ETag', async () => {
  reply = { code: 200, headers: { 'content-encoding': 'gzip', etag: '"v1"' }, body: zlib.gzipSync(FOUR) };
  const st = await cf.refresh();
  assert.equal(st.error, null);
  assert.equal(st.vrps, 4);
  assert.equal(seen.at(-1)['Accept-Encoding'], 'gzip');
  assert.equal(cf.validate('192.0.2.0/24', 'AS64500').status, 'VALID');
});

test('304: the cached export stays, only the check time moves', async () => {
  const before = fs.readFileSync(dataFile, 'utf8');
  reply = { code: 304 };
  const st = await cf.refresh();
  assert.equal(seen.at(-1)['If-None-Match'], '"v1"');
  assert.equal(st.error, null);
  assert.equal(st.vrps, 4);
  assert.equal(fs.readFileSync(dataFile, 'utf8'), before);
});

test('a cut download is an error and the old data stays', async () => {
  const before = fs.readFileSync(dataFile, 'utf8');
  const big = exportOf([roa(64500, '192.0.2.0/24', 24), roa(64509, '100.64.0.0/24', 24)]);
  reply = { code: 200, headers: { 'content-length': String(big.length + 500) }, body: big };
  let st = await cf.refresh();
  assert.match(st.error, /incomplete/);
  assert.equal(st.vrps, 4);
  reply = { code: 200, headers: { 'content-encoding': 'gzip' }, body: zlib.gzipSync(FOUR).subarray(0, 40) };
  st = await cf.refresh();
  assert.ok(st.error);
  assert.equal(st.vrps, 4);
  assert.equal(fs.readFileSync(dataFile, 'utf8'), before);
  assert.equal(cf.validate('192.0.2.0/24', 'AS64500').status, 'VALID');
});

test('an export far smaller than the last one is refused', async () => {
  reply = { code: 200, headers: { 'content-encoding': 'gzip', etag: '"v2"' }, body: zlib.gzipSync(exportOf([roa(64500, '192.0.2.0/24', 24)])) };
  const st = await cf.refresh();
  assert.match(st.error, /Export refused: 1 VRPs, 4 before/);
  assert.equal(st.vrps, 4);
  assert.equal(cf.validate('198.51.100.0/24', 'AS64501').status, 'VALID'); // not turned into NOT FOUND
});

test('HTTP errors are errors', async () => {
  reply = { code: 503 };
  const st = await cf.refresh();
  assert.match(st.error, /HTTP 503/);
  assert.equal(st.ready, true);
});
