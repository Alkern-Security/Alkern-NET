'use strict';
// bgp.monitor + monitor-state against a fake RIPE Stat and Cloudflare Radar: the whole path, not one layer.

const test = require('node:test');
const assert = require('node:assert/strict');
const https = require('https');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { EventEmitter } = require('events');

process.env.NETOPS_CACHE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-e2e-'));
process.env.CLOUDFLARE_API_TOKEN = 'test';
const intel = require('../intel.js');
const bgp = require('../bgp.js');
const { next } = require('../monitor-state.js');

const V4 = '203.0.113.0/24';
const RADAR_ONLY = '2001:db8:1::/48';
const LEAK = '2001:db8:1::/64'; // longer than /48: a leak, not a missing ROA
let world;
const realGet = https.get;

function answer(url) {
  if (url.includes('announced-prefixes')) return world.announced;
  if (url.includes('asn-neighbours')) return { data: { neighbours: [] } };
  if (url.includes('routing-status')) return { data: { origins: [{ origin: 64500 }], more_specifics: [], less_specifics: [], visibility: { v4: { ris_peers_seeing: 10, total_ris_peers: 10 } }, query_time: '2026-11-30T00:00:00' } };
  if (url.includes('looking-glass')) return world.lg === 'down' ? null : { data: { rrcs: [{ rrc: 'RRC00', peers: (world.lg || []).map(asn => ({ asn_origin: String(asn), prefix: decodeURIComponent(/resource=([^&]+)/.exec(url)[1]) })) }] } };
  if (url.includes('as-overview')) return { data: { holder: 'Test' } };
  if (url.includes('pfx2as')) return world.radar === 'list' ? null : { result: { prefix_origins: world.invalid.map(prefix => ({ prefix, peer_count: 1 })) } };
  if (url.includes('routes/stats')) return { result: { stats: { routes_total: 1, routes_invalid: world.invalid.length } } };
  if (url.includes('api.cloudflare.com')) return { result: null };
  throw new Error(`unexpected request ${url}`);
}

test.before(async () => {
  // A VRP export that covers nothing used here: RPKI counts as checked
  const dir = path.join(process.env.NETOPS_CACHE_DIR, 'rpki');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'rpki.json'), ['{ "asn": 13335, "prefix": "1.1.1.0/24", "maxLength": 24, "ta": "apnic" }', '{ "asn": 64999, "prefix": "198.51.100.0/24", "maxLength": 24, "ta": "apnic" }', '{ "asn": 64500, "prefix": "2001:db8::/32", "maxLength": 48, "ta": "apnic" }', ''].join('\n'));
  await require('../rpki-cloudflare.js').loadFromDisk();
  https.get = (url, options, cb) => {
    const req = new EventEmitter();
    req.setTimeout = () => {};
    req.destroy = () => {};
    setImmediate(() => {
      const down = world.radar === 'down' && url.includes('api.cloudflare.com');
      const body = down ? null : answer(url);
      const res = new EventEmitter();
      res.statusCode = body ? 200 : 500;
      res.resume = () => {};
      cb(res);
      if (body) { res.emit('data', JSON.stringify(body)); res.emit('end'); }
    });
    return req;
  };
});
test.after(() => { https.get = realGet; });

const ANNOUNCED = { data: { prefixes: [{ prefix: V4 }] } };
async function check(prev, w) {
  world = { announced: ANNOUNCED, radar: 'ok', invalid: [RADAR_ONLY], ...w };
  intel.clearCache(() => true);
  return next(prev, await bgp.monitor(['64500']));
}

for (const outage of ['down', 'list']) {
  test(`Radar outage (${outage}): the finding stays, the check is marked, nothing is raised after recovery`, async () => {
    const a = (await check(null, {})).state;
    assert.equal(a.invalid, 1);
    assert.equal(a.radarFailed, false);
    const down = await check(a, { radar: outage });
    assert.equal(down.state.invalid, 1);
    assert.equal(down.state.radarFailed, true);
    const back = await check(down.state, {});
    assert.deepEqual(back.notices, []);
    assert.equal((await check(back.state, { invalid: [] })).state.invalid, 0);
  });
}

for (const [name, announced] of [['empty', { data: { prefixes: [] } }], ['odd', { data: {} }], ['null', { data: null }]]) {
  test(`an ${name} announced-prefixes answer is a failed check, not a withdrawal`, async () => {
    const a = (await check(null, {})).state;
    assert.ok(a.seen[V4]);
    await assert.rejects(check(a, { announced }), /no prefixes/);
  });
}

const INVALID_V4 = '198.51.100.0/24';
const WITH_INVALID = { data: { prefixes: [{ prefix: V4 }, { prefix: INVALID_V4 }] } };

test('a withdrawn prefix still in the two-week list is not an RPKI finding', async () => {
  const live = await check(null, { announced: WITH_INVALID, invalid: [], lg: [64500, 64500, 64999] });
  assert.equal(live.state.invalid, 1);
  // Only the authorised origin announces it now: nothing of ours is invalid
  assert.equal((await check(live.state, { announced: WITH_INVALID, invalid: [], lg: [64999] })).state.invalid, 0);
  assert.equal((await check(live.state, { announced: WITH_INVALID, invalid: [], lg: [] })).state.invalid, 0);
});

test('a looking glass that does not answer keeps the finding and says so', async () => {
  world = { announced: WITH_INVALID, radar: 'ok', invalid: [], lg: 'down' };
  intel.clearCache(() => true);
  const a = (await bgp.monitor(['64500'])).alerts.find(x => x.severity === 'invalid');
  assert.equal(a.prefix, INVALID_V4);
  assert.equal(a.peers, null);
  assert.match(a.note, /Not confirmed/);
});

test('what Radar sees stays a finding even when no RIS peer does', async () => {
  assert.equal((await check(null, { lg: [] })).state.invalid, 1);
});

test('the advice fits the cause', async () => {
  const { note, tooLong } = require('../rpki-findings.js');
  const f = (prefix, peers = 1) => ({ prefix, origin: 'AS64500', peers, sources: [{ kind: 'ris', text: 'RIS' }] });
  const leak = note(f(LEAK), ['AS64500']);
  assert.match(leak, /Filter outbound on AS64500, nothing longer than \/48\. Do not raise the ROA max length/);
  assert.match(leak, /max length is shorter/);
  assert.match(note(f(INVALID_V4, 15), ['AS64500']), /Seen by 15 RIS peers now\. ROA authorises AS64999\. Action: Stop announcing it from AS64500/);
  assert.match(note(f(INVALID_V4), ['AS64500', 'AS64999']), /adds a ROA for AS64500, or the prefix goes back to AS64999/);
  assert.deepEqual(['1.2.3.0/24', '1.2.3.0/25', '2001:db8::/48', '2001:db8::/49'].map(tooLong), [false, true, false, true]);
});

test('a leak few peers see is listed without a notification', async () => {
  const a = (await check(null, { invalid: [] })).state;
  const b = await check(a, { invalid: [LEAK], lg: [] });
  assert.equal(b.state.leaks, 1);
  assert.equal(b.state.invalid, 0);
  assert.deepEqual(b.notices, []);
  // An invalid that appears in the same way does raise a notice
  const c = await check(a, { invalid: [RADAR_ONLY], lg: [] });
  assert.equal(c.state.invalid, 1);
  assert.equal(c.notices.length, 1);
});

test('a leak seen by ten peers or more is an invalid finding with a notification', async () => {
  const a = (await check(null, { invalid: [] })).state;
  const nine = await check(a, { invalid: [LEAK], lg: Array(9).fill(64500) });
  assert.equal(nine.state.leaks, 1);
  const ten = await check(a, { invalid: [LEAK], lg: Array(10).fill(64500) });
  assert.equal(ten.state.leaks, 0);
  assert.equal(ten.state.invalid, 1);
  assert.equal(ten.notices.length, 1);
});

test('the state refuses a check of zero blocks', () => {
  assert.throws(() => next(null, { blocks: 0, alerts: [], checkedAt: '' }), /Nothing to check/);
});
