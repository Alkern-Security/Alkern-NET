'use strict';
// An error is never a zero, a clean result or a change.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-int-'));
process.env.NETOPS_CACHE_DIR = dir;
const scheduler = require('../scheduler.js');
const history = require('../history.js');
const prefix = require('../prefix.js');

const V4 = '203.0.113.0/24';
const V6 = '2001:db8::/32';
const alert = { severity: 'unknown', prefix: V4, origin: 'AS64501', block: V4, note: 'x' };
let answer;
scheduler.start({
  monitorAsns: ['64500'],
  clearMonitorCache() {},
  runAudit: async () => ({ status: 200, body: {} }),
  monitor: async () => {
    if (answer.boom) throw new Error('down');
    return { checkedAt: new Date().toISOString(), blocks: 2, blockErrors: 0, failedBlocks: [], alerts: [], vrpReady: true, seen: {}, ...answer };
  }
});
const run = async r => { answer = r; await scheduler.runMonitor(); return scheduler.status().monitor; };
const titles = () => scheduler.getNotifications().map(n => n.title);

test('a fully failed check keeps the findings, reports once and raises nothing again after recovery', async () => {
  await run({ alerts: [alert] });
  const failed = await run({ blockErrors: 2, failedBlocks: [V4, V6] });
  assert.match(failed.error, /None of the 2 blocks/);
  assert.equal(failed.unknown, 1);
  await run({ boom: true });
  assert.equal(titles().filter(t => /check failed/.test(t)).length, 1);
  const back = await run({ alerts: [alert] });
  assert.equal(back.error, null);
  assert.equal(back.newCount, 0);
});

test('a failed block carries its finding; a checked block clears it', async () => {
  const partial = await run({ blockErrors: 1, failedBlocks: [V4] });
  assert.equal(partial.unknown, 1);
  assert.equal(partial.notChecked, 1);
  assert.equal((await run({})).unknown, 0);
});

test('RPKI-invalid findings survive a missing VRP export', async () => {
  const inv = { ...alert, severity: 'invalid' };
  await run({ alerts: [inv] });
  assert.equal((await run({ vrpReady: false })).invalid, 1);
  assert.equal((await run({ alerts: [inv] })).newCount, 0);
  await run({});
});

test('a known downstream stays one when the neighbour lookup fails', async () => {
  await run({ alerts: [{ ...alert, severity: 'downstream' }] });
  const m = await run({ alerts: [alert], neighboursFailed: true });
  assert.equal(m.unknown, 0);
  assert.equal(m.newCount, 0);
  await run({});
});

test('a withdrawn prefix notifies once, and not while its block could not be checked', async () => {
  await run({ seen: { [V4]: 1, [V6]: 1 } });
  assert.equal((await run({ blockErrors: 1, failedBlocks: [V4], seen: { [V6]: 1 } })).newCount, 0);
  assert.deepEqual((await run({ seen: { [V6]: 1 } })).withdrawn, [V4]);
  assert.match(titles()[0], /1 prefix withdrawn/);
  assert.equal((await run({ seen: { [V6]: 1 } })).newCount, 0);
});

test('visibility loss notifies once, also after a slow decline', async () => {
  await run({ seen: { [V4]: 1, [V6]: 1 } });
  assert.equal((await run({ seen: { [V4]: 0.7, [V6]: 1 } })).newCount, 0);
  assert.equal((await run({ seen: { [V4]: 0.3, [V6]: 1 } })).newCount, 1);
  assert.match(titles()[0], /Visibility loss/);
  assert.equal((await run({ seen: { [V4]: 0.3, [V6]: 1 } })).newCount, 0);
});

const rec = {
  target: 'd.example', resolvedIp: '203.0.113.1', asn: 'AS64500', prefix: V4, rpki: 'VALID', trustPositif: 'CLEAN',
  rDns: 'a.example', dnsblErrors: [], bgpError: false
};

test('a failed BGP lookup is not a change; a real withdrawal is', () => {
  const gone = { ...rec, asn: 'UNKNOWN', prefix: null, rpki: 'UNKNOWN' };
  assert.deepEqual(history.diff(rec, { ...gone, bgpError: true }), []);
  assert.deepEqual(history.diff(rec, gone).map(c => c.field), ['asn', 'prefix']);
});

test('a domain that moved to another IP is compared with its own previous audit', () => {
  const moved = { ...rec, id: 'b', resolvedIp: '198.51.100.1', asn: 'AS64501' };
  fs.writeFileSync(path.join(dir, 'history.jsonl'), `${[{ ...rec, id: 'a' }, moved].map(r => JSON.stringify(r)).join('\n')}\n`);
  assert.deepEqual(history.changesFor(moved).map(c => c.field), ['resolvedIp', 'asn']);
  assert.deepEqual(history.list().records[0].changes.map(c => c.field), ['resolvedIp', 'asn']);
});

test('prefix arithmetic covers IPv4 and IPv6', () => {
  assert.ok(prefix.covers('2400:dc00::/32', '2400:dc00:4005::/48'));
  assert.ok(!prefix.covers('2400:dc00::/32', '2400:dc01::/48'));
  assert.ok(!prefix.covers('0.0.0.0/0', '::/0'));
  assert.deepEqual(prefix.topLevel(['10.0.0.0/8', '10.1.0.0/16', '::/0']), ['10.0.0.0/8', '::/0']);
  assert.equal(prefix.ipToBig('::ffff:1.2.3.4'), prefix.ipToBig('::ffff:102:304'));
  for (const bad of ['1.2.3.0', '1.2.3.0/33', '::/129', 'x/8', '1.2.3.0/8/9']) assert.ok(!prefix.isPrefix(bad), bad);
  for (const ip of ['10.0.0.1', '100.64.0.1', 'fe80::1', '::1', '192.168.1.1', 'nope']) assert.ok(!prefix.isPublicIp(ip), ip);
  assert.ok(prefix.isPublicIp('1.1.1.1') && prefix.isPublicIp('2606:4700::1111'));
});

test('simultaneous lookups share one request, and a failed one is asked again', async () => {
  const { cachedStat } = require('../bgp.js');
  let calls = 0;
  const slow = async () => { calls++; await new Promise(r => setTimeout(r, 20)); if (calls === 1) throw new Error('down'); return 'x'; };
  const both = await Promise.allSettled([cachedStat('share', null, slow), cachedStat('share', null, slow)]);
  assert.deepEqual(both.map(b => b.status), ['rejected', 'rejected']);
  assert.equal(calls, 1);
  assert.deepEqual(await Promise.all([cachedStat('share', null, slow), cachedStat('share', null, slow)]), ['x', 'x']);
  assert.equal(calls, 2);
});

test('a monitor result older than two intervals is stale', async () => {
  answer = { checkedAt: new Date(Date.now() - 3 * 3600 * 1000).toISOString() };
  await scheduler.runMonitor();
  assert.equal(scheduler.status().monitor.stale, true);
  await run({});
  assert.equal(scheduler.status().monitor.stale, false);
});

test('routing context without origin history has no stable verdict', async () => {
  const https = require('https');
  const get = https.get;
  https.get = () => { throw new Error('offline'); };
  try {
    const c = await require('../bgp.js').targetContext(V4, 'AS64500');
    assert.equal(c.verdict, 'unknown');
    assert.equal(c.historyError, 'offline');
    assert.equal(c.upstreamsError, 'offline');
  } finally { https.get = get; }
});
