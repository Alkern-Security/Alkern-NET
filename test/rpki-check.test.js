'use strict';
// "Check RPKI" against a saved baseline: fixed, stopped, open, worse, new, and unknown when a source failed.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-check-'));
process.env.NETOPS_CACHE_DIR = dir;
const check = require('../rpki-check.js');

test.after(() => fs.rmSync(dir, { recursive: true, force: true }));

const W = [{ asn: 'AS64500' }];
const result = over => ({ checkedAt: '2026-11-30T00:00:00Z', vrpReady: true, radarFailed: false, watched: W, failedBlocks: [], alerts: [], hygiene: [], statuses: {}, ...over });
const BASE = result({
  statuses: {
    '192.0.2.0/24|AS64500': 'INVALID',
    '198.51.100.0/24|AS64500': 'NOT_FOUND',
    '203.0.113.0/24|AS64500': 'NOT_FOUND',
    '100.64.0.0/24|AS64500': 'VALID',
    '100.64.1.0/24|AS64500': 'NOT_FOUND'
  },
  alerts: [{ severity: 'leak', prefix: '2001:db8:1::/64', origin: 'AS64500' }, { severity: 'invalid', prefix: '2001:db8:2::/48', origin: 'AS64500' }],
  hygiene: [{ kind: 'typo', prefix: '192.0.2.0/24', asn: 'AS64501' }, { kind: 'loose', prefix: '203.0.113.0/24', asn: 'AS64500' }]
});

test('a result with a failed source is not a baseline', () => {
  assert.equal(check.snapshot(result({ radarFailed: true })), null);
  assert.equal(check.snapshot(result({ vrpReady: false })), null);
  assert.equal(check.snapshot(result({ blockErrors: 1 })), null);
  assert.equal(check.save(result({ radarFailed: true })), null);
});

test('saved and loaded; long-term ROA work is not followed', () => {
  const s = check.save(BASE);
  assert.deepEqual(check.load(), s);
  assert.deepEqual(s.issues, ['typo|192.0.2.0/24|AS64501']);
  assert.deepEqual(s.leaks, ['2001:db8:1::/64|AS64500']);
});

test('fixed, stopped, open, worse, new, unknown', () => {
  const base = check.load();
  const now = result({
    statuses: {
      '192.0.2.0/24|AS64500': 'VALID', // fixed
      '203.0.113.0/24|AS64500': 'NOT_FOUND', // open
      '100.64.0.0/24|AS64500': 'INVALID', // worse
      '100.64.2.0/24|AS64500': 'NOT_FOUND' // new
    },
    failedBlocks: ['100.64.1.0/24'], // 100.64.1.0/24 not checked: unknown, not stopped
    alerts: [{ severity: 'invalid', prefix: '2001:db8:1::/64', origin: 'AS64500' }] // the leak is now widely seen
  });
  const r = check.compare(base, now);
  const of = item => r.rows.filter(x => x.item === item).map(x => `${x.what} ${x.result}`);
  assert.deepEqual(of('192.0.2.0/24 AS64500'), ['route fixed']);
  assert.deepEqual(of('198.51.100.0/24 AS64500'), ['route stopped']);
  assert.deepEqual(of('203.0.113.0/24 AS64500'), ['route open']);
  assert.deepEqual(of('100.64.0.0/24 AS64500'), ['route worse']);
  assert.deepEqual(of('100.64.2.0/24 AS64500'), ['route new']);
  assert.deepEqual(of('100.64.1.0/24 AS64500'), ['route unknown']);
  assert.deepEqual(of('2001:db8:1::/64 AS64500'), ['leak worse']);
  assert.deepEqual(of('2001:db8:2::/48 AS64500'), ['route stopped']);
  assert.deepEqual(of('192.0.2.0/24 AS64501'), ['ROA fixed']);
  assert.equal(r.rows[0].result, 'worse');
  assert.equal(r.done, false);
  assert.equal(r.baselineAt, '2026-11-30T00:00:00Z');
});

test('a source that failed never turns into fixed or stopped', () => {
  const base = check.load();
  const r = check.compare(base, result({ vrpReady: false, radarFailed: true, hygiene: null }));
  assert.equal(r.rows.some(x => x.result === 'fixed' || x.result === 'stopped'), false);
  assert.ok(r.rows.length >= 5);
  assert.ok(r.rows.every(x => x.result === 'unknown'));
  assert.equal(r.done, false);
});

test('everything solved is done', () => {
  const base = check.load();
  const r = check.compare(base, result({
    statuses: { '192.0.2.0/24|AS64500': 'VALID', '198.51.100.0/24|AS64500': 'VALID', '203.0.113.0/24|AS64500': 'VALID', '100.64.0.0/24|AS64500': 'VALID', '100.64.1.0/24|AS64500': 'VALID' }
  }));
  assert.equal(r.done, true);
  assert.equal(r.counts.fixed, 6); // 4 routes, the ROA and the leak
  assert.equal(check.compare(null, result({})), null);
});

test('one run at a time; a failed ROA update is reported, not hidden', async () => {
  let monitors = 0;
  const deps = { status: () => ({ checkedAt: null }), refresh: async () => ({ error: null }), monitor: async () => { monitors++; return { ok: true }; } };
  const a = check.run(deps);
  const b = check.run(deps);
  assert.equal(a, b);
  assert.deepEqual(await a, { ok: true });
  assert.equal(monitors, 1);
  assert.equal(check.state.running, false);
  const failed = await check.run({ ...deps, refresh: async () => ({ error: 'HTTP 503' }) });
  assert.equal(failed, null);
  assert.match(check.state.error, /ROA list not updated: HTTP 503/);
  assert.equal(monitors, 1);
  // A recent export is not downloaded again
  let refreshed = 0;
  await check.run({ ...deps, status: () => ({ checkedAt: new Date().toISOString() }), refresh: async () => { refreshed++; return {}; } });
  assert.equal(refreshed, 0);
  assert.equal(check.state.error, null);
});
