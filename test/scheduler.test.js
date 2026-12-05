'use strict';
// Background automation: settings validation, watchlist, and notifications only on new findings.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-sched-'));
process.env.NETOPS_CACHE_DIR = dir;
const scheduler = require('../scheduler.js');

test('settings keep defaults and reject out-of-range values', () => {
  assert.deepEqual(scheduler.getSettings().autoPorts, [80, 443]);
  assert.ok(scheduler.saveSettings({ monitorIntervalMin: 5 }).error);
  assert.ok(scheduler.saveSettings({ autoPorts: '80,70000' }).error);
  const ok = scheduler.saveSettings({ autoPorts: '443, 22', monitorIntervalMin: 30 });
  assert.deepEqual(ok.settings.autoPorts, [443, 22]);
  assert.equal(scheduler.getSettings().monitorIntervalMin, 30);
});

test('watchlist accepts IPs and domains only, without duplicates', () => {
  assert.ok(scheduler.addWatch('not a target!').error);
  scheduler.addWatch('1.32.210.66');
  scheduler.addWatch('1.32.210.66');
  scheduler.addWatch('Detik.com');
  assert.deepEqual(scheduler.getWatchlist().map(w => w.target), ['1.32.210.66', 'detik.com']);
  scheduler.removeWatch('detik.com');
  assert.equal(scheduler.getWatchlist().length, 1);
});

test('scheduled monitor notifies only on findings that were not there before', async () => {
  let alerts = [{ severity: 'invalid', prefix: '1.32.216.0/24', origin: 'AS64611', note: 'x' }];
  scheduler.start({
    monitorAsns: ['64611'],
    clearMonitorCache: () => {},
    monitor: async () => ({ checkedAt: new Date().toISOString(), alerts }),
    runAudit: async () => ({ status: 200, body: { changes: [] } })
  });

  await scheduler.runMonitor(); // first run sets the baseline: no notification
  assert.equal(scheduler.status().unread, 0);
  assert.equal(scheduler.status().monitor.invalid, 1);

  await scheduler.runMonitor(); // same findings again: still nothing
  assert.equal(scheduler.status().unread, 0);

  alerts = [...alerts, { severity: 'unknown', prefix: '1.33.155.0/24', origin: 'AS64500', note: 'y' }];
  await scheduler.runMonitor(); // one new finding
  assert.equal(scheduler.status().unread, 1);
  assert.match(scheduler.status().notifications[0].title, /1.33.155.0\/24/);

  scheduler.markAllRead();
  assert.equal(scheduler.status().unread, 0);
});

test('watchlist run notifies when an audit differs from the previous one', async () => {
  scheduler.start({
    monitorAsns: [],
    clearMonitorCache: () => {},
    monitor: async () => ({ checkedAt: new Date().toISOString(), alerts: [] }),
    runAudit: async () => ({ status: 200, body: { changes: [{ field: 'rpki', from: 'VALID', to: 'INVALID' }] } })
  });
  await scheduler.runWatchlist();
  assert.equal(scheduler.status().unread, 1);
  assert.match(scheduler.status().notifications[0].detail, /rpki/);
  assert.ok(scheduler.getWatchlist()[0].lastAudit);
  fs.rmSync(dir, { recursive: true, force: true });
});
