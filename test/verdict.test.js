'use strict';
// Verdicts shown on every page and in the printed report: green only for a complete check.

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const { pathToFileURL } = require('url');

const load = f => import(pathToFileURL(path.join(__dirname, '..', 'web', 'src', 'lib', f)).href);
const providers = (ok, error, listed = 0) => [
  ...Array(ok).fill({ status: 'OK' }), ...Array(error).fill({ status: 'ERROR' }), ...Array(listed).fill({ status: 'LISTED' })];

test('DNSBL is green only when every list answered', async () => {
  const { dnsblVerdict, dnsblRecordVerdict } = await load('verdict.ts');
  assert.deepEqual(dnsblVerdict({ providers: providers(28, 0) }), { text: 'CLEAN', tone: 'good' });
  assert.deepEqual(dnsblVerdict({ providers: providers(24, 4) }), { text: 'CLEAN ON 24 OF 28', tone: 'warn' });
  assert.deepEqual(dnsblVerdict({ providers: providers(0, 28) }), { text: 'NOT CHECKED', tone: 'warn' });
  assert.deepEqual(dnsblVerdict({ providers: providers(20, 7, 1) }), { text: '1 LISTED', tone: 'bad' });
  assert.deepEqual(dnsblVerdict({ providers: [...providers(26, 0), { status: 'POLICY' }] }), { text: 'CLEAN, 1 POLICY', tone: 'good' });
  assert.equal(dnsblVerdict(null).tone, 'neutral');
  assert.equal(dnsblRecordVerdict({ dnsblListed: [], dnsblErrors: ['a'] }).tone, 'warn'); // record without counts
  assert.equal(dnsblRecordVerdict({ dnsblListed: [], dnsblErrors: [], dnsblChecked: 28, dnsblTotal: 28 }).tone, 'good');
});

test('routing is green only with an origin history', async () => {
  const { routingVerdict, routingText } = await load('verdict.ts');
  assert.equal(routingVerdict({ verdict: 'stable' }).tone, 'good');
  assert.equal(routingVerdict({ verdict: 'conflict' }).tone, 'bad');
  assert.deepEqual(routingVerdict({ verdict: 'unknown', historyError: 'x' }), { text: 'ERROR', tone: 'warn' });
  assert.deepEqual(routingVerdict({ verdict: 'unknown' }), { text: 'NO HISTORY', tone: 'warn' });
  assert.match(routingText({ verdict: 'unknown', historyError: 'timeout' }), /timeout/);
});
