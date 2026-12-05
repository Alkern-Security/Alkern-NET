'use strict';
// ROA quality: typo, missing, loose, unused, AS0, other.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-roa-'));
process.env.NETOPS_CACHE_DIR = dir;
const cf = require('../rpki-cloudflare.js');
const { audit, looksLikeTypo, issueKey } = require('../roa-audit.js');

test.after(() => fs.rmSync(dir, { recursive: true, force: true }));

test('typo: one digit wrong, missing, extra, or two neighbours swapped', () => {
  assert.equal(looksLikeTypo(64500, 64501), true);
  assert.equal(looksLikeTypo(64947, 64974), true);
  assert.equal(looksLikeTypo(1234, 12345), true);
  assert.equal(looksLikeTypo(12345, 1235), true);
  assert.equal(looksLikeTypo(64500, 64500), false);
  assert.equal(looksLikeTypo(64500, 13335), false);
  assert.equal(looksLikeTypo(64947, 64743), false);
  assert.equal(looksLikeTypo(123, 12345), false);
});

test('nothing before the export is loaded', () => {
  assert.equal(audit([{ prefix: '192.0.2.0/24', asn: 64500 }], [64500]), null);
});

test('every kind of ROA problem, worst first', async () => {
  const roa = (asn, prefix, max) => `{ "asn": ${asn}, "prefix": "${prefix}", "maxLength": ${max}, "ta": "apnic" }`;
  fs.mkdirSync(path.join(dir, 'rpki'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'rpki', 'rpki.json'), [
    roa(64501, '192.0.2.0/24', 24), // typo of 64500
    roa(64500, '203.0.113.0/24', 26), // loose: 4 /26 possible, none announced
    roa(64500, '100.64.0.0/24', 24), // unused
    roa(0, '198.18.0.0/15', 24), // AS0 over announced space
    roa(13335, '100.65.0.0/16', 24), // somebody else
    roa(64500, '100.66.0.0/24', 24) // fine
  ].join('\n'));
  await cf.loadFromDisk();
  const routes = [
    { prefix: '192.0.2.0/24', asn: 64500 },
    { prefix: '198.51.100.0/24', asn: 64500 },
    { prefix: '203.0.113.0/24', asn: 64500 },
    { prefix: '198.18.0.0/24', asn: 64500 },
    { prefix: '100.65.1.0/24', asn: 64500 },
    { prefix: '100.66.0.0/24', asn: 64500 }
  ];
  const { rows, statuses } = audit(routes, [64500]);
  assert.deepEqual(rows.map(r => r.kind), ['typo', 'missing', 'other', 'loose', 'as0', 'unused']);
  const by = k => rows.find(r => r.kind === k);
  assert.match(by('typo').detail, /AS64500 meant\? AS64501/);
  assert.equal(by('missing').prefix, '198.51.100.0/24');
  assert.match(by('missing').detail, /Add 198\.51\.100\.0\/24 max \/24 AS64500/);
  assert.equal(by('loose').n, 4);
  assert.equal(by('as0').asn, 'AS0');
  assert.equal(by('unused').prefix, '100.64.0.0/24');
  assert.equal(by('other').asn, 'AS13335');
  assert.equal(statuses['100.66.0.0/24|AS64500'], 'VALID');
  assert.equal(statuses['192.0.2.0/24|AS64500'], 'INVALID');
  assert.equal(statuses['198.51.100.0/24|AS64500'], 'NOT_FOUND');
  assert.equal(issueKey(by('typo')), 'typo|192.0.2.0/24|AS64501');
  // Announcing every /26 closes the loose one
  const all = [...routes, ...[0, 64, 128, 192].map(n => ({ prefix: `203.0.113.${n}/26`, asn: 64500 }))];
  assert.equal(audit(all, [64500]).rows.some(r => r.kind === 'loose'), false);
});
