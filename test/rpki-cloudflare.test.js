'use strict';
// RFC 6811 validation against a tiny VRP file in the Cloudflare export format

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-rpki-'));
process.env.NETOPS_CACHE_DIR = dir;
const cf = require('../rpki-cloudflare.js');

test('reports UNAVAILABLE before the export is loaded, never a verdict', () => {
  assert.equal(cf.validate('1.32.210.0/24', 'AS64611').status, 'UNAVAILABLE');
});

test('VALID / INVALID / NOT_FOUND follow RFC 6811', async () => {
  fs.mkdirSync(path.join(dir, 'rpki'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'rpki', 'rpki.json'), [
    '{',
    '\t"metadata": {',
    '\t\t"buildtime": "2026-10-31T03:45:23Z"',
    '\t},',
    '\t"roas": [',
    '\t\t{ "asn": 64611, "prefix": "1.32.208.0/20", "maxLength": 24, "ta": "apnic", "expires": 1793974654 },',
    '\t\t{ "asn": 13335, "prefix": "1.1.1.0/24", "maxLength": 24, "ta": "apnic", "expires": 1793974654 },',
    '\t\t{ "asn": 13335, "prefix": "2606:4700::/32", "maxLength": 48, "ta": "arin", "expires": 1793974654 }',
    '\t]',
    '}'
  ].join('\n'));
  await cf.loadFromDisk();

  assert.equal(cf.validate('1.32.210.0/24', 'AS64611').status, 'VALID');
  assert.equal(cf.validate('1.32.210.0/24', 'AS64500').status, 'INVALID'); // wrong origin
  assert.equal(cf.validate('1.32.210.0/25', 'AS64611').status, 'INVALID'); // longer than maxLength
  assert.equal(cf.validate('203.0.113.0/24', 'AS64500').status, 'NOT_FOUND');
  assert.equal(cf.validate('1.32.210.0/24', 'AS64611').covering[0].prefix, '1.32.208.0/20');
  assert.equal(cf.validate('2606:4700::/32', 'AS13335').status, 'VALID');
  assert.equal(cf.validate('2606:4700:10::/48', 'AS13335').status, 'VALID');
  assert.equal(cf.validate('2606:4700:10::/49', 'AS13335').status, 'INVALID');
  assert.equal(cf.validate('2606:4700::/32', 'AS64500').status, 'INVALID');
  assert.equal(cf.validate('2606:4701::/32', 'AS13335').status, 'NOT_FOUND');
  assert.equal(cf.validate('not a prefix', 'AS1').status, 'UNAVAILABLE');
  assert.equal(cf.status().vrps, 3);

  fs.rmSync(dir, { recursive: true, force: true });
});
