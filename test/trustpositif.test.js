'use strict';
// TrustPositif lookups against a small hand-built bucket index (no 224 MB download in tests)

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-tp-'));
process.env.NETOPS_CACHE_DIR = dir;
const tp = require('../trustpositif.js');

test('reports NOT SYNCED before the list has been downloaded', () => {
  const r = tp.check('example.com', '93.184.216.34', null);
  assert.equal(r.badge, 'NOT SYNCED');
  assert.equal(r.clean, null);
});

test('matches listed domains, parent domains, IP literals and PTR names', () => {
  const listed = ['blocked-slot.com', 'bad.example.net', '203.0.113.9', 'host.badptr.id'];
  const buckets = path.join(dir, 'trustpositif', 'buckets');
  fs.mkdirSync(buckets, { recursive: true });
  for (const name of listed) {
    const file = path.join(buckets, `${tp.bucketOf(name).toString(16).padStart(2, '0')}.txt`);
    fs.appendFileSync(file, `${name}\n`);
  }
  fs.writeFileSync(path.join(dir, 'trustpositif', 'meta.json'), JSON.stringify({ syncedAt: '2026-10-31T00:00:00Z', lastModified: 'Sat, 31 Oct 2026 03:30:06 GMT', entries: listed.length }));

  assert.equal(tp.check('blocked-slot.com', '198.51.100.1', null).badge, 'BLOCKED');
  assert.equal(tp.check('www.blocked-slot.com', '198.51.100.1', null).matched, 'blocked-slot.com');
  assert.equal(tp.check('example.net', '198.51.100.1', null).badge, 'CLEAN'); // parent of a listed name is not blocked
  assert.equal(tp.check('203.0.113.9', '203.0.113.9', null).badge, 'BLOCKED');
  assert.equal(tp.check('198.51.100.7', '198.51.100.7', 'host.badptr.id').matched, 'host.badptr.id');
  assert.equal(tp.check('detik.com', '203.190.242.211', null).badge, 'CLEAN');

  fs.rmSync(dir, { recursive: true, force: true });
});

test('candidateNames walks parent domains down to two labels', () => {
  assert.deepEqual(tp.candidateNames('a.b.example.co.id'), ['a.b.example.co.id', 'b.example.co.id', 'example.co.id', 'co.id']);
});
