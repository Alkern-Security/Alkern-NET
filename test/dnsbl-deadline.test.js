'use strict';
// DNSBL: six lists at a time (a full burst makes the resolver drop queries), one deadline for the whole check.
// A list that has not answered by then is ERROR, never clean.

const test = require('node:test');
const assert = require('node:assert/strict');
const dns = require('dns');
const fs = require('fs');
const os = require('os');
const path = require('path');

process.env.NETOPS_CACHE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-dnsbl-'));
const realResolve4 = dns.promises.Resolver.prototype.resolve4;
let inFlight = 0;
let most = 0;
dns.promises.Resolver.prototype.resolve4 = function resolve4(name) {
  inFlight++;
  most = Math.max(most, inFlight);
  const done = p => p.finally(() => { inFlight--; });
  if (name.endsWith('.zen.spamhaus.org')) return new Promise(() => {}); // never answers
  if (name.endsWith('.bl.spamcop.net')) return done(new Promise(r => setTimeout(() => r([]), 5000).unref())); // slow but in time
  return done(new Promise((_, reject) => setTimeout(() => reject(Object.assign(new Error('not listed'), { code: 'ENOTFOUND' })), 20)));
};
const intel = require('../intel.js');
test.after(() => { dns.promises.Resolver.prototype.resolve4 = realResolve4; });

test('a list past the deadline is ERROR; a slow one in time and the rest are checked', async () => {
  const t0 = Date.now();
  const r = await intel.checkDnsbl('192.0.2.10');
  const took = Date.now() - t0;
  assert.ok(took < 11000, `took ${took} ms`);
  assert.ok(took >= 9500, `gave up early: ${took} ms`);
  assert.ok(most <= 6, `${most} lookups at once`);
  assert.ok(most >= 3, 'lists are asked in parallel');
  const spamhaus = r.providers.find(p => p.zone === 'zen.spamhaus.org');
  assert.equal(spamhaus.status, 'ERROR');
  assert.match(spamhaus.reason, /timed out/);
  assert.equal(r.providers.find(p => p.zone === 'bl.spamcop.net').status, 'OK');
  assert.equal(r.complete, false);
  assert.equal(r.errorCount, 1);
  assert.equal(r.checked, r.total - 1);
  assert.match(r.summary, /1 unreachable/);
});
