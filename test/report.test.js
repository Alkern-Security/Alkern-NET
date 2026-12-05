'use strict';
// The audit report builder (web/src/lib/report.ts) runs in the browser; Node 22.18+ loads it directly (type stripping).

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const { pathToFileURL } = require('url');

const hop = (n, ip) => ({ hop: n, ip, loss: '0%', avg: 5, best: 4, wrst: 6, asn: 'AS64611', hostname: '<b>x</b>' });
const audit = {
  target: '1.32.210.66', resolvedIp: '1.32.210.66', auditedAt: '2026-10-31T04:17:00Z', rDns: 'ip-1-32-210-66.example.net',
  bgp: { asn: 'AS64611', name: 'EXAMPLE-AS', prefix: '1.32.210.0/24' },
  rpki: { status: 'VALID', disagree: false, ripe: { status: 'VALID', message: 'ok' }, cloudflare: { status: 'VALID', message: 'ok' },
    relatedPrefixes: [{ prefix: '1.32.208.0/20', maxLength: 24, asn: 'AS64611', ta: 'apnic', status: 'MATCH' }] },
  blacklist: { summary: 'Listed on 1 of 28 lists', providers: [{ name: 'SPFBL', zone: 'dnsbl.spfbl.net', status: 'LISTED', reason: 'Listed' }, { name: 'SpamCop', zone: 'bl.spamcop.net', status: 'OK', reason: '-' }] },
  trustPositif: { entity: '1.32.210.66', targetType: 'Host IP', badge: 'CLEAN', statusText: 'CLEAN (not on list)', diagnosis: 'Checked' }
};

test('report includes every measurement for the IP and escapes probe data', async t => {
  let mod;
  try { mod = await import(pathToFileURL(path.join(__dirname, '..', 'web', 'src', 'lib', 'report.ts')).href); } catch (e) {
    if (/ERR_UNKNOWN_FILE_EXTENSION|ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING/.test(e.code || e.message)) return t.skip('this Node cannot load .ts (needs 22.18+)');
    throw e;
  }
  const { html, ref } = mod.buildAuditReport({
    audit, routingContext: null, lookingGlass: null, dualTrace: null,
    mtr: [{ at: '2026-10-31T04:18:00Z', data: { probeLabel: 'Telkom Indonesia', hops: [hop(1, '10.10.0.2'), hop(2, '1.32.210.66')] } }],
    tcp: [{ at: '2026-10-31T04:18:00Z', data: { probeLabel: 'This host', port: 443, status: 'FILTERED', connectMs: null, detail: 'no answer', routeKind: 'ICMP tracert (not TCP)', hops: [hop(1, '1.32.209.125')] } }]
  }, 'http://localhost:3500');
  assert.match(ref, /^NET-AUD-\d{8}-221066$/);
  for (const section of ['RPKI origin validation', 'Routing context', 'Looking glass', 'DNSBL reputation', 'TrustPositif', 'Traceroute / MTR', 'TCP port checks', 'Dual-view trace']) {
    assert.ok(html.includes(section), `missing section ${section}`);
  }
  assert.ok(html.includes('Telkom Indonesia') && html.includes('10.10.0.2'), 'MTR run missing');
  assert.ok(html.includes('FILTERED') && html.includes('no timing'), 'TCP run missing');
  assert.ok(html.includes('No dual-view trace was run'), 'not-run note missing');
  assert.ok(!html.includes('<b>x</b>'), 'hostnames must be escaped');
  assert.ok(html.includes('http://localhost:3500/assets/logo.svg'), 'logo from the app origin');
});
