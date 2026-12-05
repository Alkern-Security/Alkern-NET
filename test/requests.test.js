'use strict';
// NOC request check: input rules, PTR reading, port policy store, and a live TCP connect against a local listener.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');

process.env.NETOPS_CACHE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-req-'));
const r = require('../requests.js');
const intel = require('../intel.js');
const access = require('../access.js');

test('targets: public IPs and host names only, at most 10', () => {
  assert.deepEqual(r.parseTargets('8.8.8.8, files.example.net\nhttps://Example.COM/x').targets,
    ['8.8.8.8', 'files.example.net', 'example.com']);
  assert.match(r.parseTargets('10.0.0.1').error, /not a public/);
  assert.match(r.parseTargets('192.168.1.1').error, /not a public/);
  assert.match(r.parseTargets('a b').error, /not an IP or host name/);
  assert.match(r.parseTargets('').error, /at least one/);
  assert.match(r.parseTargets(Array.from({ length: 11 }, (_, i) => `1.1.1.${i + 1}`)).error, /At most 10/);
});

test('ports: 1-10 values in range', () => {
  assert.deepEqual(r.parsePorts('25, 443 443').ports, [25, 443]);
  assert.match(r.parsePorts('0').error, /1-65535/);
  assert.match(r.parsePorts('').error, /at least one/);
  assert.match(r.parsePorts(Array.from({ length: 11 }, (_, i) => i + 1)).error, /At most 10/);
});

test('PTR reading: pool names and address-made names are generic, a host name is named', () => {
  assert.equal(r.ptrKind(null, '1.2.3.4').kind, 'NONE');
  assert.equal(r.ptrKind('ip-198-51-100-7.isp.example', '198.51.100.7').kind, 'GENERIC');
  assert.equal(r.ptrKind('dsl-pool-12.isp.example', '1.2.3.4').kind, 'GENERIC');
  assert.equal(r.ptrKind('mail.customer.co.id', '1.2.3.4').kind, 'NAMED');
});

test('port policy: validated, saved, read back; nothing before the team enters it', () => {
  assert.deepEqual(r.getPolicy(), []);
  assert.match(r.savePolicy([{ port: 25, direction: 'sideways', action: 'BLOCKED' }]).error, /Direction/);
  assert.match(r.savePolicy([{ port: 70000, direction: 'outbound', action: 'BLOCKED' }]).error, /Port/);
  const ok = r.savePolicy([{ port: 25, direction: 'outbound', action: 'BLOCKED', scope: 'broadband' }, { port: 23, direction: 'both', action: 'OPEN ON REQUEST' }], 'lab.test');
  assert.equal(ok.policy.length, 2);
  assert.deepEqual(r.getPolicy().map(p => p.port), [23, 25]);
  assert.equal(r.getPolicy()[1].updatedBy, 'lab.test');
});

test('permissions: port check is a probe, policy change needs MANAGE', () => {
  const u = (m, p) => access.needed(m, new URL(`http://x${p}`));
  assert.equal(u('POST', '/api/request/ports'), 'PROBE');
  assert.equal(u('GET', '/api/request/reputation'), 'AUDIT');
  assert.equal(u('GET', '/api/port-policy'), 'READ');
  assert.equal(u('POST', '/api/port-policy'), 'MANAGE');
});

test('tcpConnect: OPEN on a listener, CLOSED after it stops', async () => {
  const srv = net.createServer(s => s.end()).listen(0, '127.0.0.1');
  await new Promise(res => srv.once('listening', res));
  const port = srv.address().port;
  assert.equal((await intel.tcpConnect('127.0.0.1', port)).status, 'OPEN');
  await new Promise(res => srv.close(res));
  assert.equal((await intel.tcpConnect('127.0.0.1', port)).status, 'CLOSED');
});

test('portCheck refuses more than 40 checks before connecting', async () => {
  const targets = Array.from({ length: 5 }, (_, i) => `1.1.1.${i + 1}`);
  const res = await r.portCheck({ targets, ports: [1, 2, 3, 4, 5, 6, 7, 8, 9] });
  assert.match(res.error, /Too many checks/);
});

test('isPublicIp: zone IDs and IPv4-compatible IPv6 never count as public (security review 2026-12-02)', () => {
  const { isPublicIp } = require('../prefix.js');
  for (const ip of ['::1%1', 'fe80::1%eth0', 'fd00::5%eth0', '::ffff:127.0.0.1%1', '::7f00:1', '::a00:1']) assert.equal(isPublicIp(ip), false, ip);
  for (const ip of ['8.8.8.8', '2606:4700::1111']) assert.equal(isPublicIp(ip), true, ip);
});
