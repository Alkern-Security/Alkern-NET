'use strict';
// Lookups, community names, metrics and notification email. No test here leaves this host.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-look-'));
process.env.NETOPS_CACHE_DIR = dir;
const L = require('../lookups.js');
const communities = require('../communities.js');
const mailer = require('../mailer.js');
const { handle } = require('../server.js');

function call(method, url, body, headers = {}) {
  return new Promise(resolve => {
    const h = {};
    const req = { method, url, headers: { host: 'localhost:3500', ...headers }, socket: { remoteAddress: '127.0.0.1' },
      on(e, fn) { h[e] = fn; if (e === 'end') setImmediate(() => { if (body !== undefined) h.data(JSON.stringify(body)); h.end(); }); }, destroy() {} };
    let code;
    handle(req, { writeHead(c) { code = c; }, end(d) { resolve({ code, text: String(d || '') }); } });
  });
}
const json = { 'content-type': 'application/json' };

test('SPF and DMARC verdicts', () => {
  const spf = r => L.judgeSpf([].concat(r)).verdict;
  assert.equal(spf('v=spf1 mx -all'), 'good');
  assert.equal(spf('v=spf1 mx ~all'), 'good');
  assert.equal(spf('v=spf1 +all'), 'bad');
  assert.equal(spf('v=spf1 all'), 'bad');
  assert.equal(spf('v=spf1 ?all'), 'warn');
  assert.equal(spf('v=spf1 redirect=_spf.example.org'), 'neutral');
  assert.equal(spf(['v=spf1 -all', 'v=spf1 ~all']), 'bad');
  assert.equal(spf('v=spf10 -all'), 'bad'); // not an SPF record
  const dm = r => L.judgeDmarc([].concat(r));
  assert.equal(dm('v=DMARC1; p=reject').verdict, 'good');
  assert.equal(dm('v=DMARC1; p=none; sp=reject').verdict, 'warn');
  assert.equal(dm('v=DMARC1; sp=reject').verdict, 'bad'); // sp is not p
  assert.equal(dm('v=DMARC1; p=quarantine; pct=20').verdict, 'warn');
  assert.equal(dm([]).verdict, 'bad');
});

test('DNS comparison: missing and odd answers differ, a failed resolver is partial, not consistent', () => {
  const ok = (name, ...data) => ({ name, status: 'ok', data });
  assert.equal(L.compareAnswers([ok('This host', '1.1.1.1'), ok('b', '1.1.1.2'), ok('c', '1.1.9.1')]).state, 'ok');
  assert.equal(L.compareAnswers([ok('This host', '1.34.1.1'), ok('b', '1.1.1.2'), ok('c', '1.1.9.1')]).state, 'differs');
  assert.equal(L.compareAnswers([ok('a', '1.1.1.1'), { name: 'b', status: 'empty', data: [] }]).state, 'differs');
  assert.equal(L.compareAnswers([ok('a', '1.1.1.1'), { name: 'b', status: 'error' }]).state, 'partial');
  assert.equal(L.compareAnswers([{ name: 'b', status: 'error' }]).state, 'error');
});

test('bulk extraction keeps public IPs once and never sends private ones', () => {
  const r = L.extractIps('src=10.1.2.3 dst=8.8.8.8:443 8.8.8.8 [2606:4700::1111] 2026-11-30 12:34:56 1.1.1.1. 999.1.1.1 192.168.1.1');
  assert.deepEqual(r.ips.sort(), ['1.1.1.1', '2606:4700::1111', '8.8.8.8']);
  assert.equal(r.skipped, 2);
  assert.equal(L.cymruName('1.2.3.4'), '4.3.2.1.origin.asn.cymru.com');
  assert.match(L.cymruName('2606:4700::1111'), /^1\.1\.1\.1\.0\..*\.6\.0\.6\.2\.origin6\.asn\.cymru\.com$/);
});

test('internal names and addresses are refused before any request', async () => {
  for (const d of ['server.local', 'dc01.corp', 'host', 'a.internal', '1.1.1.1', 'x.lan']) assert.ok(!L.isPublicDomain(d), d);
  assert.ok(L.isPublicDomain('detik.com') && L.isPublicDomain('a.b.example.co.id'));
  for (const t of ['10.0.0.1', 'fe80::1', 'dc01.local']) assert.ok((await L.RUN.registration(t)).error, t);
  for (const k of ['domain', 'dns', 'ooni']) assert.ok((await L.RUN[k]('dc01.local')).error, k);
  assert.ok((await L.RUN.asn('AS4294967296')).error);
  assert.ok((await L.RUN.bulk('10.0.0.1')).error);
});

test('a failed source is an error, an empty one is empty', async () => {
  assert.equal((await L.source('x', async () => { throw new Error('down'); })).status, 'error');
  assert.equal((await L.source('x', async () => [])).status, 'empty');
  assert.equal((await L.source('x', async () => ['a'])).status, 'ok');
});

test('RDAP abuse contact is read from nested entities', () => {
  const r = L.parseRdap({ name: 'N', startAddress: '1.0.0.0', endAddress: '1.0.0.255', entities: [{ roles: ['registrant'], entities: [{ roles: ['abuse'], vcardArray: ['vcard', [['email', {}, 'text', 'abuse@example.org']]] }] }] });
  assert.deepEqual(r.abuse, ['abuse@example.org']);
  assert.equal(r.range, '1.0.0.0 - 1.0.0.255');
});

test('community names: well-known, own rules with wildcards, nothing guessed', () => {
  fs.writeFileSync(path.join(dir, 'communities.json'), JSON.stringify({ '64500:1*': 'Customer' }));
  assert.deepEqual(communities.describe('65535:666 64500:123 64500:923').map(c => c.name), ['Blackhole', 'Customer', null]);
  assert.deepEqual(communities.describe(''), []);
});

test('lookup endpoint needs JSON, a known kind and a target', async () => {
  assert.equal((await call('POST', '/api/lookup', { kind: 'asn', target: '1' })).code, 415);
  assert.equal((await call('POST', '/api/lookup', { kind: 'constructor', target: 'x' }, json)).code, 400);
  assert.equal((await call('POST', '/api/lookup', { kind: 'asn', target: 'x' }, json)).code, 400);
  assert.equal((await call('POST', '/api/lookup', { kind: 'asn', target: '1' }, { ...json, origin: 'https://evil.example' })).code, 403);
});

test('metrics answer on localhost in the Prometheus format', async () => {
  const r = await call('GET', '/metrics');
  assert.equal(r.code, 200);
  assert.match(r.text, /^netops_up 1$/m);
  assert.match(r.text, /^netops_unread_notifications \d+$/m);
  assert.equal((await call('GET', '/metrics', undefined, { host: 'netops.example:3500' })).code, 403);
});

// ---------- Email ----------
function smtp(caps) {
  const got = { lines: [] };
  const server = net.createServer(s => {
    let data = false;
    s.on('error', () => {});
    s.write('220 test\r\n');
    s.on('data', d => {
      for (const line of String(d).split('\r\n').filter((x, i, a) => i < a.length - 1)) {
        got.lines.push(line);
        if (data) { if (line === '.') { data = false; s.write('250 queued\r\n'); } continue; }
        if (/^EHLO/.test(line)) s.write(`250-test\r\n${caps.map(c => `250-${c}\r\n`).join('')}250 OK\r\n`);
        else if (line === 'DATA') { data = true; s.write('354 go\r\n'); } else if (line === 'QUIT') s.end('221 bye\r\n');
        else s.write('250 OK\r\n');
      }
    });
  });
  return new Promise(r => server.listen(0, '127.0.0.1', () => r({ port: server.address().port, got, close: () => server.close() })));
}
const base = { host: '127.0.0.1', user: '', pass: '', from: 'netops@example.org', to: ['soc@example.org'], implicitTls: false, requireTls: false, ready: true };

test('email is sent, and a subject cannot add headers or recipients', async () => {
  const s = await smtp([]);
  await mailer.send('A\r\nBcc: x@example.org', 'body\n.\nline', { ...base, port: s.port });
  s.close();
  assert.ok(s.got.lines.includes('RCPT TO:<soc@example.org>'));
  assert.ok(!s.got.lines.some(l => /^Bcc:/i.test(l)));
  assert.equal(s.got.lines.filter(l => /^RCPT/.test(l)).length, 1);
});

test('without TLS nothing is sent when TLS is required, and a password never is', async () => {
  for (const c of [{ requireTls: true }, { user: 'u', pass: 'secret' }]) {
    const s = await smtp(['AUTH PLAIN']);
    await assert.rejects(mailer.send('x', 'y', { ...base, ...c, port: s.port }), /no TLS/);
    s.close();
    assert.ok(!s.got.lines.some(l => /^(AUTH|MAIL)/.test(l)));
  }
});

test('email is off without configuration, and the status shows no settings', async () => {
  assert.equal(mailer.status().configured, false);
  mailer.enqueue({ at: new Date().toISOString(), title: 't', detail: 'd' });
  assert.equal(mailer.status().queued, 0);
  assert.deepEqual(Object.keys(mailer.status()).sort(), ['configured', 'lastError', 'lastSent', 'queued']);
  assert.equal((await call('POST', '/api/email/test', {}, json)).code, 400);
});
