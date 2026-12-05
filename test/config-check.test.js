'use strict';
// Wrong settings are named, never silently ignored, and never shown with their value.

const test = require('node:test');
const assert = require('node:assert/strict');
const { problems, dnsServers, isServer } = require('../config-check.js');

const ok = { MONITOR_ASNS: 'AS64611, 64947', DNSBL_RESOLVER: '10.0.0.1,10.0.0.2:53' };
const names = env => problems({ ...ok, ...env }).map(p => p.name);

test('a right configuration has no problems', () => {
  assert.deepEqual(names({}), []);
  assert.deepEqual(names({ SMTP_HOST: 'mail', MAIL_FROM: 'a@example.org', MAIL_TO: 'b@example.org, c@example.org', SMTP_PORT: '25', SMTP_USER: 'u', SMTP_PASS: 'p', LOCAL_PUBLIC_IP: '1.1.1.1', PORT: '3500' }), []);
  assert.deepEqual(names({ AUTH_ISSUER: 'https://login.example', AUTH_CLIENT_ID: 'x', AUTH_CLIENT_SECRET: 's'.repeat(64), PUBLIC_URL: 'https://n.example', AUTH_ADMINS: 'lead' }), []);
});

test('each wrong or half filled setting is named', () => {
  const login = { AUTH_ISSUER: 'https://login.example', AUTH_CLIENT_ID: 'x', AUTH_CLIENT_SECRET: 's'.repeat(64), PUBLIC_URL: 'https://n.example', AUTH_ADMINS: 'lead' };
  const mail = { SMTP_HOST: 'mail', MAIL_FROM: 'a@example.org', MAIL_TO: 'b@example.org' };
  for (const [env, want] of [
    [{ PORT: 'abc' }, 'PORT'], [{ PORT: '70000' }, 'PORT'],
    [{ MONITOR_ASNS: 'AS64611,abc' }, 'MONITOR_ASNS'], [{ MONITOR_ASNS: '' }, 'MONITOR_ASNS'], [{ MONITOR_ASNS: '4294967296' }, 'MONITOR_ASNS'], [{ MONITOR_ASNS: '0' }, 'MONITOR_ASNS'],
    [{ DNSBL_RESOLVER: '10.0.0.1,dns.local' }, 'DNSBL_RESOLVER'], [{ DNSBL_RESOLVER: '10.0.0.300' }, 'DNSBL_RESOLVER'],
    [{ LOCAL_PUBLIC_IP: '10.0.0.1' }, 'LOCAL_PUBLIC_IP'], [{ LOCAL_PUBLIC_IP: 'x' }, 'LOCAL_PUBLIC_IP'],
    [{ SMTP_HOST: 'mail' }, 'MAIL_FROM, MAIL_TO'], [{ MAIL_FROM: 'a@example.org', MAIL_TO: 'b@example.org' }, 'SMTP_HOST'], [{ SMTP_USER: 'u', SMTP_PASS: 'p' }, 'SMTP_HOST, MAIL_FROM, MAIL_TO'],
    [{ ...mail, MAIL_TO: 'not an address' }, 'MAIL_FROM, MAIL_TO'], [{ ...mail, SMTP_PORT: '0' }, 'SMTP_PORT'],
    [{ ...mail, SMTP_USER: 'u' }, 'SMTP_PASS'], [{ ...mail, SMTP_PASS: 'p' }, 'SMTP_USER'],
    [{ ...mail, SMTP_TLS: 'no' }, 'SMTP_TLS'], [{ ...mail, SMTP_TLS: 'off', SMTP_USER: 'u', SMTP_PASS: 'p' }, 'SMTP_TLS'],
    [{ ...login, AUTH_ADMINS: '' }, 'AUTH_ADMINS'], [{ ...login, AUTH_ADMINS: 'lead, a b' }, 'AUTH_ADMINS'], [{ ...login, AUTH_CLIENT_SECRET: 'short' }, 'AUTH_CLIENT_SECRET'], [{ ...login, AUTH_ISSUER: 'https://n.example' }, 'AUTH_ISSUER']
  ]) assert.deepEqual(names(env), [want], JSON.stringify(env));
});

test('no value is ever shown', () => {
  const secret = 'S3cretValue';
  const all = problems({ PORT: secret, MONITOR_ASNS: secret, DNSBL_RESOLVER: secret, LOCAL_PUBLIC_IP: secret, SMTP_HOST: secret, MAIL_FROM: secret, MAIL_TO: secret, SMTP_PORT: secret, SMTP_PASS: secret, SMTP_TLS: secret, AUTH_ISSUER: secret, AUTH_CLIENT_ID: secret, AUTH_CLIENT_SECRET: secret, PUBLIC_URL: secret, AUTH_ADMINS: 'x y' });
  assert.ok(all.length >= 9);
  assert.ok(!JSON.stringify(all).includes(secret));
});

test('a mistyped DNS server is left out instead of stopping the app', () => {
  assert.deepEqual(dnsServers({ DNSBL_RESOLVER: '10.0.0.1, nope, 10.0.0.2:5353,[2001:db8::1]:53' }), ['10.0.0.1', '10.0.0.2:5353', '[2001:db8::1]:53']);
  for (const s of ['10.0.0.1:0', '10.0.0.1:99999', 'x:53', '', '10.0.0.1:']) assert.ok(!isServer(s), s);
  const { spawnSync } = require('child_process');
  const r = spawnSync(process.execPath, ['-e', "require('./intel.js'); console.log('loaded'); process.exit(0)"], { cwd: require('path').join(__dirname, '..'), encoding: 'utf8', env: { ...process.env, DNSBL_RESOLVER: 'dns.local,999.1.1.1' }, timeout: 20000 });
  assert.match(r.stdout, /loaded/);
});

test('TLS_ECDH_CURVE: a valid list sets the key exchange of outgoing TLS; anything else is reported and ignored', () => {
  const tls = require('tls');
  const { problems, applyTls, isGroupList } = require('../config-check.js');
  const before = tls.DEFAULT_ECDH_CURVE;
  assert.equal(isGroupList('X25519:P-256:P-384'), true);
  for (const bad of ['nope', 'X25519;rm', 'X25519:', '']) assert.equal(isGroupList(bad), false, bad);
  assert.ok(problems({ TLS_ECDH_CURVE: 'nope', MONITOR_ASNS: '64500' }).some(p => p.name === 'TLS_ECDH_CURVE'));
  assert.ok(!problems({ TLS_ECDH_CURVE: 'X25519:P-256', MONITOR_ASNS: '64500' }).some(p => p.name === 'TLS_ECDH_CURVE'));
  applyTls({ TLS_ECDH_CURVE: 'nope' });
  assert.equal(tls.DEFAULT_ECDH_CURVE, before);
  applyTls({ TLS_ECDH_CURVE: 'X25519:P-256:P-384' });
  assert.equal(tls.DEFAULT_ECDH_CURVE, 'X25519:P-256:P-384');
  tls.DEFAULT_ECDH_CURVE = before;
});
