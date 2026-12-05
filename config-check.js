'use strict';
// Settings that are wrong or only half filled in. Reported by name at start and on the Settings page, never with their
// value: a value may be a secret.

const net = require('net');
const auth = require('./auth.js');
const mailer = require('./mailer.js');
const { isPublicIp } = require('./prefix.js');

const list = v => String(v || '').split(',').map(s => s.trim()).filter(Boolean);

/** "1.2.3.4", "1.2.3.4:53", "[2001:db8::1]:53" or "2001:db8::1" */
function isServer(s) {
  if (net.isIP(s)) return true;
  const m = /^(?:\[([^\]]+)\]|([\d.]+)):(\d{1,5})$/.exec(s);
  return Boolean(m && net.isIP(m[1] || m[2]) && Number(m[3]) > 0 && Number(m[3]) < 65536);
}
const dnsServers = (env = process.env) => list(env.DNSBL_RESOLVER).filter(isServer);

/** A key exchange list OpenSSL accepts, e.g. "X25519:P-256:P-384". */
function isGroupList(v) {
  if (!/^[A-Za-z0-9_-]+(:[A-Za-z0-9_-]+)*$/.test(v)) return false;
  try { require('tls').createSecureContext({ ecdhCurve: v }); return true; } catch { return false; }
}

/**
 * Key exchange of outgoing TLS. The post-quantum default (X25519MLKEM768) makes the first handshake message longer than
 * one packet, and some paths drop it: from the lab, every request to RIPE hung (2026-11-30). TLS_ECDH_CURVE there.
 */
function applyTls(env = process.env) {
  if (env.TLS_ECDH_CURVE && isGroupList(env.TLS_ECDH_CURVE)) require('tls').DEFAULT_ECDH_CURVE = env.TLS_ECDH_CURVE;
}

function problems(env = process.env) {
  const out = [];
  const add = (name, problem) => out.push({ name, problem });
  const port = v => /^\d+$/.test(v) && Number(v) > 0 && Number(v) < 65536;

  if (env.PORT && !port(env.PORT)) add('PORT', 'Not a port');
  const asns = list(env.MONITOR_ASNS);
  if (asns.some(a => !/^(AS)?\d{1,10}$/i.test(a) || Number(a.replace(/^AS/i, '')) < 1 || Number(a.replace(/^AS/i, '')) >= 2 ** 32)) add('MONITOR_ASNS', 'Holds something that is not an ASN');
  if (!asns.length) add('MONITOR_ASNS', 'Empty: BGP Monitor is off');
  if (list(env.DNSBL_RESOLVER).some(s => !isServer(s))) add('DNSBL_RESOLVER', 'Holds something that is not an address');
  if (env.TLS_ECDH_CURVE && !isGroupList(env.TLS_ECDH_CURVE)) add('TLS_ECDH_CURVE', 'Not a key exchange list: the default is used');
  if (env.LOCAL_PUBLIC_IP && !(net.isIPv4(env.LOCAL_PUBLIC_IP) && isPublicIp(env.LOCAL_PUBLIC_IP))) add('LOCAL_PUBLIC_IP', 'Not a public IPv4 address');

  const mail = ['SMTP_HOST', 'MAIL_FROM', 'MAIL_TO'];
  const missing = mail.filter(k => !env[k]);
  if (missing.length && (missing.length < mail.length || env.SMTP_USER || env.SMTP_PASS)) add(missing.join(', '), 'Missing: email is off');
  if (!missing.length && !mailer.config(env).ready) add('MAIL_FROM, MAIL_TO', 'Not a mail address: email is off');
  if (env.SMTP_PORT && !port(env.SMTP_PORT)) add('SMTP_PORT', 'Not a port');
  if (Boolean(env.SMTP_USER) !== Boolean(env.SMTP_PASS)) add(env.SMTP_USER ? 'SMTP_PASS' : 'SMTP_USER', 'Missing: the other one is set');
  if (env.SMTP_TLS && env.SMTP_TLS !== 'off') add('SMTP_TLS', 'Only "off" has a meaning');
  if (env.SMTP_TLS === 'off' && env.SMTP_USER) add('SMTP_TLS', 'A mail login needs TLS');

  const c = auth.config(env);
  if (auth.enabled(c)) {
    if (!c.admins.length) add('AUTH_ADMINS', 'Empty: nobody can change settings or operators');
    if (c.admins.some(a => !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(a))) add('AUTH_ADMINS', 'Holds something that is not a user name');
    if (c.issuer === c.publicUrl) add('AUTH_ISSUER', 'Same as PUBLIC_URL');
    if (c.secret.length < 32) add('AUTH_CLIENT_SECRET', 'Shorter than 32 characters');
  }
  return out;
}

module.exports = { problems, dnsServers, isServer, isGroupList, applyTls };
