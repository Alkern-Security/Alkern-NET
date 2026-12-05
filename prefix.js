'use strict';
// IPv4 / IPv6 prefix arithmetic on BigInt, shared by the VRP validator, BGP Monitor and lookups.

const net = require('net');

function ipToBig(ip) {
  if (net.isIPv4(ip)) return ip.split('.').reduce((a, o) => a * 256n + BigInt(o), 0n);
  if (!net.isIPv6(ip) || ip.includes('%')) return null;
  let s = ip;
  const v4 = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const n = Number(ipToBig(v4[1]));
    s = `${s.slice(0, -v4[1].length)}${Math.floor(n / 65536).toString(16)}:${(n % 65536).toString(16)}`;
  }
  const [a, b] = s.split('::');
  const left = a ? a.split(':') : [];
  const right = b ? b.split(':') : [];
  const groups = s.includes('::') ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
  return groups.reduce((x, g) => x * 65536n + BigInt(parseInt(g, 16)), 0n);
}

// { v, start, len, bits } with the host bits cleared, or null when it is not a prefix
function parse(prefix) {
  const [ip, lenText, extra] = String(prefix || '').split('/');
  const v = net.isIP(ip);
  if (!v || extra !== undefined || !/^(0|[1-9]\d{0,2})$/.test(lenText || '')) return null;
  const bits = v === 4 ? 32 : 128;
  const len = Number(lenText);
  const n = ipToBig(ip);
  if (len > bits || n === null) return null;
  const host = BigInt(bits - len);
  return { v, len, bits, start: (n >> host) << host };
}

const isPrefix = p => Boolean(parse(p));

function covers(outer, inner) {
  const a = parse(outer);
  const b = parse(inner);
  if (!a || !b || a.v !== b.v || a.len > b.len) return false;
  const shift = BigInt(a.bits - a.len);
  return (b.start >> shift) === (a.start >> shift);
}

// Prefixes not contained in another one of the list
const topLevel = list => list.filter(p => !list.some(q => q !== p && covers(q, p)));

const NOT_PUBLIC = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
  '192.0.2.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3',
  '192.0.0.0/24', '192.88.99.0/24',
  '::/96', '::1/128', '::ffff:0:0/96', '100::/64', 'fc00::/7', 'fe80::/10', 'ff00::/8', '2001:db8::/32',
  // Transition ranges carry an IPv4 address that may be private
  '64:ff9b::/96', '64:ff9b:1::/48', '2001::/32', '2002::/16'];
// Public unicast only: anything else never leaves this host. A zone ID (fe80::1%eth0, ::1%1) passes net.isIP but not
// ipToBig: an address that cannot be compared with the list is never public.
const isPublicIp = ip => typeof ip === 'string' && !ip.includes('%') && net.isIP(ip) > 0 && ipToBig(ip) !== null &&
  !NOT_PUBLIC.some(p => covers(p, `${ip}/${net.isIPv4(ip) ? 32 : 128}`));

module.exports = { ipToBig, parse, isPrefix, covers, topLevel, isPublicIp };
