'use strict';
// NOC request check: the questions NOC teams send to SOC ("is port 25 blocked for this IP?", "open port 23 to these
// hosts", "whitelist this IP, it is on Trend Micro DUL"). Everything here is a live measurement from this server or a
// live lookup; what cannot be measured (the Port policy, Trend Micro ERS) is said so, never assumed.

const fs = require('fs');
const path = require('path');
const net = require('net');
const demo = require('./demo.js');
const dns = demo.on ? demo.dns : require('dns').promises;
const intel = require('./intel.js');
const { isPublicIp } = require('./prefix.js');

const MAX_TARGETS = 10;
const MAX_PORTS = 10;
const MAX_CHECKS = 40;          // target addresses x ports, one TCP connect each
const ADDRS_PER_HOST = 2;
const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

// Well-known names, only to label a port in the result (not a policy)
const PORT_NAMES = { 21: 'FTP', 22: 'SSH', 23: 'Telnet (Hetzner Storage Box: SSH)', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP',
  443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 587: 'SMTP submission', 993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL', 3306: 'MySQL',
  3389: 'RDP', 5432: 'PostgreSQL', 8080: 'HTTP alt', 8443: 'HTTPS alt' };

/** Split pasted text into targets (IPs or host names) and reject what is not a public address or a host name. */
function parseTargets(input) {
  const items = (Array.isArray(input) ? input : String(input || '').split(/[\s,;]+/))
    .map(s => String(s).trim().toLowerCase().replace(/^\w+:\/\//, '').replace(/[/:].*$/, '').replace(/\.$/, ''))
    .filter(Boolean);
  const unique = [...new Set(items)];
  if (!unique.length) return { error: 'Give at least one IP or host name' };
  if (unique.length > MAX_TARGETS) return { error: `At most ${MAX_TARGETS} targets per check` };
  for (const t of unique) {
    if (net.isIP(t)) { if (!isPublicIp(t)) return { error: `${t} is not a public address` }; continue; }
    if (!HOST_RE.test(t)) return { error: `${t} is not an IP or host name` };
  }
  return { targets: unique };
}

function parsePorts(input) {
  const list = (Array.isArray(input) ? input : String(input || '').split(/[\s,;]+/)).filter(x => String(x).trim() !== '').map(Number);
  const ports = [...new Set(list)];
  if (!ports.length) return { error: 'Give at least one port' };
  if (ports.length > MAX_PORTS) return { error: `At most ${MAX_PORTS} ports per check` };
  if (ports.some(p => !Number.isInteger(p) || p < 1 || p > 65535)) return { error: 'Ports must be 1-65535' };
  return { ports };
}

// ---------- Port policy: entered by the network team on the Settings page, never guessed ----------
const policyFile = () => path.join(process.env.NETOPS_CACHE_DIR || path.join(__dirname, 'cache'), 'port-policy.json');
const DIRECTIONS = ['outbound', 'inbound', 'both'];
const ACTIONS = ['BLOCKED', 'OPEN ON REQUEST', 'ALLOWED'];

function getPolicy() {
  try { const d = JSON.parse(fs.readFileSync(policyFile(), 'utf8')); return Array.isArray(d) ? d : []; } catch { return []; }
}

function validatePolicyEntry(e) {
  const port = Number(e?.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return 'Port must be 1-65535';
  if (!DIRECTIONS.includes(e.direction)) return `Direction must be one of ${DIRECTIONS.join(', ')}`;
  if (!ACTIONS.includes(e.action)) return `Action must be one of ${ACTIONS.join(', ')}`;
  for (const k of ['scope', 'note', 'source']) if (e[k] != null && (typeof e[k] !== 'string' || e[k].length > 300)) return `${k}: text up to 300 characters`;
  return null;
}

/** Replace the whole list (the Settings page edits it as one table). */
function savePolicy(entries, user) {
  if (!Array.isArray(entries) || entries.length > 200) return { error: 'A list of at most 200 entries' };
  const clean = [];
  for (const e of entries) {
    const problem = validatePolicyEntry(e);
    if (problem) return { error: `Port ${e?.port ?? '?'}: ${problem}` };
    clean.push({ port: Number(e.port), direction: e.direction, action: e.action, scope: (e.scope || '').trim(), note: (e.note || '').trim(),
      source: (e.source || '').trim(), updatedBy: user || null, updatedAt: new Date().toISOString() });
  }
  clean.sort((a, b) => a.port - b.port);
  fs.mkdirSync(path.dirname(policyFile()), { recursive: true });
  fs.writeFileSync(`${policyFile()}.tmp`, JSON.stringify(clean, null, 2));
  fs.renameSync(`${policyFile()}.tmp`, policyFile());
  return { policy: clean };
}

// ---------- Port reachability ----------
const MEANING = {
  OPEN: 'Handshake completed from this server: the port is reachable on this path and the service answers.',
  CLOSED: 'The address answered with a reset: reachable, but nothing listens on this port (service or server firewall on the customer side).',
  FILTERED: 'No answer within the time limit: a firewall drops it, at the destination or on the path. Check from outside (TCP Port Check with a Globalping probe).',
  UNREACHABLE: 'No route from this server to the address.'
};

async function resolveTarget(t) {
  if (net.isIP(t)) return { target: t, addresses: [t] };
  try {
    const v4 = await dns.resolve4(t).catch(e => (e.code === 'ENODATA' || e.code === 'ENOTFOUND' ? [] : Promise.reject(e)));
    const v6 = v4.length ? [] : await dns.resolve6(t).catch(() => []);
    const all = [...v4, ...v6];
    if (!all.length) return { target: t, addresses: [], error: 'Host name does not resolve' };
    const pub = all.filter(isPublicIp);
    if (!pub.length) return { target: t, addresses: [], error: 'Resolves to a non-public address only: not checked' };
    return { target: t, addresses: pub.slice(0, ADDRS_PER_HOST), more: Math.max(0, pub.length - ADDRS_PER_HOST) };
  } catch (e) {
    return { target: t, addresses: [], error: `DNS lookup failed (${e.code || e.message})` };
  }
}

function policyFor(port, policy) {
  return policy.filter(p => p.port === port);
}

/** Port reachability from this server for every target address x port. */
async function portCheck({ targets, ports }) {
  const t = parseTargets(targets); if (t.error) return t;
  const p = parsePorts(ports); if (p.error) return p;
  const resolved = await intel.mapLimit(t.targets, 4, resolveTarget);
  const addrs = resolved.flatMap(r => r.addresses);
  if (addrs.length * p.ports.length > MAX_CHECKS) return { error: `Too many checks (${addrs.length} addresses x ${p.ports.length} ports); at most ${MAX_CHECKS}` };
  const policy = getPolicy();
  const [vantageIp, ...info] = await Promise.all([intel.getPublicIp().catch(() => null), ...addrs.map(a => Promise.all([intel.getReverseDns(a), intel.getBgpInfo(a)]))]);
  const meta = Object.fromEntries(addrs.map((a, i) => [a, { ptr: info[i][0], asn: info[i][1].asn, holder: info[i][1].holder }]));
  const pairs = addrs.flatMap(a => p.ports.map(port => [a, port]));
  const states = await intel.mapLimit(pairs, 8, ([a, port]) => intel.tcpConnect(a, port));
  const rows = resolved.map(r => ({
    target: r.target, error: r.error || null, more: r.more || 0,
    addresses: r.addresses.map(a => ({
      ip: a, ...meta[a],
      ports: p.ports.map(port => {
        const s = states[pairs.findIndex(([x, y]) => x === a && y === port)];
        return { port, name: PORT_NAMES[port] || null, ...s, meaning: MEANING[s.status] || null };
      })
    }))
  }));
  return {
    checkedAt: new Date().toISOString(),
    vantage: { label: 'This server (TCP connect)', publicIp: vantageIp?.ip || vantageIp || null },
    ports: p.ports.map(port => ({ port, name: PORT_NAMES[port] || null, policy: policyFor(port, policy) })),
    policyEntered: policy.length > 0,
    rows
  };
}

// ---------- IP reputation for a whitelist / delist request ----------
// Generic PTR names of access networks (pool, dynamic, dsl, ...) or an address written into the name.
function ptrKind(ptr, ip) {
  if (!ptr) return { kind: 'NONE', note: 'No PTR record: many mail receivers and dial-up lists treat this as an end-user address.' };
  const p = ptr.toLowerCase();
  // Pool words count in the host label only: a customer's own domain may contain them (mail.customer.co.id)
  const label = p.split('.')[0];
  if (/(^|[.-])(dyn(amic)?|dhcp|pool|dsl|adsl|ppp(oe)?|dial(up)?|cable|broadband|client|cust(omer)?|home|res(idential)?|fttx?|gpon|cpe)([.\d-]|$)/.test(label)) {
    return { kind: 'GENERIC', note: 'PTR looks like an access-network pool name: lists like Trend Micro DUL and Spamhaus PBL treat it as dynamic.' };
  }
  const parts = net.isIPv4(ip) ? ip.split('.') : [];
  const dashed = parts.join('-'), dotted = parts.join('.'), rev = [...parts].reverse().join('-');
  if (parts.length && (p.includes(dashed) || p.includes(rev) || p.startsWith(`${dotted}.`) || p.includes(`ip-${dashed}`))) {
    return { kind: 'GENERIC', note: 'PTR is generated from the address (no customer or mail name): often read as a dynamic or end-user address.' };
  }
  return { kind: 'NAMED', note: 'PTR names a host: reads as a static, assigned address.' };
}

const DELIST = [
  { list: 'Trend Micro ERS DUL (Dial-up User List)', how: 'Not checked here: Trend Micro ERS needs a licence for DNS queries. DUL lists address space the holder uses for end users; it is not a finding of abuse. SOC cannot whitelist it: the address holder (the ISP) asks Trend Micro to remove the range, with a PTR that names the customer, and the customer sends mail through a relay meanwhile.' },
  { list: 'Spamhaus PBL', how: 'Policy list like DUL: the address holder or the customer removes it at the Spamhaus PBL page; a named PTR helps.' }
];

async function reputation(ipInput) {
  const ip = String(ipInput || '').trim();
  if (!net.isIPv4(ip)) return { error: 'IPv4 address only (DNSBL)' };
  if (!isPublicIp(ip)) return { error: 'Public address only' };
  const [ptr, bgpInfo, dnsbl] = await Promise.all([intel.getReverseDns(ip), intel.getBgpInfo(ip), intel.checkDnsbl(ip)]);
  const forward = ptr ? await dns.resolve4(ptr).then(a => a.includes(ip), () => false) : null;
  return {
    ip, checkedAt: new Date().toISOString(), ptr, forwardConfirmed: forward,
    ptrKind: ptrKind(ptr, ip),
    asn: bgpInfo.asn, holder: bgpInfo.holder, prefix: bgpInfo.prefix, bgpError: bgpInfo.error || null,
    dnsbl: { summary: dnsbl.summary, clean: dnsbl.clean, complete: dnsbl.complete, listed: dnsbl.providers.filter(p => p.status === 'LISTED' || p.status === 'POLICY'),
      errors: dnsbl.providers.filter(p => p.status === 'ERROR').length, total: dnsbl.total },
    delist: DELIST
  };
}

module.exports = { parseTargets, parsePorts, portCheck, reputation, ptrKind, getPolicy, savePolicy, policyFile, MEANING, PORT_NAMES, DIRECTIONS, ACTIONS, MAX_CHECKS };
