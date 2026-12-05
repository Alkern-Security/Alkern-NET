'use strict';
// Audit history: one JSON line per audit in cache/history.jsonl (local data, not committed).
// Records are compact summaries so the file stays small; the newest MAX_RECORDS are kept.

const fs = require('fs');
const path = require('path');

const MAX_RECORDS = 1000;
const file = () => path.join(process.env.NETOPS_CACHE_DIR || path.join(__dirname, 'cache'), 'history.jsonl');

function readAll() {
  let raw;
  try {
    raw = fs.readFileSync(file(), 'utf8');
  } catch {
    return [];
  }
  const out = [];
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue;
    try { out.push(JSON.parse(line)); } catch { /* skip a torn line */ }
  }
  return out;
}

// The fields compared between audits of the same IP
function summarize(audit) {
  return {
    id: `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`,
    at: new Date().toISOString(),
    target: audit.target,
    source: audit.source || 'manual',
    resolvedIp: audit.resolvedIp,
    rDns: audit.rDns,
    bgpError: Boolean(audit.bgp.error),
    asn: audit.bgp.asn,
    asName: audit.bgp.name,
    prefix: audit.bgp.prefix,
    rpki: audit.rpki.status,
    dnsblListed: audit.blacklist.providers.filter(p => p.status === 'LISTED').map(p => p.name).sort(),
    dnsblPolicy: audit.blacklist.providers.filter(p => p.status === 'POLICY').map(p => p.name).sort(),
    dnsblErrors: audit.blacklist.providers.filter(p => p.status === 'ERROR').map(p => p.name).sort(),
    dnsblChecked: audit.blacklist.checked ?? null,
    dnsblTotal: audit.blacklist.total ?? null,
    dnsblSummary: audit.blacklist.summary,
    trustPositif: audit.trustPositif.badge
  };
}

function record(audit) {
  const entry = summarize(audit);
  const dir = path.dirname(file());
  fs.mkdirSync(dir, { recursive: true });
  fs.appendFileSync(file(), `${JSON.stringify(entry)}\n`);

  // Trim occasionally (not on every write): rewrite atomically once well past the cap
  const all = readAll();
  if (all.length > MAX_RECORDS * 1.2) {
    const tmp = `${file()}.tmp`;
    fs.writeFileSync(tmp, all.slice(-MAX_RECORDS).map(r => JSON.stringify(r)).join('\n') + '\n');
    fs.renameSync(tmp, file());
  }
  return entry;
}

const TRACKED = ['resolvedIp', 'asn', 'prefix', 'rpki', 'dnsblListed', 'dnsblPolicy', 'trustPositif', 'rDns'];

// A failed lookup is not a change: values that only mean "could not tell" are not compared
const UNCERTAIN = new Set(['UNAVAILABLE', 'NOT SYNCED', 'ERROR', 'LOADING']);
const DNSBL_LISTS = new Set(['dnsblListed', 'dnsblPolicy']);

// The BGP lookup failed (records from before bgpError existed only show it as an unknown ASN)
const bgpFailed = r => r.bgpError ?? r.asn === 'UNKNOWN';
const BGP_FIELDS = new Set(['asn', 'prefix', 'rpki']);

// What changed since the previous audit of the same IP (null for the first audit)
function diff(prev, cur) {
  if (!prev) return null;
  // Lists that errored in either audit are left out of the DNSBL comparison
  const unsure = new Set([...(prev.dnsblErrors || []), ...(cur.dnsblErrors || [])]);
  const skipBgp = bgpFailed(prev) || bgpFailed(cur);
  const changes = [];
  for (const k of TRACKED) {
    if (skipBgp && BGP_FIELDS.has(k)) continue;
    let a = prev[k] ?? null;
    let b = cur[k] ?? null;
    if (DNSBL_LISTS.has(k)) {
      a = (a || []).filter(n => !unsure.has(n));
      b = (b || []).filter(n => !unsure.has(n));
    } else if (UNCERTAIN.has(a) || UNCERTAIN.has(b) || (k === 'rpki' && (a === 'UNKNOWN' || b === 'UNKNOWN'))) {
      continue;
    }
    if (JSON.stringify(a) !== JSON.stringify(b)) changes.push({ field: k, from: a, to: b });
  }
  return changes;
}

// A domain is compared with its own previous audit even when it moved to another IP; an address with the same address
const subject = r => (/[g-z]/i.test(r.target || '') ? `d:${r.target.toLowerCase()}` : `i:${r.resolvedIp}`);

// Newest first, each with its changes versus the previous audit of the same IP
function list({ q = '', limit = 200 } = {}) {
  const all = readAll();
  const lastByIp = new Map();
  const withDiff = all.map(r => {
    const changes = diff(lastByIp.get(subject(r)), r);
    lastByIp.set(subject(r), r);
    return { ...r, changes };
  });
  const needle = q.trim().toLowerCase();
  const filtered = needle
    ? withDiff.filter(r => [r.target, r.resolvedIp, r.asn, r.asName, r.prefix].join(' ').toLowerCase().includes(needle))
    : withDiff;
  return { total: all.length, records: filtered.reverse().slice(0, limit) };
}

// Changes of a just-recorded entry versus the previous audit of the same IP (null for the first)
function changesFor(entry) {
  const all = readAll();
  const idx = all.findIndex(r => r.id === entry.id);
  const prev = all.slice(0, idx < 0 ? all.length : idx).reverse().find(r => subject(r) === subject(all[idx] || entry));
  return diff(prev || null, entry);
}

module.exports = { record, list, diff, summarize, changesFor };
