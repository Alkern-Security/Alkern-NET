'use strict';
// NET-OPS: Enterprise Network Intelligence & Cyber Threat Diagnostic Engine
// Provides live BGP Origin, RPKI ROA validation, DNSBL threat lookups,
// and live on-path traceroute & TCP port probes. TrustPositif lives in trustpositif.js.

const net = require('net');
const demo = require('./demo.js');
// DEMO=1 answers DNS, RIPE Stat, Globalping, tracert and TCP connects from demo.js: nothing leaves this host
const dns = demo.on ? demo.dns : require('dns').promises;
const https = require('https');
const http = require('http');
const { spawn } = require('child_process');
const rpkiCloudflare = require('./rpki-cloudflare.js');
const ixp = require('./ixp.js');
const configCheck = require('./config-check.js');

// In-memory cache for API queries (5 minutes TTL)
const cache = new Map();
const CACHE_TTL = 5 * 60 * 1000;

function getCached(key) {
  const item = cache.get(key);
  if (!item) return null;
  if (Date.now() - item.time > CACHE_TTL) {
    cache.delete(key);
    return null;
  }
  return item.data;
}

function setCached(key, data) {
  cache.set(key, { time: Date.now(), data });
}

// When a cached entry was fetched (ms epoch), or null if not cached / expired
function cachedAt(key) {
  return getCached(key) === null ? null : cache.get(key).time;
}

// Drop cached entries whose key matches, so the next lookup goes to the source
function clearCache(match) {
  for (const key of [...cache.keys()]) if (match(key)) cache.delete(key);
}

// HTTP JSON fetcher helper with timeout
function fetchJson(url, options = {}, timeoutMs = 6000) {
  if (demo.on) return demo.fetchJson(url);
  return new Promise((resolve, reject) => {
    const isHttps = url.startsWith('https:');
    const client = isHttps ? https : http;
    const reqOptions = {
      headers: {
        'User-Agent': 'Alkern-NET/1.0 (+https://github.com/alkern-projects/Alkern-NET)',
        ...(options.headers || {})
      }
    };

    const req = client.get(url, reqOptions, res => {
      if (res.statusCode < 200 || res.statusCode >= 300) {
        res.resume();
        return reject(new Error(`HTTP status ${res.statusCode}`));
      }
      let raw = '';
      res.on('data', chunk => { raw += chunk; });
      res.on('end', () => {
        try {
          resolve(JSON.parse(raw));
        } catch (e) {
          reject(e);
        }
      });
    });
    req.on('error', reject);
    req.setTimeout(timeoutMs, () => {
      req.destroy();
      reject(new Error('Request timed out'));
    });
  });
}

// Target classifier
function classifyTarget(raw) {
  const target = (raw || '').trim();
  if (!target) return null;

  // CIDR check
  if (target.includes('/')) {
    const [ip, mask] = target.split('/');
    if (net.isIPv4(ip) && Number(mask) >= 0 && Number(mask) <= 32) {
      return { type: 'cidr', ip, mask: Number(mask), full: target };
    }
  }

  // IPv4 check
  if (net.isIPv4(target)) {
    return { type: 'ip', ip: target, full: target };
  }

  // IPv6 check
  if (net.isIPv6(target)) {
    return { type: 'ipv6', ip: target, full: target };
  }

  // Domain / FQDN check
  if (/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(target)) {
    return { type: 'domain', domain: target.toLowerCase(), full: target };
  }

  return { type: 'unknown', full: target };
}

// Reverse DNS (PTR) lookup
async function getReverseDns(ip) {
  try {
    const hostnames = await dns.reverse(ip);
    return hostnames && hostnames.length > 0 ? hostnames[0] : null;
  } catch {
    return null;
  }
}

// Forward DNS lookup
async function resolveHost(domain) {
  try {
    const addresses = await dns.resolve4(domain);
    return addresses && addresses.length > 0 ? addresses[0] : null;
  } catch {
    return null;
  }
}

// BGP Origin & Prefix overview from live RIPE Stat API
async function getBgpInfo(ip) {
  const cacheKey = `bgp:${ip}`;
  const cached = getCached(cacheKey);
  if (cached) return cached;

  // Only what RIPE Stat reports: no guessed /24 and no hardcoded owners when the lookup fails
  let asn = 'UNKNOWN';
  let asName = 'Not announced in BGP';
  let prefix = null;
  let holder = null;

  try {
    const data = await fetchJson(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${encodeURIComponent(ip)}`, {}, 5000);
    if (data && data.data) {
      // For an unannounced IP, RIPE Stat echoes the IP itself; only a CIDR is a routed prefix
      if (data.data.announced && String(data.data.resource || '').includes('/')) prefix = data.data.resource;
      if (Array.isArray(data.data.asns) && data.data.asns.length > 0) {
        const firstAsn = data.data.asns[0];
        asn = `AS${firstAsn.asn}`;
        asName = firstAsn.holder || asn;
        holder = firstAsn.holder || null;
      }
    }
  } catch (e) {
    // Lookup failed: report it, and do not cache so the next audit retries
    return { asn: 'UNKNOWN', asName: `RIPE Stat unreachable (${e.message})`, prefix: null, holder: null, error: e.message };
  }

  const result = { asn, asName, prefix, holder };
  setCached(cacheKey, result);
  return result;
}

// RPKI ROA Validation
// Fix: Never default to 'valid' on error; honestly report unknown/error if RIPE query fails.
// Cloudflare validates independently from its public VRP export (rpki-cloudflare.js).
async function getRpkiValidation(asnStr, prefix) {
  const asnNumber = asnStr.replace(/^AS/i, '');
  const cacheKey = `rpki:${asnNumber}:${prefix}`;
  const cached = getCached(cacheKey);
  if (cached) return cached;

  let ripeStatus = 'UNKNOWN';
  let ripeMessage = 'Querying RIPE NCC Routinator...';
  let maxLength = null; // only known from a validating ROA

  if (!prefix) {
    ripeStatus = 'UNKNOWN';
    ripeMessage = 'No routed prefix: the IP is not announced in BGP, so there is no route to validate.';
  } else if (asnNumber && asnNumber !== 'UNKNOWN') {
    try {
      const ripeData = await fetchJson(`https://stat.ripe.net/data/rpki-validation/data.json?resource=${asnNumber}&prefix=${encodeURIComponent(prefix)}`, {}, 5000);
      if (ripeData && ripeData.data && ripeData.data.status) {
        ripeStatus = ripeData.data.status.toUpperCase();
        if (ripeStatus === 'VALID') {
          ripeMessage = `Covering ROA matches Prefix ${prefix} and Origin AS${asnNumber}.`;
        } else if (ripeStatus === 'INVALID_ASN') {
          ripeMessage = `ROA validation failed: no ROA authorises Origin AS${asnNumber} for ${prefix} (possible hijack or missing ROA).`;
        } else if (ripeStatus === 'INVALID_LENGTH') {
          ripeMessage = `ROA validation failed: ${prefix} is more specific than the ROA maxLength for AS${asnNumber}.`;
        } else if (ripeStatus.startsWith('INVALID')) {
          ripeMessage = `ROA validation failed: Prefix or MaxLength mismatch for Origin AS${asnNumber}.`;
        } else if (ripeStatus === 'NOT_FOUND' || ripeStatus === 'NOT-FOUND') {
          ripeMessage = `No covering ROA found for Prefix ${prefix} in global repositories.`;
        } else {
          ripeMessage = `ROA Status: ${ripeStatus}`;
        }

        if (Array.isArray(ripeData.data.validating_roas) && ripeData.data.validating_roas.length > 0) {
          const roa = ripeData.data.validating_roas[0];
          if (roa.max_length) maxLength = roa.max_length;
        }
      } else {
        ripeStatus = 'UNKNOWN';
        ripeMessage = 'RIPE Routinator returned empty status payload.';
      }
    } catch (err) {
      ripeStatus = 'ERROR';
      ripeMessage = `RIPE NCC query error: ${err.message}`;
    }
  } else {
    ripeStatus = 'UNKNOWN';
    ripeMessage = 'Cannot validate ROA: Origin ASN is unresolved.';
  }

  // Cloudflare: independent RFC 6811 validation against Cloudflare's own VRP export
  const cf = prefix
    ? rpkiCloudflare.validate(prefix, asnNumber)
    : { status: 'UNKNOWN', message: 'No routed prefix to validate', covering: [] };

  // RIPE is primary; Cloudflare decides only when RIPE could not answer. Disagreement is surfaced.
  // RIPE reports INVALID_ASN / INVALID_LENGTH; both are INVALID for the overall verdict
  const norm = s => (s === 'NOT-FOUND' || s === 'NOT_FOUND' ? 'NOT-FOUND' : String(s).startsWith('INVALID') ? 'INVALID' : s);
  const decisive = s => ['VALID', 'INVALID', 'NOT-FOUND'].includes(s);
  const ripeN = norm(ripeStatus);
  const cfN = norm(cf.status);
  const overallStatus = decisive(ripeN) ? ripeN : decisive(cfN) ? cfN : 'UNKNOWN';
  const disagree = decisive(ripeN) && decisive(cfN) && ripeN !== cfN;

  const result = {
    status: overallStatus,
    prefix,
    asn: asnStr,
    maxLength,
    disagree,
    ripe: {
      engine: 'RIPE NCC (RIPE Stat rpki-validation)',
      status: ripeStatus,
      message: ripeMessage
    },
    cloudflare: {
      engine: 'Cloudflare rpki-client VRP export',
      status: cf.status,
      message: cf.message
    },
    // The ROAs (VRPs) that cover this prefix, from Cloudflare's export
    relatedPrefixes: cf.covering.map(c => ({
      prefix: c.prefix,
      maxLength: c.maxLength,
      asn: c.asn,
      ta: c.ta,
      status: c.matches ? 'MATCH' : 'NO MATCH'
    }))
  };

  // Do not cache while the VRP export is still loading, or the audit would keep a stale LOADING
  // and never cache a failed source: the next audit retries it
  if (cf.status !== 'LOADING' && ripeStatus !== 'ERROR') setCached(cacheKey, result);
  return result;
}

// Real-time DNSBL threat queries
// Public IPv4 DNSBL zones (free for low-volume lookups). SORBS is omitted: it shut down in 2024.
// NiX Spam and WPBL are omitted: they never answered through the local resolvers (tested 2026-10-31).
const DNSBL_PROVIDERS = [
  { name: 'Spamhaus ZEN', zone: 'zen.spamhaus.org', spamhaus: true },
  { name: 'Barracuda Reputation', zone: 'b.barracudacentral.org' },
  { name: 'SpamCop', zone: 'bl.spamcop.net' },
  { name: '0spam', zone: 'bl.0spam.org' },
  { name: '0spam RBL', zone: 'rbl.0spam.org' },
  { name: 'PSBL (Passive Spam Block List)', zone: 'psbl.surriel.com' },
  { name: 'Mailspike', zone: 'bl.mailspike.net' },
  { name: 'UCEPROTECT Level 1 (IP)', zone: 'dnsbl-1.uceprotect.net' },
  { name: 'UCEPROTECT Level 2 (Allocation)', zone: 'dnsbl-2.uceprotect.net' },
  { name: 'UCEPROTECT Level 3 (ASN)', zone: 'dnsbl-3.uceprotect.net' },
  { name: 'DroneBL', zone: 'dnsbl.dronebl.org' },
  { name: 'GBUdb Truncate', zone: 'truncate.gbudb.net' },
  { name: 'SPFBL', zone: 'dnsbl.spfbl.net' },
  { name: 'S5H', zone: 'all.s5h.net' },
  { name: 'Blocklist.de', zone: 'bl.blocklist.de' },
  { name: 'JustSpam', zone: 'dnsbl.justspam.org' },
  { name: 'InterServer', zone: 'rbl.interserver.net' },
  { name: 'SpamRATS Spam', zone: 'spam.spamrats.com' },
  { name: 'SpamRATS Dyna', zone: 'dyna.spamrats.com' },
  { name: 'SpamRATS NoPtr', zone: 'noptr.spamrats.com' },
  { name: 'NordSpam', zone: 'bl.nordspam.com' },
  { name: 'Suomispam', zone: 'bl.suomispam.net' },
  { name: 'SWINOG', zone: 'dnsrbl.swinog.ch' },
  { name: 'SEM Black', zone: 'bl.spameatingmonkey.net' },
  { name: 'SEM Backscatter', zone: 'backscatter.spameatingmonkey.net' },
  { name: 'Lashback UBL', zone: 'ubl.unsubscore.com' },
  { name: 'DRMX', zone: 'bl.drmx.org' },
  { name: 'ZapBL', zone: 'dnsbl.zapbl.net' }
];

const SPAMHAUS_CODES = {
  '127.0.0.2': 'Spamhaus SBL: direct spam source',
  '127.0.0.3': 'Spamhaus SBL CSS: snowshoe spam',
  '127.0.0.4': 'Spamhaus XBL: exploited host / botnet',
  '127.0.0.5': 'Spamhaus XBL: exploited host',
  '127.0.0.6': 'Spamhaus XBL: exploited host',
  '127.0.0.7': 'Spamhaus XBL: exploited host',
  '127.0.0.9': 'Spamhaus DROP: hijacked / criminal netblock',
  '127.0.0.10': 'Spamhaus PBL: end-user range (ISP policy, not abuse)',
  '127.0.0.11': 'Spamhaus PBL: end-user range (Spamhaus policy, not abuse)'
};

// SPFBL (https://spfbl.net/en/dnsbl/): only .2 is abuse
const SPFBL_CODES = {
  '127.0.0.3': 'SPFBL: responsible party not identifiable, or mail server not RFC 5321 compliant',
  '127.0.0.4': 'SPFBL: NAT, residential or not a mail host (not abuse)',
  '127.0.0.5': 'SPFBL: address range without working abuse handling (not this IP)'
};

function interpretDnsblCode(provider, code) {
  if (provider.spamhaus && code.startsWith('127.255.255.')) {
    // 252 typo, 254 query via public/open resolver, 255 excessive queries
    return { status: 'ERROR', reason: `Spamhaus refused the query (${code}): use a non-public DNS resolver` };
  }
  if (!/^127\.\d+\.\d+\.\d+$/.test(code)) {
    return { status: 'ERROR', reason: `Non-standard answer ${code}` };
  }
  // PBL marks end-user ranges that should not send mail directly: a policy entry, not abuse
  if (provider.spamhaus && (code === '127.0.0.10' || code === '127.0.0.11')) {
    return { status: 'POLICY', reason: SPAMHAUS_CODES[code] };
  }
  if (provider.zone === 'dnsbl.spfbl.net' && SPFBL_CODES[code]) return { status: 'POLICY', reason: SPFBL_CODES[code] };
  return { status: 'LISTED', reason: (provider.spamhaus && SPAMHAUS_CODES[code]) || `Listed (return code ${code})` };
}

// Map a DNSBL answer to LISTED, POLICY or ERROR, never a silent OK. A zone may send several records
// (Spamhaus ZEN: PBL and XBL together): all of them count and the worst one decides.
function interpretDnsblAnswer(provider, addresses) {
  const all = addresses.map(code => interpretDnsblCode(provider, code));
  const pick = status => all.filter(v => v.status === status);
  const worst = ['LISTED', 'ERROR', 'POLICY'].map(pick).find(list => list.length) || [{ status: 'ERROR', reason: 'Empty answer' }];
  return { status: worst[0].status, reason: [...new Set(worst.map(v => v.reason))].join('; ') };
}

// Spamhaus and several other zones refuse public resolvers (8.8.8.8, 1.1.1.1). DNSBL_RESOLVER points
// lookups at the local network's own recursive DNS instead; otherwise the OS resolver is used.
const dnsblResolver = new dns.Resolver({ timeout: 3500, tries: 2 });
// A mistyped address is left out (and reported by config-check.js) instead of stopping the app
if (configCheck.dnsServers().length) dnsblResolver.setServers(configCheck.dnsServers());
// Some lists need five seconds on a cold lookup, so there is one deadline for the whole check. All 28 at once was
// measured worse (2026-11-30): the resolver drops part of a burst and 20 of 28 missed the deadline; six at a time
// keeps it answering. What has not answered by the deadline is ERROR, never clean.
const DNSBL_CONCURRENCY = 6;
const DNSBL_DEADLINE_MS = 10000;

async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

// NXDOMAIN / no A record = not listed; any other failure is reported, not treated as clean
async function lookupDnsbl(name, timeoutMs = 8000) {
  try {
    const addresses = await Promise.race([
      dnsblResolver.resolve4(name),
      new Promise((_, reject) => setTimeout(() => reject(Object.assign(new Error('timeout'), { code: 'ETIMEOUT' })), timeoutMs))
    ]);
    return { addresses: addresses && addresses.length ? addresses : null };
  } catch (e) {
    if (e.code === 'ENOTFOUND' || e.code === 'ENODATA') return { addresses: null };
    return { error: e.code === 'ETIMEOUT' ? 'Lookup timed out' : `Lookup failed (${e.code || e.message})` };
  }
}

async function checkDnsbl(ip) {
  const cacheKey = `dnsbl:${ip}`;
  const cached = getCached(cacheKey);
  if (cached) return cached;

  if (!net.isIPv4(ip)) {
    const providers = DNSBL_PROVIDERS.map(p => ({ name: p.name, zone: p.zone, listed: false, status: 'ERROR', reason: 'DNSBL lookup supports IPv4 only', action: '-' }));
    return { clean: null, complete: false, checked: 0, total: providers.length, listedCount: 0, errorCount: providers.length, summary: 'Not checked (IPv4 only)', providers };
  }

  const reverse = addr => addr.split('.').reverse().join('.');
  const deadline = Date.now() + DNSBL_DEADLINE_MS;
  const left = () => Math.max(50, deadline - Date.now());
  const checkZone = async p => {
    const row = { name: p.name, zone: p.zone, listed: false, status: 'OK', reason: '-', action: '-' };
    const target = await lookupDnsbl(`${reverse(ip)}.${p.zone}`, left());
    if (target.error) return { ...row, status: 'ERROR', reason: target.error };
    if (!target.addresses) return row;

    const verdict = interpretDnsblAnswer(p, target.addresses);
    if (verdict.status === 'POLICY') return { ...row, status: 'POLICY', reason: verdict.reason, action: '-' };
    if (verdict.status !== 'LISTED') return { ...row, status: verdict.status, reason: verdict.reason };

    // 127.0.0.1 must never be listed; a zone that lists it answers everything (dead or wildcarded)
    const canary = await lookupDnsbl(`${reverse('127.0.0.1')}.${p.zone}`, left());
    if (canary.addresses && interpretDnsblAnswer(p, canary.addresses).status === 'LISTED') {
      return { ...row, status: 'ERROR', reason: 'Zone answers every query (list offline or wildcarded)' };
    }
    return { ...row, listed: true, status: 'LISTED', reason: verdict.reason, action: 'Request delist' };
  };

  const results = await mapLimit(DNSBL_PROVIDERS, DNSBL_CONCURRENCY, checkZone);
  // Resolvers drop some queries under a burst: retry failed lookups once, a few at a time
  const failed = Date.now() > deadline - 500 ? [] : results.map((r, i) => (r.status === 'ERROR' && /timed out|failed/i.test(r.reason) ? i : -1)).filter(i => i >= 0);
  const retried = await mapLimit(failed, DNSBL_CONCURRENCY, i => checkZone(DNSBL_PROVIDERS[i]));
  failed.forEach((i, k) => { results[i] = retried[k]; });

  const listedCount = results.filter(r => r.status === 'LISTED').length;
  const errorCount = results.filter(r => r.status === 'ERROR').length;
  const policyCount = results.filter(r => r.status === 'POLICY').length;
  const checked = results.length - errorCount;
  const policyNote = policyCount ? `, ${policyCount} policy (PBL)` : '';
  const result = {
    // null = nothing could be checked: neither clean nor listed
    clean: listedCount ? false : checked ? true : null,
    complete: errorCount === 0,
    checked,
    total: results.length,
    listedCount,
    errorCount,
    policyCount,
    summary: listedCount > 0
      ? `Listed on ${listedCount} of ${checked} lists${policyNote}`
      : !checked ? 'No list could be checked'
      : `Clean on ${checked} of ${results.length} lists${policyNote}${errorCount ? ` (${errorCount} unreachable)` : ''}`,
    providers: results
  };

  setCached(cacheKey, result);
  return result;
}

// Real Windows Traceroute execution helper
function runNativeTraceroute(targetIp, maxHops = 10, timeoutMs = 6000) {
  return new Promise(resolve => {
    if (!net.isIPv4(targetIp)) return resolve(null);
    if (demo.on) return resolve(parseTracertLines(demo.tracert(targetIp, maxHops), targetIp));
    const win = process.platform === 'win32';
    const child = win
      ? spawn('tracert.exe', ['-d', '-w', '600', '-h', String(maxHops), targetIp])
      : spawn('traceroute', ['-n', '-q', '3', '-w', '1', '-m', String(maxHops), targetIp]);
    const parse = raw => parseTracertLines(win ? raw : linuxToTracert(raw), targetIp);
    let stdout = '';

    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', () => {});

    const timer = setTimeout(() => {
      try { child.kill(); } catch {}
      resolve(parse(stdout));
    }, timeoutMs);

    child.on('close', () => {
      clearTimeout(timer);
      resolve(parse(stdout));
    });

    child.on('error', () => {
      clearTimeout(timer);
      resolve(null);
    });
  });
}

// " 3  10.0.0.1  1.2 ms  1.1 ms *" -> tracert's layout. Several routers on one hop: the one that answered most.
function linuxToTracert(raw) {
  return String(raw || '').split(/\r?\n/).map(line => {
    const m = /^\s*(\d{1,2})\s+(.+)$/.exec(line);
    if (!m) return '';
    const replies = new Map();
    let ip = null;
    let stars = 0;
    for (const [tok] of m[2].matchAll(/\d+\.\d+\.\d+\.\d+|[\d.]+(?=\s*ms)|\*/g)) {
      if (tok === '*') stars++;
      else if (net.isIPv4(tok)) { ip = tok; if (!replies.has(ip)) replies.set(ip, []); } else if (ip) replies.get(ip).push(Number(tok));
    }
    if (!replies.size) return `${m[1]} * * * Request timed out.`;
    const [best, times] = [...replies].sort((a, b) => b[1].length - a[1].length)[0];
    return `${m[1]} ${times.map(t => (t < 1 ? '<1 ms' : `${Math.round(t)} ms`)).join(' ')} ${'* '.repeat(stars)}${best}`;
  }).join('\n');
}

function parseTracertLines(raw, targetIp) {
  if (!raw) return null;
  const lines = raw.split(/\r?\n/);
  const hops = [];

  for (const line of lines) {
    // Matches tracert output line e.g. "  2     5 ms     6 ms     3 ms  1.32.209.125"
    // or "  1     *        *        *     Request timed out."
    const match = line.match(/^\s*(\d{1,2})\s+(.+)$/);
    if (!match) continue;

    const hopIndex = parseInt(match[1], 10);
    const rest = match[2].trim();

    if (rest.includes('Request timed out.')) {
      hops.push({
        hop: hopIndex,
        ip: '???',
        loss: '100%',
        snt: 3,
        last: 'timeout',
        avg: 0,
        best: 0,
        wrst: 0,
        stdev: 0,
        rtt: 'timeout'
      });
      continue;
    }

    // Extract IP address at the end of the line
    const ipMatch = rest.match(/([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\s*$/);
    const ip = ipMatch ? ipMatch[1] : '???';

    // Extract ms values; each "*" is a probe that got no reply (tracert sends 3 per hop)
    const msMatches = [...rest.matchAll(/(<1|\d+)\s*ms/g)].map(m => m[1] === '<1' ? 0.5 : parseFloat(m[1]));
    const stars = (rest.replace(/\d+\.\d+\.\d+\.\d+.*$/, '').match(/\*/g) || []).length;
    const sent = msMatches.length + stars;
    const last = msMatches.length > 0 ? `${msMatches[msMatches.length - 1]}ms` : '0ms';
    const avg = msMatches.length > 0 ? Number((msMatches.reduce((a, b) => a + b, 0) / msMatches.length).toFixed(1)) : 0;
    const best = msMatches.length > 0 ? Math.min(...msMatches) : 0;
    const wrst = msMatches.length > 0 ? Math.max(...msMatches) : 0;

    hops.push({
      hop: hopIndex,
      ip,
      loss: `${sent ? Math.round((stars / sent) * 100) : 0}%`,
      snt: sent || msMatches.length,
      last,
      avg,
      best,
      wrst,
      stdev: msMatches.length > 1 ? Number(Math.sqrt(msMatches.reduce((acc, v) => acc + (v - avg) ** 2, 0) / msMatches.length).toFixed(1)) : 0,
      rtt: `${avg || 1.0} ms`
    });
  }

  return hops.length > 0 ? hops : null;
}

// MTR / TCP vantage points: this host or a real Globalping probe in that network (Indonesia unless
// a country is given). Every remote entry was checked to have Globalping probes there; none are modeled.
const MTR_VANTAGES = {
  local: { label: 'Local ISP (this host, tracert)', group: 'Local' },
  aws: { label: 'AWS Jakarta', group: 'Cloud', asn: 16509 },
  google: { label: 'Google Cloud Jakarta', group: 'Cloud', asn: 396982 },
  akamai: { label: 'Akamai (Linode) Jakarta', group: 'Cloud', asn: 63949 },
  alibaba: { label: 'Alibaba Cloud Jakarta', group: 'Cloud', asn: 45102 },
  huawei: { label: 'Huawei Cloud Jakarta', group: 'Cloud', asn: 136907 },
  oracle: { label: 'Oracle Cloud Jakarta', group: 'Cloud', asn: 31898 },
  telkom: { label: 'Telkom Indonesia', group: 'Indonesian ISP', asn: 7713 },
  telkomsel: { label: 'Telkomsel', group: 'Indonesian ISP', asn: 23693 },
  indosat: { label: 'Indosat', group: 'Indonesian ISP', asn: 4761 },
  xl: { label: 'XL Axiata', group: 'Indonesian ISP', asn: 139994 },
  biznet: { label: 'Biznet', group: 'Indonesian ISP', asn: 17451 },
  linknet: { label: 'Linknet (First Media)', group: 'Indonesian ISP', asn: 23700 },
  'do-sg': { label: 'DigitalOcean Singapore', group: 'Singapore', asn: 14061, country: 'SG' },
  'oracle-sg': { label: 'Oracle Cloud Singapore', group: 'Singapore', asn: 31898, country: 'SG' },
  'google-sg': { label: 'Google Cloud Singapore', group: 'Singapore', asn: 396982, country: 'SG' },
  'akamai-sg': { label: 'Akamai (Linode) Singapore', group: 'Singapore', asn: 63949, country: 'SG' }
};

// Run one Globalping MTR and wait for the result (probes usually report within 5-20 s)
async function runGlobalpingMtr(targetIp, location, waitMs = 45000, type = 'mtr', measurementOptions = { protocol: 'ICMP', packets: 3 }) {
  const created = await requestJson('POST', `${GLOBALPING_API}/measurements`, {
    type,
    target: targetIp,
    locations: [location],
    limit: 1,
    measurementOptions
  }, globalpingHeaders());

  const deadline = Date.now() + waitMs;
  while (Date.now() < deadline) {
    await new Promise(r => setTimeout(r, 1500));
    const data = await fetchJson(`${GLOBALPING_API}/measurements/${encodeURIComponent(created.id)}`, { headers: globalpingHeaders() }, 6000);
    if (data.status === 'in-progress') continue;
    const r = data.results?.[0];
    if (!r || r.result?.status !== 'finished' || !Array.isArray(r.result.hops)) {
      throw new Error(String(r?.result?.rawOutput || 'probe returned no hops').split('\n')[0]);
    }
    return { probe: r.probe || {}, hops: parseGlobalpingHops(r.result.hops) };
  }
  throw new Error('probe did not report in time');
}

async function generateMtrHops(targetIp, vantage) {
  const key = MTR_VANTAGES[vantage] ? vantage : 'local';
  const v = MTR_VANTAGES[key];
  const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 19);
  const base = { vantage: key, target: targetIp, timestamp };

  if (key === 'local') {
    const liveHops = await runNativeTraceroute(targetIp, 15, 20000);
    if (!liveHops) return { ...base, mode: 'UNAVAILABLE', probeLabel: v.label, error: 'Native tracert unavailable on this host or target is not IPv4', hops: [] };
    return { ...base, mode: 'LIVE_MEASUREMENT', probeLabel: 'LIVE HOST INTERFACE (local gateway tracert)', hops: await enrichHops(liveHops) };
  }

  try {
    const { probe, hops } = await runGlobalpingMtr(targetIp, { asn: v.asn, country: v.country || GLOBALPING_PREFERRED_COUNTRY });
    const where = [probe.city, probe.country].filter(Boolean).join(', ');
    return {
      ...base,
      mode: 'GLOBALPING_MTR',
      probeLabel: `${v.label}: Globalping probe AS${probe.asn}${where ? ` (${where})` : ''}${probe.network ? ` · ${probe.network}` : ''}`,
      hops: await enrichHops(hops)
    };
  } catch (e) {
    const reason = e.status === 422 ? 'no Globalping probe in this network right now' : e.message;
    return { ...base, mode: 'UNAVAILABLE', probeLabel: v.label, error: `Globalping: ${reason}`, hops: [] };
  }
}

// One real TCP connect from this host: OPEN (handshake), CLOSED (RST), FILTERED (no answer)
function tcpConnect(targetIp, port, timeoutMs = 3000) {
  if (demo.on) return Promise.resolve(demo.tcpConnect(targetIp, port));
  return new Promise(resolve => {
    const start = process.hrtime.bigint();
    const ms = () => Number(process.hrtime.bigint() - start) / 1e6;
    const socket = new net.Socket();
    let settled = false;
    const finish = r => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(r);
    };
    socket.setTimeout(timeoutMs);
    socket.connect(port, targetIp, () => finish({ status: 'OPEN', connectMs: Number(ms().toFixed(2)) }));
    socket.on('timeout', () => finish({ status: 'FILTERED', connectMs: null, detail: `no answer within ${timeoutMs} ms` }));
    socket.on('error', e => finish(e.code === 'ECONNREFUSED'
      ? { status: 'CLOSED', connectMs: Number(ms().toFixed(2)), detail: 'connection refused (RST)' }
      : { status: e.code === 'EHOSTUNREACH' || e.code === 'ENETUNREACH' ? 'UNREACHABLE' : 'FILTERED', connectMs: null, detail: e.code || e.message }));
  });
}

// Quick port states from this host (TCP connect only, no route): used by the automatic check after an audit
async function checkPorts(targetIp, ports) {
  const results = await Promise.all(ports.map(p => tcpConnect(targetIp, p).then(r => ({ port: p, ...r }))));
  return { target: targetIp, checkedAt: new Date().toISOString(), ports: results };
}

// TCP port check: from this host (real connect + ICMP tracert route), or a real TCP SYN
// traceroute to the port from a Globalping probe in the chosen network.
async function probeTcpTrace(targetIp, port = 80, vantage = 'local') {
  const key = MTR_VANTAGES[vantage] ? vantage : 'local';
  const v = MTR_VANTAGES[key];
  const base = { target: targetIp, port, vantage: key };

  if (key === 'local') {
    const [conn, route] = await Promise.all([tcpConnect(targetIp, port), runNativeTraceroute(targetIp, 15, 20000)]);
    return {
      ...base,
      mode: 'LOCAL_TCP_CONNECT',
      probeLabel: 'This host: TCP connect to the port, route from ICMP tracert',
      status: conn.status,
      connectMs: conn.connectMs,
      detail: conn.detail || null,
      routeKind: 'ICMP tracert (not TCP)',
      hops: route ? await enrichHops(route) : [],
      routeError: route ? null : 'tracert unavailable on this host or target is not IPv4'
    };
  }

  try {
    const { probe, hops } = await runGlobalpingMtr(targetIp, { asn: v.asn, country: v.country || GLOBALPING_PREFERRED_COUNTRY }, 45000,
      'traceroute', { protocol: 'TCP', port });
    const where = [probe.city, probe.country].filter(Boolean).join(', ');
    const last = hops.length ? hops[hops.length - 1] : null;
    const reached = Boolean(last && last.ip === targetIp);
    return {
      ...base,
      mode: 'GLOBALPING_TCP_TRACEROUTE',
      probeLabel: `${v.label}: Globalping probe AS${probe.asn}${where ? ` (${where})` : ''}${probe.network ? ` · ${probe.network}` : ''}`,
      // A TCP traceroute that reaches the target got a SYN-ACK or RST back from it
      status: reached ? 'REACHED' : 'NOT REACHED',
      connectMs: reached ? last.avg : null,
      detail: reached ? 'target answered the TCP SYN (open or closed: Globalping does not say which)' : 'TCP SYN got no answer from the target (filtered or dropped on path)',
      routeKind: `TCP SYN traceroute to port ${port}`,
      hops: await enrichHops(hops)
    };
  } catch (e) {
    const reason = e.status === 422 ? 'no Globalping probe in this network right now' : e.message;
    return { ...base, mode: 'UNAVAILABLE', probeLabel: v.label, status: 'UNKNOWN', connectMs: null, error: `Globalping: ${reason}`, hops: [] };
  }
}

// ---------------------------------------------------------------------------
// Dual-View Trace: outbound (local tracert, LOCAL -> target) vs inbound
// (Globalping or RIPE Atlas probe inside the target ASN tracing back to the local network's
// public IP). The return path cannot be observed from this host, so it is only
// reported from a real probe measurement; otherwise UNAVAILABLE / ERROR.
// ---------------------------------------------------------------------------

const ATLAS_API = 'https://atlas.ripe.net/api/v2';

// Operator labels for your own infrastructure, by hop IP, e.g. { '10.0.0.1': { label: 'Core router', lan: true } }.
// `lan` hops sit on the internal addressing plan and are excluded from public ASN/rDNS enrichment.
const KNOWN_HOPS = {};

// Generic IX keywords plus Indonesian exchanges seen in hop PTRs (e.g. 64611.epix.id, for.iix.use.only)
const IXP_PATTERN = /(^|[^a-z])(i?ix|ixp|openixp|epix|cdix|bbix|jkt-?ix|nix|exchange)([^a-z]|$)/i;

function isPrivateIp(ip) {
  if (!net.isIPv4(ip)) return false;
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254);
}

function withTimeout(promise, ms, fallback = null) {
  return Promise.race([promise, new Promise(resolve => setTimeout(() => resolve(fallback), ms))]);
}

// JSON request helper for non-GET calls (Globalping / RIPE Atlas measurement creation)
function requestJson(method, url, body, headers = {}, timeoutMs = 8000) {
  if (demo.on) return demo.requestJson(method, url, body);
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : null;
    const req = https.request(url, {
      method,
      headers: {
        'User-Agent': 'Alkern-NET/1.0 (+https://github.com/alkern-projects/Alkern-NET)',
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
        ...headers
      }
    }, res => {
      let raw = '';
      res.on('data', chunk => { raw += chunk; });
      res.on('end', () => {
        let data = null;
        try { data = raw ? JSON.parse(raw) : null; } catch { /* non-JSON body */ }
        if (res.statusCode < 200 || res.statusCode >= 300) {
          const detail = data?.error?.errors?.[0]?.detail || data?.error?.detail || data?.error?.message || `HTTP status ${res.statusCode}`;
          return reject(Object.assign(new Error(detail), { status: res.statusCode }));
        }
        resolve(data);
      });
    });
    req.on('error', reject);
    req.setTimeout(timeoutMs, () => {
      req.destroy();
      reject(new Error('Request timed out'));
    });
    if (payload) req.write(payload);
    req.end();
  });
}

// LOCAL public egress IP (destination for the inbound trace)
async function getPublicIp() {
  if (!demo.on && process.env.LOCAL_PUBLIC_IP && net.isIPv4(process.env.LOCAL_PUBLIC_IP)) return process.env.LOCAL_PUBLIC_IP;
  const cached = getCached('publicip');
  if (cached) return cached;
  try {
    const data = await fetchJson('https://stat.ripe.net/data/whats-my-ip/data.json', {}, 5000);
    const ip = data?.data?.ip;
    if (net.isIPv4(ip)) {
      setCached('publicip', ip);
      return ip;
    }
  } catch { /* fall through */ }
  return null;
}

// Attach hostname (operator label or PTR) and origin ASN to each responding hop
async function enrichHops(hops) {
  return Promise.all(hops.map(async h => {
    const known = KNOWN_HOPS[h.ip];
    // Keep hostname/ASN a provider already reported (Globalping mtr); look up only what is missing
    const out = { ...h, hostname: known ? known.label : (h.hostname || null), asn: h.asn || null, asName: null };
    if (!net.isIPv4(h.ip) || (known && known.lan) || isPrivateIp(h.ip)) return out;

    // A hop on an IX peering LAN belongs to the exchange, not to the member ASN RIPE Stat returns
    const ix = await withTimeout(ixp.lookup(h.ip), 8000);
    if (ix) {
      out.ixp = ix.ix;
      out.asn = null;
      out.asName = `IXP: ${ix.ix}`;
      if (!out.hostname) out.hostname = await withTimeout(getReverseDns(h.ip), 2500);
      return out;
    }

    const [ptr, bgp] = await Promise.all([out.hostname ? null : withTimeout(getReverseDns(h.ip), 2500), getBgpInfo(h.ip)]);
    if (!out.hostname && ptr) out.hostname = ptr;
    if (bgp.asn !== 'UNKNOWN') {
      out.asn = out.asn || bgp.asn;
      out.asName = bgp.asName;
      if (bgp.prefix) out.rpki = rpkiCloudflare.validate(bgp.prefix, bgp.asn).status;
    }
    return out;
  }));
}

// Convert a RIPE Atlas traceroute result into the shared hop format
function parseAtlasHops(result) {
  return (result || []).map(h => {
    const replies = Array.isArray(h.result) ? h.result : [];
    const ok = replies.filter(r => r.from && typeof r.rtt === 'number');
    const rtts = ok.map(r => r.rtt);
    if (rtts.length === 0) {
      return { hop: h.hop, ip: '???', loss: '100%', snt: replies.length, last: 'timeout', avg: 0, best: 0, wrst: 0, stdev: 0 };
    }
    const avg = rtts.reduce((a, b) => a + b, 0) / rtts.length;
    const stdev = Math.sqrt(rtts.reduce((a, b) => a + (b - avg) ** 2, 0) / rtts.length);
    return {
      hop: h.hop,
      ip: ok[0].from,
      loss: `${Math.round((1 - ok.length / replies.length) * 100)}%`,
      snt: replies.length,
      last: `${rtts[rtts.length - 1].toFixed(1)}ms`,
      avg: Number(avg.toFixed(1)),
      best: Number(Math.min(...rtts).toFixed(1)),
      wrst: Number(Math.max(...rtts).toFixed(1)),
      stdev: Number(stdev.toFixed(1))
    };
  });
}

function lastResponding(hops) {
  for (let i = hops.length - 1; i >= 0; i--) if (hops[i].ip !== '???') return hops[i];
  return null;
}

function asPath(hops) {
  const path = [];
  for (const h of hops) if (h.asn && path[path.length - 1] !== h.asn) path.push(h.asn);
  return path;
}

// Compare forward and return paths: hop count, end-to-end RTT, and AS path
function compareTraces(outHops, inHops) {
  const outLast = lastResponding(outHops);
  const inLast = lastResponding(inHops);
  const outAs = asPath(outHops);
  const inAs = asPath(inHops);
  // null when either side has no ASN data (e.g. RIPE Stat unreachable): judge on hop count only
  const asPathMatch = outAs.length > 0 && inAs.length > 0
    ? outAs.join(',') === [...inAs].reverse().join(',')
    : null;
  const hopDiff = Math.abs(outHops.length - inHops.length);

  return {
    symmetric: hopDiff === 0 && asPathMatch !== false,
    hopDiff,
    asPathMatch,
    outbound: { hops: outHops.length, rttMs: outLast ? outLast.avg : null, asPath: outAs },
    inbound: { hops: inHops.length, rttMs: inLast ? inLast.avg : null, asPath: inAs }
  };
}

// BGP peering & transit strip: LAN gateway -> LOCAL edge -> peering/IXP -> destination
function summarizePath(outHops, inHops = []) {
  // LAN gateway only when hop 1 answered on internal addressing; never borrow a public hop for it
  const first = outHops[0];
  const lan = first && first.ip !== '???' && ((KNOWN_HOPS[first.ip] && KNOWN_HOPS[first.ip].lan) || isPrivateIp(first.ip)) ? first : null;
  const responding = outHops.filter(h => h.ip !== '???');
  const edge = responding.find(h => h.asn);
  const handoff = edge ? responding.find(h => h.asn && h.asn !== edge.asn) : null;
  // IXP: PeeringDB match first, then the name pattern. Prefer the outbound path; a hop that only
  // appears on the return path is labelled as such (it is not on our route to the target).
  const isIxp = h => h.ixp || IXP_PATTERN.test(h.hostname || '') || IXP_PATTERN.test(h.asName || '');
  const outIxp = outHops.find(isIxp);
  const inIxp = outIxp ? null : inHops.find(isIxp);
  const ixpHop = outIxp || inIxp;
  const dest = lastResponding(outHops);

  return {
    lanGateway: lan ? { ip: lan.ip, label: lan.hostname || 'LAN Gateway' } : null,
    edge: edge ? { ip: edge.ip, asn: edge.asn, label: edge.hostname || edge.asName } : null,
    peering: ixpHop
      ? { type: 'IXP', direction: outIxp ? 'outbound' : 'return', ip: ixpHop.ip, label: ixpHop.ixp || ixpHop.hostname || ixpHop.asName }
      : handoff
        ? { type: 'DIRECT', ip: handoff.ip, asn: handoff.asn, label: handoff.asName }
        : null,
    destination: dest ? { ip: dest.ip, rttMs: dest.avg } : null
  };
}

// Convert Globalping mtr (or traceroute) hops into the shared hop format
function parseGlobalpingHops(hops) {
  const r1 = n => Number(Number(n).toFixed(1));
  return (hops || []).map((h, i) => {
    const s = h.stats || {};
    const rtts = (h.timings || []).map(t => t.rtt).filter(n => typeof n === 'number');
    const sent = typeof s.total === 'number' ? s.total : (h.timings || []).length;
    if (!h.resolvedAddress || (rtts.length === 0 && !s.rcv)) {
      // No probe sent to this hop (SNT 0) is not 100% loss
      return { hop: i + 1, ip: '???', loss: sent ? '100%' : null, snt: sent, last: 'timeout', avg: 0, best: 0, wrst: 0, stdev: 0 };
    }
    const mean = rtts.length ? rtts.reduce((a, b) => a + b, 0) / rtts.length : 0;
    const avg = typeof s.avg === 'number' ? s.avg : mean;
    return {
      hop: i + 1,
      ip: h.resolvedAddress,
      // "_gateway" and similar are probe-local resolver names, not PTR records
      hostname: h.resolvedHostname && h.resolvedHostname !== h.resolvedAddress && !h.resolvedHostname.startsWith('_') ? h.resolvedHostname : null,
      asn: Array.isArray(h.asn) && h.asn.length ? `AS${h.asn[0]}` : null,
      loss: `${Math.round(typeof s.loss === 'number' ? s.loss : 0)}%`,
      snt: sent,
      last: `${r1(rtts.length ? rtts[rtts.length - 1] : avg)}ms`,
      avg: r1(avg),
      best: r1(typeof s.min === 'number' ? s.min : Math.min(...rtts)),
      wrst: r1(typeof s.max === 'number' ? s.max : Math.max(...rtts)),
      stdev: r1(typeof s.stDev === 'number' ? s.stDev : 0)
    };
  });
}

const GLOBALPING_API = 'https://api.globalping.io/v1';
const globalpingHeaders = () => (process.env.GLOBALPING_TOKEN ? { Authorization: `Bearer ${process.env.GLOBALPING_TOKEN}` } : {});

// Return path target -> LOCAL. Globalping (free, no key) by default; RIPE Atlas when its key is set.
async function startInboundTrace(targetAsn) {
  const asnNum = Number(String(targetAsn || '').replace(/^AS/i, ''));
  if (!Number.isInteger(asnNum) || asnNum <= 0) {
    return { status: 'UNAVAILABLE', reason: 'Target ASN unknown: cannot select a probe inside the target network' };
  }
  const localPublicIp = await getPublicIp();
  if (!localPublicIp) {
    return { status: 'UNAVAILABLE', reason: 'LOCAL public IP unknown: set LOCAL_PUBLIC_IP in .env' };
  }
  return process.env.RIPE_ATLAS_API_KEY ? startAtlasTrace(asnNum, localPublicIp) : startGlobalpingTrace(asnNum, localPublicIp);
}

// Probes in the same country as LOCAL are tried first: anycast ASNs (Google, Cloudflare) otherwise
// get a probe on another continent, whose return path says nothing about the local route.
const GLOBALPING_PREFERRED_COUNTRY = 'ID';

async function startGlobalpingTrace(asnNum, localPublicIp) {
  const create = location => requestJson('POST', `${GLOBALPING_API}/measurements`, {
    type: 'mtr',
    target: localPublicIp,
    locations: [location],
    limit: 1,
    measurementOptions: { protocol: 'ICMP', packets: 3 }
  }, globalpingHeaders());

  // Probe choice, best first: target ASN in Indonesia, target ASN anywhere, then a proxy probe in
  // any Indonesian network. A proxy is not inside the target network, so it is flagged as such.
  const attempts = [
    { location: { asn: asnNum, country: GLOBALPING_PREFERRED_COUNTRY }, proxy: false },
    { location: { asn: asnNum }, proxy: false },
    { location: { country: GLOBALPING_PREFERRED_COUNTRY }, proxy: true }
  ];
  try {
    for (const attempt of attempts) {
      let data;
      try {
        data = await create(attempt.location);
      } catch (e) {
        if (e.status === 422) continue; // no matching probe: try the next option
        throw e;
      }
      if (!data?.id) return { status: 'ERROR', provider: 'globalping', reason: 'Globalping did not return a measurement ID' };
      return {
        status: 'PENDING',
        provider: 'globalping',
        measurementId: data.id,
        proxy: attempt.proxy,
        source: attempt.proxy
          ? `Proxy probe in Indonesia (no Globalping probe in AS${asnNum})`
          : `Globalping probe in AS${asnNum}`,
        destination: localPublicIp
      };
    }
    return { status: 'UNAVAILABLE', provider: 'globalping', reason: 'Globalping: no probe in the target ASN or in Indonesia' };
  } catch (e) {
    return { status: 'ERROR', provider: 'globalping', reason: `Globalping: ${e.message}` };
  }
}

async function getGlobalpingTrace(measurementId) {
  try {
    const data = await fetchJson(`${GLOBALPING_API}/measurements/${encodeURIComponent(measurementId)}`, { headers: globalpingHeaders() }, 6000);
    if (data.status === 'in-progress') return { status: 'PENDING', provider: 'globalping', measurementId };

    const r = data.results?.[0];
    if (!r || r.result?.status !== 'finished' || !Array.isArray(r.result.hops)) {
      const detail = String(r?.result?.rawOutput || 'probe returned no hops').split('\n')[0];
      return { status: 'UNAVAILABLE', provider: 'globalping', measurementId, reason: `Globalping: ${detail}` };
    }

    const p = r.probe || {};
    const where = [p.city, p.country].filter(Boolean).join(', ');
    const hops = await enrichHops(parseGlobalpingHops(r.result.hops));
    return {
      status: 'COMPLETE',
      provider: 'globalping',
      measurementId,
      source: `Globalping probe in AS${p.asn}${where ? ` (${where})` : ''}${p.network ? ` · ${p.network}` : ''}`,
      probeAsn: p.asn ? `AS${p.asn}` : null,
      probeCountry: p.country || null,
      probeLocation: where || null,
      hops
    };
  } catch (e) {
    return { status: 'ERROR', provider: 'globalping', measurementId, reason: `Globalping: ${e.message}` };
  }
}

// One-off RIPE Atlas traceroute from a probe in the target ASN back to LOCAL
async function startAtlasTrace(asnNum, localPublicIp) {
  const key = process.env.RIPE_ATLAS_API_KEY;
  try {
    const data = await requestJson('POST', `${ATLAS_API}/measurements/`, {
      definitions: [{
        target: localPublicIp,
        af: 4,
        type: 'traceroute',
        protocol: 'ICMP',
        description: `NET-OPS dual-view return path AS${asnNum} -> ${localPublicIp}`
      }],
      probes: [{ requested: 1, type: 'asn', value: asnNum }],
      is_oneoff: true
    }, { Authorization: `Key ${key}` });

    const measurementId = data?.measurements?.[0];
    if (!measurementId) return { status: 'ERROR', provider: 'atlas', reason: 'Atlas did not return a measurement ID' };
    return { status: 'PENDING', provider: 'atlas', measurementId, source: `RIPE Atlas probe in AS${asnNum}`, destination: localPublicIp };
  } catch (e) {
    return { status: 'ERROR', provider: 'atlas', reason: `RIPE Atlas: ${e.message}` };
  }
}

// Poll an Atlas measurement; returns COMPLETE with hops once a probe has reported
async function getAtlasTrace(measurementId) {
  const opts = process.env.RIPE_ATLAS_API_KEY ? { headers: { Authorization: `Key ${process.env.RIPE_ATLAS_API_KEY}` } } : {};
  try {
    const [results, meta] = await Promise.all([
      fetchJson(`${ATLAS_API}/measurements/${measurementId}/results/?format=json`, opts, 6000),
      fetchJson(`${ATLAS_API}/measurements/${measurementId}/`, opts, 6000)
    ]);

    if (Array.isArray(results) && results.length > 0) {
      const hops = await enrichHops(parseAtlasHops(results[0].result));
      return { status: 'COMPLETE', provider: 'atlas', measurementId, source: `RIPE Atlas probe #${results[0].prb_id}`, hops };
    }
    // Atlas status IDs: 4 Stopped, 5 Forced to stop, 6 No suitable probes, 7 Failed
    if (meta?.status && [4, 5, 6, 7].includes(meta.status.id)) {
      return { status: 'UNAVAILABLE', provider: 'atlas', measurementId, reason: `RIPE Atlas: ${meta.status.name}` };
    }
    return { status: 'PENDING', provider: 'atlas', measurementId };
  } catch (e) {
    return { status: 'ERROR', provider: 'atlas', measurementId, reason: `RIPE Atlas: ${e.message}` };
  }
}

const INBOUND_PROVIDERS = { atlas: getAtlasTrace, globalping: getGlobalpingTrace };

async function runDualTrace(targetIp) {
  const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 19);
  const bgpPromise = getBgpInfo(targetIp);
  const [rawOut, targetBgp, inbound] = await Promise.all([
    runNativeTraceroute(targetIp, 15, 20000),
    bgpPromise,
    bgpPromise.then(b => startInboundTrace(b.asn))
  ]);

  const outHops = rawOut ? await enrichHops(rawOut) : [];
  const outbound = rawOut
    ? { status: 'COMPLETE', source: 'Local gateway (tracert)', hops: outHops }
    : { status: 'UNAVAILABLE', reason: 'Native tracert unavailable on this host or target is not IPv4', hops: [] };

  // Keep outbound hops and target ASN so the inbound poll can compute the comparison later
  if (inbound.measurementId) {
    setCached(`dualtrace:${inbound.provider}:${inbound.measurementId}`, { outHops, targetAsn: targetBgp.asn });
  }

  const result = {
    target: targetIp,
    targetAsn: targetBgp.asn,
    targetAsName: targetBgp.asName,
    timestamp,
    outbound,
    inbound,
    path: summarizePath(outHops),
    comparison: null
  };
  // The demo probe has its answer at once: return both directions without making the page poll
  if (demo.on && inbound.measurementId) {
    const done = await pollDualTrace(inbound.provider, inbound.measurementId);
    if (done.comparison) return { ...result, inbound: { ...inbound, ...done.inbound }, path: done.path, comparison: done.comparison };
  }
  return result;
}

async function pollDualTrace(provider, measurementId) {
  const getTrace = INBOUND_PROVIDERS[provider];
  if (!getTrace) return { inbound: { status: 'ERROR', reason: `Unknown provider ${provider}` }, path: null, comparison: null };
  const inbound = await getTrace(measurementId);
  const ctx = getCached(`dualtrace:${provider}:${measurementId}`);
  if (inbound.status !== 'COMPLETE' || !ctx) {
    return { inbound, path: null, comparison: null };
  }
  // A probe outside the target ASN measures another network's route back to LOCAL:
  // show it side by side, but do not pass a symmetry verdict on it.
  inbound.proxy = Boolean(inbound.probeAsn && ctx.targetAsn && inbound.probeAsn !== ctx.targetAsn);
  const comparison = compareTraces(ctx.outHops, inbound.hops);
  if (inbound.proxy) Object.assign(comparison, { proxy: true, symmetric: null, asPathMatch: null });
  return {
    inbound,
    path: summarizePath(ctx.outHops, inbound.hops),
    comparison
  };
}

module.exports = {
  // shared helpers (bgp.js)
  fetchJson,
  getCached,
  setCached,
  cachedAt,
  clearCache,
  mapLimit,
  getPublicIp,
  classifyTarget,
  getReverseDns,
  resolveHost,
  getBgpInfo,
  getRpkiValidation,
  checkDnsbl,
  runNativeTraceroute,
  parseTracertLines,
  linuxToTracert,
  generateMtrHops,
  MTR_VANTAGES,
  probeTcpTrace,
  checkPorts,
  tcpConnect,
  interpretDnsblAnswer,
  parseAtlasHops,
  parseGlobalpingHops,
  compareTraces,
  summarizePath,
  runDualTrace,
  pollDualTrace
};
