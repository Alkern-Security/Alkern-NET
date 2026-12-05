'use strict';
// DEMO=1: built-in sample data instead of the outside world. RIPE Stat, RIPE Atlas, Globalping, Cloudflare (VRPs,
// Radar, DNS over HTTPS, CHAOS), PeeringDB, RDAP, OONI, DNS, tracert and TCP connects are answered here, and the
// normal code turns the answers into results, so every check runs the same logic as with live data. Nothing
// leaves this host.
//
// The sample network is "Acme Networks", AS64500, with neighbours from the documentation ASN range (RFC 5398) and
// host names under example.net. This host sits in AS64502 (Bluewater Carrier). Dates are relative to now.

const fs = require('fs');
const path = require('path');
const { parse, covers } = require('./prefix.js');

const enabled = value => /^(1|true|yes)$/i.test(String(value || '').trim());

const TARGET = '1.32.210.66';
const OWN_ASN = '64500';
const EGRESS_IP = '1.33.155.137';
const LAN_IP = '192.168.10.24';
// Quick picks on the Overview page
const PRESETS = [[TARGET, `${TARGET} (Acme web server)`], ['1.32.212.6', '1.32.212.6 (Acme mail)'], ['acme.example.net', 'acme.example.net'], [EGRESS_IP, `${EGRESS_IP} (this host)`]];

const MIN = 60000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const iso = t => new Date(t).toISOString();
const ago = ms => iso(Date.now() - ms);
// RIPE Stat writes times without a zone
const ripeTime = t => iso(t).slice(0, 19);

// ---------- The network ----------
const AS = {
  64500: ['ACME-NET', 'Acme Networks'],
  64501: ['NORTHWIND', 'Northwind Transit'],
  64502: ['BLUEWATER', 'Bluewater Carrier'],
  64503: ['GRANITE-BB', 'Granite Backbone'],
  64505: ['PINECREST', 'Pinecrest Hosting'],
  64506: ['RIVERSIDE', 'Riverside Broadband'],
  64507: ['SUMMIT-CLOUD', 'Summit Cloud'],
  64508: ['LAKEVIEW', 'Lakeview Data'],
  64509: ['COASTAL-FIBER', 'Coastal Fiber'],
  64510: ['KESTREL-NET', 'Kestrel Net'],
  64511: ['SHIELDLINE', 'Shieldline DDoS Mitigation']
};
const holder = asn => (AS[asn] ? `${AS[asn][0]} - ${AS[asn][1]}` : `AS${asn}`);

// Routes in BGP: prefix, origin, and how long it has been announced
const ROUTES = [
  ['1.32.208.0/20', 64500, 2900], ['1.32.210.0/24', 64500, 2350], ['1.32.212.0/22', 64500, 1800],
  ['1.32.216.0/24', 64500, 420], ['1.32.217.0/24', 64500, 95],
  ['1.32.220.0/25', 64500, 6], // a more-specific that leaked out: longer than the ROA allows
  ['1.33.160.0/23', 64500, 60], // no ROA yet
  ['2001:db8:4500::/40', 64500, 1500],
  ['1.32.214.0/24', 64505, 700], // customers of AS64500
  ['1.32.218.0/24', 64506, 300],
  ['1.32.219.0/24', 64510, 2], // nobody we know: to verify
  ['1.33.152.0/21', 64502, 3100], // this host's provider
  ['198.51.100.0/24', 64501, 4000], ['192.0.2.0/24', 64503, 4000]
].map(([prefix, asn, days]) => ({ prefix, asn, days }));

// ROAs in the sample VRP export
const VRPS = [
  ['1.32.208.0/20', 24, 64500], ['1.32.210.0/24', 24, 64500], ['1.32.212.0/22', 24, 64500],
  ['1.32.208.0/20', 24, 64511], // the DDoS mitigation provider may announce the space during an attack
  ['1.32.214.0/24', 24, 64505], ['1.32.224.0/24', 24, 64500], // the last one covers nothing announced
  ['1.33.152.0/21', 24, 64502], ['2001:db8:4500::/40', 40, 64500]
].map(([prefix, max, asn]) => ({ prefix, max, asn, ta: 'apnic' }));

const UPSTREAMS = { 64500: [[64501, 'left', 182, 301], [64502, 'left', 96, 214], [64503, 'left', 58, 140], [64505, 'right', 12, 88], [64506, 'right', 9, 61], [64507, 'right', 4, 35], [64508, 'uncertain', 2, 7]] };

const PTR = {
  '1.33.152.1': 'gw1.bluewater.example.net', '1.33.152.9': 'core1.bluewater.example.net', [EGRESS_IP]: 'noc-gw.bluewater.example.net',
  '203.0.113.45': 'acme.harbor-ix.example.net', '1.32.208.1': 'core1.acme.example.net', '1.32.208.2': 'core2.acme.example.net',
  '1.32.210.1': 'agg1.acme.example.net', [TARGET]: 'web-01.acme.example.net', '1.32.212.6': 'mail.acme.example.net',
  '198.51.100.9': 'xe-1-0-0.cr1.northwind.example.net', '198.51.100.30': 'ae4.cr2.northwind.example.net',
  '192.0.2.17': 'ae3.br1.granite.example.net', '192.0.2.42': 'ae1.br2.granite.example.net'
};
const A = { 'acme.example.net': [TARGET], 'www.acme.example.net': [TARGET], 'web-01.acme.example.net': [TARGET], 'mail.acme.example.net': ['1.32.212.6'], 'noc-gw.bluewater.example.net': [EGRESS_IP] };
const TXT = {
  'acme.example.net': [['v=spf1 mx ip4:1.32.212.0/22 -all']],
  '_dmarc.acme.example.net': [['v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.example.net']],
  'selector1._domainkey.acme.example.net': [['v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC']]
};
// DNSBL answers by IP and zone
const LISTED = {
  [TARGET]: { 'dnsbl-3.uceprotect.net': '127.0.0.2', 'dnsbl.spfbl.net': '127.0.0.4' },
  '1.32.212.6': { 'bl.spamcop.net': '127.0.0.2', 'zen.spamhaus.org': '127.0.0.3' },
  [EGRESS_IP]: { 'zen.spamhaus.org': '127.0.0.10' }
};
const IX_LAN = '203.0.113.0/24';
const BLOCKED_DOMAINS = ['bet-online.example.net', 'free-movies.example.net', 'login-verify.example.net'];

// ---------- Small helpers ----------
const ipOf = p => p.split('/')[0];
const v4text = n => [24n, 16n, 8n, 0n].map(s => Number((n >> s) & 255n)).join('.');
const routeFor = ip => {
  const host = `${ip}/${ip.includes(':') ? 128 : 32}`;
  return ROUTES.filter(r => covers(r.prefix, host)).sort((a, b) => parse(b.prefix).len - parse(a.prefix).len)[0] || null;
};
const exact = prefix => ROUTES.find(r => r.prefix === prefix) || null;
// Same input, same number: replies look measured but never change between runs
const hash = s => [...String(s)].reduce((h, c) => Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0, 2166136261);
const jitter = (seed, base, spread = 0.12) => Number((base * (1 + ((hash(seed) % 1000) / 1000 - 0.5) * spread)).toFixed(1));
const dnsError = (code, name) => Object.assign(new Error(`query ${code} ${name}`), { code });

function validate(prefix, asn) {
  const p = parse(prefix);
  const cover = VRPS.filter(v => covers(v.prefix, prefix));
  if (!cover.length) return { status: 'not-found', roas: [] };
  const match = cover.filter(v => v.asn === Number(asn) && p.len <= v.max);
  if (match.length) return { status: 'valid', roas: match };
  return { status: cover.some(v => v.asn === Number(asn)) ? 'invalid_length' : 'invalid_asn', roas: [] };
}

// ---------- Paths, for tracert and the Globalping probes ----------
const STAR = { ip: null };
const hop = (ip, rtt) => ({ ip, rtt });

/** Hops from this host (from = null) or from a probe ({ asn, country }) to the target. */
function pathTo(target, from) {
  const r = routeFor(target);
  const toAcme = r && r.asn === 64500;
  if (!from) {
    const start = [hop('192.168.10.1', 0.6), hop('100.72.0.1', 2.8), hop('1.33.152.1', 4.1)];
    if (r && r.asn === 64502) return [...start, hop(target, 5.2)];
    if (toAcme) return [...start, STAR, hop('203.0.113.45', 5.9), hop('1.32.208.1', 6.4), ...(covers('1.32.210.0/24', `${target}/32`) ? [hop('1.32.210.1', 6.9)] : []), hop(target, 7.4)];
    return [...start, hop('198.51.100.9', 9.2), hop('198.51.100.30', 21.7), hop(target, 23.9)];
  }
  // The return path from Acme leaves through Granite transit, not the exchange: the dual-view shows the difference
  if (String(from.asn) === OWN_ASN) {
    return [hop('10.20.0.1', 0.4), hop('1.32.208.2', 0.9), hop('192.0.2.17', 3.2), hop('192.0.2.42', 5.0), hop('1.33.152.9', 7.1), hop(target, 8.3)];
  }
  const far = from.country && from.country !== 'ID' ? 11 : 0;
  const tail = toAcme ? [hop('1.32.208.1', 4.0 + far), ...(covers('1.32.210.0/24', `${target}/32`) ? [hop('1.32.210.1', 4.6 + far)] : []), hop(target, 5.1 + far)]
    : r && r.asn === 64502 ? [hop('1.33.152.9', 4.4 + far), hop(target, 5.6 + far)] : [hop(target, 14.8 + far)];
  return [hop('10.0.0.1', 0.5), hop('198.51.100.9', 1.8 + far), hop('198.51.100.30', 2.6 + far), ...tail];
}

const rtts = (h, seed) => [0, 1, 2].map(i => jitter(`${seed}${h.ip}${i}`, h.rtt, 0.25));

/** tracert.exe output from this host. */
function tracert(target, maxHops = 15) {
  const ms = v => (v < 1 ? '<1 ms' : `${Math.round(v)} ms`).padStart(8);
  return pathTo(target, null).slice(0, maxHops).map((h, i) => (h.ip
    ? `${String(i + 1).padStart(3)}${rtts(h, 'local').map(ms).join('')}  ${h.ip}`
    : `${String(i + 1).padStart(3)}${'       *'.repeat(3)}     Request timed out.`)).join('\r\n');
}

function tcpConnect(ip, port) {
  const r = routeFor(ip);
  const h = pathTo(ip, null).find(x => x.ip === ip);
  const ms = h ? jitter(`${ip}:${port}`, h.rtt + 0.4) : null;
  if (!r) return { status: 'FILTERED', connectMs: null, detail: 'no answer within 3000 ms' };
  const open = { [TARGET]: [80, 443], '1.32.212.6': [25, 443, 587, 993] }[ip] || [443];
  if (open.includes(port)) return { status: 'OPEN', connectMs: ms };
  if ([22, 3389, 23].includes(port)) return { status: 'FILTERED', connectMs: null, detail: 'no answer within 3000 ms' };
  return { status: 'CLOSED', connectMs: ms, detail: 'connection refused (RST)' };
}

// ---------- DNS ----------
function dnsblAnswer(name) {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\.(.+)$/.exec(name);
  if (!m) return null;
  const ip = [m[4], m[3], m[2], m[1]].join('.');
  const code = (LISTED[ip] || {})[m[5]];
  return code ? [code] : [];
}

function cymru(name) {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\.origin\.asn\.cymru\.com$/.exec(name);
  if (!m) return null;
  const r = routeFor([m[4], m[3], m[2], m[1]].join('.'));
  return r ? [[`${r.asn} | ${r.prefix} | ID | apnic | ${ago(r.days * DAY).slice(0, 10)}`]] : [];
}

const answer = (name, list) => {
  if (list && list.length) return Promise.resolve(list);
  return Promise.reject(dnsError('ENOTFOUND', name));
};

const resolver = {
  reverse: ip => answer(ip, PTR[ip] ? [PTR[ip]] : []),
  resolve4: name => answer(name, A[name] || dnsblAnswer(name)),
  resolve6: name => Promise.reject(dnsError('ENODATA', name)),
  resolveTxt: name => answer(name, TXT[name] || cymru(name)),
  resolveMx: name => answer(name, name === 'acme.example.net' ? [{ priority: 10, exchange: 'mail.acme.example.net' }, { priority: 20, exchange: 'mx2.acme.example.net' }] : []),
  resolveCaa: name => answer(name, name === 'acme.example.net' ? [{ critical: 0, issue: 'letsencrypt.org' }] : []),
  resolveNs: name => answer(name, name === 'acme.example.net' ? ['ns1.acme.example.net', 'ns2.acme.example.net'] : [])
};
class Resolver {
  setServers() {}
}
Object.assign(Resolver.prototype, resolver);
const dns = { ...resolver, Resolver };

// ---------- RIPE Stat ----------
// RIS peers: collector, location, peer address, path up to Acme's upstream, whether Acme prepends on it
const peers = [
  ['RRC00', 'Amsterdam, Netherlands', '192.0.2.201', [64496, 64501]],
  ['RRC00', 'Amsterdam, Netherlands', '192.0.2.202', [64497, 64503, 64502]],
  ['RRC01', 'London, United Kingdom', '198.51.100.201', [64498, 64501]],
  ['RRC11', 'New York, United States', '198.51.100.202', [64499, 64503], true],
  ['RRC23', 'Singapore, Singapore', '203.0.113.201', [64496, 64502]],
  ['RRC23', 'Singapore, Singapore', '203.0.113.202', [64501]],
  ['RRC26', 'Dubai, United Arab Emirates', '203.0.113.203', [64497, 64501]]
];
// How each origin is reached behind those upstreams
const BEHIND = { 64500: [64500], 64505: [64500, 64505], 64506: [64500, 64506], 64510: [64510], 64502: [], 64501: [], 64503: [] };

function lookingGlass(prefix) {
  const r = exact(prefix);
  if (!r) return { rrcs: [] };
  // The leaked /25 is seen by a few peers behind one upstream only
  const list = prefix === '1.32.220.0/25' ? peers.filter(p => p[3].at(-1) === 64501).slice(0, 3) : peers;
  const byRrc = new Map();
  for (const [rrc, location, peer, via, prepend] of list) {
    const tail = BEHIND[r.asn] || [r.asn];
    const asPath = [...via, ...(prepend && tail[0] === 64500 ? [64500] : []), ...tail].filter((a, i, l) => a !== l[i - 1] || a === 64500);
    if (asPath.at(-1) !== r.asn) asPath.push(r.asn);
    if (!byRrc.has(rrc)) byRrc.set(rrc, { rrc, location, peers: [] });
    byRrc.get(rrc).peers.push({
      peer, prefix, as_path: asPath.join(' '), asn_origin: String(r.asn), next_hop: peer,
      community: [`${via.at(-1)}:2010`, r.asn === 64500 ? '64500:100' : ''].filter(Boolean).join(' '),
      last_updated: ripeTime(Date.now() - (hash(peer + prefix) % 72) * HOUR - 3 * DAY)
    });
  }
  return { rrcs: [...byRrc.values()] };
}

function routingStatus(block) {
  const own = ROUTES.filter(r => r.prefix === block);
  const inside = ROUTES.filter(r => r.prefix !== block && covers(block, r.prefix));
  return {
    origins: own.map(r => ({ origin: r.asn })),
    visibility: { [block.includes(':') ? 'v6' : 'v4']: { ris_peers_seeing: block.includes(':') ? 297 : 336, total_ris_peers: block.includes(':') ? 312 : 348 } },
    more_specifics: inside.map(r => ({ prefix: r.prefix, origin: r.asn })),
    less_specifics: [],
    query_time: ripeTime(Date.now() - 2 * HOUR)
  };
}

function routingHistory(prefix) {
  const r = exact(prefix);
  if (!r) return { by_origin: [] };
  const span = (from, to) => ({ starttime: ripeTime(from), endtime: ripeTime(to) });
  const now = Date.now() - 2 * HOUR;
  const out = [{ origin: String(r.asn), prefixes: [{ prefix, timelines: [span(now - r.days * DAY, now)] }] }];
  // The block had another holder before Acme: long gone, so it reads as history, not as a conflict
  if (prefix === '1.32.210.0/24') out.push({ origin: '64509', prefixes: [{ prefix, timelines: [span(now - 3300 * DAY, now - 2600 * DAY), span(now - 2560 * DAY, now - 2400 * DAY)] }] });
  return { by_origin: out };
}

function announced(asn) {
  const end = Date.now() - 2 * HOUR;
  const prefixes = ROUTES.filter(r => String(r.asn) === asn).map(r => ({
    prefix: r.prefix, timelines: [{ starttime: ripeTime(Math.max(end - r.days * DAY, end - 14 * DAY)), endtime: ripeTime(end) }]
  }));
  return { prefixes, query_endtime: ripeTime(end) };
}

function ripeStat(endpoint, q) {
  const resource = q.get('resource') || '';
  const asn = resource.replace(/^AS/i, '');
  switch (endpoint) {
    case 'prefix-overview': {
      const r = resource.includes('/') ? exact(resource) : routeFor(resource);
      return r ? { resource: r.prefix, announced: true, asns: [{ asn: r.asn, holder: holder(r.asn) }] } : { resource, announced: false, asns: [] };
    }
    case 'rpki-validation': {
      const v = validate(q.get('prefix'), asn);
      return { status: v.status, validating_roas: v.roas.map(x => ({ origin: String(x.asn), prefix: x.prefix, max_length: x.max, validity: 'valid' })) };
    }
    case 'whats-my-ip': return { ip: EGRESS_IP };
    case 'as-overview': return { holder: AS[asn] ? holder(asn) : null, announced: ROUTES.some(r => String(r.asn) === asn) };
    case 'asn-neighbours': return { neighbours: (UPSTREAMS[asn] || []).map(([n, type, power, v4]) => ({ asn: n, type, power, v4_peers: v4, v6_peers: Math.round(v4 / 3) })) };
    case 'announced-prefixes': return announced(asn);
    case 'routing-status': return routingStatus(resource);
    case 'routing-history': return routingHistory(resource);
    case 'looking-glass': return lookingGlass(resource);
    case 'abuse-contact-finder': {
      const r = /^\d/.test(resource) ? routeFor(resource) : { asn };
      return { abuse_contacts: r && AS[r.asn] ? [`abuse@${AS[r.asn][1].split(' ')[0].toLowerCase()}.example.net`] : [] };
    }
    default: throw new Error('HTTP status 404');
  }
}

// ---------- Globalping (probes answer at once) ----------
const measurements = new Map();
let measurementCount = 0;

function globalpingCreate(body) {
  const id = `demo${(++measurementCount).toString(36).padStart(4, '0')}`;
  measurements.set(id, body);
  return { id, probesCount: 1 };
}

function globalpingResult(id) {
  const m = measurements.get(id);
  if (!m) throw Object.assign(new Error('HTTP status 404'), { status: 404 });
  const loc = m.locations[0] || {};
  const asn = loc.asn || 64502;
  const tcp = m.type === 'traceroute';
  const hops = pathTo(m.target, loc).map(h => {
    if (!h.ip) return { resolvedAddress: null, resolvedHostname: null, asn: [], timings: [], stats: { total: 3, rcv: 0, loss: 100 } };
    const t = rtts(h, id);
    const r = routeFor(h.ip);
    return {
      resolvedAddress: h.ip, resolvedHostname: PTR[h.ip] || h.ip, asn: r ? [r.asn] : [],
      timings: t.map(rtt => ({ rtt })),
      stats: { min: Math.min(...t), avg: Number((t.reduce((a, b) => a + b, 0) / 3).toFixed(1)), max: Math.max(...t), total: 3, rcv: 3, loss: 0, stDev: 0.3 }
    };
  });
  const probe = { asn, country: loc.country || 'ID', city: loc.country === 'SG' ? 'Singapore' : 'Jakarta', network: AS[asn] ? AS[asn][1] : '' };
  return { id, type: m.type, status: 'finished', results: [{ probe, result: { status: 'finished', rawOutput: '', hops: tcp ? hops.filter(h => h.resolvedAddress) : hops } }] };
}

// ---------- Cloudflare Radar ----------
function radar(p, q) {
  const asn = Number(q.get('asn') || q.get('origin') || q.get('involvedAsn') || (p.match(/asns\/(\d+)/) || [])[1]);
  const own = String(asn) === OWN_ASN;
  const dateRange = [{ startTime: ago(7 * DAY), endTime: ago(HOUR) }];
  if (p.startsWith('/entities/asns/')) return { asn: { name: AS[asn] ? AS[asn][1] : `AS${asn}`, aka: AS[asn] ? AS[asn][0] : '', country: 'ID', related: own ? [{ asn: 64505, name: AS[64505][1] }] : [] } };
  if (p.startsWith('/quality/iqi/summary')) {
    return q.get('metric') === 'latency'
      ? { summary_0: { p25: '17.6', p50: '26.9', p75: '43.8' }, meta: { dateRange } }
      : { summary_0: { p25: '22.4', p50: '51.7', p75: '97.2' }, meta: { dateRange } };
  }
  if (p.startsWith('/quality/speed/summary')) {
    const country = q.has('location');
    return {
      summary_0: { bandwidthDownload: country ? '61.3' : '88.6', bandwidthUpload: country ? '29.8' : '43.1', latencyIdle: country ? '19.2' : '14.7', latencyLoaded: country ? '74.5' : '58.2', jitterIdle: '3.2', jitterLoaded: '11.9', packetLoss: country ? '0.9' : '0.4' },
      meta: { totalTests: [country ? 2481730 : 18412], dateRange: [{ startTime: ago(90 * DAY), endTime: ago(HOUR) }] }
    };
  }
  if (p.startsWith('/bgp/routes/stats')) {
    const mine = ROUTES.filter(r => r.asn === asn);
    const st = mine.map(r => validate(r.prefix, asn).status);
    return { stats: { distinct_origins: 1, distinct_prefixes: mine.length, routes_total: mine.length, routes_valid: st.filter(s => s === 'valid').length, routes_invalid: st.filter(s => s.startsWith('invalid')).length, routes_unknown: st.filter(s => s === 'not-found').length } };
  }
  if (p.startsWith('/bgp/routes/pfx2as')) return { prefix_origins: own ? [{ prefix: '1.32.220.0/25', origin: asn, peer_count: 3, rpki_validation: 'Invalid' }] : [] };
  if (p.startsWith('/bgp/hijacks/events')) {
    return {
      events: own ? [{
        id: 74120, min_hijack_ts: ago(2 * DAY + 3 * HOUR), max_hijack_ts: ago(40 * MIN), duration: 2 * 86400 - 3600, hijacker_asn: 64510,
        victim_asns: [64500], prefixes: ['1.32.219.0/24'], confidence_score: 7, tags: [{ name: 'rpki_invalid' }, { name: 'new_origin' }]
      }] : []
    };
  }
  if (p.startsWith('/bgp/leaks/events')) {
    return { events: own ? [{ id: 30981, detected_ts: ago(19 * DAY), leak_asn: 64506, leak_seg: [64501, 64506, 64500], prefix_count: 14, peer_count: 9, finished: true }] : [] };
  }
  throw new Error('HTTP status 404');
}

// ---------- Registries and other public sources ----------
const vcard = (fn, email, tel) => ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', fn], ...(email ? [['email', {}, 'text', email]] : []), ...(tel ? [['tel', {}, 'text', tel]] : [])]];

function rdap(kind, id) {
  const asn = kind === 'autnum' ? Number(id) : kind === 'ip' ? (routeFor(id) || {}).asn : 64500;
  if (!AS[asn]) return null;
  const [handle, name] = AS[asn];
  const domain = `${name.split(' ')[0].toLowerCase()}.example.net`;
  if (kind === 'domain' && !/(^|[.])acme[.]example[.]net$/.test(id)) return null;
  // Acme holds the whole /20 at the registry, more-specifics included
  const r = kind === 'ip' ? (asn === 64500 ? exact('1.32.208.0/20') : routeFor(id)) : null;
  const block = r && parse(r.prefix);
  return {
    handle: kind === 'autnum' ? `AS${asn}` : `${handle}-ID`, name: kind === 'domain' ? undefined : handle, ldhName: kind === 'domain' ? id : undefined, country: 'ID',
    ...(block && block.v === 4 ? { startAddress: ipOf(r.prefix), endAddress: v4text(block.start + (1n << BigInt(32 - block.len)) - 1n) } : {}),
    remarks: [{ title: 'description', description: [name, asn === 64500 ? 'Hosting and IP transit' : 'Network operator'] }],
    events: [{ eventAction: 'registration', eventDate: ago(3400 * DAY) }, { eventAction: 'last changed', eventDate: ago(41 * DAY) }, ...(kind === 'domain' ? [{ eventAction: 'expiration', eventDate: iso(Date.now() + 210 * DAY) }] : [])],
    status: ['active'],
    entities: [
      { handle: `IRT-${handle}`, roles: ['abuse'], vcardArray: vcard(`IRT-${handle}`, `abuse@${domain}`) },
      { handle: `NOC-${handle}`, roles: ['administrative', 'technical'], vcardArray: vcard(`${name} NOC`, `noc@${domain}`, '+1-555-0100') }
    ]
  };
}

function peeringdb(p, q) {
  if (p === '/api/ixpfx') return { data: [{ prefix: IX_LAN, ixlan_id: 1 }, { prefix: '198.18.40.0/24', ixlan_id: 2 }] };
  if (p === '/api/ixlan') return { data: [{ id: 1, ix_id: 1 }, { id: 2, ix_id: 2 }] };
  if (p === '/api/ix') return { data: [{ id: 1, name: 'Harbor IX' }, { id: 2, name: 'Lakeside IX' }] };
  const asn = Number(q.get('asn'));
  if (p === '/api/net') {
    return { data: AS[asn] ? [{ name: AS[asn][1], info_type: asn === 64500 ? 'NSP' : 'Cable/DSL/ISP', info_traffic: '100-200Gbps', info_ratio: 'Mostly Outbound', info_scope: 'Asia Pacific', irr_as_set: `AS-${AS[asn][0]}`, policy_general: 'Open', website: `https://www.${AS[asn][1].split(' ')[0].toLowerCase()}.example.net`, ix_count: 2, fac_count: 3 }] : [] };
  }
  if (p === '/api/netixlan') {
    return { data: asn === 64500 ? [{ name: 'Harbor IX', speed: 100000, ipaddr4: '203.0.113.45', ipaddr6: '2001:db8:ff00::45', operational: true }, { name: 'Lakeside IX', speed: 20000, ipaddr4: '198.18.40.45', ipaddr6: '', operational: true }] : [] };
  }
  throw new Error('HTTP status 404');
}

function ooni(q) {
  const domain = q.get('domain');
  const result = [];
  for (let d = 1; d <= 30; d++) {
    const total = 4 + (hash(domain + d) % 9);
    const anomaly = BLOCKED_DOMAINS.includes(domain) ? total - 1 : hash(`a${domain}${d}`) % 11 === 0 ? 1 : 0;
    result.push({ measurement_start_day: ago(d * DAY).slice(0, 10), ok_count: total - anomaly, anomaly_count: anomaly, confirmed_count: BLOCKED_DOMAINS.includes(domain) ? anomaly : 0, failure_count: 0, measurement_count: total });
  }
  return { result };
}

function doh(q) {
  const name = q.get('name');
  if (q.get('type') === 'A') return { Status: A[name] ? 0 : 3, Answer: (A[name] || []).map(data => ({ name, type: 1, TTL: 300, data })) };
  return { Status: name.endsWith('example.net') ? 0 : 3, AD: name === 'acme.example.net' };
}

// ---------- One entry point for every outside JSON source ----------
/** What fetchJson (and lookups' json) would have returned for this URL. Null stands for HTTP 404. */
async function fetchJson(rawUrl) {
  const u = new URL(rawUrl);
  const p = u.pathname;
  const q = u.searchParams;
  if (u.host === 'stat.ripe.net') return { status: 'ok', data: ripeStat(p.split('/')[2], q) };
  if (u.host === 'api.globalping.io') return globalpingResult(decodeURIComponent(p.split('/').pop()));
  if (u.host === 'api.cloudflare.com') return { success: true, result: radar(p.replace('/client/v4/radar', ''), q) };
  if (u.host === 'www.peeringdb.com') return peeringdb(p, q);
  if (u.host === 'rdap.org') { const [, kind, id] = p.split('/'); return rdap(kind, decodeURIComponent(id)); }
  if (u.host === 'cloudflare-dns.com') return doh(q);
  if (u.host === 'api.ooni.io') return ooni(q);
  if (u.host === 'atlas.ripe.net') throw new Error('RIPE Atlas is not part of the demo data');
  throw new Error(`No demo data for ${u.host}`);
}

async function requestJson(method, url, body) {
  const u = new URL(url);
  if (method === 'POST' && u.host === 'api.globalping.io') return globalpingCreate(body);
  throw new Error(`No demo data for ${method} ${u.host}`);
}

/** Cloudflare's answer to CHAOS TXT id.server from this host. */
const chaos = server => ({ server, pop: server === '1.1.1.1' ? 'cgk01' : 'cgk02', city: 'Jakarta', rttMs: jitter(server, 6.8) });

/** The sample VRP export, for rpki-cloudflare.js. */
async function vrpStore() {
  const { VrpStore } = require('./vrp-store.js');
  const store = new VrpStore();
  for (const v of VRPS) store.add(v.prefix, v.asn, v.max, v.ta);
  await store.finish();
  return { store, buildTime: ripeTime(Date.now() - 50 * MIN) + 'Z' };
}

// ---------- Files the pages read: written fresh at every start ----------
function prepare() {
  const dir = process.env.NETOPS_CACHE_DIR;
  const write = (name, data) => {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), typeof data === 'string' ? data : JSON.stringify(data, null, 2));
  };
  for (const old of ['history.jsonl', 'notifications.json', 'monitor-state.json', 'settings.json', 'port-policy.json']) fs.rmSync(path.join(dir, old), { force: true });

  // TrustPositif: a small list in the same bucket layout as the real one
  const tp = require('./trustpositif.js');
  fs.rmSync(path.join(dir, 'trustpositif'), { recursive: true, force: true });
  const buckets = new Map();
  for (const d of BLOCKED_DOMAINS) buckets.set(tp.bucketOf(d), [...(buckets.get(tp.bucketOf(d)) || []), d]);
  for (const [b, list] of buckets) write(`trustpositif/buckets/${b.toString(16).padStart(2, '0')}.txt`, `${list.join('\n')}\n`);
  write('trustpositif/meta.json', { syncedAt: ago(5 * HOUR), lastModified: ago(29 * HOUR), entries: 1284512 });

  write('communities.json', { '64500:100': 'Acme: learned from a customer', '64501:2010': 'Northwind: learned in Singapore', '64502:2010': 'Bluewater: learned at Harbor IX', '64503:2010': 'Granite: learned from a peer' });
  write('operators.json', [
    { id: 1, name: 'Administrator', role: 'Administrator', email: 'admin@acme.example.net', status: 'ACTIVE' },
    { id: 2, name: 'NOC shift lead', role: 'NOC Engineer', email: 'noc@acme.example.net', username: 'noc-lead', status: 'ACTIVE' },
    { id: 3, name: 'SOC analyst', role: 'Threat Hunter', email: 'soc@acme.example.net', username: 'soc-analyst', status: 'ACTIVE' },
    { id: 4, name: 'Service desk', role: 'Viewer', email: 'desk@acme.example.net', username: 'service-desk', status: 'ACTIVE' }
  ]);
  write('watchlist.json', [TARGET, '1.32.212.6', 'acme.example.net'].map((target, i) => ({ target, addedAt: ago((30 - i * 7) * DAY), lastAudit: ago((3 + i) * HOUR) })));
  const policy = (port, direction, action, scope, note, days) => ({ port, direction, action, scope, note, source: 'Network team change log', updatedBy: 'noc-lead', updatedAt: ago(days * DAY) });
  write('port-policy.json', [
    policy(25, 'outbound', 'BLOCKED', 'Broadband customers', 'Mail goes through the provider relay', 60),
    policy(445, 'both', 'BLOCKED', 'All customers', 'SMB never crosses the border', 60),
    policy(3389, 'inbound', 'OPEN ON REQUEST', 'Business customers', 'Opened per customer, with a source address list', 12)
  ]);

  // RPKI baseline from last week: one ROA typo since removed, the /24 that had no ROA is covered now
  write('rpki-baseline.json', {
    at: ago(8 * DAY),
    watched: [`AS${OWN_ASN}`],
    routes: { '1.32.208.0/20|AS64500': 'VALID', '1.32.210.0/24|AS64500': 'VALID', '1.32.212.0/22|AS64500': 'VALID', '1.32.216.0/24|AS64500': 'NOT_FOUND', '1.33.160.0/23|AS64500': 'NOT_FOUND', '2001:db8:4500::/40|AS64500': 'VALID' },
    invalid: [], leaks: [], issues: ['typo|1.32.212.0/22|AS64509', 'missing|1.32.216.0/24|AS64500']
  });

  // Earlier audits, so Audit History has something to compare with
  const rec = (days, target, ip, extra = {}) => ({
    id: `demo${days}${hash(target).toString(36).slice(0, 4)}`, at: ago(days * DAY + 3 * HOUR), target, source: extra.source || 'watchlist', resolvedIp: ip, rDns: PTR[ip] || '(no PTR record)',
    bgpError: false, asn: `AS${routeFor(ip).asn}`, asName: holder(routeFor(ip).asn), prefix: routeFor(ip).prefix, rpki: 'VALID',
    dnsblListed: extra.listed || [], dnsblPolicy: extra.policy || [], dnsblErrors: [], dnsblChecked: 28, dnsblTotal: 28,
    dnsblSummary: extra.listed && extra.listed.length ? `Listed on ${extra.listed.length} of 28 lists` : 'Clean on 28 of 28 lists', trustPositif: 'CLEAN'
  });
  write('history.jsonl', `${[
    rec(9, TARGET, TARGET, { policy: ['SPFBL'] }),
    rec(9, '1.32.212.6', '1.32.212.6', { listed: ['SpamCop'] }),
    rec(6, 'acme.example.net', TARGET, { policy: ['SPFBL'] }),
    rec(4, TARGET, TARGET, { listed: ['UCEPROTECT Level 3 (ASN)'], policy: ['SPFBL'] }),
    rec(3, '1.32.212.6', '1.32.212.6', { listed: ['SpamCop', 'Spamhaus ZEN'] }),
    rec(1, '1.33.155.137', EGRESS_IP, { source: 'manual', policy: ['Spamhaus ZEN'] })
  ].map(r => JSON.stringify(r)).join('\n')}\n`);
}

module.exports = {
  get on() { return enabled(process.env.DEMO); },
  enabled, TARGET, PRESETS, OWN_ASN, EGRESS_IP, LAN_IP,
  fetchJson, requestJson, dns, tracert, tcpConnect, chaos, vrpStore, prepare,
  // for tests
  ROUTES, VRPS, pathTo
};
