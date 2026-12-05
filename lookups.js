'use strict';
// Lookups the user starts for one target: registration and abuse contact, ASN profile, domain health, DNS comparison,
// OONI history and bulk IP lookup. Every source answers { status, source, at, data, error } with status
// ok | empty | error, so a failed source is never shown as a result. Only public IPs, ASNs, prefixes and public
// domain names leave this host.

const net = require('net');
const demo = require('./demo.js');
const dns = demo.on ? demo.dns : require('dns').promises;
const bgp = require('./bgp.js');
const rpki = require('./rpki-cloudflare.js');
const { mapLimit } = require('./intel.js');
const { isPublicIp } = require('./prefix.js');

const TTL = 15 * 60 * 1000;
const cache = new Map();

async function source(name, fn, isEmpty = d => !d || (Array.isArray(d) && !d.length)) {
  const at = new Date().toISOString();
  try {
    const data = await fn();
    return { status: isEmpty(data) ? 'empty' : 'ok', source: name, at, data, error: null };
  } catch (e) {
    return { status: 'error', source: name, at, data: null, error: e.message || String(e) };
  }
}

// Only complete answers are kept: a failed source is asked again next time
async function cached(key, fn) {
  const hit = cache.get(key);
  if (hit && Date.now() - hit.time < TTL) return hit.value;
  const value = await fn();
  if (Object.values(value).every(v => !v || v.status !== 'error')) {
    if (cache.size > 300) cache.clear();
    cache.set(key, { time: Date.now(), value });
  }
  return value;
}

async function json(url, timeoutMs = 15000, accept = 'application/json, application/rdap+json') {
  if (demo.on) return demo.fetchJson(url);
  const r = await fetch(url, { headers: { Accept: accept, 'User-Agent': 'NetOps/1.0' }, signal: AbortSignal.timeout(timeoutMs) });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

const LOCAL_SUFFIX = /\.(local|localdomain|internal|intranet|corp|home|lan|private|test|example|invalid|localhost|arpa)$/i;
const isPublicDomain = d => typeof d === 'string' && d.length <= 253 && /^([a-z0-9_]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/i.test(d) && !LOCAL_SUFFIX.test(d);
const asnOf = v => { const m = /^(?:AS)?(\d{1,10})$/i.exec(String(v || '').trim()); return m && Number(m[1]) > 0 && Number(m[1]) < 2 ** 32 ? m[1] : null; };

// ---------- RDAP ----------
const vcard = (e, field) => ((e.vcardArray && e.vcardArray[1]) || []).filter(x => x[0] === field).map(x => (Array.isArray(x[3]) ? x[3].join(' ') : String(x[3]))).filter(Boolean);
const allEntities = list => (list || []).flatMap(e => [e, ...allEntities(e.entities)]);

function parseRdap(r) {
  if (!r) return null;
  const event = a => ((r.events || []).find(e => e.eventAction === a) || {}).eventDate || null;
  const people = allEntities(r.entities);
  const remark = t => ((r.remarks || []).find(x => x.title === t) || {}).description || [];
  return {
    handle: r.handle || null,
    name: r.name || r.ldhName || null,
    country: r.country || null,
    range: r.startAddress ? `${r.startAddress} - ${r.endAddress}` : null,
    description: remark('description'),
    remarks: remark('remarks'),
    registered: event('registration'),
    changed: event('last changed'),
    expires: event('expiration'),
    status: r.status || [],
    abuse: [...new Set(people.filter(e => (e.roles || []).includes('abuse')).flatMap(e => vcard(e, 'email')))],
    contacts: people.map(e => ({ roles: (e.roles || []).join(', '), name: vcard(e, 'fn')[0] || e.handle || '', email: vcard(e, 'email').join(', '), phone: vcard(e, 'tel').join(', ') })).slice(0, 12)
  };
}

const rdap = (kind, id) => source('RDAP', async () => parseRdap(await json(`https://rdap.org/${kind}/${encodeURIComponent(id)}`)));
const abuseContact = resource => source('RIPE Stat abuse-contact-finder', async () => (await bgp.stat('abuse-contact-finder', resource)).abuse_contacts);

function registration(target) {
  const t = String(target || '').trim().toLowerCase();
  if (net.isIP(t)) {
    if (!isPublicIp(t)) return { error: 'Public IP only' };
    return cached(`reg:${t}`, async () => { const [rdapIp, abuse] = await Promise.all([rdap('ip', t), abuseContact(t)]); return { rdap: rdapIp, abuse }; });
  }
  if (isPublicDomain(t)) return cached(`reg:${t}`, async () => ({ rdap: await rdap('domain', t) }));
  return { error: 'Public IP or domain only' };
}

// ---------- ASN profile ----------
function asnProfile(value) {
  const n = asnOf(value);
  if (!n) return { error: 'Valid ASN required' };
  return cached(`asn:${n}`, async () => {
    const [overview, registrationInfo, abuse, prefixes, neighbours, peeringdb, exchanges] = await Promise.all([
      source('RIPE Stat as-overview', async () => { const d = await bgp.stat('as-overview', `AS${n}`); return { asn: `AS${n}`, holder: d.holder || null, announced: Boolean(d.announced) }; }),
      rdap('autnum', n),
      abuseContact(`AS${n}`),
      source('RIPE Stat announced-prefixes', async () => (await bgp.stat('announced-prefixes', `AS${n}`)).prefixes
        .map(p => { const v = rpki.validate(p.prefix, n); return { prefix: p.prefix, rpki: v.status, roas: [...new Set(v.covering.map(c => `${c.prefix} max /${c.maxLength} ${c.asn}`))] }; })),
      source('RIPE Stat asn-neighbours', async () => {
        const list = (await bgp.stat('asn-neighbours', `AS${n}`)).neighbours || [];
        const kind = { left: 'Upstream', right: 'Downstream', uncertain: 'Uncertain' };
        const top = ['left', 'right', 'uncertain'].flatMap(t => list.filter(x => x.type === t).sort((a, b) => b.power - a.power).slice(0, t === 'left' ? 20 : 40));
        // Names for upstreams only: one lookup per ASN
        return mapLimit(top, 4, async x => ({ asn: `AS${x.asn}`, kind: kind[x.type], power: x.power, v4: x.v4_peers, v6: x.v6_peers, name: x.type === 'left' ? await bgp.asName(x.asn) : '', total: list.filter(y => y.type === x.type).length }));
      }),
      source('PeeringDB', async () => {
        const d = ((await json(`https://www.peeringdb.com/api/net?asn=${n}&depth=0`)) || {}).data || [];
        if (!d.length) return null;
        const { name, info_type: type, info_traffic: traffic, info_ratio: ratio, info_scope: scope, irr_as_set: asSet, policy_general: policy, website, ix_count: ix, fac_count: facilities } = d[0];
        return { name, type, traffic, ratio, scope, asSet, policy, website, ix, facilities };
      }),
      source('PeeringDB netixlan', async () => (((await json(`https://www.peeringdb.com/api/netixlan?asn=${n}`)) || {}).data || [])
        .map(x => ({ name: x.name, speed: x.speed, ipv4: x.ipaddr4 || '', ipv6: x.ipaddr6 || '', operational: x.operational !== false })))
    ]);
    return { overview, registration: registrationInfo, abuse, prefixes, neighbours, peeringdb, exchanges };
  });
}

// ---------- Domain health ----------
const NO_RECORD = new Set(['ENODATA', 'ENOTFOUND']);
const orNone = p => p.catch(e => { if (NO_RECORD.has(e.code)) return []; throw new Error(e.code || e.message); });
const txt = async name => (await orNone(dns.resolveTxt(name))).map(x => x.join(''));
const DKIM_SELECTORS = ['default', 'dkim', 'google', 'k1', 'mail', 's1', 's2', 'selector1', 'selector2', 'smtp', 'zoho', 'zimbra'];

// verdict: good | warn | bad | neutral
function judgeSpf(records) {
  const spf = records.filter(r => /^v=spf1(\s|$)/i.test(r));
  if (!spf.length) return { verdict: 'bad', text: 'No SPF record', records: spf };
  if (spf.length > 1) return { verdict: 'bad', text: 'More than one SPF record', records: spf };
  const all = (/(?:^|\s)([-~?+]?)all(?:\s|$)/i.exec(spf[0]) || [])[1];
  if (all === '-') return { verdict: 'good', text: 'Hard fail (-all)', records: spf };
  if (all === '~') return { verdict: 'good', text: 'Soft fail (~all)', records: spf };
  if (all === undefined) return /redirect=/i.test(spf[0]) ? { verdict: 'neutral', text: 'Redirected', records: spf } : { verdict: 'warn', text: 'No "all" term', records: spf };
  return all === '?' ? { verdict: 'warn', text: 'Neutral (?all)', records: spf } : { verdict: 'bad', text: 'Allows every sender (+all)', records: spf };
}

function judgeDmarc(records) {
  const d = records.filter(r => /^v=DMARC1\s*(;|$)/i.test(r));
  if (!d.length) return { verdict: 'bad', text: 'No DMARC record', records: d };
  if (d.length > 1) return { verdict: 'bad', text: 'More than one DMARC record', records: d };
  const tag = t => (new RegExp(`(?:^|;)\\s*${t}\\s*=\\s*([^;\\s]+)`, 'i').exec(d[0]) || [])[1];
  const p = (tag('p') || '').toLowerCase();
  const pct = tag('pct');
  if (p === 'none') return { verdict: 'warn', text: 'Monitoring only (p=none)', records: d };
  if (p !== 'reject' && p !== 'quarantine') return { verdict: 'bad', text: 'No valid policy', records: d };
  return pct && Number(pct) < 100 ? { verdict: 'warn', text: `p=${p} on ${pct}%`, records: d } : { verdict: 'good', text: `p=${p}`, records: d };
}

// DNSSEC from a validating resolver over HTTPS: AD = validated, SERVFAIL that passes without checking = broken signatures
async function dnssec(domain) {
  const ask = cd => json(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=SOA&do=1${cd ? '&cd=1' : ''}`, 15000, 'application/dns-json');
  const a = await ask(false);
  if (!a) throw new Error('No answer');
  if (a.Status === 2) {
    const b = await ask(true);
    if (b && b.Status === 0) return { verdict: 'bad', text: 'Signatures do not validate', records: [] };
    throw new Error('SERVFAIL');
  }
  if (a.Status === 3) return { verdict: 'neutral', text: 'Domain does not exist', records: [] };
  if (a.Status !== 0) throw new Error(`DNS status ${a.Status}`);
  return a.AD ? { verdict: 'good', text: 'Validated', records: [] } : { verdict: 'warn', text: 'Not signed', records: [] };
}

function domainHealth(value) {
  const d = String(value || '').trim().toLowerCase();
  if (!isPublicDomain(d)) return { error: 'Public domain required' };
  const parents = d.split('.').map((_, i, l) => l.slice(i).join('.')).slice(0, -1);
  const always = () => false;
  return cached(`dom:${d}`, async () => {
    const [mx, spf, dmarc, dkim, sec, caa, ns] = await Promise.all([
      source('DNS MX', async () => {
        const r = (await orNone(dns.resolveMx(d))).sort((a, b) => a.priority - b.priority);
        if (r.length === 1 && !r[0].exchange) return { verdict: 'neutral', text: 'Accepts no mail (null MX)', records: [] };
        return { verdict: 'neutral', text: r.length ? `${r.length} mail server${r.length > 1 ? 's' : ''}` : 'No MX record', records: r.map(x => `${x.priority} ${x.exchange}`) };
      }, always),
      source('DNS TXT', async () => judgeSpf(await txt(d)), always),
      source('DNS TXT _dmarc', async () => {
        // The organisational domain's policy applies to a subdomain without its own
        for (const p of parents) { const r = await txt(`_dmarc.${p}`); if (r.some(x => /^v=DMARC1/i.test(x))) { const j = judgeDmarc(r); return p === d ? j : { ...j, text: `${j.text}, from ${p}` }; } }
        return judgeDmarc([]);
      }, always),
      source('DNS TXT _domainkey', async () => {
        const found = [];
        await mapLimit(DKIM_SELECTORS, 4, async s => { if ((await txt(`${s}._domainkey.${d}`)).some(r => /(^|;)\s*p=[A-Za-z0-9+/]/.test(r))) found.push(s); });
        // Selectors cannot be listed over DNS: not finding one proves nothing
        return found.length ? { verdict: 'good', text: `Selector ${found.sort().join(', ')}`, records: [] } : { verdict: 'neutral', text: 'No common selector found', records: [] };
      }, always),
      source('Cloudflare DNS', () => dnssec(d), always),
      source('DNS CAA', async () => {
        for (const p of parents) {
          const r = await orNone(dns.resolveCaa(p));
          if (r.length) return { verdict: 'good', text: p === d ? 'Restricted' : `Restricted by ${p}`, records: r.map(({ critical, ...x }) => Object.entries(x).filter(([, v]) => typeof v === 'string').map(([k, v]) => `${k} ${v}`).join(' ')) };
        }
        return { verdict: 'warn', text: 'Any CA may issue', records: [] };
      }, always),
      source('DNS NS', async () => { const r = await orNone(dns.resolveNs(d)); return { verdict: 'neutral', text: r.length ? `${r.length} name servers` : 'Not a zone apex', records: r.sort() }; }, always)
    ]);
    return { mx, spf, dmarc, dkim, dnssec: sec, caa, ns };
  });
}

// ---------- DNS comparison ----------
// DNS over HTTPS cannot be rewritten on the way, so it is the reference; plain DNS to public resolvers can be
const DOH = 'Cloudflare (HTTPS)';
const RESOLVERS = [['This host', null], ['Cloudflare', '1.1.1.1'], ['Google', '8.8.8.8'], ['Quad9', '9.9.9.9'], ['OpenDNS', '208.67.222.222']];

async function dnsCompare(value) {
  const d = String(value || '').trim().toLowerCase();
  if (!isPublicDomain(d)) return { error: 'Public domain required' };
  const rows = await Promise.all(RESOLVERS.map(async ([name, ip]) => {
    const r = new dns.Resolver({ timeout: 3000, tries: 2 });
    if (ip) r.setServers([ip]);
    const t = Date.now();
    const answer = await source(ip || 'System resolver', () => orNone(r.resolve4(d)).then(a => a.sort()));
    return { name, ms: Date.now() - t, ...answer };
  }));
  const t = Date.now();
  rows.push({ name: DOH, ...(await source('cloudflare-dns.com', async () => {
    const a = await json(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(d)}&type=A`, 8000, 'application/dns-json');
    if (!a || (a.Status !== 0 && a.Status !== 3)) throw new Error(`DNS status ${a ? a.Status : 'none'}`);
    return (a.Answer || []).filter(x => x.type === 1).map(x => x.data).sort();
  })), ms: Date.now() - t });
  return { at: new Date().toISOString(), rows, verdict: compareAnswers(rows) };
}

// Different addresses between resolvers are normal for a CDN. What stands out: an answer that is not public, a missing
// answer, or this host sharing no network with any other resolver.
function compareAnswers(rows) {
  const ok = rows.filter(r => r.status === 'ok');
  const failed = rows.filter(r => r.status === 'error').length;
  if (failed === rows.length) return { state: 'error', text: 'No resolver answered' };
  if (!ok.length) return { state: failed ? 'partial' : 'empty', text: 'No address record' };
  const fake = ok.filter(r => r.data.some(a => !isPublicIp(a))).map(r => r.name);
  if (fake.length) return { state: 'differs', text: `Address not public from ${fake.join(', ')}` };
  const missing = rows.filter(r => r.status === 'empty').map(r => r.name);
  if (missing.length) return { state: 'differs', text: `No address from ${missing.join(', ')}` };
  const nets = list => new Set(list.flatMap(r => r.data.map(a => a.split('.').slice(0, 2).join('.'))));
  const host = ok.filter(r => r.name === 'This host');
  const others = nets(ok.filter(r => r.name !== 'This host'));
  if (host.length && others.size && ![...nets(host)].some(n => others.has(n))) return { state: 'differs', text: 'This host gets a different network' };
  const doh = ok.filter(r => r.name === DOH);
  const plain = nets(ok.filter(r => r.name !== DOH));
  if (doh.length && plain.size && ![...nets(doh)].some(n => plain.has(n))) return { state: 'differs', text: 'DNS over HTTPS gets a different network' };
  return failed || !host.length ? { state: 'partial', text: `${ok.length} of ${rows.length} resolvers answered` } : { state: 'ok', text: 'No difference that stands out' };
}

// ---------- OONI ----------
function ooni(value) {
  const d = String(value || '').trim().toLowerCase();
  if (!isPublicDomain(d)) return { error: 'Public domain required' };
  const day = n => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
  return cached(`ooni:${d}:${day(0)}`, async () => ({
    measurements: await source('OONI web_connectivity, Indonesia, 30 days', async () => {
      // OONI matches the exact host name that was tested
      const names = d.startsWith('www.') ? [d, d.slice(4)] : [d, `www.${d}`];
      const parts = await Promise.all(names.map(async n => {
        const r = await json(`https://api.ooni.io/api/v1/aggregation?test_name=web_connectivity&domain=${encodeURIComponent(n)}&probe_cc=ID&since=${day(-30)}&until=${day(1)}&axis_x=measurement_start_day`, 30000);
        if (!r || !Array.isArray(r.result)) throw new Error('Unexpected answer');
        return r.result.map(x => ({ day: x.measurement_start_day, host: n, ok: x.ok_count, anomaly: x.anomaly_count, confirmed: x.confirmed_count, failure: x.failure_count, total: x.measurement_count }));
      }));
      return parts.flat().sort((a, b) => b.day.localeCompare(a.day));
    })
  }));
}

// ---------- Bulk lookup (Team Cymru DNS: one query per IP) ----------
const BULK_MAX = 200;

function extractIps(text) {
  const tokens = String(text || '').split(/[^0-9a-fA-F:.]+/);
  const all = [...new Set(tokens.map(t => t.replace(/^[.:]+(?=\d+\.)|\.+$/g, '')).map(t => (net.isIP(t) ? t : t.replace(/:\d+$/, ''))).filter(t => net.isIP(t) && (t.includes('.') || /:.*:/.test(t))))];
  return { ips: all.filter(isPublicIp), skipped: all.filter(t => !isPublicIp(t)).length };
}

function cymruName(ip) {
  if (net.isIPv4(ip)) return `${ip.split('.').reverse().join('.')}.origin.asn.cymru.com`;
  const hex = require('./prefix.js').ipToBig(ip).toString(16).padStart(32, '0');
  return `${[...hex].reverse().join('.')}.origin6.asn.cymru.com`;
}

async function bulk(text) {
  const { ips, skipped } = extractIps(text);
  if (!ips.length) return { error: skipped ? 'No public IP found' : 'No IP found' };
  const rows = await mapLimit(ips.slice(0, BULK_MAX), 8, async ip => {
    const a = await source('Team Cymru', async () => (await orNone(dns.resolveTxt(cymruName(ip)))).map(x => x.join('')));
    const [asns, prefix, country, registry, allocated] = a.status === 'ok' ? a.data[0].split('|').map(s => s.trim()) : [];
    const asn = asns ? `AS${asns.split(' ')[0]}` : '';
    return { ip, status: a.status, error: a.error, asn, prefix: prefix || '', country: country || '', registry: registry || '', allocated: allocated || '', rpki: asn ? rpki.validate(prefix, asn).status : '' };
  });
  const names = new Map();
  await mapLimit([...new Set(rows.map(r => r.asn).filter(Boolean))], 4, async a => names.set(a, await bgp.asName(a)));
  return { at: new Date().toISOString(), source: 'Team Cymru, RIPE Stat', found: ips.length, skipped, limit: BULK_MAX, rows: rows.map(r => ({ ...r, name: names.get(r.asn) || '' })) };
}

const RUN = { registration, asn: asnProfile, domain: domainHealth, dns: dnsCompare, ooni, bulk };

module.exports = { RUN, parseRdap, judgeSpf, judgeDmarc, compareAnswers, extractIps, cymruName, isPublicDomain, asnOf, source, registration, bulk };
