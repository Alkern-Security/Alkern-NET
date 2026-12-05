'use strict';
// Cloudflare view:
// - Edge PoP serving this host: DNS CHAOS TXT "id.server" to 1.1.1.1 / 1.0.0.1 (measured here, no key).
// - Cloudflare Radar for an ASN (read-only token CLOUDFLARE_API_TOKEN): internet quality from
//   Cloudflare speed tests, RPKI status of its routes, and BGP hijack / leak detections. Radar figures
//   are Cloudflare's statistics; sample sizes and date ranges are passed through so they can be judged.

const dgram = require('dgram');
const { fetchJson, getCached, setCached } = require('./intel.js');
const demo = require('./demo.js');

const RADAR = 'https://api.cloudflare.com/client/v4/radar';

// Common Cloudflare PoP codes around Indonesia (IATA-based); unknown codes are shown raw
const POP_CITY = {
  cgk: 'Jakarta', sub: 'Surabaya', dps: 'Denpasar', kno: 'Medan', jog: 'Yogyakarta', bth: 'Batam',
  sin: 'Singapore', kul: 'Kuala Lumpur', jhb: 'Johor Bahru', bkk: 'Bangkok', hkg: 'Hong Kong',
  nrt: 'Tokyo', kix: 'Osaka', syd: 'Sydney', per: 'Perth', mnl: 'Manila', sgn: 'Ho Chi Minh City', han: 'Hanoi'
};

// Minimal DNS query: id.server, class CHAOS, type TXT
function chaosQuery(server, timeoutMs = 3000) {
  if (demo.on) return Promise.resolve(demo.chaos(server));
  return new Promise(resolve => {
    const socket = dgram.createSocket('udp4');
    const id = Math.floor(Math.random() * 65535);
    const query = Buffer.from([id >> 8, id & 255, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
      2, 0x69, 0x64, 6, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0, 0x00, 0x10, 0x00, 0x03]);
    const start = process.hrtime.bigint();
    let done = false;
    const finish = r => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket.close();
      resolve(r);
    };
    const timer = setTimeout(() => finish({ server, error: 'no answer' }), timeoutMs);
    socket.on('error', e => finish({ server, error: e.message }));
    socket.on('message', msg => {
      const rttMs = Number(process.hrtime.bigint() - start) / 1e6;
      try {
        // Skip header and question, then read the first answer's TXT string
        let o = 12;
        while (msg[o] !== 0) o += msg[o] + 1;
        o += 5;
        o += (msg[o] & 0xc0) === 0xc0 ? 2 : (() => { let p = o; while (msg[p] !== 0) p += msg[p] + 1; return p + 1 - o; })();
        o += 10; // type, class, ttl, rdlength
        const txt = msg.slice(o + 1, o + 1 + msg[o]).toString('latin1').toLowerCase();
        const code = (txt.match(/^[a-z]{3}/) || [''])[0];
        finish({ server, pop: txt, city: POP_CITY[code] || null, rttMs: Number(rttMs.toFixed(1)) });
      } catch (e) {
        finish({ server, error: 'unreadable answer' });
      }
    });
    socket.send(query, 53, server);
  });
}

async function edgePop() {
  const results = await Promise.all(['1.1.1.1', '1.0.0.1'].map(s => chaosQuery(s)));
  return { checkedAt: new Date().toISOString(), results };
}

const configured = () => demo.on || Boolean(process.env.CLOUDFLARE_API_TOKEN);
const radar = path => fetchJson(`${RADAR}${path}`, { headers: { Authorization: `Bearer ${process.env.CLOUDFLARE_API_TOKEN}` } }, 12000)
  .then(r => r.result);

// Each section fails on its own, so one Radar error does not blank the whole page
const section = p => p.then(data => ({ data }), e => ({ error: e.message }));

async function asnReport(asnInput) {
  const asn = Number(String(asnInput).replace(/^AS/i, ''));
  const key = `radar:${asn}`;
  const hit = getCached(key);
  if (hit) return hit;

  const entity = await section(radar(`/entities/asns/${asn}`));
  const country = entity.data?.asn?.country || null;
  const [latency, bandwidth, speed, speedCountry, routes, invalid, hijacks, leaks] = await Promise.all([
    section(radar(`/quality/iqi/summary?asn=${asn}&metric=latency&dateRange=7d`)),
    section(radar(`/quality/iqi/summary?asn=${asn}&metric=bandwidth&dateRange=7d`)),
    section(radar(`/quality/speed/summary?asn=${asn}`)),
    country ? section(radar(`/quality/speed/summary?location=${country}`)) : { data: null },
    section(radar(`/bgp/routes/stats?asn=${asn}`)),
    section(radar(`/bgp/routes/pfx2as?origin=${asn}&rpkiStatus=INVALID`)),
    section(radar(`/bgp/hijacks/events?involvedAsn=${asn}&per_page=10&sortBy=TIME&sortOrder=DESC`)),
    section(radar(`/bgp/leaks/events?involvedAsn=${asn}&per_page=10&sortBy=TIME&sortOrder=DESC`))
  ]);

  const speedSummary = s => (s.data ? {
    ...Object.fromEntries(Object.entries(s.data.summary_0).map(([k, v]) => [k, Number(Number(v).toFixed(1))])),
    tests: (s.data.meta.totalTests || [])[0] ?? null,
    from: s.data.meta.dateRange?.[0]?.startTime || null,
    to: s.data.meta.dateRange?.[0]?.endTime || null
  } : null);
  const iqi = s => (s.data ? {
    p25: Number(Number(s.data.summary_0.p25).toFixed(1)),
    p50: Number(Number(s.data.summary_0.p50).toFixed(1)),
    p75: Number(Number(s.data.summary_0.p75).toFixed(1)),
    from: s.data.meta.dateRange?.[0]?.startTime || null,
    to: s.data.meta.dateRange?.[0]?.endTime || null
  } : null);

  const report = {
    asn: `AS${asn}`,
    checkedAt: new Date().toISOString(),
    entity: entity.data ? { name: entity.data.asn.name, aka: entity.data.asn.aka, country, related: (entity.data.asn.related || []).map(r => ({ asn: `AS${r.asn}`, name: r.name })) } : null,
    quality: {
      latency7d: iqi(latency),
      bandwidth7d: iqi(bandwidth),
      speedTests: speedSummary(speed),
      countrySpeedTests: speedSummary(speedCountry),
      error: latency.error || speed.error || null
    },
    routes: routes.data ? {
      ...routes.data.stats,
      invalidError: invalid.error || (Array.isArray(invalid.data?.prefix_origins) ? null : 'Unexpected answer'),
      invalid: (invalid.data?.prefix_origins || []).map(p => ({ prefix: p.prefix, peers: p.peer_count }))
    } : { error: routes.error },
    // Latest 10 of each (Radar paginates; the page says so)
    hijacks: hijacks.data ? {
      events: hijacks.data.events.map(e => ({
        id: e.id,
        from: e.min_hijack_ts,
        to: e.max_hijack_ts,
        durationSec: e.duration,
        role: e.hijacker_asn === asn ? 'as origin (flagged hijacker)' : 'as affected network',
        hijacker: `AS${e.hijacker_asn}`,
        victims: (e.victim_asns || []).length,
        prefixes: (e.prefixes || []).slice(0, 5),
        prefixCount: (e.prefixes || []).length,
        confidence: e.confidence_score,
        tags: (e.tags || []).map(t => t.name)
      }))
    } : { error: hijacks.error },
    leaks: leaks.data ? {
      events: leaks.data.events.map(e => ({
        id: e.id,
        detected: e.detected_ts,
        leaker: `AS${e.leak_asn}`,
        segment: (e.leak_seg || []).map(a => `AS${a}`),
        prefixes: e.prefix_count,
        peers: e.peer_count,
        finished: e.finished
      }))
    } : { error: leaks.error }
  };
  // A report with a failed section is asked again next time
  if (![entity, latency, bandwidth, speed, speedCountry, routes, invalid, hijacks, leaks].some(s => s.error)) setCached(key, report);
  return report;
}

module.exports = { edgePop, asnReport, configured, chaosQuery };
