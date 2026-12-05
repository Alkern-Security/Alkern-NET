'use strict';
// BGP intelligence from RIPE Stat (free, no key): RIS looking glass, upstream neighbours,
// origin history per prefix, and a monitor that flags other ASNs announcing watched address space.

const net = require('net');
const { fetchJson, getCached, setCached, mapLimit } = require('./intel.js');
const rpkiCloudflare = require('./rpki-cloudflare.js');
const { topLevel } = require('./prefix.js');
const communities = require('./communities.js');
const rpkiFindings = require('./rpki-findings.js');
const roaAudit = require('./roa-audit.js');
const cloudflare = require('./cloudflare.js');

const STAT = 'https://stat.ripe.net/data';
const stat = (endpoint, resource, extra = '') =>
  fetchJson(`${STAT}/${endpoint}/data.json?resource=${encodeURIComponent(resource)}${extra}`, {}, 15000).then(r => r.data);

const running = new Map();

async function cachedStat(key, ttlFresh, fn) {
  const hit = getCached(key);
  if (hit) return hit;
  // Callers that ask while a lookup runs share it: a page opened during a scheduled check must not double the load
  if (!running.has(key)) {
    running.set(key, fn().then(value => { setCached(key, value); return value; }).finally(() => running.delete(key)));
  }
  return running.get(key);
}

// AS holder names (as-overview), cached for the cache TTL
async function asName(asn) {
  const n = String(asn).replace(/^AS/i, '');
  return cachedStat(`asname:${n}`, null, async () => {
    try {
      const d = await stat('as-overview', `AS${n}`);
      return d.holder || `AS${n}`;
    } catch {
      return `AS${n}`;
    }
  });
}

// ---------- Looking Glass (RIS route collectors) ----------
async function lookingGlass(prefix) {
  return cachedStat(`lg:${prefix}`, null, async () => {
    const d = await stat('looking-glass', prefix);
    const routes = [];
    const verdicts = new Map(); // one validation per origin, not per route
    const rpki = asn => {
      if (!verdicts.has(asn)) verdicts.set(asn, rpkiCloudflare.validate(prefix, asn).status);
      return verdicts.get(asn);
    };
    for (const rrc of d.rrcs || []) {
      for (const p of rrc.peers || []) {
        const path = String(p.as_path || '').trim().split(/\s+/).filter(Boolean);
        routes.push({
          rrc: rrc.rrc,
          location: rrc.location,
          peer: p.peer,
          peerAsn: path[0] ? `AS${path[0]}` : null,
          asPath: path.map(a => `AS${a}`),
          origin: p.asn_origin ? `AS${p.asn_origin}` : null,
          community: p.community || '',
          communities: communities.describe(p.community),
          rpki: p.asn_origin ? rpki(p.asn_origin) : 'UNKNOWN',
          nextHop: p.next_hop,
          lastUpdated: p.last_updated
        });
      }
    }

    // Upstreams for this prefix: the AS right before the origin on each RIS path. Prepending repeats
    // the origin ("... 64947 64611 64611"), so collapse repeats first; the origin is never its own upstream.
    const upstreamCount = {};
    for (const r of routes) {
      const p = r.asPath.filter((a, i) => a !== r.asPath[i - 1]);
      const up = p.length > 1 ? p[p.length - 2] : null;
      if (up && up !== r.origin) upstreamCount[up] = (upstreamCount[up] || 0) + 1;
    }
    const pathKeys = new Set(routes.map(r => r.asPath.join(' ')));
    const origins = [...new Set(routes.map(r => r.origin).filter(Boolean))];

    return {
      prefix,
      fetchedAt: new Date().toISOString(),
      collectors: (d.rrcs || []).length,
      routes,
      uniquePaths: pathKeys.size,
      origins,
      upstreamsSeen: Object.entries(upstreamCount).sort((a, b) => b[1] - a[1]).map(([asn, paths]) => ({ asn, paths }))
    };
  });
}

// ---------- Target routing context: upstreams + origin history ----------
async function upstreams(asn, limit = 8) {
  const n = String(asn).replace(/^AS/i, '');
  return cachedStat(`upstreams:${n}`, null, async () => {
    const d = await stat('asn-neighbours', `AS${n}`);
    const left = (d.neighbours || []).filter(x => x.type === 'left').sort((a, b) => b.power - a.power).slice(0, limit);
    return mapLimit(left, 4, async x => ({ asn: `AS${x.asn}`, name: await asName(x.asn), power: x.power, peersSeeing: x.v4_peers }));
  });
}

async function originHistory(prefix) {
  return cachedStat(`originhist:${prefix}`, null, async () => {
    const d = await stat('routing-history', prefix);
    if (!Array.isArray(d.by_origin)) throw new Error('RIPE Stat returned no origin history');
    const out = [];
    for (const o of d.by_origin || []) {
      // routing-history also returns covering less-specifics; keep the exact prefix only
      const p = (o.prefixes || []).find(x => x.prefix === prefix);
      if (!p || !p.timelines.length) continue;
      const tl = p.timelines;
      out.push({
        origin: `AS${o.origin}`,
        firstSeen: tl[0].starttime,
        lastSeen: tl[tl.length - 1].endtime,
        periods: tl.length
      });
    }
    out.sort((a, b) => a.firstSeen.localeCompare(b.firstSeen));
    await mapLimit(out, 4, async o => { o.name = await asName(o.origin); });
    return out;
  });
}

const RECENT_MS = 30 * 24 * 60 * 60 * 1000;

async function targetContext(prefix, originAsn) {
  // A failed source is reported as such: without the origin history there is no "stable" verdict
  let upstreamsError = null;
  let historyError = null;
  const [up, history] = await Promise.all([
    originAsn && originAsn !== 'UNKNOWN' ? upstreams(originAsn).catch(e => { upstreamsError = e.message; return []; }) : [],
    originHistory(prefix).catch(e => { historyError = e.message; return []; })
  ]);
  // Reassigned blocks have old origins years ago; only another origin seen in the last 30 days
  // (alongside or replacing the current one) is a live conflict worth flagging.
  const latest = history.reduce((m, o) => Math.max(m, Date.parse(o.lastSeen)), 0);
  for (const o of history) {
    o.active = latest - Date.parse(o.lastSeen) < 2 * 24 * 60 * 60 * 1000;
    o.recent = latest - Date.parse(o.lastSeen) < RECENT_MS;
  }
  const recentOthers = history.filter(o => o.recent && o.origin !== originAsn);
  return {
    prefix,
    origin: originAsn,
    upstreams: up,
    originHistory: history,
    // conflict | stable | unknown (history failed or empty: nothing to judge by)
    verdict: recentOthers.length ? 'conflict' : historyError || !history.length ? 'unknown' : 'stable',
    upstreamsError,
    historyError,
    recentConflict: recentOthers.length > 0,
    recentOthers: recentOthers.map(o => o.origin)
  };
}

// ---------- Prefix aggregation (merge adjacent announcements into covering CIDR blocks) ----------
const ipToInt = ip => ip.split('.').reduce((a, o) => a * 256 + Number(o), 0);
const intToIp = n => [24, 16, 8, 0].map(s => Math.floor(n / 2 ** s) % 256).join('.');

function aggregatePrefixes(prefixes) {
  const ranges = prefixes
    .filter(p => net.isIPv4(p.split('/')[0]))
    .map(p => {
      const [ip, len] = p.split('/');
      const start = ipToInt(ip);
      return [start, start + 2 ** (32 - Number(len)) - 1];
    })
    .sort((a, b) => a[0] - b[0]);

  const merged = [];
  for (const r of ranges) {
    const last = merged[merged.length - 1];
    if (last && r[0] <= last[1] + 1) last[1] = Math.max(last[1], r[1]);
    else merged.push([...r]);
  }

  // Split each merged range into the minimal set of aligned CIDR blocks
  const blocks = [];
  for (let [start, end] of merged) {
    while (start <= end) {
      let size = 32;
      while (size > 0) {
        const block = 2 ** (32 - (size - 1));
        if (start % block !== 0 || start + block - 1 > end) break;
        size--;
      }
      blocks.push(`${intToIp(start)}/${size}`);
      start += 2 ** (32 - size);
    }
  }
  return blocks;
}

// ---------- Monitor: who else announces our space ----------
async function monitor(asns) {
  const watched = asns.map(a => `AS${String(a).replace(/^AS/i, '')}`);
  const key = `bgpmon:${watched.join(',')}`;
  return cachedStat(key, null, async () => {
    const [announced, neighbours] = await Promise.all([
      mapLimit(watched, 2, a => stat('announced-prefixes', a).catch(() => stat('announced-prefixes', a))),
      mapLimit(watched, 2, a => stat('asn-neighbours', a).catch(() => ({ failed: true, neighbours: [] })))
    ]);
    // An empty or odd answer is a failed source, not "nothing announced": it would read as a withdrawal of everything
    announced.forEach((a, i) => { if (!a || !Array.isArray(a.prefixes) || !a.prefixes.length) throw new Error(`RIPE Stat returned no prefixes for ${watched[i]}`); });
    const neighboursFailed = neighbours.some(n => n.failed);
    const downstream = new Set(neighbours.flatMap(n => (n.neighbours || []).filter(x => x.type === 'right').map(x => `AS${x.asn}`)));

    const perAsn = watched.map((asn, i) => {
      const all = (announced[i].prefixes || []).map(p => p.prefix);
      return { asn, prefixes: all.filter(p => !p.includes(':')), v6: all.filter(p => p.includes(':')).length };
    });
    const allPrefixes = [...new Set(perAsn.flatMap(x => x.prefixes))];
    // IPv6 is checked per announced top-level prefix (no aggregation)
    const v6All = [...new Set(announced.flatMap(a => (a.prefixes || []).map(p => p.prefix)).filter(p => p.includes(':')))];
    const blocks = [...aggregatePrefixes(allPrefixes), ...topLevel(v6All)];

    const alerts = [];
    const checkBlock = async block => {
      try {
        return { block, data: await stat('routing-status', block) };
      } catch (e) {
        return { block, error: e.message };
      }
    };
    const statuses = await mapLimit(blocks, 8, checkBlock); // RIPE Stat allows eight at a time
    // RIPE Stat occasionally rejects a burst: retry failed blocks once, two at a time
    const failedIdx = statuses.map((s, i) => (s.error ? i : -1)).filter(i => i >= 0);
    const retried = await mapLimit(failedIdx, 2, i => checkBlock(blocks[i]));
    failedIdx.forEach((i, k) => { statuses[i] = retried[k]; });

    const flag = (prefix, origin, block, relation) => {
      const asn = `AS${origin}`;
      if (watched.includes(asn)) return;
      alerts.push({
        prefix,
        origin: asn,
        block,
        relation,
        severity: downstream.has(asn) ? 'downstream' : 'unknown',
        note: downstream.has(asn)
          ? 'Downstream customer of a watched ASN (likely legitimate)'
          : 'Not a known downstream: verify (customer announcement or hijack)'
      });
    };

    const failedBlocks = [];
    const seen = {}; // own announced prefix -> share of RIS peers seeing it (null when only listed as a more/less-specific)
    let dataTime = null; // RIPE Stat routing data is a snapshot, up to 8 hours old
    for (const s of statuses) {
      if (s.error || !s.data || !Array.isArray(s.data.origins)) { failedBlocks.push(s.block); continue; }
      const own = o => watched.includes(`AS${o}`);
      const vis = s.data.visibility && s.data.visibility[s.block.includes(':') ? 'v6' : 'v4'];
      if (s.data.origins.some(o => own(o.origin))) seen[s.block] = vis && vis.total_ris_peers ? vis.ris_peers_seeing / vis.total_ris_peers : null;
      for (const m of [...(s.data.more_specifics || []), ...(s.data.less_specifics || [])]) if (own(m.origin) && !(m.prefix in seen)) seen[m.prefix] = null;
      if (s.data.query_time && (!dataTime || s.data.query_time < dataTime)) dataTime = s.data.query_time;
      for (const o of s.data.origins || []) flag(s.block, o.origin, s.block, 'exact');
      for (const m of s.data.more_specifics || []) flag(m.prefix, m.origin, s.block, 'more-specific');
      for (const l of s.data.less_specifics || []) flag(l.prefix, l.origin, s.block, 'covering');
    }
    // Our own RPKI-invalid announcements, as separate rows: networks doing ROV drop these routes.
    // IPv4 from RIS announcements validated against the Cloudflare VRPs (no key needed); IPv4 + IPv6
    // and more-specifics from Cloudflare Radar when CLOUDFLARE_API_TOKEN is set.
    const invalid = new Map();
    const addInvalid = (prefix, origin, source) => {
      const key = `${prefix}|${origin}`;
      if (invalid.has(key)) return invalid.get(key).sources.push(source);
      invalid.set(key, { prefix, origin, sources: [source] });
    };
    const vrpReady = rpkiCloudflare.status().ready;
    for (const [i, x] of perAsn.entries()) {
      for (const p of (announced[i].prefixes || []).map(q => q.prefix)) {
        const v = rpkiCloudflare.validate(p, x.asn);
        if (v.status === 'INVALID') addInvalid(p, x.asn, { kind: 'ris', text: 'RIS + Cloudflare VRPs' });
      }
    }
    let radarRoutes = null;
    if (cloudflare.configured()) {
      const reports = await mapLimit(watched, 2, a => cloudflare.asnReport(a).catch(() => null));
      radarRoutes = watched.map((a, i) => ({ asn: a, ...(reports[i] && !reports[i].routes.error ? reports[i].routes : { error: 'unavailable' }) }));
      for (const r of radarRoutes) for (const p of r.invalid || []) addInvalid(p.prefix, r.asn, { kind: 'radar', text: `Cloudflare Radar (${p.peers} peer${p.peers === 1 ? '' : 's'})` });
    }
    for (const x of await rpkiFindings.confirm([...invalid.values()], p => stat('looking-glass', p), watched)) {
      const leak = rpkiFindings.isLeak(x);
      alerts.push({
        prefix: x.prefix,
        origin: x.origin,
        block: x.prefix.includes(':') ? 'IPv6' : x.prefix,
        relation: 'own announcement',
        severity: leak ? 'leak' : 'invalid',
        exit: x.exit,
        ipv6: x.prefix.includes(':'),
        peers: x.peers,
        note: rpkiFindings.note(x, watched)
      });
    }

    // announced-prefixes lists two weeks: only what is still there counts for ROA quality
    const current = perAsn.flatMap((x, i) => (announced[i].prefixes || [])
      .filter(p => { const t = p.timelines && p.timelines[p.timelines.length - 1]; return !t || !announced[i].query_endtime || t.endtime >= announced[i].query_endtime; })
      .map(p => ({ prefix: p.prefix, asn: Number(x.asn.slice(2)) })));
    const roas = roaAudit.audit(current, watched.map(w => Number(w.slice(2))));

    await mapLimit(alerts, 4, async a => { a.name = await asName(a.origin); });
    const rank = { invalid: 0, unknown: 1, leak: 2, downstream: 3 };
    alerts.sort((a, b) => (rank[a.severity] - rank[b.severity]) || a.prefix.localeCompare(b.prefix));

    return {
      checkedAt: new Date().toISOString(),
      watched: perAsn.map(x => ({ asn: x.asn, prefixes: x.prefixes.length, v6: x.v6 })),
      prefixes: allPrefixes.length,
      blocks: blocks.length,
      blockErrors: failedBlocks.length,
      failedBlocks,
      vrpReady,
      neighboursFailed,
      radarFailed: Boolean(radarRoutes && radarRoutes.some(r => r.error || r.invalidError)),
      dataTime: dataTime ? `${dataTime}Z` : null,
      seen,
      statuses: roas && roas.statuses,
      hygiene: roas && roas.rows,
      rpki: roas && Object.values(roas.statuses).reduce((o, s) => ({ ...o, [s]: (o[s] || 0) + 1 }), { VALID: 0, INVALID: 0, NOT_FOUND: 0 }),
      radarRoutes: radarRoutes && radarRoutes.map(r => ({ asn: r.asn, total: r.routes_total ?? null, invalid: r.routes_invalid ?? null, error: r.error || null })),
      alerts
    };
  });
}

module.exports = { lookingGlass, targetContext, monitor, aggregatePrefixes, stat, asName, cachedStat };
