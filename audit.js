'use strict';
// One audit of a target, shared by the JSON endpoint, the streaming endpoint (results per engine as
// they arrive) and the scheduled watchlist. Each engine reports how fresh its data is.

const intel = require('./intel.js');
const trustpositifList = require('./trustpositif.js');
const history = require('./history.js');

const FRESH_ENGINES = ['bgp', 'rpki', 'dnsbl'];

// Seconds since the engine's data was fetched (0 = fetched for this audit)
function ageSec(key, startedAt) {
  const t = intel.cachedAt(key);
  if (!t) return 0;
  return t >= startedAt ? 0 : Math.round((Date.now() - t) / 1000);
}

/**
 * @param {string} rawTarget  IPv4 / domain as typed
 * @param {object} opts
 *   fresh   'all' or a list of engines (bgp, rpki, dnsbl) whose cache is dropped first
 *   onPart  (name, data) called as each engine finishes, for the streaming endpoint
 *   source  'manual' | 'watchlist' (stored in history)
 * @returns {{ status: number, body: object }}
 */
async function runAudit(rawTarget, { fresh = [], onPart = () => {}, source = 'manual' } = {}) {
  if (!rawTarget) return { status: 400, body: { error: 'Target parameter required' } };
  const classification = intel.classifyTarget(rawTarget);
  if (!classification || classification.type === 'unknown') {
    return { status: 400, body: { error: 'Invalid target identifier: must be IPv4, IPv6, CIDR, or FQDN' } };
  }

  let targetIp = classification.ip || null;
  if (classification.type === 'domain') {
    const resolved = await intel.resolveHost(classification.domain);
    if (!resolved) return { status: 422, body: { error: `Could not resolve ${classification.domain} to an IPv4 address` } };
    targetIp = resolved;
  }

  // Re-check: drop the selected engines' cache for this IP so they query their sources again
  const freshList = fresh === 'all' ? FRESH_ENGINES : fresh;
  if (freshList.length) {
    intel.clearCache(k => (freshList.includes('bgp') && k === `bgp:${targetIp}`)
      || (freshList.includes('dnsbl') && k === `dnsbl:${targetIp}`)
      || (freshList.includes('rpki') && k.startsWith('rpki:')));
  }

  const startedAt = Date.now();
  onPart('target', { target: rawTarget, resolvedIp: targetIp, type: classification.type });

  try {
    const rdnsP = intel.getReverseDns(targetIp).then(r => { onPart('rdns', { rDns: r || '(no PTR record)' }); return r; });
    const dnsblP = intel.checkDnsbl(targetIp).then(d => { onPart('dnsbl', { blacklist: d, age: ageSec(`dnsbl:${targetIp}`, startedAt) }); return d; });
    const bgpP = intel.getBgpInfo(targetIp).then(b => { onPart('bgp', { bgp: b, age: ageSec(`bgp:${targetIp}`, startedAt) }); return b; });
    const rpkiP = bgpP.then(async b => {
      const r = await intel.getRpkiValidation(b.asn, b.prefix);
      onPart('rpki', { rpki: r, age: ageSec(`rpki:${String(b.asn).replace(/^AS/i, '')}:${b.prefix}`, startedAt) });
      return r;
    });
    const tpP = rdnsP.then(r => {
      const entity = classification.type === 'domain' ? classification.domain : targetIp;
      const t = trustpositifList.check(entity, targetIp, r);
      onPart('trustpositif', { trustPositif: t });
      return t;
    });

    const [rDns, bgpInfo, dnsbl, rpki, trustPositif] = await Promise.all([rdnsP, bgpP, dnsblP, rpkiP, tpP]);
    const body = {
      target: rawTarget,
      resolvedIp: targetIp,
      type: classification.type,
      source,
      rDns: rDns || '(no PTR record)',
      bgp: { error: bgpInfo.error || null, asn: bgpInfo.asn, name: bgpInfo.asName, prefix: bgpInfo.prefix, holder: bgpInfo.holder },
      rpki: {
        status: rpki.status, prefix: rpki.prefix, asn: rpki.asn, maxLength: rpki.maxLength, disagree: rpki.disagree,
        ripe: rpki.ripe, cloudflare: rpki.cloudflare, relatedPrefixes: rpki.relatedPrefixes
      },
      blacklist: {
        clean: dnsbl.clean, listedCount: dnsbl.listedCount, errorCount: dnsbl.errorCount, complete: dnsbl.complete, checked: dnsbl.checked, total: dnsbl.total, policyCount: dnsbl.policyCount,
        summary: dnsbl.summary, providers: dnsbl.providers
      },
      trustPositif,
      // Seconds since each engine's data was fetched (0 = fresh for this audit)
      freshness: {
        bgp: ageSec(`bgp:${targetIp}`, startedAt),
        rpki: ageSec(`rpki:${String(bgpInfo.asn).replace(/^AS/i, '')}:${bgpInfo.prefix}`, startedAt),
        dnsbl: ageSec(`dnsbl:${targetIp}`, startedAt)
      },
      sources: sources({ bgpInfo, rpki, dnsbl, trustPositif }),
      auditedAt: new Date().toISOString()
    };

    // History is best effort: a full disk must not fail the audit itself
    try {
      const entry = history.record(body);
      body.historyId = entry.id;
      body.changes = history.changesFor(entry);
    } catch (e) {
      console.warn('History write failed:', e.message);
    }
    return { status: 200, body };
  } catch (e) {
    return { status: 500, body: { error: e.message } };
  }
}

function sources({ bgpInfo, rpki, dnsbl, trustPositif }) {
  const failed = s => ['ERROR', 'UNAVAILABLE', 'LOADING'].includes(s);
  const noRoute = !bgpInfo.error && !bgpInfo.prefix;
  const of = (status, source, error = null) => ({ status, source, error });
  return {
    bgp: bgpInfo.error ? of('error', 'RIPE Stat', bgpInfo.error) : of(noRoute ? 'empty' : 'ok', 'RIPE Stat'),
    rpkiRipe: bgpInfo.error ? of('error', 'RIPE NCC', 'No prefix: BGP lookup failed') : noRoute ? of('empty', 'RIPE NCC') : of(failed(rpki.ripe.status) || rpki.ripe.status === 'UNKNOWN' ? 'error' : 'ok', 'RIPE NCC', failed(rpki.ripe.status) || rpki.ripe.status === 'UNKNOWN' ? rpki.ripe.message : null),
    rpkiCloudflare: bgpInfo.error ? of('error', 'Cloudflare VRPs', 'No prefix: BGP lookup failed') : noRoute ? of('empty', 'Cloudflare VRPs') : of(failed(rpki.cloudflare.status) ? 'error' : 'ok', 'Cloudflare VRPs', failed(rpki.cloudflare.status) ? rpki.cloudflare.message : null),
    dnsbl: of(!dnsbl.checked ? 'error' : dnsbl.complete ? 'ok' : 'partial', `DNSBL, ${dnsbl.checked || 0} of ${dnsbl.total} lists`, dnsbl.checked ? null : dnsbl.summary),
    trustPositif: trustPositif.clean === null ? of('disabled', 'Komdigi list', trustPositif.statusText) : of('ok', 'Komdigi list')
  };
}

module.exports = { runAudit, FRESH_ENGINES, sources };
