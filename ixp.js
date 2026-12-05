'use strict';
// IXP peering-LAN lookup from PeeringDB (public API, no key). A traceroute hop on an IX LAN belongs
// to the exchange, not to whichever member's ASN RIPE Stat returns for that address.
// Prefix list cached in cache/peeringdb.json, refreshed daily.

const fs = require('fs');
const path = require('path');
const demo = require('./demo.js');
// Built-in fetch: intel.js requires this module, so it cannot require intel.js back
const fetchJson = (url, _opts, timeoutMs) => (demo.on ? demo.fetchJson(url)
  : fetch(url, { headers: { 'User-Agent': 'Alkern-NET/1.0 (+https://github.com/alkern-projects/Alkern-NET)' }, signal: AbortSignal.timeout(timeoutMs) })
    .then(r => {
      if (!r.ok) throw new Error(`HTTP status ${r.status}`);
      return r.json();
    }));

const PDB = 'https://www.peeringdb.com/api';
const REFRESH_MS = 24 * 60 * 60 * 1000;
const file = () => path.join(process.env.NETOPS_CACHE_DIR || path.join(__dirname, 'cache'), 'peeringdb.json');

let table = null; // [{ start, end, prefix, ix }]
let loading = null;

const ipToInt = ip => ip.split('.').reduce((a, o) => a * 256 + Number(o), 0);

function build(data) {
  const ixName = new Map(data.ix.map(x => [x.id, x.name]));
  const lanIx = new Map(data.ixlan.map(l => [l.id, l.ix_id]));
  return data.ixpfx
    .filter(p => /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(p.prefix))
    .map(p => {
      const [base, len] = p.prefix.split('/');
      const start = ipToInt(base);
      return { start, end: start + 2 ** (32 - Number(len)) - 1, prefix: p.prefix, ix: ixName.get(lanIx.get(p.ixlan_id)) || 'IXP' };
    });
}

async function download() {
  const [ixpfx, ixlan, ix] = await Promise.all([
    fetchJson(`${PDB}/ixpfx?protocol=IPv4&fields=prefix,ixlan_id`, {}, 20000),
    fetchJson(`${PDB}/ixlan?fields=id,ix_id`, {}, 20000),
    fetchJson(`${PDB}/ix?fields=id,name`, {}, 20000)
  ]);
  const data = { fetchedAt: new Date().toISOString(), ixpfx: ixpfx.data, ixlan: ixlan.data, ix: ix.data };
  fs.mkdirSync(path.dirname(file()), { recursive: true });
  fs.writeFileSync(file(), JSON.stringify(data));
  return data;
}

// Load once (from disk if fresh, else PeeringDB); a failed refresh keeps the old table
function ensure() {
  if (table && !loading) return Promise.resolve();
  if (loading) return loading;
  loading = (async () => {
    let data = null;
    try { data = JSON.parse(fs.readFileSync(file(), 'utf8')); } catch { /* none cached yet */ }
    if (!data || Date.now() - Date.parse(data.fetchedAt) > REFRESH_MS) {
      try { data = await download(); } catch { /* offline: use what is cached, if anything */ }
    }
    if (data) table = build(data);
  })().finally(() => { loading = null; });
  return loading;
}

// IX name for an IPv4 address on a peering LAN, or null
async function lookup(ip) {
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip || '')) return null;
  await ensure();
  if (!table) return null;
  const n = ipToInt(ip);
  const hit = table.find(r => n >= r.start && n <= r.end);
  return hit ? { ix: hit.ix, prefix: hit.prefix } : null;
}

module.exports = { lookup, ensure, build };
