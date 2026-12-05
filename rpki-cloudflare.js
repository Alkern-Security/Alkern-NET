'use strict';
// Independent RPKI validation from Cloudflare's public VRP export (rpki-client output, no key).
// The export (~107 MB, one ROA per line, fetched compressed) is cached in cache/rpki/, refreshed every 4 hours
// (Cloudflare's own max-age) and held in an indexed store (vrp-store.js) for RFC 6811 validation.

const fs = require('fs');
const path = require('path');
const https = require('https');
const zlib = require('zlib');
const readline = require('readline');
const { pipeline } = require('stream/promises');
const { parse } = require('./prefix.js');
const { VrpStore } = require('./vrp-store.js');
const demo = require('./demo.js');

const VRP_URL = 'https://rpki.cloudflare.com/rpki.json';
const REFRESH_MS = 4 * 60 * 60 * 1000;

const dir = () => path.join(process.env.NETOPS_CACHE_DIR || path.join(__dirname, 'cache'), 'rpki');
const dataFile = () => path.join(dir(), 'rpki.json');
const metaFile = () => path.join(dir(), 'meta.json');

let vrps = null; // VrpStore
let running = null; // refresh in progress
const state = { loading: false, error: null, buildTime: null };

function readMeta() {
  try {
    return JSON.parse(fs.readFileSync(metaFile(), 'utf8'));
  } catch {
    return null;
  }
}

const writeMeta = m => fs.writeFileSync(metaFile(), JSON.stringify(m, null, 2));

const ROA_LINE = /"asn":\s*(\d+),\s*"prefix":\s*"([0-9a-fA-F:.]+\/\d+)",\s*"maxLength":\s*(\d+),\s*"ta":\s*"([^"]*)"/;
const BUILD_LINE = /"buildtime":\s*"([^"]+)"/;

async function read(file) {
  const store = new VrpStore();
  let buildTime = null;
  const rl = readline.createInterface({ input: fs.createReadStream(file, 'utf8'), crlfDelay: Infinity });
  for await (const line of rl) {
    const m = ROA_LINE.exec(line);
    if (m) store.add(m[2], Number(m[1]), Number(m[3]), m[4]);
    else if (!buildTime) {
      const b = BUILD_LINE.exec(line);
      if (b) buildTime = b[1];
    }
  }
  await store.finish();
  return { store, buildTime };
}

function use({ store, buildTime }) {
  vrps = store;
  state.buildTime = buildTime;
}

async function loadFromDisk() {
  if (!fs.existsSync(dataFile())) return false;
  use(await read(dataFile()));
  return true;
}

const get = headers => new Promise((resolve, reject) => {
  const req = https.get(VRP_URL, { headers }, resolve);
  req.on('error', reject);
  req.setTimeout(60000, () => req.destroy(new Error('connection stalled')));
});

async function update() {
  // DEMO=1: the sample VRPs from demo.js instead of the download
  if (demo.on) {
    use(await demo.vrpStore());
    fs.mkdirSync(dir(), { recursive: true });
    writeMeta({ etag: null, checkedAt: new Date().toISOString() });
    return;
  }
  const meta = readMeta();
  const headers = { 'User-Agent': 'Alkern-NET/1.0 (+https://github.com/alkern-projects/Alkern-NET)', 'Accept-Encoding': 'gzip' };
  if (meta && meta.etag && fs.existsSync(dataFile())) headers['If-None-Match'] = meta.etag;
  const res = await get(headers);
  if (res.statusCode === 304) {
    res.resume();
    writeMeta({ ...meta, checkedAt: new Date().toISOString() });
    if (!vrps) await loadFromDisk();
    return;
  }
  if (res.statusCode !== 200) {
    res.resume();
    throw new Error(`Download failed: HTTP ${res.statusCode}`);
  }
  fs.mkdirSync(dir(), { recursive: true });
  const tmp = `${dataFile()}.tmp`;
  const gz = res.headers['content-encoding'] === 'gzip';
  const expected = gz ? 0 : Number(res.headers['content-length']) || 0;
  // pipeline rejects when the connection breaks; a cut gzip stream is an error of its own
  await pipeline(...(gz ? [res, zlib.createGunzip()] : [res]), fs.createWriteStream(tmp));
  if (expected && fs.statSync(tmp).size !== expected) throw new Error('Download incomplete');
  const next = await read(tmp);
  const n = next.store.count4 + next.store.count6;
  const had = vrps ? vrps.count4 + vrps.count6 : 0;
  // A short export would turn routes into NOT FOUND and hide INVALID ones
  if (!n || n < had / 2) throw new Error(`Export refused: ${n} VRPs, ${had} before`);
  fs.renameSync(tmp, dataFile());
  writeMeta({ etag: res.headers.etag || null, checkedAt: new Date().toISOString() });
  use(next);
}

// Conditional download, then reload. One at a time; a failure keeps the old data.
function refresh() {
  if (running) return running;
  state.loading = true;
  state.error = null;
  running = update()
    .catch(async e => {
      state.error = e.message;
      if (!vrps) { try { await loadFromDisk(); } catch (x) { state.error = `Load failed: ${x.message}`; } }
    })
    .then(() => {
      state.loading = false;
      running = null;
      return status();
    });
  return running;
}

async function start() {
  try { await loadFromDisk(); } catch (e) { state.error = `Load failed: ${e.message}`; }
  const tick = () => {
    const meta = readMeta();
    if (!meta || !vrps || Date.now() - Date.parse(meta.checkedAt) > REFRESH_MS) refresh();
  };
  tick();
  setInterval(tick, 30 * 60 * 1000).unref();
}

function status() {
  const meta = readMeta();
  return { ready: Boolean(vrps), vrps: vrps ? vrps.count4 + vrps.count6 : 0, buildTime: state.buildTime, checkedAt: meta ? meta.checkedAt : null, loading: state.loading, error: state.error };
}

// RFC 6811 origin validation for a route
function validate(prefix, originAsn) {
  if (!vrps) {
    return {
      status: state.loading ? 'LOADING' : 'UNAVAILABLE',
      message: state.loading ? 'Loading the Cloudflare VRP export...' : `Cloudflare VRP export not loaded${state.error ? `: ${state.error}` : ''}`,
      covering: []
    };
  }
  const p = parse(prefix);
  if (!p) return { status: 'UNAVAILABLE', message: 'Not a prefix', covering: [] };
  const asn = Number(String(originAsn || '').replace(/^AS/i, ''));
  const covering = vrps.covering(p).map(v => ({ prefix: v.prefix, maxLength: v.max, asn: `AS${v.asn}`, ta: v.ta, matches: asn > 0 && v.asn === asn && p.len <= v.max }));
  const built = state.buildTime ? ` (VRPs built ${new Date(Date.parse(state.buildTime) + 7 * 3600 * 1000).toISOString().slice(0, 16).replace('T', ' ')} WIB)` : '';
  if (!covering.length) return { status: 'NOT_FOUND', message: `No Cloudflare VRP covers ${prefix}${built}`, covering };
  if (covering.some(c => c.matches)) {
    return { status: 'VALID', message: `A Cloudflare VRP authorises AS${asn} for ${prefix}${built}`, covering };
  }
  const why = covering.some(c => c.asn === `AS${asn}`) ? 'prefix is longer than maxLength' : `no VRP authorises AS${asn || '?'}`;
  return { status: 'INVALID', message: `Covering VRPs exist but ${why}${built}`, covering };
}

/** VRPs of some ASNs, [] until the export is loaded. */
const ofAsns = asns => (vrps ? vrps.ofAsns(asns) : []);

module.exports = { start, refresh, status, validate, loadFromDisk, ofAsns };
