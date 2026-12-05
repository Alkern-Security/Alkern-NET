'use strict';
// TrustPositif (Komdigi) blocklist: the official ISP domain list, synced into cache/ and split into
// hash buckets so a lookup reads one ~1 MB file instead of holding ~224 MB in memory.

const fs = require('fs');
const path = require('path');
const https = require('https');
const net = require('net');
const demo = require('./demo.js');

const LIST_URL = 'https://trustpositif.komdigi.go.id/assets/db/domains_isp';
const BUCKETS = 256;
const AUTO_SYNC_MS = 24 * 60 * 60 * 1000;

const cacheDir = () => path.join(process.env.NETOPS_CACHE_DIR || path.join(__dirname, 'cache'), 'trustpositif');
const metaFile = () => path.join(cacheDir(), 'meta.json');
const bucketDir = () => path.join(cacheDir(), 'buckets');

let syncState = { running: false, bytes: 0, total: 0, error: null };

function fnv1a(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h;
}

const bucketName = i => `${i.toString(16).padStart(2, '0')}.txt`;
const bucketOf = name => fnv1a(name) % BUCKETS;

function readMeta() {
  try {
    return JSON.parse(fs.readFileSync(metaFile(), 'utf8'));
  } catch {
    return null;
  }
}

function status() {
  const meta = readMeta();
  return {
    synced: Boolean(meta),
    syncedAt: meta ? meta.syncedAt : null,
    listModified: meta ? meta.lastModified : null,
    entries: meta ? meta.entries : 0,
    running: syncState.running,
    progress: syncState.total ? Math.round((syncState.bytes / syncState.total) * 100) : null,
    error: syncState.error
  };
}

// Stream the list into bucket files in a temp dir, then swap it in. Conditional on ETag so an
// unchanged list costs one small request.
function sync() {
  // DEMO=1: the small sample list written by demo.js stays as it is
  if (syncState.running || demo.on) return Promise.resolve(status());
  const meta = readMeta();
  syncState = { running: true, bytes: 0, total: 0, error: null };

  return new Promise(resolve => {
    const finish = error => {
      syncState.running = false;
      syncState.error = error || null;
      resolve(status());
    };

    const headers = { 'User-Agent': 'Alkern-NET/1.0 (+https://github.com/alkern-projects/Alkern-NET)' };
    if (meta && meta.etag) headers['If-None-Match'] = meta.etag;

    const req = https.get(LIST_URL, { headers }, res => {
      if (res.statusCode === 304 && meta) {
        res.resume();
        fs.writeFileSync(metaFile(), JSON.stringify({ ...meta, syncedAt: new Date().toISOString() }, null, 2));
        return finish();
      }
      if (res.statusCode !== 200) {
        res.resume();
        return finish(`Download failed: HTTP ${res.statusCode}`);
      }

      syncState.total = Number(res.headers['content-length']) || 0;
      const tmpDir = path.join(cacheDir(), 'buckets.tmp');
      fs.rmSync(tmpDir, { recursive: true, force: true });
      fs.mkdirSync(tmpDir, { recursive: true });
      const fds = Array.from({ length: BUCKETS }, (_, i) => fs.openSync(path.join(tmpDir, bucketName(i)), 'w'));
      const buffers = Array.from({ length: BUCKETS }, () => []);
      const sizes = new Array(BUCKETS).fill(0);
      let rest = '';
      let entries = 0;

      const flush = i => {
        if (!buffers[i].length) return;
        fs.writeSync(fds[i], buffers[i].join(''));
        buffers[i] = [];
        sizes[i] = 0;
      };
      const add = line => {
        const name = line.trim().toLowerCase().replace(/\.$/, '');
        if (!name || name.includes('*')) return;
        const i = bucketOf(name);
        buffers[i].push(`${name}\n`);
        sizes[i] += name.length + 1;
        entries++;
        if (sizes[i] > 65536) flush(i);
      };
      const cleanup = () => fds.forEach(fd => { try { fs.closeSync(fd); } catch { /* already closed */ } });

      res.setEncoding('utf8');
      res.on('data', chunk => {
        syncState.bytes += Buffer.byteLength(chunk);
        const lines = (rest + chunk).split('\n');
        rest = lines.pop();
        for (const line of lines) add(line);
      });
      res.on('end', () => {
        try {
          add(rest);
          for (let i = 0; i < BUCKETS; i++) flush(i);
          cleanup();
          fs.rmSync(bucketDir(), { recursive: true, force: true });
          fs.renameSync(tmpDir, bucketDir());
          fs.writeFileSync(metaFile(), JSON.stringify({
            etag: res.headers.etag || null,
            lastModified: res.headers['last-modified'] || null,
            syncedAt: new Date().toISOString(),
            entries
          }, null, 2));
          finish();
        } catch (e) {
          cleanup();
          finish(`Indexing failed: ${e.message}`);
        }
      });
      res.on('error', e => { cleanup(); finish(`Download interrupted: ${e.message}`); });
    });
    req.on('error', e => finish(`Download failed: ${e.message}`));
    req.setTimeout(60000, () => req.destroy(new Error('connection stalled')));
  });
}

// Refresh in the background once a day, but only after the operator has done the first sync
function startAutoSync() {
  const tick = () => {
    const meta = readMeta();
    if (meta && Date.now() - Date.parse(meta.syncedAt) > AUTO_SYNC_MS) sync();
  };
  tick();
  setInterval(tick, 60 * 60 * 1000).unref();
}

function isListed(name) {
  const file = path.join(bucketDir(), bucketName(bucketOf(name)));
  let content;
  try {
    content = fs.readFileSync(file, 'utf8');
  } catch {
    return false;
  }
  return content.startsWith(`${name}\n`) || content.includes(`\n${name}\n`);
}

// Names to check for a domain: itself and each parent down to two labels (a.b.example.co.id -> ...)
function candidateNames(domain) {
  const labels = domain.toLowerCase().replace(/\.$/, '').split('.');
  const out = [];
  for (let i = 0; i <= labels.length - 2; i++) out.push(labels.slice(i).join('.'));
  return out;
}

function check(target, ip, ptr) {
  const isIp = net.isIP(target) > 0;
  const base = { targetType: isIp ? 'Host IP' : 'Domain / FQDN', entity: target, totalEntities: 1 };
  const meta = readMeta();
  if (!meta) {
    return {
      ...base,
      clean: null,
      status: 'NOT_SYNCED',
      badge: 'NOT SYNCED',
      statusText: 'List not synced',
      diagnosis: 'Sync the official TrustPositif list on the TrustPositif page to enable this check'
    };
  }

  // The list holds domains. For an IP target, check the IP literal and its PTR hostname.
  const names = isIp ? [target, ...(ptr ? [ptr.toLowerCase()] : [])] : candidateNames(target);
  const hit = names.find(isListed);
  const listDate = new Date(Date.parse(meta.lastModified || meta.syncedAt) + 7 * 3600 * 1000).toISOString().slice(0, 10); // WIB day
  if (hit) {
    return {
      ...base,
      clean: false,
      status: 'BLOCKED',
      badge: 'BLOCKED',
      matched: hit,
      statusText: 'BLOCKED (on TrustPositif list)',
      diagnosis: `${hit} is on the Komdigi TrustPositif list (list of ${listDate}, ${meta.entries.toLocaleString('en-US')} entries)`
    };
  }
  return {
    ...base,
    clean: true,
    status: 'CLEAN',
    badge: 'CLEAN',
    statusText: 'CLEAN (not on list)',
    diagnosis: `Checked ${names.join(', ')} against the Komdigi TrustPositif list (list of ${listDate}, ${meta.entries.toLocaleString('en-US')} entries)`
  };
}

module.exports = { status, sync, startAutoSync, check, candidateNames, bucketOf, BUCKETS };
