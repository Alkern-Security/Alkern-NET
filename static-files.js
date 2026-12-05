'use strict';
// Files of the page: compressed once, kept in memory, answered with 304 when the browser already has them.
// Names with a content hash never change; everything else is checked on every load.

const fs = require('fs');
const zlib = require('zlib');
const crypto = require('crypto');

const TEXT = /\.(html|js|css|svg|json)$/;
const cache = new Map(); // path -> { mtimeMs, size, etag, raw, gzip, br }

function load(file) {
  const st = fs.statSync(file);
  const hit = cache.get(file);
  if (hit && hit.mtimeMs === st.mtimeMs && hit.size === st.size) return hit;
  const raw = fs.readFileSync(file);
  const e = { mtimeMs: st.mtimeMs, size: st.size, etag: `"${crypto.createHash('sha256').update(raw).digest('base64url').slice(0, 22)}"`, raw };
  if (TEXT.test(file) && raw.length > 1024) {
    e.gzip = zlib.gzipSync(raw, { level: 9 });
    e.br = zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 9 } });
  }
  cache.set(file, e);
  return e;
}

/** @returns {{ code, headers, body }} ; throws ENOENT like fs */
function answer(req, file, type, immutable) {
  const e = load(file);
  const headers = { 'Content-Type': type, ETag: e.etag, Vary: 'Accept-Encoding', 'Cache-Control': immutable ? 'private, max-age=31536000, immutable' : 'private, no-cache' };
  if (String(req.headers['if-none-match'] || '').split(',').some(t => t.trim().replace(/^W\//, '') === e.etag)) return { code: 304, headers, body: '' };
  const accepts = String(req.headers['accept-encoding'] || '');
  const can = enc => new RegExp(`(^|,)\\s*${enc}\\s*(;\\s*q=(?!0(\\.0+)?\\s*(,|$))[^,]*)?(,|$)`).test(accepts);
  const enc = e.br && can('br') ? 'br' : e.gzip && can('gzip') ? 'gzip' : null;
  const body = enc ? e[enc] : e.raw;
  return { code: 200, headers: { ...headers, ...(enc ? { 'Content-Encoding': enc } : {}), 'Content-Length': body.length }, body };
}

module.exports = { answer };
