'use strict';
// Page files: brotli or gzip, 304 on a known ETag, immutable only for hashed names.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const { answer } = require('../static-files.js');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-static-'));
const big = path.join(dir, 'app.js');
const small = path.join(dir, 'tiny.css');
const text = 'const x = 1;\n'.repeat(500);
fs.writeFileSync(big, text);
fs.writeFileSync(small, 'a{}');
test.after(() => fs.rmSync(dir, { recursive: true, force: true }));

const req = headers => ({ headers });

test('brotli first, then gzip, then plain', () => {
  const br = answer(req({ 'accept-encoding': 'gzip, deflate, br' }), big, 'text/javascript', false);
  assert.equal(br.code, 200);
  assert.equal(br.headers['Content-Encoding'], 'br');
  assert.equal(zlib.brotliDecompressSync(br.body).toString(), text);
  assert.equal(br.headers['Content-Length'], br.body.length);
  assert.ok(br.body.length < text.length / 10);

  const gz = answer(req({ 'accept-encoding': 'gzip' }), big, 'text/javascript', false);
  assert.equal(gz.headers['Content-Encoding'], 'gzip');
  assert.equal(zlib.gunzipSync(gz.body).toString(), text);

  const refused = answer(req({ 'accept-encoding': 'br;q=0, gzip' }), big, 'text/javascript', false);
  assert.equal(refused.headers['Content-Encoding'], 'gzip');

  const plain = answer(req({}), big, 'text/javascript', false);
  assert.equal(plain.headers['Content-Encoding'], undefined);
  assert.equal(plain.body.toString(), text);
  assert.equal(plain.headers.Vary, 'Accept-Encoding');

  // Not worth compressing
  assert.equal(answer(req({ 'accept-encoding': 'br' }), small, 'text/css', false).headers['Content-Encoding'], undefined);
});

test('304 for a known ETag, a new ETag when the file changes', () => {
  const first = answer(req({}), big, 'text/javascript', false);
  const again = answer(req({ 'if-none-match': `W/${first.headers.ETag}` }), big, 'text/javascript', false);
  assert.equal(again.code, 304);
  assert.equal(again.body, '');
  fs.writeFileSync(big, `${text}// changed\n`);
  const changed = answer(req({ 'if-none-match': first.headers.ETag }), big, 'text/javascript', false);
  assert.equal(changed.code, 200);
  assert.notEqual(changed.headers.ETag, first.headers.ETag);
});

test('only hashed names are immutable', () => {
  assert.match(answer(req({}), big, 'text/javascript', true).headers['Cache-Control'], /max-age=31536000, immutable/);
  assert.equal(answer(req({}), big, 'text/javascript', false).headers['Cache-Control'], 'private, no-cache');
});

test('a missing file throws like fs', () => {
  assert.throws(() => answer(req({}), path.join(dir, 'gone.js'), 'text/javascript', false), { code: 'ENOENT' });
});
