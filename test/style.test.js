'use strict';
// UI rule: colors only from the :root tokens in web/src/index.css; the build is committed.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const WEB = path.join(__dirname, '..', 'web');
const COLOR = /#[0-9a-fA-F]{3,8}\b|(rgba?|hsla?)\(\s*\d/;
const files = dir => fs.readdirSync(dir, { withFileTypes: true }).flatMap(e => e.isDirectory() ? files(path.join(dir, e.name)) : [path.join(dir, e.name)]);

test('index.css: literal colors only inside the :root token block', () => {
  const css = fs.readFileSync(path.join(WEB, 'src', 'index.css'), 'utf8');
  const end = css.indexOf('}', css.indexOf(':root'));
  const rest = css.slice(end + 1).replace(/\/\*[\s\S]*?\*\//g, '');
  assert.deepStrictEqual(rest.split('\n').filter(l => COLOR.test(l)), []);
});

test('React sources and the Tailwind config use tokens, not literal colors', () => {
  const src = [...files(path.join(WEB, 'src')).filter(f => /\.(tsx?|css)$/.test(f) && !f.endsWith('index.css')), path.join(WEB, 'tailwind.config.cjs')];
  const bad = [];
  for (const f of src) {
    const lines = fs.readFileSync(f, 'utf8').split('\n').map(l => l.replace(/\/\/.*$/, '').replace(/['"`]#\/[^'"`]*['"`]?/g, ''));
    lines.forEach((l, i) => { if (COLOR.test(l)) bad.push(`${path.relative(WEB, f)}:${i + 1}: ${l.trim().slice(0, 100)}`); });
  }
  assert.deepStrictEqual(bad, []);
});

test('the built front end is committed and served from public/next', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'next', 'index.html'), 'utf8');
  assert.match(html, /src="\/next\/app\.js"/);
  for (const f of ['app.js', 'app.css']) assert.ok(fs.existsSync(path.join(__dirname, '..', 'public', 'next', f)), f);
  const { STATIC } = require('../server.js');
  assert.strictEqual(STATIC['/'], 'public/next/index.html');
});
