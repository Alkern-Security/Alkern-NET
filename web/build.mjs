// Build the React front end into ../public/next/ (served at / by server.js).
// Toolchain on purpose: esbuild-wasm (no esbuild.exe), Tailwind v3 JS CLI (no Rust binary).
// Usage: node build.mjs [--watch]
import * as esbuild from 'esbuild-wasm';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';

const here = path.dirname(fileURLToPath(import.meta.url));
const out = path.join(here, '..', 'public', 'next');
const watch = process.argv.includes('--watch');
fs.mkdirSync(out, { recursive: true });

const opts = {
  entryPoints: [path.join(here, 'src', 'main.tsx')],
  outdir: out, entryNames: 'app', chunkNames: 'c-[hash]', splitting: true,
  bundle: true, format: 'esm', target: 'es2022', jsx: 'automatic',
  minify: !watch, sourcemap: watch ? 'inline' : false, legalComments: 'none',
  define: { 'process.env.NODE_ENV': JSON.stringify(watch ? 'development' : 'production') },
  alias: { '@': path.join(here, 'src') },
  logLevel: 'info',
};

function tailwind() {
  const args = [path.join(here, 'node_modules', 'tailwindcss', 'lib', 'cli.js'), '-c', path.join(here, 'tailwind.config.cjs'),
    '-i', path.join(here, 'src', 'index.css'), '-o', path.join(out, 'app.css'), ...(watch ? ['--watch'] : ['--minify'])];
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, args, { cwd: here, stdio: 'inherit' });
    if (watch) return resolve();
    p.on('exit', code => (code === 0 ? resolve() : reject(new Error(`tailwind exited ${code}`))));
  });
}

if (watch) {
  await (await esbuild.context(opts)).watch();
  await tailwind();
  console.log('watching web/src …');
} else {
  const t = Date.now();
  // Parts of the previous build: names carry a hash, so they would pile up. Only this pattern, only in this folder.
  for (const f of fs.readdirSync(out)) if (/^c-[A-Z0-9]{8}\.js$/.test(f)) fs.unlinkSync(path.join(out, f));
  await Promise.all([esbuild.build(opts), tailwind()]);
  const kb = f => Math.round(fs.statSync(path.join(out, f)).size / 1024);
  console.log(`built public/next: app.js ${kb('app.js')} KB, app.css ${kb('app.css')} KB in ${((Date.now() - t) / 1000).toFixed(1)} s`);
}
