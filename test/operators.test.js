'use strict';
// Operator store persistence (own process, so the cache dir can point at a temp folder)

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { EventEmitter } = require('node:events');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netops-ops-'));
process.env.NETOPS_CACHE_DIR = dir;
const { handle } = require('../server.js');

function post(url, payload) {
  return new Promise(resolve => {
    const req = Object.assign(new EventEmitter(), {
      method: 'POST',
      url,
      headers: { host: 'localhost:3500', 'content-type': 'application/json' },
      socket: { remoteAddress: '127.0.0.1' },
      destroy() {}
    });
    const res = { code: 0, writeHead(c) { this.code = c; }, end(d) { resolve({ code: this.code, body: JSON.parse(d) }); } };
    handle(req, res);
    process.nextTick(() => { req.emit('data', JSON.stringify(payload)); req.emit('end'); });
  });
}

test('operators are written to cache/operators.json on add and delete', async () => {
  const file = path.join(dir, 'operators.json');
  const added = await post('/api/users', { name: 'NOC Night Shift', email: 'noc-night@example.org', role: 'NOC Engineer' });
  assert.equal(added.code, 201);
  assert.ok(JSON.parse(fs.readFileSync(file, 'utf8')).some(o => o.email === 'noc-night@example.org'));

  const removed = await post('/api/users/delete', { id: added.body.id });
  assert.equal(removed.code, 200);
  assert.ok(!JSON.parse(fs.readFileSync(file, 'utf8')).some(o => o.email === 'noc-night@example.org'));

  fs.rmSync(dir, { recursive: true, force: true });
});
