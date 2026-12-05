'use strict';
// Who may call what, and the access log. With login on the role comes from the operator directory (by user name) or
// AUTH_ADMINS, never from the request. A route that is not listed needs MANAGE.

const fs = require('fs');
const path = require('path');

const ROLES = {
  'Administrator': ['READ', 'AUDIT', 'PROBE', 'MANAGE'],
  'NOC Engineer': ['READ', 'AUDIT', 'PROBE'],
  'Threat Hunter': ['READ', 'AUDIT'],
  Viewer: ['READ']
};

const ROUTES = {
  READ: ['GET /api/status', 'GET /api/notifications', 'GET /api/settings', 'GET /api/watchlist', 'GET /api/history', 'GET /api/trustpositif/status',
    'GET /api/mtr/vantages', 'GET /api/bgp/monitor', 'GET /api/cloudflare/config', 'GET /api/cloudflare/pop', 'GET /api/cloudflare/radar', 'GET /api/users', 'GET /api/rpki/check', 'GET /api/port-policy'],
  AUDIT: ['GET /api/audit', 'GET /api/audit/stream', 'GET /api/bgp/context', 'GET /api/lookingglass', 'POST /api/lookup', 'POST /api/watchlist',
    'POST /api/notifications/read', 'POST /api/bgp/monitor/known', 'POST /api/rpki/check', 'POST /api/rpki/baseline', 'GET /api/request/reputation'],
  PROBE: ['GET /api/mtr', 'GET /api/tcptrace', 'GET /api/ports', 'POST /api/dualtrace', 'GET /api/dualtrace/inbound', 'POST /api/request/ports']
};
const NEED = new Map(Object.entries(ROUTES).flatMap(([perm, list]) => list.map(r => [r, perm])));

function needed(method, url) {
  const key = `${method === 'HEAD' ? 'GET' : method} ${url.pathname}`;
  // A forced check queries every block again: more than reading
  if (key === 'GET /api/bgp/monitor' && url.searchParams.get('fresh') === '1') return 'AUDIT';
  return NEED.get(key) || 'MANAGE';
}

const permissions = role => ROLES[role] || [];

/** Role of a signed-in user. Unknown users of the group can read. */
function roleOf(user, operators, admins) {
  if (admins.includes(user)) return 'Administrator';
  const op = operators.find(o => o.username && String(o.username).toLowerCase() === user && o.status === 'ACTIVE');
  return op && Object.hasOwn(ROLES, op.role) ? op.role : 'Viewer';
}

// ---------- Access log: who did what, when, from the sign-in to every change, audit and probe ----------
const MAX_BYTES = 5 * 1024 * 1024;
const file = () => path.join(process.env.NETOPS_CACHE_DIR || path.join(__dirname, 'cache'), 'access.jsonl');

function log(entry) {
  try {
    fs.mkdirSync(path.dirname(file()), { recursive: true });
    if (fs.existsSync(file()) && fs.statSync(file()).size > MAX_BYTES) fs.renameSync(file(), `${file()}.1`);
    fs.appendFileSync(file(), `${JSON.stringify({ at: new Date().toISOString(), ...entry })}\n`);
  } catch (e) {
    console.warn('Access log write failed:', e.message);
  }
}

module.exports = { ROLES, ROUTES, needed, permissions, roleOf, log, file };
