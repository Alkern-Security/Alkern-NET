'use strict';
// "Check RPKI": newest VRPs, then a fresh monitor run, compared with a saved baseline. Answers one question after
// somebody changed a ROA or a filter: what is fixed, what is still open, what got worse.

const fs = require('fs');
const path = require('path');
const { covers } = require('./prefix.js');
const { issueKey } = require('./roa-audit.js');

const file = () => path.join(process.env.NETOPS_CACHE_DIR || path.join(__dirname, 'cache'), 'rpki-baseline.json');
const ISSUES = new Set(['typo', 'missing']); // what a baseline follows; the rest is long-term work

/** What is kept of one monitor result. Null when the result cannot serve as a baseline. */
function snapshot(m) {
  if (!m || !m.vrpReady || m.blockErrors || m.radarFailed || !m.statuses) return null;
  return {
    at: m.checkedAt,
    watched: m.watched.map(w => w.asn),
    routes: m.statuses,
    invalid: m.alerts.filter(a => a.severity === 'invalid').map(a => `${a.prefix}|${a.origin}`),
    leaks: m.alerts.filter(a => a.severity === 'leak').map(a => `${a.prefix}|${a.origin}`),
    issues: (m.hygiene || []).filter(h => ISSUES.has(h.kind)).map(issueKey)
  };
}

function load() {
  try { return JSON.parse(fs.readFileSync(file(), 'utf8')); } catch { return null; }
}

function save(m) {
  const s = snapshot(m);
  if (!s) return null;
  fs.mkdirSync(path.dirname(file()), { recursive: true });
  fs.writeFileSync(`${file()}.tmp`, JSON.stringify(s));
  fs.renameSync(`${file()}.tmp`, file());
  return s;
}

/**
 * rows: { item, what, from, to, result: fixed | stopped | open | worse | new | unknown }.
 * "fixed" and "stopped" need a source that answered: a failed one leaves the row unknown.
 */
function compare(base, m) {
  if (!base || !m) return null;
  const rows = [];
  const now = m.statuses || {};
  const watched = new Set(m.watched.map(w => w.asn));
  const failed = p => (m.failedBlocks || []).some(b => covers(b, p) || covers(p, b));
  const invalidNow = new Set(m.alerts.filter(a => a.severity === 'invalid').map(a => `${a.prefix}|${a.origin}`));
  const text = k => k.split('|').join(' ');
  const seen = new Set();
  const row = (key, what, from, to, result) => { if (!seen.has(`${what}|${key}`)) { seen.add(`${what}|${key}`); rows.push({ item: text(key), what, from, to, result }); } };

  for (const [k, was] of Object.entries(base.routes)) {
    const [prefix, asn] = k.split('|');
    if (!watched.has(asn)) continue; // not watched any more: nothing can be said
    if (!m.vrpReady) { if (was !== 'VALID') row(k, 'route', was, 'not checked', 'unknown'); continue; }
    const is = now[k];
    if (was === 'VALID') { if (is && is !== 'VALID') row(k, 'route', was, is, 'worse'); continue; }
    if (is === 'VALID') row(k, 'route', was, is, 'fixed');
    else if (!is) row(k, 'route', was, failed(prefix) ? 'not checked' : 'not announced', failed(prefix) ? 'unknown' : 'stopped');
    else row(k, 'route', was, is, 'open');
  }
  for (const [k, is] of Object.entries(now)) {
    if (is !== 'VALID' && !(k in base.routes) && base.watched.includes(k.split('|')[1])) row(k, 'route', 'not announced', is, 'new');
  }
  // Findings that only Radar or the looking glass sees
  for (const k of base.invalid) {
    if (k in base.routes || !watched.has(k.split('|')[1])) continue;
    if (invalidNow.has(k)) row(k, 'route', 'INVALID', 'INVALID', 'open');
    else row(k, 'route', 'INVALID', m.radarFailed || !m.vrpReady ? 'not checked' : 'not seen', m.radarFailed || !m.vrpReady ? 'unknown' : 'stopped');
  }
  const leaks = new Set(m.alerts.filter(a => a.severity === 'leak').map(a => `${a.prefix}|${a.origin}`));
  for (const k of base.leaks) {
    if (!watched.has(k.split('|')[1])) continue;
    if (leaks.has(k)) row(k, 'leak', 'visible', 'visible', 'open');
    else if (invalidNow.has(k)) row(k, 'leak', 'visible', 'widely visible', 'worse');
    else row(k, 'leak', 'visible', m.radarFailed || !m.vrpReady ? 'not checked' : 'not seen', m.radarFailed || !m.vrpReady ? 'unknown' : 'fixed');
  }
  for (const k of leaks) if (!base.leaks.includes(k) && base.watched.includes(k.split('|')[1])) row(k, 'leak', 'not seen', 'visible', 'new');
  const issues = m.hygiene ? new Set(m.hygiene.filter(h => ISSUES.has(h.kind)).map(issueKey)) : null;
  for (const k of base.issues.filter(x => x.startsWith('typo|'))) {
    const key = k.split('|').slice(1).join('|');
    row(key, 'ROA', 'other ASN', !issues ? 'not checked' : issues.has(k) ? 'other ASN' : 'removed', !issues ? 'unknown' : issues.has(k) ? 'open' : 'fixed');
  }
  if (issues) for (const k of issues) if (k.startsWith('typo|') && !base.issues.includes(k)) row(k.split('|').slice(1).join('|'), 'ROA', 'none', 'other ASN', 'new');
  const ORDER = ['worse', 'new', 'open', 'unknown', 'fixed', 'stopped'];
  rows.sort((a, b) => ORDER.indexOf(a.result) - ORDER.indexOf(b.result) || a.item.localeCompare(b.item));
  const counts = Object.fromEntries(ORDER.map(r => [r, rows.filter(x => x.result === r).length]));
  return { baselineAt: base.at, rows, counts, done: counts.worse + counts.new + counts.open + counts.unknown === 0 };
}

// ---------- The run ----------
const state = { running: false, step: null, startedAt: null, finishedAt: null, error: null };

/** deps: { refresh(), status(), monitor() }. One run at a time; a caller that joins gets the same run. */
let current = null;
function run(deps) {
  if (current) return current;
  Object.assign(state, { running: true, step: 'ROA list', startedAt: new Date().toISOString(), error: null });
  current = (async () => {
    const v = deps.status();
    if (!v.checkedAt || Date.now() - Date.parse(v.checkedAt) > 5 * 60000) {
      const r = await deps.refresh();
      if (r.error) throw new Error(`ROA list not updated: ${r.error}`);
    }
    state.step = 'Announcements';
    return deps.monitor();
  })()
    .catch(e => { state.error = e.message; return null; })
    .then(m => {
      Object.assign(state, { running: false, step: null, finishedAt: new Date().toISOString() });
      current = null;
      return m;
    });
  return current;
}

module.exports = { run, state, snapshot, load, save, compare };
