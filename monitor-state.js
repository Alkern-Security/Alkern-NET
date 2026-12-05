'use strict';
// Next BGP Monitor state from the previous one and a new check. What a check could not look at keeps its last
// known state: a failed source never clears a finding and never raises it again.

const { covers } = require('./prefix.js');

const VISIBILITY_OK = 0.8;
const VISIBILITY_LOW = 0.5;

// What calls for action. A leak nobody sees and a customer's own announcement are only listed.
const ACTION = new Set(['invalid', 'unknown']);

const alertKey = a => `${a.severity}|${a.prefix}|${a.origin}`;

function mergeFindings(prev, result) {
  const known = new Map(((prev && prev.findings) || []).map(f => [alertKey(f), f]));
  const failed = new Set(result.failedBlocks || []);
  // Without the neighbour list a customer looks like an unknown origin: keep what it was
  const current = result.alerts.map(a => (result.neighboursFailed && a.severity === 'unknown' && known.has(`downstream|${a.prefix}|${a.origin}`)
    ? { ...a, severity: 'downstream' } : a));
  const have = new Set(current.map(alertKey));
  const there = new Set(current.map(a => `${a.prefix}|${a.origin}`)); // the same route with another severity is not a second finding
  const carried = [...known.values()].filter(f => !have.has(alertKey(f)) && !(f.severity !== 'downstream' && f.severity !== 'unknown' && there.has(`${f.prefix}|${f.origin}`))
    && (f.severity === 'invalid' || f.severity === 'leak' ? result.vrpReady === false || result.radarFailed === true : failed.has(f.block)));
  return { current, all: [...current, ...carried].map(({ severity, prefix, origin, block }) => ({ severity, prefix, origin, block })) };
}

// Own prefixes that disappeared, or that most RIS peers stopped seeing
function mergeSeen(prev, result) {
  const now = result.seen || {};
  const unchecked = p => (result.failedBlocks || []).some(b => covers(b, p) || covers(p, b));
  const seen = { ...now };
  const withdrawn = [];
  const dropped = [];
  for (const [p, before] of Object.entries((prev && prev.seen) || {})) {
    if (!(p in now)) {
      if (unchecked(p)) seen[p] = before;
      else withdrawn.push(p);
    } else if (before !== null && before >= VISIBILITY_OK && now[p] !== null) {
      if (now[p] < VISIBILITY_LOW) dropped.push({ prefix: p, from: before, to: now[p] });
      else if (now[p] < VISIBILITY_OK) seen[p] = before; // a slow decline must still cross the line
    }
  }
  return { seen, withdrawn, dropped };
}

// A finding that is gone leaves the list, so it counts as new if it comes back
function knownKeys(prev, all) {
  const now = all.filter(a => ACTION.has(a.severity)).map(alertKey);
  if (!prev || !prev.known) return prev && prev.keys ? now.filter(k => prev.keys.includes(k)) : now;
  return now.filter(k => prev.known.includes(k));
}

const listOf = (items, n = 5) => items.slice(0, n).join(', ') + (items.length > n ? ` +${items.length - n} more` : '');
const pct = x => `${Math.round(x * 100)}%`;

/** @returns {{ state: object, notices: [title, detail][] }} ; throws when nothing could be checked */
function next(prev, result) {
  const blocks = result.blocks || 0;
  const notChecked = result.blockErrors || 0;
  if (result.blocks === 0) throw new Error('Nothing to check: no announced prefixes');
  if (blocks && notChecked === blocks) throw new Error(`None of the ${blocks} blocks could be checked`);

  const { current, all } = mergeFindings(prev, result);
  const { seen, withdrawn, dropped } = mergeSeen(prev, result);
  const prevKeys = new Set((prev && prev.keys) || []);
  // No notification for what the first check finds; a state file without any findings yet is not a baseline
  const baseline = !prev || !prev.keys;
  const fresh = baseline ? [] : current.filter(a => ACTION.has(a.severity) && !prevKeys.has(alertKey(a)));

  const notices = [];
  for (const severity of ['invalid', 'unknown']) {
    const list = fresh.filter(a => a.severity === severity);
    const keys = list.map(alertKey);
    if (list.length === 1) {
      const a = list[0];
      notices.push([severity === 'invalid' ? `RPKI-invalid announcement: ${a.prefix}` : `Unknown origin for ${a.prefix}`, `${a.origin}${a.name ? ` (${a.name})` : ''}: ${a.note}`, keys]);
    } else if (list.length) {
      notices.push([`${list.length} ${severity === 'invalid' ? 'RPKI-invalid announcements' : 'unknown origins'}`, listOf(list.map(a => `${a.prefix} ${a.origin}`)), keys]);
    }
  }
  if (withdrawn.length) notices.push([`${withdrawn.length} prefix${withdrawn.length > 1 ? 'es' : ''} withdrawn`, `No longer seen by RIPE RIS: ${listOf(withdrawn)}`]);
  if (dropped.length) notices.push([`Visibility loss on ${dropped.length} prefix${dropped.length > 1 ? 'es' : ''}`, listOf(dropped.map(d => `${d.prefix} ${pct(d.from)} -> ${pct(d.to)}`))]);

  // A state file from before findings were stored has keys only: keep them while anything could not be checked
  const oldKeys = prev && prev.keys && !prev.findings && (notChecked || result.vrpReady === false || result.radarFailed) ? prev.keys : [];
  return {
    notices,
    state: {
      checkedAt: result.checkedAt,
      dataTime: result.dataTime || null,
      invalid: all.filter(a => a.severity === 'invalid').length,
      unknown: all.filter(a => a.severity === 'unknown').length,
      leaks: all.filter(a => a.severity === 'leak').length,
      blocks,
      notChecked,
      vrpReady: result.vrpReady !== false,
      radarFailed: result.radarFailed === true,
      // Known: what the first check found, and what the user marked. Anything else is new until then.
      known: knownKeys(prev, all),
      keys: [...new Set([...all.map(alertKey), ...oldKeys])],
      findings: all,
      seen,
      withdrawn,
      newCount: notices.length,
      error: null
    }
  };
}

module.exports = { next, alertKey, ACTION };
