'use strict';
// Own RPKI-invalid announcements: is the route really there now, who sees it, where does it get out, and what is the fix.

const { mapLimit } = require('./intel.js');
const { parse } = require('./prefix.js');
const rpki = require('./rpki-cloudflare.js');

const WIDE = 10; // RIS peers; the same line RIPE Stat draws for announced-prefixes

/** The last own AS on a path and the neighbour it hands the route to. "133210 64947 131702" -> AS64947 to AS133210 */
function exitOf(path, watched) {
  const p = String(path || '').trim().split(/\s+/).filter((a, i, l) => /^\d+$/.test(a) && a !== l[i - 1]).map(a => `AS${a}`);
  let i = p.length - 1;
  if (i < 0 || !watched.includes(p[i])) return null;
  while (i > 0 && watched.includes(p[i - 1])) i--;
  return { asn: p[i], to: i > 0 ? p[i - 1] : null };
}

/**
 * announced-prefixes covers two weeks, so a withdrawn prefix stays in it. The looking glass (near real time) decides:
 * a finding that only comes from RIS and that no peer sees from this origin any more is dropped. A failed lookup
 * keeps the finding (peers: null): not checked is not gone.
 * list: [{ prefix, origin, sources: [{ kind: 'ris' | 'radar', text }] }]
 */
async function confirm(list, lookingGlass, watched = []) {
  const checked = await mapLimit(list, 4, async f => {
    try {
      const d = await lookingGlass(f.prefix);
      if (!d || !Array.isArray(d.rrcs)) throw new Error('Unexpected answer');
      const routes = d.rrcs.flatMap(r => r.peers || []).filter(p => (!p.prefix || p.prefix === f.prefix) && `AS${p.asn_origin}` === f.origin);
      return { ...f, peers: routes.length, exit: routes.map(r => exitOf(r.as_path, watched)).find(Boolean) || null };
    } catch {
      return { ...f, peers: null, exit: null };
    }
  });
  return checked.filter(f => f.peers !== 0 || f.sources.some(s => s.kind === 'radar'));
}

/** Longer than what the internet accepts: a leak of an internal route, not a missing ROA. */
function tooLong(prefix) {
  const p = parse(prefix);
  return Boolean(p && p.len > (p.v === 4 ? 24 : 48));
}

/**
 * A leak hardly anybody sees is noted, not alarmed. Seen by ten peers or more it is a finding like any other, and so is
 * one that RIS lists (ten peers) while the looking glass did not answer.
 */
function isLeak(f) {
  return tooLong(f.prefix) && !(f.peers >= WIDE) && !(f.peers === null && f.sources.some(s => s.kind === 'ris'));
}

function note(f, watched) {
  const { covering } = rpki.validate(f.prefix, f.origin);
  const authorised = [...new Set(covering.map(c => c.asn))];
  const seen = f.peers === null ? 'Not confirmed: looking glass did not answer.' : `Seen by ${f.peers} RIS peer${f.peers === 1 ? '' : 's'} now.`;
  const roa = authorised.includes(f.origin) ? `ROA for ${f.origin} exists, but its max length is shorter.` : authorised.length ? `ROA authorises ${authorised.join(', ')}.` : '';
  const max = f.prefix.includes(':') ? 48 : 24;
  const where = f.exit ? `${f.exit.asn}${f.exit.to ? ` to ${f.exit.to}` : ''}` : f.origin;
  let action;
  // Raising max length to cover a leak would let anyone forge that more-specific (RFC 9319)
  if (tooLong(f.prefix)) action = `Filter outbound on ${where}, nothing longer than /${max}. Do not raise the ROA max length.`;
  else if (authorised.includes(f.origin)) action = 'If the more-specific is intended, the holder adds a ROA for exactly this prefix; otherwise stop announcing it.';
  else if (authorised.some(a => watched.includes(a))) action = `The holder adds a ROA for ${f.origin}, or the prefix goes back to ${authorised.filter(a => watched.includes(a)).join(', ')}.`;
  else action = `Stop announcing it from ${f.origin}, or the prefix holder adds a ROA for ${f.origin}.`;
  return ['RPKI INVALID.', seen, roa, `Action: ${action}`, `Source: ${f.sources.map(s => s.text).join(', ')}.`].filter(Boolean).join(' ');
}

module.exports = { confirm, note, tooLong, isLeak, exitOf };
