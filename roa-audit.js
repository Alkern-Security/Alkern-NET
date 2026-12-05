'use strict';
// Quality of the ROAs around our own announcements: missing ones, ones that let somebody else announce our space
// (often a typing error), ones looser than what we announce (RFC 9319), and ones that match nothing.
// Nothing here is an alarm: it is a list to work through.

const rpki = require('./rpki-cloudflare.js');
const { parse, covers } = require('./prefix.js');

/** One digit wrong, missing, extra, or two neighbours swapped. */
function looksLikeTypo(a, b) {
  const x = String(a);
  const y = String(b);
  if (x === y || Math.abs(x.length - y.length) > 1) return false;
  if (x.length === y.length) {
    const diff = [...x].map((c, i) => (c !== y[i] ? i : -1)).filter(i => i >= 0);
    return diff.length === 1 || (diff.length === 2 && diff[1] === diff[0] + 1 && x[diff[0]] === y[diff[1]] && x[diff[1]] === y[diff[0]]);
  }
  const [s, l] = x.length < y.length ? [x, y] : [y, x];
  for (let i = 0; i < l.length; i++) if (l.slice(0, i) + l.slice(i + 1) === s) return true;
  return false;
}

const roaText = v => `${v.prefix} max /${v.max} AS${v.asn}`;

/** routes: [{ prefix, asn (number) }] announced now; watched: numbers. Null while the VRP export is not loaded. */
function audit(routes, watched) {
  if (!rpki.status().ready) return null;
  const own = new Set(watched);
  const rows = [];
  const statuses = {};
  const foreign = new Map();
  for (const r of routes) {
    const v = rpki.validate(r.prefix, r.asn);
    statuses[`${r.prefix}|AS${r.asn}`] = v.status;
    if (v.status === 'NOT_FOUND') rows.push({ kind: 'missing', prefix: r.prefix, asn: `AS${r.asn}`, detail: `No ROA. Add ${r.prefix} max /${parse(r.prefix).len} AS${r.asn}` });
    for (const c of v.covering) {
      const asn = Number(c.asn.slice(2));
      if (own.has(asn)) continue;
      const key = `${c.prefix} max /${c.maxLength} ${c.asn}`;
      if (!foreign.has(key)) foreign.set(key, { c, asn, routes: [] });
      foreign.get(key).routes.push(r);
    }
  }
  const others = new Map();
  for (const [text, f] of foreign) {
    if (f.asn === 0) { rows.push({ kind: 'as0', prefix: f.c.prefix, asn: 'AS0', detail: `${text}: AS0 ROA over space that is announced` }); continue; }
    const like = [...new Set(f.routes.map(r => r.asn))].find(a => looksLikeTypo(a, f.asn));
    if (like) rows.push({ kind: 'typo', prefix: f.c.prefix, asn: f.c.asn, detail: `${text}: AS${like} meant? ${f.c.asn} can announce this space as VALID` });
    else others.set(f.c.asn, [...(others.get(f.c.asn) || []), text]);
  }
  for (const [asn, list] of others) rows.push({ kind: 'other', prefix: list.length === 1 ? list[0].split(' ')[0] : `${list.length} ROAs`, asn, detail: `Also authorised: ${list.slice(0, 3).join('; ')}${list.length > 3 ? ` +${list.length - 3} more` : ''}` });

  for (const v of rpki.ofAsns(own)) {
    const inside = routes.filter(r => r.asn === v.asn && covers(v.prefix, r.prefix));
    if (!inside.length) { rows.push({ kind: 'unused', prefix: v.prefix, asn: `AS${v.asn}`, detail: `${roaText(v)}: nothing announced` }); continue; }
    if (v.max === v.len) continue;
    const used = new Set(inside.filter(r => parse(r.prefix).len === v.max).map(r => r.prefix)).size;
    const possible = 2 ** (v.max - v.len);
    if (used < possible) rows.push({ kind: 'loose', prefix: v.prefix, asn: `AS${v.asn}`, n: possible - used, detail: `${roaText(v)}: ${(possible - used).toLocaleString('en-US')} of ${possible.toLocaleString('en-US')} /${v.max} not announced, open to a forged origin` });
  }
  const ORDER = ['typo', 'missing', 'other', 'loose', 'as0', 'unused'];
  rows.sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind) || (b.n || 0) - (a.n || 0) || a.prefix.localeCompare(b.prefix));
  return { rows, statuses };
}

const issueKey = r => `${r.kind}|${r.prefix}|${r.asn}`;

module.exports = { audit, looksLikeTypo, issueKey };
