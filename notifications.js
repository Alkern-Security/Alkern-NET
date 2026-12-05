'use strict';
// How stored notifications are shown: the same kind of finding raised in the same minute is one entry, and a finding
// that is no longer there is marked resolved and does not count as unread.

const SEVERITY = { 'RPKI-invalid announcement': 'invalid', 'Unknown origin for': 'unknown' };

// Findings a notification is about. Entries from before keys were stored carry the prefix in the title.
function matcher(n) {
  if (Array.isArray(n.keys) && n.keys.length) return n.keys.map(k => active => active.has(k));
  const m = /^(RPKI-invalid announcement|Unknown origin for):? (\S+)$/.exec(n.title || '');
  return m ? [active => [...active].some(k => k.startsWith(`${SEVERITY[m[1]]}|${m[2]}|`))] : [];
}

const typeOf = n => {
  const m = /^(RPKI-invalid announcement|Unknown origin for)/.exec(n.title || '');
  return m && !n.keys ? m[1] : null;
};
const groupOf = n => (typeOf(n) ? `${n.kind}|${typeOf(n)}|${String(n.at).slice(0, 16)}` : n.id);

/** list: newest first. activeKeys: findings of the last check, or null when there is no state to judge by. */
function view(list, activeKeys) {
  const active = activeKeys ? new Set(activeKeys) : null;
  const groups = new Map();
  for (const n of list) {
    const g = groupOf(n);
    if (groups.has(g)) groups.get(g).push(n);
    else groups.set(g, [n]);
  }
  return [...groups.values()].map(items => {
    const first = items[0];
    const tests = items.flatMap(matcher);
    const still = active ? tests.filter(t => t(active)).length : tests.length;
    const prefixes = items.map(n => (n.title || '').split(' ').pop());
    const text = items.length === 1 ? { title: first.title, detail: first.detail } : {
      title: `${items.length} ${typeOf(first) === 'Unknown origin for' ? 'unknown origins' : 'RPKI-invalid announcements'}`,
      detail: prefixes.slice(0, 5).join(', ') + (prefixes.length > 5 ? ` +${prefixes.length - 5} more` : '')
    };
    const resolved = tests.length > 0 && still === 0;
    return { id: first.id, at: first.at, kind: first.kind, link: first.link, ...text, resolved, active: tests.length ? still : null, total: tests.length || null, read: resolved || items.every(n => n.read) };
  });
}

/** Marks a whole group read by the id of its first entry; every entry without an id. */
function markRead(list, id) {
  const target = id && list.find(n => n.id === id);
  if (id && !target) return list;
  const g = target && groupOf(target);
  return list.map(n => (!target || groupOf(n) === g ? { ...n, read: true } : n));
}

module.exports = { view, markRead };
