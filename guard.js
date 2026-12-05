'use strict';
// Request checks for every route: only this app's own pages may call it, and a malformed request never reaches a handler.

// The media type itself, not a substring: "text/plain; application/json" needs no CORS preflight
const isJson = req => /^application\/json\s*(;|$)/i.test(String(req.headers['content-type'] || '').trim());

function parseUrl(req) {
  const raw = String(req.url || '');
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.length > 4000) return null;
  try { return new URL(raw, 'http://localhost'); } catch { return null; }
}

// Another site, or another app on this machine (same host, other port), is not this app
function sameOrigin(req) {
  const site = req.headers['sec-fetch-site'];
  const navigation = req.headers['sec-fetch-mode'] === 'navigate';
  const u = parseUrl(req);
  const data = u && (u.pathname.startsWith('/api/') || u.pathname === '/metrics');
  // GET too: an <img> on any page could start audits and probes. A link to a page is fine.
  if (site && site !== 'same-origin' && site !== 'none' && (data || !navigation)) return false;
  const from = req.headers.origin || (req.method !== 'GET' && req.method !== 'HEAD' ? req.headers.referer : '');
  if (!from) return true;
  try { return new URL(from).host === req.headers.host; } catch { return false; }
}

const CSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

module.exports = { isJson, parseUrl, sameOrigin, CSP };
