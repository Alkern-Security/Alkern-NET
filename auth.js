'use strict';
// Optional sign-in: OpenID Connect client (tested with Authelia). Authorization code + PKCE, state bound to
// the browser, ID token checked (signature, issuer, audience, time, nonce). Sessions live in memory: 30 minutes idle,
// 8 hours at most, gone on restart. No password ever reaches this app.

const crypto = require('crypto');
const fs = require('fs');
const demo = require('./demo.js');

const IDLE_MS = 30 * 60 * 1000;
const MAX_MS = 8 * 3600 * 1000;
const PENDING_MS = 10 * 60 * 1000;
const SKEW_S = 30;
const COOKIE = '__Host-xnet';
const PRE_COOKIE = '__Host-xnet-pre';

const NAMES = ['AUTH_ISSUER', 'AUTH_CLIENT_ID', 'AUTH_CLIENT_SECRET', 'PUBLIC_URL'];

function config(env = process.env) {
  let secret = env.AUTH_CLIENT_SECRET || '';
  if (!secret && env.AUTH_CLIENT_SECRET_FILE) secret = fs.readFileSync(env.AUTH_CLIENT_SECRET_FILE, 'utf8').trim();
  return {
    issuer: (env.AUTH_ISSUER || '').replace(/\/$/, ''),
    clientId: env.AUTH_CLIENT_ID || '',
    secret,
    publicUrl: (env.PUBLIC_URL || '').replace(/\/$/, ''),
    admins: (env.AUTH_ADMINS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
  };
}

// DEMO=1 never signs in: it only runs on this machine (see startProblem)
const enabled = (c = config()) => !demo.on && Boolean(c.issuer && c.clientId && c.secret && c.publicUrl);

/** Why the app must not start, or null. Without login it only ever listens on this machine. */
function startProblem(host, c = config()) {
  if (demo.on) return ['127.0.0.1', 'localhost', '::1'].includes(host) ? null : `DEMO=1 runs on 127.0.0.1 only, not on HOST=${host}`;
  const set = [c.issuer, c.clientId, c.secret, c.publicUrl];
  const missing = NAMES.filter((_, i) => !set[i]);
  if (missing.length && missing.length < NAMES.length) return `Login is only partly configured. Missing: ${missing.join(', ')}`;
  if (!missing.length) {
    for (const [name, u] of [['AUTH_ISSUER', c.issuer], ['PUBLIC_URL', c.publicUrl]]) if (!/^https:\/\/[^/\s]+$/.test(u)) return `${name} must be https://host without a path`;
    return null;
  }
  return ['127.0.0.1', 'localhost', '::1'].includes(host) ? null : `HOST=${host} needs login: without it the app only runs on 127.0.0.1`;
}

// ---------- OpenID Connect ----------
const b64url = b => Buffer.from(b).toString('base64url');
const random = () => crypto.randomBytes(32).toString('base64url');
const same = (a, b) => {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return typeof a === 'string' && typeof b === 'string' && a !== '' && crypto.timingSafeEqual(x, y);
};

async function getJson(url, options = {}) {
  const r = await fetch(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error(`${new URL(url).pathname} answered ${r.status}`);
  return r.json();
}

let meta = null; // { issuer, doc, keys, keysAt }
async function discover(c) {
  if (meta && meta.issuer === c.issuer) return meta;
  const doc = await getJson(`${c.issuer}/.well-known/openid-configuration`);
  if (doc.issuer !== c.issuer) throw new Error('Issuer does not match the configuration');
  for (const k of ['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri']) {
    if (new URL(doc[k]).origin !== new URL(c.issuer).origin) throw new Error(`${k} is not on the issuer`);
  }
  meta = { issuer: c.issuer, doc, keys: (await getJson(doc.jwks_uri)).keys || [], keysAt: Date.now() };
  return meta;
}

async function keyFor(m, kid) {
  const find = () => m.keys.find(k => k.kid === kid && k.kty === 'RSA' && (!k.use || k.use === 'sig'));
  if (!find() && Date.now() - m.keysAt > 60000) { // key rotation
    m.keysAt = Date.now();
    m.keys = (await getJson(m.doc.jwks_uri)).keys || [];
  }
  return find() || null;
}

async function verifyIdToken(token, nonce, c, m) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new Error('ID token is not a JWT');
  const part = i => JSON.parse(Buffer.from(parts[i], 'base64url').toString('utf8'));
  const header = part(0);
  if (header.alg !== 'RS256') throw new Error('ID token algorithm not accepted'); // never "none", never HMAC
  const jwk = await keyFor(m, header.kid);
  if (!jwk) throw new Error('ID token key unknown');
  const ok = crypto.verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), crypto.createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(parts[2], 'base64url'));
  if (!ok) throw new Error('ID token signature is not valid');
  const t = part(1);
  const now = Date.now() / 1000;
  if (t.iss !== c.issuer) throw new Error('ID token issuer');
  const aud = [].concat(t.aud || []);
  if (!aud.includes(c.clientId) || (aud.length > 1 && t.azp !== c.clientId)) throw new Error('ID token audience');
  if (typeof t.exp !== 'number' || t.exp + SKEW_S < now) throw new Error('ID token expired');
  if (typeof t.iat !== 'number' || t.iat - SKEW_S > now) throw new Error('ID token from the future');
  if (!same(t.nonce, nonce)) throw new Error('ID token nonce');
  if (typeof t.sub !== 'string' || !t.sub) throw new Error('ID token subject');
  return t;
}

const pending = new Map(); // state -> { verifier, nonce, pre, at }
const sessions = new Map(); // sha256(id) -> { user, name, created, seen }
const hash = id => crypto.createHash('sha256').update(id).digest('hex');
const redirectUri = c => `${c.publicUrl}/auth/callback`;
const cookie = (name, value, maxAge) => `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;

function cookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

/** @returns {{ location: string, setCookie: string[] }} */
async function begin(c = config()) {
  const m = await discover(c);
  const now = Date.now();
  for (const [k, p] of pending) if (now - p.at > PENDING_MS) pending.delete(k);
  if (pending.size > 1000) pending.delete(pending.keys().next().value);
  const p = { verifier: random(), nonce: random(), pre: random(), at: now };
  const state = random();
  pending.set(state, p);
  const u = new URL(m.doc.authorization_endpoint);
  u.search = new URLSearchParams({
    response_type: 'code', client_id: c.clientId, redirect_uri: redirectUri(c), scope: 'openid profile email', state, nonce: p.nonce,
    code_challenge: b64url(crypto.createHash('sha256').update(p.verifier).digest()), code_challenge_method: 'S256'
  }).toString();
  return { location: u.href, setCookie: [cookie(PRE_COOKIE, p.pre, PENDING_MS / 1000)] };
}

/** Finishes the sign-in. Throws on anything that is not exactly right. */
async function finish(req, url, c = config()) {
  const state = url.searchParams.get('state') || '';
  const p = pending.get(state);
  pending.delete(state); // one use, whatever happens next
  if (!p || Date.now() - p.at > PENDING_MS) throw new Error('Sign-in expired or unknown');
  if (!same(cookies(req)[PRE_COOKIE], p.pre)) throw new Error('Sign-in started in another browser');
  if (url.searchParams.get('error')) throw new Error('Sign-in was refused');
  const code = url.searchParams.get('code');
  if (!code) throw new Error('No code');
  const m = await discover(c);
  const tokens = await getJson(m.doc.token_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: `Basic ${Buffer.from(`${encodeURIComponent(c.clientId)}:${encodeURIComponent(c.secret)}`).toString('base64')}` },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri(c), code_verifier: p.verifier }).toString()
  });
  const id = await verifyIdToken(tokens.id_token, p.nonce, c, m);
  const info = await getJson(m.doc.userinfo_endpoint, { headers: { Authorization: `Bearer ${tokens.access_token}` } });
  if (info.sub !== id.sub) throw new Error('User information of another subject');
  const user = String(info.preferred_username || '').toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(user)) throw new Error('No usable user name');
  const sid = random();
  const now = Date.now();
  for (const [k, s] of sessions) if (!alive(s, now)) sessions.delete(k);
  if (sessions.size >= 500) sessions.delete(sessions.keys().next().value);
  sessions.set(hash(sid), { user, name: String(info.name || user).slice(0, 80), created: now, seen: now });
  return { user, setCookie: [cookie(COOKIE, sid, MAX_MS / 1000), cookie(PRE_COOKIE, '', 0)] };
}

const alive = (s, now) => now - s.created < MAX_MS && now - s.seen < IDLE_MS;

/** The signed-in user, or null. Background polling must not keep a session alive (touch = false). */
function session(req, touch = true) {
  const id = cookies(req)[COOKIE];
  if (!id) return null;
  const key = hash(id);
  const s = sessions.get(key);
  if (!s) return null;
  const now = Date.now();
  if (!alive(s, now)) { sessions.delete(key); return null; }
  if (touch) s.seen = now;
  return s;
}

function end(req) {
  const id = cookies(req)[COOKIE];
  if (id) sessions.delete(hash(id));
  return [cookie(COOKIE, '', 0)];
}

const reset = () => { meta = null; pending.clear(); sessions.clear(); }; // tests

module.exports = { config, enabled, startProblem, begin, finish, session, end, reset, sessions, pending, IDLE_MS, MAX_MS };
