'use strict';
// Background automation: settings, the scheduled BGP Monitor, the watchlist re-audit and the
// in-app notifications they raise. State lives in cache/ (local data, not committed).
// Notifications are raised only for changes: new RPKI-invalid / unknown-origin findings, and
// watchlist audits whose result differs from the previous audit of the same IP.

const fs = require('fs');
const path = require('path');
const monitorState = require('./monitor-state.js');
const mailer = require('./mailer.js');
const notifications = require('./notifications.js');

const dir = () => process.env.NETOPS_CACHE_DIR || path.join(__dirname, 'cache');
const fileOf = name => path.join(dir(), name);

const DEFAULT_SETTINGS = {
  autoTracert: true, // local tracert after every audit
  autoPorts: [80, 443], // TCP connect from this host after every audit
  monitorEnabled: true,
  monitorIntervalMin: 60,
  watchlistEnabled: true,
  watchlistIntervalHours: 6
};

function readJson(name, fallback) {
  try {
    return JSON.parse(fs.readFileSync(fileOf(name), 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJson(name, data) {
  fs.mkdirSync(dir(), { recursive: true });
  const tmp = `${fileOf(name)}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, fileOf(name));
}

// ---------- Settings ----------
function getSettings() {
  return { ...DEFAULT_SETTINGS, ...readJson('settings.json', {}) };
}

// Validate and store; returns { settings } or { error }
function saveSettings(input) {
  const s = getSettings();
  const bool = (k) => { if (k in input) s[k] = Boolean(input[k]); };
  ['autoTracert', 'monitorEnabled', 'watchlistEnabled'].forEach(bool);
  if ('autoPorts' in input) {
    const ports = (Array.isArray(input.autoPorts) ? input.autoPorts : String(input.autoPorts).split(','))
      .map(p => Number(String(p).trim())).filter(p => p);
    if (ports.length > 10 || ports.some(p => !Number.isInteger(p) || p < 1 || p > 65535)) return { error: 'Ports must be up to 10 values between 1 and 65535' };
    s.autoPorts = [...new Set(ports)];
  }
  if ('monitorIntervalMin' in input) {
    const v = Number(input.monitorIntervalMin);
    if (!Number.isInteger(v) || v < 15 || v > 1440) return { error: 'BGP Monitor interval must be 15-1440 minutes' };
    s.monitorIntervalMin = v;
  }
  if ('watchlistIntervalHours' in input) {
    const v = Number(input.watchlistIntervalHours);
    if (!Number.isInteger(v) || v < 1 || v > 168) return { error: 'Watchlist interval must be 1-168 hours' };
    s.watchlistIntervalHours = v;
  }
  writeJson('settings.json', s);
  return { settings: s };
}

// ---------- Watchlist ----------
const getWatchlist = () => readJson('watchlist.json', []);

function addWatch(target) {
  const t = String(target || '').trim().toLowerCase();
  if (!/^(\d{1,3}(\.\d{1,3}){3}|([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,})$/.test(t)) return { error: 'Watch an IPv4 address or a domain' };
  const list = getWatchlist();
  if (list.length >= 50) return { error: 'Watchlist is limited to 50 targets' };
  if (!list.some(w => w.target === t)) list.push({ target: t, addedAt: new Date().toISOString(), lastAudit: null });
  writeJson('watchlist.json', list);
  return { watchlist: list };
}

function removeWatch(target) {
  const list = getWatchlist().filter(w => w.target !== String(target || '').trim().toLowerCase());
  writeJson('watchlist.json', list);
  return { watchlist: list };
}

// ---------- Notifications (newest first, last 100) ----------
const getNotifications = () => readJson('notifications.json', []);

function notify(kind, title, detail, link, keys) {
  const list = getNotifications();
  const item = { id: `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`, at: new Date().toISOString(), kind, title, detail, link, read: false, ...(keys ? { keys } : {}) };
  list.unshift(item);
  mailer.enqueue(item);
  writeJson('notifications.json', list.slice(0, 100));
}

// One notification, or all without an id
function markRead(id) {
  writeJson('notifications.json', notifications.markRead(getNotifications(), id));
}

// ---------- Scheduled jobs ----------
let deps = null; // { monitor, monitorAsns, runAudit, clearMonitorCache }
const state = { monitor: readJson('monitor-state.json', null), monitorRunning: false, watchlistRunning: false };

let failNotified = false; // one notification per outage

async function runMonitor() {
  if (!deps || !deps.monitorAsns.length || state.monitorRunning) return;
  state.monitorRunning = true;
  try {
    deps.clearMonitorCache(); // a scheduled check must query RIPE / Cloudflare, not reuse a 5-minute cache
    const r = monitorState.next(state.monitor, await deps.monitor(deps.monitorAsns));
    for (const [title, detail, keys] of r.notices) notify('bgp', title, detail, '#/bgpmonitor', keys);
    state.monitor = r.state;
    failNotified = false;
  } catch (e) {
    // Keep the last findings; only the status says this check failed
    state.monitor = { ...(state.monitor || {}), checkedAt: new Date().toISOString(), error: e.message };
    if (!failNotified) notify('bgp', 'BGP Monitor check failed', e.message, '#/bgpmonitor');
    failNotified = true;
  } finally {
    writeJson('monitor-state.json', state.monitor);
    state.monitorRunning = false;
  }
}

async function runWatchlist() {
  if (!deps || state.watchlistRunning) return;
  state.watchlistRunning = true;
  try {
    const list = getWatchlist();
    for (const w of list) {
      const r = await deps.runAudit(w.target, { fresh: 'all', source: 'watchlist' });
      w.lastAudit = new Date().toISOString();
      if (r.status !== 200) {
        w.lastError = r.body.error;
        continue;
      }
      w.lastError = null;
      const changes = r.body.changes || [];
      if (changes.length) {
        notify('watchlist', `${w.target} changed`, changes.map(c => `${c.field}: ${JSON.stringify(c.from)} -> ${JSON.stringify(c.to)}`).join('; '), '#/history');
      }
    }
    // Keep entries added while this run was going on
    const current = getWatchlist();
    writeJson('watchlist.json', current.map(c => list.find(w => w.target === c.target) || c));
  } finally {
    state.watchlistRunning = false;
  }
}

// Ticks every minute and starts a job when its interval has passed (intervals follow saved settings)
function start(dependencies) {
  deps = dependencies;
  let lastWatchlist = 0;
  const tick = () => {
    const s = getSettings();
    const lastMonitor = state.monitor ? Date.parse(state.monitor.checkedAt) : 0;
    if (s.monitorEnabled && Date.now() - lastMonitor >= s.monitorIntervalMin * 60000) runMonitor();
    if (s.watchlistEnabled && getWatchlist().length && Date.now() - lastWatchlist >= s.watchlistIntervalHours * 3600000) {
      lastWatchlist = Date.now();
      runWatchlist();
    }
  };
  setTimeout(tick, 60000).unref(); // first check a minute after start
  setInterval(tick, 60000).unref();
}

// The client needs the counts, not the per-prefix state
function publicMonitor() {
  if (!state.monitor) return null;
  const { findings, seen, keys, known, ...rest } = state.monitor;
  const s = getSettings();
  // Older than two intervals (app was closed, or the schedule is off): the result no longer describes now
  const active = (findings || []).filter(f => monitorState.ACTION.has(f.severity)).map(monitorState.alertKey);
  const newFindings = known ? active.filter(k => !known.includes(k)).length : 0;
  return { ...rest, newFindings, stale: Date.now() - Date.parse(rest.checkedAt) > 2 * s.monitorIntervalMin * 60000 };
}

// The user has seen the current findings: none of them is new any more
function acknowledge() {
  if (!state.monitor || !state.monitor.findings) return;
  state.monitor = { ...state.monitor, known: state.monitor.findings.filter(f => monitorState.ACTION.has(f.severity)).map(monitorState.alertKey) };
  writeJson('monitor-state.json', state.monitor);
}

function status() {
  const list = notifications.view(getNotifications(), state.monitor && state.monitor.keys ? state.monitor.keys : null);
  return {
    monitor: publicMonitor(),
    monitorRunning: state.monitorRunning,
    watchlistRunning: state.watchlistRunning,
    unread: list.filter(n => !n.read).length,
    notifications: list.slice(0, 30)
  };
}

module.exports = {
  DEFAULT_SETTINGS, getSettings, saveSettings,
  getWatchlist, addWatch, removeWatch,
  getNotifications, notify, markRead, markAllRead: () => markRead(),
  start, status, acknowledge, runMonitor, runWatchlist
};
