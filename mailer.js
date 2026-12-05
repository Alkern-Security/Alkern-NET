'use strict';
// Notification email over SMTP (Node only, no package). Off until SMTP_HOST, MAIL_FROM and MAIL_TO are in .env.
// TLS is always verified, and a password is never sent on an unencrypted connection.

const net = require('net');
const tls = require('tls');
const demo = require('./demo.js');

const ADDRESS = /^[^\s@<>",;]+@[^\s@<>",;]+$/;

function config(env = process.env) {
  const to = (env.MAIL_TO || '').split(',').map(s => s.trim()).filter(Boolean);
  const c = {
    host: env.SMTP_HOST || '',
    port: Number(env.SMTP_PORT) || 587,
    user: env.SMTP_USER || '',
    pass: env.SMTP_PASS || '',
    from: env.MAIL_FROM || '',
    to
  };
  c.implicitTls = c.port === 465;
  c.requireTls = env.SMTP_TLS !== 'off'; // 'off' only for an internal relay without TLS
  c.ready = !demo.on && Boolean(c.host && ADDRESS.test(c.from) && to.length && to.every(a => ADDRESS.test(a)));
  return c;
}

const oneLine = s => String(s ?? '').replace(/[\r\n]+/g, ' ');
const b64 = s => Buffer.from(String(s), 'utf8').toString('base64');

function message(c, subject, text) {
  const body = b64(text).replace(/.{1,76}/g, '$&\r\n');
  return [
    `From: Alkern NET <${c.from}>`, `To: ${c.to.join(', ')}`,
    `Subject: ${oneLine(subject).replace(/[^\x20-\x7e]/g, '?').slice(0, 150)}`,
    `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`,
    `Message-ID: <${Date.now().toString(36)}.${Math.random().toString(36).slice(2)}@netops>`,
    'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: base64', '', body
  ].join('\r\n');
}

// Reads one (multi-line) reply at a time
function reader(socket) {
  let buf = '';
  let waiting = null;
  let failed = null;
  const pump = () => {
    if (!waiting) return;
    const end = /^(\d{3})(?: [^\r\n]*)?\r\n/m.exec(buf);
    if (end) {
      const text = buf.slice(0, end.index + end[0].length);
      buf = buf.slice(text.length);
      const w = waiting;
      waiting = null;
      w.resolve({ code: Number(end[1]), text });
    } else if (failed) {
      const w = waiting;
      waiting = null;
      w.reject(failed);
    }
  };
  const onData = d => { buf += d; pump(); };
  const fail = e => { failed = failed || e; pump(); };
  socket.on('data', onData);
  socket.on('error', fail);
  socket.on('close', () => fail(new Error('Connection closed by the mail server')));
  socket.setTimeout(20000, () => socket.destroy(new Error('Mail server timed out')));
  return {
    next: () => new Promise((resolve, reject) => { waiting = { resolve, reject }; pump(); }),
    pending: () => buf.length > 0,
    detach: () => socket.removeListener('data', onData)
  };
}

async function send(subject, text, c = config()) {
  if (!c.ready) throw new Error('Email is not configured');
  const tlsOptions = { host: c.host, servername: net.isIP(c.host) ? undefined : c.host, ...(c.tls || {}) };
  let socket = c.implicitTls ? tls.connect({ ...tlsOptions, port: c.port }) : net.connect(c.port, c.host);
  let secure = c.implicitTls;
  let r = reader(socket);
  const expect = async (codes, line) => {
    if (line !== undefined) socket.write(`${line}\r\n`);
    const reply = await r.next();
    if (!codes.includes(reply.code)) throw new Error(`Mail server answered ${reply.code}`);
    return reply.text;
  };
  try {
    await expect([220]);
    const hello = 'EHLO netops.local'; // not the host name: it would leave this machine
    let caps = await expect([250], hello);
    if (!secure && /STARTTLS/i.test(caps)) {
      await expect([220], 'STARTTLS');
      if (r.pending()) throw new Error('Unexpected data before TLS');
      r.detach();
      socket.removeAllListeners('error');
      socket.removeAllListeners('close');
      const plain = socket;
      socket = tls.connect({ ...tlsOptions, socket: plain });
      r = reader(socket);
      secure = true;
      caps = await expect([250], hello);
    }
    if (!secure && (c.requireTls || c.user)) throw new Error('Mail server offers no TLS');
    if (c.user) await expect([235], `AUTH PLAIN ${b64(`\0${c.user}\0${c.pass}`)}`);
    await expect([250], `MAIL FROM:<${c.from}>`);
    for (const to of c.to) await expect([250, 251], `RCPT TO:<${to}>`);
    await expect([354], 'DATA');
    await expect([250], `${message(c, subject, text).replace(/^\./gm, '..').replace(/\r\n$/, '')}\r\n.`);
    socket.write('QUIT\r\n');
  } finally {
    socket.end();
    setTimeout(() => socket.destroy(), 1000).unref();
  }
}

// ---------- Queue: notifications of one minute go out as one email ----------
const state = { lastSent: null, lastError: null };
let queue = [];
let timer = null;

async function flush() {
  clearTimeout(timer);
  timer = null;
  const items = queue;
  queue = [];
  if (!items.length) return;
  const subject = items.length === 1 ? `Alkern NET: ${items[0].title}` : `Alkern NET: ${items.length} notifications`;
  const wib = iso => `${new Date(Date.parse(iso) + 7 * 3600 * 1000).toISOString().slice(0, 16).replace('T', ' ')} WIB`;
  try {
    await send(subject, items.map(n => `${wib(n.at)}\n${n.title}\n${n.detail}`).join('\n\n'));
    state.lastSent = new Date().toISOString();
    state.lastError = null;
  } catch (e) {
    state.lastError = e.message;
    queue = [...items, ...queue].slice(-100); // tried again with the next notification or in 15 minutes
    if (!timer) { timer = setTimeout(flush, 15 * 60000); timer.unref(); }
  }
}

function enqueue(n) {
  if (!config().ready) return;
  queue.push(n);
  if (queue.length > 100) queue.shift();
  if (!timer) { timer = setTimeout(flush, 60000); timer.unref(); }
}

// What the page may know: never the host, user, password or addresses
const status = () => ({ configured: config().ready, queued: queue.length, ...state });

module.exports = { send, enqueue, flush, status, config, message };
