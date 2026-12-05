// NET OPS audit report: one PDF with every result for the audited IP, in a print theme
// (white A4 paper, wordmark blue headers, logo, reference and page numbers).
// Printed from a hidden iframe with its own stylesheet; the browser's "Save as PDF" makes the file.

import { dnsblVerdict, routingText, routingVerdict } from './verdict.ts';

// Print palette (white paper): CSS named colors only, as index.css @media print (no hex in web/src, test/style.test.js).
const PRINT_TOKENS: Record<string, string> = {
  text: 'black', muted: 'dimgray', faint: 'gray', border: 'gainsboro', 'border-strong': 'silver', panel: 'whitesmoke',
  accent: 'navy', brand: 'darkblue', neutral: 'silver',
  critical: 'firebrick', 'critical-soft': 'mistyrose', high: 'sienna', 'high-soft': 'seashell', medium: 'darkgoldenrod', 'medium-soft': 'cornsilk',
  low: 'steelblue', 'low-soft': 'aliceblue', healthy: 'darkgreen', 'healthy-soft': 'honeydew'
};
const printVars = () => `:root { ${Object.entries(PRINT_TOKENS).map(([k, v]) => `--p-${k}: ${v};`).join(' ')} }`;

const PRINT_CSS = `
  ${printVars()}
  * { box-sizing: border-box; }
  html { color-scheme: light; background: white; }
  html, body { margin: 0; }
  body { color: var(--p-text); font: 10pt/1.45 "Segoe UI", Inter, system-ui, sans-serif; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .brand { position: relative; overflow: hidden; display: flex; align-items: center; justify-content: space-between; gap: 16px;
    padding: 14px 16px 12px; border: 1px solid var(--p-border); border-radius: 8px; }
  .brand::before { content: ""; position: absolute; inset: 0 0 auto; height: 4px; background: var(--p-accent); }
  .brand img { height: 34px; }
  .brand span { color: var(--p-brand); font-weight: 700; text-align: right; line-height: 1.3; }
  .brand small { color: var(--p-muted); font-weight: 500; }
  h1 { margin: 16px 0 2px; font-size: 18pt; letter-spacing: -.01em; }
  .meta { color: var(--p-muted); font-size: 9pt; }
  h2 { margin: 20px 0 8px; padding-bottom: 5px; border-bottom: 2px solid var(--p-brand); font-size: 12pt; break-after: avoid; }
  h3 { margin: 14px 0 6px; color: var(--p-muted); font-size: 8.5pt; letter-spacing: .08em; text-transform: uppercase; break-after: avoid; }
  .tiles { display: grid; grid-template-columns: repeat(var(--n, 6), 1fr); gap: 8px; margin: 14px 0 4px; }
  .tile { padding: 8px 10px; border: 1px solid var(--p-border); border-radius: 6px; border-top: 3px solid var(--c, var(--p-brand)); break-inside: avoid; }
  .tile b { display: block; font-size: 12pt; line-height: 1.25; overflow-wrap: anywhere; }
  .tile span { color: var(--p-muted); font-size: 7.5pt; text-transform: uppercase; letter-spacing: .06em; }
  table { width: 100%; border-collapse: collapse; font-size: 8.5pt; }
  th { padding: 5px 6px; background: var(--p-panel); color: var(--p-muted); font-weight: 600; text-align: left; border-bottom: 1px solid var(--p-border-strong); }
  td { padding: 4px 6px; border-bottom: 1px solid var(--p-border); vertical-align: top; overflow-wrap: anywhere; }
  tr { break-inside: avoid; }
  .kv { table-layout: fixed; }
  .kv td.k { width: 17%; color: var(--p-muted); }
  .kv td:nth-child(3) { padding-left: 14px; }
  .num { width: 1%; white-space: nowrap; color: var(--p-muted); }
  .r { text-align: right; white-space: nowrap; }
  .mono { font-family: "Cascadia Mono", Consolas, monospace; font-size: 7.8pt; }
  .muted { color: var(--p-muted); }
  .chip { display: inline-block; margin: 0 3px 3px 0; padding: 1px 7px; border-radius: 99px; font-size: 7.5pt; font-weight: 650; white-space: nowrap; }
  .c-bad { color: var(--p-critical); background: var(--p-critical-soft); } .c-warn { color: var(--p-high); background: var(--p-high-soft); }
  .c-ok { color: var(--p-healthy); background: var(--p-healthy-soft); } .c-info { color: var(--p-low); background: var(--p-low-soft); }
  .c-unk { color: var(--p-muted); background: var(--p-panel); }
  tr.hl td { background: var(--p-critical-soft); }
  .note { margin: 6px 0 0; color: var(--p-muted); font-size: 8.5pt; }
  .callout { margin: 8px 0; padding: 6px 10px; border-left: 3px solid var(--p-high); background: var(--p-high-soft); color: var(--p-high); font-size: 8.5pt; }
  .notrun { color: var(--p-faint); font-style: italic; }
  .foot { margin-top: 18px; padding-top: 8px; border-top: 1px solid var(--p-border); color: var(--p-faint); font-size: 8pt; display: flex; justify-content: space-between; gap: 12px; }
`;

const rEsc = (s: unknown) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const p2 = (n: number) => String(n).padStart(2, '0');

// Times in WIB, like the other reports
function fmtWib(iso?: string | null) {
  if (!iso) return '-';
  const d = new Date(new Date(iso).getTime() + 7 * 3600 * 1000);
  return `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())} WIB`;
}

// Document reference: NET-<kind>-<yyyymmdd>-<target digits>, e.g. NET-AUD-20261031-021066
function docRef(kind: string, id: string) {
  const d = new Date();
  const tail = String(id || '').replace(/[^A-Za-z0-9]/g, '').slice(-6).toUpperCase() || `${p2(d.getHours())}${p2(d.getMinutes())}`;
  return `NET-${kind}-${d.getFullYear()}${p2(d.getMonth() + 1)}${p2(d.getDate())}-${tail}`;
}

// Page box: confidentiality label and reference bottom left, "Page x of y" bottom right
function printPageCss(ref: string, label = 'Confidential: internal use only') {
  const box = `font: 7.5pt "Segoe UI", sans-serif; color: ${PRINT_TOKENS.faint};`; // margin boxes do not inherit :root variables
  const clean = (s: string) => String(s).replace(/["\\]/g, '');
  return `@page { size: A4 portrait; margin: 12mm 14mm 14mm;
    @bottom-left { content: "${clean(label)}${ref ? ` · ${clean(ref)}` : ''}"; ${box} }
    @bottom-right { content: "Page " counter(page) " of " counter(pages); ${box} } }`;
}

function printHeader(kind: string, title: string, metaParts: string[], ref: string, origin: string) {
  const meta: string[] = [...metaParts, ref && `Ref: ${ref}`, `Generated: ${fmtWib(new Date().toISOString())}`].filter(Boolean);
  return `<div class="brand"><img src="${origin}/assets/logo.svg" alt="">
      <span>Alkern NET<br><small>${rEsc(kind)}</small></span></div>
    <h1>${rEsc(title)}</h1><div class="meta">${meta.map(rEsc).join(' · ')}</div>`;
}

// Two label/value pairs per row: compact like two columns, but a plain table so it can break across pages
type Row = [string, unknown, string?];
const pkv = (rows: Row[]) => {
  const r = rows.filter(([, v]) => v !== undefined && v !== null && v !== '');
  const cell = (p?: Row) => (p ? `<td class="k">${rEsc(p[0])}</td><td class="${p[2] || ''}">${rEsc(p[1])}</td>` : '<td class="k"></td><td></td>');
  const out = [];
  for (let i = 0; i < r.length; i += 2) out.push(`<tr>${cell(r[i])}${cell(r[i + 1])}</tr>`);
  return out.length ? `<table class="kv">${out.join('')}</table>` : '';
};
const tile = (label: string, value: unknown, color: string) => `<div class="tile" style="--c:${color}"><span>${rEsc(label)}</span><b>${rEsc(value)}</b></div>`;
const chip = (text: unknown, cls: string) => `<span class="chip ${cls}">${rEsc(text)}</span>`;
const notRun = (what: string) => `<p class="notrun">${rEsc(what)}</p>`;

const stateChip = (s: unknown) => {
  const v = String(s || '');
  if (['VALID', 'OK', 'CLEAN', 'OPEN', 'REACHED', 'MATCH', 'COMPLETE', 'SYMMETRIC'].includes(v)) return chip(v, 'c-ok');
  if (v.startsWith('INVALID') || ['LISTED', 'BLOCKED', 'NO MATCH', 'FILTERED', 'CLOSED', 'NOT REACHED', 'UNREACHABLE', 'ASYMMETRIC'].includes(v)) return chip(v, 'c-bad');
  if (v === 'POLICY') return chip(v, 'c-info');
  return chip(v || '-', 'c-unk');
};
const tileColor = (s: unknown) => {
  const v = String(s || '');
  if (['VALID', 'CLEAN', 'OPEN', 'REACHED', 'STABLE'].includes(v)) return 'var(--p-healthy)';
  if (v.startsWith('INVALID') || ['BLOCKED', 'CONFLICT', 'FILTERED', 'CLOSED', 'NOT REACHED'].includes(v) || /LISTED/.test(v)) return 'var(--p-critical)';
  return 'var(--p-neutral)';
};

// Hop table shared by MTR, TCP and Dual-View sections
function hopTable(hops: any[]) {
  if (!hops || !hops.length) return notRun('No hops returned');
  // Same rules as the screen: a silent hop is "no reply" (not loss), SNT 0 is "-", 0 ms is a value
  const ms = (h: any, v: unknown) => (h.ip === '???' || v === null || v === undefined ? '-' : `${rEsc(v)} ms`);
  return `<table><tr><th class="num">#</th><th>IP</th><th>Hostname</th><th>ASN / IXP</th><th class="r">Loss</th><th class="r">Avg</th><th class="r">Best</th><th class="r">Worst</th></tr>
    ${hops.map((h: any) => `<tr${h.ip === '???' ? ' class="muted"' : ''}><td class="num">${rEsc(h.hop)}</td><td class="mono">${h.ip === '???' ? 'no reply' : rEsc(h.ip)}</td>
      <td class="mono">${rEsc(h.hostname || '')}</td><td>${rEsc(h.ixp ? `IXP: ${h.ixp}` : (h.asn || ''))}</td><td class="r">${h.ip === '???' ? '-' : rEsc(h.loss ?? '-')}</td>
      <td class="r">${ms(h, h.avg)}</td><td class="r">${ms(h, h.best)}</td><td class="r">${ms(h, h.wrst)}</td></tr>`).join('')}
  </table>`;
}

// Everything known for the audited IP, as one report
export function buildAuditReport(b: any, origin = '') {
  const a = b.audit;
  const ref = docRef('AUD', a.resolvedIp);
  const ctx = b.routingContext;
  const lg = b.lookingGlass;
  const lastTcp = b.tcp.length ? b.tcp[b.tcp.length - 1].data : null;
  const bl = dnsblVerdict(a.blacklist);
  const rt = routingVerdict(ctx);
  const toneColor = { good: 'var(--p-healthy)', bad: 'var(--p-critical)', warn: 'var(--p-high)', neutral: 'var(--p-neutral)' };

  let html = printHeader('Network Audit Report', a.target, [a.target !== a.resolvedIp ? `Resolved IP: ${a.resolvedIp}` : '', `Audited: ${fmtWib(a.auditedAt)}`], ref, origin);

  html += `<div class="tiles" style="--n:6">
    ${tile('RPKI', a.rpki.status, tileColor(a.rpki.status))}
    ${tile('DNSBL', bl.text, toneColor[bl.tone])}
    ${tile('TrustPositif', a.trustPositif.badge, tileColor(a.trustPositif.badge))}
    ${tile('Origin ASN', a.bgp.asn, 'var(--p-brand)')}
    ${tile('Routing', rt.text, toneColor[rt.tone])}
    ${tile(lastTcp ? `Port ${lastTcp.port}` : 'TCP port', lastTcp ? lastTcp.status : 'not run', tileColor(lastTcp ? lastTcp.status : ''))}
  </div>`;

  html += '<h2>Summary</h2>' + pkv([
    ['Target', a.target], ['Resolved IP', a.resolvedIp, 'mono'],
    ['rDNS', a.rDns, 'mono'], ['Origin ASN', `${a.bgp.asn} ${a.bgp.name || ''}`],
    ['Prefix', a.bgp.prefix || 'Not announced in BGP', 'mono'], ['Audited', fmtWib(a.auditedAt)]
  ]);

  // RPKI
  html += '<h2>RPKI origin validation</h2>' + pkv([
    ['RIPE NCC', `${a.rpki.ripe.status}: ${a.rpki.ripe.message}`], ['Cloudflare', `${a.rpki.cloudflare.status}: ${a.rpki.cloudflare.message}`]
  ]);
  if (a.rpki.disagree) html += `<div class="callout">RIPE and Cloudflare disagree. This is often a ROA change still propagating; verify in both validators.</div>`;
  html += '<h3>Covering ROAs (Cloudflare VRP export)</h3>' + (a.rpki.relatedPrefixes.length
    ? `<table><tr><th>ROA prefix</th><th>Max length</th><th>Authorised ASN</th><th>Trust anchor</th><th>Match</th></tr>
      ${a.rpki.relatedPrefixes.map((p: any) => `<tr><td class="mono">${rEsc(p.prefix)}</td><td>/${rEsc(p.maxLength)}</td><td>${rEsc(p.asn)}</td><td>${rEsc(String(p.ta).toUpperCase())}</td><td>${p.status !== 'MATCH' && a.rpki.status === 'VALID' ? chip(p.status, 'c-unk') : stateChip(p.status)}</td></tr>`).join('')}</table>`
    : notRun(a.rpki.cloudflare.status === 'NOT_FOUND' ? 'No ROA covers this prefix' : a.rpki.cloudflare.message));

  // Routing context
  html += '<h2>Routing context</h2>';
  if (ctx) {
    html += `<p class="note">${rEsc(routingText(ctx))}</p>`;
    html += '<h3>Upstream neighbours of the origin ASN</h3>' + (ctx.upstreams.length
      ? `<table><tr><th>ASN</th><th>Name</th><th class="r">Power</th></tr>${ctx.upstreams.map((u: any) => `<tr><td>${rEsc(u.asn)}</td><td>${rEsc(u.name)}</td><td class="r">${rEsc(u.power)}</td></tr>`).join('')}</table>`
      : notRun(ctx.upstreamsError ? `Neighbours unavailable: ${ctx.upstreamsError}` : 'No upstream data'));
    html += '<h3>Origin history of the prefix</h3>' + (ctx.originHistory.length
      ? `<table><tr><th>Origin</th><th>Name</th><th>First seen</th><th>Last seen</th><th>State</th></tr>${[...ctx.originHistory].reverse().map((o: any) => `<tr${o.recent && o.origin !== ctx.origin ? ' class="hl"' : ''}><td>${rEsc(o.origin)}</td><td>${rEsc(o.name || '')}</td><td>${rEsc(String(o.firstSeen).slice(0, 10))}</td><td>${rEsc(String(o.lastSeen).slice(0, 10))}</td><td>${o.active ? chip('ACTIVE', 'c-ok') : o.recent ? chip('RECENT', 'c-bad') : chip('HISTORIC', 'c-unk')}</td></tr>`).join('')}</table>`
      : notRun(ctx.historyError ? `Origin history unavailable: ${ctx.historyError}` : 'No origin history'));
  } else {
    html += notRun(a.bgp.prefix ? 'Routing context could not be loaded' : 'Not announced in BGP: no routing context');
  }

  // Looking glass
  html += '<h2>Looking glass (RIPE RIS)</h2>';
  if (lg) {
    // One route per collector: a worldwide sample instead of 40 rows from the first collector
    const seenRrc = new Set();
    const shown = lg.routes.filter((r: any) => !seenRrc.has(r.rrc) && seenRrc.add(r.rrc));
    html += `<p class="note">${rEsc(`${lg.collectors} collectors · ${lg.routes.length} routes · ${lg.uniquePaths} unique AS paths · origin ${lg.origins.join(', ')}`)}${lg.origins.length > 1 ? ` ${chip('MULTIPLE ORIGINS', 'c-bad')}` : ''}</p>`;
    if (lg.upstreamsSeen.length) html += `<p class="note">Upstreams seen: ${lg.upstreamsSeen.slice(0, 10).map((u: any) => chip(`${u.asn} · ${u.paths} paths`, 'c-info')).join('')}</p>`;
    html += `<table><tr><th>Collector</th><th>Peer</th><th>AS path</th><th>Updated</th></tr>
      ${shown.map((r: any) => `<tr><td>${rEsc(r.rrc)} <span class="muted">${rEsc(r.location || '')}</span></td><td>${rEsc(r.peerAsn || '')}</td><td class="mono">${rEsc(r.asPath.join(' '))}</td><td>${rEsc(String(r.lastUpdated || '').slice(0, 10))}</td></tr>`).join('')}</table>`;
    if (lg.routes.length > shown.length) html += `<p class="note">One route per collector shown; all ${lg.routes.length} routes are in the JSON export.</p>`;
  } else {
    html += notRun(a.bgp.prefix ? 'Looking glass could not be loaded' : 'Not announced in BGP: no routes to show');
  }

  // DNSBL: every list
  html += `<h2>DNSBL reputation</h2><p class="note">${rEsc(a.blacklist.summary)}</p>
    <table><tr><th>Status</th><th>List</th><th>Zone</th><th>Reason</th></tr>
    ${[...a.blacklist.providers].sort((x, y) => (({ LISTED: 0, POLICY: 1, ERROR: 2, OK: 3 } as Record<string, number>)[x.status] - ({ LISTED: 0, POLICY: 1, ERROR: 2, OK: 3 } as Record<string, number>)[y.status]))
      .map((p: any) => `<tr${p.status === 'LISTED' ? ' class="hl"' : ''}><td>${stateChip(p.status)}</td><td>${rEsc(p.name)}</td><td class="mono">${rEsc(p.zone || '')}</td><td>${rEsc(p.reason)}</td></tr>`).join('')}</table>`;

  // TrustPositif
  html += '<h2>TrustPositif (Komdigi)</h2>' + pkv([
    ['Entity', a.trustPositif.entity], ['Type', a.trustPositif.targetType],
    ['Status', a.trustPositif.statusText], ['Matched', a.trustPositif.matched || ''],
    ['Detail', a.trustPositif.diagnosis]
  ]);

  // Traceroutes (every MTR run for this IP)
  html += '<h2>Traceroute / MTR</h2>';
  html += b.mtr.length
    ? b.mtr.map((r: any) => `<h3>${rEsc(r.data.probeLabel)} · ${rEsc(fmtWib(r.at))}</h3>${hopTable(r.data.hops)}`).join('')
    : notRun('No MTR was run for this IP. Run one on the MTR Probe page before exporting.');

  // TCP checks
  html += '<h2>TCP port checks</h2>';
  html += b.tcp.length
    ? b.tcp.map((r: any) => `<h3>${rEsc(r.data.probeLabel)} · port ${rEsc(r.data.port)} · ${rEsc(fmtWib(r.at))}</h3>
        <p class="note">${stateChip(r.data.status)} ${r.data.connectMs !== null ? `${rEsc(r.data.connectMs)} ms` : 'no timing (no answer)'}${r.data.detail ? ` · ${rEsc(r.data.detail)}` : ''} · route: ${rEsc(r.data.routeKind)}</p>
        ${hopTable(r.data.hops)}`).join('')
    : notRun('No TCP check was run for this IP.');

  // Dual-view
  html += '<h2>Dual-view trace (outbound vs return path)</h2>';
  const d = b.dualTrace;
  if (d && d.outbound) {
    const c = d.comparison;
    const verdict = !c ? `Return path: ${d.inbound.status}${d.inbound.reason ? ` (${d.inbound.reason})` : ''}`
      : c.proxy ? 'Return path measured from a proxy probe outside the target network: symmetry not assessed'
        : `${c.symmetric ? 'Symmetric' : 'Asymmetric'} route: outbound ${c.outbound.hops} hops (${c.outbound.rttMs ?? '-'} ms), return ${c.inbound.hops} hops (${c.inbound.rttMs ?? '-'} ms)`;
    html += `<p class="note">${rEsc(verdict)}</p>`;
    if (d.inbound.proxy) html += `<div class="callout">PROXY: the return path comes from ${rEsc(d.inbound.probeAsn || 'another network')}, not from ${rEsc(d.targetAsn)}.</div>`;
    html += `<h3>Outbound · ${rEsc(d.outbound.source || '')}</h3>${hopTable(d.outbound.hops)}`;
    html += `<h3>Return · ${rEsc(d.inbound.source || d.inbound.status)}</h3>${d.inbound.hops ? hopTable(d.inbound.hops) : notRun(d.inbound.reason || 'No return path')}`;
  } else {
    html += notRun('No dual-view trace was run for this IP.');
  }

  html += `<div class="foot"><span>Sources: RIPE Stat / RIS, RIPE NCC RPKI, Cloudflare VRP export, DNSBL zones, Komdigi TrustPositif list, Globalping · Alkern NET</span><span>End of report</span></div>`;
  return { html, ref };
}

export const reportDocument = (title: string, body: string, ref: string) => `<!doctype html><html><head><meta charset="utf-8"><title>${rEsc(title)}</title>
    <style>${PRINT_CSS} ${printPageCss(ref)}</style></head><body>${body}</body></html>`;

// Print through a hidden iframe so the app page itself is untouched
export function printReportHtml(title: string, body: string, ref: string) {
  const f = document.createElement('iframe');
  f.style.cssText = 'position:fixed;right:0;bottom:0;width:0;height:0;border:0;visibility:hidden';
  f.srcdoc = reportDocument(title, body, ref);
  f.onload = async () => {
    const imgs = [...f.contentDocument!.images];
    await Promise.all(imgs.map((i: any) => (i.complete ? null : new Promise(r => { i.onload = i.onerror = r; }))));
    // The browser suggests the PDF file name from the title
    const old = document.title;
    document.title = title;
    f.contentWindow!.focus();
    f.contentWindow!.print();
    document.title = old;
    setTimeout(() => f.remove(), 1000);
  };
  document.body.appendChild(f);
}

