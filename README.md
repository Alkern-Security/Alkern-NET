# Alkern NET

**Network intelligence and diagnostics for NOC and SOC teams.**

Real-time BGP origin and RPKI validation, routing context and RIS looking glass, prefix origin monitoring, DNSBL reputation, TrustPositif (official Komdigi list), live MTR from Indonesian networks, dual-view outbound/return trace, TCP port traceroute, and audit history. Every result comes from a live source; nothing is modeled. To look around first, run it with sample data and no network access (see [Try it offline](#try-it-offline)).

![Overview after an audit: BGP origin, both RPKI validators, DNSBL, TrustPositif, routing, path and ports](docs/screenshots/overview.png)

| BGP & RPKI | BGP Monitor |
|---|---|
| [![RIPE NCC and Cloudflare validation with the covering ROAs and routing context](docs/screenshots/rpki.png)](docs/screenshots/rpki.png) | [![RPKI check against a baseline and the prefix origin monitor](docs/screenshots/bgp-monitor.png)](docs/screenshots/bgp-monitor.png) |
| **Dual-View Trace** | **DNSBL Reputation** |
| [![Outbound and return path side by side, with the peering point](docs/screenshots/dual-trace.png)](docs/screenshots/dual-trace.png) | [![28 DNSBL zones, listings and policy entries kept apart](docs/screenshots/dnsbl.png)](docs/screenshots/dnsbl.png) |

<sub>Screenshots use the built-in demo data (Acme Networks, AS64500, a fictional network with documentation ASNs and example.net host names); see [Try it offline](#try-it-offline).</sub>

Sibling projects: [Alkern-EDR](https://github.com/alkern-projects/Alkern-EDR) (SentinelOne), [Alkern-NDR](https://github.com/alkern-projects/Alkern-NDR) (ExtraHop RevealX), [Alkern-DDOS](https://github.com/alkern-projects/Alkern-DDOS) (NetScout Sightline).

---

## Technical Architecture & Diagnostic Capabilities

### 1. BGP Origin & RPKI ROA Integrity
- **RIPE NCC**: live query via RIPE Stat (`stat.ripe.net/data/rpki-validation`). `INVALID_ASN` / `INVALID_LENGTH` count as INVALID; lookup failures show `ERROR`, never a false green.
- **Cloudflare (independent)**: RFC 6811 validation against Cloudflare's public rpki-client VRP export (`rpki.cloudflare.com/rpki.json`, ~107 MB, no key), cached in `cache/rpki/` and refreshed every 4 hours (gzip download, ETag/304). A cut download or an export less than half the size of the last one is refused and the old data stays. The VRPs sit in an index (`vrp-store.js`, typed arrays): one validation takes about 0.01 ms. The covering ROAs table lists every VRP covering the prefix and whether it authorises the origin. If RIPE and Cloudflare disagree, the page says so.
- **Routing context**: upstream neighbours of the origin ASN and the origin history of the prefix. Old origins of reassigned blocks show as historic; only another origin seen in the last 30 days is flagged as a conflict.
- **Looking Glass**: routes for the target prefix from every RIPE RIS collector (AS path, communities, peer), with the upstreams they reveal.
- **BGP Monitor**: every prefix announced by `MONITOR_ASNS` (IPv4 merged into aligned blocks, IPv6 per top-level prefix) is checked for exact, more-specific and covering announcements by other origins. Known downstreams are labelled as such; anything else is marked VERIFY. Four tabs: **Action** (RPKI invalid and unknown origins, red, notified), **Leaks** (own routes longer than /24 or /48 that fewer than 10 RIS peers see: listed, no notification; the advice is an outbound filter, never a longer ROA max length; seen by 10 peers or more it becomes RPKI INVALID), **ROA quality** (`roa-audit.js`: ROA with a likely mistyped ASN, route without ROA, other ASNs authorised over our space, ROAs looser than what is announced, AS0 over announced space, unused ROAs) and **Downstream**.
- **Check RPKI** (`rpki-check.js`): **Save baseline** keeps the RPKI state of every watched route (only from a check where every source answered). **Check RPKI** fetches the newest VRPs, runs the monitor again and lists each item as fixed, stopped, open, worse, new, or unknown when a source failed. Use it after the network team changes a ROA or a filter. Baseline file: `cache/rpki-baseline.json`. Save it again after adding ASNs to `MONITOR_ASNS`: routes of an ASN the baseline did not watch are not compared.

### 1b. Cloudflare View
- **Edge PoP**: DNS CHAOS `id.server` to 1.1.1.1 / 1.0.0.1 from this host; Cloudflare answers with the PoP that served it (e.g. `cgk07` Jakarta), with RTT. No key.
- **Cloudflare Radar** (needs `CLOUDFLARE_API_TOKEN`, a free token with the **Read Radar** template only): for the audited ASN or any watched ASN, internet quality (7-day latency/bandwidth percentiles, speed-test results with test counts and date range, compared with the country), routes seen by Cloudflare with every RPKI-invalid route the ASN originates, and the latest BGP hijack / leak detections with confidence scores. Radar figures are Cloudflare statistics, not measurements by this app; Cloudflare offers no probe to measure from inside its network.
- The scheduled monitor notifies on new findings, withdrawn prefixes and visibility loss. RIPE Stat routing data is a snapshot refreshed every 8 hours (its time is shown), so this is not real-time detection. What could not be checked keeps its last state (`monitor-state.js`).
- The BGP Monitor also flags exact-prefix conflicts where the watched ASN's own announcement is RPKI-invalid.

### 2. Multi-Hop Probe & TCP Port Diagnostics
- **Local tracert**: live route from this host (`tracert.exe`), hops enriched with ASN and PTR.
- **Remote vantages**: a live MTR on a Globalping probe in that network in Indonesia: AWS, Google Cloud, Akamai, Alibaba and Huawei Cloud (Jakarta), Telkom, Telkomsel, Indosat, XL, Biznet, Linknet. If a network has no probe online, the result says so.
- **TCP SYN Port Probe**: Directly tests target TCP ports (80, 443, 22, 53, 8080) via Node.js sockets, measuring real connect RTT and determining genuine `[open]` vs `[closed/filtered]` status.

### 2b. Dual-View Trace (Outbound vs Return Path)
- **Outbound (LOCAL → target)**: live `tracert` from the local gateway, each hop enriched with operator label, PTR and origin ASN (RIPE Stat).
- **Inbound (target → LOCAL)**: an MTR from a probe inside the target ASN back to the local network's public IP, polled until the probe reports. Source is **Globalping** by default (free, no key). Probe choice: target ASN in Indonesia, then target ASN anywhere, then a **proxy** probe in any Indonesian network (a network without a Globalping probe always uses a proxy). A proxy is labeled as such and gets no symmetry verdict, since it measures another network's route back to LOCAL. When `RIPE_ATLAS_API_KEY` is set, a one-off RIPE Atlas traceroute is used instead (spends Atlas credits).
- **Asymmetry detection**: compares hop count and AS path, and draws the transit strip LAN core → LOCAL edge → peering/IXP → destination. A probe outside Indonesia (common for anycast networks) is flagged as indicative only.
- Only when no probe is available at all does the inbound side show `UNAVAILABLE`; it never shows modeled data. Runs start only on **Run Trace**. `LOCAL_PUBLIC_IP` is optional (auto-detected via RIPE Stat).

### 3. DNSBL Threat Intelligence & Regulatory Compliance
- **DNSBL Engines**: 28 public IPv4 lists, including Spamhaus ZEN, Barracuda, SpamCop, 0spam, PSBL, Mailspike, UCEPROTECT L1–L3, DroneBL, SpamRATS, Blocklist.de and SEM. Each list reports `OK`, `LISTED`, `POLICY` or `ERROR`; six lists at a time (a burst of all 28 made the resolver drop queries) with one 10 s deadline for the whole check; failed lookups are retried once if time is left. Timeouts, refusals and lists that answer every query (canary `127.0.0.1`) show as `ERROR`, never as clean.
- **Spamhaus PBL** (end-user ranges) is reported as `POLICY`, not as a listing: it is ISP policy, not abuse.
- **Resolver**: Spamhaus and several others refuse public resolvers (1.1.1.1, 8.8.8.8). Set `DNSBL_RESOLVER` to an internal recursive DNS.
- **TrustPositif (Komdigi)**: checked against the official ISP domain list (`trustpositif.komdigi.go.id/assets/db/domains_isp`, ~224 MB, ~10M entries), synced into `cache/trustpositif/` and split into hash buckets for fast lookups. Domains match on the name and its parents; IPs on the literal and PTR name. The first sync is manual (**Sync list** on the TrustPositif page), then it refreshes daily when the list changes. Before the first sync the result is `NOT SYNCED`, never clean.

### 3b. Audit History & Export
- Every audit is saved to `cache/history.jsonl` (newest 1000). The Audit History page shows what changed since the previous audit of the same IP, with filter, re-audit and CSV export.
- **Export report (PDF)** on Overview builds one document with everything measured for the audited IP: summary tiles, RPKI (both validators and covering ROAs), routing context, a looking glass sample (one route per RIS collector), all DNSBL lists, TrustPositif, every MTR and TCP run made for that IP, and the dual-view trace. Sections not run say so. It uses a print theme (logo, wordmark blue, document reference, page numbers); save it as PDF from the print dialog.
- **Export JSON** downloads the same data untruncated.

### 3c. Lookups (`lookups.js`)
- Each starts on a click, except the abuse contact, which follows an audit of a public IP. Every source reports `ok` / `empty` / `error` with its name and time; private addresses and internal domain names are refused before any request.
- **Registration and abuse contact**: RDAP (rdap.org) and RIPE Stat abuse-contact-finder.
- **ASN Profile**: registration, announced prefixes with RPKI status, neighbours (RIPE Stat), network and exchanges (PeeringDB).
- **Domain Health**: SPF, DMARC, DKIM (common selectors only), MX, DNSSEC (Cloudflare DNS over HTTPS), CAA, NS; DNS answers from this host and four public resolvers; OONI measurements from Indonesia, 30 days.
- **Bulk Lookup**: up to 200 public IPs from pasted text, Team Cymru DNS.
- **Looking Glass**: RPKI per route and community names (IANA well-known; your own from `cache/communities.json`, e.g. `{ "64947:1*": "name" }`).

### 3c2. NOC Request (`requests.js`, Investigate › NOC Request)
For the questions NOC teams send to SOC. Each check starts on a click; the reply draft (Indonesian, for the NOC chat) is built from the result.
- **Port reachability** (`POST /api/request/ports`, PROBE): up to 10 public IPs or host names (two addresses per name) x 10 ports, at most 40 TCP connects, six checks per user per minute. OPEN / CLOSED (reset: nothing listens) / FILTERED (no answer: dropped at the destination or on the path), with PTR and origin AS. It is the view from this server, not from the customer network; use TCP Port Check with a Globalping probe for an outside view. Private addresses, and names that resolve only to them, are refused.
- **IP reputation** (`GET /api/request/reputation`, AUDIT): PTR (named / generic / none, forward check), holder, the 28 DNSBLs, and delist guidance. Trend Micro ERS (DUL) is not queried (needs a licence): the page explains that DUL is a policy list the address holder clears, not SOC.
- **Port Policy** (System › Port Policy, `GET` READ / `POST` MANAGE `/api/port-policy`, `cache/port-policy.json`): ports the network blocks or opens on request, entered by the network team. Empty until they do; the port check then says "confirm with the network team".

### 3d. Notifications and metrics
- **Email** (`mailer.js`): new notifications of one minute in one email; off until `SMTP_HOST`, `MAIL_FROM` and `MAIL_TO` are set. TLS certificates are verified; a password is never sent without TLS.
- **Metrics**: `GET /metrics` in the Prometheus format, localhost only.

### 3f. Configuration check (`config-check.js`)
- Wrong or half filled settings are named at start and on the Settings page (never their value). A mistyped DNS server is left out instead of stopping the app.

### 3e. Request protection (`guard.js`)
- Only this app's own pages may call the API: `Sec-Fetch-Site` and an exact `Origin` match, on GET too. JSON routes check the media type itself. Malformed paths and bodies get a 4xx; no request can end the process. Pages carry a Content-Security-Policy.
- BGP Monitor badge: red = new findings, amber = the check was incomplete or old, neutral = known findings. Notifications of one kind are grouped and marked resolved when the finding is gone (`notifications.js`).

### 4. Operator Directory & Security Protections
- **Access Tiers**:
  - `Administrator`: Full administrator privilege (provision and remove operators).
  - `NOC Engineer`: Network telemetry, traceroute, and looking glass execution.
  - `Threat Hunter`: Threat intelligence and DNSBL reputation auditing.
  - `Viewer`: Read-only telemetry monitoring.
- Operators are stored in `cache/operators.json` and survive restarts.
- **Login** (`auth.js`, `access.js`): optional OpenID Connect sign-in (tested with Authelia), on when `AUTH_ISSUER`, `AUTH_CLIENT_ID`, `AUTH_CLIENT_SECRET` and `PUBLIC_URL` are set. Roles by directory user name, enforced on every route; who did what in `cache/access.jsonl`. Without login the app only starts on 127.0.0.1.
- **Defenses**:
  - CSRF protection: Strict `application/json` Content-Type verification and Origin validation on mutative endpoints.
  - XSS mitigation: Output HTML encoding (`escapeHtml()`) across all dynamic fields and sanitized input storage.

---

## Interface

Collapsible sidebar with one feature per menu, grouped Investigate / Routing / Monitor / Probes / Reputation / System, hash routes (`#/rpki`, `#/dualtrace`, ...), and the audit target in the top bar so every page follows the current target. There is no default target (demo mode opens with its sample target). Dark palette, times in WIB (Asia/Jakarta).

## Front end

React 19 + TypeScript + Tailwind v3 in `web/` (colors only from the `:root` tokens, checked by `test/style.test.js`). Built with esbuild-wasm into
`public/next/`, which is committed, so `start.bat` needs no build. After a change in `web/src`: `cd web`, `npm run typecheck`,
`npm run build`, then commit with `git add -A public/next`. Install only with `npm install --ignore-scripts` inside `web/` (no
native binaries: no Vite, esbuild.exe or Tailwind v4). Client logic (audit stream, probes, exports) is in `web/src/lib/netops.ts`;
the printable report in `web/src/lib/report.ts` (print colors are CSS named colors; `test/report.test.js` loads it with Node's
type stripping, Node 22.18+). Pages load lazily (one chunk per page, `c-XXXXXXXX.js`). `static-files.js` serves them brotli or gzip compressed with an ETag (304); hashed chunks are cached as immutable.

---

## Quick Start

Copy `.env.example` to `.env`, then run (or double-click `start.bat` on Windows):

```bash
npm start
```

Default URL: **http://localhost:3500**  
Unit Tests: `npm test`

Local data lives in `cache/` (gitignored): operators, audit history, the TrustPositif index and the Cloudflare VRP export. Configuration is in `.env` (see `.env.example`): `DNSBL_RESOLVER`, `MONITOR_ASNS`, `GLOBALPING_TOKEN`, `RIPE_ATLAS_API_KEY`, `LOCAL_PUBLIC_IP`, `CLOUDFLARE_API_TOKEN`, `SMTP_*`, `MAIL_FROM`, `MAIL_TO`, `TLS_ECDH_CURVE` (key exchange of outgoing TLS; `X25519:P-256:P-384` where a network path drops the larger post-quantum handshake and requests to RIPE hang).

### Try it offline

```bash
DEMO=1 npm start
```

On Windows (cmd): `set DEMO=1 && npm start`. Demo mode answers every check from built-in sample data in `demo.js` instead of RIPE Stat, Cloudflare, Globalping, PeeringDB, RDAP, DNS, tracert or TCP connects, and the normal code turns those answers into results, so each page works the way it does with live data. Nothing leaves the machine. The sample network is Acme Networks (AS64500) with its neighbours, a leaked more-specific, an unknown origin to verify, a few ROA issues and a saved RPKI baseline to compare with. The page opens with an audit of 1.32.210.66 and a dual-view trace, and a **Demo data** label sits in the top bar.

Demo mode ignores `.env` except `PORT` and `HOST`, never turns on the login, runs on 127.0.0.1 only and sends no email. Its files live in `cache/demo/` and are written fresh at every start, so the real `cache/` is never touched.

## License

MIT, see `LICENSE`. Data comes from public services (RIPE NCC, Cloudflare, Globalping, PeeringDB, Team Cymru, DNSBL operators, Komdigi TrustPositif); follow their terms of use.

## Support
This tool is free and open source. If it saves you some time, you can support the work here:

[![Support me on Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20Alkern-F2A33A?logo=ko-fi&logoColor=white)](https://ko-fi.com/alkern)

Contact: [LinkedIn](https://www.linkedin.com/in/kevinalkern) · [Ko-fi](https://ko-fi.com/alkern)
