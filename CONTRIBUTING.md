# Contributing to Alkern NET

Issues and pull requests are welcome. Please keep to these ground rules:

Network intelligence for NOC and SOC teams (BGP origin, RPKI, BGP monitor, DNSBL, TrustPositif, MTR, dual-view trace), port 3500. Full map: **`README.md`**.

## Rules
1. **Live data only.** Every result comes from a live source; never add modeled or placeholder results. A failed lookup shows `ERROR` / `UNAVAILABLE` / `NOT SYNCED`, never a false clean or green.
2. **Probes run only when the user starts them** (Run Trace, audit, port probe) and only against the target the user gave. No sweeps, no port or host scans beyond the listed ports, nothing scheduled that the user did not set.
3. **Localhost without login, any other address with login only** (`auth.js`). The app refuses to start on another address without login (`auth.startProblem`): never weaken that. A new route gets a permission in `access.js` (an unlisted one needs MANAGE).
4. Keep the CSRF (JSON content type + Origin check) and HTML-escaping protections on every new route and field.
5. **Never commit `.env`** (API tokens). `cache/` (operators, history, TrustPositif index, VRP export) stays out of git.
6. Paid / limited sources: RIPE Atlas spends credits and runs only when its key is set; the Cloudflare Radar token is read-only. Calls that spend quota run only when a user starts them.
7. **UI:** React in `web/` (see README › Front end), colors only from the `:root` tokens in `web/src/index.css` (test/style.test.js); English UI text. Build with `npm run build` in `web/` (esbuild-wasm, Tailwind v3 JS CLI; no Vite, esbuild.exe or Tailwind v4), install only with `npm install --ignore-scripts`, commit `public/next/`.
8. `npm test` must pass before a commit; update `README.md` when adding a feature, source or setting.
