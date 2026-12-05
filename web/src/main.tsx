// NET OPS front end: hash routes (#/overview, #/rpki, ...).
import * as React from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppShell, NAV } from '@/components/AppShell';
import { PageHead } from '@/components/ui';
import { Toaster } from '@/lib/toast';
import { store, loadStatus, loadSettings, refreshNotifications, startDemo } from '@/lib/netops';
import { Skeleton } from '@/components/ui';
import { TargetBar } from '@/components/result';

// Each page group is its own file, loaded when it is first opened
const page = <M extends object>(load: () => Promise<M>, name: keyof M) => React.lazy(() => load().then(m => ({ default: m[name] as React.ComponentType })));
const routing = () => import('@/pages/Routing');
const probes = () => import('@/pages/Probes');
const intel = () => import('@/pages/ThreatIntel');
const system = () => import('@/pages/System');
const lookups = () => import('@/pages/Lookups');
const requests = () => import('@/pages/Requests');
const Overview = page(() => import('@/pages/Overview'), 'Overview');
const Rpki = page(() => import('@/pages/Rpki'), 'Rpki');
const BgpMonitor = page(() => import('@/pages/Monitor'), 'BgpMonitor');
const [LookingGlass, Cloudflare] = [page(routing, 'LookingGlass'), page(routing, 'Cloudflare')];
const [DualTrace, Mtr, Tcp] = [page(probes, 'DualTrace'), page(probes, 'Mtr'), page(probes, 'Tcp')];
const [Dnsbl, TrustPositif] = [page(intel, 'Dnsbl'), page(intel, 'TrustPositif')];
const [HistoryPage, Operators, SettingsPage, WatchlistPage] = [page(system, 'HistoryPage'), page(system, 'Operators'), page(system, 'SettingsPage'), page(system, 'WatchlistPage')];
const [NocRequests, PortPolicy] = [page(requests, 'NocRequests'), page(requests, 'PortPolicy')];
const [AsnProfile, DomainHealth, BulkLookup] = [page(lookups, 'AsnProfile'), page(lookups, 'DomainHealth'), page(lookups, 'BulkLookup')];

/** A page part that cannot be loaded (app updated while open, session ended) offers a reload instead of a blank page. */
class Guard extends React.Component<{ children: React.ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    return this.state.failed
      ? <div role="alert" className="rounded-lg border border-border/70 bg-panel p-4 text-[13px] text-fg-2">This page could not be loaded. <button type="button" className="text-primary-text underline" onClick={() => location.reload()}>Reload</button></div>
      : this.props.children;
  }
}

const qc = new QueryClient({ defaultOptions: { queries: { retry: 1, staleTime: 30_000, refetchOnWindowFocus: false } } });

const PAGES: Record<string, [string, string, React.ComponentType]> = {
  overview: ['Overview', '', Overview],
  history: ['Audit History', 'Saved audits and changes', HistoryPage],
  rpki: ['BGP & RPKI', 'Origin, ROA validation, neighbours and history', Rpki],
  lookingglass: ['Looking Glass', 'RIPE RIS routes for the target prefix', LookingGlass],
  cloudflare: ['Cloudflare View', 'Edge PoP and Cloudflare Radar', Cloudflare],
  bgpmonitor: ['BGP Monitor', 'Origins announcing the watched address space', BgpMonitor],
  watchlist: ['Watchlist', 'Targets audited on a schedule', WatchlistPage],
  dualtrace: ['Dual-View Trace', 'Outbound and return path', DualTrace],
  mtr: ['MTR Probe', 'This host or a Globalping probe', Mtr],
  tcp: ['TCP Port Check', 'This host or a Globalping probe', Tcp],
  dnsbl: ['DNSBL Reputation', '', Dnsbl],
  trustpositif: ['TrustPositif', 'Official Komdigi list', TrustPositif],
  asn: ['ASN Profile', '', AsnProfile],
  domain: ['Domain Health', 'Mail and DNS records', DomainHealth],
  bulk: ['Bulk Lookup', '', BulkLookup],
  request: ['NOC Request', 'Port blocked?, open a port, whitelist an IP: live checks and a reply draft', NocRequests],
  portpolicy: ['Port Policy', 'Ports the network blocks or opens on request, as entered by the network team', PortPolicy],
  operators: ['Operators', '', Operators],
  settings: ['Settings', '', SettingsPage],
};
// Pages whose content follows the audited target
const TARGET_PAGES = new Set(['overview', 'rpki', 'lookingglass', 'dualtrace', 'mtr', 'tcp', 'dnsbl', 'trustpositif']);
const ROUTES = new Set(NAV.flatMap(([, items]) => items.map(([k]) => k)));

function useRoute() {
  const read = () => { const r = location.hash.replace(/^#\/?/, '').split(/[/?]/)[0]; return ROUTES.has(r) ? r : 'overview'; };
  const [route, setRoute] = React.useState(read);
  React.useEffect(() => { const on = () => setRoute(read()); addEventListener('hashchange', on); return () => removeEventListener('hashchange', on); }, []);
  // A shared link (#/rpki?target=1.1.1.1) fills the target; the user starts the audit (see CONTRIBUTING.md)
  React.useEffect(() => {
    const fill = () => { const t = new URLSearchParams(location.hash.split('?')[1] || '').get('target'); if (t) store.set({ input: t.slice(0, 253) }); };
    fill();
    addEventListener('hashchange', fill);
    return () => removeEventListener('hashchange', fill);
  }, []);
  return route;
}

function App() {
  const route = useRoute();
  React.useEffect(() => {
    loadStatus().then(startDemo);
    loadSettings();
    // Background findings (BGP Monitor, watchlist): badges, bell and a toast per new finding, polled every minute
    refreshNotifications();
    const t = setInterval(refreshNotifications, 60_000);
    return () => clearInterval(t);
  }, []);
  const [title, sub, Page] = PAGES[route];
  React.useEffect(() => { document.title = `${title} · Alkern NET`; }, [title]);
  return (
    <AppShell route={route}>
      <div className="mx-auto max-w-[1600px] space-y-4">
        <PageHead title={title} sub={sub} />
        {TARGET_PAGES.has(route) && <TargetBar route={route} />}
        <Guard key={route}><React.Suspense fallback={<Skeleton className="h-40" />}><Page /></React.Suspense></Guard>
      </div>
    </AppShell>
  );
}

createRoot(document.getElementById('root')!).render(<QueryClientProvider client={qc}><App /><Toaster /></QueryClientProvider>);
