// App shell: collapsible sidebar (wordmark, grouped nav, badges), top bar with breadcrumb,
// the audit target form and the notifications bell, scrolling main.
import * as React from 'react';
import {
  Home, History, ShieldCheck, Globe, Crosshair, Zap, GitFork, Network, Terminal, ListChecks, Landmark, Users, Settings,
  PanelLeftClose, PanelLeftOpen, ChevronRight, Bell, Info, Target, Eye, List, Building2, Mail, LogOut, Inbox, ShieldBan, FlaskConical,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { fmtWib, fmtWibTime } from '@/lib/format';
import { toast } from '@/lib/toast';
import { store, auditFromInput, markNotificationsRead, signOut } from '@/lib/netops';
import { Button } from '@/components/ui';

type Icon = React.ComponentType<{ className?: string }>;
// One feature per menu entry, same hash routes as before (#/rpki, #/dualtrace, ...)
export const NAV: [string, [string, string, Icon][]][] = [
  ['Investigate', [['overview', 'Overview', Home], ['history', 'Audit History', History], ['request', 'NOC Request', Inbox], ['bulk', 'Bulk Lookup', List]]],
  ['Routing', [['rpki', 'BGP & RPKI', ShieldCheck], ['lookingglass', 'Looking Glass', Globe], ['asn', 'ASN Profile', Building2], ['cloudflare', 'Cloudflare View', Zap]]],
  ['Monitor', [['bgpmonitor', 'BGP Monitor', Crosshair], ['watchlist', 'Watchlist', Eye]]],
  ['Probes', [['dualtrace', 'Dual-View Trace', GitFork], ['mtr', 'MTR Probe', Network], ['tcp', 'TCP Port Check', Terminal]]],
  ['Reputation', [['dnsbl', 'DNSBL Reputation', ListChecks], ['domain', 'Domain Health', Mail], ['trustpositif', 'TrustPositif', Landmark]]],
  ['System', [['operators', 'Operators', Users], ['portpolicy', 'Port Policy', ShieldBan], ['settings', 'Settings', Settings]]],
];

const COLLAPSED = 'sidebar-collapsed';
const readCollapsed = () => { try { return localStorage.getItem(COLLAPSED) === '1'; } catch { return false; } };

function useBadges() {
  const { notif } = store.use();
  const m = notif?.monitor;
  const monCount = m ? (m.invalid || 0) + (m.unknown || 0) : 0;
  const monProblem = m ? (m.error ? `Check failed: ${m.error}` : m.notChecked ? `${m.notChecked} of ${m.blocks} blocks not checked` : m.vrpReady === false ? 'RPKI not checked' : m.radarFailed ? 'Cloudflare Radar unavailable' : m.stale ? 'Result is old' : '') : '';
  const monNew = m?.newFindings || 0;
  const monTitle = m ? `${monProblem ? `${monProblem} · ` : ''}${monNew ? `${monNew} new · ` : ''}${m.invalid || 0} RPKI-invalid, ${m.unknown || 0} unknown origin · ${fmtWib(m.checkedAt)}` : '';
  const unreadWatch = notif ? notif.notifications.filter((n: { read: boolean; kind: string }) => !n.read && n.kind === 'watchlist').length : 0;
  return {
    bgpmonitor: monCount || monProblem ? { n: `${monCount || ''}${monProblem ? '!' : ''}`, tone: monNew ? 'bg-critical text-bg' : monProblem ? 'bg-medium text-bg' : 'bg-elevated text-fg-2', title: monTitle } : null,
    watchlist: unreadWatch ? { n: String(unreadWatch), tone: 'bg-primary text-primary-fg', title: `${unreadWatch} unread watchlist change${unreadWatch > 1 ? 's' : ''}` } : null,
  } as Record<string, { n: string; tone: string; title: string } | null>;
}

function TargetForm() {
  const { input, auditing } = store.use();
  return (
    <form className="flex min-w-0 flex-1 items-center gap-2" onSubmit={e => { e.preventDefault(); auditFromInput(input); }}>
      <div className="relative min-w-0 max-w-[460px] flex-1">
        <Target className="pointer-events-none absolute left-2.5 top-2 size-4 text-muted" />
        <input id="targetInput" value={input} onChange={e => store.set({ input: e.target.value })} autoFocus autoComplete="off" spellCheck={false}
          placeholder="Target IPv4, IPv6, CIDR or domain..." aria-label="Audit target"
          className="h-8 w-full rounded border border-border bg-surface pl-8 pr-2.5 text-[13px] text-fg placeholder:text-muted focus:border-primary focus:outline-none" />
      </div>
      <Button type="submit" variant="default" size="default" disabled={auditing} className="[&_svg]:size-3.5">
        <Zap />{auditing ? 'Auditing...' : 'Audit Target'}</Button>
    </form>
  );
}

function Notifications() {
  const { notif } = store.use();
  const [open, setOpen] = React.useState(false);
  const ref = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === 'Escape' && ref.current?.querySelector('[aria-expanded="true"]')) { setOpen(false); ref.current.querySelector('button')?.focus(); } };
    document.addEventListener('click', close);
    document.addEventListener('keydown', esc);
    return () => { document.removeEventListener('click', close); document.removeEventListener('keydown', esc); };
  }, []);
  const unread: number = notif?.unread || 0;
  const m = notif?.monitor;
  const toggle = () => setOpen(!open);
  return (
    <div ref={ref} className="relative">
      <button type="button" onClick={toggle} className="relative rounded p-1.5 text-fg-2 hover:bg-elevated hover:text-fg" aria-label={unread ? `Notifications, ${unread} unread` : 'Notifications'} title="Notifications" aria-expanded={open}>
        <Bell className="size-4" />
        {unread > 0 && <span className="absolute -right-0.5 -top-0.5 min-w-4 rounded-full bg-critical px-1 text-center text-[10px] font-bold leading-4 text-bg">{unread > 9 ? '9+' : unread}</span>}
      </button>
      {open && (
        <div className="absolute right-0 top-9 z-40 w-[min(380px,90vw)] rounded-lg border border-border bg-panel shadow-2xl">
          <div className="flex items-baseline justify-between gap-3 border-b border-border/60 px-4 py-2.5">
            <strong className="text-[13px]">Notifications</strong>
            {unread > 0 && <button type="button" className="min-h-6 text-2xs text-primary-text hover:underline" onClick={() => markNotificationsRead()}>Mark all read</button>}
            <span className="text-2xs text-muted">{m ? `BGP Monitor checked ${fmtWibTime(m.checkedAt)}${notif.monitorRunning ? ' (running)' : ''}` : 'BGP Monitor has not run yet'}</span>
          </div>
          <div className="max-h-[60vh] overflow-y-auto">
            {notif?.notifications?.length ? notif.notifications.map((n: { id: string; read: boolean; resolved: boolean; active: number | null; total: number | null; link?: string; title: string; detail: string; at: string }) => (
              <a key={n.id} href={n.link || '#/overview'} onClick={() => { setOpen(false); if (!n.read) markNotificationsRead(n.id); }}
                className={cn('block border-b border-border/40 px-4 py-2.5 hover:bg-elevated', !n.read && 'border-l-2 border-l-primary')}>
                <div className="text-xs font-semibold text-fg">{!n.read && <span className="sr-only">Unread: </span>}{n.title}{n.resolved && <span className="ml-2 rounded bg-elevated px-1.5 text-2xs font-semibold text-fg-2">RESOLVED</span>}{!n.resolved && n.total !== null && n.total > 1 && <span className="ml-2 text-2xs font-normal text-fg-2">{n.active} of {n.total} active</span>}</div>
                <div className="mt-0.5 text-xs text-fg-2">{n.detail}</div>
                <div className="mt-0.5 text-2xs text-muted">{fmtWib(n.at)}</div>
              </a>
            )) : <p className="px-4 py-3 text-xs text-muted">No notifications</p>}
          </div>
        </div>
      )}
    </div>
  );
}

function HostStatus() {
  const { status } = store.use();
  const local = ['127.0.0.1', '::1'].includes(status?.clientIp);
  const host = status ? (local ? status.host?.lanIp : status.clientIp) || status.clientIp || '-' : '-';
  return (
    <div className="min-w-0 flex-1 text-2xs leading-4 text-muted">
      <div className="truncate">Host <span className="font-mono text-fg-2">{host}</span></div>
      <div className="truncate">Egress <span className="font-mono text-fg-2">{status ? status.host?.egressIp || 'unknown' : '-'}</span></div>
      <div className="truncate">{status?.session?.login ? `${status.session.user} · ${status.session.role}` : 'No login · localhost only'} · v{status?.version || '-'}</div>
    </div>
  );
}

export function AppShell({ route, children }: { route: string; children: React.ReactNode }) {
  const [small, setSmall] = React.useState(readCollapsed);
  const toggle = () => setSmall(v => { try { localStorage.setItem(COLLAPSED, v ? '0' : '1'); } catch { /* optional */ } return !v; });
  const badges = useBadges();
  const { status } = store.use();
  const crumb = NAV.flatMap(([g, items]) => items.map(([k, l]) => ({ g, k, l }))).find(x => x.k === route);
  return (
    <div className={cn('relative grid h-screen grid-rows-[100%] overflow-hidden', small ? 'grid-cols-[60px_1fr]' : 'grid-cols-[224px_1fr]')}>
      <a href="#main" onClick={e => { e.preventDefault(); document.getElementById('main')?.focus(); }} className="absolute left-2 top-2 z-50 -translate-y-20 rounded bg-primary px-3 py-1.5 text-xs text-primary-fg focus:translate-y-0">Skip to content</a>
      <aside className="flex min-h-0 flex-col border-r border-border/60 bg-surface">
        <a href="#/overview" className={cn('flex items-center gap-2.5 border-b border-border/60 py-4', small ? 'justify-center px-2' : 'px-4')}>
          <img src="/assets/logo.svg" alt="" className="size-7 object-contain" />
          {!small && <span className="flex items-baseline gap-2" title="Alkern NET">
            <span className="bg-gradient-to-r from-fg via-primary-text to-primary bg-clip-text text-[20px] font-bold leading-none tracking-tight text-transparent">Alkern</span>
            <span className="text-[11px] font-bold uppercase leading-none tracking-[0.08em] text-brand">NET</span>
          </span>}
        </a>
        <nav aria-label="Main" className="flex-1 overflow-y-auto px-2 py-3">
          {NAV.map(([group, items]) => (
            <div key={group} className="mb-3">
              {small ? <div className="mx-2 mb-2 h-px bg-border/60" /> : <div className="px-2 pb-1 text-2xs font-semibold uppercase tracking-wider text-muted">{group}</div>}
              {items.map(([key, label, Icon]) => {
                const b = badges[key];
                return (
                  <a key={key} href={`#/${key}`} title={small ? label : b?.title} aria-current={route === key ? 'page' : undefined} aria-label={b ? `${label}, ${b.title}` : label}
                    className={cn('relative flex h-8 items-center gap-2.5 rounded px-2 text-fg-2 hover:bg-elevated hover:text-fg', small && 'justify-center',
                      route === key && 'bg-elevated text-fg before:absolute before:-left-2 before:top-1.5 before:h-5 before:w-0.5 before:rounded before:bg-brand')}>
                    <Icon className="size-4 shrink-0" />{!small && <span className="flex-1">{label}</span>}
                    {b && (small
                      ? <span className={cn('absolute right-1.5 top-1.5 size-1.5 rounded-full', b.tone)} />
                      : <span title={b.title} className={cn('rounded-full px-1.5 text-[10px] font-bold leading-4', b.tone)}>{b.n}</span>)}
                  </a>
                );
              })}
            </div>
          ))}
        </nav>
        <div className={cn('flex items-center gap-2 border-t border-border/60 py-2', small ? 'justify-center px-2' : 'px-4')}>
          {!small && <HostStatus />}
          <button type="button" onClick={toggle} className="rounded p-1.5 text-muted hover:bg-elevated hover:text-fg" aria-label={small ? 'Expand sidebar' : 'Collapse sidebar'} title={small ? 'Expand sidebar' : 'Collapse sidebar'}>
            {small ? <PanelLeftOpen className="size-4" /> : <PanelLeftClose className="size-4" />}</button>
        </div>
      </aside>
      <div className="flex min-h-0 min-w-0 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-4 border-b border-border/60 bg-bg/80 px-6">
          {crumb && <nav aria-label="Breadcrumb" className="hidden items-center gap-1.5 whitespace-nowrap text-xs text-muted xl:flex">
            {crumb.g}<ChevronRight className="size-3" /><a href={`#/${crumb.k}`} className="text-fg-2 hover:text-fg">{crumb.l}</a></nav>}
          <TargetForm />
          {status?.demo && <span role="status" title="DEMO=1: every result comes from built-in sample data. Nothing is queried outside this machine."
            className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-brand/40 bg-brand/10 px-2.5 py-1 text-2xs font-semibold uppercase tracking-wider text-brand">
            <FlaskConical className="size-3.5" />Demo data</span>}
          <div className="ml-auto flex items-center gap-1">
            <Notifications />
            {status?.session?.login && <Button variant="ghost" onClick={signOut}><LogOut />Sign out</Button>}
            {!status?.session?.login && <button type="button" className="rounded p-1.5 text-fg-2 hover:bg-elevated hover:text-fg" title="Session info" aria-label="Session info"
              onClick={() => toast('No login. Localhost only.', 'info')}><Info className="size-4" /></button>}
          </div>
        </header>
        <main id="main" tabIndex={-1} className="min-h-0 flex-1 overflow-y-auto px-8 py-6">{children}</main>
      </div>
    </div>
  );
}
