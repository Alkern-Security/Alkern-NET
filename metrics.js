'use strict';
// Prometheus text format for a monitoring agent on this host. Counts only: no targets, prefixes or addresses.

const scheduler = require('./scheduler.js');
const rpki = require('./rpki-cloudflare.js');
const mailer = require('./mailer.js');

const epoch = iso => (iso ? Math.round(Date.parse(iso) / 1000) : 0);

function render() {
  const s = scheduler.status();
  const m = s.monitor;
  const v = rpki.status();
  const mail = mailer.status();
  const rows = [
    ['netops_up', 'Alkern NET is running', 1],
    ['netops_unread_notifications', 'Unread notifications', s.unread],
    ['netops_rpki_vrps', 'VRPs loaded', v.vrps],
    ['netops_rpki_ready', 'VRP export loaded', v.ready ? 1 : 0],
    ['netops_email_ok', 'Email configured and last send did not fail', mail.configured && !mail.lastError ? 1 : 0],
    ['netops_monitor_ok', 'Last BGP Monitor check ran without error', m && !m.error && !m.stale ? 1 : 0]
  ];
  // Without a check there is no value, instead of a zero that reads as "no findings"
  if (m && m.invalid !== undefined) {
    rows.push(['netops_monitor_rpki_invalid', 'Own RPKI-invalid announcements', m.invalid],
      ['netops_monitor_unknown_origin', 'Unknown origins', m.unknown],
      ['netops_monitor_leaks', 'Routes longer than the internet accepts, hardly seen', m.leaks ?? 0],
      ['netops_monitor_blocks', 'Blocks watched', m.blocks ?? 0],
      ['netops_monitor_blocks_not_checked', 'Blocks not checked', m.notChecked ?? 0],
      ['netops_monitor_withdrawn', 'Prefixes withdrawn in the last check', (m.withdrawn || []).length],
      ['netops_monitor_checked_timestamp', 'Last check, unix time', epoch(m.checkedAt)],
      ['netops_monitor_data_timestamp', 'RIPE RIS data of the last check, unix time', epoch(m.dataTime)]);
  }
  return rows.map(([k, help, value]) => `# HELP ${k} ${help}\n# TYPE ${k} gauge\n${k} ${value}\n`).join('');
}

module.exports = { render };
