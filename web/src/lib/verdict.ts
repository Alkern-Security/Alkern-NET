// One verdict per check, shared by every page and the printed report. Green needs a complete check:
// partial, failed and missing data are never shown as clean or stable (CONTRIBUTING rule 1).
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type J = any;
export type Verdict = { text: string; tone: 'good' | 'bad' | 'warn' | 'neutral' };

/** bl: the blacklist of an audit. */
export function dnsblVerdict(bl: J): Verdict {
  if (!bl) return { text: '-', tone: 'neutral' };
  const providers: J[] = bl.providers || [];
  const listed = providers.filter(p => p.status === 'LISTED').length;
  const total = providers.length;
  const checked = total - providers.filter(p => p.status === 'ERROR').length;
  return counts(listed, checked, total, providers.filter(p => p.status === 'POLICY').length);
}

/** The same from a history record (older records have no checked / total). */
export function dnsblRecordVerdict(r: J): Verdict {
  const listed = (r.dnsblListed || []).length;
  const errors = (r.dnsblErrors || []).length;
  if (r.dnsblTotal) return counts(listed, r.dnsblChecked, r.dnsblTotal, (r.dnsblPolicy || []).length);
  if (listed) return { text: `${listed} LISTED`, tone: 'bad' };
  return errors ? { text: `PARTIAL, ${errors} FAILED`, tone: 'warn' } : { text: 'CLEAN', tone: 'good' };
}

function counts(listed: number, checked: number, total: number, policy: number): Verdict {
  if (listed) return { text: `${listed} LISTED`, tone: 'bad' };
  if (!checked) return { text: 'NOT CHECKED', tone: 'warn' };
  if (checked < total) return { text: `CLEAN ON ${checked} OF ${total}`, tone: 'warn' };
  return { text: policy ? `CLEAN, ${policy} POLICY` : 'CLEAN', tone: 'good' };
}

/** ctx: routing context. Without origin history there is nothing to call stable. */
export function routingVerdict(ctx: J): Verdict {
  if (!ctx) return { text: 'NOT LOADED', tone: 'neutral' };
  if (ctx.verdict === 'conflict') return { text: 'ORIGIN CONFLICT', tone: 'bad' };
  if (ctx.verdict === 'stable') return { text: 'STABLE ORIGIN', tone: 'good' };
  return { text: ctx.historyError ? 'ERROR' : 'NO HISTORY', tone: 'warn' };
}

export function routingText(ctx: J): string {
  if (ctx.verdict === 'conflict') return `Another origin announced ${ctx.prefix} in the last 30 days: ${ctx.recentOthers.join(', ')}.`;
  if (ctx.verdict === 'stable') return `${ctx.prefix} originated by ${ctx.origin || 'an unknown ASN'}, no other origin in the last 30 days.`;
  return ctx.historyError ? `Origin history unavailable: ${ctx.historyError}` : 'No origin history for this prefix.';
}
