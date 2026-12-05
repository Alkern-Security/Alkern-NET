// Fetch helpers. Every state-changing call sends JSON with X-Requested-With (the server's CSRF check: JSON content type + Origin).
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type J = any;

/** Session ended: the sign-in page, not an error on every card. */
const signedOut = (r: Response) => { if (r.status === 401) location.assign('/login'); };

export async function getJson<T = J>(url: string): Promise<T> {
  const r = await fetch(url);
  signedOut(r);
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
  return d as T;
}

export async function postJson<T = J>(url: string, body?: unknown, headers: Record<string, string> = {}): Promise<T> {
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest', ...headers },
    body: JSON.stringify(body ?? {}),
  });
  signedOut(r);
  const d = await r.json().catch(() => ({}));
  if (!r.ok || d.error) throw new Error(d.error || `HTTP ${r.status}`);
  return d as T;
}
