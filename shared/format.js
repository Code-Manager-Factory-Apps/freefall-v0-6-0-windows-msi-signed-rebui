const UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];

/** Format a byte count with a compact, readable unit. */
export function formatBytes(value) {
  const bytes = Number(value);
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes < 1000) return `${Math.round(bytes)} B`;
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1000)), UNITS.length - 1);
  const amount = bytes / (1000 ** exponent);
  return `${amount.toFixed(amount < 10 ? 2 : 1)} ${UNITS[exponent]}`;
}

/** Keep a hash legible while retaining enough characters to identify it. */
export function shortHash(value, edge = 8) {
  if (value === undefined || value === null || value === '') return '—';
  const hash = String(value).trim();
  const visible = Math.max(2, Math.floor(Number(edge) || 8));
  if (hash.length <= visible * 2 + 1) return hash;
  return `${hash.slice(0, visible)}…${hash.slice(-visible)}`;
}

/** Format an ISO date/time in a stable local display, preserving invalid input. */
export function formatTimestamp(value) {
  if (value === undefined || value === null || value === '') return 'Not recorded';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  }).format(date);
}

/** Map evidence statuses to the small set of visual badge classes. */
export function statusClass(status) {
  const value = String(status ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (['pass', 'passed', 'success', 'clean', 'verified', 'published', 'available', 'yes'].includes(value)) return 'status-pass';
  if (['fail', 'failed', 'error', 'vulnerable', 'mismatch'].includes(value)) return 'status-fail';
  if (['blocked', 'blocked_no_gh_auth', 'pending_workflow', 'denied'].includes(value)) return 'status-blocked';
  if (['not_available', 'unavailable', 'not_run', 'unknown', 'pending', ''].includes(value)) return 'status-na';
  return 'status-neutral';
}
