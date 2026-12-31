const UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];

/** Format a byte count with a compact, readable unit, returning Unknown for missing values. */
export function formatBytes(value) {
  if (value === null || value === undefined || value === '' || typeof value === 'boolean') return 'Unknown';
  const bytes = Number(value);
  if (!Number.isFinite(bytes) || bytes < 0) return 'Unknown';
  if (bytes < 1000) return `${Math.round(bytes)} B`;
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1000)), UNITS.length - 1);
  const amount = bytes / (1000 ** exponent);
  return `${amount.toFixed(amount < 10 ? 2 : 1)} ${UNITS[exponent]}`;
}

/** Keep a hash legible while retaining enough characters to identify it. */
export function shortHash(value, edge = 8) {
  if (value === undefined || value === null || value === '') return 'Unknown';
  const hash = String(value).trim();
  const visible = Math.max(2, Math.floor(Number(edge) || 8));
  if (hash.length <= visible * 2 + 1) return hash;
  return `${hash.slice(0, visible)}…${hash.slice(-visible)}`;
}

/** Format an ISO date/time in a stable local display, preserving invalid input. */
export function formatTimestamp(value) {
  if (value === undefined || value === null || value === '') return 'Unknown';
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
  if (['pass', 'passed', 'success', 'clean', 'verified', 'published', 'available', 'yes', 'valid', 'validsignature', 'valid_signature', 'low', 'info'].includes(value)) return 'status-pass';
  if (['fail', 'failed', 'error', 'vulnerable', 'mismatch', 'critical', 'high', 'not_ready_for_unqualified_public_release'].includes(value)) return 'status-fail';
  if (['blocked', 'blocked_no_gh_auth', 'pending_workflow', 'denied', 'changes_required'].includes(value)) return 'status-blocked';
  if (['not_available', 'unavailable', 'not_run', 'unknown', 'pending', 'conditional', 'medium', ''].includes(value)) return 'status-na';
  return 'status-neutral';
}
