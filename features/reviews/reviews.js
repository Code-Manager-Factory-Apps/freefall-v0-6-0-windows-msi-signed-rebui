import { el, badge } from '../../shared/dom.js';
import { formatTimestamp, statusClass } from '../../shared/format.js';

const EXPECTED = [
  ['security-auditor', 'Security Auditor'],
  ['code-reviewer', 'Code Reviewer'],
  ['red-team-review', 'Adversarial Red-Team Review'],
];
const THREAT_CATEGORIES = [
  'malware/trojan logic',
  'supply-chain tampering',
  'credential exfiltration',
  'prompt injection',
  'privacy/data breach',
  'unnecessary network or shell commands',
];

function safeReportLink(path) {
  if (typeof path !== 'string' || !path.trim()) return null;
  const value = path.trim();
  if (/^(?:https?:\/\/|\.\.?\/|[\w./-]+$)/i.test(value) && !/^javascript:/i.test(value)) return value;
  return null;
}

function renderFinding(finding) {
  const severity = finding?.severity || 'Unspecified severity';
  const item = el('li', { className: 'review-finding' });
  item.append(badge(severity, statusClass(severity)));
  item.append(el('strong', { text: finding?.location || 'Location not recorded' }));
  item.append(el('p', { text: finding?.description || 'Finding description not recorded.' }));
  if (finding?.recommendation) item.append(el('p', { className: 'review-recommendation', text: `Recommendation: ${finding.recommendation}` }));
  return item;
}

function renderReview(review, expectedName) {
  const article = el('article', { className: 'review-card' });
  const heading = el('div', { className: 'review-card-heading' });
  heading.append(el('h3', { text: review?.name || expectedName }));
  heading.append(badge(review?.verdict || 'No verdict recorded', statusClass(review?.verdict)));
  article.append(heading);
  if (review?.role) article.append(el('p', { className: 'review-role', text: review.role }));
  if (review?.summary) article.append(el('p', { text: review.summary }));
  if (review?.reviewed_at) article.append(el('p', { className: 'review-date', text: `Reviewed ${formatTimestamp(review.reviewed_at)}` }));

  const categories = Array.isArray(review?.categories) ? review.categories : [];
  const matrix = el('div', { className: 'review-threat-matrix', role: 'list', 'aria-label': 'Threat category coverage' });
  for (const name of THREAT_CATEGORIES) {
    const category = categories.find(item => String(item?.category || '').trim().toLowerCase() === name.toLowerCase());
    const row = el('div', { className: 'review-threat-row', role: 'listitem' });
    row.append(el('span', { text: name }));
    row.append(badge(category?.status || 'Not assessed', statusClass(category?.status)));
    if (category?.notes) row.append(el('small', { text: category.notes }));
    matrix.append(row);
  }
  article.append(el('h4', { text: 'Threat coverage' }), matrix);

  const findings = Array.isArray(review?.findings) ? review.findings : [];
  article.append(el('h4', { text: 'Findings' }));
  if (findings.length) {
    const list = el('ul', { className: 'review-findings' });
    findings.forEach(finding => list.append(renderFinding(finding)));
    article.append(list);
  } else {
    article.append(el('p', { className: 'review-no-findings', text: 'No findings' }));
  }

  const scope = Array.isArray(review?.scope_files) ? review.scope_files : [];
  article.append(el('h4', { text: 'Scope files' }));
  if (scope.length) {
    const list = el('ul', { className: 'review-scope' });
    scope.forEach(file => list.append(el('li', { text: String(file) })));
    article.append(list);
  } else article.append(el('p', { text: 'No scope files recorded.' }));

  const report = safeReportLink(review?.report_path);
  if (report) article.append(el('a', { className: 'review-report-link', href: report, text: 'Read full report', target: report.startsWith('http') ? '_blank' : undefined, rel: report.startsWith('http') ? 'noopener noreferrer' : undefined }));
  else article.append(el('p', { text: 'Report link unavailable.' }));
  return article;
}

/** Render the named independent reviews without interpreting repository data as HTML. */
export function renderReviews(container, data) {
  if (!container) return;
  const reviews = Array.isArray(data?.reviews) ? data.reviews : [];
  const byId = new Map(reviews.filter(item => item && typeof item === 'object').map(item => [item.id, item]));
  const fragment = document.createDocumentFragment();
  const heading = el('div', { className: 'section-heading' });
  heading.append(el('h2', { text: 'Independent adversarial reviews' }));
  heading.append(el('p', { text: `Three separate reviews cover ${THREAT_CATEGORIES.length} threat categories each.` }));
  fragment.append(heading);
  const grid = el('div', { className: 'reviews-grid' });
  for (const [id, name] of EXPECTED) grid.append(renderReview(byId.get(id), name));
  fragment.append(grid);
  container.replaceChildren(fragment);
}
