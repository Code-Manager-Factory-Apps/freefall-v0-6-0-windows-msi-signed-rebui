import { loadPortalData } from './shared/data-loader.js';
import { clear, el } from './shared/dom.js';
import { formatTimestamp } from './shared/format.js';
import { renderDownloads } from './features/downloads/downloads.js';
import { renderTrustGuide } from './features/trust-guide/trust-guide.js';
import { renderEvidence } from './features/evidence/evidence.js';
import { renderReviews } from './features/reviews/reviews.js';

function renderFatalError(bannerEl, message) {
  if (!bannerEl) return;
  clear(bannerEl);
  bannerEl.className = 'status-fail';
  bannerEl.dataset.status = 'fail';
  bannerEl.append(
    el('strong', { text: 'PORTAL DATA ERROR' }),
    el('p', { text: message }),
  );
}

function syncHeaderState(evidence) {
  const titleEl = document.getElementById('portal-title');
  const subtitleEl = document.getElementById('portal-subtitle');
  const release = evidence?.release ?? {};
  const isVerified = release.msi_verified === true && typeof release.msi_url === 'string' && release.msi_url.trim().length > 0;
  const status = evidence?.msi_release_status ?? (isVerified ? 'published' : 'pending_workflow');

  if (isVerified) {
    document.title = 'Freefall v0.6.0 — Signed Windows MSI & Security Evidence';
    if (titleEl) titleEl.textContent = 'Freefall v0.6.0 Signed Windows Installer';
    if (subtitleEl) {
      subtitleEl.textContent = 'Verified 1:1 rebuild of upstream walidboulanouar/freefall tag v0.6.0 (commit fa158a3), Authenticode-signed with a self-signed certificate and backed by post-build scan and review evidence.';
    }
    return;
  }

  const stateTag = status === 'blocked_no_gh_auth' ? 'Release Blocked' : 'Build Pending';
  document.title = `Freefall v0.6.0 — Windows MSI Verification Portal (${stateTag})`;
  if (titleEl) titleEl.textContent = `Freefall v0.6.0 Windows MSI Verification Portal (${stateTag})`;
  if (subtitleEl) {
    subtitleEl.textContent = 'No signed Windows MSI has been built or published yet for upstream walidboulanouar/freefall tag v0.6.0 (commit fa158a3). Downloads, certificates, and post-build security evidence remain withheld until the Windows signing workflow succeeds and passes strict verification.';
  }
}

async function initPortal() {
  const bannerEl = document.getElementById('gate-banner');
  const downloadsEl = document.getElementById('section-downloads');
  const trustGuideEl = document.getElementById('section-trust-guide');
  const evidenceEl = document.getElementById('section-evidence');
  const reviewsEl = document.getElementById('section-reviews');
  const footerStatusEl = document.getElementById('footer-status');

  const data = await loadPortalData();

  if (data.errors?.evidence && !data.evidence) {
    renderFatalError(bannerEl, `Unable to load data/evidence.json: ${data.errors.evidence}`);
  }

  syncHeaderState(data.evidence);
  renderDownloads(downloadsEl, data, { banner: bannerEl });
  renderTrustGuide(trustGuideEl, data);
  renderEvidence(evidenceEl, data);
  renderReviews(reviewsEl, data.reviews);

  if (footerStatusEl && data.evidence?.generated_at) {
    footerStatusEl.textContent = `Evidence generated ${formatTimestamp(data.evidence.generated_at)} · Public certificates only — private keys are never published.`;
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => {
    void initPortal();
  });
} else {
  void initPortal();
}
