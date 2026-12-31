import { badge, clear, copyButton, el } from '../../shared/dom.js';
import { formatBytes, formatTimestamp, shortHash, statusClass } from '../../shared/format.js';

function safeUrl(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  const trimmed = value.trim();
  if (trimmed.startsWith('/') || trimmed.startsWith('./') || trimmed.startsWith('../')) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed, 'https://example.invalid');
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') return trimmed;
  } catch {
    return null;
  }
  return null;
}

function makeLink(url, label, className = '') {
  const href = safeUrl(url);
  if (!href) return el('span', { className: 'muted', text: `${label} (unavailable)` });
  return el('a', {
    href,
    className,
    target: href.startsWith('http') ? '_blank' : undefined,
    rel: href.startsWith('http') ? 'noopener noreferrer' : undefined,
    text: label,
  });
}

function makeDataRow(label, valueNode) {
  return [
    el('dt', { text: label }),
    el('dd', {}, valueNode),
  ];
}

function renderBannerNode(bannerEl, evidence, isVerified) {
  if (!bannerEl) return;
  clear(bannerEl);

  const release = evidence?.release ?? {};
  const status = evidence?.msi_release_status ?? (isVerified ? 'published' : 'pending_workflow');
  const mappedClass = isVerified ? 'status-pass' : statusClass(status);
  const dataStatus = isVerified ? 'pass' : (status === 'blocked_no_gh_auth' ? 'fail' : 'blocked');

  bannerEl.className = mappedClass;
  bannerEl.dataset.status = dataStatus;

  if (isVerified) {
    bannerEl.append(
      el('div', { className: 'section-heading' }, [
        el('div', {}, [
          el('strong', { text: 'VERIFIED RELEASE AVAILABLE' }),
          el('p', {
            text: `Signed MSI (${release.msi_filename || 'Freefall-windows-x64.msi'}) is published and SHA-256 verified. Install the self-signed public certificate below before running the installer.`,
          }),
        ]),
        badge('Verified', 'pass'),
      ]),
    );
    return;
  }

  const label = status === 'blocked_no_gh_auth' ? 'BLOCKED' : 'PENDING';
  const defaultReason = status === 'blocked_no_gh_auth'
    ? 'GitHub authentication is unavailable in this environment; the signed Windows MSI release has not been published yet.'
    : 'The Windows MSI build, signing, and verification workflow has not completed yet. No verified .msi installer is available for download.';
  const reason = release.blocker_reason || defaultReason;
  const workflowHref = safeUrl(release.workflow_run_url);

  bannerEl.append(
    el('div', { className: 'section-heading' }, [
      el('div', {}, [
        el('strong', { text: `${label}: Signed MSI Not Yet Verified` }),
        el('p', { text: reason }),
        workflowHref
          ? el('p', {}, ['Workflow run: ', makeLink(workflowHref, workflowHref)])
          : null,
      ]),
      badge(label, status === 'blocked_no_gh_auth' ? 'blocked' : 'na'),
    ]),
  );
}

/** Render the fail-closed release banner and download card. */
export function renderDownloads(container, data, options = {}) {
  if (!container) return;
  clear(container);

  const evidence = data?.evidence ?? data ?? {};
  const release = evidence?.release ?? {};
  const upstream = evidence?.upstream ?? {};
  const msiUrl = safeUrl(release.msi_url);
  const isVerified = release.msi_verified === true && Boolean(msiUrl);
  const status = evidence?.msi_release_status ?? (isVerified ? 'published' : 'pending_workflow');

  const bannerTarget = options?.banner ?? (typeof document !== 'undefined' ? document.getElementById('gate-banner') : null);
  if (bannerTarget && bannerTarget !== container) {
    renderBannerNode(bannerTarget, evidence, isVerified);
  }

  container.append(
    el('p', { className: 'section-kicker', text: 'Release Artifacts' }),
    el('h2', { text: 'Windows Installer Download' }),
    el('p', {
      className: 'section-intro',
      text: 'Fail-closed distribution: the .msi download link is only enabled after release verification confirms HTTP availability, size, and SHA-256 integrity.',
    }),
  );

  if (!isVerified) {
    const inlineNotice = el('div', { className: 'error-state' });
    const noticeLabel = status === 'blocked_no_gh_auth' ? 'BLOCKED' : 'PENDING';
    inlineNotice.append(
      el('p', {}, [
        badge(noticeLabel, status === 'blocked_no_gh_auth' ? 'blocked' : 'na'),
        ' ',
        el('strong', { text: 'Signed MSI download is withheld until verification passes.' }),
      ]),
      el('p', {
        text: release.blocker_reason
          || 'release.msi_verified is not true. Once the Windows CI workflow builds, signs, scans, and verifies the MSI, this card will unlock the direct download.',
      }),
    );
    container.append(inlineNotice);
  }

  const msiFilename = release.msi_filename || 'Freefall-windows-x64.msi';
  const sha256Value = release.msi_sha256 || '';
  const actionRow = el('div', { className: 'filter-bar' });

  if (isVerified) {
    actionRow.append(makeLink(msiUrl, `Download ${msiFilename}`, 'button'));
  } else {
    actionRow.append(
      el('button', {
        type: 'button',
        className: 'button',
        disabled: true,
        text: `${msiFilename} (Unavailable — ${status === 'blocked_no_gh_auth' ? 'Blocked' : 'Pending'})`,
      }),
    );
  }

  if (sha256Value) {
    actionRow.append(copyButton(sha256Value, 'Copy SHA-256'));
  }

  const mainCard = el('article', { className: 'download-card' }, [
    el('div', { className: 'section-heading' }, [
      el('div', {}, [
        el('h3', { text: `Freefall ${release.tag || 'v0.6.0-signed'}` }),
        el('p', {
          text: isVerified
            ? 'Authenticode self-signed 1:1 rebuild of upstream Freefall v0.6.0.'
            : 'Awaiting verified Windows build and release asset publication.',
        }),
      ]),
      badge(isVerified ? 'Verified' : (status === 'blocked_no_gh_auth' ? 'Blocked' : 'Pending'), isVerified ? 'pass' : 'blocked'),
    ]),
    actionRow,
    el('dl', { className: 'data-list' }, [
      ...makeDataRow('Installer File', el('span', { className: 'mono', text: msiFilename })),
      ...makeDataRow(
        'Installer Size',
        el('span', {
          className: formatBytes(release.msi_size_bytes) === 'Unknown' ? 'muted' : '',
          text: formatBytes(release.msi_size_bytes),
        }),
      ),
      ...makeDataRow(
        'MSI SHA-256',
        sha256Value
          ? el('span', { className: 'hash', title: sha256Value, text: sha256Value })
          : el('span', { className: 'muted', text: 'Unknown' }),
      ),
      ...makeDataRow(
        'SHA-256 Match',
        release.sha256_match === true
          ? badge('Matched', 'pass')
          : release.sha256_match === false
            ? badge('Mismatch', 'fail')
            : badge('Pending', 'na'),
      ),
      ...makeDataRow('Generated At', el('span', { text: formatTimestamp(evidence.generated_at) })),
    ]),
  ]);

  const supportCard = el('article', { className: 'download-card' }, [
    el('h3', { text: 'Certificates, Checksums & Upstream Pin' }),
    el('p', { text: 'Install the public certificate before running the MSI, and verify hashes against SHA256SUMS.txt.' }),
    el('dl', { className: 'data-list' }, [
      ...makeDataRow('Public Cert (.cer)', makeLink(release.cert_cer_url, 'Download .cer')),
      ...makeDataRow('Public Cert (.pem)', makeLink(release.cert_pem_url, 'Download .pem')),
      ...makeDataRow('Checksums', makeLink(release.sums_url, 'SHA256SUMS.txt')),
      ...makeDataRow('Workflow Run', makeLink(release.workflow_run_url, 'View GitHub Actions Run')),
      ...makeDataRow(
        'Upstream Source',
        el('span', {
          className: 'mono',
          text: `${upstream.repo || 'walidboulanouar/freefall'} @ ${upstream.tag || 'v0.6.0'} (${shortHash(upstream.commit_sha || 'fa158a33c32015ba89e0bc81e23e38678ca09824')})`,
        }),
      ),
      ...makeDataRow(
        'Upstream MSI SHA-256',
        el('span', { className: 'hash', text: upstream.msi_sha256 || 'Not recorded' }),
      ),
    ]),
  ]);

  container.append(el('div', { className: 'download-grid' }, [mainCard, supportCard]));
}
