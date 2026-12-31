import { badge, clear, copyButton, el } from '../../shared/dom.js';
import { formatTimestamp } from '../../shared/format.js';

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

function makeCodeBlock(codeText, copyLabel) {
  return el('div', {}, [
    el('div', { className: 'filter-bar' }, [
      copyButton(codeText, copyLabel),
    ]),
    el('pre', { className: 'log-viewer', text: codeText }),
  ]);
}

function makeCertField(label, value, copyable = false) {
  const hasValue = Boolean(value && String(value).trim());
  const display = hasValue ? String(value) : 'Unknown (pending Windows signing run)';
  return [
    el('dt', { text: label }),
    el('dd', {}, [
      el('span', { className: hasValue ? 'hash' : 'muted', text: display }),
      copyable && hasValue ? [' ', copyButton(display, `Copy ${label}`)] : null,
    ]),
  ];
}

function makeDisabledCertFile(filename) {
  return el('button', {
    type: 'button',
    className: 'copy-button',
    disabled: true,
    'aria-disabled': 'true',
    text: `${filename} (Unavailable — pending signing run)`,
  });
}

/** Render the Windows GUI and PowerShell certificate trust guide with live metadata. */
export function renderTrustGuide(container, data) {
  if (!container) return;
  clear(container);

  const evidence = data?.evidence ?? data ?? {};
  const cert = evidence?.certificate ?? {};
  const release = evidence?.release ?? {};

  const cerFilename = 'Freefall-v0.6.0-SelfSigned.cer';
  const pemFilename = 'Freefall-v0.6.0-SelfSigned.pem';
  const msiFilename = release.msi_filename || 'Freefall-windows-x64.msi';
  const hasCertMetadata = Boolean(cert.thumbprint_sha1 && cert.sha256_fingerprint && cert.subject);
  const filesPublished = cert.files_published === true && hasCertMetadata;
  const cerUrl = safeUrl(release.cert_cer_url) || (filesPublished ? safeUrl(cert.public_cer_path) : null);
  const pemUrl = safeUrl(release.cert_pem_url) || (filesPublished ? safeUrl(cert.public_pem_path) : null);

  container.append(
    el('p', { className: 'section-kicker', text: 'Certificate Trust Guide' }),
    el('h2', { text: 'Verify Signer Fingerprint & Install Public Certificate' }),
    el('p', {
      className: 'section-intro',
      text: 'Because this MSI is signed with a self-signed Authenticode certificate instead of a paid commercial CA, verify the signer SHA-1 thumbprint and SHA-256 fingerprint out of band before trusting the public .cer file. Never import a .pfx, .p12, or private key.',
    }),
  );

  const certCard = el('article', { className: 'trust-card' }, [
    el('div', { className: 'section-heading' }, [
      el('div', {}, [
        el('h3', { text: 'Published Signer Identity & Fingerprints' }),
        el('p', {
          text: hasCertMetadata
            ? 'Cross-check this subject, SHA-1 thumbprint, and SHA-256 fingerprint through an independent channel before approving Windows trust.'
            : 'No signer fingerprint or public certificate file has been published yet. Both certificate downloads remain disabled until the Windows signing run completes and publishes matching files.',
        }),
      ]),
      badge(hasCertMetadata ? 'Certificate Recorded' : 'Pending Build', hasCertMetadata ? 'pass' : 'na'),
    ]),
    !hasCertMetadata
      ? el('div', { className: 'error-state' }, [
        el('strong', { text: 'No published signer fingerprint yet: ' }),
        'Do not import any untrusted certificate file. Once the signed build completes, the verified SHA-1 thumbprint, SHA-256 fingerprint, and public .cer/.pem download links will appear here.',
      ])
      : null,
    el('dl', { className: 'data-list' }, [
      ...makeCertField('Subject', cert.subject, true),
      ...makeCertField('Thumbprint (SHA-1)', cert.thumbprint_sha1, true),
      ...makeCertField('Fingerprint (SHA-256)', cert.sha256_fingerprint, true),
      ...makeCertField('Algorithm', cert.algorithm || 'RSA-4096 / SHA-256', false),
      ...makeCertField('Valid From', cert.not_before ? formatTimestamp(cert.not_before) : '', false),
      ...makeCertField('Valid Until', cert.not_after ? formatTimestamp(cert.not_after) : '', false),
      el('dt', { text: 'Public Cert Files' }),
      el('dd', {}, [
        el('div', { className: 'filter-bar' }, [
          cerUrl
            ? el('a', { className: 'button', href: cerUrl, target: cerUrl.startsWith('http') ? '_blank' : undefined, rel: cerUrl.startsWith('http') ? 'noopener noreferrer' : undefined, text: `Download ${cerFilename}` })
            : makeDisabledCertFile(cerFilename),
          pemUrl
            ? el('a', { className: 'button', href: pemUrl, target: pemUrl.startsWith('http') ? '_blank' : undefined, rel: pemUrl.startsWith('http') ? 'noopener noreferrer' : undefined, text: `Download ${pemFilename}` })
            : makeDisabledCertFile(pemFilename),
        ]),
      ]),
    ]),
  ]);

  const guiCard = el('article', { className: 'trust-card' }, [
    el('h3', { text: 'Option A: Windows GUI (Certificate Import Wizard)' }),
    el('p', { text: 'Use the built-in Windows wizard if you prefer a graphical setup.' }),
    el('ol', {}, [
      el('li', { text: `Double-click ${cerFilename} and choose Install Certificate...` }),
      el('li', { text: 'Select Local Machine (all users, requires Administrator) or Current User (no Administrator required), then click Next.' }),
      el('li', { text: 'Choose Place all certificates in the following store -> Browse... -> Trusted Root Certification Authorities.' }),
      el('li', { text: 'Click Finish and verify the thumbprint in the Windows security prompt matches the live thumbprint above before clicking Yes.' }),
      el('li', { text: 'Optional but recommended for MSI publisher trust: repeat steps 1–4 and place the certificate in Trusted Publishers as well.' }),
    ]),
  ]);

  const adminPs = [
    `# Run in PowerShell as Administrator (LocalMachine)`,
    `Import-Certificate -FilePath .\\${cerFilename} -CertStoreLocation Cert:\\LocalMachine\\Root`,
    `Import-Certificate -FilePath .\\${cerFilename} -CertStoreLocation Cert:\\LocalMachine\\TrustedPublisher`,
  ].join('\n');

  const userPs = [
    `# Or run as a standard user without Administrator rights (CurrentUser)`,
    `Import-Certificate -FilePath .\\${cerFilename} -CertStoreLocation Cert:\\CurrentUser\\Root`,
    `Import-Certificate -FilePath .\\${cerFilename} -CertStoreLocation Cert:\\CurrentUser\\TrustedPublisher`,
  ].join('\n');

  const verifyPs = `Get-AuthenticodeSignature .\\${msiFilename} | Format-List Status, StatusMessage, SignerCertificate`;

  const psCard = el('article', { className: 'trust-card' }, [
    el('h3', { text: 'Option B: PowerShell (Import-Certificate)' }),
    el('p', { text: 'Import the public certificate into Root and TrustedPublisher stores, then verify the MSI signature.' }),
    makeCodeBlock(adminPs, 'Copy Admin PowerShell'),
    makeCodeBlock(userPs, 'Copy CurrentUser PowerShell'),
    el('h3', { text: 'Verify Signature Before Installing' }),
    makeCodeBlock(verifyPs, 'Copy Verify Command'),
    el('p', {
      text: 'Expected result: Status : Valid. To remove trust later, open certlm.msc or certmgr.msc and delete the Freefall certificate from Trusted Root Certification Authorities and Trusted Publishers.',
    }),
  ]);

  container.append(
    certCard,
    el('div', { className: 'trust-grid' }, [guiCard, psCard]),
  );
}
