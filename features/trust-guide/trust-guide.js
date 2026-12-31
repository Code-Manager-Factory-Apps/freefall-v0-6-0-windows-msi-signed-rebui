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
  const display = hasValue ? String(value) : 'Pending Windows signing run';
  return [
    el('dt', { text: label }),
    el('dd', {}, [
      el('span', { className: hasValue ? 'hash' : 'muted', text: display }),
      copyable && hasValue ? [' ', copyButton(display, `Copy ${label}`)] : null,
    ]),
  ];
}

/** Render the Windows GUI and PowerShell certificate trust guide with live metadata. */
export function renderTrustGuide(container, data) {
  if (!container) return;
  clear(container);

  const evidence = data?.evidence ?? data ?? {};
  const cert = evidence?.certificate ?? {};
  const release = evidence?.release ?? {};

  const cerFilename = 'Freefall-v0.6.0-SelfSigned.cer';
  const msiFilename = release.msi_filename || 'Freefall-windows-x64.msi';
  const cerUrl = safeUrl(release.cert_cer_url) || safeUrl(cert.public_cer_path);
  const pemUrl = safeUrl(release.cert_pem_url) || safeUrl(cert.public_pem_path);
  const hasCertMetadata = Boolean(cert.thumbprint_sha1 || cert.sha256_fingerprint || cert.subject);

  container.append(
    el('p', { className: 'section-kicker', text: 'Certificate Trust Guide' }),
    el('h2', { text: 'Install the Self-Signed Public Certificate First' }),
    el('p', {
      className: 'section-intro',
      text: 'Because this MSI is signed with a self-signed Authenticode certificate instead of a paid commercial CA, Windows will not trust it until you import the public .cer file. Never import a .pfx, .p12, or private key.',
    }),
  );

  const certCard = el('article', { className: 'trust-card' }, [
    el('div', { className: 'section-heading' }, [
      el('div', {}, [
        el('h3', { text: 'Live Certificate Identity' }),
        el('p', { text: 'Match this subject and thumbprint when Windows prompts you to confirm trust.' }),
      ]),
      badge(hasCertMetadata ? 'Certificate Recorded' : 'Pending Build', hasCertMetadata ? 'pass' : 'na'),
    ]),
    el('dl', { className: 'data-list' }, [
      ...makeCertField('Subject', cert.subject, true),
      ...makeCertField('Thumbprint (SHA-1)', cert.thumbprint_sha1, true),
      ...makeCertField('Fingerprint (SHA-256)', cert.sha256_fingerprint, true),
      ...makeCertField('Algorithm', cert.algorithm || 'RSA / SHA-256 Authenticode', false),
      ...makeCertField('Valid From', cert.not_before ? formatTimestamp(cert.not_before) : '', false),
      ...makeCertField('Valid Until', cert.not_after ? formatTimestamp(cert.not_after) : '', false),
      el('dt', { text: 'Public Cert Files' }),
      el('dd', {}, [
        cerUrl
          ? el('a', { href: cerUrl, target: cerUrl.startsWith('http') ? '_blank' : undefined, rel: cerUrl.startsWith('http') ? 'noopener noreferrer' : undefined, text: cerFilename })
          : el('span', { className: 'mono', text: cert.public_cer_path || cerFilename }),
        ' · ',
        pemUrl
          ? el('a', { href: pemUrl, target: pemUrl.startsWith('http') ? '_blank' : undefined, rel: pemUrl.startsWith('http') ? 'noopener noreferrer' : undefined, text: 'Freefall-v0.6.0-SelfSigned.pem' })
          : el('span', { className: 'mono', text: cert.public_pem_path || 'Freefall-v0.6.0-SelfSigned.pem' }),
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
