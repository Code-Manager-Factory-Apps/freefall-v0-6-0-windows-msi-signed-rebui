import { badge, clear, copyButton, el } from '../../shared/dom.js';
import { formatBytes, shortHash, statusClass } from '../../shared/format.js';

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

function makeDataRow(label, valueNode) {
  return [
    el('dt', { text: label }),
    el('dd', {}, valueNode),
  ];
}

function normalizeDiffItems(contentDiff) {
  const groups = [
    ['added', contentDiff?.added_files],
    ['removed', contentDiff?.removed_files],
    ['modified', contentDiff?.modified_files],
    ['extracted', contentDiff?.extracted_files],
  ];
  const items = [];
  for (const [category, list] of groups) {
    if (!Array.isArray(list)) continue;
    for (const entry of list) {
      if (typeof entry === 'string') {
        items.push({ path: entry, category, details: '—' });
      } else if (entry && typeof entry === 'object') {
        const path = entry.path || entry.file || entry.name || entry.relative_path || JSON.stringify(entry);
        const detailParts = [];
        if (entry.size_bytes !== undefined) detailParts.push(formatBytes(entry.size_bytes));
        if (entry.sha256) detailParts.push(`sha256:${shortHash(entry.sha256, 6)}`);
        if (entry.note || entry.reason) detailParts.push(entry.note || entry.reason);
        items.push({
          path: String(path),
          category,
          details: detailParts.length ? detailParts.join(' · ') : '—',
        });
      }
    }
  }
  return items;
}

function renderSignatureCard(title, sig, isClientExe = false) {
  const data = sig ?? {};
  const status = data.authenticode_status || (isClientExe && data.signed === false ? 'unsigned' : 'not_available');
  const statusTone = statusClass(status);
  const exitCode = data.signtool_verify_exit;

  const authOutput = data.get_authenticode_output ? String(data.get_authenticode_output).trim() : '';
  const signtoolOutput = data.signtool_verify_output ? String(data.signtool_verify_output).trim() : '';

  return el('article', { className: 'evidence-card' }, [
    el('div', { className: 'section-heading' }, [
      el('h3', { text: title }),
      badge(String(status), statusTone.replace('status-', '')),
    ]),
    el('dl', { className: 'data-list' }, [
      ...makeDataRow(
        'Signer Subject',
        el('span', { className: 'mono', text: data.signer_subject || (isClientExe && data.signed === false ? 'Not signed separately' : 'Not recorded') }),
      ),
      ...makeDataRow(
        'Thumbprint',
        data.thumbprint
          ? el('span', {}, [el('span', { className: 'hash', text: data.thumbprint }), ' ', copyButton(data.thumbprint, 'Copy')])
          : el('span', { className: 'muted', text: 'Not recorded' }),
      ),
      isClientExe
        ? makeDataRow('Client Signed', el('span', { text: data.signed === true ? 'Yes' : data.signed === false ? 'No' : 'Unknown' }))
        : makeDataRow('Timestamped', el('span', { text: data.timestamped === true ? 'Yes' : data.timestamped === false ? 'No (self-signed)' : 'Not recorded' })),
      ...makeDataRow(
        'signtool /pa /v Exit',
        el('span', { className: 'mono', text: exitCode !== undefined && exitCode !== null ? String(exitCode) : 'Not run' }),
      ),
    ].flat()),
    authOutput
      ? el('div', {}, [
        el('p', { className: 'eyebrow', text: 'Get-AuthenticodeSignature' }),
        el('pre', { className: 'signature-viewer', text: authOutput }),
      ])
      : null,
    signtoolOutput
      ? el('div', {}, [
        el('p', { className: 'eyebrow', text: 'signtool verify /pa /v' }),
        el('pre', { className: 'signature-viewer', text: signtoolOutput }),
      ])
      : (!authOutput ? el('p', { className: 'empty-state', text: 'Signature verification output not yet recorded.' }) : null),
  ]);
}

function renderShaTable(evidence) {
  const upstream = evidence?.upstream ?? {};
  const release = evidence?.release ?? {};

  const rows = [
    {
      label: 'Upstream v0.6.0 MSI',
      size: formatBytes(upstream.msi_size_bytes),
      sha: upstream.msi_sha256 || '',
      match: 'Upstream pin',
      tone: 'neutral',
    },
    {
      label: 'Signed Rebuilt MSI',
      size: formatBytes(release.msi_size_bytes),
      sha: release.msi_sha256 || '',
      match: release.msi_sha256 ? 'Recorded' : 'Pending',
      tone: release.msi_sha256 ? 'pass' : 'na',
    },
    {
      label: 'Downloaded Release Asset',
      size: formatBytes(release.msi_size_bytes),
      sha: release.downloaded_sha256 || '',
      match: release.sha256_match === true ? 'Match' : release.sha256_match === false ? 'Mismatch' : 'Pending',
      tone: release.sha256_match === true ? 'pass' : release.sha256_match === false ? 'fail' : 'na',
    },
  ];

  const tbody = el('tbody', {}, rows.map((row) => el('tr', {}, [
    el('td', { 'data-label': 'Artifact', text: row.label }),
    el('td', { 'data-label': 'Size', text: row.size }),
    el('td', { 'data-label': 'SHA-256' }, row.sha
      ? [el('span', { className: 'hash', text: row.sha }), ' ', copyButton(row.sha, 'Copy')]
      : el('span', { className: 'muted', text: 'Not recorded' })),
    el('td', { 'data-label': 'Status' }, badge(row.match, row.tone)),
  ])));

  return el('div', { className: 'table-wrap', dataset: { cards: 'true' } }, [
    el('table', {}, [
      el('thead', {}, el('tr', {}, [
        el('th', { text: 'Artifact' }),
        el('th', { text: 'Size' }),
        el('th', { text: 'SHA-256 Digest' }),
        el('th', { text: 'Verification' }),
      ])),
      tbody,
    ]),
  ]);
}

function renderDiffSection(contentDiff) {
  const diff = contentDiff ?? {};
  const diffStatus = diff.status || 'not_available';
  const items = normalizeDiffItems(diff);

  const summaryBar = el('div', { className: 'filter-bar' }, [
    badge(`Diff: ${diffStatus}`, statusClass(diffStatus).replace('status-', '')),
    badge(`Total: ${diff.total_files ?? items.length}`, 'neutral'),
    badge(`Added: ${Array.isArray(diff.added_files) ? diff.added_files.length : 0}`, Array.isArray(diff.added_files) && diff.added_files.length > 0 ? 'fail' : 'pass'),
    badge(`Removed: ${Array.isArray(diff.removed_files) ? diff.removed_files.length : 0}`, Array.isArray(diff.removed_files) && diff.removed_files.length > 0 ? 'na' : 'pass'),
    badge(`Modified: ${Array.isArray(diff.modified_files) ? diff.modified_files.length : 0}`, Array.isArray(diff.modified_files) && diff.modified_files.length > 0 ? 'na' : 'pass'),
  ]);

  const searchInput = el('input', {
    type: 'search',
    id: 'diff-search-input',
    placeholder: 'Filter extracted MSI files...',
    'aria-label': 'Filter extracted MSI files',
  });
  const categorySelect = el('select', {
    id: 'diff-category-select',
    'aria-label': 'Filter by diff category',
  }, [
    el('option', { value: 'all', text: 'All categories' }),
    el('option', { value: 'added', text: 'Added only' }),
    el('option', { value: 'removed', text: 'Removed only' }),
    el('option', { value: 'modified', text: 'Modified only' }),
    el('option', { value: 'extracted', text: 'Extracted files' }),
  ]);
  const countLabel = el('span', { className: 'table-count', text: `Showing ${items.length} of ${items.length} entries` });

  const tbody = el('tbody');

  function updateRows() {
    clear(tbody);
    const query = (searchInput.value || '').trim().toLowerCase();
    const category = categorySelect.value || 'all';
    const filtered = items.filter((item) => {
      if (category !== 'all' && item.category !== category) return false;
      if (query && !item.path.toLowerCase().includes(query) && !item.details.toLowerCase().includes(query)) return false;
      return true;
    });
    countLabel.textContent = `Showing ${filtered.length} of ${items.length} entries`;

    if (filtered.length === 0) {
      tbody.append(el('tr', {}, [
        el('td', {
          colSpan: 3,
          text: items.length === 0
            ? 'MSI content diff has not been recorded yet.'
            : 'No extracted MSI entries match the current filter.',
        }),
      ]));
      return;
    }

    for (const item of filtered) {
      const tone = item.category === 'added' ? 'fail' : item.category === 'removed' || item.category === 'modified' ? 'na' : 'neutral';
      tbody.append(el('tr', {}, [
        el('td', { className: 'mono', text: item.path }),
        el('td', {}, badge(item.category, tone)),
        el('td', { className: 'mono', text: item.details }),
      ]));
    }
  }

  searchInput.addEventListener('input', updateRows);
  categorySelect.addEventListener('change', updateRows);
  updateRows();

  return el('article', { className: 'evidence-card' }, [
    el('h3', { text: 'MSI Content Diff vs Upstream v0.6.0' }),
    el('p', { text: 'Extracted MSI file listing compared against upstream Freefall v0.6.0 to confirm no unexpected binaries or scripts were introduced.' }),
    summaryBar,
    el('div', { className: 'filter-bar' }, [
      el('label', { for: 'diff-search-input', text: 'Search' }),
      searchInput,
      el('label', { for: 'diff-category-select', text: 'Category' }),
      categorySelect,
      countLabel,
    ]),
    el('div', { className: 'table-wrap' }, [
      el('table', {}, [
        el('thead', {}, el('tr', {}, [
          el('th', { text: 'File Path' }),
          el('th', { text: 'Category' }),
          el('th', { text: 'Details' }),
        ])),
        tbody,
      ]),
    ]),
  ]);
}

function renderScanTable(scans) {
  const list = Array.isArray(scans) ? scans : [];
  if (list.length === 0) {
    return el('article', { className: 'evidence-card' }, [
      el('h3', { text: 'Malware & Reputation Scans' }),
      el('p', { className: 'empty-state', text: 'No scanner records (Microsoft Defender, ClamAV, VirusTotal) have been recorded yet.' }),
    ]);
  }

  const tbody = el('tbody', {}, list.map((scan) => {
    const status = scan?.status || 'not_available';
    const lookupHref = safeUrl(scan?.lookup_url);
    const rawText = scan?.raw_output ? String(scan.raw_output).trim() : '';

    const detailNodes = [];
    if (scan?.summary) detailNodes.push(el('div', { text: scan.summary }));
    if (scan?.reason) detailNodes.push(el('div', { className: 'muted', text: scan.reason }));
    if (detailNodes.length === 0) detailNodes.push(el('span', { className: 'muted', text: 'No details provided' }));

    const logNodes = [];
    if (lookupHref) {
      logNodes.push(el('div', {}, [
        el('a', { href: lookupHref, target: '_blank', rel: 'noopener noreferrer', text: 'Open VirusTotal / Scanner Report' }),
      ]));
    }
    if (rawText) {
      logNodes.push(el('details', {}, [
        el('summary', { text: 'View raw log' }),
        el('pre', { className: 'log-viewer', text: rawText }),
      ]));
    }
    if (logNodes.length === 0) {
      logNodes.push(el('span', { className: 'muted', text: 'No log output' }));
    }

    return el('tr', {}, [
      el('td', { 'data-label': 'Scanner', text: scan?.tool || 'Unknown scanner' }),
      el('td', { 'data-label': 'Status' }, badge(status, statusClass(status).replace('status-', ''))),
      el('td', { 'data-label': 'Engine', className: 'mono', text: scan?.engine_version || '—' }),
      el('td', { 'data-label': 'Summary & Reason' }, detailNodes),
      el('td', { 'data-label': 'Logs / Lookup' }, logNodes),
    ]);
  }));

  return el('article', { className: 'evidence-card' }, [
    el('h3', { text: 'Malware & Reputation Scans' }),
    el('p', { text: 'Results from Microsoft Defender (MpCmdRun.exe), ClamAV, and VirusTotal. Unavailable scanners report their status and reason plainly.' }),
    el('div', { className: 'table-wrap', dataset: { cards: 'true' } }, [
      el('table', {}, [
        el('thead', {}, el('tr', {}, [
          el('th', { text: 'Scanner' }),
          el('th', { text: 'Status' }),
          el('th', { text: 'Engine' }),
          el('th', { text: 'Summary & Reason' }),
          el('th', { text: 'Logs / Lookup' }),
        ])),
        tbody,
      ]),
    ]),
  ]);
}

function renderHygieneCard(hygiene) {
  const data = hygiene ?? {};
  const status = data.status || 'not_available';
  const violations = Array.isArray(data.violations) ? data.violations : [];
  const symlinks = Array.isArray(data.symlinks) ? data.symlinks : [];

  return el('article', { className: 'evidence-card' }, [
    el('div', { className: 'section-heading' }, [
      el('div', {}, [
        el('h3', { text: 'Secret & Symlink Hygiene' }),
        el('p', { text: 'Automated scan confirming no private keys, .pfx/.p12/.key files, tokens, passwords, or symlinks exist in public surfaces.' }),
      ]),
      badge(status, statusClass(status).replace('status-', '')),
    ]),
    el('dl', { className: 'data-list' }, [
      ...makeDataRow('Files Scanned', el('span', { className: 'mono', text: String(data.files_scanned ?? 0) })),
      ...makeDataRow('Secret Violations', badge(String(violations.length), violations.length === 0 && status === 'pass' ? 'pass' : violations.length > 0 ? 'fail' : 'na')),
      ...makeDataRow('Symlinks Found', badge(String(symlinks.length), symlinks.length === 0 && status === 'pass' ? 'pass' : symlinks.length > 0 ? 'fail' : 'na')),
      data.reason ? makeDataRow('Notes', el('span', { text: data.reason })) : [],
    ].flat()),
    violations.length > 0
      ? el('ul', {}, violations.map((v) => el('li', { className: 'severity-high', text: typeof v === 'string' ? v : JSON.stringify(v) })))
      : null,
    symlinks.length > 0
      ? el('ul', {}, symlinks.map((s) => el('li', { className: 'severity-high', text: typeof s === 'string' ? s : JSON.stringify(s) })))
      : null,
  ]);
}

/** Render Authenticode signatures, SHA-256 table, searchable MSI diff, malware scans, and secret hygiene. */
export function renderEvidence(container, data) {
  if (!container) return;
  clear(container);

  const evidence = data?.evidence ?? data ?? {};
  const signatures = evidence?.signatures ?? {};

  container.append(
    el('p', { className: 'section-kicker', text: 'Security Evidence' }),
    el('h2', { text: 'Signatures, Integrity, Diff & Malware Scans' }),
    el('p', {
      className: 'section-intro',
      text: 'All verification outputs are recorded after building and signing the MSI. Missing or unavailable checks are reported explicitly.',
    }),
    el('div', { className: 'evidence-grid' }, [
      renderSignatureCard('MSI Authenticode Signature', signatures.msi, false),
      renderSignatureCard('Client Executable Signature', signatures.client_exe, true),
    ]),
    el('article', { className: 'evidence-card' }, [
      el('h3', { text: 'SHA-256 Integrity Comparison' }),
      renderShaTable(evidence),
    ]),
    renderDiffSection(evidence.content_diff),
    renderScanTable(evidence.scans),
    renderHygieneCard(evidence.secret_hygiene),
  );
}
