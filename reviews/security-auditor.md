# Security Auditor Review

**Verdict: CONDITIONAL — all repository-level security findings were remediated in code; final release sign-off remains blocked pending execution of the Windows build, signing, cleanup verification, and post-build scans.**

This updated review re-examined the remediated workflow (`.github/workflows/build-signed-msi.yml`), PowerShell build/verify/diff scripts, Python validation and acceptance gate, trust portal, certificate guide, and evidence JSON.

## Remediation Status & Remaining Findings

### Remediated (Code) — publish job permissions, persisted credentials, and mutable tag clobbering
- `.github/workflows/build-signed-msi.yml` now uses `workflow_dispatch` with explicit `allow_release_publish`, gates `publish-release-and-verify` behind protected `environment: release-publish`, sets `persist-credentials: false` on every checkout, refuses to overwrite an existing `v0.6.0-signed` release tag, and does not push directly to `main`.

### Remediated (Code) — best-effort private-key and temporary workspace cleanup
- `scripts/build-and-sign-msi.ps1` now removes the certificate store key and temporary workspace with `-ErrorAction Stop`, verifies removal via `Test-Path`, checks `$OutDir` for `.pfx`/`.p12`/`.key` residue, records verified cleanup fields in `build-sign-meta.json`, and fails loudly if any residue remains.
- `scripts/acceptance_gate.py` now requires `build_cleanup.verified == true` for strict acceptance.

### Open (Blocked on Environment) — post-build artifact security evidence not yet produced
- **Location:** `data/evidence.json`
- **Description:** No Windows runner or GitHub authentication (`gh auth status` exited 1) is available in this environment, so no signed MSI, post-build Defender/ClamAV/VirusTotal scan results, or live runner key-cleanup execution record exist yet. Local secret hygiene scanned 29 workspace files (0 violations, 0 symlinks), which covers local source only and not future release assets or runner logs.
- **Recommendation:** Dispatch `.github/workflows/build-signed-msi.yml` in an authenticated GitHub Actions environment, execute all post-build scanners against the produced MSI, and re-run `scripts/acceptance_gate.py --root . --strict` plus post-build review before public release.

## Threat-category assessment

| Category | Status | Notes |
|---|---|---|
| malware/trojan logic | assessed | No hidden payload behavior in checked-in tooling; `compare-msi-contents.ps1` now checks PE Authenticode-stripped SHA-256 on `freefall-windows.exe` rather than exempting by filename. Post-build MSI inspection remains pending. |
| supply-chain tampering | assessed | Upstream commit and all workflow action SHAs are pinned and cross-checked by `validate_inputs.py`; publication requires protected environment approval and rejects tag clobbering. |
| credential exfiltration | assessed | `VT_API_KEY` is step-scoped; signing material is masked, strictly verified deleted in `finally`, and fails on residue; `persist-credentials: false` is set on all checkouts. |
| prompt injection | assessed | Workflow uses zero `${{ ... }}` interpolation in `run:` blocks (enforced by `validate_inputs.py`); portal DOM helpers render all data as text nodes. |
| privacy/data breach | assessed | Broken certificate download links are disabled while files are absent; 29 workspace files pass secret hygiene with 0 violations and 0 symlinks. |
| unnecessary network or shell commands | assessed | Network calls use HTTPS timestampers and serve documented upstream fetch, scan, and live release verification only. |

## Scope inspected

`.github/workflows/build-signed-msi.yml`; `scripts/build-and-sign-msi.ps1`; `scripts/verify-and-scan-msi.ps1`; `scripts/compare-msi-contents.ps1`; `scripts/validate_inputs.py`; `scripts/vt_hash_lookup.py`; `scripts/check_secret_hygiene.py`; `scripts/render_evidence_bundle.py`; `scripts/acceptance_gate.py`; `scripts/run_release_pipeline.py`; `data/upstream-manifest.json`; `data/evidence.json`; `index.html`; `main.js`; `shared/dom.js`; `shared/format.js`; `shared/data-loader.js`; `features/downloads/downloads.js`; `features/trust-guide/trust-guide.js`; `features/evidence/evidence.js`; `features/reviews/reviews.js`; `docs/INSTALL-CERTIFICATE-GUIDE.md`.
