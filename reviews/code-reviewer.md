# Code Reviewer Review

**Verdict: CONDITIONAL — all prior code, verification, and portal findings have been fixed; final acceptance requires executing the Windows CI build so real artifact hashes, transcripts, and extracted diff entries can be verified.**

This updated review audited the restored workflow, PowerShell scripts, Python validator and acceptance gate, and trust portal UI modules.

## Remediation Status & Remaining Findings

### Remediated (Code) — client executable signature verification & strict gate enforcement
- `scripts/build-and-sign-msi.ps1` now exports the signed `freefall-windows.exe` to `$OutDir`.
- `scripts/verify-and-scan-msi.ps1` now requires `-ClientExePath` and enforces non-empty `Get-AuthenticodeSignature` and `signtool verify /pa /v` transcripts with thumbprint match for both the MSI and `freefall-windows.exe`.
- `.github/workflows/build-signed-msi.yml` passes `-ClientExePath` to `verify-and-scan-msi.ps1`.
- `scripts/acceptance_gate.py` now downloads the live release MSI via streaming `GET` (replacing HEAD-only checking), computes the live SHA-256 and byte length, and enforces both signature transcripts for both `msi` and `client_exe`.

### Remediated (Code) — workflow action pin validation & PE Authenticode-only parity
- `scripts/validate_inputs.py` now requires `.github/workflows/build-signed-msi.yml`, validates every `uses:` action reference against the 40-char SHA manifest pins, and fails on `${{ ... }}` interpolation inside `run:` blocks.
- `scripts/compare-msi-contents.ps1` replaces filename-based exemption of `freefall-windows.exe` with PE Authenticode-stripped SHA-256 verification proving only signing changed the client binary.
- `scripts/render_evidence_bundle.py` labels `SHA256SUMS.txt` explicitly as same-run transfer-integrity checksums distinct from upstream parity.

### Remediated (Code) — portal state, formatters, links, and persistent filters
- `index.html` and `main.js` now reflect blocked/pending status honestly and include an inline data favicon (eliminating desktop 404s).
- `shared/format.js` renders missing/null sizes as `Unknown` rather than `0 B`; `features/trust-guide/trust-guide.js` disables `.cer`/`.pem` links until published; `features/evidence/evidence.js` renders `Unknown` amber badges for unavailable diffs and persists diff filters via URL parameters and `sessionStorage`.

### Open (Blocked on Environment) — no executed Windows build artifact yet
- **Location:** `data/evidence.json`
- **Description:** Strict acceptance remains failed/blocked (`blocked_no_gh_auth`) because no authenticated GitHub Actions Windows runner has executed yet to populate real signature transcripts, extracted MSI file listings, and post-build scans.
- **Recommendation:** Run `.github/workflows/build-signed-msi.yml` on GitHub Actions and re-verify `scripts/acceptance_gate.py --root . --strict` against the resulting release artifacts.

## Threat-category assessment

| Category | Status | Notes |
|---|---|---|
| malware/trojan logic | assessed | No payload injection in checked-in scripts; PE Authenticode-stripped parity prevents unauthorized edits to `freefall-windows.exe`. Post-build MSI check pending execution. |
| supply-chain tampering | assessed | Upstream commit and workflow action SHAs are pinned and actively enforced by `validate_inputs.py`; `SHA256SUMS.txt` is clearly labeled as transfer integrity. |
| credential exfiltration | assessed | No credential leakage found; `check_secret_hygiene.py` passes across all 29 workspace files. |
| prompt injection | assessed | `shared/dom.js` uses safe text nodes; `validate_inputs.py` blocks workflow `run:` expression interpolation. |
| privacy/data breach | assessed | No user telemetry or private key publication; certificate links stay disabled until verified public files exist. |
| unnecessary network or shell commands | assessed | All network calls and verification commands align with build, signing, scanning, and live release byte hashing. |

## Scope inspected

`.github/workflows/build-signed-msi.yml`; `scripts/build-and-sign-msi.ps1`; `scripts/verify-and-scan-msi.ps1`; `scripts/compare-msi-contents.ps1`; `scripts/validate_inputs.py`; `scripts/vt_hash_lookup.py`; `scripts/check_secret_hygiene.py`; `scripts/render_evidence_bundle.py`; `scripts/acceptance_gate.py`; `scripts/run_release_pipeline.py`; `data/upstream-manifest.json`; `data/evidence.json`; `index.html`; `main.js`; `shared/dom.js`; `shared/format.js`; `shared/data-loader.js`; `features/downloads/downloads.js`; `features/trust-guide/trust-guide.js`; `features/evidence/evidence.js`; `features/reviews/reviews.js`; `docs/INSTALL-CERTIFICATE-GUIDE.md`.
