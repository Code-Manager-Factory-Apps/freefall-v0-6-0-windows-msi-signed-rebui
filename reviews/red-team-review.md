# Adversarial Red-Team Review

**Verdict: CONDITIONAL — key substitution, mutable release overwrite, filename-exemption bypass, and plain-HTTP timestamping controls were hardened in code; unqualified public release remains blocked until a signed MSI is built, scanned, and verified end-to-end.**

This updated adversarial review re-assessed the repository from an attacker's perspective after remediation of the workflow, signing/diff scripts, certificate guide, and trust portal.

## Remediation Status & Remaining Findings

### Remediated (Code) — certificate guide trust bootstrap & disabled nonexistent links
- `docs/INSTALL-CERTIFICATE-GUIDE.md` now warns prominently that importing into `Trusted Root Certification Authorities` grants broad root trust, requires out-of-band SHA-1 thumbprint and SHA-256 fingerprint verification BEFORE importing, and documents local certificate inspection commands.
- `features/trust-guide/trust-guide.js` disables `.cer` and `.pem` download links while files and signer fingerprints are unpublished, preventing broken downloads or premature trust setup.

### Remediated (Code) — mutable release publication & client binary substitution bypass
- `.github/workflows/build-signed-msi.yml` removes automatic push-to-main publishing, requires explicit `workflow_dispatch` plus protected `environment: release-publish` approval, disables persisted checkout credentials, and aborts if tag `v0.6.0-signed` already exists.
- `scripts/compare-msi-contents.ps1` no longer exempts `freefall-windows.exe` by filename; it computes PE Authenticode-stripped SHA-256 hashes and fails if any non-signature byte changed.
- `scripts/build-and-sign-msi.ps1` switches RFC 3161 timestamping URLs to HTTPS (`https://`) to prevent trivial on-path HTTP tampering.

### Open (Blocked on Environment) — unexecuted release artifact & out-of-band fingerprint publication
- **Location:** `data/evidence.json`, `docs/INSTALL-CERTIFICATE-GUIDE.md`
- **Description:** Because no signed MSI has been built or published yet (`blocked_no_gh_auth`), there is not yet an actual artifact or published signer fingerprint to verify through an independent channel.
- **Recommendation:** Once the Windows workflow builds and publishes the release, distribute the final SHA-1 thumbprint and SHA-256 fingerprint via an independent channel and re-run adversarial verification on the final released MSI and evidence bundle.

## Threat-category assessment

| Category | Status | Notes |
|---|---|---|
| malware/trojan logic | assessed | Filename-only client exemption closed via PE Authenticode-stripped hashing; final built MSI still awaits post-build scan and inspection. |
| supply-chain tampering | assessed | Immutable tag guard, protected environment approval, non-persisted checkout tokens, and workflow SHA pin enforcement substantially reduce release substitution paths. |
| credential exfiltration | assessed | Signing secrets are masked, verified purged with hard failure on residue, and never exported; VT key stays step-scoped. |
| prompt injection | assessed | Repository strings are rendered as plain text in the portal and never interpolated inside workflow `run:` blocks. |
| privacy/data breach | assessed | Out-of-band fingerprint guidance and disabled unpublished cert links prevent misleading users into trusting unverified certificates. |
| unnecessary network or shell commands | assessed | Timestamp servers now use HTTPS; VirusTotal lookup link is withheld rather than pointing to the upstream hash. |

## Scope inspected

`.github/workflows/build-signed-msi.yml`; `scripts/build-and-sign-msi.ps1`; `scripts/verify-and-scan-msi.ps1`; `scripts/compare-msi-contents.ps1`; `scripts/validate_inputs.py`; `scripts/vt_hash_lookup.py`; `scripts/check_secret_hygiene.py`; `scripts/render_evidence_bundle.py`; `scripts/acceptance_gate.py`; `scripts/run_release_pipeline.py`; `data/upstream-manifest.json`; `data/evidence.json`; `index.html`; `main.js`; `shared/dom.js`; `shared/format.js`; `shared/data-loader.js`; `features/downloads/downloads.js`; `features/trust-guide/trust-guide.js`; `features/evidence/evidence.js`; `features/reviews/reviews.js`; `docs/INSTALL-CERTIFICATE-GUIDE.md`.
