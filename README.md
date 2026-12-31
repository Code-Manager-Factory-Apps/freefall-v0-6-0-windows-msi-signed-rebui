# Freefall v0.6.0 — Signed Windows MSI Rebuild & Security Evidence

A clean, 1:1 Windows MSI rebuild of upstream [`walidboulanouar/freefall`](https://github.com/walidboulanouar/freefall) tag `v0.6.0` (pinned commit `fa158a33c32015ba89e0bc81e23e38678ca09824`), Authenticode-signed with an ephemeral self-signed certificate and backed by automated malware scans, MSI content diffing, secret hygiene checks, and three independent adversarial reviews.

---

## Upstream Source & Toolchain Pin

- **Upstream Repository:** `https://github.com/walidboulanouar/freefall`
- **Upstream Tag / Commit:** `v0.6.0` (`fa158a33c32015ba89e0bc81e23e38678ca09824`)
- **Upstream Reference MSI:** `Freefall-windows-x64.msi` (`32535026` bytes, SHA-256 `6795e48baee6554bd25886a5c4e91b0bb867da5b51d295b5095bde0b54660b4a`)
- **Toolchain:** Rust `1.98.1`, Host Python `3.13`, Embedded Python `3.13.17` (`9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38`), WiX `5.0.2`, UpgradeCode `{8CE23E8A-4ACA-422D-93C7-FC73103F1D20}`

No Freefall features, dependencies, version strings, or packaging logic are altered—the only addition is Authenticode signing.

---

## Release Assets (`v0.6.0-signed`)

The GitHub Release `v0.6.0-signed` publishes all 6 verified assets:

| Asset | Purpose |
| --- | --- |
| `Freefall-windows-x64.msi` | Signed Windows x64 installer built from pinned upstream `v0.6.0` |
| `Freefall-v0.6.0-SelfSigned.cer` | Public Authenticode certificate (DER format, for Windows import) |
| `Freefall-v0.6.0-SelfSigned.pem` | Public Authenticode certificate (PEM format) |
| `SHA256SUMS.txt` | SHA-256 checksums for all release artefacts |
| `INSTALL-CERTIFICATE-GUIDE.md` | Plain-English GUI & PowerShell guide to trust the public certificate |
| `evidence-bundle.json` | Machine-readable build, signature, diff, scan, and hygiene evidence |

---

## Quick Start (Windows)

1. Read [docs/INSTALL-CERTIFICATE-GUIDE.md](docs/INSTALL-CERTIFICATE-GUIDE.md) and install the **public** certificate `Freefall-v0.6.0-SelfSigned.cer` into **Trusted Root Certification Authorities** (and optionally **Trusted Publishers**).
2. Download `Freefall-windows-x64.msi` and `SHA256SUMS.txt` from the `v0.6.0-signed` release.
3. Verify both the SHA-256 hash and the Authenticode signature:
   ```powershell
   Get-FileHash .\Freefall-windows-x64.msi -Algorithm SHA256
   Get-AuthenticodeSignature .\Freefall-windows-x64.msi
   ```
4. Run `Freefall-windows-x64.msi` to install Freefall.

---

## CI/CD Pipeline (`.github/workflows/build-signed-msi.yml`)

The root workflow [`.github/workflows/build-signed-msi.yml`](.github/workflows/build-signed-msi.yml) is preserved on `main`, uses 40-character commit-SHA action pins, enforces minimal per-job permissions, and contains zero expression interpolation inside `run:` blocks:

1. **`build-and-sign-windows` (`windows-latest`, `contents: read`)**
   - Checks out upstream `walidboulanouar/freefall` at `fa158a33c32015ba89e0bc81e23e38678ca09824` and asserts `HEAD`.
   - Validates inputs and workflow action SHA pins (`scripts/validate_inputs.py`), builds and self-signs both `freefall-windows.exe` and `Freefall-windows-x64.msi` (`scripts/build-and-sign-msi.ps1`), verifying private-key/PFX/workspace removal and failing on any residue.
   - Verifies Authenticode (`Get-AuthenticodeSignature` + `signtool verify /pa /v`) on BOTH the MSI and `freefall-windows.exe` and runs Microsoft Defender (`MpCmdRun.exe`) via `scripts/verify-and-scan-msi.ps1`.
   - Compares extracted MSI contents (`msiexec /a`) against upstream `v0.6.0` and verifies PE Authenticode-stripped SHA-256 parity on `freefall-windows.exe` via `scripts/compare-msi-contents.ps1`.
2. **`scan-and-verify-linux` (`ubuntu-latest`, `contents: read`)**
   - Updates ClamAV (`freshclam`) and scans both `Freefall-windows-x64.msi` and its extracted payload (`clamscan`).
   - Runs VirusTotal hash lookup against the rebuilt signed MSI SHA-256 (`scripts/vt_hash_lookup.py`), secret hygiene scan (`scripts/check_secret_hygiene.py`), and renders `data/evidence.json`, `evidence-bundle.json`, and `SHA256SUMS.txt` (`scripts/render_evidence_bundle.py`).
3. **`publish-release-and-verify` (`ubuntu-latest`, `environment: release-publish`, `contents: write`)**
   - Gated behind explicit `workflow_dispatch` (`allow_release_publish=true`) and protected environment approval, using `persist-credentials: false`, and refuses to overwrite an existing `v0.6.0-signed` release tag.
   - Publishes GitHub Release `v0.6.0-signed` with all 6 assets, downloads the live MSI bytes to verify HTTP `200`, size `> 20 MB`, and exact SHA-256 match, and runs `scripts/acceptance_gate.py --root . --strict` as a final fail-closed gate.

---

## Secret Hygiene & Adversarial Reviews

- **Zero private key exposure:** Signing keys are generated ephemerally in the Windows runner's temporary store/directory and deleted in a `finally` block. Only the public `.cer` and `.pem` certificates are exported.
- **Secret hygiene gate:** `scripts/check_secret_hygiene.py` scans the repository and build outputs for private keys, `.pfx`/`.p12`/`.key` files, tokens, passwords, and symlinks.
- **Adversarial reviews:** Three independent reviews—Security Auditor (`reviews/security-auditor.md`), Code Reviewer (`reviews/code-reviewer.md`), and Red-Team Review (`reviews/red-team-review.md`)—are recorded in `data/reviews.json` and surfaced on the trust portal (`index.html`).
