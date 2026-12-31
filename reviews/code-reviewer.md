# Code Reviewer Review

**Verdict: CHANGES REQUIRED — the client signature is not verified by the workflow, and input validation does not bind workflow action references to the pinned manifest.**

I reviewed the Wave 1–2 source and workflow for correctness and security-relevant behavior. Findings below are tied to the checked-in line numbers.

## Findings

### Medium — input validation does not check the action pins used by the workflow

**Location:** `scripts/check_secret_hygiene.py:15-20, 74-77`; examples: `scripts/vt_hash_lookup.py:32`, `scripts/build-and-sign-msi.ps1:224-225`

The validator compares action digests in `data/upstream-manifest.json` against constants (`scripts/validate_inputs.py:23-28, 103-112`), but it does not parse or compare the `uses:` references in `.github/workflows/build-signed-msi.yml`. The workflow currently uses the expected pins, but a workflow-only change can drift from the reviewed manifest while validation still passes.

**Recommendation:** Parse workflow action references during validation and require their repository names and full commit SHAs to match the pinned manifest.

### High — the workflow signs the client executable but does not verify its signature

**Location:** `scripts/build-and-sign-msi.ps1:279-280`; `.github/workflows/build-signed-msi.yml:92-99`; `scripts/verify-and-scan-msi.ps1:10-22`

The build script signs `freefall-windows.exe`, and the verification script exposes `-ClientExePath`, but the workflow invokes the verifier without that parameter. As a result, evidence only covers the MSI; the claimed signed client executable is never checked with either PowerShell Authenticode or signtool. This leaves an explicit signed-before-packaging artifact outside the recorded verification.

**Recommendation:** Preserve or export the exact signed client executable from the Windows job, pass it to `verify-and-scan-msi.ps1`, and make missing client verification a failure when the build script signs it.

### Medium — release `SHA256SUMS.txt` does not provide an independent trust anchor

**Location:** `scripts/render_evidence_bundle.py:88-100`; `.github/workflows/build-signed-msi.yml:279-301, 358-370`

The checksum list is generated from files written by the same run and uploaded to the same mutable GitHub release. The later downloaded MSI is compared with the just-built local MSI, which is useful for transfer integrity but does not independently establish that either one is the expected upstream payload or a reproducible build. The current checksum name can be read as stronger provenance than it provides.

**Recommendation:** Include an explicit upstream payload comparison and reproducible-build/provenance result in the evidence, and describe this checksum as an integrity check for release assets rather than an independent authenticity proof.

## Threat-category assessment

| Category | Status | Notes |
|---|---|---|
| malware/trojan logic | assessed | No extra payload injection was found in the reviewed scripts; MSI file parity is checked by the PowerShell comparison script. |
| supply-chain tampering | assessed | Action SHAs and upstream commit are pinned; release artifact checks still need the independent provenance distinction above. |
| credential exfiltration | assessed | No unexpected credential transmission was found; the pre-release hygiene check passed. |
| prompt injection | assessed | `shared/dom.js` uses `textContent` and text nodes; the JSON-driven UI does not parse untrusted strings as HTML. |
| privacy/data breach | assessed | Evidence includes hashes, scan metadata, and certificate identity; no user telemetry or personal data collection is present in the reviewed scope. |
| unnecessary network or shell commands | assessed | Calls are tied to build, scan, and publish behavior. The verifier omission is a correctness gap rather than an unexplained command. |

## Scope inspected

`.github/workflows/build-signed-msi.yml`; `scripts/build-and-sign-msi.ps1`; `scripts/verify-and-scan-msi.ps1`; `scripts/compare-msi-contents.ps1`; `scripts/validate_inputs.py`; `scripts/vt_hash_lookup.py`; `scripts/check_secret_hygiene.py`; `scripts/render_evidence_bundle.py`; `scripts/acceptance_gate.py`; `scripts/run_release_pipeline.py`; `data/upstream-manifest.json`; `shared/dom.js`; `shared/format.js`; `shared/data-loader.js`; `features/downloads/downloads.js`; `features/trust-guide/trust-guide.js`; `features/evidence/evidence.js`; `features/reviews/reviews.js`; `docs/INSTALL-CERTIFICATE-GUIDE.md`.
