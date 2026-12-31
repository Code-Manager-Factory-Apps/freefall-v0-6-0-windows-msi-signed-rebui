# Security Auditor Review

**Verdict: CONDITIONAL — remediate the high-impact findings before treating the release process as security-approved.**

This review examined the Wave 1–2 workflow, MSI scripts, Python tooling, manifest, shared browser utilities, feature modules, and certificate guide. The assessment focuses on how the checked-in pipeline can build, sign, scan, and publish an installer, and on exposure of credentials and trust material.

## Findings

### High — the automatic publish job can replace release assets and push to `main`

**Location:** `.github/workflows/build-signed-msi.yml:254-266, 279-301, 373-389`

The final job receives `contents: write`, checks out with persisted credentials, uploads or clobbers assets on a fixed public release tag, then commits evidence and certificates directly to `main`. Every qualifying push to `main` can reach this job. A compromised workflow/build artifact or an unintended rerun can therefore replace the public MSI and evidence and use the persisted token to update the default branch. The local size/hash check only proves the served MSI matches the file assembled in that run; it does not prevent replacement by a later run.

**Recommendation:** Put publication behind a protected GitHub Environment or an explicitly approved dispatch, serialize and authorize release-tag updates, and avoid persisting checkout credentials in the same job that handles release artifacts. Use a narrowly scoped token and a separately protected evidence update path.

### Medium — certificate private-key cleanup is best-effort and leaves no cleanup result in the evidence

**Location:** `scripts/build-and-sign-msi.ps1:216-218, 357-375`

The `finally` block attempts to remove the certificate-store key and temporary PFX/work directory, but suppresses all removal errors. The workflow can therefore succeed while cleanup failed, and no cleanup status is emitted for the later hygiene scan (which scans the repository and selected output JSON, not the runner temp directory or certificate store). This matters especially when optional persistent signing secrets are used.

**Recommendation:** Record cleanup success/failure without exposing secret values, fail the job when key removal fails, and scope the signing job to an ephemeral runner that is destroyed after the job.

## Threat-category assessment

| Category | Status | Notes |
|---|---|---|
| malware/trojan logic | assessed | No independent payload or download execution was found in the repository tooling; the build intentionally invokes the pinned upstream packaging scripts and generated installer. |
| supply-chain tampering | assessed | Upstream commit and GitHub Action SHAs are pinned (`.github/workflows/build-signed-msi.yml:51-58`; `data/upstream-manifest.json:19-23`). The privileged overwrite path is the finding above. |
| credential exfiltration | assessed | VT key is passed only to the lookup step (`.github/workflows/build-signed-msi.yml:198-204`); signing material is masked and temporary by design (`scripts/build-and-sign-msi.ps1:231-263`). Cleanup is best-effort as noted. |
| prompt injection | assessed | Repository data is parsed as JSON and browser content is inserted as text; no instruction-bearing repository content is evaluated as a command by the reviewed tools. |
| privacy/data breach | assessed | The workflow publishes a public certificate and build evidence. I found no intentional upload of private signing material; release permissions still warrant the control noted above. |
| unnecessary network or shell commands | assessed | Network calls serve upstream MSI retrieval, timestamping, VT lookup, and public release verification. They are relevant to the stated pipeline; publication privileges are broader-impact than read-only calls. |

## Scope inspected

`.github/workflows/build-signed-msi.yml`; `scripts/build-and-sign-msi.ps1`; `scripts/verify-and-scan-msi.ps1`; `scripts/compare-msi-contents.ps1`; `scripts/validate_inputs.py`; `scripts/vt_hash_lookup.py`; `scripts/check_secret_hygiene.py`; `scripts/render_evidence_bundle.py`; `scripts/acceptance_gate.py`; `scripts/run_release_pipeline.py`; `data/upstream-manifest.json`; `shared/dom.js`; `shared/format.js`; `shared/data-loader.js`; `features/downloads/downloads.js`; `features/trust-guide/trust-guide.js`; `features/evidence/evidence.js`; `features/reviews/reviews.js`; `docs/INSTALL-CERTIFICATE-GUIDE.md`.
