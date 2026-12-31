# Adversarial Red-Team Review

**Verdict: NOT READY FOR UNQUALIFIED PUBLIC RELEASE — the trust bootstrap and release controls leave avoidable room for substitution.**

I reviewed the Wave 1–2 source from an attacker’s perspective, focusing on a malicious or replaced release asset, compromised build output, and a user following the published trust instructions.

## Findings

### High — the certificate guide asks users to create broad root trust before checking the installer

**Location:** `docs/INSTALL-CERTIFICATE-GUIDE.md:29-45, 49-62, 66-74`

The guide’s primary sequence is to import the self-signed certificate into `Trusted Root Certification Authorities`, then verify the MSI. A self-signed certificate has no independent CA chain; installing it as a root gives it broad trust on that machine. The guide says to compare the thumbprint with published evidence, but does not require checking that identity through a separate trusted channel before installation. If the release page or repository is replaced, an attacker can replace both certificate and displayed fingerprint, then the later signature check can report `Valid` for the attacker’s installer.

**Recommendation:** Make out-of-band thumbprint verification a prerequisite, explain the breadth of Root trust, and present `TrustedPublisher` as the narrower first choice where Windows installation behavior permits it. Include a detached, independently distributed fingerprint reference.

### High — release publication is mutable and automatically privileged

**Location:** `.github/workflows/build-signed-msi.yml:254-266, 279-301, 373-389`

On a push-triggered run, the publish job can clobber assets at `v0.6.0-signed` and push directly to `main` with a persisted checkout token. The red-team path is a malicious or compromised main-branch change, or a compromised build artifact that reaches publication: it can replace the installer and matching evidence at the canonical tag without a separate human approval step. Hash comparison within that run will still pass because the same job compares the published file with its own local artifact.

**Recommendation:** Require a protected environment approval for release/tag mutation, make release tags immutable after publication, and separate artifact build from the job holding branch-write credentials.

## Threat-category assessment

| Category | Status | Notes |
|---|---|---|
| malware/trojan logic | assessed | The main substitution path is mutable publication, described above; no additional hidden payload behavior was identified in checked-in scripts. |
| supply-chain tampering | assessed | Pinned upstream and action revisions reduce fetch drift; compromised branch/build permissions and same-run artifact comparison remain the key concern. |
| credential exfiltration | assessed | VT key is scoped to the lookup step. Publish token access is intentionally present in the release job and protected by job permissions/checkout setup. |
| prompt injection | assessed | Repository-provided strings are generally treated as data. The build executes the pinned upstream packaging script, so its trust rests on the pinned upstream commit. |
| privacy/data breach | assessed | Public evidence does not intentionally contain private signing material. The certificate guide could cause users to trust a substituted root certificate if its identity is not checked independently. |
| unnecessary network or shell commands | assessed | Network destinations are mostly tied to documented work; `scripts/build-and-sign-msi.ps1:112-140` contacts four timestamp services over plain HTTP, which enables an on-path party to disrupt timestamping and select fallback behavior (though the signature remains locally generated). |

## Scope inspected

`.github/workflows/build-signed-msi.yml`; `scripts/build-and-sign-msi.ps1`; `scripts/verify-and-scan-msi.ps1`; `scripts/compare-msi-contents.ps1`; `scripts/validate_inputs.py`; `scripts/vt_hash_lookup.py`; `scripts/check_secret_hygiene.py`; `scripts/render_evidence_bundle.py`; `scripts/acceptance_gate.py`; `scripts/run_release_pipeline.py`; `data/upstream-manifest.json`; `shared/dom.js`; `shared/format.js`; `shared/data-loader.js`; `features/downloads/downloads.js`; `features/trust-guide/trust-guide.js`; `features/evidence/evidence.js`; `features/reviews/reviews.js`; `docs/INSTALL-CERTIFICATE-GUIDE.md`.
