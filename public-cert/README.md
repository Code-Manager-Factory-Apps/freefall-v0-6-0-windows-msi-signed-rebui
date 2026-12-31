# Public Signing Certificates

Only **public** Authenticode certificates (`.cer` and `.pem`) belong in this directory.

- Expected public certificate filenames for `v0.6.0-signed`:
  - `Freefall-v0.6.0-SelfSigned.cer` (DER-encoded X.509 public certificate)
  - `Freefall-v0.6.0-SelfSigned.pem` (PEM-encoded X.509 public certificate)
- **Never** place private key material (`.pfx`, `.p12`, `.key`) or passphrases in this directory or anywhere in the repository.
- See [docs/INSTALL-CERTIFICATE-GUIDE.md](../docs/INSTALL-CERTIFICATE-GUIDE.md) for Windows GUI and PowerShell import steps.
