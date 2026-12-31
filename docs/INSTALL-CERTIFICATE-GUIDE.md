# How to Trust the Freefall v0.6.0 Self-Signed Certificate

Freefall v0.6.0 (`Freefall-windows-x64.msi`) is a 1:1 Windows rebuild of upstream [`walidboulanouar/freefall`](https://github.com/walidboulanouar/freefall) tag `v0.6.0` (commit `fa158a33c32015ba89e0bc81e23e38678ca09824`), signed with a **self-signed Authenticode certificate** instead of a paid commercial Certificate Authority (CA) certificate.

Because the certificate is self-signed, Windows does not trust it by default.

> **Security Warning — Verify Fingerprints Out of Band First:**
> - **Never** import a self-signed certificate into `Trusted Root Certification Authorities` without first verifying its **SHA-1 thumbprint** and **SHA-256 fingerprint** through an independent channel (not solely from the same page where you downloaded the `.msi` or `.cer`).
> - Adding a certificate to `Trusted Root Certification Authorities` grants it broad root-level trust on your system (prefer `CurrentUser` over `LocalMachine` when you only need single-user trust, and remove it after verification if you do not want ongoing trust).
> - Only the public certificate (`.cer` / `.pem`) is ever published or installed. **Never** import a `.pfx`, `.p12`, or private key file.

## Published Signer Identity

- **Status:** Pending verified Windows signing run (no public `.cer`/`.pem` or signer fingerprint is published yet).
- **Expected Subject:** `CN=Freefall v0.6.0 Self-Signed Code Signing`
- **SHA-1 Thumbprint:** *Pending Windows signing run (recorded in `evidence-bundle.json` and the verification portal once published)*
- **SHA-256 Fingerprint:** *Pending Windows signing run (recorded in `evidence-bundle.json` and the verification portal once published)*

---

## Step 1: Download & Inspect the Public Certificate Before Installing

Once the `v0.6.0-signed` GitHub Release is published, download:
- `Freefall-v0.6.0-SelfSigned.cer` (public certificate)
- `Freefall-windows-x64.msi` (signed Windows installer)
- `SHA256SUMS.txt` (transfer-integrity checksums for the release assets)
- `evidence-bundle.json` (signed build, signature transcripts, upstream diff, and scan evidence)

Inspect the downloaded certificate's SHA-1 thumbprint and SHA-256 fingerprint locally **before** importing it:

```powershell
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path .\Freefall-v0.6.0-SelfSigned.cer).Path)
$cert.Subject
$cert.Thumbprint
Get-FileHash .\Freefall-v0.6.0-SelfSigned.cer -Algorithm SHA256
Get-FileHash .\Freefall-windows-x64.msi -Algorithm SHA256
```

Confirm both fingerprints against an independently obtained reference and compare the file hashes against `SHA256SUMS.txt`. Do **not** proceed if any fingerprint or hash disagrees.

---

## Step 2: Install the Public Certificate

Choose **either** the Windows GUI method or the PowerShell method below.

### Option A: Windows GUI (Certificate Import Wizard)

1. Double-click `Freefall-v0.6.0-SelfSigned.cer`.
2. In the Certificate window, click **Install Certificate...**.
3. Choose the store location:
   - **Local Machine** (recommended if you have Administrator rights, applies to all users), or
   - **Current User** (no Administrator rights required).
   Click **Next**.
4. Select **Place all certificates in the following store**, then click **Browse...**.
5. Select **Trusted Root Certification Authorities**, click **OK**, then click **Next**.
6. Click **Finish**.
7. When Windows shows a security warning asking if you want to install the certificate, verify the thumbprint matches the published evidence and click **Yes**.
8. *(Optional, recommended for MSI publisher trust)* Repeat steps 1–7 and place the certificate in **Trusted Publishers** as well.

### Option B: PowerShell

Open PowerShell **as Administrator** (for `LocalMachine`) or as a normal user (replace `LocalMachine` with `CurrentUser`):

```powershell
# Trust the self-signed certificate as a root authority and publisher
Import-Certificate -FilePath .\Freefall-v0.6.0-SelfSigned.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath .\Freefall-v0.6.0-SelfSigned.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
```

If you do not have Administrator privileges, use `CurrentUser` instead:

```powershell
Import-Certificate -FilePath .\Freefall-v0.6.0-SelfSigned.cer -CertStoreLocation Cert:\CurrentUser\Root
Import-Certificate -FilePath .\Freefall-v0.6.0-SelfSigned.cer -CertStoreLocation Cert:\CurrentUser\TrustedPublisher
```

---

## Step 3: Verify the MSI Signature and Install

Before running the installer, confirm that Windows reports the Authenticode signature as `Valid`:

```powershell
Get-AuthenticodeSignature .\Freefall-windows-x64.msi | Format-List Status, StatusMessage, SignerCertificate
```

You should see `Status : Valid`. Once verified, double-click `Freefall-windows-x64.msi` (or run `msiexec /i .\Freefall-windows-x64.msi`) to install Freefall.

---

## How to Remove the Certificate Later

If you ever want to remove trust for this certificate:

- **GUI:** Press `Win + R`, run `certlm.msc` (for Local Machine) or `certmgr.msc` (for Current User), look under **Trusted Root Certification Authorities → Certificates** and **Trusted Publishers → Certificates**, right-click the Freefall self-signed certificate, and click **Delete**.
- **PowerShell:** Run with the matching thumbprint from `evidence-bundle.json`:
  ```powershell
  Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher |
    Where-Object { $_.Subject -like "*Freefall*" } |
    Remove-Item
  ```
