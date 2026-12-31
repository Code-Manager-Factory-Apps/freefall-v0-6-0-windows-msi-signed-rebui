<#
.SYNOPSIS
  Build upstream Freefall v0.6.0 MSI unmodified, sign client + MSI with a
  self-signed (or CI-provided) Code Signing certificate, verify, and purge
  private key material.

.DESCRIPTION
  1. Locates signtool.exe from Windows Kits.
  2. Runs upstream clients/windows/packaging/build-msi.ps1 unmodified.
  3. Captures pre-sign stage file manifest (stage-manifest-presign.json).
  4. Generates an ephemeral 4096-bit RSA self-signed Code Signing certificate in
     RUNNER_TEMP with a CSPRNG password masked via ::add-mask:: (or imports
     optional SIGN_CERT_PFX_B64 + SIGN_CERT_PASSWORD secrets).
  5. Exports ONLY public .cer (DER) and .pem certificates to OutDir.
  6. Signs stage/bin/freefall-windows.exe (SHA-256 + RFC 3161 timestamp fallback).
  7. Repacks Freefall-windows-x64.msi via identical upstream WiX 5.0.2 command.
  8. Signs Freefall-windows-x64.msi (SHA-256 + RFC 3161 timestamp fallback).
  9. Runs upstream check_msi.py (imports, launchers, tables) and check-msi.ps1
     on the final signed MSI.
  10. Purges private key, PFX, and certificate store keys in finally.

.EXAMPLE
  pwsh scripts/build-and-sign-msi.ps1 -UpstreamDir ./upstream -OutDir ./out -Version 0.6.0
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string] $UpstreamDir,

  [Parameter(Mandatory = $true)]
  [string] $OutDir,

  [ValidatePattern('^\d+\.\d+\.\d+$')]
  [string] $Version = "0.6.0",

  [string] $CertSubject = "CN=Freefall v0.6.0 Self-Signed Code Signing",

  [string] $HostPython = "python",

  [string] $WixVersion = "5.0.2"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Find-SignTool {
  $kitRoots = @(
    (Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"),
    (Join-Path $env:ProgramFiles "Windows Kits\10\bin")
  ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }

  $candidates = @()
  foreach ($root in $kitRoots) {
    $found = @(Get-ChildItem -LiteralPath $root -Filter "signtool.exe" -Recurse -File -ErrorAction SilentlyContinue |
      Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' })
    if ($found.Count -gt 0) {
      $candidates += $found
    }
  }

  if ($candidates.Count -gt 0) {
    $best = $candidates | Sort-Object -Property FullName -Descending | Select-Object -First 1
    return $best.FullName
  }

  $appCert = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\App Certification Kit\signtool.exe"
  if ($appCert -and (Test-Path -LiteralPath $appCert)) {
    return $appCert
  }

  $cmd = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
  if ($cmd) {
    return $cmd.Source
  }

  throw "signtool.exe not found in Windows Kits 10 (x64) or PATH"
}

function Get-FileSha256Lower([string] $Path) {
  return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Get-CertSha256Fingerprint([System.Security.Cryptography.X509Certificates.X509Certificate2] $Cert) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $hashBytes = $sha.ComputeHash($Cert.RawData)
    return ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
  } finally {
    $sha.Dispose()
  }
}

function New-CsprngPassword([int] $ByteLength = 32) {
  $bytes = New-Object byte[] $ByteLength
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $rng.GetBytes($bytes)
  } finally {
    $rng.Dispose()
  }
  return [Convert]::ToBase64String($bytes)
}

function Invoke-SignFile {
  param(
    [Parameter(Mandatory = $true)] [string] $SignToolPath,
    [Parameter(Mandatory = $true)] [string] $Thumbprint,
    [Parameter(Mandatory = $true)] [string] $TargetPath,
    [string] $Description = "Freefall"
  )

  $tsaUrls = @(
    "https://timestamp.digicert.com",
    "https://timestamp.sectigo.com",
    "https://timestamp.globalsign.com/tsa/r6advanced1",
    "https://rfc3161.ai.moda"
  )

  foreach ($tsa in $tsaUrls) {
    Write-Host "Signing $(Split-Path -Leaf $TargetPath) with SHA-256 + RFC 3161 TSA ($tsa)..."
    $output = & $SignToolPath sign /s My /sha1 $Thumbprint /fd SHA256 /tr $tsa /td SHA256 /d $Description $TargetPath 2>&1
    if ($LASTEXITCODE -eq 0) {
      return @{
        timestamped = $true
        tsa_url     = $tsa
        output      = ($output | Out-String).Trim()
      }
    }
    Write-Warning "Timestamping with $tsa failed (exit $LASTEXITCODE); trying next TSA..."
  }

  Write-Warning "All RFC 3161 timestamp servers failed; signing without timestamp fallback..."
  $fallbackOut = & $SignToolPath sign /s My /sha1 $Thumbprint /fd SHA256 /d $Description $TargetPath 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw "signtool sign failed for $TargetPath (exit $LASTEXITCODE): $($fallbackOut | Out-String)"
  }
  return @{
    timestamped = $false
    tsa_url     = $null
    output      = ($fallbackOut | Out-String).Trim()
  }
}

function Write-Utf8NoBom([string] $Path, [string] $Content) {
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  [IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

$ResolvedUpstream = (Resolve-Path -LiteralPath $UpstreamDir).Path
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$ResolvedOutDir = (Resolve-Path -LiteralPath $OutDir).Path

$PkgDir = Join-Path $ResolvedUpstream "clients\windows\packaging"
$BuildMsiScript = Join-Path $PkgDir "build-msi.ps1"
$CheckMsiPs1 = Join-Path $PkgDir "check-msi.ps1"
$CheckMsiPy = Join-Path $ResolvedUpstream "scripts\ci\check_msi.py"
$WxsPath = Join-Path $PkgDir "Freefall.wxs"

foreach ($req in @($BuildMsiScript, $CheckMsiPs1, $CheckMsiPy, $WxsPath)) {
  if (-not (Test-Path -LiteralPath $req)) {
    throw "Missing required upstream file: $req"
  }
}

$SignToolPath = Find-SignTool
Write-Host "Using signtool.exe: $SignToolPath"

Write-Host "Running upstream build-msi.ps1 unmodified..."
& $BuildMsiScript -HostPython $HostPython -Version $Version -WixVersion $WixVersion
if ($LASTEXITCODE -ne 0) {
  throw "Upstream build-msi.ps1 failed with exit code $LASTEXITCODE"
}

$PkgOut = Join-Path $PkgDir "out"
$StageDir = Join-Path $PkgOut "stage"
$LicenseRtf = Join-Path $PkgOut "license.rtf"
$ClientExe = Join-Path $StageDir "bin\freefall-windows.exe"
$FreefallLauncher = Join-Path $StageDir "bin\freefall.exe"
$BrainLauncher = Join-Path $StageDir "bin\freefall-brain.exe"

foreach ($req in @($StageDir, $LicenseRtf, $ClientExe, $FreefallLauncher, $BrainLauncher)) {
  if (-not (Test-Path -LiteralPath $req)) {
    throw "Expected upstream build artifact missing: $req"
  }
}

# Capture pre-sign stage manifest
Write-Host "Recording pre-sign stage manifest..."
$StagePrefixLen = $StageDir.TrimEnd('\', '/').Length + 1
$PreSignFiles = @(
  Get-ChildItem -LiteralPath $StageDir -Recurse -File |
    Sort-Object -Property FullName |
    ForEach-Object {
      $rel = $_.FullName.Substring($StagePrefixLen).Replace('\', '/')
      [ordered]@{
        relative_path = $rel
        size_bytes    = [int64]$_.Length
        sha256        = (Get-FileSha256Lower $_.FullName)
      }
    }
)
$PreSignManifest = [ordered]@{
  schema_version = "1.0"
  generated_at   = (Get-Date).ToUniversalTime().ToString("o")
  version        = $Version
  total_files    = $PreSignFiles.Count
  files          = $PreSignFiles
}
$PreSignManifestPath = Join-Path $ResolvedOutDir "stage-manifest-presign.json"
Write-Utf8NoBom -Path $PreSignManifestPath -Content ($PreSignManifest | ConvertTo-Json -Depth 6)

$TempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$TempWorkDir = Join-Path $TempRoot ("freefall-sign-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempWorkDir | Out-Null

$TempPfxPath = Join-Path $TempWorkDir "ephemeral-codesign.pfx"
$StoreThumbprint = $null
$PlainPass = $null
$SecurePass = $null
$CertObj = $null
$IsEphemeral = $true
$Meta = $null
$MetaPath = $null

try {
  $HasPfxB64 = -not [string]::IsNullOrWhiteSpace($env:SIGN_CERT_PFX_B64)
  $HasPfxPass = -not [string]::IsNullOrWhiteSpace($env:SIGN_CERT_PASSWORD)

  if ($HasPfxB64 -xor $HasPfxPass) {
    throw "SIGN_CERT_PFX_B64 and SIGN_CERT_PASSWORD must both be set or both be unset"
  }

  if ($HasPfxB64 -and $HasPfxPass) {
    $IsEphemeral = $false
    Write-Host "::add-mask::$($env:SIGN_CERT_PASSWORD)"
    Write-Host "::add-mask::$($env:SIGN_CERT_PFX_B64)"
    $SecurePass = ConvertTo-SecureString -String $env:SIGN_CERT_PASSWORD -AsPlainText -Force
    [IO.File]::WriteAllBytes($TempPfxPath, [Convert]::FromBase64String($env:SIGN_CERT_PFX_B64))
    $CertObj = Import-PfxCertificate -FilePath $TempPfxPath -CertStoreLocation "Cert:\CurrentUser\My" -Password $SecurePass
    $StoreThumbprint = $CertObj.Thumbprint
    Write-Host "Imported CI signing certificate (thumbprint: $StoreThumbprint)"
  } else {
    $IsEphemeral = $true
    $PlainPass = New-CsprngPassword -ByteLength 32
    Write-Host "::add-mask::$PlainPass"
    $SecurePass = ConvertTo-SecureString -String $PlainPass -AsPlainText -Force
    $PlainPass = $null

    $NotBefore = (Get-Date).AddMinutes(-5)
    $NotAfter = $NotBefore.AddYears(2)
    $CertObj = New-SelfSignedCertificate `
      -Type CodeSigningCert `
      -Subject $CertSubject `
      -KeyAlgorithm RSA `
      -KeyLength 4096 `
      -HashAlgorithm SHA256 `
      -KeyExportPolicy Exportable `
      -NotBefore $NotBefore `
      -NotAfter $NotAfter `
      -CertStoreLocation "Cert:\CurrentUser\My"

    $StoreThumbprint = $CertObj.Thumbprint
    Export-PfxCertificate -Cert $CertObj -FilePath $TempPfxPath -Password $SecurePass | Out-Null
    Write-Host "Generated ephemeral 4096-bit RSA self-signed certificate (thumbprint: $StoreThumbprint)"
  }

  # Export ONLY public .cer (DER) and .pem
  $CerPath = Join-Path $ResolvedOutDir "Freefall-v$Version-SelfSigned.cer"
  $PemPath = Join-Path $ResolvedOutDir "Freefall-v$Version-SelfSigned.pem"
  Export-Certificate -Cert $CertObj -FilePath $CerPath -Type CERT | Out-Null

  $RawCertBytes = $CertObj.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
  $B64Cert = [Convert]::ToBase64String($RawCertBytes, [Base64FormattingOptions]::InsertLineBreaks)
  $PemContent = "-----BEGIN CERTIFICATE-----`n$($B64Cert -replace "`r`n", "`n")`n-----END CERTIFICATE-----`n"
  Write-Utf8NoBom -Path $PemPath -Content $PemContent

  if ((Get-Content -LiteralPath $PemPath -Raw) -match "PRIVATE KEY") {
    throw "Refusing to proceed: public PEM unexpectedly contains PRIVATE KEY"
  }

  # Sign stage/bin/freefall-windows.exe and export a copy for independent verification
  $ClientSignInfo = Invoke-SignFile -SignToolPath $SignToolPath -Thumbprint $StoreThumbprint -TargetPath $ClientExe -Description "Freefall Windows Client"
  $ExportedClientExe = Join-Path $ResolvedOutDir "freefall-windows.exe"
  Copy-Item -LiteralPath $ClientExe -Destination $ExportedClientExe -Force

  # Repack MSI using identical upstream WiX 5.0.2 command
  $ToolsDir = Join-Path $PkgOut ("tools\wix-" + [Uri]::EscapeDataString($WixVersion))
  $WixExe = Join-Path $ToolsDir "wix.exe"
  if (-not (Test-Path -LiteralPath $WixExe)) {
    throw "Expected upstream WiX executable missing: $WixExe"
  }
  $UiExt = "WixToolset.UI.wixext/$WixVersion"
  $SignedMsiPath = Join-Path $ResolvedOutDir "Freefall-windows-x64.msi"

  Write-Host "Repacking signed stage via WiX $WixVersion..."
  Push-Location -LiteralPath $PkgOut
  try {
    & $WixExe build $WxsPath -arch x64 -ext $UiExt `
      -d "Version=$Version" -d "StageDir=$StageDir" -d "LicenseRtf=$LicenseRtf" -o $SignedMsiPath
    if ($LASTEXITCODE -ne 0) {
      throw "WiX repack failed with exit code $LASTEXITCODE"
    }
  } finally {
    Pop-Location
  }

  # Sign Freefall-windows-x64.msi
  $MsiSignInfo = Invoke-SignFile -SignToolPath $SignToolPath -Thumbprint $StoreThumbprint -TargetPath $SignedMsiPath -Description "Freefall $Version Installer"

  # Run upstream checks on the FINAL signed artifacts
  Write-Host "Running upstream check_msi.py (imports, launchers, tables)..."
  & $HostPython -I $CheckMsiPy imports $ClientExe
  if ($LASTEXITCODE -ne 0) { throw "check_msi.py imports failed (exit $LASTEXITCODE)" }

  & $HostPython -I $CheckMsiPy launchers $FreefallLauncher $BrainLauncher
  if ($LASTEXITCODE -ne 0) { throw "check_msi.py launchers failed (exit $LASTEXITCODE)" }

  & $HostPython -I $CheckMsiPy tables $SignedMsiPath
  if ($LASTEXITCODE -ne 0) { throw "check_msi.py tables failed (exit $LASTEXITCODE)" }

  Write-Host "Running upstream check-msi.ps1 on final signed MSI..."
  & $CheckMsiPs1 -Msi $SignedMsiPath -Version $Version

  $Meta = [ordered]@{
    schema_version    = "1.0"
    generated_at      = (Get-Date).ToUniversalTime().ToString("o")
    version           = $Version
    msi_path          = $SignedMsiPath
    msi_filename      = "Freefall-windows-x64.msi"
    msi_size_bytes    = [int64](Get-Item -LiteralPath $SignedMsiPath).Length
    msi_sha256        = (Get-FileSha256Lower $SignedMsiPath)
    client_exe_path   = $ExportedClientExe
    client_exe_sha256 = (Get-FileSha256Lower $ClientExe)
    certificate       = [ordered]@{
      subject            = $CertObj.Subject
      thumbprint_sha1    = $CertObj.Thumbprint.ToLowerInvariant()
      sha256_fingerprint = (Get-CertSha256Fingerprint $CertObj)
      not_before         = $CertObj.NotBefore.ToUniversalTime().ToString("o")
      not_after          = $CertObj.NotAfter.ToUniversalTime().ToString("o")
      algorithm          = "RSA-4096 / SHA256"
      ephemeral          = $IsEphemeral
      public_cer_path    = $CerPath
      public_pem_path    = $PemPath
    }
    signing           = [ordered]@{
      msi_timestamped        = $MsiSignInfo.timestamped
      msi_tsa_url            = $MsiSignInfo.tsa_url
      client_exe_timestamped = $ClientSignInfo.timestamped
      client_exe_tsa_url     = $ClientSignInfo.tsa_url
    }
    checks            = [ordered]@{
      check_msi_imports   = "passed"
      check_msi_launchers = "passed"
      check_msi_tables    = "passed"
      check_msi_ps1       = "passed"
    }
    cleanup           = [ordered]@{
      verified                       = $false
      cert_store_key_removed         = $false
      temp_workspace_removed         = $false
      out_dir_private_key_residue_free = $false
      errors                         = @()
    }
  }
  $MetaPath = Join-Path $ResolvedOutDir "build-sign-meta.json"
  Write-Utf8NoBom -Path $MetaPath -Content ($Meta | ConvertTo-Json -Depth 6)

  Write-Host "Build and sign complete: $SignedMsiPath"
} finally {
  $PlainPass = $null
  $SecurePass = $null
  $CleanupErrors = @()
  $StoreKeyRemoved = $true
  $TempWorkspaceRemoved = $true

  if ($StoreThumbprint) {
    $StoreItem = "Cert:\CurrentUser\My\$StoreThumbprint"
    if (Test-Path -LiteralPath $StoreItem) {
      try {
        Remove-Item -LiteralPath $StoreItem -DeleteKey -Force -ErrorAction Stop
      } catch {
        $StoreKeyRemoved = $false
        $CleanupErrors += "Failed to remove certificate store key ($StoreThumbprint): $($_.Exception.Message)"
      }
      if (Test-Path -LiteralPath $StoreItem) {
        $StoreKeyRemoved = $false
        $CleanupErrors += "Certificate store entry still exists after removal attempt ($StoreThumbprint)."
      }
    }
  }

  if (Test-Path -LiteralPath $TempWorkDir) {
    try {
      Remove-Item -LiteralPath $TempWorkDir -Recurse -Force -ErrorAction Stop
    } catch {
      $TempWorkspaceRemoved = $false
      $CleanupErrors += "Failed to remove temporary signing workspace: $($_.Exception.Message)"
    }
    if (Test-Path -LiteralPath $TempWorkDir) {
      $TempWorkspaceRemoved = $false
      $CleanupErrors += "Temporary signing workspace still exists after removal attempt."
    }
  }

  $OutDirResidue = @(
    Get-ChildItem -LiteralPath $ResolvedOutDir -Recurse -File -ErrorAction SilentlyContinue |
      Where-Object { $_.Extension.ToLowerInvariant() -in @(".pfx", ".p12", ".key") }
  )
  $OutDirResidueFree = ($OutDirResidue.Count -eq 0)
  if (-not $OutDirResidueFree) {
    $CleanupErrors += "Forbidden private-key residue found in output directory: $(($OutDirResidue | ForEach-Object { $_.Name }) -join ', ')"
  }

  $CleanupVerified = ($StoreKeyRemoved -and $TempWorkspaceRemoved -and $OutDirResidueFree -and ($CleanupErrors.Count -eq 0))

  if ($Meta -and $MetaPath) {
    $Meta.cleanup = [ordered]@{
      verified                         = $CleanupVerified
      verified_at                      = (Get-Date).ToUniversalTime().ToString("o")
      cert_store_key_removed           = $StoreKeyRemoved
      temp_workspace_removed           = $TempWorkspaceRemoved
      out_dir_private_key_residue_free = $OutDirResidueFree
      errors                           = @($CleanupErrors)
    }
    Write-Utf8NoBom -Path $MetaPath -Content ($Meta | ConvertTo-Json -Depth 6)
  }

  [GC]::Collect()

  if (-not $CleanupVerified) {
    throw "Private key / workspace cleanup verification failed: $($CleanupErrors -join '; ')"
  }
  Write-Host "Verified removal of certificate store key, temporary signing workspace, and private-key residue."
}
