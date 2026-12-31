<#
.SYNOPSIS
  Verify Authenticode signatures on the signed Freefall MSI (and optional
  client executable) against ONLY the public .cer certificate, record SHA-256,
  and run Microsoft Defender (MpCmdRun.exe).

.EXAMPLE
  pwsh scripts/verify-and-scan-msi.ps1 -MsiPath out/Freefall-windows-x64.msi -CertPath out/Freefall-v0.6.0-SelfSigned.cer -OutJson out/windows-verify.json
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string] $MsiPath,

  [Parameter(Mandatory = $true)]
  [string] $CertPath,

  [Parameter(Mandatory = $true)]
  [string] $OutJson,

  [Parameter(Mandatory = $true)]
  [string] $ClientExePath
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

function Find-MpCmdRun {
  $candidates = @()

  $defenderDir = Join-Path $env:ProgramFiles "Windows Defender\MpCmdRun.exe"
  if ($defenderDir -and (Test-Path -LiteralPath $defenderDir)) {
    $candidates += $defenderDir
  }

  $platformRoot = Join-Path $env:ProgramData "Microsoft\Windows Defender\Platform"
  if ($platformRoot -and (Test-Path -LiteralPath $platformRoot)) {
    $platformExes = @(Get-ChildItem -LiteralPath $platformRoot -Filter "MpCmdRun.exe" -Recurse -File -ErrorAction SilentlyContinue |
      Sort-Object -Property FullName -Descending)
    foreach ($exe in $platformExes) {
      $candidates += $exe.FullName
    }
  }

  if ($candidates.Count -gt 0) {
    return $candidates[0]
  }

  $cmd = Get-Command "MpCmdRun.exe" -ErrorAction SilentlyContinue
  if ($cmd) {
    return $cmd.Source
  }

  return $null
}

function Get-FileSha256Lower([string] $Path) {
  return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Invoke-VerifyTarget {
  param(
    [Parameter(Mandatory = $true)] [string] $TargetPath,
    [Parameter(Mandatory = $true)] [string] $SignToolPath,
    [Parameter(Mandatory = $true)] [string] $ExpectedThumbprint
  )

  $sig = Get-AuthenticodeSignature -LiteralPath $TargetPath
  $authOut = ($sig | Format-List * | Out-String).Trim()

  $signToolOutLines = & $SignToolPath verify /pa /v $TargetPath 2>&1
  $signToolExit = $LASTEXITCODE
  $signToolOut = ($signToolOutLines | Out-String).Trim()

  $signerSubject = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
  $signerThumb = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint.ToLowerInvariant() } else { $null }
  $timestamped = ($null -ne $sig.TimeStamperCertificate)

  $thumbMatch = ($signerThumb -eq $ExpectedThumbprint.ToLowerInvariant())
  $hasTranscripts = (-not [string]::IsNullOrWhiteSpace($authOut)) -and (-not [string]::IsNullOrWhiteSpace($signToolOut))
  $valid = ($sig.Status -eq "Valid") -and ($signToolExit -eq 0) -and $thumbMatch -and $hasTranscripts

  return [ordered]@{
    valid                   = $valid
    authenticode_status     = [string]$sig.Status
    signer_subject          = $signerSubject
    thumbprint              = $signerThumb
    thumbprint_matches_cert = $thumbMatch
    timestamped             = $timestamped
    get_authenticode_output = $authOut
    signtool_verify_exit    = $signToolExit
    signtool_verify_output  = $signToolOut
  }
}

function Write-Utf8NoBom([string] $Path, [string] $Content) {
  $parent = Split-Path -Parent $Path
  if ($parent) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
  }
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  [IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

$ResolvedMsi = (Resolve-Path -LiteralPath $MsiPath).Path
$ResolvedCert = (Resolve-Path -LiteralPath $CertPath).Path
$SignToolPath = Find-SignTool

# Ensure ONLY the public .cer is trusted (never a PFX or private key)
$CertBytes = [IO.File]::ReadAllBytes($ResolvedCert)
$PublicCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$CertBytes)
$ExpectedThumbprint = $PublicCert.Thumbprint.ToLowerInvariant()

$TempDir = Join-Path ([IO.Path]::GetTempPath()) ("freefall-verify-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
$RootStorePath = "Cert:\LocalMachine\Root\$($PublicCert.Thumbprint)"
$ImportedToRoot = $false

try {
  if (-not (Test-Path -LiteralPath $RootStorePath)) {
    Write-Host "MARK: trusting public cert in LocalMachine Root via certutil"
    & certutil.exe -addstore -f Root $ResolvedCert | Out-Null
    Write-Host "MARK: certutil done exit $LASTEXITCODE"
    if ($LASTEXITCODE -ne 0) { throw "certutil failed to trust public certificate in LocalMachine Root (exit $LASTEXITCODE)" }
    $ImportedToRoot = $true
    Write-Host "Temporarily trusted public certificate $($PublicCert.Thumbprint) in Cert:\LocalMachine\Root"
  }

  Write-Host "MARK: verifying MSI signature"
  $MsiVerify = Invoke-VerifyTarget -TargetPath $ResolvedMsi -SignToolPath $SignToolPath -ExpectedThumbprint $ExpectedThumbprint
  $MsiSha256 = Get-FileSha256Lower $ResolvedMsi
  $MsiSize = [int64](Get-Item -LiteralPath $ResolvedMsi).Length

  Write-Host "MARK: MSI verify done status=$($MsiVerify.authenticode_status) signtool=$($MsiVerify.signtool_verify_exit)"
  $ResolvedClient = (Resolve-Path -LiteralPath $ClientExePath).Path
  $ClientVerify = Invoke-VerifyTarget -TargetPath $ResolvedClient -SignToolPath $SignToolPath -ExpectedThumbprint $ExpectedThumbprint
  $ClientVerifyResult = [ordered]@{
    signed                  = $true
    sha256                  = (Get-FileSha256Lower $ResolvedClient)
    valid                   = $ClientVerify.valid
    authenticode_status     = $ClientVerify.authenticode_status
    signer_subject          = $ClientVerify.signer_subject
    thumbprint              = $ClientVerify.thumbprint
    thumbprint_matches_cert = $ClientVerify.thumbprint_matches_cert
    timestamped             = $ClientVerify.timestamped
    get_authenticode_output = $ClientVerify.get_authenticode_output
    signtool_verify_exit    = $ClientVerify.signtool_verify_exit
    signtool_verify_output  = $ClientVerify.signtool_verify_output
  }

  Write-Host "MARK: client verify done status=$($ClientVerify.authenticode_status) signtool=$($ClientVerify.signtool_verify_exit)"
  # Run Microsoft Defender (MpCmdRun.exe)
  $MpCmdRun = Find-MpCmdRun
  Write-Host "MARK: MpCmdRun=$MpCmdRun"
  if ($MpCmdRun) {
    $EngineVersion = $null
    try {
      $mpStatus = Get-MpComputerStatus -ErrorAction Stop
      if ($mpStatus -and $mpStatus.AMEngineVersion) {
        $EngineVersion = "$($mpStatus.AMEngineVersion) (sig $($mpStatus.AntivirusSignatureVersion))"
      }
    } catch {
      $EngineVersion = $null
    }

    Write-Host "MARK: starting Defender scan"
    Write-Host "Running Microsoft Defender scan via $MpCmdRun (300s cap)..."
    $mpOutFile = Join-Path $TempDir "defender-out.txt"
    $mpErrFile = Join-Path $TempDir "defender-err.txt"
    $mpProc = Start-Process -FilePath $MpCmdRun -ArgumentList @("-Scan", "-ScanType", "3", "-File", $ResolvedMsi, "-DisableRemediation") -PassThru -NoNewWindow -RedirectStandardOutput $mpOutFile -RedirectStandardError $mpErrFile
    if (-not $mpProc.WaitForExit(300000)) {
      try { $mpProc.Kill() } catch {}
      $mpExit = 124
    } else {
      $mpExit = $mpProc.ExitCode
    }
    Write-Host "MARK: Defender finished exit $mpExit"
    $mpOut = (((Get-Content -LiteralPath $mpOutFile -Raw -ErrorAction SilentlyContinue) + "`n" + (Get-Content -LiteralPath $mpErrFile -Raw -ErrorAction SilentlyContinue)) | Out-String).Trim()

    $scanStatus = if ($mpExit -eq 0) {
      "pass"
    } elseif ($mpExit -eq 2) {
      "fail"
    } else {
      "not_available"
    }
    $scanSummary = if ($mpExit -eq 0) {
      "Microsoft Defender scan completed cleanly (exit 0, no threats found)."
    } elseif ($mpExit -eq 2) {
      "Microsoft Defender detected a threat (exit 2)."
    } else {
      "MpCmdRun.exe exited with code $mpExit."
    }

    $DefenderScan = [ordered]@{
      tool           = "Microsoft Defender (MpCmdRun.exe)"
      status         = $scanStatus
      engine_version = $EngineVersion
      summary        = $scanSummary
      reason         = if ($scanStatus -eq "not_available") { "MpCmdRun.exe exited with unexpected code $mpExit" } else { $null }
      raw_output     = $mpOut
      exit_code      = $mpExit
    }
  } else {
    $DefenderScan = [ordered]@{
      tool           = "Microsoft Defender (MpCmdRun.exe)"
      status         = "not_available"
      engine_version = $null
      summary        = "MpCmdRun.exe was not found on this runner."
      reason         = "MpCmdRun.exe not present in Windows Defender directories or PATH"
      raw_output     = ""
      exit_code      = $null
    }
  }

  $Result = [ordered]@{
    schema_version = "1.0"
    verified_at    = (Get-Date).ToUniversalTime().ToString("o")
    msi_path       = $ResolvedMsi
    msi_size_bytes = $MsiSize
    msi_sha256     = $MsiSha256
    certificate    = [ordered]@{
      path            = $ResolvedCert
      subject         = $PublicCert.Subject
      thumbprint_sha1 = $ExpectedThumbprint
    }
    signatures     = [ordered]@{
      msi        = $MsiVerify
      client_exe = $ClientVerifyResult
    }
    defender_scan  = $DefenderScan
  }

  Write-Host "MARK: writing report"
  $OutJsonAbs = [IO.Path]::GetFullPath($OutJson)
  Write-Utf8NoBom -Path $OutJsonAbs -Content ($Result | ConvertTo-Json -Depth 6)
  Write-Host "Wrote verification & scan report to $OutJsonAbs"

  if (-not $MsiVerify.valid) {
    throw "MSI Authenticode verification failed (status=$($MsiVerify.authenticode_status), signtool_exit=$($MsiVerify.signtool_verify_exit))"
  }
  if ($ClientVerifyResult.signed -and (-not $ClientVerifyResult.valid)) {
    throw "Client executable Authenticode verification failed (status=$($ClientVerifyResult.authenticode_status), signtool_exit=$($ClientVerifyResult.signtool_verify_exit))"
  }
  if ($DefenderScan.status -eq "fail") {
    throw "Microsoft Defender detected a threat in $ResolvedMsi"
  }
} finally {
  if ($ImportedToRoot -and (Test-Path -LiteralPath $RootStorePath)) {
    Remove-Item -LiteralPath $RootStorePath -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $RootStorePath) {
      throw "Failed to remove temporary trust entry from Cert:\LocalMachine\Root."
    }
    Write-Host "Verified removal of temporary trust entry from Cert:\LocalMachine\Root."
  }
}
