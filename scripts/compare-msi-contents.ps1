<#
.SYNOPSIS
  Extract the signed Freefall MSI and the SHA-256-verified upstream v0.6.0 MSI
  via msiexec /a and emit a file-parity diff JSON report.

.EXAMPLE
  pwsh scripts/compare-msi-contents.ps1 -SignedMsi out/Freefall-windows-x64.msi -UpstreamMsiUrl https://github.com/walidboulanouar/freefall/releases/download/v0.6.0/Freefall-windows-x64.msi -UpstreamSha256 6795e48baee6554bd25886a5c4e91b0bb867da5b51d295b5095bde0b54660b4a -OutJson out/content-diff.json
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string] $SignedMsi,

  [Parameter(Mandatory = $true)]
  [string] $UpstreamMsiUrl,

  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[0-9a-fA-F]{64}$')]
  [string] $UpstreamSha256,

  [Parameter(Mandatory = $true)]
  [string] $OutJson,

  [string] $PreSignManifest = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Get-FileSha256Lower([string] $Path) {
  return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Get-PeAuthenticodeStrippedSha256([string] $Path) {
  # Parse the PE header and hash the executable image with ONLY the PE CheckSum,
  # Security Directory entry, and trailing EOF WIN_CERTIFICATE table excluded.
  # Any modification to code, sections, resources, or imports changes this hash.
  $bytes = [IO.File]::ReadAllBytes($Path)
  if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
    throw "Not a valid PE file (missing MZ header): $Path"
  }
  $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
  if ($peOffset -lt 0 -or ($peOffset + 24) -gt $bytes.Length) {
    throw "Invalid PE header offset in $Path"
  }
  if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
    throw "Missing PE signature in $Path"
  }

  $optOffset = $peOffset + 24
  $magic = [BitConverter]::ToUInt16($bytes, $optOffset)
  if ($magic -eq 0x10B) {
    $dataDirOffset = $optOffset + 96
  } elseif ($magic -eq 0x20B) {
    $dataDirOffset = $optOffset + 112
  } else {
    throw "Unsupported PE optional header magic 0x$($magic.ToString('X')) in $Path"
  }

  $checksumOffset = $optOffset + 64
  $secDirOffset = $dataDirOffset + (4 * 8)
  if (($secDirOffset + 8) -gt $bytes.Length) {
    throw "PE security directory entry out of bounds in $Path"
  }

  $secFileOffset = [BitConverter]::ToUInt32($bytes, $secDirOffset)
  $secSize = [BitConverter]::ToUInt32($bytes, $secDirOffset + 4)

  $contentLength = $bytes.Length
  if ($secSize -gt 0) {
    if ($secFileOffset -eq 0 -or ([int64]$secFileOffset + [int64]$secSize) -ne [int64]$bytes.Length) {
      throw "Authenticode certificate table in $Path is not strictly at EOF (offset=$secFileOffset, size=$secSize, len=$($bytes.Length))"
    }
    $contentLength = [int]$secFileOffset
  }

  $normalized = New-Object byte[] $contentLength
  [Array]::Copy($bytes, 0, $normalized, 0, $contentLength)
  for ($i = 0; $i -lt 4; $i++) { $normalized[$checksumOffset + $i] = 0 }
  for ($i = 0; $i -lt 8; $i++) { $normalized[$secDirOffset + $i] = 0 }

  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $hashBytes = $sha.ComputeHash($normalized)
    return ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
  } finally {
    $sha.Dispose()
  }
}

function Invoke-MsiAdminExtract {
  param(
    [Parameter(Mandatory = $true)] [string] $MsiPath,
    [Parameter(Mandatory = $true)] [string] $TargetDir
  )

  New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
  $resolvedTarget = (Resolve-Path -LiteralPath $TargetDir).Path
  $argString = "/a `"$MsiPath`" /qn TARGETDIR=`"$resolvedTarget`""
  $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList $argString -Wait -PassThru -NoNewWindow
  if ($proc.ExitCode -notin @(0, 3010)) {
    throw "msiexec /a failed for $MsiPath with exit code $($proc.ExitCode)"
  }
}

function Get-ExtractedInventory([string] $RootDir) {
  $resolvedRoot = (Resolve-Path -LiteralPath $RootDir).Path.TrimEnd('\', '/')
  $prefixLen = $resolvedRoot.Length + 1
  $map = @{}

  $files = @(Get-ChildItem -LiteralPath $resolvedRoot -Recurse -File | Sort-Object -Property FullName)
  foreach ($file in $files) {
    $rel = $file.FullName.Substring($prefixLen).Replace('\', '/')
    # msiexec /a copies the MSI database itself into the root of TARGETDIR;
    # exclude that top-level administrative stub from payload file parity.
    if ($rel -notmatch '/' -and $rel -match '\.msi$') {
      continue
    }
    $map[$rel] = [ordered]@{
      relative_path = $rel
      size_bytes    = [int64]$file.Length
      sha256        = (Get-FileSha256Lower $file.FullName)
    }
  }

  return $map
}

function Write-Utf8NoBom([string] $Path, [string] $Content) {
  $parent = Split-Path -Parent $Path
  if ($parent) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
  }
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  [IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

$ResolvedSignedMsi = (Resolve-Path -LiteralPath $SignedMsi).Path
$ExpectedSha = $UpstreamSha256.ToLowerInvariant()

$TempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$WorkDir = Join-Path $TempRoot ("freefall-diff-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

try {
  $UpstreamMsiPath = Join-Path $WorkDir "upstream-v0.6.0.msi"
  Write-Host "Downloading upstream MSI from $UpstreamMsiUrl..."
  Invoke-WebRequest -Uri $UpstreamMsiUrl -OutFile $UpstreamMsiPath -UseBasicParsing

  $ActualUpstreamSha = Get-FileSha256Lower $UpstreamMsiPath
  if ($ActualUpstreamSha -ne $ExpectedSha) {
    throw "Upstream MSI SHA-256 mismatch: got $ActualUpstreamSha, expected $ExpectedSha"
  }
  Write-Host "Verified upstream MSI SHA-256: $ActualUpstreamSha"

  $SignedExtractDir = Join-Path $WorkDir "signed-extract"
  $UpstreamExtractDir = Join-Path $WorkDir "upstream-extract"

  Write-Host "Extracting signed MSI via msiexec /a..."
  Invoke-MsiAdminExtract -MsiPath $ResolvedSignedMsi -TargetDir $SignedExtractDir

  Write-Host "Extracting upstream MSI via msiexec /a..."
  Invoke-MsiAdminExtract -MsiPath $UpstreamMsiPath -TargetDir $UpstreamExtractDir

  $SignedMap = Get-ExtractedInventory $SignedExtractDir
  $UpstreamMap = Get-ExtractedInventory $UpstreamExtractDir

  $PreSignByPath = @{}
  if (-not [string]::IsNullOrWhiteSpace($PreSignManifest)) {
    $preSignObj = Get-Content -LiteralPath $PreSignManifest -Raw | ConvertFrom-Json
    foreach ($entry in @($preSignObj.files)) {
      $PreSignByPath[$entry.relative_path] = $entry
    }
  }

  $AddedFiles = @()
  $RemovedFiles = @()
  $ModifiedFiles = @()
  $ExtractedFiles = @()
  $UnexpectedModified = @()
  $ClientSigningOnlyVerified = $false
  $ClientPeVerification = $null

  $AllKeys = @($SignedMap.Keys + $UpstreamMap.Keys | Select-Object -Unique | Sort-Object)
  foreach ($key in $AllKeys) {
    $inSigned = $SignedMap.ContainsKey($key)
    $inUpstream = $UpstreamMap.ContainsKey($key)

    if ($inSigned) {
      $ExtractedFiles += $SignedMap[$key]
    }

    if ($inSigned -and (-not $inUpstream)) {
      $AddedFiles += $key
    } elseif ((-not $inSigned) -and $inUpstream) {
      $RemovedFiles += $key
    } elseif ($SignedMap[$key].sha256 -ne $UpstreamMap[$key].sha256) {
      $entry = [ordered]@{
        relative_path   = $key
        upstream_sha256 = $UpstreamMap[$key].sha256
        signed_sha256   = $SignedMap[$key].sha256
        upstream_size   = $UpstreamMap[$key].size_bytes
        signed_size     = $SignedMap[$key].size_bytes
      }

      if ($key -match '(^|/)bin/freefall-windows\.exe$') {
        $signedExeFull = Join-Path $SignedExtractDir ($key.Replace('/', '\'))
        $upstreamExeFull = Join-Path $UpstreamExtractDir ($key.Replace('/', '\'))
        $signedStripped = Get-PeAuthenticodeStrippedSha256 $signedExeFull
        $upstreamStripped = Get-PeAuthenticodeStrippedSha256 $upstreamExeFull
        $preSignSha = if ($PreSignByPath.ContainsKey("bin/freefall-windows.exe")) { $PreSignByPath["bin/freefall-windows.exe"].sha256 } else { $null }
        $strippedMatch = ($signedStripped -eq $upstreamStripped)
        $ClientSigningOnlyVerified = $strippedMatch
        $entry["stripped_pe_sha256_upstream"] = $upstreamStripped
        $entry["stripped_pe_sha256_signed"] = $signedStripped
        $entry["presign_stage_sha256"] = $preSignSha
        $entry["signing_only_verified"] = $strippedMatch
        $entry["note"] = if ($strippedMatch) {
          "PE Authenticode-stripped SHA-256 matches upstream byte-for-byte; only Authenticode signature changed."
        } else {
          "PE Authenticode-stripped SHA-256 differs from upstream; non-signature bytes changed."
        }
        $ClientPeVerification = $entry
        if (-not $strippedMatch) {
          $UnexpectedModified += $entry
        }
      } else {
        $entry["note"] = "Unexpected file modification relative to upstream v0.6.0 MSI."
        $UnexpectedModified += $entry
      }

      $ModifiedFiles += $entry
    }
  }

  $ParityPass = ($AddedFiles.Count -eq 0) -and ($RemovedFiles.Count -eq 0) -and ($UnexpectedModified.Count -eq 0) -and ($ExtractedFiles.Count -gt 0) -and (($ModifiedFiles.Count -eq 0) -or $ClientSigningOnlyVerified)
  $Status = if ($ParityPass) { "pass" } else { "fail" }

  $DiffReport = [ordered]@{
    schema_version               = "1.0"
    generated_at                 = (Get-Date).ToUniversalTime().ToString("o")
    status                       = $Status
    signed_msi                   = $ResolvedSignedMsi
    signed_sha256                = (Get-FileSha256Lower $ResolvedSignedMsi)
    upstream_url                 = $UpstreamMsiUrl
    upstream_sha256              = $ActualUpstreamSha
    total_files                  = $ExtractedFiles.Count
    added_files                  = @($AddedFiles)
    removed_files                = @($RemovedFiles)
    modified_files               = @($ModifiedFiles)
    unexpected_modified_files    = @($UnexpectedModified)
    client_signing_only_verified = $ClientSigningOnlyVerified
    client_pe_verification       = $ClientPeVerification
    extracted_files              = @($ExtractedFiles)
  }

  $OutJsonAbs = [IO.Path]::GetFullPath($OutJson)
  Write-Utf8NoBom -Path $OutJsonAbs -Content ($DiffReport | ConvertTo-Json -Depth 6)
  Write-Host "Wrote MSI content diff report to $OutJsonAbs (status=$Status, total=$($ExtractedFiles.Count), added=$($AddedFiles.Count), removed=$($RemovedFiles.Count), modified=$($ModifiedFiles.Count), client_signing_only_verified=$ClientSigningOnlyVerified)"

  if (-not $ParityPass) {
    throw "MSI content parity check failed: added=$($AddedFiles.Count), removed=$($RemovedFiles.Count), unexpected_modified=$($UnexpectedModified.Count), client_signing_only_verified=$ClientSigningOnlyVerified"
  }
} finally {
  if (Test-Path -LiteralPath $WorkDir) {
    Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $WorkDir) {
      throw "Failed to clean up temporary MSI diff workspace."
    }
  }
}
