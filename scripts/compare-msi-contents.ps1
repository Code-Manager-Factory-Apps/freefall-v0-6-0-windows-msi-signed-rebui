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
  [string] $OutJson
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Get-FileSha256Lower([string] $Path) {
  return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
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

  $AddedFiles = @()
  $RemovedFiles = @()
  $ModifiedFiles = @()
  $ExtractedFiles = @()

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
      $ModifiedFiles += [ordered]@{
        relative_path   = $key
        upstream_sha256 = $UpstreamMap[$key].sha256
        signed_sha256   = $SignedMap[$key].sha256
        upstream_size   = $UpstreamMap[$key].size_bytes
        signed_size     = $SignedMap[$key].size_bytes
      }
    }
  }

  $UnexpectedModified = @(
    $ModifiedFiles | Where-Object { $_.relative_path -notmatch '(^|/)bin/freefall-windows\.exe$' }
  )

  $ParityPass = ($AddedFiles.Count -eq 0) -and ($RemovedFiles.Count -eq 0) -and ($UnexpectedModified.Count -eq 0)
  $Status = if ($ParityPass) { "pass" } else { "fail" }

  $DiffReport = [ordered]@{
    schema_version  = "1.0"
    generated_at    = (Get-Date).ToUniversalTime().ToString("o")
    status          = $Status
    signed_msi      = $ResolvedSignedMsi
    signed_sha256   = (Get-FileSha256Lower $ResolvedSignedMsi)
    upstream_url    = $UpstreamMsiUrl
    upstream_sha256 = $ActualUpstreamSha
    total_files     = $ExtractedFiles.Count
    added_files     = @($AddedFiles)
    removed_files   = @($RemovedFiles)
    modified_files  = @($ModifiedFiles)
    extracted_files = @($ExtractedFiles)
  }

  $OutJsonAbs = [IO.Path]::GetFullPath($OutJson)
  Write-Utf8NoBom -Path $OutJsonAbs -Content ($DiffReport | ConvertTo-Json -Depth 6)
  Write-Host "Wrote MSI content diff report to $OutJsonAbs (status=$Status, total=$($ExtractedFiles.Count), added=$($AddedFiles.Count), removed=$($RemovedFiles.Count), modified=$($ModifiedFiles.Count))"

  if (-not $ParityPass) {
    throw "MSI content parity check failed: added=$($AddedFiles.Count), removed=$($RemovedFiles.Count), unexpected_modified=$($UnexpectedModified.Count)"
  }
} finally {
  if (Test-Path -LiteralPath $WorkDir) {
    Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}
