# Verify an Aurelia release directory on Windows (PowerShell).
# Usage: powershell -File scripts\verify_release.ps1 -Dir .\dist [--Strict]
# Checks every "hash  filename" line of SHA256SUMS.txt with Get-FileHash.
# If SHA256SUMS.txt.asc exists, verifies it with gpg when available;
# -Strict additionally fails for unsigned releases. This script never
# creates a GPG key and never signs.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Dir,
    [switch]$Strict
)
$ErrorActionPreference = 'Stop'
$sums = Join-Path $Dir 'SHA256SUMS.txt'
if (-not (Test-Path $sums)) { Write-Error "SHA256SUMS.txt not found in $Dir"; exit 2 }

$failed = $false
foreach ($line in Get-Content $sums) {
    if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
        $expected = $Matches[1].ToLower()
        $name = $Matches[2].Trim()
        $path = Join-Path $Dir $name
        if (-not (Test-Path $path)) { Write-Host "MISSING: $name"; $failed = $true; continue }
        $actual = (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLower()
        if ($actual -eq $expected) { Write-Host "OK: $name" }
        else { Write-Host "FAIL: $name (expected $expected, got $actual)"; $failed = $true }
    }
}
if ($failed) { exit 1 }

$asc = "$sums.asc"
if (Test-Path $asc) {
    $gpg = Get-Command gpg -ErrorAction SilentlyContinue
    if (-not $gpg) { Write-Error 'signature present but gpg not found'; exit 1 }
    & gpg --verify $asc $sums
    if ($LASTEXITCODE -ne 0) { exit 1 }
    Write-Host 'verify_release: checksums OK, GPG signature OK'
} else {
    Write-Warning 'no SHA256SUMS.txt.asc - release is UNSIGNED'
    if ($Strict) { Write-Error 'unsigned release rejected by -Strict'; exit 1 }
    Write-Host 'verify_release: checksums OK (unsigned)'
}
