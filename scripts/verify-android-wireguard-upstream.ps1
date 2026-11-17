<#
.SYNOPSIS
Verifies the exact audited WireGuard Android source base used by ADR 0016.

.DESCRIPTION
Performs a read-only verification of a supplied upstream checkout. It checks
the exact tag, commit, tree, critical file sizes and SHA-256 values, then proves
the activation ordering that keeps the public backend fail-closed for Devour.
It does not clone, modify, build, or link the checkout.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $SourceDirectory,

    [string] $GitExecutable = 'git'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$expectedTag = '1.0.20260102'
$expectedCommit = '09b75c2bd37f749e2a8c85876394854113c74be7'
$expectedTree = '24002bc82418334f204991b08904a6f7f9b90e0e'
$expectedFiles = @(
    [pscustomobject]@{
        Path = 'tunnel/tools/libwg-go/jni.c'
        Bytes = 2256L
        Sha256 = '0dcb6a520397a6fa804307ea300dac01a6ae280dcc1d003254e4716163676926'
    },
    [pscustomobject]@{
        Path = 'tunnel/tools/libwg-go/api-android.go'
        Bytes = 4874L
        Sha256 = 'ba98f8a460a178ec28548181c947d03e16159b75906fdb297f7711161012707c'
    },
    [pscustomobject]@{
        Path = 'tunnel/tools/libwg-go/Makefile'
        Bytes = 2187L
        Sha256 = 'a81868e03e7bfe49b6d04b9e61e8a777832231da6125bbd056ece89684f13f81'
    },
    [pscustomobject]@{
        Path = 'tunnel/tools/libwg-go/go.mod'
        Bytes = 333L
        Sha256 = '8786bc8ea1dc05d185b88322bbb0ac62643c890092a0541bceb14e29ab41ee47'
    },
    [pscustomobject]@{
        Path = 'tunnel/src/main/java/com/wireguard/android/backend/GoBackend.java'
        Bytes = 16626L
        Sha256 = 'a1d2fd0322b713627aeddefcdf0e5568e511a8f2a94622abeca9b4e4728beab0'
    }
)

if (-not (Test-Path -LiteralPath $SourceDirectory -PathType Container)) {
    throw "WireGuard Android source directory does not exist: '$SourceDirectory'."
}
$sourceRoot = (Resolve-Path -LiteralPath $SourceDirectory).Path

$gitCommand = Get-Command -Name $GitExecutable -CommandType Application `
    -ErrorAction Stop | Select-Object -First 1
$gitPath = $gitCommand.Source

function Invoke-CheckedGit {
    param(
        [Parameter(Mandatory = $true)]
        [string[]] $Arguments
    )

    $output = & $gitPath -C $sourceRoot @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        $detail = ($output | Out-String).Trim()
        throw "git $($Arguments -join ' ') failed: $detail"
    }
    return ($output | Out-String).Trim()
}

$actualCommit = Invoke-CheckedGit -Arguments @('rev-parse', 'HEAD')
if ($actualCommit -cne $expectedCommit) {
    throw "WireGuard Android commit mismatch: '$actualCommit'."
}
$actualTree = Invoke-CheckedGit -Arguments @('rev-parse', 'HEAD^{tree}')
if ($actualTree -cne $expectedTree) {
    throw "WireGuard Android tree mismatch: '$actualTree'."
}
$tagOutput = Invoke-CheckedGit -Arguments @('tag', '--points-at', 'HEAD')
$tags = @($tagOutput -split "`r?`n")
if ($expectedTag -cnotin $tags) {
    throw "WireGuard Android tag '$expectedTag' does not point at HEAD."
}

foreach ($expected in $expectedFiles) {
    $path = Join-Path $sourceRoot ($expected.Path -replace '/', '\')
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Pinned upstream file is missing: '$($expected.Path)'."
    }
    $item = Get-Item -LiteralPath $path
    if ($item.Length -ne $expected.Bytes) {
        throw "Pinned upstream size mismatch for '$($expected.Path)': $($item.Length)."
    }
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -cne $expected.Sha256) {
        throw "Pinned upstream SHA-256 mismatch for '$($expected.Path)': '$hash'."
    }
}

$goApiPath = Join-Path $sourceRoot `
    'tunnel\tools\libwg-go\api-android.go'
$jniPath = Join-Path $sourceRoot 'tunnel\tools\libwg-go\jni.c'
$goBackendPath = Join-Path $sourceRoot `
    'tunnel\src\main\java\com\wireguard\android\backend\GoBackend.java'
$goApi = Get-Content -LiteralPath $goApiPath -Raw
$jni = Get-Content -LiteralPath $jniPath -Raw
$goBackend = Get-Content -LiteralPath $goBackendPath -Raw

$ipcSetIndex = $goApi.IndexOf(
    'err = device.IpcSet(settings)',
    [System.StringComparison]::Ordinal)
$deviceUpIndex = $goApi.IndexOf(
    'err = device.Up()',
    [System.StringComparison]::Ordinal)
$turnOnIndex = $goBackend.IndexOf(
    'currentTunnelHandle = wgTurnOn',
    [System.StringComparison]::Ordinal)
$protectIndex = $goBackend.IndexOf(
    'service.protect(wgGetSocketV4',
    [System.StringComparison]::Ordinal)
if ($ipcSetIndex -lt 0 -or $deviceUpIndex -le $ipcSetIndex -or
    $turnOnIndex -lt 0 -or $protectIndex -le $turnOnIndex -or
    -not $jni.Contains('GetStringUTFChars') -or
    -not $goBackend.Contains('setUnderlyingNetworks(null)')) {
    throw 'Pinned public backend no longer exhibits the audited activation boundary.'
}

Write-Output 'WireGuard Android upstream pin PASS'
Write-Output "tag=$expectedTag"
Write-Output "commit=$actualCommit"
Write-Output "tree=$actualTree"
Write-Output 'audited-order=IpcSet,device.Up,wgTurnOn-return,VpnService.protect'
Write-Output 'integration=FAIL-CLOSED-RBWG0001'
