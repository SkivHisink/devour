<#
.SYNOPSIS
Builds and tests the RBWA0001 binary device and RBMH parser overlays on the
exact wireguard-go revision used by the pinned wireguard-apple checkout.

.DESCRIPTION
The two supplied upstream checkouts remain read-only. Exact wireguard-go is
cloned into repository-local staging, the tracked Apple device overlay is
applied, and focused device plus shared RBMH tests run with the supplied Go
toolchain. The Apple c-archive entry point is audited and gofmt-checked but is
not cross-compiled on Windows.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $AppleSourceDirectory,

    [Parameter(Mandatory = $true)]
    [string] $WireGuardGoSourceDirectory,

    [Parameter(Mandatory = $true)]
    [string] $GoExecutable,

    [string] $GitExecutable = 'git'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$expectedAppleCommit = '2fec12a6e1f6e3460b6ee483aa00ad29cddadab1'
$expectedWireGuardGoCommit = '1e2c3e5a3c1463cb8c7ec92d74aa739587b6642f'
$expectedWireGuardGoTree = '96be843d6d801bb65454abcfd8143283b009ad20'
foreach ($entry in @(
        [pscustomobject]@{ Path = $AppleSourceDirectory; Name = 'wireguard-apple' },
        [pscustomobject]@{ Path = $WireGuardGoSourceDirectory; Name = 'wireguard-go' })) {
    if (-not (Test-Path -LiteralPath $entry.Path -PathType Container)) {
        throw "$($entry.Name) source directory does not exist: '$($entry.Path)'."
    }
}
if (-not (Test-Path -LiteralPath $GoExecutable -PathType Leaf)) {
    throw "Go executable does not exist: '$GoExecutable'."
}

$appleRoot = (Resolve-Path -LiteralPath $AppleSourceDirectory).Path
$wireGuardGoRoot = (Resolve-Path -LiteralPath $WireGuardGoSourceDirectory).Path
$goPath = (Resolve-Path -LiteralPath $GoExecutable).Path
$gitPath = (Get-Command -Name $GitExecutable -CommandType Application `
    -ErrorAction Stop | Select-Object -First 1).Source
$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path

$actualAppleCommit = (& $gitPath -C $appleRoot rev-parse HEAD).Trim()
$actualWireGuardGoCommit = (& $gitPath -C $wireGuardGoRoot rev-parse HEAD).Trim()
$actualWireGuardGoTree = (& $gitPath -C $wireGuardGoRoot rev-parse 'HEAD^{tree}').Trim()
if ($actualAppleCommit -cne $expectedAppleCommit) {
    throw "wireguard-apple commit mismatch: '$actualAppleCommit'."
}
if ($actualWireGuardGoCommit -cne $expectedWireGuardGoCommit -or
        $actualWireGuardGoTree -cne $expectedWireGuardGoTree) {
    throw "wireguard-go identity mismatch: commit='$actualWireGuardGoCommit', tree='$actualWireGuardGoTree'."
}
foreach ($sourceRoot in @($appleRoot, $wireGuardGoRoot)) {
    $status = (& $gitPath -C $sourceRoot status --porcelain | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not [string]::IsNullOrEmpty($status)) {
        throw "Upstream source checkout is not clean: '$sourceRoot'."
    }
}

$appleGoRoot = Join-Path $appleRoot 'Sources\WireGuardKitGo'
$appleGoMod = Get-Content -LiteralPath (Join-Path $appleGoRoot 'go.mod') -Raw
if (-not $appleGoMod.Contains(
        'golang.zx2c4.com/wireguard v0.0.0-20230209153558-1e2c3e5a3c14')) {
    throw 'Pinned wireguard-apple go.mod no longer selects exact wireguard-go.'
}

$stagingName = 'wireguard-apple-binary-{0}-{1}' -f `
    $PID, [DateTime]::UtcNow.Ticks
$stagingRoot = Join-Path $repositoryRoot `
    (Join-Path 'out\.codex-tmp' $stagingName)
$wireGuardGoStage = Join-Path $stagingRoot 'wireguard-go'
$parserStage = Join-Path $stagingRoot 'parser'
New-Item -ItemType Directory -Path $parserStage -Force | Out-Null
& $gitPath clone --quiet --no-hardlinks $wireGuardGoRoot $wireGuardGoStage
if ($LASTEXITCODE -ne 0) {
    throw "Unable to stage exact wireguard-go commit $expectedWireGuardGoCommit."
}

$deviceOverlay = Join-Path $repositoryRoot 'apple\wireguard-go-fork\device'
foreach ($name in @('devour_binary_config.go', 'devour_binary_config_test.go')) {
    Copy-Item -LiteralPath (Join-Path $deviceOverlay $name) `
        -Destination (Join-Path $wireGuardGoStage (Join-Path 'device' $name))
}

Copy-Item -LiteralPath (Join-Path $appleGoRoot 'go.mod') `
    -Destination (Join-Path $parserStage 'go.mod')
Copy-Item -LiteralPath (Join-Path $appleGoRoot 'go.sum') `
    -Destination (Join-Path $parserStage 'go.sum')
$sharedParserRoot = Join-Path $repositoryRoot `
    'android\wireguard-go-fork\libwg-go'
foreach ($name in @('rbmh.go', 'rbmh_test.go')) {
    Copy-Item -LiteralPath (Join-Path $sharedParserRoot $name) `
        -Destination (Join-Path $parserStage $name)
}

$goRoot = (& $goPath env GOROOT).Trim()
if ($LASTEXITCODE -ne 0 -or
        -not (Test-Path -LiteralPath $goRoot -PathType Container)) {
    throw 'Unable to resolve the supplied Go toolchain root.'
}
$gofmt = Join-Path $goRoot 'bin\gofmt.exe'
if (-not (Test-Path -LiteralPath $gofmt -PathType Leaf)) {
    $gofmt = Join-Path $goRoot 'bin\gofmt'
}
$apiOverlay = Join-Path $repositoryRoot `
    'apple\wireguard-go-fork\libwg-go\api-apple-rbmh.go'
$deferredTunOverlay = Join-Path $repositoryRoot `
    'apple\wireguard-go-fork\libwg-go\deferred_tun_events.go'
$deferredTunTests = Join-Path $repositoryRoot `
    'apple\wireguard-go-fork\libwg-go\deferred_tun_events_test.go'
foreach ($path in @(
        (Join-Path $deviceOverlay 'devour_binary_config.go'),
        (Join-Path $deviceOverlay 'devour_binary_config_test.go'),
        (Join-Path $sharedParserRoot 'rbmh.go'),
        (Join-Path $sharedParserRoot 'rbmh_test.go'),
        $deferredTunOverlay,
        $deferredTunTests,
        $apiOverlay)) {
    $difference = & $gofmt -d $path
    if ($LASTEXITCODE -ne 0 -or $difference) {
        throw "RBWA0001 Go source is not gofmt-clean: '$path'."
    }
}

Copy-Item -LiteralPath $deferredTunOverlay `
    -Destination (Join-Path $parserStage 'deferred_tun_events.go')
Copy-Item -LiteralPath $deferredTunTests `
    -Destination (Join-Path $parserStage 'deferred_tun_events_test.go')

$apiSource = Get-Content -LiteralPath $apiOverlay -Raw
foreach ($required in @(
        'C.GoBytes',
        'C.memset',
        'parseDevourHandoff',
        'DevourSetListenPortBeforeUp',
        'DevourlyBinaryConfigOnce',
        'device.DiscardLogf')) {
    if (-not $apiSource.Contains($required)) {
        throw "Apple binary Go bridge lost '$required'."
    }
}
if ($apiSource -match 'C[.]GoString|IpcSet|fmt[.]|log[.]') {
    throw 'Apple binary Go bridge materializes textual configuration or logs.'
}

$cacheRoot = Join-Path $repositoryRoot 'out\.codex-tmp\apple-go-cache'
$tempRoot = Join-Path $cacheRoot 'temp'
foreach ($path in @(
        $tempRoot,
        (Join-Path $cacheRoot 'gopath'),
        (Join-Path $cacheRoot 'mod'),
        (Join-Path $cacheRoot 'build'))) {
    New-Item -ItemType Directory -Path $path -Force | Out-Null
}
$env:TEMP = $tempRoot
$env:TMP = $tempRoot
$env:GOTOOLCHAIN = 'local'
$env:GOPATH = Join-Path $cacheRoot 'gopath'
$env:GOMODCACHE = Join-Path $cacheRoot 'mod'
$env:GOCACHE = Join-Path $cacheRoot 'build'

Push-Location $wireGuardGoStage
try {
    & $goPath test ./device -run '^TestDevourle' -count=1 -v
    if ($LASTEXITCODE -ne 0) {
        throw "RBWA0001 device tests failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

Push-Location $parserStage
try {
    & $goPath mod edit '-replace=golang.zx2c4.com/wireguard=../wireguard-go'
    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to bind the parser test to exact staged wireguard-go.'
    }
    & $goPath test . -run '^TestDevour(Handoff|AppleTunEvents)' -count=1 -v
    if ($LASTEXITCODE -ne 0) {
        throw "RBWA0001 RBMH tests failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

Write-Output `
    "RBWA0001 binary bridge PASS apple=$actualAppleCommit wireguard-go=$actualWireGuardGoCommit"
