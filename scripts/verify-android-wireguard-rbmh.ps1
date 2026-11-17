<#
.SYNOPSIS
Builds and tests the RBWG0001 RBMH parser on exact wireguard-go.

.DESCRIPTION
Clones the supplied upstream checkout into repository-local staging, overlays
the tracked device fork, copies only the host-testable RBMH Go sources, and
runs their focused tests with a caller-supplied exact Go toolchain. Android
CGO/JNI sources are checked for formatting but remain an ABI-build gate.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $SourceDirectory,

    [Parameter(Mandatory = $true)]
    [string] $GoExecutable,

    [string] $GitExecutable = 'git'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$expectedCommit = 'f333402bd9cbe0f3eeb02507bd14e23d7d639280'
if (-not (Test-Path -LiteralPath $SourceDirectory -PathType Container)) {
    throw "wireguard-go source directory does not exist: '$SourceDirectory'."
}
if (-not (Test-Path -LiteralPath $GoExecutable -PathType Leaf)) {
    throw "Go executable does not exist: '$GoExecutable'."
}
$sourceRoot = (Resolve-Path -LiteralPath $SourceDirectory).Path
$goPath = (Resolve-Path -LiteralPath $GoExecutable).Path
$gitPath = (Get-Command -Name $GitExecutable -CommandType Application `
    -ErrorAction Stop | Select-Object -First 1).Source
$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path

$actualCommit = (& $gitPath -C $sourceRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "wireguard-go commit mismatch: '$actualCommit'."
}

$stagingName = 'wireguard-go-rbmh-{0}-{1}' -f `
    $PID, [DateTime]::UtcNow.Ticks
$stagingRoot = Join-Path $repositoryRoot `
    (Join-Path 'out\.codex-tmp' $stagingName)
$wireGuardStage = Join-Path $stagingRoot 'wireguard-go'
New-Item -ItemType Directory -Path $stagingRoot -Force | Out-Null
& $gitPath clone --quiet --no-hardlinks $sourceRoot $wireGuardStage
if ($LASTEXITCODE -ne 0) {
    throw "Unable to stage exact wireguard-go commit $expectedCommit."
}

$deviceOverlay = Join-Path $repositoryRoot `
    'android\wireguard-go-fork\device'
foreach ($name in @(
        'devour_binary_config.go',
        'devour_binary_config_test.go')) {
    Copy-Item -LiteralPath (Join-Path $deviceOverlay $name) `
        -Destination (Join-Path $wireGuardStage (Join-Path 'device' $name))
}

$forkRoot = Join-Path $repositoryRoot `
    'android\wireguard-go-fork\libwg-go'
foreach ($name in @('go.mod', 'go.sum', 'rbmh.go', 'rbmh_test.go')) {
    Copy-Item -LiteralPath (Join-Path $forkRoot $name) `
        -Destination (Join-Path $stagingRoot $name)
}

$goRoot = (& $goPath env GOROOT).Trim()
if ($LASTEXITCODE -ne 0 `
        -or -not (Test-Path -LiteralPath $goRoot -PathType Container)) {
    throw 'Unable to resolve the supplied Go toolchain root.'
}
$gofmt = Join-Path $goRoot 'bin\gofmt.exe'
if (-not (Test-Path -LiteralPath $gofmt -PathType Leaf)) {
    $gofmt = Join-Path $goRoot 'bin\gofmt'
}
foreach ($name in @('rbmh.go', 'rbmh_test.go', 'api-android.go')) {
    $difference = & $gofmt -d (Join-Path $forkRoot $name)
    if ($LASTEXITCODE -ne 0 -or $difference) {
        throw "WireGuard fork source is not gofmt-clean: '$name'."
    }
}

$cacheRoot = Join-Path $repositoryRoot 'out\.codex-tmp\go-cache'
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

Push-Location $stagingRoot
try {
    & $goPath test ./... -run '^TestDevourHandoff' -count=1 -v
    if ($LASTEXITCODE -ne 0) {
        throw "RBWG0001 RBMH tests failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

Write-Output "RBWG0001 RBMH parser PASS commit=$actualCommit"
