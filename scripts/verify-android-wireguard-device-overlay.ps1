<#
.SYNOPSIS
Builds and tests the RBWG0001 binary device overlay on exact wireguard-go.

.DESCRIPTION
Clones the supplied exact upstream checkout into an isolated repository-local
verification directory, overlays the two tracked device files, and runs only
the Devour tests with a caller-supplied Go toolchain. The source checkout is
never modified.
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

$stagingName = 'wireguard-go-device-overlay-{0}-{1}' -f `
    $PID, [DateTime]::UtcNow.Ticks
$stagingRoot = Join-Path $repositoryRoot `
    (Join-Path 'out\.codex-tmp' $stagingName)
& $gitPath clone --quiet --no-hardlinks $sourceRoot $stagingRoot
if ($LASTEXITCODE -ne 0) {
    throw "Unable to stage exact wireguard-go commit $expectedCommit."
}

$overlayRoot = Join-Path $repositoryRoot 'android\wireguard-go-fork\device'
foreach ($name in @(
        'devour_binary_config.go',
        'devour_binary_config_test.go')) {
    $source = Join-Path $overlayRoot $name
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "WireGuard device overlay file is missing: '$source'."
    }
    Copy-Item -LiteralPath $source `
        -Destination (Join-Path $stagingRoot (Join-Path 'device' $name))
}

$goRoot = (& $goPath env GOROOT).Trim()
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $goRoot -PathType Container)) {
    throw 'Unable to resolve the supplied Go toolchain root.'
}
$gofmt = Join-Path $goRoot 'bin\gofmt.exe'
if (-not (Test-Path -LiteralPath $gofmt -PathType Leaf)) {
    $gofmt = Join-Path $goRoot 'bin\gofmt'
}
foreach ($name in @(
        'devour_binary_config.go',
        'devour_binary_config_test.go')) {
    $difference = & $gofmt -d (Join-Path $overlayRoot $name)
    if ($LASTEXITCODE -ne 0 -or $difference) {
        throw "WireGuard device overlay is not gofmt-clean: '$name'."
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
    & $goPath test ./device -run '^TestDevour' -count=1 -v
    if ($LASTEXITCODE -ne 0) {
        throw "RBWG0001 device overlay tests failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

Write-Output "RBWG0001 wireguard-go device overlay PASS commit=$actualCommit"
