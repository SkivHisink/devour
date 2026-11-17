<#
.SYNOPSIS
Builds one RBWG0001 Android c-shared candidate from exact pinned sources.

.DESCRIPTION
The script stages, rather than mutates, the supplied wireguard-go checkout;
applies the tracked device/libwg-go overlay; cross-compiles with exact Go
1.25.13 and Android NDK 27.2.12479018; and audits the resulting ELF machine,
SONAME, and JNI export surface. Producing a candidate does not enable the
Devour packet engine or satisfy emulator/device acceptance.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $SourceDirectory,

    [Parameter(Mandatory = $true)]
    [string] $GoExecutable,

    [Parameter(Mandatory = $true)]
    [string] $NdkRoot,

    [Parameter(Mandatory = $true)]
    [ValidateSet('arm64-v8a', 'x86_64')]
    [string] $Abi,

    [ValidateRange(28, 36)]
    [int] $ApiLevel = 28,

    [string] $OutputDirectory = '',

    [string] $GitExecutable = 'git'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$expectedCommit = 'f333402bd9cbe0f3eeb02507bd14e23d7d639280'
$expectedGoVersion = 'go1.25.13'
$expectedGoExecutableSha256 = `
    '3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6'
$expectedGoModSha256 = `
    '25cc57583b5d137d276ee05b4a1296da6b6b91a6d4d49480d3872f7b69da75c7'
$expectedGoSumSha256 = `
    '01c6ea3eb2f592a662d468aa9e249d7a859c1ef74a94ab016f79aa6a3a825689'
$expectedNdkRevision = '27.2.12479018'
$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path

foreach ($entry in @(
        [pscustomobject]@{ Path = $SourceDirectory; Type = 'Container'; Name = 'wireguard-go source' },
        [pscustomobject]@{ Path = $GoExecutable; Type = 'Leaf'; Name = 'Go executable' },
        [pscustomobject]@{ Path = $NdkRoot; Type = 'Container'; Name = 'Android NDK root' })) {
    if (-not (Test-Path -LiteralPath $entry.Path -PathType $entry.Type)) {
        throw "$($entry.Name) does not exist: '$($entry.Path)'."
    }
}
$sourceRoot = (Resolve-Path -LiteralPath $SourceDirectory).Path
$goPath = (Resolve-Path -LiteralPath $GoExecutable).Path
$ndkPath = (Resolve-Path -LiteralPath $NdkRoot).Path
$gitPath = (Get-Command -Name $GitExecutable -CommandType Application `
    -ErrorAction Stop | Select-Object -First 1).Source

$actualCommit = (& $gitPath -C $sourceRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "wireguard-go commit mismatch: '$actualCommit'."
}
$actualGoVersion = (& $goPath version).Trim()
if ($LASTEXITCODE -ne 0 `
        -or -not $actualGoVersion.StartsWith("go version $expectedGoVersion ")) {
    throw "Go toolchain mismatch: '$actualGoVersion'."
}
$actualGoExecutableSha256 = (Get-FileHash -LiteralPath $goPath `
    -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualGoExecutableSha256 -cne $expectedGoExecutableSha256) {
    throw "Go executable SHA-256 is '$actualGoExecutableSha256', expected '$expectedGoExecutableSha256'."
}
$ndkProperties = Join-Path $ndkPath 'source.properties'
if (-not (Test-Path -LiteralPath $ndkProperties -PathType Leaf)) {
    throw "Android NDK metadata is missing: '$ndkProperties'."
}
$ndkMetadata = Get-Content -LiteralPath $ndkProperties -Raw
if ($ndkMetadata -notmatch `
        "Pkg[.]Revision\s*=\s*$([regex]::Escape($expectedNdkRevision))") {
    throw "Android NDK revision is not $expectedNdkRevision."
}

if ($env:OS -ne 'Windows_NT') {
    throw 'This checked-in RBWG0001 builder is the Windows-host entry point.'
}
$hostTag = 'windows-x86_64'
$executableSuffix = '.exe'
$toolchainBin = Join-Path $ndkPath `
    (Join-Path 'toolchains\llvm\prebuilt' (Join-Path $hostTag 'bin'))
$readElf = Join-Path $toolchainBin "llvm-readelf$executableSuffix"
if (-not (Test-Path -LiteralPath $readElf -PathType Leaf)) {
    throw "Required NDK tool is missing: '$readElf'."
}

if ($Abi -eq 'arm64-v8a') {
    $goArchitecture = 'arm64'
    $targetTriple = 'aarch64-linux-android'
    $expectedMachine = 'AArch64'
} else {
    $goArchitecture = 'amd64'
    $targetTriple = 'x86_64-linux-android'
    $expectedMachine = 'Advanced Micro Devices X86-64'
}

$stagingName = 'wireguard-go-android-{0}-{1}-{2}' -f `
    $Abi, $PID, [DateTime]::UtcNow.Ticks
$stagingRoot = Join-Path $repositoryRoot `
    (Join-Path 'out\.codex-tmp' $stagingName)
$wireGuardStage = Join-Path $stagingRoot 'wireguard-go'
New-Item -ItemType Directory -Path $stagingRoot -Force | Out-Null
& $gitPath clone --quiet --no-hardlinks $sourceRoot $wireGuardStage
if ($LASTEXITCODE -ne 0) {
    throw "Unable to stage exact wireguard-go commit $expectedCommit."
}

$deviceOverlay = Join-Path $repositoryRoot 'android\wireguard-go-fork\device'
foreach ($name in @('devour_binary_config.go', 'devour_binary_config_test.go')) {
    Copy-Item -LiteralPath (Join-Path $deviceOverlay $name) `
        -Destination (Join-Path $wireGuardStage (Join-Path 'device' $name))
}
$libOverlay = Join-Path $repositoryRoot 'android\wireguard-go-fork\libwg-go'
$actualGoModSha256 = (Get-FileHash -LiteralPath `
    (Join-Path $libOverlay 'go.mod') -Algorithm SHA256).Hash.ToLowerInvariant()
$actualGoSumSha256 = (Get-FileHash -LiteralPath `
    (Join-Path $libOverlay 'go.sum') -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualGoModSha256 -cne $expectedGoModSha256 `
        -or $actualGoSumSha256 -cne $expectedGoSumSha256) {
    throw 'RBWG0001 reviewed Go dependency overlay hash mismatch.'
}
foreach ($name in @(
        'go.mod',
        'go.sum',
        'api-android.go',
        'rbmh.go',
        'jni.c')) {
    Copy-Item -LiteralPath (Join-Path $libOverlay $name) `
        -Destination (Join-Path $stagingRoot $name)
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $repositoryRoot `
        (Join-Path 'out\android-wireguard' $Abi)
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$outputRoot = (Resolve-Path -LiteralPath $OutputDirectory).Path
$library = Join-Path $outputRoot 'libdevour-wg-go.so'

$cacheRoot = Join-Path $repositoryRoot 'out\.codex-tmp\go-android-cache'
$tempRoot = Join-Path $cacheRoot 'temp'
foreach ($path in @(
        $tempRoot,
        (Join-Path $cacheRoot 'gopath'),
        (Join-Path $cacheRoot 'mod'),
        (Join-Path $cacheRoot "build-$Abi"))) {
    New-Item -ItemType Directory -Path $path -Force | Out-Null
}
$target = "$targetTriple$ApiLevel"
$targetClang = Join-Path $toolchainBin "$target-clang.cmd"
if (-not (Test-Path -LiteralPath $targetClang -PathType Leaf)) {
    throw "Required NDK target compiler is missing: '$targetClang'."
}
$env:TEMP = $tempRoot
$env:TMP = $tempRoot
$env:GOTOOLCHAIN = 'local'
$env:GOPATH = Join-Path $cacheRoot 'gopath'
$env:GOMODCACHE = Join-Path $cacheRoot 'mod'
$env:GOCACHE = Join-Path $cacheRoot "build-$Abi"
$env:GOOS = 'android'
$env:GOARCH = $goArchitecture
$env:CGO_ENABLED = '1'
# The NDK target wrapper owns both the target and sysroot. Placing those
# switches in CGO_LDFLAGS makes Go reject them as go:cgo_ldflag directives.
$env:CC = $targetClang
$env:CGO_CPPFLAGS = ''
$env:CGO_CFLAGS = '-O2 -fPIC'
$env:CGO_LDFLAGS = '-Wl,-soname=libdevour-wg-go.so'

Push-Location $stagingRoot
try {
    & $goPath build -tags linux -ldflags '-buildid=' -trimpath `
        -buildvcs=false -buildmode c-shared -o $library .
    if ($LASTEXITCODE -ne 0) {
        throw "Android WireGuard $Abi build failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}
if (-not (Test-Path -LiteralPath $library -PathType Leaf)) {
    throw "Android WireGuard build produced no library: '$library'."
}

$elfHeader = (& $readElf -h $library | Out-String)
$dynamic = (& $readElf -d $library | Out-String)
$symbols = (& $readElf -Ws $library | Out-String)
if ($LASTEXITCODE -ne 0 `
        -or $elfHeader -notmatch "Machine:\s+$([regex]::Escape($expectedMachine))" `
        -or $dynamic -notmatch `
            "SONAME.*\[libdevour-wg-go[.]so\]") {
    throw "Android WireGuard $Abi ELF identity audit failed."
}
$goSymbols = (& $goPath tool nm $library | Out-String)
$goNmStatus = $LASTEXITCODE
if ($goNmStatus -ne 0) {
    throw "Unable to inspect Android WireGuard Go symbols: exit $goNmStatus."
}
$goOpenPgpLinked = $goSymbols -match 'golang[.]org/x/crypto/openpgp'
if ($goOpenPgpLinked) {
    throw 'RBWG0001 links the unsupported golang.org/x/crypto/openpgp package.'
}
$jniSymbols = @(
    'nativeOpenEmptyDevice',
    'nativeSocketV4',
    'nativeSocketV6',
    'nativeApplyBinaryConfiguration',
    'nativeHealthy',
    'nativeClose'
)
foreach ($entryPoint in $jniSymbols) {
    $symbol = 'Java_app_devour_client_DevourWireGuardNativeBridge_' + `
        $entryPoint
    if (-not $symbols.Contains($symbol)) {
        throw "Android WireGuard $Abi library lost JNI symbol '$symbol'."
    }
}
foreach ($forbiddenSymbol in @('wgTurnOn', 'wgGetConfig', 'wgVersion')) {
    if ($symbols -match "\b$forbiddenSymbol\b") {
        throw "Android WireGuard $Abi library exports forbidden '$forbiddenSymbol'."
    }
}

$artifact = Get-Item -LiteralPath $library
$sha256 = (Get-FileHash -LiteralPath $library -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [ordered]@{
    contract = 'RBWG0001'
    abi = $Abi
    apiLevel = $ApiLevel
    wireguardGoCommit = $actualCommit
    goVersion = $expectedGoVersion
    goExecutableSha256 = $actualGoExecutableSha256
    dependencyGoModSha256 = $actualGoModSha256
    dependencyGoSumSha256 = $actualGoSumSha256
    goOpenPgpLinked = $goOpenPgpLinked
    ndkRevision = $expectedNdkRevision
    library = $artifact.Name
    bytes = $artifact.Length
    sha256 = $sha256
    acceptance = 'CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED'
}
$manifestPath = Join-Path $outputRoot 'libdevour-wg-go.manifest.json'
$manifestJson = $manifest | ConvertTo-Json
[System.IO.File]::WriteAllText(
    $manifestPath,
    $manifestJson,
    (New-Object System.Text.UTF8Encoding($false)))

Write-Output "RBWG0001 Android $Abi candidate PASS"
Write-Output "library=$library"
Write-Output "bytes=$($artifact.Length)"
Write-Output "sha256=$sha256"
Write-Output 'acceptance=CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED'
