<#
.SYNOPSIS
Builds one RBAWG001 Android c-shared candidate from exact pinned sources.

.DESCRIPTION
Stages the exact AmneziaWG v3 checkout, applies the tracked binary-device/JNI
overlay, cross-compiles with Go 1.25.13 and Android NDK 27.2.12479018, and
audits ELF identity plus the JNI export surface. The result remains a
candidate until emulator/device packet-flow acceptance is recorded.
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

$expectedVersion = '3.0.20260805'
$expectedTag = 'v3.0.20260805'
$expectedCommit = '08d68cdae27762c3e07f36bbb12d2bad32f81926'
$expectedTree = '5e8fb58678fb72d3a7c3c3a6f4f99503dfb578bd'
$expectedGoVersion = 'go1.25.13'
$expectedGoExecutableSha256 = `
    '3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6'
$expectedGoModSha256 = `
    '3af3c9d4d2fafdb2363614b915d77814703c51aa58c651a35598b31d53390cb2'
$expectedGoSumSha256 = `
    'fdbc9225a8a169844a37d996519eab29b4c2005a7779d75b1f02a8f12a26b67a'
$expectedNdkRevision = '27.2.12479018'
$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path

foreach ($entry in @(
        [pscustomobject]@{ Path = $SourceDirectory; Type = 'Container'; Name = 'AmneziaWG source' },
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
$actualTree = (& $gitPath -C $sourceRoot rev-parse 'HEAD^{tree}').Trim()
$actualTagCommit = (& $gitPath -C $sourceRoot rev-list -n 1 $expectedTag).Trim()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit `
        -or $actualTree -cne $expectedTree `
        -or $actualTagCommit -cne $expectedCommit) {
    throw "AmneziaWG identity mismatch: commit='$actualCommit', tree='$actualTree', tag='$actualTagCommit'."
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
    throw 'This checked-in RBAWG001 builder is the Windows-host entry point.'
}
$hostTag = 'windows-x86_64'
$toolchainBin = Join-Path $ndkPath `
    (Join-Path 'toolchains\llvm\prebuilt' (Join-Path $hostTag 'bin'))
$readElf = Join-Path $toolchainBin 'llvm-readelf.exe'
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

$temporaryParent = Join-Path $repositoryRoot 'out\.codex-tmp'
New-Item -ItemType Directory -Path $temporaryParent -Force | Out-Null
$stagingName = 'amneziawg-go-android-{0}-{1}-{2}' -f `
    $Abi, $PID, [DateTime]::UtcNow.Ticks
$stagingRoot = Join-Path $temporaryParent $stagingName
& $gitPath clone --quiet --no-hardlinks $sourceRoot $stagingRoot
if ($LASTEXITCODE -ne 0) {
    throw "Unable to stage exact AmneziaWG commit $expectedCommit."
}
$resolvedStaging = (Resolve-Path -LiteralPath $stagingRoot).Path
$resolvedTemporaryParent = (Resolve-Path -LiteralPath $temporaryParent).Path
if (-not $resolvedStaging.StartsWith(
        $resolvedTemporaryParent + [System.IO.Path]::DirectorySeparatorChar,
        [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Unsafe AmneziaWG staging path: '$resolvedStaging'."
}

$deviceOverlay = Join-Path $repositoryRoot 'android\amneziawg-go-fork\device'
foreach ($name in @('devour_binary_config.go', 'devour_binary_config_test.go')) {
    Copy-Item -LiteralPath (Join-Path $deviceOverlay $name) `
        -Destination (Join-Path $stagingRoot (Join-Path 'device' $name))
}
$libOverlay = Join-Path $repositoryRoot 'android\amneziawg-go-fork\libawg-go'
foreach ($name in @('api-android.go', 'rbma.go', 'rbma_test.go', 'jni.c')) {
    Copy-Item -LiteralPath (Join-Path $libOverlay $name) `
        -Destination (Join-Path $stagingRoot $name)
}
foreach ($name in @('main.go', 'main_windows.go')) {
    $mainPath = Join-Path $stagingRoot $name
    if (Test-Path -LiteralPath $mainPath -PathType Leaf) {
        Remove-Item -LiteralPath $mainPath -Force
    }
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $repositoryRoot `
        (Join-Path 'out\android-amneziawg' $Abi)
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$outputRoot = (Resolve-Path -LiteralPath $OutputDirectory).Path
$library = Join-Path $outputRoot 'libdevour-awg-go.so'

$cacheRoot = Join-Path $repositoryRoot 'out\.codex-tmp\go-android-awg-cache'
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
$env:CGO_LDFLAGS = '-Wl,-soname=libdevour-awg-go.so'

try {
    Push-Location $stagingRoot
    try {
        & $goPath get `
            'golang.org/x/crypto@v0.53.0' `
            'golang.org/x/net@v0.56.0' `
            'golang.org/x/sys@v0.46.0' `
            'golang.org/x/sync@v0.21.0' `
            'golang.org/x/text@v0.39.0' `
            'golang.org/x/mod@v0.37.0' `
            'golang.org/x/tools@v0.47.0'
        if ($LASTEXITCODE -ne 0) {
            throw "Android AmneziaWG dependency overlay failed with exit code $LASTEXITCODE."
        }
        & $goPath mod tidy
        if ($LASTEXITCODE -ne 0) {
            throw "Android AmneziaWG dependency closure failed with exit code $LASTEXITCODE."
        }
        $actualGoModSha256 = (Get-FileHash -LiteralPath `
            (Join-Path $stagingRoot 'go.mod') -Algorithm SHA256).Hash.ToLowerInvariant()
        $actualGoSumSha256 = (Get-FileHash -LiteralPath `
            (Join-Path $stagingRoot 'go.sum') -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualGoModSha256 -cne $expectedGoModSha256 `
                -or $actualGoSumSha256 -cne $expectedGoSumSha256) {
            throw "Android AmneziaWG reviewed dependency closure hash mismatch: go.mod='$actualGoModSha256', go.sum='$actualGoSumSha256'."
        }
        & $goPath build -tags linux -ldflags '-buildid=' -trimpath `
            -buildvcs=false -buildmode c-shared -o $library .
        if ($LASTEXITCODE -ne 0) {
            throw "Android AmneziaWG $Abi build failed with exit code $LASTEXITCODE."
        }
    } finally {
        Pop-Location
    }
} finally {
    if (Test-Path -LiteralPath $resolvedStaging) {
        Remove-Item -LiteralPath $resolvedStaging -Recurse -Force
    }
}
if (-not (Test-Path -LiteralPath $library -PathType Leaf)) {
    throw "Android AmneziaWG build produced no library: '$library'."
}

$elfHeader = (& $readElf -h $library | Out-String)
$dynamic = (& $readElf -d $library | Out-String)
$symbols = (& $readElf -Ws $library | Out-String)
if ($LASTEXITCODE -ne 0 `
        -or $elfHeader -notmatch "Machine:\s+$([regex]::Escape($expectedMachine))" `
        -or $dynamic -notmatch "SONAME.*\[libdevour-awg-go[.]so\]") {
    throw "Android AmneziaWG $Abi ELF identity audit failed."
}
$goSymbols = (& $goPath tool nm $library | Out-String)
$goNmStatus = $LASTEXITCODE
if ($goNmStatus -ne 0) {
    throw "Unable to inspect Android AmneziaWG Go symbols: exit $goNmStatus."
}
$goOpenPgpLinked = $goSymbols -match 'golang[.]org/x/crypto/openpgp'
if ($goOpenPgpLinked) {
    throw 'RBAWG001 links the unsupported golang.org/x/crypto/openpgp package.'
}
foreach ($entryPoint in @(
        'nativeOpenEmptyDevice',
        'nativeSocketV4',
        'nativeSocketV6',
        'nativeApplyBinaryConfiguration',
        'nativeHealthy',
        'nativeClose')) {
    $symbol = 'Java_app_devour_client_DevourAmneziaWireGuardNativeBridge_' + `
        $entryPoint
    if (-not $symbols.Contains($symbol)) {
        throw "Android AmneziaWG $Abi library lost JNI symbol '$symbol'."
    }
}
foreach ($forbiddenSymbol in @(
        'wgTurnOn', 'awgTurnOn', 'wgGetConfig', 'wgVersion')) {
    if ($symbols -match "\b$forbiddenSymbol\b") {
        throw "Android AmneziaWG $Abi exports forbidden '$forbiddenSymbol'."
    }
}

$artifact = Get-Item -LiteralPath $library
$sha256 = (Get-FileHash -LiteralPath $library -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [ordered]@{
    contract = 'RBAWG001'
    abi = $Abi
    apiLevel = $ApiLevel
    amneziaWgVersion = $expectedVersion
    amneziaWgTag = $expectedTag
    amneziaWgCommit = $actualCommit
    amneziaWgTree = $actualTree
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
$manifestPath = Join-Path $outputRoot 'libdevour-awg-go.manifest.json'
$manifestJson = $manifest | ConvertTo-Json
[System.IO.File]::WriteAllText(
    $manifestPath,
    $manifestJson,
    (New-Object System.Text.UTF8Encoding($false)))

Write-Output "RBAWG001 Android $Abi candidate PASS"
Write-Output "library=$library"
Write-Output "bytes=$($artifact.Length)"
Write-Output "sha256=$sha256"
Write-Output 'acceptance=CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED'
