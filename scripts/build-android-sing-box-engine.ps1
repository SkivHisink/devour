<#
.SYNOPSIS
Builds one RBSE0001 Android Xray/Reality plus Hysteria2 c-shared candidate.

.DESCRIPTION
Stages exact sing-box v1.13.12, applies the reviewed certificate-DER pin
overlay, copies the binary typed-CBOR/TUN bridge, cross-compiles with exact Go
1.25.13 and Android NDK 27.2.12479018, then audits the ELF/JNI surface. The
artifact remains a candidate until emulator and physical-device packet-flow
acceptance is recorded.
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

$expectedVersion = '1.13.12'
$expectedTag = 'v1.13.12'
$expectedCommit = '1086ab2563320e0da0c23b3a491d8dfa0939dff4'
$expectedTree = '672c41f925539e51ca282bf12e67641f3b4ad781'
$expectedGoVersion = 'go1.25.13'
$expectedGoExecutableSha256 = `
    '3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6'
$expectedGoModSha256 = `
    '253b42343279108911c9df5dc4ecb58859bb1ee82bd4a7f581d02f9284623375'
$expectedGoSumSha256 = `
    '10df81f47147b62da36a2b4e3953526f673bd6dfb35cc7a90896962dffd497d4'
$expectedNdkRevision = '27.2.12479018'
$expectedPatchSha256 = `
    '410c6a384480f0a53055ef304e0c7a950f5d3fd07d24620c125b954197ffd5d6'
$expectedPlatformProtectPatchSha256 = `
    '73353a3f4af94fa53d5653ee5d4ffc3671fe78f9649b16e829c280e4182fcd31'
$expectedDeferredSniPatchSha256 = `
    '7af404bdb8d131e434a3004ec7221ad50a89c48515fc0259437662a26adbf5c4'
$expectedConfigurationSha256 = `
    '000a452e2cebdbf5d96504c67b784c1fa8b5aebfca444da5827c9e3056046eb3'
$expectedEngineSha256 = `
    'a4972613f43f2e1b94abb62a9826fbf7ad1924aeb7bb565d8d8f7eaccfa21881'
$expectedBridgeSha256 = `
    '956ebf0d95fa85347c7ad76a3e61755fe8ed929e8a7e1c084f9b2a8742854d89'
$expectedMainSha256 = `
    '55a60bb97151b2b4b680462447ce60ec34511b14fa10d77440c97b9777101566'
$expectedJniSha256 = `
    'f44f2affe0ccb07a91eea009b15d86d52984f84b3c505d220134ab4e07121104'
$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path

foreach ($entry in @(
        [pscustomobject]@{ Path = $SourceDirectory; Type = 'Container'; Name = 'sing-box source' },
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
$sourceStatus = (& $gitPath -C $sourceRoot status --porcelain | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit `
        -or $actualTree -cne $expectedTree `
        -or $actualTagCommit -cne $expectedCommit `
        -or -not [string]::IsNullOrEmpty($sourceStatus)) {
    throw "sing-box identity mismatch: commit='$actualCommit', tree='$actualTree', tag='$actualTagCommit', dirty='$sourceStatus'."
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
if (-not (Test-Path -LiteralPath $ndkProperties -PathType Leaf) `
        -or (Get-Content -LiteralPath $ndkProperties -Raw) -notmatch `
        "Pkg[.]Revision\s*=\s*$([regex]::Escape($expectedNdkRevision))") {
    throw "Android NDK revision is not $expectedNdkRevision."
}
if ($env:OS -ne 'Windows_NT') {
    throw 'This checked-in RBSE0001 builder is the Windows-host entry point.'
}

$overlays = [ordered]@{
    (Join-Path $repositoryRoot 'mobile\sing-box-fork\patches\devour-certificate-sha256.patch') = $expectedPatchSha256
    (Join-Path $repositoryRoot 'mobile\sing-box-fork\patches\devour-android-platform-protect.patch') = $expectedPlatformProtectPatchSha256
    (Join-Path $repositoryRoot 'mobile\sing-box-fork\patches\devour-hysteria2-deferred-sni.patch') = $expectedDeferredSniPatchSha256
    (Join-Path $repositoryRoot 'mobile\sing-box-fork\devourmobile\configuration.go') = $expectedConfigurationSha256
    (Join-Path $repositoryRoot 'mobile\sing-box-fork\devourmobile\engine.go') = $expectedEngineSha256
    (Join-Path $repositoryRoot 'mobile\sing-box-fork\bridge\api.go') = $expectedBridgeSha256
    (Join-Path $repositoryRoot 'mobile\sing-box-fork\bridge\main.go') = $expectedMainSha256
    (Join-Path $repositoryRoot 'android\sing-box-fork\jni.c') = $expectedJniSha256
}
foreach ($overlay in $overlays.GetEnumerator()) {
    if (-not (Test-Path -LiteralPath $overlay.Key -PathType Leaf)) {
        throw "RBSE0001 overlay is missing: '$($overlay.Key)'."
    }
    $actualHash = (Get-FileHash -LiteralPath $overlay.Key `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -cne $overlay.Value) {
        throw "RBSE0001 overlay hash mismatch: '$($overlay.Key)'."
    }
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
$stagingRoot = Join-Path $temporaryParent `
    ('sing-box-android-{0}-{1}-{2}' -f $Abi, $PID, [DateTime]::UtcNow.Ticks)
& $gitPath -c advice.detachedHead=false clone --quiet --no-hardlinks `
    $sourceRoot $stagingRoot
if ($LASTEXITCODE -ne 0) {
    throw "Unable to stage exact sing-box commit $expectedCommit."
}
$resolvedStaging = (Resolve-Path -LiteralPath $stagingRoot).Path
$resolvedTemporaryParent = (Resolve-Path -LiteralPath $temporaryParent).Path
if (-not $resolvedStaging.StartsWith(
        $resolvedTemporaryParent + [System.IO.Path]::DirectorySeparatorChar,
        [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Unsafe sing-box staging path: '$resolvedStaging'."
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $repositoryRoot `
        (Join-Path 'out\android-sing-box' $Abi)
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$outputRoot = (Resolve-Path -LiteralPath $OutputDirectory).Path
$library = Join-Path $outputRoot 'libdevour-sing-box.so'
$licenseOutput = Join-Path $outputRoot 'sing-box-license.txt'

try {
    foreach ($sourcePatch in @(
            'mobile\sing-box-fork\patches\devour-certificate-sha256.patch',
            'mobile\sing-box-fork\patches\devour-android-platform-protect.patch',
            'mobile\sing-box-fork\patches\devour-hysteria2-deferred-sni.patch')) {
        & $gitPath -C $stagingRoot apply `
            (Join-Path $repositoryRoot $sourcePatch)
        if ($LASTEXITCODE -ne 0) {
            throw "Unable to apply the reviewed sing-box source overlay '$sourcePatch'."
        }
    }
    Copy-Item -LiteralPath `
        (Join-Path $repositoryRoot 'mobile\sing-box-fork\devourmobile') `
        -Destination (Join-Path $stagingRoot 'devourmobile') -Recurse
    $commandDirectory = Join-Path $stagingRoot 'cmd\devour-mobile'
    New-Item -ItemType Directory -Path $commandDirectory -Force | Out-Null
    foreach ($file in @('api.go', 'main.go')) {
        Copy-Item -LiteralPath `
            (Join-Path $repositoryRoot `
                (Join-Path 'mobile\sing-box-fork\bridge' $file)) `
            -Destination (Join-Path $commandDirectory $file)
    }
    Copy-Item -LiteralPath `
        (Join-Path $repositoryRoot 'android\sing-box-fork\jni.c') `
        -Destination (Join-Path $commandDirectory 'jni.c')

    $cacheRoot = Join-Path $repositoryRoot 'out\.codex-tmp\go-android-sing-box-cache'
    foreach ($path in @(
            (Join-Path $cacheRoot 'temp'),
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
    $env:TEMP = Join-Path $cacheRoot 'temp'
    $env:TMP = $env:TEMP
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
    $env:CGO_LDFLAGS = '-Wl,-soname=libdevour-sing-box.so'

    Push-Location $stagingRoot
    try {
        & $goPath get `
            'github.com/go-chi/chi/v5@v5.3.0' `
            'github.com/klauspost/compress@v1.18.7' `
            'golang.org/x/crypto@v0.55.0' `
            'golang.org/x/net@v0.58.0' `
            'golang.org/x/mod@v0.40.0' `
            'golang.org/x/sys@v0.47.0' `
            'golang.org/x/sync@v0.22.0' `
            'golang.org/x/text@v0.41.0'
        if ($LASTEXITCODE -ne 0) {
            throw "Android sing-box dependency overlay failed with exit code $LASTEXITCODE."
        }
        & $goPath mod tidy
        if ($LASTEXITCODE -ne 0) {
            throw "Android sing-box dependency closure failed with exit code $LASTEXITCODE."
        }
        $actualGoModSha256 = (Get-FileHash -LiteralPath `
            (Join-Path $stagingRoot 'go.mod') -Algorithm SHA256).Hash.ToLowerInvariant()
        $actualGoSumSha256 = (Get-FileHash -LiteralPath `
            (Join-Path $stagingRoot 'go.sum') -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualGoModSha256 -cne $expectedGoModSha256 `
                -or $actualGoSumSha256 -cne $expectedGoSumSha256) {
            throw "Android sing-box reviewed dependency closure hash mismatch: go.mod='$actualGoModSha256', go.sum='$actualGoSumSha256'."
        }
        # Keep DWARF in the candidate input. AGP strips the shipped .so and
        # retains the full records in native-debug-symbols.zip; -w here would
        # make file/line crash symbolication impossible to recover later.
        & $goPath build -tags 'with_gvisor,with_quic,with_utls' `
            -ldflags '-buildid=' -trimpath -buildvcs=false `
            -buildmode c-shared -o $library ./cmd/devour-mobile
        if ($LASTEXITCODE -ne 0) {
            throw "Android sing-box $Abi build failed with exit code $LASTEXITCODE."
        }
    } finally {
        Pop-Location
    }
    Copy-Item -LiteralPath (Join-Path $stagingRoot 'LICENSE') `
        -Destination $licenseOutput
} finally {
    if (Test-Path -LiteralPath $resolvedStaging) {
        Remove-Item -LiteralPath $resolvedStaging -Recurse -Force
    }
}

$elfHeader = (& $readElf -h $library | Out-String)
$dynamic = (& $readElf -d $library | Out-String)
$symbols = (& $readElf -Ws $library | Out-String)
if ($LASTEXITCODE -ne 0 `
        -or $elfHeader -notmatch "Machine:\s+$([regex]::Escape($expectedMachine))" `
        -or $dynamic -notmatch "SONAME.*\[libdevour-sing-box[.]so\]") {
    throw "Android sing-box $Abi ELF identity audit failed."
}
$goSymbols = (& $goPath tool nm $library | Out-String)
$goNmStatus = $LASTEXITCODE
if ($goNmStatus -ne 0) {
    throw "Unable to inspect Android sing-box Go symbols: exit $goNmStatus."
}
$goOpenPgpLinked = $goSymbols -match 'golang[.]org/x/crypto/openpgp'
if ($goOpenPgpLinked) {
    throw 'RBSE0001 links the unsupported golang.org/x/crypto/openpgp package.'
}
foreach ($entryPoint in @('nativeStart', 'nativeHealthy', 'nativeClose')) {
    $symbol = 'Java_app_devour_client_DevourUserspaceNativeBridge_' + $entryPoint
    if (-not $symbols.Contains($symbol)) {
        throw "Android sing-box $Abi lost JNI symbol '$symbol'."
    }
}
foreach ($entryPoint in @(
        'rbseAndroidTurnOn', 'rbseHealthy', 'rbseTurnOff')) {
    if ($symbols -notmatch "\b$entryPoint\b") {
        throw "Android sing-box $Abi lost binary bridge '$entryPoint'."
    }
}

$artifact = Get-Item -LiteralPath $library
$sha256 = (Get-FileHash -LiteralPath $library `
    -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [ordered]@{
    contract = 'RBSE0001'
    abi = $Abi
    apiLevel = $ApiLevel
    singBoxVersion = $expectedVersion
    singBoxTag = $expectedTag
    singBoxCommit = $actualCommit
    singBoxTree = $actualTree
    goVersion = $expectedGoVersion
    goExecutableSha256 = $actualGoExecutableSha256
    dependencyGoModSha256 = $actualGoModSha256
    dependencyGoSumSha256 = $actualGoSumSha256
    goOpenPgpLinked = $goOpenPgpLinked
    ndkRevision = $expectedNdkRevision
    buildTags = 'with_gvisor,with_quic,with_utls'
    configurationTransport = 'TYPED_CBOR_NO_JSON_NO_LOCAL_PROXY'
    certificatePin = 'LEAF_DER_SHA256'
    sourcePatchSha256 = $expectedPatchSha256
    platformProtectPatchSha256 = $expectedPlatformProtectPatchSha256
    license = 'GPL-3.0-or-later'
    licenseFile = 'sing-box-license.txt'
    licenseBytes = (Get-Item -LiteralPath $licenseOutput).Length
    licenseSha256 = (Get-FileHash -LiteralPath $licenseOutput `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    library = $artifact.Name
    bytes = $artifact.Length
    sha256 = $sha256
    acceptance = 'CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED'
}
$manifestPath = Join-Path $outputRoot `
    'libdevour-sing-box.manifest.json'
[System.IO.File]::WriteAllText(
    $manifestPath,
    ($manifest | ConvertTo-Json),
    (New-Object System.Text.UTF8Encoding($false)))

Write-Output "RBSE0001 Android $Abi candidate PASS"
Write-Output "library=$library"
Write-Output "bytes=$($artifact.Length)"
Write-Output "sha256=$sha256"
Write-Output 'acceptance=CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED'
