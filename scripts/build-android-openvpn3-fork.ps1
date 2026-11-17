<#
.SYNOPSIS
Builds one RBOVPN001 Android OpenVPN 3 Core JNI candidate.

.DESCRIPTION
Verifies an exact, clean OpenVPN 3 Core release/3.11.7 checkout, Android NDK
27.2.12479018, and the vcpkg baseline; cross-compiles Devour's JNI bridge and
OpenVPN Core for one supported ABI; then audits the ELF machine, SONAME,
runtime dependency, and JNI export surface. The output remains a candidate
until emulator and physical-device packet-flow acceptance is recorded.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $SourceDirectory,

    [Parameter(Mandatory = $true)]
    [string] $NdkRoot,

    [Parameter(Mandatory = $true)]
    [string] $VcpkgRoot,

    [Parameter(Mandatory = $true)]
    [ValidateSet('arm64-v8a', 'x86_64')]
    [string] $Abi,

    [ValidateRange(28, 36)]
    [int] $ApiLevel = 28,

    [string] $CMakeExecutable = 'cmake',

    [string] $NinjaExecutable = 'ninja',

    [string] $BuildDirectory = '',

    [string] $OutputDirectory = '',

    [string] $GitExecutable = 'git'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$expectedCommit = '18edfae7e7fd8051c93bd4746ec69be91eb02dbb'
$expectedTree = 'e4bdc67f4492b6997c64f521be8a9853f02fc6f2'
$expectedBranch = 'release/3.11.7'
$expectedVcpkgCommit = '40f3c709db80acf154ac4b17a1f83c564ebd022e'
$expectedNdkRevision = '27.2.12479018'
$expectedMplBytes = 17100
$expectedMplSha256 = `
    '9303ea1cfbf049945652668089d753fb1a7e1f2e52c680615c3d2cea7515c118'
$expectedBridgeSha256 = `
    '2174f68140bef52aba643d642c1161370bd79a4f936f22599e6fc78d50c95a73'
$expectedBridgeHeaderSha256 = `
    'e62c8f2718f18c71abcadc70d6032a10d8f9b3dcde86d5eb3b6817a3881ee9ae'
$expectedJniSha256 = `
    'a9d2cf09bd5dfdaf5d84b57e9fd489a2dd9b4c5d779e82a81330606fb1be64ed'
$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path

function Resolve-RequiredExecutable([string] $Value, [string] $Name) {
    if (Test-Path -LiteralPath $Value -PathType Leaf) {
        return (Resolve-Path -LiteralPath $Value).Path
    }
    $command = Get-Command -Name $Value -CommandType Application `
        -ErrorAction Stop | Select-Object -First 1
    if ($null -eq $command) {
        throw "$Name executable does not exist: '$Value'."
    }
    return $command.Source
}

foreach ($entry in @(
        [pscustomobject]@{ Path = $SourceDirectory; Name = 'OpenVPN 3 source' },
        [pscustomobject]@{ Path = $NdkRoot; Name = 'Android NDK root' },
        [pscustomobject]@{ Path = $VcpkgRoot; Name = 'vcpkg root' })) {
    if (-not (Test-Path -LiteralPath $entry.Path -PathType Container)) {
        throw "$($entry.Name) does not exist: '$($entry.Path)'."
    }
}
if ($env:OS -ne 'Windows_NT') {
    throw 'This checked-in RBOVPN001 builder is the Windows-host entry point.'
}

$sourceRoot = (Resolve-Path -LiteralPath $SourceDirectory).Path
$ndkPath = (Resolve-Path -LiteralPath $NdkRoot).Path
$vcpkgPath = (Resolve-Path -LiteralPath $VcpkgRoot).Path
$cmakePath = Resolve-RequiredExecutable $CMakeExecutable 'CMake'
$ninjaPath = Resolve-RequiredExecutable $NinjaExecutable 'Ninja'
$gitPath = Resolve-RequiredExecutable $GitExecutable 'Git'

$actualCommit = (& $gitPath -C $sourceRoot rev-parse HEAD).Trim()
$actualTree = (& $gitPath -C $sourceRoot rev-parse 'HEAD^{tree}').Trim()
$actualBranchCommit = `
    (& $gitPath -C $sourceRoot rev-list -n 1 $expectedBranch).Trim()
$sourceStatus = (& $gitPath -C $sourceRoot status --porcelain | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit `
        -or $actualTree -cne $expectedTree `
        -or $actualBranchCommit -cne $expectedCommit `
        -or -not [string]::IsNullOrEmpty($sourceStatus)) {
    throw "OpenVPN 3 identity mismatch: commit='$actualCommit', tree='$actualTree', branch='$actualBranchCommit', dirty='$sourceStatus'."
}

$vcpkgCommit = (& $gitPath -C $vcpkgPath rev-parse HEAD).Trim()
$vcpkgStatus = (& $gitPath -C $vcpkgPath status --porcelain | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $vcpkgCommit -cne $expectedVcpkgCommit `
        -or -not [string]::IsNullOrEmpty($vcpkgStatus)) {
    throw "vcpkg baseline checkout is not exact and clean: commit='$vcpkgCommit', dirty='$vcpkgStatus'."
}

$ndkProperties = Join-Path $ndkPath 'source.properties'
if (-not (Test-Path -LiteralPath $ndkProperties -PathType Leaf) `
        -or (Get-Content -LiteralPath $ndkProperties -Raw) -notmatch `
        "Pkg[.]Revision\s*=\s*$([regex]::Escape($expectedNdkRevision))") {
    throw "Android NDK revision is not $expectedNdkRevision."
}

$mplLicense = Join-Path $sourceRoot 'LICENSES\MPL-2.0.txt'
if (-not (Test-Path -LiteralPath $mplLicense -PathType Leaf)) {
    throw "OpenVPN 3 MPL-2.0 license is missing: '$mplLicense'."
}
$mplFile = Get-Item -LiteralPath $mplLicense
$mplSha256 = (Get-FileHash -LiteralPath $mplLicense `
    -Algorithm SHA256).Hash.ToLowerInvariant()
if ($mplFile.Length -ne $expectedMplBytes `
        -or $mplSha256 -cne $expectedMplSha256) {
    throw 'OpenVPN 3 MPL-2.0 license identity does not match release/3.11.7.'
}

$ownedInputs = [ordered]@{
    (Join-Path $repositoryRoot `
        'mobile\openvpn3-fork\DevourOpenVpn3Bridge.cpp') = $expectedBridgeSha256
    (Join-Path $repositoryRoot `
        'mobile\openvpn3-fork\DevourOpenVpn3Bridge.h') = $expectedBridgeHeaderSha256
    (Join-Path $repositoryRoot 'android\openvpn3-fork\jni.cpp') = $expectedJniSha256
}
foreach ($input in $ownedInputs.GetEnumerator()) {
    if (-not (Test-Path -LiteralPath $input.Key -PathType Leaf)) {
        throw "RBOVPN001 source is missing: '$($input.Key)'."
    }
    $actualHash = (Get-FileHash -LiteralPath $input.Key `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -cne $input.Value) {
        throw "RBOVPN001 source hash mismatch: '$($input.Key)'."
    }
}

$toolchainBin = Join-Path $ndkPath `
    'toolchains\llvm\prebuilt\windows-x86_64\bin'
$readElf = Join-Path $toolchainBin 'llvm-readelf.exe'
foreach ($requiredFile in @(
        $readElf,
        (Join-Path $ndkPath 'build\cmake\android.toolchain.cmake'),
        (Join-Path $vcpkgPath 'scripts\buildsystems\vcpkg.cmake'))) {
    if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
        throw "Required Android build input is missing: '$requiredFile'."
    }
}

if ($Abi -eq 'arm64-v8a') {
    $targetTriplet = 'arm64-android'
    $targetTriple = 'aarch64-linux-android'
    $expectedMachine = 'AArch64'
} else {
    $targetTriplet = 'x64-android'
    $targetTriple = 'x86_64-linux-android'
    $expectedMachine = 'Advanced Micro Devices X86-64'
}
$libcxx = Join-Path $ndkPath `
    "toolchains\llvm\prebuilt\windows-x86_64\sysroot\usr\lib\$targetTriple\libc++_shared.so"
if (-not (Test-Path -LiteralPath $libcxx -PathType Leaf)) {
    throw "Android C++ shared runtime is missing: '$libcxx'."
}

if ([string]::IsNullOrWhiteSpace($BuildDirectory)) {
    $BuildDirectory = Join-Path $repositoryRoot `
        (Join-Path 'out\build' "android-openvpn3-$Abi")
}
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $repositoryRoot `
        (Join-Path 'out\android-native-candidates\openvpn3' $Abi)
}
New-Item -ItemType Directory -Path $BuildDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$buildRoot = (Resolve-Path -LiteralPath $BuildDirectory).Path
$outputRoot = (Resolve-Path -LiteralPath $OutputDirectory).Path

$env:ANDROID_NDK_HOME = $ndkPath
$env:ANDROID_NDK_ROOT = $ndkPath
$configureArguments = @(
    '-S', $repositoryRoot,
    '-B', $buildRoot,
    '-G', 'Ninja',
    "-DCMAKE_MAKE_PROGRAM=$ninjaPath",
    '-DCMAKE_BUILD_TYPE=Release',
    "-DCMAKE_TOOLCHAIN_FILE=$vcpkgPath/scripts/buildsystems/vcpkg.cmake",
    "-DVCPKG_CHAINLOAD_TOOLCHAIN_FILE=$ndkPath/build/cmake/android.toolchain.cmake",
    "-DVCPKG_TARGET_TRIPLET=$targetTriplet",
    '-DVCPKG_HOST_TRIPLET=x64-windows',
    "-DANDROID_ABI=$Abi",
    "-DDEVOUR_ANDROID_ABI=$Abi",
    "-DANDROID_PLATFORM=android-$ApiLevel",
    '-DANDROID_STL=c++_shared',
    "-DANDROID_NDK=$ndkPath",
    '-DDEVOUR_EXPECTED_TARGET_PLATFORM=android',
    '-DDEVOUR_BUILD_GUI=OFF',
    '-DDEVOUR_BUILD_TESTS=OFF',
    '-DDEVOUR_ENABLE_DEMO_MODE=OFF',
    "-DDEVOUR_MOBILE_OPENVPN3_SOURCE_DIR=$sourceRoot"
)
& $cmakePath @configureArguments
if ($LASTEXITCODE -ne 0) {
    throw "Android OpenVPN 3 $Abi configure failed with exit code $LASTEXITCODE."
}
& $cmakePath --build $buildRoot --target devour_mobile_openvpn3 --parallel 2
if ($LASTEXITCODE -ne 0) {
    throw "Android OpenVPN 3 $Abi build failed with exit code $LASTEXITCODE."
}

$builtLibrary = Join-Path $buildRoot 'libdevour-openvpn3.so'
if (-not (Test-Path -LiteralPath $builtLibrary -PathType Leaf)) {
    throw "Android OpenVPN 3 build produced no library: '$builtLibrary'."
}
$library = Join-Path $outputRoot 'libdevour-openvpn3.so'
$runtimeLibrary = Join-Path $outputRoot 'libc++_shared.so'
Copy-Item -LiteralPath $builtLibrary -Destination $library -Force
Copy-Item -LiteralPath $libcxx -Destination $runtimeLibrary -Force

$elfHeader = (& $readElf -h $library | Out-String)
if ($LASTEXITCODE -ne 0) {
    throw "Unable to read Android OpenVPN 3 $Abi ELF header."
}
$dynamic = (& $readElf -d $library | Out-String)
if ($LASTEXITCODE -ne 0) {
    throw "Unable to read Android OpenVPN 3 $Abi dynamic section."
}
$symbols = (& $readElf -Ws $library | Out-String)
if ($LASTEXITCODE -ne 0 `
        -or $elfHeader -notmatch `
            "Machine:\s+$([regex]::Escape($expectedMachine))" `
        -or $dynamic -notmatch 'SONAME.*\[libdevour-openvpn3[.]so\]' `
        -or $dynamic -notmatch 'NEEDED.*\[libc[+][+]_shared[.]so\]') {
    throw "Android OpenVPN 3 $Abi ELF identity audit failed."
}
foreach ($entryPoint in @(
        'nativeStart', 'nativeHealthy', 'nativeConnected', 'nativeClose')) {
    $symbol = `
        'Java_app_devour_client_DevourOpenVpnNativeBridge_' + $entryPoint
    if (-not $symbols.Contains($symbol)) {
        throw "Android OpenVPN 3 $Abi lost JNI symbol '$symbol'."
    }
}

$licenseOutput = Join-Path $outputRoot 'openvpn3-mpl-2.0.txt'
Copy-Item -LiteralPath $mplLicense -Destination $licenseOutput -Force
$artifact = Get-Item -LiteralPath $library
$runtimeArtifact = Get-Item -LiteralPath $runtimeLibrary
$sha256 = (Get-FileHash -LiteralPath $library `
    -Algorithm SHA256).Hash.ToLowerInvariant()
$runtimeSha256 = (Get-FileHash -LiteralPath $runtimeLibrary `
    -Algorithm SHA256).Hash.ToLowerInvariant()
$cmakeVersion = (& $cmakePath --version | Select-Object -First 1).Trim()
$ninjaVersion = (& $ninjaPath --version | Select-Object -First 1).Trim()
$manifest = [ordered]@{
    contract = 'RBOVPN001'
    abi = $Abi
    apiLevel = $ApiLevel
    openVpn3Branch = $expectedBranch
    openVpn3Commit = $actualCommit
    openVpn3Tree = $actualTree
    vcpkgCommit = $vcpkgCommit
    opensslVersion = '3.6.3'
    ndkRevision = $expectedNdkRevision
    cmake = $cmakeVersion
    ninja = $ninjaVersion
    bridgeSha256 = $expectedBridgeSha256
    bridgeHeaderSha256 = $expectedBridgeHeaderSha256
    jniSha256 = $expectedJniSha256
    license = 'MPL-2.0'
    licenseFile = 'openvpn3-mpl-2.0.txt'
    licenseBytes = $expectedMplBytes
    licenseSha256 = $mplSha256
    library = $artifact.Name
    bytes = $artifact.Length
    sha256 = $sha256
    cxxRuntime = $runtimeArtifact.Name
    cxxRuntimeBytes = $runtimeArtifact.Length
    cxxRuntimeSha256 = $runtimeSha256
    acceptance = 'CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED'
}
$manifestPath = Join-Path $outputRoot `
    'libdevour-openvpn3.manifest.json'
[System.IO.File]::WriteAllText(
    $manifestPath,
    ($manifest | ConvertTo-Json),
    (New-Object System.Text.UTF8Encoding($false)))

Write-Output "RBOVPN001 Android $Abi candidate PASS"
Write-Output "library=$library"
Write-Output "bytes=$($artifact.Length)"
Write-Output "sha256=$sha256"
Write-Output "cxxRuntimeSha256=$runtimeSha256"
Write-Output 'acceptance=CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED'
