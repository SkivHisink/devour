<#
.SYNOPSIS
Builds the Windows AmneziaWG, Hysteria2 and Xray engines from the sources
prepared by prepare-windows-engine-security-deps.py.

.DESCRIPTION
Produces the RAWG0007 (tunnel.dll), RHY20005 (hysteria.exe) and RXRY0005
(xray.exe) bundles without network access, Docker or upstream prebuilt
engine executables. For every selected engine the script, stopping at the
first failure:

  1. verifies the pinned official go1.26.12.windows-amd64.zip archive and
     extracts it afresh into a private work directory (compiler, linker,
     assembler, cgo and GOROOT sources all come from that archive); for
     AmneziaWG also verifies the pinned llvm-mingw tree digest and the
     signed Wintun files;
  2. verifies the exact digest, file count, reviewed module files and license
     of the prepared source tree;
  3. builds twice with -mod=vendor, GOPROXY=off, GOTOOLCHAIN=local and
     separate empty build caches, and requires byte-identical results;
  4. requires the pinned output size/SHA-256;
  5. audits the stripped artifact's Go build metadata for the reviewed
     dependency versions and an unstripped twin for golang.org/x/crypto/openpgp;
  6. re-verifies the source tree digest, then emits exactly the bundle files
     plus the manifest into <OutputDirectory>/<amneziawg|hysteria2|xray>.

Source tree digest (also used for the llvm-mingw tree): SHA-256 over the UTF-8
text formed by, for every regular file under the tree sorted by ordinal
relative path with forward slashes, the line "<relpath>`t<bytes>`t<sha256hex>`n".
Reparse points and non-printable-ASCII paths are refused. The Windows Hysteria
input digest uses name-only markers for the protected upstream fixtures that
the preparation step omits from the source stage.

The only prebuilt runtime binary placed in a bundle is the official
Authenticode-signed Wintun 0.14.1 driver library and its license.

.PARAMETER OwnerSingleBuild
Builds one stripped AWG or Hysteria2 binary for local diagnostics using the
selected Go build cache. Its receipt records the skipped reproducibility and
symbol audits. Release packaging and provisioning reject this diagnostic
receipt. Run without this switch to produce an admissible release bundle.
#>
[CmdletBinding()]
param(
    [ValidateSet('amneziawg', 'hysteria', 'xray', 'all')]
    [string] $Engine = 'all',

    [Parameter(Mandatory = $true)]
    [string] $OutputDirectory,

    # The pinned official Go archive. It is hash-checked and freshly extracted
    # into this run's private work directory; no pre-extracted GOROOT is used.
    [string] $GoArchive,

    # Read-only source trees produced by prepare-windows-engine-security-deps.py.
    [string] $PreparedSourceRoot,

    [string] $LlvmMingwRoot,

    [string] $WintunDirectory,

    # Write the bundle files directly into -OutputDirectory instead of
    # <OutputDirectory>\<amneziawg|hysteria2|xray>. Single -Engine only.
    [switch] $FlatOutput,

    [switch] $OwnerSingleBuild,

    # Required in owner mode; an existing cache is reused, never cleaned.
    [string] $OwnerBuildCacheDirectory,

    # Record a candidate output digest during an owner diagnostic build. A
    # subsequent full reproducible build must enforce the reviewed output pin.
    [switch] $OwnerRecordNewOutputPin,

    # A dependency-free named-file test; never loads the native DLL or changes
    # Windows networking. Available only with the explicit owner exception.
    [switch] $OwnerRunRouteChoiceTest,

    # First build of a new Xray source pin into a separate output directory.
    # Still requires both offline rebuilds and the linked-symbol audit.
    [switch] $RecordNewXrayOutputPin,

    # Measure new output pins while retaining the two builds and symbol audit.
    [switch] $RecordNewOutputPins
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($OwnerSingleBuild) {
    [Diagnostics.Process]::GetCurrentProcess().PriorityClass = [Diagnostics.ProcessPriorityClass]::High
    if ($Engine -cnotin @('amneziawg', 'hysteria') -or -not $OwnerBuildCacheDirectory) {
        throw '-OwnerSingleBuild requires a single -Engine amneziawg/hysteria and an existing -OwnerBuildCacheDirectory.'
    }
    if ($OwnerRunRouteChoiceTest -and $Engine -cne 'amneziawg') { throw '-OwnerRunRouteChoiceTest is AWG-only.' }
    Write-Warning 'Owner single-build output is for local diagnostics. Release packaging and provisioning reject its receipt.'
}
elseif ($OwnerBuildCacheDirectory -or $OwnerRecordNewOutputPin -or $OwnerRunRouteChoiceTest) {
    throw 'Owner build parameters require -OwnerSingleBuild.'
}

if ($FlatOutput -and $Engine -eq 'all') {
    throw '-FlatOutput requires a single -Engine (amneziawg, hysteria or xray).'
}
if ($RecordNewXrayOutputPin -and ($Engine -cne 'xray' -or $OwnerSingleBuild)) {
    throw '-RecordNewXrayOutputPin requires a reproducible, Xray-only build.'
}
if ($RecordNewOutputPins -and ($OwnerSingleBuild -or $FlatOutput)) {
    throw '-RecordNewOutputPins requires a reproducible build in a separate bundle directory.'
}

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (-not $GoArchive) {
    $GoArchive = Join-Path $repositoryRoot 'out\toolchains\go1.26.12.windows-amd64.zip'
}
if (-not $PreparedSourceRoot) {
    $PreparedSourceRoot = Join-Path $repositoryRoot 'out\windows-engine-security\source'
}
if (-not $LlvmMingwRoot) {
    $LlvmMingwRoot = Join-Path $repositoryRoot `
        'out\deps\amneziawg-windows-src\.deps\llvm-mingw'
}
if (-not $WintunDirectory) {
    $WintunDirectory = Join-Path $repositoryRoot `
        'out\deps\amneziawg-windows-src\.deps\wintun'
}

$goVersion = 'go1.26.12'
$goExecutableSha256 =
    'a8fad7a4f4d426b19d6b2e6def4f2b244f1829aabfc68c80ea315e59f6210665'
# DEVOUR_AMNEZIAWG_WINDOWS_GO_ARCHIVE/_SHA256 (official go.dev release).
$goArchiveName = 'go1.26.12.windows-amd64.zip'
$goArchiveBytes = 75203661
$goArchiveSha256 =
    '9c7ccefaccc9865cc5493fb02f6eddc053d45acbc6e86f30ab6c400613d7fcf4'
# The pinned llvm-mingw-20201020-msvcrt-x86_64.zip archive
# (DEVOUR_AMNEZIAWG_WINDOWS_LLVM_MINGW_SHA256) is not available locally; the
# extracted tree is pinned instead with the same digest as the source trees.
$llvmMingwTreeDigest =
    'fd5a272f59af67f6c061b0da9e254202fcbde988cd7d770322fbacb0813aa1fb'
$llvmMingwTreeFiles = 5171
$buildSignature =
    'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'
$acceptance = if ($OwnerSingleBuild) {
    'LOCAL_DIAGNOSTIC_ONLY_NOT_PACKAGE_ADMISSIBLE'
} else {
    'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
}

$wintunVersion = '0.14.1'
$wintunBytes = 427552
$wintunSha256 =
    'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
$wintunSignerThumbprint = 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45'
$wintunLicenseBytes = 5431
$wintunLicenseSha256 =
    '183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2'

# RAWG0007: amnezia-vpn/amneziawg-windows v3.0.2 source with staged dependencies.
# The prepared source includes the pinned go.mod/go.sum and vendored Go
# dependency overlay plus the Devour fix of the root (embeddable) package:
# defaultroutemonitor.go and
# its use in interfacewatcher.go (sockets bound to the default-route interface,
# as tunnel/ does) and the interface DNS in addressconfig.go. The neutral
# agent-managed V2 helper binds only the routed underlay selected by the agent.
$amneziaWgPin = @{
    Contract = 'RAWG0007'
    Directory = 'amneziawg'
    SourceDirectory = 'third_party/amneziawg-windows'
    SourceTreeDigest = '60bfd2329528106009faf721959673eb7764137400e7ea133e66c5eb4a879ab8'
    SourceTreeFiles = 1024
    SourcePatchRecord = 'packaging/amneziawg-windows-v3-standby/physical-underlay-only.patch'
    SourcePatchRecordBytes = 7687
    SourcePatchRecordSha256 = 'ec7908c8c10a87ed7447f9c95b65564d42f91a61e5b7c25ecc7f333927dd1e2a'
    Version = '3.0.2'
    Tag = 'v3.0.2'
    Repository = 'https://github.com/amnezia-vpn/amneziawg-windows.git'
    Commit = '575626d8f8aa5b64114cf378a08e54bf852d909b'
    Tree = '9e5013072c6b16267f465202e5bb6c4eb3f9b24c'
    Output = 'tunnel.dll'
    Bytes = 5312512
    Sha256 = 'db82ea21d952a65c8e2355e9291037a59ca2a0207d939f61d234fecf5c2308c5'
    # go.mod/go.sum in the vendored tree must be the reviewed overlay bytes.
    ModuleFiles = [ordered]@{
        'go.mod' = @(327, 'd49a0828deab60114788ed133579ed0af5d56f2bd89aec59baca033fabd88a05')
        'go.sum' = @(2340, 'd4b28ca280bcb22245e60c08996f89509643c28d72ff62998bd76f6345b048d9')
    }
    Dependencies = [ordered]@{
        'golang.org/x/crypto' = 'v0.60.0'
        'golang.org/x/net' = 'v0.64.0'
        'golang.org/x/sys' = 'v0.50.0'
        'golang.org/x/text' = 'v0.44.0'
    }
}

# RHY20005: apernet/hysteria app/v2.12.1 with the Windows dependency overlay.
$hysteriaPin = @{
    Contract = 'RHY20005'
    Directory = 'hysteria2'
    SourceDirectory = 'third_party/hysteria'
    SourceTreeDigest = 'd9365d585425fd726a77dd6f78158991c97dda1e9448f4d4273dc477bed48dff'
    SourceTreeFiles = 3405
    # These public upstream test fixtures are never read, compiled or packaged.
    # The build-input digest uses a name-only marker for each, rather than
    # claiming to verify secret-like file contents forbidden in this workspace.
    SourceTreeDigestScope = 'BUILD_INPUTS_EXCLUDING_SECRET_TEST_FIXTURES_V1'
    SourceTreeExcludedFiles = @('core/internal/integration_tests/test.key',
        'app/internal/http/test.key', 'vendor/github.com/subosito/gotenv/.env',
        'vendor/github.com/subosito/gotenv/.env.invalid',
        'vendor/github.com/go-viper/mapstructure/v2/.envrc',
        'vendor/github.com/libdns/porkbun/.env_template',
        'vendor/github.com/sagikazarmark/locafero/.envrc',
        'vendor/github.com/spf13/viper/.envrc')
    Version = '2.12.1'
    Tag = 'app/v2.12.1'
    Repository = 'https://github.com/apernet/hysteria.git'
    Commit = '14e9fff1d972ab0187ac7fcf75b9514dc8664065'
    Tree = '39ad00e06933ebcc3077e825cc0ac969875a03cd'
    Output = 'hysteria.exe'
    Bytes = 23368192
    Sha256 = '40208d5e48ccdae891f8c36703f4503696a91907f25601d8ce3e4e3506273495'
    ModuleFiles = [ordered]@{
        'app/go.mod' = @(4269, '009b11bc3d6bb3a78c2b994f33c8e71eb03a0f141ee7da88385ef959640f9a57')
        'app/go.sum' = @(24905, '8ad9bb145859e9c66139c791a63e9c148d9ec52cdfcec1f237777705058ac209')
        'core/go.mod' = @(921, 'b028e346ca32bbb96f32633f127ffb9b8936851726fdae79faebc29633f8bc07')
        'core/go.sum' = @(5630, '6bc7edcc1838d45715227601820f4171bd45c38ca8508578f8b2fc9e5bc6d043')
        'extras/go.mod' = @(1926, '984b0101f3b09309a9c343b03bb88f1d6e6aae65727272cf23a4d55731d996d0')
        'extras/go.sum' = @(13634, '17097ff386aee68f963678da1bb64caf1cb028a0b30883ed3ae32758583f6129')
        'go.work' = @(44, '2451048e14e479be34575510fafafb2560dbeb2b735e5b7dcbec01876d569850')
        # The reviewed overlay leaves go.work.sum at the exact upstream bytes.
        'go.work.sum' = @(42736, 'e3caf68a97eaf6477b31b8d90dbe7ecf64e9b742c08aadb0ff3062f762198f44')
    }
    # Upstream app/v2.12.1 hashes of the same files; metadata only.
    UpstreamModuleSha256 = [ordered]@{
        'app/go.mod' = 'c0d37fa69aa04d5e44a7a9361f8063ec3766d69336de451ffcfcfa3ab2e4d66b'
        'app/go.sum' = '9ba022978a6314857c80f0c3e3f6f8f736af33e80dd6da297c469dcfead144c7'
        'core/go.mod' = 'e14b8afa090de8cd1f53be1ce18e9e111910d5810198c73178310159a6568e0e'
        'core/go.sum' = '0e6f8dc39e0fc4222f47e1e13ad0c52cbf656a7a3002289c430bccdbbec7654c'
        'extras/go.mod' = 'f31b6ed18d49665cb4f9de556097eb2159c38b8fe9d9d1f93ae5e6159fe3c93a'
        'extras/go.sum' = '26d8c9171a9fc9f52856d4a00126b76774949362165217d77c8b136a15468118'
        'go.work' = '22bfdac051c4f61f969d9f5e0965eddb0f110b297b0730c666fab8dc516495da'
        'go.work.sum' = 'e3caf68a97eaf6477b31b8d90dbe7ecf64e9b742c08aadb0ff3062f762198f44'
    }
    License = 'MIT'
    LicenseSource = 'LICENSE.md'
    LicenseFile = 'hysteria-license.md'
    LicenseBytes = 1052
    LicenseSha256 = 'b279cfdac4db4b077f0660b5d8156d50a8bc7bd410036dc356499af43c4e84f5'
    # The applied overlay stays in the repository as the review record.
    OverlayRecord = 'packaging/hysteria-v2.12.1-security/windows-go-1.26.12-dependencies.json'
    OverlayRecordBytes = 6353
    OverlayRecordSha256 = '71307931748f2316060e29e18be8d539978cb1e4f367df8c5530a75735013e6e'
    BuildDate = '2026-08-09T01:58:23Z'
    QuicGoVersion = 'v0.61.1-0.20260806010916-184d081eef3e'
    Dependencies = [ordered]@{
        'github.com/andybalholm/brotli' = 'v1.2.7'
        'github.com/klauspost/compress' = 'v1.20.2'
        'github.com/pion/dtls/v3' = 'v3.1.14'
        'golang.org/x/crypto' = 'v0.60.0'
        'golang.org/x/net' = 'v0.64.0'
        'golang.org/x/text' = 'v0.44.0'
    }
}

# RXRY0005: XTLS/Xray-core v26.3.27 source with staged dependencies.
# by packaging/xray-v26.3.27-security/windows and `go mod vendor`.
$xrayPin = @{
    Contract = 'RXRY0005'
    Directory = 'xray'
    SourceDirectory = 'third_party/xray-core'
    StagingRecord = 'packaging/xray-v26.3.27-security/windows/staging-inputs.json'
    StagingRecordBytes = 234
    StagingRecordSha256 = '68a7a1ca066fe0eaefaaeb052499e09d81d144ae62a3d799756c2b254c1d2099'
    Version = '26.3.27'
    Tag = 'v26.3.27'
    Repository = 'https://github.com/XTLS/Xray-core.git'
    Commit = 'd2758a023cd7f4174a5a5fa4ff66e487d4342ba0'
    Tree = 'dbcb1d31713edfcf5860cf35feee0632e9117893'
    Output = 'xray.exe'
    Bytes = 36527104
    Sha256 = '0523e3ea3b074d1a1fc6ee1707d7643251fd1506b1fc5bc2f7f497c327a2d8fc'
    ModuleFiles = [ordered]@{
        'go.mod' = @(2073, '89aba11359b0f82abb0683f8c0b30cf236faac7c7cbaff76fb588b12e6d92da7')
        'go.sum' = @(15338, '13861e1a5eacdd72e01572e36d167150575342d68b1d564039e6a6b2ff0d1cb6')
    }
    UpstreamGoModSha256 = '59b6bcc54671552945b07780021177a137a1e85d4c32b374e9a49a68ae018749'
    UpstreamGoSumSha256 = '73b6160af7e1cc8769d5a5911fb931e8f0659e967314e2748c83fe315c922d14'
    License = 'MPL-2.0'
    LicenseSource = 'LICENSE'
    LicenseFile = 'xray-license.txt'
    LicenseBytes = 16725
    LicenseSha256 = '1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5'
    Dependencies = [ordered]@{
        'google.golang.org/grpc' = 'v1.83.2'
        'github.com/andybalholm/brotli' = 'v1.2.7'
        'github.com/klauspost/compress' = 'v1.20.2'
        'golang.org/x/crypto' = 'v0.60.0'
        'golang.org/x/net' = 'v0.64.0'
        'golang.org/x/sys' = 'v0.50.0'
        'github.com/amnezia-vpn/amneziawg-go/v3' = 'v3.0.1'
        'golang.org/x/text' = 'v0.44.0'
    }
}

function Get-Sha256Hex {
    param([Parameter(Mandatory = $true)] [string] $Path)

    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.
        ToLowerInvariant()
}

function Assert-ExactFile {
    param(
        [Parameter(Mandatory = $true)] [string] $Path,
        [Parameter(Mandatory = $true)] [long] $Bytes,
        [Parameter(Mandatory = $true)] [string] $Sha256,
        [Parameter(Mandatory = $true)] [string] $Label
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label is missing: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Label must not be a reparse point: $Path"
    }
    $actualSha256 = Get-Sha256Hex -Path $Path
    if ($item.Length -ne $Bytes -or $actualSha256 -cne $Sha256) {
        throw "$Label is $($item.Length) bytes/$actualSha256, expected $Bytes bytes/$Sha256."
    }
}

function Resolve-ExistingDirectory {
    param(
        [Parameter(Mandatory = $true)] [string] $Path,
        [Parameter(Mandatory = $true)] [string] $Label
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "$Label is not a directory: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Label must not be a reparse point: $Path"
    }
    return $item.FullName.TrimEnd('\')
}

function Get-SourceTreeDigest {
    param([Parameter(Mandatory = $true)] [string] $Root,
        [string[]] $ExcludedTestFixtures = @())

    $lines = [Collections.Generic.List[string]]::new()
    # Pin each declared exclusion by name even in sanitized source copies.
    # Their presence and contents are outside the reviewed build-input scope.
    foreach ($fixture in $ExcludedTestFixtures) {
        $lines.Add("$fixture`tEXCLUDED_TEST_FIXTURE`n")
    }
    $pending = [Collections.Generic.Stack[object]]::new()
    $pending.Push(@([IO.DirectoryInfo]::new($Root), ''))
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        while ($pending.Count -gt 0) {
            $current = $pending.Pop()
            foreach ($entry in $current[0].EnumerateFileSystemInfos()) {
                if (($entry.Attributes -band
                        [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Source tree contains a reparse point: $($entry.FullName)"
                }
                $relative = if ($current[1]) {
                    $current[1] + '/' + $entry.Name
                }
                else {
                    $entry.Name
                }
                if ($relative -cnotmatch '^[\x20-\x7e]+$') {
                    throw "Source tree path is not printable ASCII: $relative"
                }
                if ($entry -is [IO.DirectoryInfo]) {
                    $pending.Push(@($entry, $relative))
                    continue
                }
                if ($ExcludedTestFixtures -ccontains $relative) {
                    continue
                }
                if ($relative -match '(^|/)(\.env[^/]*|secrets)(/|$)' -or
                    $relative -match '\.(key|pem|pfx)$') {
                    throw "Source digest refuses a secret-like file: $relative"
                }
                $stream = [IO.File]::Open($entry.FullName, [IO.FileMode]::Open,
                    [IO.FileAccess]::Read, [IO.FileShare]::Read)
                try {
                    $length = $stream.Length
                    $digest = $sha256.ComputeHash($stream)
                }
                finally {
                    $stream.Dispose()
                }
                $hex = ([BitConverter]::ToString($digest) -replace '-', '').
                    ToLowerInvariant()
                $lines.Add("$relative`t$length`t$hex`n")
            }
        }
        $sorted = $lines.ToArray()
        [Array]::Sort($sorted, [StringComparer]::Ordinal)
        $text = [string]::Concat($sorted)
        $treeDigest = $sha256.ComputeHash(
            [Text.UTF8Encoding]::new($false).GetBytes($text))
        return [pscustomobject]@{
            Digest = ([BitConverter]::ToString($treeDigest) -replace '-', '').
                ToLowerInvariant()
            Files = $sorted.Length
        }
    }
    finally {
        $sha256.Dispose()
    }
}

function Assert-SourceTree {
    param(
        [Parameter(Mandatory = $true)] [hashtable] $Pin,
        [Parameter(Mandatory = $true)] [string] $Root,
        [Parameter(Mandatory = $true)] [string] $Stage
    )

    $exclusions = if ($Pin.ContainsKey('SourceTreeExcludedFiles')) { $Pin.SourceTreeExcludedFiles } else { @() }
    $tree = Get-SourceTreeDigest -Root $Root -ExcludedTestFixtures $exclusions
    if ($tree.Digest -cne $Pin.SourceTreeDigest -or
        $tree.Files -ne $Pin.SourceTreeFiles) {
        throw "$($Pin.Contract) source tree $($Pin.SourceDirectory) $Stage is $($tree.Files) files/$($tree.Digest), expected $($Pin.SourceTreeFiles) files/$($Pin.SourceTreeDigest)."
    }
}

function Remove-WorkDirectory {
    param([Parameter(Mandatory = $true)] [string] $Path)

    $resolved = [IO.Path]::GetFullPath($Path)
    if (-not [string]::Equals([IO.Path]::GetDirectoryName($resolved),
            $outputRoot, [StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($resolved) -cnotmatch
            '^\.(work|bundle)-(amneziawg|hysteria2|xray|toolchain)-[0-9a-f]{32}$') {
        throw 'Refusing to remove an unvalidated engine build directory.'
    }
    if (-not (Test-Path -LiteralPath $resolved)) {
        return
    }
    if (((Get-Item -LiteralPath $resolved -Force).Attributes -band
            [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Refusing to remove a redirected engine build directory.'
    }
    $lastError = $null
    foreach ($attempt in 1..20) {
        try {
            Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Stop
            return
        }
        catch {
            $lastError = $_
            if ($attempt -lt 20) {
                Start-Sleep -Milliseconds 250
            }
        }
    }
    throw "Unable to remove engine build directory after bounded retries: $resolved. $lastError"
}

function Invoke-PinnedGo {
    param(
        [Parameter(Mandatory = $true)] [string] $WorkingDirectory,
        [Parameter(Mandatory = $true)] [Collections.IDictionary] $Environment,
        [Parameter(Mandatory = $true)] [string[]] $Arguments,
        [Parameter(Mandatory = $true)] [string] $FailureMessage
    )

    # Every variable that can change module resolution, toolchain selection or
    # code generation is set or removed explicitly for this one invocation.
    $saved = @{}
    foreach ($name in $Environment.Keys) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }
    $savedPreference = $ErrorActionPreference
    Push-Location -LiteralPath $WorkingDirectory
    try {
        foreach ($entry in $Environment.GetEnumerator()) {
            [Environment]::SetEnvironmentVariable(
                $entry.Key, $entry.Value, 'Process')
        }
        # Go reports diagnostics on stderr; collect them as text and rely on
        # the exit code instead of PowerShell's native-stderr error handling.
        $ErrorActionPreference = 'Continue'
        $output = @(& $goExecutable @Arguments 2>&1 | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $savedPreference
        foreach ($entry in $saved.GetEnumerator()) {
            [Environment]::SetEnvironmentVariable(
                $entry.Key, $entry.Value, 'Process')
        }
        Pop-Location
    }
    if ($exitCode -ne 0) {
        throw "$FailureMessage (exit $exitCode): $($output -join [Environment]::NewLine)"
    }
    return , $output
}

function New-BaseGoEnvironment {
    # Every variable that can select another toolchain, reach the network,
    # change code generation/linking or inject flags is pinned or removed
    # ($null deletes it for the child process), so nothing inherited from the
    # caller's environment can reach the build.
    if (-not $goTelemetryDirectory) {
        throw 'The private Go telemetry directory must exist before any go invocation.'
    }
    $systemRoot = [Environment]::GetFolderPath('Windows')
    $environment = [ordered]@{
        GOROOT = $goRootPath
        GOROOT_FINAL = $null
        GOPATH = $null
        GOMODCACHE = $null
        GOCACHE = $null
        GOCACHEPROG = $null
        GOTMPDIR = $null
        TEMP = (Join-Path $repositoryRoot 'out\diag\tmp')
        TMP = (Join-Path $repositoryRoot 'out\diag\tmp')
        TMPDIR = (Join-Path $repositoryRoot 'out\diag\tmp')
        GOENV = 'off'
        # cmd/go telemetry: with the caller's profile in mode "on" a due
        # report is POSTed to telemetry.go.dev, and GOPROXY=off does not stop
        # it. Every invocation uses this run's private telemetry directory,
        # whose mode file says "off"; the child/upload markers are removed.
        TEST_TELEMETRY_DIR = $goTelemetryDirectory
        GOTELEMETRY = 'off'
        GO_TELEMETRY_CHILD = $null
        GO_TELEMETRY_CHILD_UPLOAD = $null
        GOFLAGS = '-p=1'
        GOMAXPROCS = '1'
        GO111MODULE = 'on'
        GOTOOLCHAIN = 'local'
        GOPROXY = 'off'
        GOSUMDB = 'off'
        GONOSUMDB = $null
        GONOPROXY = $null
        GOPRIVATE = $null
        GOINSECURE = $null
        GOVCS = $null
        GOAUTH = $null
        GOWORK = 'off'
        GOOS = 'windows'
        GOARCH = 'amd64'
        GOAMD64 = 'v1'
        GO386 = $null
        GOARM = $null
        GOARM64 = $null
        GOEXPERIMENT = $null
        GOFIPS140 = 'off'
        GODEBUG = $null
        GOTOOLDIR = $null
        GOBIN = $null
        GCCGO = $null
        CGO_ENABLED = '0'
        CC = $null
        CXX = $null
        FC = $null
        AR = $null
        PKG_CONFIG = $null
        CGO_CFLAGS = $null
        CGO_CPPFLAGS = $null
        CGO_CXXFLAGS = $null
        CGO_FFLAGS = $null
        CGO_LDFLAGS = $null
        CGO_CFLAGS_ALLOW = $null
        CGO_CFLAGS_DISALLOW = $null
        CGO_CPPFLAGS_ALLOW = $null
        CGO_CPPFLAGS_DISALLOW = $null
        CGO_CXXFLAGS_ALLOW = $null
        CGO_CXXFLAGS_DISALLOW = $null
        CGO_FFLAGS_ALLOW = $null
        CGO_FFLAGS_DISALLOW = $null
        CGO_LDFLAGS_ALLOW = $null
        CGO_LDFLAGS_DISALLOW = $null
        # Variables the llvm-mingw clang/lld driver (or a GCC-compatible
        # driver) honors: include/library search paths, tool lookup, driver
        # argument injection, embedded dates and dependency side outputs.
        CPATH = $null
        C_INCLUDE_PATH = $null
        CPLUS_INCLUDE_PATH = $null
        OBJC_INCLUDE_PATH = $null
        OBJCPLUS_INCLUDE_PATH = $null
        LIBRARY_PATH = $null
        COMPILER_PATH = $null
        GCC_EXEC_PREFIX = $null
        SDKROOT = $null
        CCC_OVERRIDE_OPTIONS = $null
        CCC_ADD_ARGS = $null
        CL = $null
        _CL_ = $null
        INCLUDE = $null
        LIB = $null
        LIBPATH = $null
        LINK = $null
        _LINK_ = $null
        SOURCE_DATE_EPOCH = $null
        DEPENDENCIES_OUTPUT = $null
        SUNPRO_DEPENDENCIES = $null
        CC_PRINT_OPTIONS = $null
        CC_PRINT_HEADERS = $null
        CC_LOG_DIAGNOSTICS = $null
        PKG_CONFIG_PATH = $null
        PKG_CONFIG_LIBDIR = $null
        PKG_CONFIG_SYSROOT_DIR = $null
        MSYSTEM = $null
        MINGW_PREFIX = $null
        MINGW_CHOST = $null
        PATH = (Join-Path $goRootPath 'bin') + ';' +
            (Join-Path $systemRoot 'System32') + ';' + $systemRoot
    }
    return $environment
}

function New-GoEnvironment {
    param(
        [Parameter(Mandatory = $true)] [string] $WorkRoot,
        [Parameter(Mandatory = $true)] [string] $CacheName,
        [Parameter(Mandatory = $true)] [string] $Workspace,
        [Parameter(Mandatory = $true)] [bool] $Cgo
    )

    $environment = New-BaseGoEnvironment
    $environment.GOPATH = Join-Path $WorkRoot 'gopath'
    $environment.GOMODCACHE = Join-Path $WorkRoot 'gomodcache'
    $environment.GOCACHE = Join-Path $WorkRoot $CacheName
    $environment.GOWORK = $Workspace
    if ($Cgo) {
        # Exactly the upstream build.cmd/Build-Tunnel cgo environment, with
        # PATH reduced to the pinned compiler, Go and the Windows directories.
        $compilerDirectory = Join-Path $llvmRootPath 'bin'
        $environment.PATH = $compilerDirectory + ';' + $environment.PATH
        $environment.PATHEXT = '.exe'
        $environment.GOARM = '7'
        $environment.CGO_ENABLED = '1'
        $environment.CC = Join-Path $compilerDirectory 'x86_64-w64-mingw32-gcc.exe'
        $environment.CGO_CFLAGS =
            '-O3 -Wall -Wno-unused-function -Wno-switch -std=gnu11 -DWINVER=0x0601'
        $environment.CGO_LDFLAGS =
            '-Wl,--dynamicbase -Wl,--nxcompat -Wl,--export-all-symbols -Wl,--high-entropy-va'
    }
    return $environment
}

function Assert-ModuleFiles {
    param(
        [Parameter(Mandatory = $true)] [hashtable] $Pin,
        [Parameter(Mandatory = $true)] [string] $Root
    )

    foreach ($entry in $Pin.ModuleFiles.GetEnumerator()) {
        Assert-ExactFile -Path (Join-Path $Root $entry.Key) `
            -Bytes $entry.Value[0] -Sha256 $entry.Value[1] `
            -Label "$($Pin.Contract) reviewed $($entry.Key)"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $Root 'vendor\modules.txt') `
            -PathType Leaf)) {
        throw "$($Pin.Contract) source tree has no vendor/modules.txt."
    }
}

function Assert-BuildMetadata {
    param(
        [Parameter(Mandatory = $true)] [hashtable] $Pin,
        [Parameter(Mandatory = $true)] [string] $Artifact,
        [Parameter(Mandatory = $true)] [string] $SourceRoot,
        [Parameter(Mandatory = $true)] [Collections.IDictionary] $Environment,
        [Parameter(Mandatory = $true)] [string] $BuildMode,
        [Parameter(Mandatory = $true)] [string] $CgoEnabled,
        [string[]] $AllowedLocalReplacements = @()
    )

    $metadata = Invoke-PinnedGo -WorkingDirectory $SourceRoot `
        -Environment $Environment -Arguments @('version', '-m', $Artifact) `
        -FailureMessage "$($Pin.Contract) go version -m failed"
    $text = $metadata -join "`n"
    if ($text -cnotmatch ('(?m)^[^\n]*: ' + [regex]::Escape($goVersion) + '$')) {
        throw "$($Pin.Contract) was not built by $goVersion.`n$text"
    }
    foreach ($dependency in $Pin.Dependencies.GetEnumerator()) {
        $pattern = '(?m)^\s*dep\s+' + [regex]::Escape($dependency.Key) +
            '\s+' + [regex]::Escape($dependency.Value) + '(\s|$)'
        if ($text -cnotmatch $pattern) {
            throw "$($Pin.Contract) does not link the reviewed $($dependency.Key) $($dependency.Value).`n$text"
        }
    }
    foreach ($line in $metadata) {
        if ($line -cmatch '^\s*=>\s+(\S+)') {
            if ($AllowedLocalReplacements -cnotcontains $Matches[1]) {
                throw "$($Pin.Contract) contains an unreviewed module replacement: $line"
            }
        }
    }
    foreach ($setting in @(
            "-buildmode=$BuildMode",
            '-trimpath=true',
            "CGO_ENABLED=$CgoEnabled",
            'GOARCH=amd64',
            'GOOS=windows',
            'GOAMD64=v1')) {
        $pattern = '(?m)^\s*build\s+' + [regex]::Escape($setting) + '$'
        if ($text -cnotmatch $pattern) {
            throw "$($Pin.Contract) build metadata lacks '$setting'.`n$text"
        }
    }
    if ($text -cmatch '(?m)^\s*build\s+vcs') {
        throw "$($Pin.Contract) unexpectedly embeds VCS metadata.`n$text"
    }
    if ($text -cmatch '(?m)^\s*build\s+(GOEXPERIMENT|GOFIPS140|-tags|-race|-msan|-asan)=') {
        throw "$($Pin.Contract) build metadata records an unreviewed experiment, FIPS mode, tag or sanitizer.`n$text"
    }
}

function Assert-NoOpenPgp {
    param(
        [Parameter(Mandatory = $true)] [hashtable] $Pin,
        [Parameter(Mandatory = $true)] [string] $Artifact,
        [Parameter(Mandatory = $true)] [string] $SourceRoot,
        [Parameter(Mandatory = $true)] [Collections.IDictionary] $Environment
    )

    $symbols = Invoke-PinnedGo -WorkingDirectory $SourceRoot `
        -Environment $Environment -Arguments @('tool', 'nm', $Artifact) `
        -FailureMessage "$($Pin.Contract) go tool nm symbol audit failed"
    if ($symbols.Count -lt 1000) {
        throw "$($Pin.Contract) symbol audit returned too few symbols; refusing a stripped or empty audit."
    }
    $openPgpSymbols = @($symbols | Where-Object {
        $_.Contains('golang.org/x/crypto/openpgp')
    })
    if ($openPgpSymbols.Count -ne 0) {
        throw "$($Pin.Contract) links golang.org/x/crypto/openpgp; refusing candidate."
    }
    return $false
}

function Assert-NotSigned {
    param(
        [Parameter(Mandatory = $true)] [hashtable] $Pin,
        [Parameter(Mandatory = $true)] [string] $Artifact
    )

    $signature = Get-AuthenticodeSignature -LiteralPath $Artifact
    if ($signature.Status -ne
        [Management.Automation.SignatureStatus]::NotSigned) {
        throw "Unexpected $($Pin.Contract) Authenticode state: $($signature.Status)"
    }
}

function Assert-OfficialWintun {
    $script:wintunLibraryPath = Join-Path $wintunRootPath 'bin\amd64\wintun.dll'
    $script:wintunLicensePath = Join-Path $wintunRootPath 'LICENSE.txt'
    Assert-ExactFile -Path $wintunLibraryPath -Bytes $wintunBytes `
        -Sha256 $wintunSha256 -Label "Official Wintun $wintunVersion x64 library"
    Assert-ExactFile -Path $wintunLicensePath -Bytes $wintunLicenseBytes `
        -Sha256 $wintunLicenseSha256 -Label "Official Wintun $wintunVersion license"
    $signature = Get-AuthenticodeSignature -LiteralPath $wintunLibraryPath
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint -cne $wintunSignerThumbprint) {
        throw 'Wintun x64 Authenticode identity is invalid or unexpected.'
    }
}

function Invoke-ReproducibleBuild {
    param(
        [Parameter(Mandatory = $true)] [hashtable] $Pin,
        [Parameter(Mandatory = $true)] [string] $SourceRoot,
        [Parameter(Mandatory = $true)] [string] $WorkRoot,
        [Parameter(Mandatory = $true)] [string] $Workspace,
        [Parameter(Mandatory = $true)] [bool] $Cgo,
        [Parameter(Mandatory = $true)] [string[]] $ReleaseArguments,
        [Parameter(Mandatory = $true)] [string[]] $AuditArguments,
        [Parameter(Mandatory = $true)] [string] $Target
    )

    $results = @{}
    foreach ($name in @('a', 'b')) {
        $directory = Join-Path $WorkRoot "build-$name"
        [IO.Directory]::CreateDirectory($directory) | Out-Null
        $artifact = Join-Path $directory $Pin.Output
        $environment = New-GoEnvironment -WorkRoot $WorkRoot `
            -CacheName "gocache-$name" -Workspace $Workspace -Cgo $Cgo
        Write-Host "  build $name -> $artifact"
        Invoke-PinnedGo -WorkingDirectory $SourceRoot -Environment $environment `
            -Arguments (@('build') + $ReleaseArguments + @('-o', $artifact, $Target)) `
            -FailureMessage "$($Pin.Contract) reproducibility build $name failed" |
            Out-Null
        $results[$name] = @{
            Path = $artifact
            Bytes = (Get-Item -LiteralPath $artifact).Length
            Sha256 = Get-Sha256Hex -Path $artifact
            Environment = $environment
        }
    }
    if ($results.a.Bytes -ne $results.b.Bytes -or
        $results.a.Sha256 -cne $results.b.Sha256) {
        throw "$($Pin.Contract) rebuilds are not byte-for-byte reproducible: $($results.a.Bytes)/$($results.a.Sha256) != $($results.b.Bytes)/$($results.b.Sha256)"
    }
    Write-Host "  reproducible: $($results.a.Bytes) bytes sha256=$($results.a.Sha256)"
    if (-not $RecordNewOutputPins -and -not ($RecordNewXrayOutputPin -and $Pin.Directory -ceq 'xray') -and
        ($results.a.Bytes -ne $Pin.Bytes -or $results.a.Sha256 -cne $Pin.Sha256)) {
        throw "$($Pin.Contract) $($Pin.Output) is $($results.a.Bytes) bytes/$($results.a.Sha256), expected $($Pin.Bytes) bytes/$($Pin.Sha256)."
    }

    # The release artifact is stripped. Build an unstripped, non-packaged twin
    # from the same inputs so linked openpgp symbols cannot hide.
    $auditDirectory = Join-Path $WorkRoot 'symbol-audit'
    [IO.Directory]::CreateDirectory($auditDirectory) | Out-Null
    $auditArtifact = Join-Path $auditDirectory $Pin.Output
    Invoke-PinnedGo -WorkingDirectory $SourceRoot -Environment $results.a.Environment `
        -Arguments (@('build') + $AuditArguments + @('-o', $auditArtifact, $Target)) `
        -FailureMessage "$($Pin.Contract) unstripped symbol-audit build failed" |
        Out-Null
    $openPgpLinked = Assert-NoOpenPgp -Pin $Pin -Artifact $auditArtifact `
        -SourceRoot $SourceRoot -Environment $results.a.Environment
    return @{
        Path = $results.a.Path
        Bytes = $results.a.Bytes
        Sha256 = $results.a.Sha256
        Environment = $results.a.Environment
        GoOpenPgpLinked = $openPgpLinked
    }
}

function Invoke-OwnerSingleBuild {
    param(
        [Parameter(Mandatory = $true)] [hashtable] $Pin,
        [Parameter(Mandatory = $true)] [string] $SourceRoot,
        [Parameter(Mandatory = $true)] [string] $WorkRoot,
        [string] $Workspace = 'off',
        [bool] $Cgo = $true,
        [string[]] $ReleaseArguments = @('-p=1', '-mod=vendor', '-buildmode', 'c-shared',
            '-buildvcs=false', '-ldflags=-w -s -buildid=', '-trimpath'),
        [string] $Target = '.'
    )

    $directory = Join-Path $WorkRoot 'build-owner'
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    $artifact = Join-Path $directory $Pin.Output
    $environment = New-GoEnvironment -WorkRoot $WorkRoot `
        -CacheName 'unused-owner-cache' -Workspace $Workspace -Cgo $Cgo
    $environment.GOCACHE = $ownerCachePath
    Write-Host "  one owner build (High, -p=1, GOMAXPROCS=1, existing cache) -> $artifact"
    Invoke-PinnedGo -WorkingDirectory $SourceRoot -Environment $environment `
        -Arguments (@('build') + $ReleaseArguments + @('-o', $artifact, $Target)) `
        -FailureMessage "$($Pin.Contract) single owner build failed" | Out-Null
    $bytes = (Get-Item -LiteralPath $artifact).Length
    $digest = Get-Sha256Hex -Path $artifact
    Write-Host "  observed owner output: $bytes bytes sha256=$digest"
    if (-not $OwnerRecordNewOutputPin -and
        ($bytes -ne $Pin.Bytes -or $digest -cne $Pin.Sha256)) {
        throw "$($Pin.Contract) owner output is $bytes bytes/$digest, expected $($Pin.Bytes) bytes/$($Pin.Sha256)."
    }
    return @{
        Path = $artifact
        Bytes = $bytes
        Sha256 = $digest
        Environment = $environment
        GoOpenPgpLinked = $null
    }
}

function Publish-Bundle {
    param(
        [Parameter(Mandatory = $true)] [hashtable] $Pin,
        [Parameter(Mandatory = $true)] [Collections.IDictionary] $Files,
        [Parameter(Mandatory = $true)] [string] $ManifestName,
        [Parameter(Mandatory = $true)] [Collections.IDictionary] $Manifest,
        [Parameter(Mandatory = $true)] [string] $WorkRoot,
        # Fixed leaf names the superseded contract of this engine left in the
        # same directory; exactly these are replaced, nothing else.
        [string[]] $LegacyNames = @()
    )

    $expectedNames = @($Files.Keys) + @($ManifestName)
    # -FlatOutput writes the single selected bundle straight into the output
    # directory.
    $destination = if ($FlatOutput) {
        $outputRoot
    }
    else {
        Join-Path $outputRoot $Pin.Directory
    }
    # This run's private work and toolchain directories are the only entries
    # ignored; both are removed by the caller's cleanup.
    $ownWorkNames = @([IO.Path]::GetFileName($WorkRoot),
        [IO.Path]::GetFileName($toolchainRoot))
    if (Test-Path -LiteralPath $destination) {
        $destinationItem = Get-Item -LiteralPath $destination -Force
        if (-not $destinationItem.PSIsContainer -or
            ($destinationItem.Attributes -band
                [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Bundle destination is not a plain directory: $destination"
        }
        # Replace only a previous bundle of the same contract layout; never
        # delete files this script does not own.
        foreach ($existing in @(Get-ChildItem -LiteralPath $destination -Force |
                Where-Object { $ownWorkNames -cnotcontains $_.Name })) {
            if ($existing.PSIsContainer -or
                ($expectedNames -cnotcontains $existing.Name -and
                    $LegacyNames -cnotcontains $existing.Name)) {
                throw "Bundle destination contains an unexpected entry: $($existing.FullName)"
            }
        }
        foreach ($existing in @(Get-ChildItem -LiteralPath $destination -Force |
                Where-Object { $ownWorkNames -cnotcontains $_.Name })) {
            Remove-Item -LiteralPath $existing.FullName -Force
        }
    }
    else {
        [IO.Directory]::CreateDirectory($destination) | Out-Null
    }
    foreach ($entry in $Files.GetEnumerator()) {
        $target = Join-Path $destination $entry.Key
        Copy-Item -LiteralPath $entry.Value.Path -Destination $target -Force
        Assert-ExactFile -Path $target -Bytes $entry.Value.Bytes `
            -Sha256 $entry.Value.Sha256 -Label "$($Pin.Contract) bundled $($entry.Key)"
    }
    $manifestPath = Join-Path $destination $ManifestName
    [IO.File]::WriteAllText(
        $manifestPath,
        ($Manifest | ConvertTo-Json -Depth 4 -Compress),
        [Text.UTF8Encoding]::new($false))
    $actualNames = @(Get-ChildItem -LiteralPath $destination -Force |
        Where-Object { $ownWorkNames -cnotcontains $_.Name } |
        ForEach-Object { $_.Name } | Sort-Object)
    $sortedExpected = @($expectedNames | Sort-Object)
    if (($actualNames -join '|') -cne ($sortedExpected -join '|')) {
        throw "$($Pin.Contract) bundle does not contain exactly: $($sortedExpected -join ', ')"
    }
    Write-Host "  bundle: $destination"
    foreach ($name in $sortedExpected) {
        $path = Join-Path $destination $name
        Write-Host ("    {0} {1} {2}" -f $name, (Get-Item -LiteralPath $path).Length,
            (Get-Sha256Hex -Path $path))
    }
}

function New-CommonManifest {
    param(
        [Parameter(Mandatory = $true)] [hashtable] $Pin,
        [Parameter(Mandatory = $true)] [hashtable] $Build
    )

    $manifest = [ordered]@{
        contract = $Pin.Contract
        version = $Pin.Version
        tag = $Pin.Tag
        sourceRepository = $Pin.Repository
        sourceCommit = $Pin.Commit
        sourceTree = $Pin.Tree
        sourceDirectory = $Pin.SourceDirectory
        sourceTreeDigest = $Pin.SourceTreeDigest
        sourceTreeFiles = $Pin.SourceTreeFiles
        goVersion = $goVersion
        goExecutableSha256 = $goExecutableSha256
        goArchive = $goArchiveName
        goArchiveBytes = $goArchiveBytes
        goArchiveSha256 = $goArchiveSha256
        goOpenPgpLinked = $Build.GoOpenPgpLinked
        reproducibilityVerified = -not $OwnerSingleBuild
        buildCount = if ($OwnerSingleBuild) { 1 } else { 2 }
    }
    return $manifest
}

function Build-AmneziaWireGuard {
    $pin = $amneziaWgPin
    $source = Resolve-ExistingDirectory `
        -Path (Join-Path $preparedSourcePath 'amneziawg-windows') `
        -Label 'AmneziaWG source directory'
    Write-Host "$($pin.Contract) AmneziaWG $($pin.Tag) from $($pin.SourceDirectory)"
    Assert-SourceTree -Pin $pin -Root $source -Stage 'before build'
    Write-Host "  source before build: $($pin.SourceTreeFiles) files sha256=$($pin.SourceTreeDigest)"
    Assert-ModuleFiles -Pin $pin -Root $source
    Assert-ExactFile -Path (Join-Path $repositoryRoot $pin.SourcePatchRecord) `
        -Bytes $pin.SourcePatchRecordBytes -Sha256 $pin.SourcePatchRecordSha256 `
        -Label 'Reviewed AmneziaWG physical-underlay source patch record'
    $overlay = Join-Path $repositoryRoot 'packaging\amneziawg-windows-v3-security'
    $overlayGoMod = Join-Path $overlay 'security.mod'
    $overlayGoSum = Join-Path $overlay 'security.sum'
    Assert-ExactFile -Path $overlayGoMod -Bytes $pin.ModuleFiles['go.mod'][0] `
        -Sha256 $pin.ModuleFiles['go.mod'][1] -Label 'Reviewed AmneziaWG security.mod'
    Assert-ExactFile -Path $overlayGoSum -Bytes $pin.ModuleFiles['go.sum'][0] `
        -Sha256 $pin.ModuleFiles['go.sum'][1] -Label 'Reviewed AmneziaWG security.sum'
    $compiler = Join-Path $llvmRootPath 'bin\x86_64-w64-mingw32-gcc.exe'
    if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {
        throw "LLVM-MinGW x64 compiler is missing: $compiler"
    }
    Assert-OfficialWintun

    $workRoot = Join-Path $outputRoot `
        ('.work-amneziawg-' + [Guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($workRoot) | Out-Null
    try {
        if ($OwnerRunRouteChoiceTest) {
            $testEnvironment = New-GoEnvironment -WorkRoot $workRoot `
                -CacheName 'unused-owner-test-cache' -Workspace 'off' -Cgo $false
            $testEnvironment.GOCACHE = $ownerCachePath
            $testOutput = Invoke-PinnedGo -WorkingDirectory $source `
                -Environment $testEnvironment -Arguments @('test', '-p=1',
                    '-mod=vendor', '-v', 'defaultroutechoice.go',
                    'defaultroutechoice_test.go') `
                -FailureMessage "$($pin.Contract) pure-Go route-choice test failed"
            Write-Host ($testOutput -join [Environment]::NewLine)
        }
        # The DLL export table embeds the output file name: always tunnel.dll.
        $build = if ($OwnerSingleBuild) {
            Invoke-OwnerSingleBuild -Pin $pin -SourceRoot $source -WorkRoot $workRoot
        }
        else {
            Invoke-ReproducibleBuild -Pin $pin -SourceRoot $source `
            -WorkRoot $workRoot -Workspace 'off' -Cgo $true `
            -ReleaseArguments @('-mod=vendor', '-buildmode', 'c-shared',
                '-buildvcs=false', '-ldflags=-w -s -buildid=', '-trimpath') `
            -AuditArguments @('-mod=vendor', '-buildmode', 'c-shared',
                '-buildvcs=false', '-ldflags=-buildid=', '-trimpath') `
            -Target '.'
        }
        Assert-BuildMetadata -Pin $pin -Artifact $build.Path -SourceRoot $source `
            -Environment $build.Environment -BuildMode 'c-shared' -CgoEnabled '1'
        Assert-NotSigned -Pin $pin -Artifact $build.Path
        Assert-SourceTree -Pin $pin -Root $source -Stage 'after build'
        Write-Host "  source after build: $($pin.SourceTreeFiles) files sha256=$($pin.SourceTreeDigest)"

        $manifest = New-CommonManifest -Pin $pin -Build $build
        $manifest.sourcePatchRecord = $pin.SourcePatchRecord
        $manifest.sourcePatchRecordBytes = $pin.SourcePatchRecordBytes
        $manifest.sourcePatchRecordSha256 = $pin.SourcePatchRecordSha256
        # Inspect PE exports as data. Never load or execute this DLL.
        $exports = & (Join-Path $llvmRootPath 'bin\llvm-readobj.exe') --coff-exports $build.Path 2>&1
        if ($LASTEXITCODE -ne 0) { throw "$($pin.Contract) PE export inspection failed." }
        foreach ($entry in @('WireGuardTunnelService', 'DevourAgentManagedAwgTunnelServiceV2', 'DevourAgentManagedAwgCapabilityV2')) {
            if (-not ($exports -match ('^\s*Name: ' + [regex]::Escape($entry) + '$'))) { throw "$($pin.Contract) missing exact export: $entry" }
        }
        $manifest.managedCapability = 'agent_managed_firewall_v1'
        $manifest.managedAbiSize = 40
        $manifest.managedAbiVersion = 2
        $manifest.managedCapabilityWord = 171798822913
        $manifest.managedFirewallMode = 1
        $manifest.managedEntryPoint = 'DevourAgentManagedAwgTunnelServiceV2'
        $manifest.managedCapabilityEntryPoint = 'DevourAgentManagedAwgCapabilityV2'
        $manifest.managedNeutralUnderlay = 'AGENT_SELECTED_ROUTED_UNDERLAY_V2'
        $manifest.legacyEntryPoint = 'WireGuardTunnelService'
        $manifest.dependencyGoMod = 'security.mod'
        $manifest.dependencyGoModBytes = $pin.ModuleFiles['go.mod'][0]
        $manifest.dependencyGoModSha256 = $pin.ModuleFiles['go.mod'][1]
        $manifest.dependencyGoSum = 'security.sum'
        $manifest.dependencyGoSumBytes = $pin.ModuleFiles['go.sum'][0]
        $manifest.dependencyGoSumSha256 = $pin.ModuleFiles['go.sum'][1]
        $manifest.dependencyCryptoVersion = $pin.Dependencies['golang.org/x/crypto']
        $manifest.dependencyNetVersion = $pin.Dependencies['golang.org/x/net']
        $manifest.dependencySysVersion = $pin.Dependencies['golang.org/x/sys']
        $manifest.dependencyTextVersion = $pin.Dependencies['golang.org/x/text']
        $manifest.llvmMingwTreeDigest = $llvmMingwTreeDigest
        $manifest.llvmMingwTreeFiles = $llvmMingwTreeFiles
        $manifest.buildFlags =
            'CGO_ENABLED=1 GOTOOLCHAIN=local GOPROXY=off -mod=vendor -buildmode=c-shared -trimpath -buildvcs=false -ldflags=-w_-s_-buildid='
        $manifest.signature = $buildSignature
        $manifest.authenticode = 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD'
        if ($OwnerSingleBuild) {
            $manifest.signature = 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD'
            $manifest.authenticode = 'NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD'
            $manifest.reproducibility = 'NOT_EXECUTED_OWNER_CPU_LIMIT'
            $manifest.goOpenPgpAudit = 'NOT_EXECUTED_OWNER_CPU_LIMIT'
            $manifest.buildCount = 1
            $manifest.buildPriority = 'High'
            $manifest.buildParallelism = 1
            $manifest.goBuildCache = 'REUSED_EXISTING_CACHE_NOT_CLEANED'
            $manifest.goArchive = $goArchiveName
            $manifest.goArchiveBytes = $goArchiveBytes
            $manifest.goArchiveSha256 = $goArchiveSha256
            $manifest.llvmMingwTreeDigest = $llvmMingwTreeDigest
            $manifest.llvmMingwTreeFiles = $llvmMingwTreeFiles
        }
        $manifest.platform = 'windows'
        $manifest.architecture = 'x64'
        $manifest.library = $pin.Output
        $manifest.bytes = $build.Bytes
        $manifest.sha256 = $build.Sha256
        $manifest.license = 'MIT'
        $manifest.wintunVersion = $wintunVersion
        $manifest.wintunLibrary = 'wintun.dll'
        $manifest.wintunBytes = $wintunBytes
        $manifest.wintunSha256 = $wintunSha256
        $manifest.wintunSignerThumbprint = $wintunSignerThumbprint
        $manifest.wintunLicense = 'wintun-license.txt'
        $manifest.wintunLicenseBytes = $wintunLicenseBytes
        $manifest.wintunLicenseSha256 = $wintunLicenseSha256
        $manifest.acceptance = $acceptance

        $files = [ordered]@{
            'tunnel.dll' = @{ Path = $build.Path; Bytes = $build.Bytes; Sha256 = $build.Sha256 }
            'wintun.dll' = @{ Path = $wintunLibraryPath; Bytes = $wintunBytes; Sha256 = $wintunSha256 }
            'wintun-license.txt' = @{ Path = $wintunLicensePath; Bytes = $wintunLicenseBytes; Sha256 = $wintunLicenseSha256 }
            'security.mod' = @{ Path = $overlayGoMod; Bytes = $pin.ModuleFiles['go.mod'][0]; Sha256 = $pin.ModuleFiles['go.mod'][1] }
            'security.sum' = @{ Path = $overlayGoSum; Bytes = $pin.ModuleFiles['go.sum'][0]; Sha256 = $pin.ModuleFiles['go.sum'][1] }
        }
        Publish-Bundle -Pin $pin -Files $files `
            -ManifestName 'tunnel.manifest.json' -Manifest $manifest `
            -WorkRoot $workRoot -LegacyNames @('tunnel.h')
    }
    finally {
        Remove-WorkDirectory -Path $workRoot
    }
}

function Build-Hysteria2 {
    $pin = $hysteriaPin
    $source = Resolve-ExistingDirectory `
        -Path (Join-Path $preparedSourcePath 'hysteria') `
        -Label 'Hysteria2 source directory'
    Write-Host "$($pin.Contract) Hysteria2 $($pin.Tag) from $($pin.SourceDirectory)"
    Assert-SourceTree -Pin $pin -Root $source -Stage 'before build'
    Assert-ModuleFiles -Pin $pin -Root $source
    $licenseSource = Join-Path $source $pin.LicenseSource
    Assert-ExactFile -Path $licenseSource -Bytes $pin.LicenseBytes `
        -Sha256 $pin.LicenseSha256 -Label 'Hysteria2 license'
    Assert-ExactFile -Path (Join-Path $repositoryRoot $pin.OverlayRecord) `
        -Bytes $pin.OverlayRecordBytes -Sha256 $pin.OverlayRecordSha256 `
        -Label 'Reviewed Hysteria2 dependency overlay record'

    $metadataBase = 'github.com/apernet/hysteria/app/v2/cmd'
    $metadataFlags =
        "-X $metadataBase.appVersion=v$($pin.Version) " +
        "-X $metadataBase.appDate=$($pin.BuildDate) " +
        "-X $metadataBase.appType=release " +
        "-X '$metadataBase.appToolchain=$goVersion windows/amd64' " +
        "-X $metadataBase.appCommit=$($pin.Commit) " +
        "-X $metadataBase.libVersion=$($pin.QuicGoVersion) " +
        "-X $metadataBase.appPlatform=windows " +
        "-X $metadataBase.appArch=amd64"

    $workRoot = Join-Path $outputRoot `
        ('.work-hysteria2-' + [Guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($workRoot) | Out-Null
    try {
        $releaseArguments = @('-mod=vendor', '-trimpath', '-buildvcs=false',
            "-ldflags=$metadataFlags -s -w -buildid=")
        $build = if ($OwnerSingleBuild) {
            Invoke-OwnerSingleBuild -Pin $pin -SourceRoot $source -WorkRoot $workRoot `
                -Workspace (Join-Path $source 'go.work') -Cgo $false `
                -ReleaseArguments $releaseArguments -Target './app'
        } else {
            Invoke-ReproducibleBuild -Pin $pin -SourceRoot $source `
                -WorkRoot $workRoot -Workspace (Join-Path $source 'go.work') -Cgo $false `
                -ReleaseArguments $releaseArguments `
                -AuditArguments @('-mod=vendor', '-trimpath', '-buildvcs=false',
                    '-gcflags=all=-l=4', "-ldflags=$metadataFlags -buildid=") `
                -Target './app'
        }
        Assert-BuildMetadata -Pin $pin -Artifact $build.Path -SourceRoot $source `
            -Environment $build.Environment -BuildMode 'exe' -CgoEnabled '0' `
            -AllowedLocalReplacements @('../core', '../extras')
        Assert-NotSigned -Pin $pin -Artifact $build.Path
        $versionText = & $build.Path version 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0 -or
            $versionText -notmatch [regex]::Escape("Version:`tv$($pin.Version)") -or
            $versionText -notmatch [regex]::Escape("CommitHash:`t$($pin.Commit)") -or
            $versionText -notmatch [regex]::Escape("$goVersion windows/amd64") -or
            $versionText -notmatch [regex]::Escape("Platform:`twindows") -or
            $versionText -notmatch [regex]::Escape("Architecture:`tamd64")) {
            throw "Hysteria2 embedded version/commit/target metadata failed verification:`n$versionText"
        }
        Assert-SourceTree -Pin $pin -Root $source -Stage 'after build'

        $manifest = New-CommonManifest -Pin $pin -Build $build
        $manifest.sourceTreeDigestScope = $pin.SourceTreeDigestScope
        $manifest.sourceTreeExcludedFiles = $pin.SourceTreeExcludedFiles
        $manifest.dependencyCompressVersion =
            $pin.Dependencies['github.com/klauspost/compress']
        $manifest.dependencyBrotliVersion = $pin.Dependencies['github.com/andybalholm/brotli']
        $manifest.dependencyDtlsVersion = $pin.Dependencies['github.com/pion/dtls/v3']
        $manifest.dependencyCryptoVersion = $pin.Dependencies['golang.org/x/crypto']
        $manifest.dependencyNetVersion = $pin.Dependencies['golang.org/x/net']
        $manifest.dependencyTextVersion = $pin.Dependencies['golang.org/x/text']
        $manifest.dependencyOverlayRecord = $pin.OverlayRecord
        $manifest.dependencyOverlayRecordBytes = $pin.OverlayRecordBytes
        $manifest.dependencyOverlayRecordSha256 = $pin.OverlayRecordSha256
        $manifest.buildFlags =
            'CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off -mod=vendor -trimpath -buildvcs=false -ldflags=PINNED_METADATA_-s_-w_-buildid='
        $manifest.signature = $buildSignature
        $manifest.authenticode = 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD'
        if ($OwnerSingleBuild) {
            $manifest.signature = 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD'
            $manifest.authenticode = 'NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD'
            $manifest.ownerBuildCount = 1
            $manifest.reproducibilityVerified = $false
            $manifest.symbolAudit = 'NOT_RUN_OWNER_CPU_LIMIT'
            $manifest.ownerCpuLimitMax2 = $true
            $manifest.buildPriority = 'High'
            $manifest.buildParallelism = 1
            $manifest.goArchive = $goArchiveName
            $manifest.goArchiveBytes = $goArchiveBytes
            $manifest.goArchiveSha256 = $goArchiveSha256
        }
        $manifest.platform = 'windows'
        $manifest.architecture = 'amd64'
        $manifest.executable = $pin.Output
        $manifest.executableBytes = $build.Bytes
        $manifest.executableSha256 = $build.Sha256
        $manifest.license = $pin.License
        $manifest.licenseFile = $pin.LicenseFile
        $manifest.licenseBytes = $pin.LicenseBytes
        $manifest.licenseSha256 = $pin.LicenseSha256
        $manifest.configTransport = 'LOCAL_SYSTEM_ONLY_NAMED_PIPE'
        $manifest.processContainment = 'JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE'
        $manifest.routingPolicy = 'UNDERLAY_BOUND_JOURNALED_IPHELPER_WFP'
        $manifest.acceptance = $acceptance
        foreach ($entry in $pin.ModuleFiles.GetEnumerator()) {
            $field = ($entry.Key -replace '[/.]', '_')
            $manifest["${field}UpstreamSha256"] =
                $pin.UpstreamModuleSha256[$entry.Key]
            $manifest["${field}ReviewedSha256"] = $entry.Value[1]
        }

        $files = [ordered]@{
            'hysteria.exe' = @{ Path = $build.Path; Bytes = $build.Bytes; Sha256 = $build.Sha256 }
            'hysteria-license.md' = @{ Path = $licenseSource; Bytes = $pin.LicenseBytes; Sha256 = $pin.LicenseSha256 }
        }
        Publish-Bundle -Pin $pin -Files $files `
            -ManifestName 'hysteria.manifest.json' -Manifest $manifest `
            -WorkRoot $workRoot -LegacyNames @(
                'hysteria-app-v2.12.1.tar.gz',
                'compress-v1.18.7.patch',
                'compress-v1.18.7-crypto-v0.56.0.patch')
    }
    finally {
        Remove-WorkDirectory -Path $workRoot
    }
}

function Build-Xray {
    $pin = $xrayPin
    $stagingRecordPath = Join-Path $repositoryRoot $pin.StagingRecord
    Assert-ExactFile -Path $stagingRecordPath -Bytes $pin.StagingRecordBytes `
        -Sha256 $pin.StagingRecordSha256 -Label 'Reviewed Windows Xray staging record'
    $staging = Get-Content -LiteralPath $stagingRecordPath -Raw -Encoding utf8 | ConvertFrom-Json
    if ($staging.contract -cne $pin.Contract) {
        throw 'Xray staging record contract differs from the release engine contract.'
    }
    $checkout = Get-SourceTreeDigest -Root (Join-Path $repositoryRoot $pin.SourceDirectory)
    if ($checkout.Files -ne $staging.baseTree[0] -or $checkout.Digest -cne $staging.baseTree[1]) {
        throw "$($pin.Contract) checkout differs from the reviewed Xray base tree."
    }
    $pin.SourceTreeFiles = $staging.stageTree[0]
    $pin.SourceTreeDigest = $staging.stageTree[1]
    $source = Resolve-ExistingDirectory `
        -Path (Join-Path $preparedSourcePath 'xray-core') `
        -Label 'Xray source directory'
    Write-Host "$($pin.Contract) Xray $($pin.Tag) from $($pin.SourceDirectory)"
    Assert-SourceTree -Pin $pin -Root $source -Stage 'before build'
    Assert-ModuleFiles -Pin $pin -Root $source
    $awgSource = Get-SourceTreeDigest -Root (Join-Path $source 'vendor/github.com/amnezia-vpn/amneziawg-go/v3')
    if ($awgSource.Digest -cne '4a8a48648896df71c2200dbc8da1d29e08f543a5f7b3239071a7d7f911e7cded' -or $awgSource.Files -ne 79) {
        throw 'Xray AmneziaWG-Go source differs from the reviewed Windows tunnel module.'
    }
    $overlay = Join-Path $repositoryRoot 'packaging\xray-v26.3.27-security\windows'
    foreach ($name in @('go.mod', 'go.sum')) {
        Assert-ExactFile -Path (Join-Path $overlay $name) `
            -Bytes $pin.ModuleFiles[$name][0] -Sha256 $pin.ModuleFiles[$name][1] `
            -Label "Reviewed Windows Xray overlay $name"
    }
    $licenseSource = Join-Path $source $pin.LicenseSource
    Assert-ExactFile -Path $licenseSource -Bytes $pin.LicenseBytes `
        -Sha256 $pin.LicenseSha256 -Label 'Xray license'
    Assert-OfficialWintun

    $commitShort = $pin.Commit.Substring(0, 7)
    $workRoot = Join-Path $outputRoot `
        ('.work-xray-' + [Guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($workRoot) | Out-Null
    try {
        $build = Invoke-ReproducibleBuild -Pin $pin -SourceRoot $source `
            -WorkRoot $workRoot -Workspace 'off' -Cgo $false `
            -ReleaseArguments @('-mod=vendor', '-trimpath', '-buildvcs=false',
                '-gcflags=all=-l=4',
                "-ldflags=-X github.com/xtls/xray-core/core.build=$commitShort -s -w -buildid=") `
            -AuditArguments @('-mod=vendor', '-trimpath', '-buildvcs=false',
                '-gcflags=all=-l=4',
                "-ldflags=-X github.com/xtls/xray-core/core.build=$commitShort -buildid=") `
            -Target './main'
        Assert-BuildMetadata -Pin $pin -Artifact $build.Path -SourceRoot $source `
            -Environment $build.Environment -BuildMode 'exe' -CgoEnabled '0'
        Assert-NotSigned -Pin $pin -Artifact $build.Path
        $versionText = & $build.Path version 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0 -or
            $versionText -notmatch [regex]::Escape("Xray $($pin.Version)") -or
            $versionText -notmatch [regex]::Escape($commitShort) -or
            $versionText -notmatch [regex]::Escape("$goVersion windows/amd64")) {
            throw "Xray embedded version/commit/toolchain does not match the pin:`n$versionText"
        }
        Assert-SourceTree -Pin $pin -Root $source -Stage 'after build'

        $manifest = New-CommonManifest -Pin $pin -Build $build
        $manifest.upstreamGoModSha256 = $pin.UpstreamGoModSha256
        $manifest.upstreamGoSumSha256 = $pin.UpstreamGoSumSha256
        $manifest.goModBytes = $pin.ModuleFiles['go.mod'][0]
        $manifest.goModSha256 = $pin.ModuleFiles['go.mod'][1]
        $manifest.goSumBytes = $pin.ModuleFiles['go.sum'][0]
        $manifest.goSumSha256 = $pin.ModuleFiles['go.sum'][1]
        $manifest.dependencyGrpcVersion = $pin.Dependencies['google.golang.org/grpc']
        $manifest.dependencyBrotliVersion = $pin.Dependencies['github.com/andybalholm/brotli']
        $manifest.dependencyCompressVersion = $pin.Dependencies['github.com/klauspost/compress']
        $manifest.dependencyCryptoVersion = $pin.Dependencies['golang.org/x/crypto']
        $manifest.dependencyNetVersion = $pin.Dependencies['golang.org/x/net']
        $manifest.dependencyTextVersion = $pin.Dependencies['golang.org/x/text']
        $manifest.dependencyAmneziawgGoVersion = $pin.Dependencies['github.com/amnezia-vpn/amneziawg-go/v3']
        $manifest.amneziawgGoSourceTreeDigest = $awgSource.Digest
        $manifest.amneziawgGoSourceTreeFiles = $awgSource.Files
        $manifest.buildFlags =
            'CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off -mod=vendor -trimpath -buildvcs=false -gcflags=all=-l=4 -ldflags=-X_core.build_COMMIT_-s_-w_-buildid='
        $manifest.signature = $buildSignature
        $manifest.authenticode = 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD'
        $manifest.reproducibilityVerified = $true
        $manifest.platform = 'windows'
        $manifest.architecture = 'amd64'
        $manifest.executable = $pin.Output
        $manifest.executableBytes = $build.Bytes
        $manifest.executableSha256 = $build.Sha256
        $manifest.license = $pin.License
        $manifest.licenseFile = $pin.LicenseFile
        $manifest.licenseBytes = $pin.LicenseBytes
        $manifest.licenseSha256 = $pin.LicenseSha256
        $manifest.wintunVersion = $wintunVersion
        $manifest.wintun = 'wintun.dll'
        $manifest.wintunBytes = $wintunBytes
        $manifest.wintunSha256 = $wintunSha256
        $manifest.wintunSignerThumbprint = $wintunSignerThumbprint
        $manifest.wintunLicenseFile = 'wintun-license.txt'
        $manifest.wintunLicenseBytes = $wintunLicenseBytes
        $manifest.wintunLicenseSha256 = $wintunLicenseSha256
        $manifest.configTransport = 'INHERITED_LENGTH_FRAMED_STDIN_PIPE'
        $manifest.processContainment = 'JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE'
        $manifest.routingPolicy = 'UNDERLAY_BOUND_JOURNALED_IPHELPER_WFP'
        $manifest.applicationRouting = 'XRAY_PROCESS_SPLIT_V1'
        $manifest.acceptance = $acceptance

        $files = [ordered]@{
            'xray.exe' = @{ Path = $build.Path; Bytes = $build.Bytes; Sha256 = $build.Sha256 }
            'xray-license.txt' = @{ Path = $licenseSource; Bytes = $pin.LicenseBytes; Sha256 = $pin.LicenseSha256 }
            'wintun.dll' = @{ Path = $wintunLibraryPath; Bytes = $wintunBytes; Sha256 = $wintunSha256 }
            'wintun-license.txt' = @{ Path = $wintunLicensePath; Bytes = $wintunLicenseBytes; Sha256 = $wintunLicenseSha256 }
        }
        Publish-Bundle -Pin $pin -Files $files `
            -ManifestName 'xray.manifest.json' -Manifest $manifest `
            -WorkRoot $workRoot -LegacyNames @(
                'Xray-windows-64.zip',
                'Xray-windows-64.zip.dgst',
                'xray-core-v26.3.27.tar.gz',
                'go.mod',
                'go.sum')
    }
    finally {
        Remove-WorkDirectory -Path $workRoot
    }
}

# Relative paths follow the PowerShell location, not the process directory.
$outputRoot = if ([IO.Path]::IsPathRooted($OutputDirectory)) {
    [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
}
else {
    [IO.Path]::GetFullPath(
        (Join-Path $PWD.ProviderPath $OutputDirectory)).TrimEnd('\')
}
$outputPathRoot = [IO.Path]::GetPathRoot($outputRoot)
if ($outputPathRoot -ieq 'W:\') {
    throw 'W:\ is read-only; engine output is forbidden there.'
}
if ($outputRoot.Length -lt ($outputPathRoot.Length + 8)) {
    throw "Unsafe output directory: $outputRoot"
}
foreach ($sourceDirectory in @('third_party', 'src', 'agent', 'app', 'scripts')) {
    $protected = Join-Path $repositoryRoot $sourceDirectory
    if ($outputRoot.StartsWith($protected, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Output directory must not be inside the repository sources: $outputRoot"
    }
}
[IO.Directory]::CreateDirectory($outputRoot) | Out-Null
$outputRoot = Resolve-ExistingDirectory -Path $outputRoot -Label 'Output directory'
$ownerCachePath = $null
if ($OwnerSingleBuild) {
    $ownerCachePath = Resolve-ExistingDirectory -Path $OwnerBuildCacheDirectory `
        -Label 'Existing owner Go build cache'
    if ([IO.Path]::GetPathRoot($ownerCachePath) -ieq 'W:\' -or
        $ownerCachePath.StartsWith($outputRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Owner cache must be writable and outside the disposable bundle work directories.'
    }
}

$selectedEngines = if ($Engine -eq 'all') {
    @('amneziawg', 'hysteria', 'xray')
}
else {
    @($Engine)
}
$preparedSourcePath = Resolve-ExistingDirectory -Path $PreparedSourceRoot `
    -Label 'Pinned Windows source stages from prepare-windows-engine-security-deps.py'
# The compiler (compile/link/asm/cgo) and GOROOT sources are trusted only as
# the exact pinned archive, freshly extracted for this run.
if ([IO.Path]::GetFileName($GoArchive) -cne $goArchiveName) {
    throw "Go toolchain must be the pinned $goArchiveName archive: $GoArchive"
}
Assert-ExactFile -Path $GoArchive -Bytes $goArchiveBytes `
    -Sha256 $goArchiveSha256 -Label "Pinned Go archive $goArchiveName"
$goTelemetryDirectory = $null
$llvmRootPath = $null
if ($selectedEngines -contains 'amneziawg') {
    $llvmRootPath = Resolve-ExistingDirectory -Path $LlvmMingwRoot `
        -Label 'LLVM-MinGW root'
    $llvmTree = Get-SourceTreeDigest -Root $llvmRootPath
    if ($llvmTree.Digest -cne $llvmMingwTreeDigest -or
        $llvmTree.Files -ne $llvmMingwTreeFiles) {
        throw "LLVM-MinGW tree is $($llvmTree.Files) files/$($llvmTree.Digest), expected $llvmMingwTreeFiles files/$llvmMingwTreeDigest."
    }
}
$toolchainRoot = Join-Path $outputRoot `
    ('.work-toolchain-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($toolchainRoot) | Out-Null
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $goZip = [IO.Compression.ZipFile]::OpenRead($GoArchive)
    try {
        foreach ($entry in $goZip.Entries) {
            $name = $entry.FullName.Replace('\', '/')
            if (-not $name.StartsWith('go/') -or $name -match '(^|/)\.\.(/|$)' -or
                $name.Contains(':')) {
                throw "Go archive contains an unexpected entry: $name"
            }
            if ($name -match '(^|/)(\.env[^/]*|secrets)(/|$)|\.(key|pem|pfx)$') {
                continue
            }
            $destination = Join-Path $toolchainRoot $name
            if ($name.EndsWith('/')) {
                [IO.Directory]::CreateDirectory($destination) | Out-Null
            }
            else {
                [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination)) | Out-Null
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $destination)
            }
        }
    }
    finally {
        $goZip.Dispose()
    }
    $goRootPath = Join-Path $toolchainRoot 'go'
    $goExecutable = Join-Path $goRootPath 'bin\go.exe'
    $actualGoExecutableSha256 = Get-Sha256Hex -Path $goExecutable
    if ($actualGoExecutableSha256 -cne $goExecutableSha256) {
        throw "Go executable digest mismatch: $actualGoExecutableSha256"
    }
    # Before the first go.exe invocation: a private telemetry directory with
    # telemetry off, so no profile of the caller can enable an upload.
    $goTelemetryDirectory = Join-Path $toolchainRoot 'telemetry'
    [IO.Directory]::CreateDirectory($goTelemetryDirectory) | Out-Null
    $goTelemetryModeFile = Join-Path $goTelemetryDirectory 'mode'
    [IO.File]::WriteAllText($goTelemetryModeFile, 'off', [Text.UTF8Encoding]::new($false))
    $wintunRootPath = $null
    $wintunLibraryPath = $null
    $wintunLicensePath = $null
    if ($selectedEngines -contains 'amneziawg' -or $selectedEngines -contains 'xray') {
        $wintunRootPath = Resolve-ExistingDirectory -Path $WintunDirectory `
            -Label 'Wintun directory'
    }
    $versionEnvironment = New-BaseGoEnvironment
    $versionOutput = Invoke-PinnedGo -WorkingDirectory $repositoryRoot `
        -Environment $versionEnvironment -Arguments @('version') `
        -FailureMessage 'Pinned Go toolchain is unusable'
    if (($versionOutput -join "`n") -cne "go version $goVersion windows/amd64") {
        throw "Unexpected Go toolchain: $($versionOutput -join ' ')"
    }

    foreach ($selected in $selectedEngines) {
        switch ($selected) {
            'amneziawg' { Build-AmneziaWireGuard }
            'hysteria' { Build-Hysteria2 }
            'xray' { Build-Xray }
        }
    }
    if ([IO.File]::ReadAllText($goTelemetryModeFile) -cne 'off') {
        throw 'The private Go telemetry mode changed during the build.'
    }
    if ($OwnerSingleBuild) {
        Assert-ExactFile -Path $GoArchive -Bytes $goArchiveBytes `
            -Sha256 $goArchiveSha256 -Label 'Pinned Go archive after owner build'
        if ((Get-Sha256Hex -Path $goExecutable) -cne $goExecutableSha256) {
            throw 'Pinned Go executable changed during owner build.'
        }
        if ($selectedEngines -contains 'amneziawg') {
            $llvmTreeAfter = Get-SourceTreeDigest -Root $llvmRootPath
            if ($llvmTreeAfter.Digest -cne $llvmMingwTreeDigest -or
                $llvmTreeAfter.Files -ne $llvmMingwTreeFiles) {
                throw 'Pinned LLVM-MinGW tree changed during owner build.'
            }
        }
        if ($selectedEngines -contains 'amneziawg' -or $selectedEngines -contains 'xray') {
            Assert-OfficialWintun
        }
    }
}
finally {
    Remove-WorkDirectory -Path $toolchainRoot
}
Write-Host "Windows engines built from vendored sources: $($selectedEngines -join ', ')"
Write-Host "Acceptance: $acceptance"
