<#
.SYNOPSIS
Builds the Windows AmneziaWG, Hysteria2 and Xray engines from the sources
vendored under third_party/.

.DESCRIPTION
Produces the RAWG0006 (tunnel.dll), RHY20004 (hysteria.exe) and RXRY0004
(xray.exe) bundles without network access, Docker or upstream prebuilt
engine executables. For every selected engine the script, stopping at the
first failure:

  1. verifies the pinned official go1.26.6.windows-amd64.zip archive and
     extracts it afresh into a private work directory (compiler, linker,
     assembler, cgo and GOROOT sources all come from that archive); for
     AmneziaWG also verifies the pinned llvm-mingw tree digest and the
     signed Wintun files;
  2. verifies the exact source tree digest, file count, reviewed module files
     and license of third_party/<engine>;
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
Reparse points and non-printable-ASCII paths are refused. The Windows Hy2
build-input scope explicitly replaces three upstream secret-like test fixtures
with name-only EXCLUDED_TEST_FIXTURE markers; their contents are never opened.

The only prebuilt runtime binary placed in a bundle is the official
Authenticode-signed Wintun 0.14.1 driver library and its license.

-OwnerSingleBuild is an explicit AWG/Hy2/Xray exception for an owner
CPU limit: exactly one stripped build reusing the selected Go build cache,
without the second build or an unstripped twin. Its manifest never claims
reproducibility or the unexecuted symbol audit. The default release path above
continues to require both clean-cache builds and the symbol-audit twin.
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

    [string] $LlvmMingwRoot,

    [string] $WintunDirectory,

    # Write the bundle files directly into -OutputDirectory instead of
    # <OutputDirectory>\<amneziawg|hysteria2|xray>. Single -Engine only.
    [switch] $FlatOutput,

    [switch] $OwnerSingleBuild,

    # Required in owner mode; an existing cache is reused, never cleaned.
    [string] $OwnerBuildCacheDirectory,

    # Explicit bootstrap for the first build of the newly pinned source.
    # Record its observed output digest, then pin that digest before accepting
    # the bundle. Subsequent invocations omit this switch and enforce the pin.
    [switch] $OwnerRecordNewOutputPin,

    # A dependency-free named-file test; never loads the native DLL or changes
    # Windows networking. Available only with the explicit owner exception.
    [switch] $OwnerRunRouteChoiceTest
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($OwnerSingleBuild) {
    [Diagnostics.Process]::GetCurrentProcess().PriorityClass =
        $(if ($Engine -ceq 'xray') { [Diagnostics.ProcessPriorityClass]::Idle } else { [Diagnostics.ProcessPriorityClass]::High })
    if ($Engine -cnotin @('amneziawg', 'hysteria', 'xray') -or -not $OwnerBuildCacheDirectory) {
        throw '-OwnerSingleBuild requires a single -Engine amneziawg/hysteria/xray and an existing -OwnerBuildCacheDirectory.'
    }
    if ($OwnerRunRouteChoiceTest -and $Engine -cne 'amneziawg') { throw '-OwnerRunRouteChoiceTest is AWG-only.' }
}
elseif ($OwnerBuildCacheDirectory -or $OwnerRecordNewOutputPin -or $OwnerRunRouteChoiceTest) {
    throw 'Owner build parameters require -OwnerSingleBuild.'
}

if ($FlatOutput -and $Engine -eq 'all') {
    throw '-FlatOutput requires a single -Engine (amneziawg, hysteria or xray).'
}

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (-not $GoArchive) {
    $GoArchive = Join-Path $repositoryRoot 'out\toolchains\go1.26.6.windows-amd64.zip'
}
if (-not $LlvmMingwRoot) {
    $LlvmMingwRoot = Join-Path $repositoryRoot `
        'out\deps\amneziawg-windows-src\.deps\llvm-mingw'
}
if (-not $WintunDirectory) {
    $WintunDirectory = Join-Path $repositoryRoot `
        'out\deps\amneziawg-windows-src\.deps\wintun'
}

$goVersion = 'go1.26.6'
$goExecutableSha256 =
    '5abae0d3856b884d6db69855d3ec10d0016ea7b848e5945dfba735107db06103'
# DEVOUR_AMNEZIAWG_WINDOWS_GO_ARCHIVE/_SHA256 (official go.dev release).
$goArchiveName = 'go1.26.6.windows-amd64.zip'
$goArchiveBytes = 74954710
$goArchiveSha256 =
    '5b6c5b556525810463b5c897b50dc7a82d6a3dc0bfaf55d990a7e9f31d6b2318'
# The pinned llvm-mingw-20201020-msvcrt-x86_64.zip archive
# (DEVOUR_AMNEZIAWG_WINDOWS_LLVM_MINGW_SHA256) is not available locally; the
# extracted tree is pinned instead with the same digest as the source trees.
$llvmMingwTreeDigest =
    'fd5a272f59af67f6c061b0da9e254202fcbde988cd7d770322fbacb0813aa1fb'
$llvmMingwTreeFiles = 5171
$buildSignature =
    'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'
$acceptance = 'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'

$wintunVersion = '0.14.1'
$wintunBytes = 427552
$wintunSha256 =
    'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
$wintunSignerThumbprint = 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45'
$wintunLicenseBytes = 5431
$wintunLicenseSha256 =
    '183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2'

# RAWG0006: amnezia-vpn/amneziawg-windows v3.0.2 git archive with go.mod/go.sum
# replaced by packaging/amneziawg-windows-v3-security and `go mod vendor`, plus
# the Devour fix of the root (embeddable) package: defaultroutemonitor.go and
# its use in interfacewatcher.go (sockets bound to the default-route interface,
# as tunnel/ does) and the interface DNS in addressconfig.go. The neutral
# agent-managed V2 helper binds only the routed underlay selected by the agent.
$amneziaWgPin = @{
    Contract = 'RAWG0006'
    Directory = 'amneziawg'
    SourceDirectory = 'third_party/amneziawg-windows'
    SourceTreeDigest = 'eec7feb45b19d0722f0aa24f0500921b292b8e2fc53655fd803679a77b730d3f'
    SourceTreeFiles = 951
    SourcePatchRecord = 'packaging/amneziawg-windows-v3-standby/physical-underlay-only.patch'
    SourcePatchRecordBytes = 7687
    SourcePatchRecordSha256 = 'ec7908c8c10a87ed7447f9c95b65564d42f91a61e5b7c25ecc7f333927dd1e2a'
    Version = '3.0.2'
    Tag = 'v3.0.2'
    Repository = 'https://github.com/amnezia-vpn/amneziawg-windows.git'
    Commit = '575626d8f8aa5b64114cf378a08e54bf852d909b'
    Tree = '9e5013072c6b16267f465202e5bb6c4eb3f9b24c'
    Output = 'tunnel.dll'
    Bytes = 5309952
    Sha256 = 'c294acd37b1266cc38f241b02d88f9eb89cf359fbbc93797aafc95e1d2b33185'
    # go.mod/go.sum in the vendored tree must be the reviewed overlay bytes.
    ModuleFiles = [ordered]@{
        'go.mod' = @(327, 'd333001f2f6fce3fddcbcfe8f1fdd7746ff8da818bc848bbfc8ac2c806b53284')
        'go.sum' = @(1720, '4058419c3f5c8a71eb7ffa796aaccf45f80f70feaf9998a67b7642560bb3abc9')
    }
    Dependencies = [ordered]@{
        'golang.org/x/crypto' = 'v0.56.0'
        'golang.org/x/sys' = 'v0.47.0'
        'golang.org/x/text' = 'v0.41.0'
    }
}

# RHY20004: apernet/hysteria app/v2.12.1 pinned tarball with the reviewed
# compress-v1.18.7-crypto-v0.56.0.patch applied and `go work vendor`.
$hysteriaPin = @{
    Contract = 'RHY20004'
    Directory = 'hysteria2'
    SourceDirectory = 'third_party/hysteria'
    SourceTreeDigest = '8d800af21f22d4b54827f43d20f4672e06b18a52b859a378d5b6f624b6ed4c24'
    SourceTreeFiles = 3292
    # These public upstream test fixtures are never read, compiled or packaged.
    # The build-input digest uses a name-only marker for each, rather than
    # claiming to verify secret-like file contents forbidden in this workspace.
    SourceTreeDigestScope = 'BUILD_INPUTS_EXCLUDING_SECRET_TEST_FIXTURES_V1'
    SourceTreeExcludedFiles = @('core/internal/integration_tests/test.key',
        'app/internal/http/test.key', 'vendor/github.com/subosito/gotenv/.env')
    Version = '2.12.1'
    Tag = 'app/v2.12.1'
    Repository = 'https://github.com/apernet/hysteria.git'
    Commit = '14e9fff1d972ab0187ac7fcf75b9514dc8664065'
    Tree = '39ad00e06933ebcc3077e825cc0ac969875a03cd'
    Output = 'hysteria.exe'
    Bytes = 23809536
    Sha256 = '628481e52efc862a748272966d42744bd6c14acf64c286f5009d197451914bb2'
    ModuleFiles = [ordered]@{
        'app/go.mod' = @(4231, '4167062b3d1c73aca7e69251e9a73ee8bc811de4c8f1ed659c5e467eab3af0dc')
        'app/go.sum' = @(23102, '52772a38058ba5b0a9da802b19493d25808fb2d5c4d74431fb397968a74a611f')
        'core/go.mod' = @(921, 'a549dc906715c5f4e56bd8fb98740b236b5ebccd5ae5a93ba701319219f40c40')
        'core/go.sum' = @(4479, '5154a5084b4c987d30a5e4528727d0e86cdfa782379cac273bb72881c1cde511')
        'extras/go.mod' = @(1925, 'bb815379eddd943d39089c1ab425d0f85542caecd486ae7d971569cf8386f85d')
        'extras/go.sum' = @(12316, '01dd277c22d9925944b7c3199733231528d294c37435501bdc84e9757ddccb2e')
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
    OverlayRecord = 'packaging/hysteria-v2.12.1-security/compress-v1.18.7-crypto-v0.56.0.patch'
    OverlayRecordBytes = 15274
    OverlayRecordSha256 = 'fac18dc1ef7dfc6b51577125761b1e5626178541be3e1414c1f14ed0c8dfb767'
    BuildDate = '2026-08-09T01:58:23Z'
    QuicGoVersion = 'v0.61.1-0.20260806010916-184d081eef3e'
    Dependencies = [ordered]@{
        'github.com/klauspost/compress' = 'v1.18.7'
        'golang.org/x/crypto' = 'v0.56.0'
        'golang.org/x/text' = 'v0.41.0'
    }
}

# RXRY0004: XTLS/Xray-core v26.3.27 pinned tarball with go.mod/go.sum replaced
# by packaging/xray-v26.3.27-security/windows and `go mod vendor`.
$xrayPin = @{
    Contract = 'RXRY0004'
    Directory = 'xray'
    SourceDirectory = 'third_party/xray-core'
    SourceTreeDigest = '2704bc0ab7401b96f230586710b6dce0f6587287d7f49f8b87cb6cca1cfbe904'
    SourceTreeFiles = 3730
    Version = '26.3.27'
    Tag = 'v26.3.27'
    Repository = 'https://github.com/XTLS/Xray-core.git'
    Commit = 'd2758a023cd7f4174a5a5fa4ff66e487d4342ba0'
    Tree = 'dbcb1d31713edfcf5860cf35feee0632e9117893'
    Output = 'xray.exe'
    Bytes = 35804672
    Sha256 = 'd50cab6c9e5f610a87f2d8ef06f083c9c8608062b94e2de9b0af6ae1095a0dbd'
    ModuleFiles = [ordered]@{
        'go.mod' = @(2026, '41fe9d8813caefc68dd7abebd4a1a6ae54283c96943d650ccc418c1ed5c9a07a')
        'go.sum' = @(14167, '725284cd11ee35039dbec59b4a86f595a6441aec1d3cfadde11e509641822284')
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
        'golang.org/x/crypto' = 'v0.56.0'
        'golang.org/x/net' = 'v0.58.0'
        'golang.org/x/sys' = 'v0.47.0'
        'golang.org/x/text' = 'v0.41.0'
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
                if ($relative -match '(^|/)(\.env|secrets)(/|$)' -or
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
    if ($results.a.Bytes -ne $Pin.Bytes -or $results.a.Sha256 -cne $Pin.Sha256) {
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
        ($Manifest | ConvertTo-Json -Depth 4) + "`n",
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
        goOpenPgpLinked = $Build.GoOpenPgpLinked
    }
    return $manifest
}

function Build-AmneziaWireGuard {
    $pin = $amneziaWgPin
    $source = Resolve-ExistingDirectory `
        -Path (Join-Path $repositoryRoot $pin.SourceDirectory) `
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
                -FailureMessage 'RAWG0006 pure-Go route-choice test failed'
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
        $manifest.dependencySysVersion = $pin.Dependencies['golang.org/x/sys']
        $manifest.dependencyTextVersion = $pin.Dependencies['golang.org/x/text']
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
        -Path (Join-Path $repositoryRoot $pin.SourceDirectory) `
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
        $manifest.dependencyCryptoVersion = $pin.Dependencies['golang.org/x/crypto']
        $manifest.dependencyTextVersion = $pin.Dependencies['golang.org/x/text']
        $manifest.dependencyOverlayRecord = $pin.OverlayRecord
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
    $source = Resolve-ExistingDirectory `
        -Path (Join-Path $repositoryRoot $pin.SourceDirectory) `
        -Label 'Xray source directory'
    Write-Host "$($pin.Contract) Xray $($pin.Tag) from $($pin.SourceDirectory)"
    Assert-SourceTree -Pin $pin -Root $source -Stage 'before build'
    Assert-ModuleFiles -Pin $pin -Root $source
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
        $build = if ($OwnerSingleBuild) {
            Invoke-OwnerSingleBuild -Pin $pin -SourceRoot $source `
                -WorkRoot $workRoot -Workspace 'off' -Cgo $false `
                -ReleaseArguments @('-p=1', '-mod=vendor', '-trimpath', '-buildvcs=false',
                    '-gcflags=all=-l=4',
                    "-ldflags=-X github.com/xtls/xray-core/core.build=$commitShort -s -w -buildid=") `
                -Target './main'
        } else {
          Invoke-ReproducibleBuild -Pin $pin -SourceRoot $source `
            -WorkRoot $workRoot -Workspace 'off' -Cgo $false `
            -ReleaseArguments @('-mod=vendor', '-trimpath', '-buildvcs=false',
                '-gcflags=all=-l=4',
                "-ldflags=-X github.com/xtls/xray-core/core.build=$commitShort -s -w -buildid=") `
            -AuditArguments @('-mod=vendor', '-trimpath', '-buildvcs=false',
                '-gcflags=all=-l=4',
                "-ldflags=-X github.com/xtls/xray-core/core.build=$commitShort -buildid=") `
            -Target './main'
        }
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
        $manifest.dependencyCryptoVersion = $pin.Dependencies['golang.org/x/crypto']
        $manifest.dependencyNetVersion = $pin.Dependencies['golang.org/x/net']
        $manifest.dependencyTextVersion = $pin.Dependencies['golang.org/x/text']
        $manifest.buildFlags =
            'CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off -mod=vendor -trimpath -buildvcs=false -gcflags=all=-l=4 -ldflags=-X_core.build_COMMIT_-s_-w_-buildid='
        $manifest.signature = $buildSignature
        $manifest.authenticode = 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD'
        if ($OwnerSingleBuild) {
            $manifest.signature = 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD'
            $manifest.authenticode = 'NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD'
            $manifest.ownerBuildCount = 1
            $manifest.reproducibilityVerified = $false
            $manifest.symbolAudit = 'NOT_RUN_OWNER_CPU_LIMIT'
            $manifest.ownerCpuLimitMax2 = $true
            $manifest.buildPriority = 'Idle'
            $manifest.buildParallelism = 1
            $manifest.goBuildCache = 'REUSED_EXISTING_CACHE_NOT_CLEANED'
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
        }
    }
    finally {
        $goZip.Dispose()
    }
    [IO.Compression.ZipFile]::ExtractToDirectory($GoArchive, $toolchainRoot)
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
