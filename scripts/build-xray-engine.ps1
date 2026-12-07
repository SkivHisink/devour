[CmdletBinding()]
param(
    [ValidateSet('linux', 'windows')]
    [string]$Platform,
    [ValidateSet('amd64', 'arm64')]
    [string]$Architecture = 'amd64',
    [Parameter(Mandatory)]
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($Platform -eq 'windows') {
    # RXRY0002 (Docker build plus the upstream Xray-windows-64.zip carrying a
    # prebuilt xray.exe) is superseded.
    throw 'Windows Xray is built offline as RXRY0005. Prepare inputs with scripts/prepare-windows-engine-security-deps.py and run scripts/build-windows-engines-from-source.ps1 -Engine xray. This script builds Linux (RXRL0002) only.'
}

$version = '26.3.27'
$tag = 'v26.3.27'
$commit = 'd2758a023cd7f4174a5a5fa4ff66e487d4342ba0'
$tree = 'dbcb1d31713edfcf5860cf35feee0632e9117893'
$goVersion = 'go1.26.6'
$goImageSha256 =
    '116d58cbd88c1297624acc6e967a060012422bacf9930927e23fb719189c6f36'
$goImage = "golang@sha256:$goImageSha256"
$sourceArchive = 'xray-core-v26.3.27.tar.gz'
$sourceArchiveBytes = 822756
$sourceArchiveSha256 =
    '992a4997e6bb846d11469435d687f99ef812fcde1e0a009bb8e95189ea20331d'
$sourceArchiveUrl =
    'https://github.com/XTLS/Xray-core/archive/refs/tags/v26.3.27.tar.gz'
$upstreamGoModBytes = 2024
$upstreamGoModSha256 =
    '59b6bcc54671552945b07780021177a137a1e85d4c32b374e9a49a68ae018749'
$upstreamGoSumBytes = 14167
$upstreamGoSumSha256 =
    '73b6160af7e1cc8769d5a5911fb931e8f0659e967314e2748c83fe315c922d14'
$overlayGoModBytes = 2024
$overlayGoModSha256 =
    'bddf3b612a10c786acb25e00ae46e9352ca7af5906ca8b6f0c69baeee29a7197'
$overlayGoSumBytes = 14167
$overlayGoSumSha256 =
    '9101c24f41da77f1390217c8a7e6a4583152549374f51ef0c582ddbc42016e04'
$overlayRelativeDirectory = 'packaging\xray-v26.3.27-security'
if ($Platform -eq 'windows') {
    # Keep the independently pinned Linux bundles unchanged. This Windows
    # overlay closes the September 2026 gRPC and x/crypto advisories.
    $overlayRelativeDirectory = 'packaging\xray-v26.3.27-security\windows'
    $overlayGoModBytes = 2026
    $overlayGoModSha256 =
        '41fe9d8813caefc68dd7abebd4a1a6ae54283c96943d650ccc418c1ed5c9a07a'
    $overlayGoSumBytes = 14167
    $overlayGoSumSha256 =
        '725284cd11ee35039dbec59b4a86f595a6441aec1d3cfadde11e509641822284'
}
$licenseBytes = 16725
$licenseSha256 =
    '1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5'

$targetPin = @{
    'linux-amd64' = @{
        ReleaseArchive = 'Xray-linux-64.zip'
        ReleaseArchiveBytes = 21136402
        ReleaseArchiveSha256 =
            '23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae'
        ReleaseDigestBytes = 299
        ReleaseDigestSha256 =
            '052fc1c5c4bd5b44d799f785792a9631bce8da4aa0d385a783e9a711ad352a58'
        Executable = 'xray'
        ExecutableBytes = 36692094
        ExecutableSha256 =
            'ae581578901ba4716a03947df7d438af22d20c7899b0ee45e9658c1133453304'
        ElfMachine = 62
    }
    'linux-arm64' = @{
        ReleaseArchive = 'Xray-linux-arm64-v8a.zip'
        ReleaseArchiveBytes = 19716427
        ReleaseArchiveSha256 =
            '4d30283ae614e3057f730f67cd088a42be6fdf91f8639d82cb69e48cde80413c'
        ReleaseDigestBytes = 299
        ReleaseDigestSha256 =
            '1cafbf4fa746688990a12a6d344b638f706e531f1b81b8b583f9b2164561ad2f'
        Executable = 'xray'
        ExecutableBytes = 34340990
        ExecutableSha256 =
            'e816f7893ca3ee657bb9b7109b8a9ba85e8340be08457eae5c18f2594810d9b5'
        ElfMachine = 183
    }
    'windows-amd64' = @{
        ReleaseArchive = 'Xray-windows-64.zip'
        ReleaseArchiveBytes = 20913304
        ReleaseArchiveSha256 =
            'd004c39288ce9ada487c6f398c7c545f7d749e44bdfdd59dbc9f865afba4e1ad'
        ReleaseDigestBytes = 299
        ReleaseDigestSha256 =
            'ba065fb42d4edfc262358ed726f38e76ef67045bf45f7bf2d683f69f808cf4d8'
        Executable = 'xray.exe'
        ExecutableBytes = 35731968
        ExecutableSha256 =
            '5f0885526feadd847dadb3dc3c880f168551dd9676c6a927a8ced52b936dc726'
    }
}['{0}-{1}' -f $Platform, $Architecture]
if ($null -eq $targetPin) {
    throw "No reviewed Xray target pin for $Platform/$Architecture."
}

$wintunBytes = 427552
$wintunSha256 =
    'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
$wintunSignerThumbprint = 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45'
$wintunLicenseBytes = 5431
$wintunLicenseSha256 =
    '183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2'

function Assert-ExactFile {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [long]$Bytes,
        [Parameter(Mandatory)] [string]$Sha256,
        [Parameter(Mandatory)] [string]$Label
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label is missing: $Path"
    }
    $item = Get-Item -LiteralPath $Path
    $actualHash = (Get-FileHash -Algorithm SHA256 `
        -LiteralPath $Path).Hash.ToLowerInvariant()
    if ($item.Length -ne $Bytes -or $actualHash -ne $Sha256) {
        throw "$Label is $($item.Length) bytes/$actualHash, expected $Bytes bytes/$Sha256."
    }
}

function Remove-TemporaryDirectory {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [string]$ExpectedParentDirectory
    )

    $resolvedPath = [IO.Path]::GetFullPath($Path)
    $resolvedParent = [IO.Path]::GetFullPath($ExpectedParentDirectory)
    if (-not [string]::Equals([IO.Path]::GetDirectoryName($resolvedPath),
            $resolvedParent, [StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($resolvedPath) -notmatch
            '^\.(source|xray-build-cache)-[0-9a-f]{32}$') {
        throw 'Refusing to remove an unvalidated Xray temporary directory.'
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    if (((Get-Item -LiteralPath $Path).Attributes -band
            [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Refusing to remove a redirected Xray temporary directory.'
    }
    $lastError = $null
    foreach ($attempt in 1..20) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            return
        }
        catch {
            $lastError = $_
            if ($attempt -lt 20) {
                Start-Sleep -Milliseconds 250
            }
        }
    }
    throw "Unable to remove temporary Xray directory after bounded retries: $Path. $lastError"
}

function Invoke-DockerBuildWithRetry {
    param(
        [Parameter(Mandatory)] [object[]]$Arguments,
        [Parameter(Mandatory)] [string]$FailureMessage
    )

    foreach ($attempt in 1..3) {
        & docker @Arguments
        if ($LASTEXITCODE -eq 0) {
            return
        }
        if ($attempt -lt 3) {
            Start-Sleep -Seconds 1
        }
    }
    throw $FailureMessage
}

function Expand-ExactZipEntry {
    param(
        [Parameter(Mandatory)] $Archive,
        [Parameter(Mandatory)] [string]$EntryName,
        [Parameter(Mandatory)] [string]$Destination
    )
    $matches = @($Archive.Entries | Where-Object {
        $_.FullName -ceq $EntryName
    })
    if ($matches.Count -ne 1) {
        throw "Xray archive requires '$EntryName' exactly once; found $($matches.Count)."
    }
    if (Test-Path -LiteralPath $Destination -PathType Leaf) {
        return
    }
    $source = $matches[0].Open()
    try {
        $target = [IO.File]::Open(
            $Destination,
            [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write,
            [IO.FileShare]::None)
        try {
            $source.CopyTo($target)
        }
        finally {
            $target.Dispose()
        }
    }
    finally {
        $source.Dispose()
    }
}

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$overlayDirectory = Join-Path $repositoryRoot $overlayRelativeDirectory
$overlayGoMod = Join-Path $overlayDirectory 'go.mod'
$overlayGoSum = Join-Path $overlayDirectory 'go.sum'
Assert-ExactFile -Path $overlayGoMod -Bytes $overlayGoModBytes `
    -Sha256 $overlayGoModSha256 -Label 'Reviewed Xray go.mod overlay'
Assert-ExactFile -Path $overlayGoSum -Bytes $overlayGoSumBytes `
    -Sha256 $overlayGoSumSha256 -Label 'Reviewed Xray go.sum overlay'

$output = if ([IO.Path]::IsPathRooted($OutputDirectory)) {
    [IO.Path]::GetFullPath($OutputDirectory)
}
else {
    [IO.Path]::GetFullPath((Join-Path $PWD $OutputDirectory))
}
[IO.Directory]::CreateDirectory($output) | Out-Null
$sourceArchivePath = Join-Path $output $sourceArchive
$releaseArchivePath = Join-Path $output $targetPin.ReleaseArchive
$releaseDigestPath = "$releaseArchivePath.dgst"
$executablePath = Join-Path $output $targetPin.Executable
$licensePath = Join-Path $output 'xray-license.txt'
$goModPath = Join-Path $output 'go.mod'
$goSumPath = Join-Path $output 'go.sum'
$manifestPath = Join-Path $output 'xray.manifest.json'
$symbolAuditName = '.xray-symbol-audit-{0}-{1}-{2}' -f `
    $Platform, $Architecture, [Guid]::NewGuid().ToString('N')
$symbolAuditPath = Join-Path $output $symbolAuditName
$releaseBase = "https://github.com/XTLS/Xray-core/releases/download/$tag"

if (-not (Test-Path -LiteralPath $sourceArchivePath -PathType Leaf)) {
    Invoke-WebRequest -UseBasicParsing -Uri $sourceArchiveUrl `
        -OutFile $sourceArchivePath
}
if (-not (Test-Path -LiteralPath $releaseArchivePath -PathType Leaf)) {
    Invoke-WebRequest -UseBasicParsing `
        -Uri "$releaseBase/$($targetPin.ReleaseArchive)" `
        -OutFile $releaseArchivePath
}
if (-not (Test-Path -LiteralPath $releaseDigestPath -PathType Leaf)) {
    Invoke-WebRequest -UseBasicParsing `
        -Uri "$releaseBase/$($targetPin.ReleaseArchive).dgst" `
        -OutFile $releaseDigestPath
}
Assert-ExactFile -Path $sourceArchivePath -Bytes $sourceArchiveBytes `
    -Sha256 $sourceArchiveSha256 -Label 'Xray source archive'
Assert-ExactFile -Path $releaseArchivePath `
    -Bytes $targetPin.ReleaseArchiveBytes `
    -Sha256 $targetPin.ReleaseArchiveSha256 `
    -Label 'Xray upstream release archive'
Assert-ExactFile -Path $releaseDigestPath `
    -Bytes $targetPin.ReleaseDigestBytes `
    -Sha256 $targetPin.ReleaseDigestSha256 `
    -Label 'Xray upstream release digest'
if (-not ((Get-Content -Raw -LiteralPath $releaseDigestPath).Contains(
    "SHA2-256= $($targetPin.ReleaseArchiveSha256)"))) {
    throw 'Xray upstream .dgst does not cover the pinned release archive.'
}

$staging = Join-Path $output ('.source-' + [Guid]::NewGuid().ToString('N'))
$cacheRoot = Join-Path $output `
    ('.xray-build-cache-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($staging) | Out-Null
[IO.Directory]::CreateDirectory($cacheRoot) | Out-Null
try {
    & tar.exe -xzf $sourceArchivePath --strip-components=1 -C $staging
    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to extract the pinned Xray source archive.'
    }
    Assert-ExactFile -Path (Join-Path $staging 'go.mod') `
        -Bytes $upstreamGoModBytes -Sha256 $upstreamGoModSha256 `
        -Label 'Upstream Xray go.mod'
    Assert-ExactFile -Path (Join-Path $staging 'go.sum') `
        -Bytes $upstreamGoSumBytes -Sha256 $upstreamGoSumSha256 `
        -Label 'Upstream Xray go.sum'
    Copy-Item -LiteralPath $overlayGoMod `
        -Destination (Join-Path $staging 'go.mod') -Force
    Copy-Item -LiteralPath $overlayGoSum `
        -Destination (Join-Path $staging 'go.sum') -Force
    Copy-Item -LiteralPath $overlayGoMod -Destination $goModPath -Force
    Copy-Item -LiteralPath $overlayGoSum -Destination $goSumPath -Force
    Copy-Item -LiteralPath (Join-Path $staging 'LICENSE') `
        -Destination $licensePath -Force

    # The release binary is intentionally stripped, which prevents scanners
    # from deciding whether GO-2026-5932's affected openpgp packages are
    # reachable. Build an unstripped, non-packaged twin from the same reviewed
    # source and dependency overlay, then fail closed if any openpgp symbol is
    # linked. The exact pinned release executable remains unchanged.
    $auditLdFlags =
        "-X github.com/xtls/xray-core/core.build=$($commit.Substring(0, 7)) -buildid="
    $containerAuditOutput = "/out/$symbolAuditName"
    $auditBuildArguments = @(
        'run', '--rm',
        '--mount', "type=bind,source=$staging,target=/src,readonly",
        '--mount', "type=bind,source=$output,target=/out",
        '--mount', "type=bind,source=$cacheRoot,target=/cache",
        '--workdir', '/src',
        '--env', 'CGO_ENABLED=0',
        '--env', "GOOS=$Platform",
        '--env', "GOARCH=$Architecture",
        '--env', 'GOTOOLCHAIN=local',
        '--env', 'GOMODCACHE=/cache/mod',
        '--env', 'GOCACHE=/cache/build',
        $goImage,
        'go', 'build', '-mod=readonly', '-trimpath',
        '-buildvcs=false', '-gcflags=all=-l=4',
        "-ldflags=$auditLdFlags", '-o', $containerAuditOutput, './main'
    )
    Invoke-DockerBuildWithRetry -Arguments $auditBuildArguments `
        -FailureMessage 'Pinned Docker/Go Xray symbol-audit build failed.'
    $auditNmArguments = @(
        'run', '--rm',
        '--mount', "type=bind,source=$output,target=/out,readonly",
        $goImage,
        'go', 'tool', 'nm', $containerAuditOutput
    )
    $openPgpSymbols = @(
        & docker @auditNmArguments 2>&1 |
            Select-String -SimpleMatch 'golang.org/x/crypto/openpgp'
    )
    if ($LASTEXITCODE -ne 0) {
        throw 'Pinned Docker/Go Xray symbol audit failed.'
    }
    $goOpenPgpLinked = $openPgpSymbols.Count -ne 0
    if ($goOpenPgpLinked) {
        throw 'Xray links golang.org/x/crypto/openpgp; refusing candidate.'
    }

    if (Test-Path -LiteralPath $executablePath -PathType Leaf) {
        Assert-ExactFile -Path $executablePath `
            -Bytes $targetPin.ExecutableBytes `
            -Sha256 $targetPin.ExecutableSha256 `
            -Label 'Existing Xray executable'
    }
    else {
        $ldFlags =
            "-X github.com/xtls/xray-core/core.build=$($commit.Substring(0, 7)) -s -w -buildid="
        $containerOutput = "/out/$($targetPin.Executable)"
        $dockerArguments = @(
            'run', '--rm',
            '--mount', "type=bind,source=$staging,target=/src,readonly",
            '--mount', "type=bind,source=$output,target=/out",
            '--mount', "type=bind,source=$cacheRoot,target=/cache",
            '--workdir', '/src',
            '--env', 'CGO_ENABLED=0',
            '--env', "GOOS=$Platform",
            '--env', "GOARCH=$Architecture",
            '--env', 'GOTOOLCHAIN=local',
            '--env', 'GOMODCACHE=/cache/mod',
            '--env', 'GOCACHE=/cache/build',
            $goImage,
            'go', 'build', '-mod=readonly', '-trimpath',
            '-buildvcs=false', '-gcflags=all=-l=4',
            "-ldflags=$ldFlags", '-o', $containerOutput, './main'
        )
        Invoke-DockerBuildWithRetry -Arguments $dockerArguments `
            -FailureMessage 'Pinned Docker/Go Xray build failed.'
    }
}
finally {
    if (Test-Path -LiteralPath $symbolAuditPath -PathType Leaf) {
        Remove-Item -LiteralPath $symbolAuditPath -Force
    }
    foreach ($temporaryDirectory in @($staging, $cacheRoot)) {
        Remove-TemporaryDirectory -Path $temporaryDirectory `
            -ExpectedParentDirectory $output
    }
}

Assert-ExactFile -Path $executablePath -Bytes $targetPin.ExecutableBytes `
    -Sha256 $targetPin.ExecutableSha256 -Label 'Xray executable'
Assert-ExactFile -Path $licensePath -Bytes $licenseBytes `
    -Sha256 $licenseSha256 -Label 'Xray license'
Assert-ExactFile -Path $goModPath -Bytes $overlayGoModBytes `
    -Sha256 $overlayGoModSha256 -Label 'Xray reviewed go.mod'
Assert-ExactFile -Path $goSumPath -Bytes $overlayGoSumBytes `
    -Sha256 $overlayGoSumSha256 -Label 'Xray reviewed go.sum'

if ($Platform -eq 'linux') {
    $stream = [IO.File]::OpenRead($executablePath)
    try {
        $header = [byte[]]::new(20)
        if ($stream.Read($header, 0, $header.Length) -ne $header.Length -or
            $header[0] -ne 0x7f -or $header[1] -ne 0x45 -or
            $header[2] -ne 0x4c -or $header[3] -ne 0x46 -or
            $header[4] -ne 2 -or $header[5] -ne 1) {
            throw 'Xray candidate is not a little-endian ELF64 executable.'
        }
        if ([BitConverter]::ToUInt16($header, 18) -ne
            $targetPin.ElfMachine) {
            throw "Xray ELF machine does not match $Architecture."
        }
    }
    finally {
        $stream.Dispose()
    }
}
else {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($releaseArchivePath)
    try {
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName.Replace('\', '/')
            if ($name.StartsWith('/') -or $name -match '^[A-Za-z]:' -or
                $name -match '(^|/)\.\.(/|$)') {
                throw "Xray archive contains unsafe path '$name'."
            }
        }
        Expand-ExactZipEntry -Archive $archive -EntryName 'wintun.dll' `
            -Destination (Join-Path $output 'wintun.dll')
        Expand-ExactZipEntry -Archive $archive `
            -EntryName 'LICENSE-wintun.txt' `
            -Destination (Join-Path $output 'wintun-license.txt')
    }
    finally {
        $archive.Dispose()
    }
    $wintunPath = Join-Path $output 'wintun.dll'
    $wintunLicensePath = Join-Path $output 'wintun-license.txt'
    Assert-ExactFile -Path $wintunPath -Bytes $wintunBytes `
        -Sha256 $wintunSha256 -Label 'Xray Wintun runtime'
    Assert-ExactFile -Path $wintunLicensePath -Bytes $wintunLicenseBytes `
        -Sha256 $wintunLicenseSha256 -Label 'Wintun license'
    $xraySignature = Get-AuthenticodeSignature -LiteralPath $executablePath
    if ($xraySignature.Status -ne
        [Management.Automation.SignatureStatus]::NotSigned) {
        throw "Unexpected Xray Authenticode state: $($xraySignature.Status)"
    }
    $wintunSignature = Get-AuthenticodeSignature -LiteralPath $wintunPath
    if ($wintunSignature.Status -ne
            [Management.Automation.SignatureStatus]::Valid -or
        $wintunSignature.SignerCertificate.Thumbprint -ne
            $wintunSignerThumbprint) {
        throw 'Xray Wintun dependency has an invalid or unexpected signer.'
    }
    $versionText = & $executablePath version 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or
        $versionText -notmatch [regex]::Escape("Xray $version") -or
        $versionText -notmatch [regex]::Escape($commit.Substring(0, 7)) -or
        $versionText -notmatch [regex]::Escape("$goVersion windows/amd64")) {
        throw 'Xray embedded version/commit/toolchain does not match the pin.'
    }
}

$manifest = [ordered]@{
    contract = if ($Platform -eq 'linux') { 'RXRL0002' } else { 'RXRY0002' }
    version = $version
    tag = $tag
    sourceRepository = 'https://github.com/XTLS/Xray-core.git'
    sourceCommit = $commit
    sourceTree = $tree
    sourceArchive = $sourceArchive
    sourceArchiveBytes = $sourceArchiveBytes
    sourceArchiveSha256 = $sourceArchiveSha256
    upstreamGoModSha256 = $upstreamGoModSha256
    upstreamGoSumSha256 = $upstreamGoSumSha256
    goVersion = $goVersion
    goImage = $goImage
    goImageSha256 = $goImageSha256
    goMod = 'go.mod'
    goModBytes = $overlayGoModBytes
    goModSha256 = $overlayGoModSha256
    goSum = 'go.sum'
    goSumBytes = $overlayGoSumBytes
    goSumSha256 = $overlayGoSumSha256
    goOpenPgpLinked = $goOpenPgpLinked
    buildFlags =
        'CGO_ENABLED=0 -mod=readonly -trimpath -buildvcs=false -gcflags=all=-l=4 -ldflags=-X_core.build_COMMIT_-s_-w_-buildid='
    platform = $Platform
    architecture = $Architecture
    archive = $targetPin.ReleaseArchive
    archiveBytes = $targetPin.ReleaseArchiveBytes
    archiveSha256 = $targetPin.ReleaseArchiveSha256
    digest = "$($targetPin.ReleaseArchive).dgst"
    digestBytes = $targetPin.ReleaseDigestBytes
    digestSha256 = $targetPin.ReleaseDigestSha256
    executable = $targetPin.Executable
    executableBytes = $targetPin.ExecutableBytes
    executableSha256 = $targetPin.ExecutableSha256
    signature = 'SOURCE_OVERLAY_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'
    license = 'MPL-2.0'
    licenseFile = 'xray-license.txt'
    licenseBytes = $licenseBytes
    licenseSha256 = $licenseSha256
    acceptance = 'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
}
if ($Platform -eq 'linux') {
    $manifest.configTransport = 'SEALED_MEMFD_PROC_FD_3'
    $manifest.processContainment =
        'SYSTEMD_CONTROL_GROUP_PDEATHSIG_PROCESS_GROUP'
    $manifest.routingPolicy = 'MARKED_SOCKET_NETLINK_RESOLVED_NFTABLES'
}
else {
    $manifest.authenticode = 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD'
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
}
[IO.File]::WriteAllText(
    $manifestPath,
    ($manifest | ConvertTo-Json -Depth 4) + "`n",
    [Text.UTF8Encoding]::new($false))

Write-Output "Xray $Platform/$Architecture engine bundle: $output"
Write-Output "SHA256: $($targetPin.ExecutableSha256)"
Write-Output 'Acceptance: ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
