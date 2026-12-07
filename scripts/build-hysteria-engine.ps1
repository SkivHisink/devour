[CmdletBinding()]
param(
    [ValidateSet('linux', 'windows')]
    [string] $Platform,

    [ValidateSet('amd64', 'arm64')]
    [string] $Architecture = 'amd64',

    [Parameter(Mandatory)]
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($Platform -eq 'windows') {
    # RHY20003 (Docker build of the downloaded source archive) is superseded.
    throw 'Windows Hysteria2 is built offline as RHY20005. Prepare inputs with scripts/prepare-windows-engine-security-deps.py and run scripts/build-windows-engines-from-source.ps1 -Engine hysteria. This script builds Linux (RHY2L002) only.'
}

$version = '2.12.1'
$tag = 'app/v2.12.1'
$commit = '14e9fff1d972ab0187ac7fcf75b9514dc8664065'
$tree = '39ad00e06933ebcc3077e825cc0ac969875a03cd'
$buildDate = '2026-08-09T01:58:23Z'
$quicGoVersion = 'v0.61.1-0.20260806010916-184d081eef3e'
$goVersion = 'go1.26.6'
$goImageSha256 =
    '116d58cbd88c1297624acc6e967a060012422bacf9930927e23fb719189c6f36'
$goImage = "golang@sha256:$goImageSha256"
$sourceArchive = 'hysteria-app-v2.12.1.tar.gz'
$sourceArchiveBytes = 4553748
$sourceArchiveSha256 =
    '6bdd78678f25b27ac984fa6bf394cdbb586c0d02ba8057b5f598da690c61115c'
$sourceArchiveUrl =
    'https://github.com/apernet/hysteria/archive/refs/tags/app/v2.12.1.tar.gz'
$securityPatch = 'compress-v1.18.7.patch'
$securityPatchBytes = 4607
$securityPatchSha256 =
    'e20a80ba6fba0127ea09228c6caabc793719ccc3fb32d58937c6c5eaf65a7ca7'
$licenseBytes = 1052
$licenseSha256 =
    'b279cfdac4db4b077f0660b5d8156d50a8bc7bd410036dc356499af43c4e84f5'

$modulePins = [ordered]@{
    'app/go.mod' = @{
        UpstreamBytes = 4251
        UpstreamSha256 =
            'c0d37fa69aa04d5e44a7a9361f8063ec3766d69336de451ffcfcfa3ab2e4d66b'
        ReviewedBytes = 4251
        ReviewedSha256 =
            '9b35509068f4cc7c0216b3d0042dfdd09147e2cf5e8c390548206b84e06ada79'
    }
    'app/go.sum' = @{
        UpstreamBytes = 22700
        UpstreamSha256 =
            '9ba022978a6314857c80f0c3e3f6f8f736af33e80dd6da297c469dcfead144c7'
        ReviewedBytes = 22700
        ReviewedSha256 =
            '813e23ab185ef76e020458f1359477797564a4e7c04303d99a7f77d577c5a7b7'
    }
    'core/go.mod' = @{
        UpstreamBytes = 941
        UpstreamSha256 =
            'e14b8afa090de8cd1f53be1ce18e9e111910d5810198c73178310159a6568e0e'
        ReviewedBytes = 941
        ReviewedSha256 =
            '95020d03c945fd7439741e7aadb0f57c59fa57ceec3689ec9f4dff9d0251c41b'
    }
    'core/go.sum' = @{
        UpstreamBytes = 4165
        UpstreamSha256 =
            '0e6f8dc39e0fc4222f47e1e13ad0c52cbf656a7a3002289c430bccdbbec7654c'
        ReviewedBytes = 4165
        ReviewedSha256 =
            '06b22112702f648e88eb35e8469b0505dd1830561e074ae84d34f23929eaa237'
    }
    'extras/go.mod' = @{
        UpstreamBytes = 1945
        UpstreamSha256 =
            'f31b6ed18d49665cb4f9de556097eb2159c38b8fe9d9d1f93ae5e6159fe3c93a'
        ReviewedBytes = 1945
        ReviewedSha256 =
            '10511fe9f06716ba520e5d1bec303e988e542e65af8eae514312002b1825a8c7'
    }
    'extras/go.sum' = @{
        UpstreamBytes = 11914
        UpstreamSha256 =
            '26d8c9171a9fc9f52856d4a00126b76774949362165217d77c8b136a15468118'
        ReviewedBytes = 11914
        ReviewedSha256 =
            'be8fa3a50da65d659aa797835497c9fb5cf3f97430ec94a7c2d3b1e081a1dc5f'
    }
}

if ($Platform -eq 'windows') {
    # RHY20003 is a Windows-only source overlay. Linux retains RHY2L002 until
    # its own rebuilt artifacts and native acceptance gates are reviewed.
    $securityPatch = 'compress-v1.18.7-crypto-v0.56.0.patch'
    $securityPatchBytes = 15274
    $securityPatchSha256 = 'fac18dc1ef7dfc6b51577125761b1e5626178541be3e1414c1f14ed0c8dfb767'
    $windowsReviewedPins = @{
        'app/go.mod' = @(4231, '4167062b3d1c73aca7e69251e9a73ee8bc811de4c8f1ed659c5e467eab3af0dc')
        'app/go.sum' = @(23102, '52772a38058ba5b0a9da802b19493d25808fb2d5c4d74431fb397968a74a611f')
        'core/go.mod' = @(921, 'a549dc906715c5f4e56bd8fb98740b236b5ebccd5ae5a93ba701319219f40c40')
        'core/go.sum' = @(4479, '5154a5084b4c987d30a5e4528727d0e86cdfa782379cac273bb72881c1cde511')
        'extras/go.mod' = @(1925, 'bb815379eddd943d39089c1ab425d0f85542caecd486ae7d971569cf8386f85d')
        'extras/go.sum' = @(12316, '01dd277c22d9925944b7c3199733231528d294c37435501bdc84e9757ddccb2e')
    }
    foreach ($entry in $windowsReviewedPins.GetEnumerator()) {
        $modulePins[$entry.Key].ReviewedBytes = $entry.Value[0]
        $modulePins[$entry.Key].ReviewedSha256 = $entry.Value[1]
    }
    $modulePins['go.work'] = @{
        UpstreamBytes = 44
        UpstreamSha256 = '22bfdac051c4f61f969d9f5e0965eddb0f110b297b0730c666fab8dc516495da'
        ReviewedBytes = 44
        ReviewedSha256 = '2451048e14e479be34575510fafafb2560dbeb2b735e5b7dcbec01876d569850'
    }
    $modulePins['go.work.sum'] = @{
        UpstreamBytes = 42736
        UpstreamSha256 = 'e3caf68a97eaf6477b31b8d90dbe7ecf64e9b742c08aadb0ff3062f762198f44'
        ReviewedBytes = 42736
        ReviewedSha256 = 'e3caf68a97eaf6477b31b8d90dbe7ecf64e9b742c08aadb0ff3062f762198f44'
    }
}

$targetPin = @{
    'windows-amd64' = @{
        Contract = 'RHY20003'
        Executable = 'hysteria.exe'
        Bytes = 23790080
        Sha256 =
            '52797422270903ba5260e018537ab31551dd749a3649f8769bb4724e7843d181'
    }
    'linux-amd64' = @{
        Contract = 'RHY2L002'
        Executable = 'hysteria'
        Bytes = 23212158
        Sha256 =
            '91c411e8ba1330570db36285eb72829dcab9270550f675f4d9838c02c56f9841'
        ElfMachine = 62
    }
    'linux-arm64' = @{
        Contract = 'RHY2L002'
        Executable = 'hysteria'
        Bytes = 21495934
        Sha256 =
            '59d455307e061a891b3a7793ba5808a5d87f839b23ba23c76b63e7de12a848d6'
        ElfMachine = 183
    }
}['{0}-{1}' -f $Platform, $Architecture]
if ($null -eq $targetPin) {
    throw "No reviewed Hysteria2 target pin for $Platform/$Architecture."
}

function Assert-ExactFile {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [long] $Bytes,
        [Parameter(Mandatory)] [string] $Sha256,
        [Parameter(Mandatory)] [string] $Label
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label is missing: $Path"
    }
    $item = Get-Item -LiteralPath $Path
    $actualSha256 = (Get-FileHash -LiteralPath $Path `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($item.Length -ne $Bytes -or $actualSha256 -cne $Sha256) {
        throw "$Label is $($item.Length) bytes/$actualSha256, expected $Bytes bytes/$Sha256."
    }
}

function Remove-TemporaryDirectory {
    param(
        [Parameter(Mandatory)] [string] $Path
    )

    $resolved = [IO.Path]::GetFullPath($Path)
    if ([IO.Path]::GetDirectoryName($resolved) -cne $output -or
        [IO.Path]::GetFileName($resolved) -notmatch '^\.hysteria-(source|build-cache)-[0-9a-f]{32}$') {
        throw 'Refusing cleanup outside this exact Hysteria2 temporary build directory.'
    }
    if (-not (Test-Path -LiteralPath $resolved)) {
        return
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

    throw "Unable to remove temporary Hysteria2 directory after bounded retries: $Path. $lastError"
}

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$reviewedPatch = Join-Path $repositoryRoot `
    (Join-Path 'packaging\hysteria-v2.12.1-security' $securityPatch)
Assert-ExactFile -Path $reviewedPatch -Bytes $securityPatchBytes `
    -Sha256 $securityPatchSha256 -Label 'Reviewed Hysteria2 dependency patch'

$output = if ([IO.Path]::IsPathRooted($OutputDirectory)) {
    [IO.Path]::GetFullPath($OutputDirectory)
}
else {
    [IO.Path]::GetFullPath((Join-Path $PWD $OutputDirectory))
}
[IO.Directory]::CreateDirectory($output) | Out-Null

$sourceArchivePath = Join-Path $output $sourceArchive
$packagedPatchPath = Join-Path $output $securityPatch
$licensePath = Join-Path $output 'hysteria-license.md'
$manifestPath = Join-Path $output 'hysteria.manifest.json'
$executablePath = Join-Path $output $targetPin.Executable

if (-not (Test-Path -LiteralPath $sourceArchivePath -PathType Leaf)) {
    Invoke-WebRequest -UseBasicParsing -Uri $sourceArchiveUrl `
        -OutFile $sourceArchivePath
}
Assert-ExactFile -Path $sourceArchivePath -Bytes $sourceArchiveBytes `
    -Sha256 $sourceArchiveSha256 -Label 'Hysteria2 source archive'
Copy-Item -LiteralPath $reviewedPatch -Destination $packagedPatchPath -Force
Assert-ExactFile -Path $packagedPatchPath -Bytes $securityPatchBytes `
    -Sha256 $securityPatchSha256 -Label 'Packaged Hysteria2 dependency patch'

$staging = Join-Path $output ('.hysteria-source-' +
    [Guid]::NewGuid().ToString('N'))
$cacheRoot = Join-Path $output ('.hysteria-build-cache-' +
    [Guid]::NewGuid().ToString('N'))
$auditName = '.hysteria-symbol-audit-' + [Guid]::NewGuid().ToString('N')
$firstName = '.hysteria-repro-a-' + [Guid]::NewGuid().ToString('N')
$secondName = '.hysteria-repro-b-' + [Guid]::NewGuid().ToString('N')
$auditPath = Join-Path $output $auditName
$firstPath = Join-Path $output $firstName
$secondPath = Join-Path $output $secondName
[IO.Directory]::CreateDirectory($staging) | Out-Null
[IO.Directory]::CreateDirectory($cacheRoot) | Out-Null

try {
    & tar.exe -xzf $sourceArchivePath --strip-components=1 -C $staging
    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to extract the pinned Hysteria2 source archive.'
    }

    foreach ($entry in $modulePins.GetEnumerator()) {
        $path = Join-Path $staging $entry.Key
        Assert-ExactFile -Path $path -Bytes $entry.Value.UpstreamBytes `
            -Sha256 $entry.Value.UpstreamSha256 `
            -Label "Upstream Hysteria2 $($entry.Key)"
    }
    Assert-ExactFile -Path (Join-Path $staging 'LICENSE.md') `
        -Bytes $licenseBytes -Sha256 $licenseSha256 `
        -Label 'Hysteria2 license'

    & git -c core.autocrlf=false -C $staging apply --check $packagedPatchPath
    if ($LASTEXITCODE -ne 0) {
        throw 'Reviewed Hysteria2 dependency patch does not apply cleanly.'
    }
    & git -c core.autocrlf=false -C $staging apply $packagedPatchPath
    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to apply the reviewed Hysteria2 dependency patch.'
    }
    foreach ($entry in $modulePins.GetEnumerator()) {
        $path = Join-Path $staging $entry.Key
        Assert-ExactFile -Path $path -Bytes $entry.Value.ReviewedBytes `
            -Sha256 $entry.Value.ReviewedSha256 `
            -Label "Reviewed Hysteria2 $($entry.Key)"
    }
    Copy-Item -LiteralPath (Join-Path $staging 'LICENSE.md') `
        -Destination $licensePath -Force

    $sourceMount = $staging
    $outputMount = $output
    $cacheMount = $cacheRoot
    $metadataBase = 'github.com/apernet/hysteria/app/v2/cmd'
    $metadataFlags =
        "-X $metadataBase.appVersion=v$version " +
        "-X $metadataBase.appDate=$buildDate " +
        "-X $metadataBase.appType=release " +
        "-X '$metadataBase.appToolchain=$goVersion linux/amd64' " +
        "-X $metadataBase.appCommit=$commit " +
        "-X $metadataBase.libVersion=$quicGoVersion " +
        "-X $metadataBase.appPlatform=$Platform " +
        "-X $metadataBase.appArch=$Architecture"

    function Invoke-HysteriaBuild {
        param(
            [Parameter(Mandatory)] [string] $ContainerOutput,
            [switch] $SymbolAudit
        )

        $ldFlags = if ($SymbolAudit) {
            "$metadataFlags -buildid="
        }
        else {
            "$metadataFlags -s -w -buildid="
        }
        $arguments = @(
            'run', '--rm',
            '--mount', "type=bind,source=$sourceMount,target=/src,readonly",
            '--mount', "type=bind,source=$outputMount,target=/out",
            '--mount', "type=bind,source=$cacheMount,target=/cache",
            '--workdir', '/src',
            '--env', 'CGO_ENABLED=0',
            '--env', "GOOS=$Platform",
            '--env', "GOARCH=$Architecture",
            '--env', 'GOTOOLCHAIN=local',
            '--env', 'GOMODCACHE=/cache/mod',
            '--env', 'GOCACHE=/cache/build',
            $goImage,
            'go', 'build', '-mod=readonly', '-trimpath', '-buildvcs=false'
        )
        if ($SymbolAudit) {
            $arguments += '-gcflags=all=-l=4'
        }
        $arguments += @("-ldflags=$ldFlags", '-o', $ContainerOutput, './app')
        & docker @arguments
        if ($LASTEXITCODE -ne 0) {
            throw "Pinned Docker/Go Hysteria2 build failed for $ContainerOutput."
        }
    }

    Invoke-HysteriaBuild -ContainerOutput "/out/$auditName" -SymbolAudit
    $nmArguments = @(
        'run', '--rm',
        '--mount', "type=bind,source=$outputMount,target=/out,readonly",
        $goImage,
        'go', 'tool', 'nm', "/out/$auditName"
    )
    $openPgpSymbols = @(
        & docker @nmArguments 2>&1 |
            Select-String -SimpleMatch 'golang.org/x/crypto/openpgp'
    )
    if ($LASTEXITCODE -ne 0) {
        throw 'Pinned Docker/Go Hysteria2 symbol audit failed.'
    }
    $goOpenPgpLinked = $openPgpSymbols.Count -ne 0
    if ($goOpenPgpLinked) {
        throw 'Hysteria2 links golang.org/x/crypto/openpgp; refusing candidate.'
    }

    if ($Platform -eq 'windows') {
        $moduleAudit = @(& docker run --rm `
            --mount "type=bind,source=$outputMount,target=/out,readonly" `
            $goImage go version -m "/out/$auditName" 2>&1)
        if ($LASTEXITCODE -ne 0 -or
            ($moduleAudit -join "`n") -notmatch '(?m)^\s*dep\s+golang\.org/x/crypto\s+v0\.56\.0\s' -or
            ($moduleAudit -join "`n") -notmatch '(?m)^\s*dep\s+github\.com/klauspost/compress\s+v1\.18\.7\s') {
            throw 'Hysteria2 security dependency versions do not match the reviewed overlay.'
        }
    }

    Invoke-HysteriaBuild -ContainerOutput "/out/$firstName"
    Invoke-HysteriaBuild -ContainerOutput "/out/$secondName"
    Assert-ExactFile -Path $firstPath -Bytes $targetPin.Bytes `
        -Sha256 $targetPin.Sha256 -Label 'First Hysteria2 reproducibility build'
    Assert-ExactFile -Path $secondPath -Bytes $targetPin.Bytes `
        -Sha256 $targetPin.Sha256 -Label 'Second Hysteria2 reproducibility build'
    if ((Get-FileHash -LiteralPath $firstPath -Algorithm SHA256).Hash -cne
        (Get-FileHash -LiteralPath $secondPath -Algorithm SHA256).Hash) {
        throw 'Hysteria2 rebuilds are not byte-for-byte reproducible.'
    }
    Copy-Item -LiteralPath $firstPath -Destination $executablePath -Force
}
finally {
    foreach ($temporaryFile in @($auditPath, $firstPath, $secondPath)) {
        if (Test-Path -LiteralPath $temporaryFile -PathType Leaf) {
            Remove-Item -LiteralPath $temporaryFile -Force
        }
    }
    foreach ($temporaryDirectory in @($staging, $cacheRoot)) {
        Remove-TemporaryDirectory -Path $temporaryDirectory
    }
}

Assert-ExactFile -Path $executablePath -Bytes $targetPin.Bytes `
    -Sha256 $targetPin.Sha256 -Label 'Hysteria2 executable'
Assert-ExactFile -Path $licensePath -Bytes $licenseBytes `
    -Sha256 $licenseSha256 -Label 'Hysteria2 license'

if ($Platform -eq 'windows') {
    $signature = Get-AuthenticodeSignature -LiteralPath $executablePath
    if ($signature.Status -ne
        [Management.Automation.SignatureStatus]::NotSigned) {
        throw "Unexpected Hysteria2 Authenticode state: $($signature.Status)"
    }
    $versionText = & $executablePath version 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or
        $versionText -notmatch [regex]::Escape("Version:`tv$version") -or
        $versionText -notmatch [regex]::Escape("CommitHash:`t$commit") -or
        $versionText -notmatch [regex]::Escape("Platform:`twindows") -or
        $versionText -notmatch [regex]::Escape("Architecture:`tamd64")) {
        throw 'Hysteria2 embedded version/commit/target metadata failed verification.'
    }
}
else {
    $stream = [IO.File]::OpenRead($executablePath)
    try {
        $header = [byte[]]::new(20)
        if ($stream.Read($header, 0, $header.Length) -ne $header.Length -or
            $header[0] -ne 0x7f -or $header[1] -ne 0x45 -or
            $header[2] -ne 0x4c -or $header[3] -ne 0x46 -or
            $header[4] -ne 2 -or $header[5] -ne 1 -or
            [BitConverter]::ToUInt16($header, 18) -ne $targetPin.ElfMachine) {
            throw "Hysteria2 executable is not the expected $Architecture ELF64 image."
        }
    }
    finally {
        $stream.Dispose()
    }
}

$manifest = [ordered]@{
    contract = $targetPin.Contract
    version = $version
    tag = $tag
    sourceRepository = 'https://github.com/apernet/hysteria.git'
    sourceCommit = $commit
    sourceTree = $tree
    sourceArchive = $sourceArchive
    sourceArchiveBytes = $sourceArchiveBytes
    sourceArchiveSha256 = $sourceArchiveSha256
    dependencyPatch = $securityPatch
    dependencyPatchBytes = $securityPatchBytes
    dependencyPatchSha256 = $securityPatchSha256
    dependencyCompressVersion = 'v1.18.7'
    goVersion = $goVersion
    goImage = $goImage
    goImageSha256 = $goImageSha256
    goOpenPgpLinked = $false
    buildFlags =
        'CGO_ENABLED=0 -mod=readonly -trimpath -buildvcs=false -ldflags=PINNED_METADATA_-s_-w_-buildid='
    signature = 'SOURCE_OVERLAY_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'
    platform = $Platform
    architecture = $Architecture
    executable = $targetPin.Executable
    executableBytes = $targetPin.Bytes
    executableSha256 = $targetPin.Sha256
    license = 'MIT'
    licenseFile = 'hysteria-license.md'
    licenseBytes = $licenseBytes
    licenseSha256 = $licenseSha256
    acceptance = 'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
}
foreach ($entry in $modulePins.GetEnumerator()) {
    $field = ($entry.Key -replace '[/.]', '_')
    $manifest["${field}UpstreamSha256"] = $entry.Value.UpstreamSha256
    $manifest["${field}ReviewedSha256"] = $entry.Value.ReviewedSha256
}
if ($Platform -eq 'windows') {
    $manifest.dependencyCryptoVersion = 'v0.56.0'
    $manifest.dependencyTextVersion = 'v0.41.0'
    $manifest.authenticode = 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD'
    $manifest.configTransport = 'LOCAL_SYSTEM_ONLY_NAMED_PIPE'
    $manifest.processContainment = 'JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE'
    $manifest.routingPolicy = 'UNDERLAY_BOUND_JOURNALED_IPHELPER_WFP'
}
else {
    $manifest.configTransport = 'SEALED_MEMFD_PROC_FD_3'
    $manifest.processContainment =
        'SYSTEMD_CONTROL_GROUP_PDEATHSIG_PROCESS_GROUP'
    $manifest.routingPolicy = 'MARKED_SOCKET_NETLINK_RESOLVED_NFTABLES'
}
[IO.File]::WriteAllText(
    $manifestPath,
    ($manifest | ConvertTo-Json -Depth 4) + "`n",
    [Text.UTF8Encoding]::new($false))

Write-Host "Verified Hysteria2 $version $Platform/$Architecture candidate:"
Write-Host "  executable=$executablePath"
Write-Host "  sha256=$($targetPin.Sha256)"
Write-Host '  dependency=github.com/klauspost/compress@v1.18.7'
if ($Platform -eq 'windows') {
    Write-Host '  dependency=golang.org/x/crypto@v0.56.0'
}
Write-Host '  goOpenPgpLinked=false'
Write-Host '  reproducible=true'
