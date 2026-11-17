[CmdletBinding()]
param(
    [ValidateSet('amd64', 'arm64')]
    [string]$Architecture = 'amd64',
    [string]$OutputDirectory = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$version = '3.0.20260805'
$tag = 'v3.0.20260805'
$commit = '08d68cdae27762c3e07f36bbb12d2bad32f81926'
$tree = '5e8fb58678fb72d3a7c3c3a6f4f99503dfb578bd'
$sourceArchive = 'amneziawg-go-v3.0.20260805.tar.gz'
$sourceBytes = 132163
$sourceSha256 = 'c3cff49b71955228017f0b939d8ec9aaa5a9b16ae95749a0f5f6b8cf27a19d47'
$goVersion = 'go1.25.13'
$goImage = 'golang@sha256:e401dae1bf814e29204a8cb7915682e1780951e609ca0dd8865ee1937f510c48'
$goImageSha256 = 'e401dae1bf814e29204a8cb7915682e1780951e609ca0dd8865ee1937f510c48'
$licenseBytes = 1084
$licenseSha256 = '9ec168d1f4af53f293be8bd2e882588f0e35af0334292d4ca4e5ede84408420e'
$goModBytes = 1266
$goModSha256 = '9fd0084da2acc4f96225daee85c0f866a0ec1079d5bdc4cf98c50e8a8fa0baf6'
$goSumBytes = 8690
$goSumSha256 = 'eab202288b6f879fe1f6b0d9da0c528cfb310d74a7a4d409c7268c2b26b98a0a'
$architecturePin = @{
    amd64 = @{
        ExecutableBytes = 5008152
        ExecutableSha256 = '5ef3d2f690c65c52e6717361cf3e5942238f477ac8901669a55259ccefd70080'
        ElfMachine = 62
    }
    arm64 = @{
        ExecutableBytes = 4749406
        ExecutableSha256 = '843f5b59990712607887eeaafe2238deb607d3f968a98913921109f8546b3eb8'
        ElfMachine = 183
    }
}[$Architecture]
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = "out/.codex-tmp/amneziawg-candidate/linux-$Architecture"
}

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
    $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
    if ($item.Length -ne $Bytes -or $actualHash -ne $Sha256) {
        throw "$Label does not match the pinned bytes/SHA-256"
    }
}

function Remove-TemporaryDirectory {
    param(
        [Parameter(Mandatory)] [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return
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
    throw "Unable to remove temporary AmneziaWG directory after bounded retries: $Path. $lastError"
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

$output = if ([System.IO.Path]::IsPathRooted($OutputDirectory)) {
    [System.IO.Path]::GetFullPath($OutputDirectory)
}
else {
    [System.IO.Path]::GetFullPath((Join-Path $PWD $OutputDirectory))
}
[System.IO.Directory]::CreateDirectory($output) | Out-Null
$archivePath = Join-Path $output $sourceArchive
$executablePath = Join-Path $output 'amneziawg-go'
$licensePath = Join-Path $output 'LICENSE'
$goModPath = Join-Path $output 'go.mod'
$goSumPath = Join-Path $output 'go.sum'
$manifestPath = Join-Path $output 'amneziawg-go.manifest.json'
$symbolAuditName = '.amneziawg-symbol-audit-' + [Guid]::NewGuid().ToString('N')
$symbolAuditPath = Join-Path $output $symbolAuditName
$staging = Join-Path $output ('.source-' + [Guid]::NewGuid().ToString('N'))
$cacheRoot = Join-Path $output `
    ('.amneziawg-build-cache-' + [Guid]::NewGuid().ToString('N'))

if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf)) {
    Invoke-WebRequest -UseBasicParsing `
        -Uri "https://github.com/amnezia-vpn/amneziawg-go/archive/refs/tags/$tag.tar.gz" `
        -OutFile $archivePath
}
Assert-ExactFile -Path $archivePath -Bytes $sourceBytes -Sha256 $sourceSha256 -Label 'AmneziaWG source archive'

[System.IO.Directory]::CreateDirectory($staging) | Out-Null
[System.IO.Directory]::CreateDirectory($cacheRoot) | Out-Null
try {
    & tar.exe -xzf $archivePath --strip-components=1 -C $staging
    if ($LASTEXITCODE -ne 0) {
        throw 'unable to extract the pinned AmneziaWG source archive'
    }
    Assert-ExactFile -Path (Join-Path $staging 'LICENSE') `
        -Bytes $licenseBytes -Sha256 $licenseSha256 `
        -Label 'Upstream AmneziaWG license'
    Assert-ExactFile -Path (Join-Path $staging 'go.mod') `
        -Bytes $goModBytes -Sha256 $goModSha256 `
        -Label 'Upstream AmneziaWG go.mod'
    Assert-ExactFile -Path (Join-Path $staging 'go.sum') `
        -Bytes $goSumBytes -Sha256 $goSumSha256 `
        -Label 'Upstream AmneziaWG go.sum'
    Copy-Item -LiteralPath (Join-Path $staging 'LICENSE') `
        -Destination $licensePath -Force
    Copy-Item -LiteralPath (Join-Path $staging 'go.mod') `
        -Destination $goModPath -Force
    Copy-Item -LiteralPath (Join-Path $staging 'go.sum') `
        -Destination $goSumPath -Force

    $commonDockerArguments = @(
        'run', '--rm',
        '--mount', "type=bind,source=$staging,target=/src,readonly",
        '--mount', "type=bind,source=$output,target=/out",
        '--mount', "type=bind,source=$cacheRoot,target=/cache",
        '--workdir', '/src',
        '--env', 'CGO_ENABLED=0',
        '--env', 'GOOS=linux',
        '--env', "GOARCH=$Architecture",
        '--env', 'GOTOOLCHAIN=local',
        '--env', 'GOMODCACHE=/cache/mod',
        '--env', 'GOCACHE=/cache/build',
        $goImage,
        'go', 'build', '-mod=readonly', '-trimpath', '-buildvcs=false'
    )
    $auditArguments = $commonDockerArguments + @(
        '-gcflags=all=-l=4', '-ldflags=-buildid=',
        '-o', "/out/$symbolAuditName", '.')
    Invoke-DockerBuildWithRetry -Arguments $auditArguments `
        -FailureMessage 'pinned Docker/Go AmneziaWG symbol-audit build failed'
    $nmArguments = @(
        'run', '--rm',
        '--mount', "type=bind,source=$output,target=/out,readonly",
        $goImage,
        'go', 'tool', 'nm', "/out/$symbolAuditName")
    $openPgpSymbols = @(
        & docker @nmArguments 2>&1 |
            Select-String -SimpleMatch 'golang.org/x/crypto/openpgp')
    if ($LASTEXITCODE -ne 0) {
        throw 'pinned Docker/Go AmneziaWG symbol audit failed'
    }
    $goOpenPgpLinked = $openPgpSymbols.Count -ne 0
    if ($goOpenPgpLinked) {
        throw 'AmneziaWG links golang.org/x/crypto/openpgp; refusing candidate'
    }

    if (-not (Test-Path -LiteralPath $executablePath -PathType Leaf)) {
        $releaseArguments = $commonDockerArguments + @(
            '-ldflags=-buildid=', '-o', '/out/amneziawg-go', '.')
        Invoke-DockerBuildWithRetry -Arguments $releaseArguments `
            -FailureMessage 'pinned Docker/Go AmneziaWG build failed'
    }
}
finally {
    if (Test-Path -LiteralPath $symbolAuditPath -PathType Leaf) {
        Remove-Item -LiteralPath $symbolAuditPath -Force
    }
    foreach ($temporaryDirectory in @($staging, $cacheRoot)) {
        Remove-TemporaryDirectory -Path $temporaryDirectory
    }
}

Assert-ExactFile -Path $executablePath -Bytes $architecturePin.ExecutableBytes -Sha256 $architecturePin.ExecutableSha256 -Label 'AmneziaWG Linux executable'
Assert-ExactFile -Path $licensePath -Bytes $licenseBytes -Sha256 $licenseSha256 -Label 'AmneziaWG license'
Assert-ExactFile -Path $goModPath -Bytes $goModBytes -Sha256 $goModSha256 -Label 'AmneziaWG go.mod'
Assert-ExactFile -Path $goSumPath -Bytes $goSumBytes -Sha256 $goSumSha256 -Label 'AmneziaWG go.sum'

$stream = [System.IO.File]::OpenRead($executablePath)
try {
    $header = [byte[]]::new(20)
    if ($stream.Read($header, 0, $header.Length) -ne $header.Length -or
        $header[0] -ne 0x7f -or $header[1] -ne 0x45 -or
        $header[2] -ne 0x4c -or $header[3] -ne 0x46 -or
        $header[4] -ne 2 -or $header[5] -ne 1) {
        throw 'AmneziaWG candidate is not a little-endian ELF64 executable'
    }
    if ([BitConverter]::ToUInt16($header, 18) -ne $architecturePin.ElfMachine) {
        throw "AmneziaWG ELF machine does not match $Architecture"
    }
}
finally {
    $stream.Dispose()
}

$manifest = [ordered]@{
    contract = 'RAWGL001'
    version = $version
    tag = $tag
    sourceRepository = 'https://github.com/amnezia-vpn/amneziawg-go.git'
    sourceCommit = $commit
    sourceTree = $tree
    sourceArchive = $sourceArchive
    sourceArchiveBytes = $sourceBytes
    sourceArchiveSha256 = $sourceSha256
    goVersion = $goVersion
    goImage = $goImage
    goImageSha256 = $goImageSha256
    goOpenPgpLinked = $false
    buildFlags = 'CGO_ENABLED=0 GOOS=linux -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid='
    platform = 'linux'
    architecture = $Architecture
    executable = 'amneziawg-go'
    executableBytes = $architecturePin.ExecutableBytes
    executableSha256 = $architecturePin.ExecutableSha256
    signature = 'SOURCE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'
    license = 'MIT'
    licenseFile = 'LICENSE'
    licenseBytes = $licenseBytes
    licenseSha256 = $licenseSha256
    goMod = 'go.mod'
    goModBytes = $goModBytes
    goModSha256 = $goModSha256
    goSum = 'go.sum'
    goSumBytes = $goSumBytes
    goSumSha256 = $goSumSha256
    configTransport = 'ROOT_OWNED_UNIX_UAPI_NO_SHELL'
    processContainment = 'SYSTEMD_CONTROL_GROUP_PDEATHSIG_PROCESS_GROUP'
    routingPolicy = 'MARKED_SOCKET_NETLINK_RESOLVED_NFTABLES'
    acceptance = 'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
}
[System.IO.File]::WriteAllText(
    $manifestPath,
    ($manifest | ConvertTo-Json -Depth 4) + "`n",
    [System.Text.UTF8Encoding]::new($false))

Write-Output "AmneziaWG Linux engine bundle: $output"
Write-Output "SHA256: $($architecturePin.ExecutableSha256)"
Write-Output 'Acceptance: ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
