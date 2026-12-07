[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $OutputDirectory,
    [switch] $KeepWorkDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$goImageSha256 = 'dd1390438221f8eeb6ac8d2c298a22a55a7212a09d2e66bee100f6103e036d62'
$goImage = "golang@sha256:$goImageSha256"
$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$sourceRoot = Join-Path $repositoryRoot 'transport/client-api-udp'
$containerDriver = Join-Path $PSScriptRoot 'build-client-api-udp-container.sh'
$sourceFiles = @(
    'contract.go', 'contract_test.go', 'go.mod', 'go.sum',
    'main.go', 'main_test.go', 'socket_other.go', 'socket_scope_test.go',
    'socket_windows.go', 'socket_windows_test.go', 'transport.go', 'transport_test.go',
    'trust.go', 'trust_test.go'
)

function Assert-NoReparseAncestor {
    param([Parameter(Mandatory)] [string] $Path)
    $cursor = [IO.Path]::GetFullPath($Path)
    if ($cursor.StartsWith('\\') -or $cursor.StartsWith('//') -or
        $cursor -match '^[Ww]:' -or $cursor.Substring(2).Contains(':')) {
        throw 'UNC, W:, device and alternate-data-stream paths are not permitted.'
    }
    if ($cursor.Contains(',') -or $cursor.Contains("`r") -or $cursor.Contains("`n")) {
        throw 'Build paths must not contain Docker mount separators or line breaks.'
    }
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($null -ne $item) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'Reparse points are not permitted in build paths.'
            }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if ($parent -eq $cursor) { break }
        $cursor = $parent
    }
}

function Get-Sha256 {
    param([Parameter(Mandatory)] [string] $Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-Utf8File {
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Text)
    if (Test-Path -LiteralPath $Path) { throw 'Refusing to overwrite a generated build material.' }
    [IO.File]::WriteAllText($Path, $Text, [Text.UTF8Encoding]::new($false))
}

Assert-NoReparseAncestor $repositoryRoot
Assert-NoReparseAncestor $sourceRoot
Assert-NoReparseAncestor $containerDriver
$output = [IO.Path]::GetFullPath(
    $(if ([IO.Path]::IsPathRooted($OutputDirectory)) { $OutputDirectory }
      else { Join-Path $PWD $OutputDirectory }))
$output = $output.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
$allowedRoots = @((Join-Path $repositoryRoot 'out'), (Join-Path $repositoryRoot '.codex-tmp'))
$withinWorkspaceOutput = $false
foreach ($allowedRoot in $allowedRoots) {
    $prefix = [IO.Path]::GetFullPath($allowedRoot).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    if ($output.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { $withinWorkspaceOutput = $true }
}
if (-not $withinWorkspaceOutput) { throw 'Output must be a new child directory under this workspace out/ or .codex-tmp/.' }
Assert-NoReparseAncestor $output
if (Test-Path -LiteralPath $output) { throw 'Output directory already exists; refusing to overwrite it.' }

# Copy exactly these public source files, never a recursive repository snapshot.
$sourceManifest = @()
foreach ($relative in $sourceFiles) {
    $path = Join-Path $sourceRoot $relative
    Assert-NoReparseAncestor $path
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or $item.Length -gt 4MB) { throw 'Unexpected source file type or size.' }
    $sourceManifest += [ordered]@{ path = $relative; bytes = $item.Length; sha256 = Get-Sha256 $path }
}
$unexpectedGo = @(Get-ChildItem -LiteralPath $sourceRoot -File -Filter '*.go' |
    Where-Object { $_.Name -cnotin $sourceFiles })
if ($unexpectedGo.Count -ne 0) { throw 'The Go source allowlist is incomplete; review new source files before building.' }
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw 'Docker is required.' }

$parentDirectory = [IO.Path]::GetDirectoryName($output)
[IO.Directory]::CreateDirectory($parentDirectory) | Out-Null
Assert-NoReparseAncestor $parentDirectory
New-Item -ItemType Directory -Path $output -ErrorAction Stop | Out-Null
Assert-NoReparseAncestor $output
$materials = Join-Path $output 'materials'
$work = Join-Path $output '.build-work'
$snapshot = Join-Path $work 'source'
$driverDirectory = Join-Path $work 'driver'
$modules = Join-Path $work 'modules'
$prepareCache = Join-Path $work 'prepare-cache'
$prepareScratch = Join-Path $work 'prepare-scratch'
$firstBuild = Join-Path $work 'first'
$secondBuild = Join-Path $work 'second'
$firstCache = Join-Path $work 'cache-first'
$secondCache = Join-Path $work 'cache-second'
foreach ($directory in @($materials, $work, $snapshot, $driverDirectory, $modules,
        $prepareCache, $prepareScratch, $firstBuild, $secondBuild, $firstCache, $secondCache)) {
    New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null
}
foreach ($entry in $sourceManifest) {
    Copy-Item -LiteralPath (Join-Path $sourceRoot $entry.path) -Destination (Join-Path $snapshot $entry.path)
    if ((Get-Sha256 (Join-Path $snapshot $entry.path)) -cne $entry.sha256 -or
        (Get-Sha256 (Join-Path $sourceRoot $entry.path)) -cne $entry.sha256) {
        throw 'Source changed while taking the build snapshot; wait for source freeze.'
    }
}
Copy-Item -LiteralPath $containerDriver -Destination (Join-Path $driverDirectory 'build.sh')
Write-Utf8File (Join-Path $driverDirectory 'source-files.txt') (($sourceFiles -join "`n") + "`n")

$environmentArguments = @(
    '--env', 'CGO_ENABLED=0', '--env', 'GOOS=windows', '--env', 'GOARCH=amd64',
    '--env', 'GOAMD64=v1', '--env', 'GOTOOLCHAIN=local', '--env', 'GOMODCACHE=/modules',
    '--env', 'GOCACHE=/cache', '--env', 'GOPROXY=https://proxy.golang.org',
    '--env', 'GOSUMDB=sum.golang.org', '--env', 'GOWORK=off', '--env', 'GOPATH=/tmp/go'
)
$baseArguments = @('run', '--rm', '--platform=linux/amd64', '--read-only', '--cap-drop=ALL',
    '--security-opt=no-new-privileges', '--tmpfs', '/tmp:rw,nosuid,nodev,size=1073741824',
    '--mount', "type=bind,source=$snapshot,target=/source,readonly",
    '--mount', "type=bind,source=$driverDirectory,target=/driver,readonly")

$prepareArguments = $baseArguments + $environmentArguments + @(
    '--mount', "type=bind,source=$modules,target=/modules",
    '--mount', "type=bind,source=$prepareCache,target=/cache",
    '--mount', "type=bind,source=$materials,target=/materials",
    '--mount', "type=bind,source=$prepareScratch,target=/work",
    $goImage, 'sh', '/driver/build.sh', 'prepare')
Write-Host 'Preparing checksum-verified dependencies and source/license materials in the pinned Go container.'
& docker @prepareArguments
if ($LASTEXITCODE -ne 0) { throw 'Pinned helper dependency/material preparation failed; incomplete output preserved for diagnosis.' }

function Invoke-HelperBuild {
    param([Parameter(Mandatory)] [string] $ResultDirectory,
          [Parameter(Mandatory)] [string] $CacheDirectory)
    $arguments = $baseArguments + $environmentArguments + @('--network=none',
        '--mount', "type=bind,source=$modules,target=/modules,readonly",
        '--mount', "type=bind,source=$CacheDirectory,target=/cache",
        '--mount', "type=bind,source=$ResultDirectory,target=/result",
        $goImage, 'sh', '/driver/build.sh', 'build')
    & docker @arguments
    if ($LASTEXITCODE -ne 0) { throw 'Offline pinned helper build failed; incomplete output preserved for diagnosis.' }
}

# Two containers, two clean compiler caches; only checksum-verified dependency
# source is shared read-only. Neither build can access the network or live API.
Write-Host 'Building Windows AMD64 helper: first offline container, clean compiler cache.'
Invoke-HelperBuild $firstBuild $firstCache
Write-Host 'Building Windows AMD64 helper: second offline container, independent clean compiler cache.'
Invoke-HelperBuild $secondBuild $secondCache
$firstExecutable = Join-Path $firstBuild 'devour-client-api-udp.exe'
$secondExecutable = Join-Path $secondBuild 'devour-client-api-udp.exe'
$helperSha256 = Get-Sha256 $firstExecutable
if ($helperSha256 -cne (Get-Sha256 $secondExecutable)) { throw 'The two clean helper builds are not byte-for-byte identical.' }
$executable = Join-Path $output 'devour-client-api-udp.exe'
Copy-Item -LiteralPath $firstExecutable -Destination $executable
Copy-Item -LiteralPath (Join-Path $firstBuild 'go-build-info.txt') -Destination (Join-Path $materials 'go-build-info.txt')
Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $materials 'build-client-api-udp.ps1')
Copy-Item -LiteralPath $containerDriver -Destination (Join-Path $materials 'build-client-api-udp-container.sh')

$stream = [IO.File]::OpenRead($executable)
try {
    $header = [byte[]]::new(64)
    if ($stream.Read($header, 0, 64) -ne 64 -or $header[0] -ne 0x4d -or $header[1] -ne 0x5a) {
        throw 'Helper output is not a PE executable.'
    }
    $peOffset = [BitConverter]::ToUInt32($header, 60)
    if ($peOffset -gt $stream.Length - 6) { throw 'Helper PE header is invalid.' }
    $stream.Position = $peOffset
    $pe = [byte[]]::new(6)
    if ($stream.Read($pe, 0, 6) -ne 6 -or $pe[0] -ne 0x50 -or $pe[1] -ne 0x45 -or
        $pe[2] -ne 0 -or $pe[3] -ne 0 -or [BitConverter]::ToUInt16($pe, 4) -ne 0x8664) {
        throw 'Helper output is not Windows AMD64.'
    }
}
finally { $stream.Dispose() }

$materialFiles = @(Get-ChildItem -LiteralPath $materials -File -Recurse | Sort-Object FullName | ForEach-Object {
    [ordered]@{ path = $_.FullName.Substring($materials.Length + 1).Replace('\', '/');
        bytes = $_.Length; sha256 = Get-Sha256 $_.FullName }
})
$manifest = [ordered]@{
    schema = 1
    contract = 'DEVOUR_CLIENT_API_UDP_WINDOWS_AMD64_V1'
    helper = 'devour-client-api-udp.exe'
    helperBytes = (Get-Item -LiteralPath $executable).Length
    helperSha256 = $helperSha256
    platform = 'windows'; architecture = 'amd64'; goAmd64 = 'v1'; cgo = $false
    goVersion = 'go1.26.11'; goImage = $goImage; goImageSha256 = $goImageSha256
    buildFlags = '-mod=readonly -trimpath -buildvcs=false -ldflags=-s -w -buildid='
    sourceArchive = 'client-api-udp-source.tar.gz'
    sourceArchiveSha256 = Get-Sha256 (Join-Path $materials 'client-api-udp-source.tar.gz')
    sourceFiles = $sourceManifest
    materialFiles = $materialFiles
    reproducible = $true
    firstBuildSha256 = $helperSha256
    secondBuildSha256 = Get-Sha256 $secondExecutable
    independentCompilerCaches = $true
    buildNetwork = 'NONE_AFTER_CHECKSUM_VERIFIED_MODULE_DOWNLOAD'
    acceptance = 'REPRODUCIBLE_BUILD_ONLY_NOT_LIVE_API_ACCEPTANCE'
}
Write-Utf8File (Join-Path $materials 'build-manifest.json') (($manifest | ConvertTo-Json -Depth 8) + "`n")

if (-not $KeepWorkDirectory) {
    $expectedWork = [IO.Path]::GetFullPath((Join-Path $output '.build-work'))
    if ($work -cne $expectedWork -or -not $work.StartsWith($output + [IO.Path]::DirectorySeparatorChar,
            [StringComparison]::OrdinalIgnoreCase)) { throw 'Temporary cleanup target escaped the new output directory.' }
    Assert-NoReparseAncestor $work
    if (@(Get-ChildItem -LiteralPath $work -Recurse -Force | Where-Object {
        ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 }).Count -ne 0) {
        throw 'Temporary build tree contains a reparse point; preserving it instead of deleting.'
    }
    Remove-Item -LiteralPath $expectedWork -Recurse -Force
}
Write-Host "Verified Windows AMD64 Client API UDP helper: $executable"
Write-Host "sha256=$helperSha256"
Write-Host "materials=$materials"
Write-Host 'Two separate clean-cache offline builds are byte-identical. No live API acceptance was attempted.'
