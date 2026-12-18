[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $OutputDirectory,

    [string] $RepositoryRoot,

    [string] $GoArchive,

    # A dependency-only source stage prepared under this workspace's out directory.
    [string] $PreparedSourceRoot,

    [switch] $RefreshVendor,

    [switch] $KeepWorkDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$goVersion = 'go1.26.12'
$goArchiveName = "$goVersion.windows-amd64.zip"
$goArchiveBytes = 75203661
$goArchiveSha256 = '9c7ccefaccc9865cc5493fb02f6eddc053d45acbc6e86f30ab6c400613d7fcf4'
$goExecutableSha256 = 'a8fad7a4f4d426b19d6b2e6def4f2b244f1829aabfc68c80ea315e59f6210665'
$sourceDateEpoch = '1786233600'
$repositoryRoot = if ($RepositoryRoot) {
    [IO.Path]::GetFullPath($RepositoryRoot)
} else {
    [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
}
$sourceRoot = if ($PreparedSourceRoot) {
    $prepared = [IO.Path]::GetFullPath($PreparedSourceRoot)
    $stageParent = (Join-Path $repositoryRoot 'out').TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    if ($RefreshVendor -or -not $prepared.StartsWith($stageParent, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'A prepared source must be under workspace out/ and use its existing offline vendor tree.'
    }
    $prepared
} else {
    Join-Path $repositoryRoot 'transport\client-api-udp'
}
$vendorRoot = Join-Path $sourceRoot 'vendor'
$diagTempRoot = Join-Path $repositoryRoot 'out\diag\tmp'
if (-not $GoArchive) {
    $GoArchive = Join-Path (Join-Path $repositoryRoot 'out\toolchains') $goArchiveName
}

function Assert-NoReparseAncestor {
    param([Parameter(Mandatory = $true)] [string] $Path)
    $cursor = [IO.Path]::GetFullPath($Path)
    if ($cursor.StartsWith('\\') -or $cursor.StartsWith('//') -or
        $cursor -match '^[Ww]:' -or $cursor.Substring(2).Contains(':')) {
        throw 'UNC, W:, device and alternate-data-stream paths are not permitted.'
    }
    if ($cursor.Contains("`r") -or $cursor.Contains("`n")) {
        throw 'Build paths must not contain line breaks.'
    }
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($null -ne $item -and
            (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw "Reparse points are not permitted in build paths: $cursor"
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if ($parent -eq $cursor) { break }
        $cursor = $parent
    }
}

function Assert-DirectoryTreeHasNoReparsePoint {
    param([Parameter(Mandatory = $true)] [string] $Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $reparse = @(Get-ChildItem -LiteralPath $Path -Recurse -Force |
        Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 } |
        Select-Object -First 1)
    if ($reparse.Count -ne 0) {
        throw "Reparse point refused under $Path"
    }
}

function Get-Sha256Hex {
    param([Parameter(Mandatory = $true)] [string] $Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-Utf8File {
    param(
        [Parameter(Mandatory = $true)] [string] $Path,
        [Parameter(Mandatory = $true)] [string] $Text
    )
    [IO.File]::WriteAllText($Path, $Text, [Text.UTF8Encoding]::new($false))
}

function Get-RelativePathPortable {
    param(
        [Parameter(Mandatory = $true)] [string] $Root,
        [Parameter(Mandatory = $true)] [string] $Path
    )
    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    $pathFull = [IO.Path]::GetFullPath($Path)
    if (-not $pathFull.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Path escaped root: $Path"
    }
    return $pathFull.Substring($rootFull.Length).Replace('\', '/')
}

function Get-FileManifest {
    param(
        [Parameter(Mandatory = $true)] [string] $Root,
        [Parameter(Mandatory = $true)] [string[]] $RelativePaths
    )
    $entries = @()
    foreach ($relative in ($RelativePaths | Sort-Object)) {
        if ($relative.Contains('\')) {
            $normalized = $relative.Replace('\', '/')
        } else {
            $normalized = $relative
        }
        if ($normalized -match '(^|/)\.\.(/|$)' -or $normalized.Contains(':')) {
            throw "Unsafe source path: $relative"
        }
        $path = Join-Path $Root $normalized.Replace('/', [IO.Path]::DirectorySeparatorChar)
        Assert-NoReparseAncestor $path
        $item = Get-Item -LiteralPath $path -Force
        if ($item.PSIsContainer -or $item.Length -gt 64MB) {
            throw "Unexpected source file type or size: $normalized"
        }
        $entries += [ordered]@{
            path = $normalized
            bytes = $item.Length
            sha256 = Get-Sha256Hex $path
        }
    }
    return , $entries
}

function Get-TreeDigest {
    param([Parameter(Mandatory = $true)] [string] $Root)
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
        throw "Missing tree root: $Root"
    }
    Assert-DirectoryTreeHasNoReparsePoint $Root
    $files = @(Get-ChildItem -LiteralPath $Root -File -Recurse -Force |
        Sort-Object @{ Expression = { Get-RelativePathPortable -Root $Root -Path $_.FullName } })
    $builder = [Text.StringBuilder]::new()
    $manifest = @()
    foreach ($file in $files) {
        $relative = Get-RelativePathPortable -Root $Root -Path $file.FullName
        if ($relative -notmatch '^[\x20-\x7e]+$') {
            throw "Non-printable ASCII path refused: $relative"
        }
        $sha = Get-Sha256Hex $file.FullName
        [void]$builder.Append($relative).Append("`t").Append($file.Length).Append("`t").Append($sha).Append("`n")
        $manifest += [ordered]@{ path = $relative; bytes = $file.Length; sha256 = $sha }
    }
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($builder.ToString())
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha256.ComputeHash($bytes)
    }
    finally {
        $sha256.Dispose()
    }
    return [ordered]@{
        files = $files.Count
        digest = ([BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant())
        manifest = $manifest
    }
}

function Invoke-NativeProcess {
    param(
        [Parameter(Mandatory = $true)] [string] $FilePath,
        [Parameter(Mandatory = $true)] [string[]] $Arguments,
        [Parameter(Mandatory = $true)] [Collections.IDictionary] $Environment,
        [Parameter(Mandatory = $true)] [string] $WorkingDirectory,
        [Parameter(Mandatory = $true)] [string] $FailureMessage
    )
    $saved = @{}
    foreach ($name in $Environment.Keys) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }
    $savedPreference = $ErrorActionPreference
    Push-Location -LiteralPath $WorkingDirectory
    try {
        foreach ($entry in $Environment.GetEnumerator()) {
            [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
        }
        $ErrorActionPreference = 'Continue'
        $output = @(& $FilePath @Arguments 2>&1 | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $savedPreference
        foreach ($entry in $saved.GetEnumerator()) {
            [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
        }
        Pop-Location
    }
    if ($exitCode -ne 0) {
        throw "$FailureMessage (exit $exitCode): $($output -join [Environment]::NewLine)"
    }
    return , $output
}

function New-GoEnvironment {
    param(
        [Parameter(Mandatory = $true)] [string] $WorkRoot,
        [Parameter(Mandatory = $true)] [string] $CacheName,
        [Parameter(Mandatory = $true)] [bool] $AllowNetwork
    )
    $windowsRoot = [Environment]::GetFolderPath('Windows')
    $tempRoot = Join-Path $diagTempRoot ('client-api-udp-' + [Guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($tempRoot) | Out-Null
    $goTemp = Join-Path $tempRoot 'gotmp'
    [IO.Directory]::CreateDirectory($goTemp) | Out-Null
    $environment = [ordered]@{
        GOROOT = $goRootPath
        GOROOT_FINAL = $null
        GOPATH = Join-Path $WorkRoot 'gopath'
        GOMODCACHE = Join-Path $WorkRoot 'gomodcache'
        GOCACHE = Join-Path $WorkRoot $CacheName
        GOCACHEPROG = $null
        GOTMPDIR = $goTemp
        GOENV = 'off'
        TEST_TELEMETRY_DIR = $goTelemetryDirectory
        GOTELEMETRY = 'off'
        GO_TELEMETRY_CHILD = $null
        GO_TELEMETRY_CHILD_UPLOAD = $null
        GOFLAGS = '-p=2'
        GOMAXPROCS = '2'
        GO111MODULE = 'on'
        GOTOOLCHAIN = 'local'
        GOPROXY = $(if ($AllowNetwork) { 'https://proxy.golang.org' } else { 'off' })
        GOSUMDB = $(if ($AllowNetwork) { 'sum.golang.org' } else { 'off' })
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
        CGO_ENABLED = '0'
        SOURCE_DATE_EPOCH = $sourceDateEpoch
        TEMP = $diagTempRoot
        TMP = $diagTempRoot
        TMPDIR = $diagTempRoot
        USERPROFILE = Join-Path $WorkRoot 'userprofile'
        PATH = (Join-Path $goRootPath 'bin') + ';' + (Join-Path $windowsRoot 'System32') + ';' + $windowsRoot
        PATHEXT = '.EXE;.BAT;.CMD'
    }
    [IO.Directory]::CreateDirectory($environment.USERPROFILE) | Out-Null
    return $environment
}

function New-SourceArchive {
    param(
        [Parameter(Mandatory = $true)] [string] $SourceRootPath,
        [Parameter(Mandatory = $true)] [string[]] $RelativePaths,
        [Parameter(Mandatory = $true)] [string] $Destination,
        [Parameter(Mandatory = $true)] [string] $WorkRoot
    )
    $listPath = Join-Path $WorkRoot 'client-api-udp-source-files.txt'
    $tarPath = Join-Path $WorkRoot 'client-api-udp-source.tar'
    Write-Utf8File $listPath ((($RelativePaths | Sort-Object | ForEach-Object { $_.Replace('\', '/') }) -join "`n") + "`n")
    $tarArgs = @(
        '--force-local',
        '--sort=name',
        '--format=ustar',
        "--mtime=@$sourceDateEpoch",
        '--owner=0',
        '--group=0',
        '--numeric-owner',
        '--mode=u=rw,go=r',
        '-cf',
        $tarPath,
        '-T',
        $listPath
    )
    $env = [ordered]@{
        TEMP = $diagTempRoot
        TMP = $diagTempRoot
        TMPDIR = $diagTempRoot
        SOURCE_DATE_EPOCH = $sourceDateEpoch
    }
    Invoke-NativeProcess -FilePath 'tar.exe' -Arguments $tarArgs -Environment $env `
        -WorkingDirectory $SourceRootPath -FailureMessage 'Source tar creation failed' | Out-Null
    $inputStream = [IO.File]::OpenRead($tarPath)
    try {
        $outputStream = [IO.File]::Create($Destination)
        try {
            $gzipStream = [IO.Compression.GZipStream]::new($outputStream, [IO.Compression.CompressionLevel]::Optimal)
            try {
                $inputStream.CopyTo($gzipStream)
            }
            finally {
                $gzipStream.Dispose()
            }
        }
        finally {
            $outputStream.Dispose()
        }
    }
    finally {
        $inputStream.Dispose()
    }
}

function Copy-LicenseFiles {
    param(
        [Parameter(Mandatory = $true)] [object[]] $Modules,
        [Parameter(Mandatory = $true)] [string] $Materials
    )
    $licenseRoot = Join-Path $Materials 'licenses'
    [IO.Directory]::CreateDirectory((Join-Path $licenseRoot 'go')) | Out-Null
    Copy-Item -LiteralPath (Join-Path $goRootPath 'LICENSE') -Destination (Join-Path $licenseRoot 'go\LICENSE')
    $patents = Join-Path $goRootPath 'PATENTS'
    if (Test-Path -LiteralPath $patents) {
        Copy-Item -LiteralPath $patents -Destination (Join-Path $licenseRoot 'go\PATENTS')
    }
    $noticeLines = @(
        'Devour Client API UDP helper - third-party notices',
        'These are the license/notice texts distributed with the exact linked dependency modules.',
        'The source snapshot, vendor manifest, go.mod and go.sum identify the reviewed first-party source and dependency pins.',
        '',
        "Go $goVersion standard library and runtime: licenses/go/LICENSE"
    )
    foreach ($module in $Modules) {
        if ($module.Path -eq 'devour/client-api-udp') { continue }
        if (-not $module.Version -or -not $module.Dir) {
            throw "Dependency metadata is incomplete for $($module.Path)."
        }
        $label = (($module.Path + '@' + $module.Version) -replace '[\\/:*!?<>|"]', '_')
        $destination = Join-Path $licenseRoot $label
        [IO.Directory]::CreateDirectory($destination) | Out-Null
        $licenseFiles = @(Get-ChildItem -LiteralPath $module.Dir -File -Recurse -Force |
            Where-Object { $_.Name -match '^(LICENSE|COPYING|NOTICE|PATENTS)' } |
            Sort-Object FullName)
        if ($licenseFiles.Count -eq 0) {
            throw "A linked dependency has no collected license text: $($module.Path) $($module.Version)"
        }
        $noticeLines += ''
        $noticeLines += "$($module.Path) $($module.Version)"
        foreach ($license in $licenseFiles) {
            $relative = Get-RelativePathPortable -Root $module.Dir -Path $license.FullName
            $target = Join-Path $destination $relative.Replace('/', [IO.Path]::DirectorySeparatorChar)
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
            Copy-Item -LiteralPath $license.FullName -Destination $target
            $noticeLines += "  licenses/$label/$relative"
        }
    }
    Write-Utf8File (Join-Path $Materials 'THIRD_PARTY_NOTICES.txt') (($noticeLines -join "`n") + "`n")
}

function Read-LinkedModules {
    param(
        [Parameter(Mandatory = $true)] [Collections.IDictionary] $Environment,
        [Parameter(Mandatory = $true)] [string] $WorkRoot
    )
    $lines = Invoke-NativeProcess -FilePath $goExecutable `
        -Arguments @('list', '-deps', '-mod=vendor', '-f', '{{if .Module}}{{.Module.Path}}|{{.Module.Version}}|{{.Module.Dir}}{{end}}', '.') `
        -Environment $Environment -WorkingDirectory $sourceRoot `
        -FailureMessage 'Linked module listing failed'
    $records = @{}
    foreach ($line in $lines) {
        if (-not $line) { continue }
        $parts = $line -split '\|', 3
        if ($parts.Count -ne 3) { throw "Unexpected module record: $line" }
        $moduleDirectory = $parts[2]
        if (-not $moduleDirectory -and $parts[1]) {
            $moduleDirectory = Join-Path $vendorRoot $parts[0].Replace('/', [IO.Path]::DirectorySeparatorChar)
        }
        $records[$parts[0]] = [ordered]@{ Path = $parts[0]; Version = $parts[1]; Dir = $moduleDirectory }
    }
    if ($records.Count -eq 0) { throw 'Linked module metadata is empty.' }
    $modules = @($records.Values | Sort-Object Path)
    $moduleMaterials = @($modules | ForEach-Object {
            [ordered]@{
                path = $_.Path
                version = $_.Version
                main = ($_.Path -eq 'devour/client-api-udp')
            }
        })
    Write-Utf8File (Join-Path $WorkRoot 'go-modules.json') (($moduleMaterials | ConvertTo-Json -Depth 4) + "`n")
    return , $modules
}

Assert-NoReparseAncestor $repositoryRoot
Assert-NoReparseAncestor $sourceRoot
[IO.Directory]::CreateDirectory($diagTempRoot) | Out-Null
Assert-NoReparseAncestor $diagTempRoot

$output = [IO.Path]::GetFullPath(
    $(if ([IO.Path]::IsPathRooted($OutputDirectory)) { $OutputDirectory }
      else { Join-Path $PWD $OutputDirectory }))
$output = $output.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
$allowedRoot = [IO.Path]::GetFullPath((Join-Path $repositoryRoot 'out')).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
if (-not ($output + [IO.Path]::DirectorySeparatorChar).StartsWith($allowedRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Output must be a new child directory under this workspace out/.'
}
Assert-NoReparseAncestor ([IO.Path]::GetDirectoryName($output))
if (Test-Path -LiteralPath $output) {
    throw 'Output directory already exists; refusing to overwrite it.'
}
[IO.Directory]::CreateDirectory($output) | Out-Null
Assert-NoReparseAncestor $output

$materials = Join-Path $output 'materials'
$work = Join-Path $output '.build-work'
$toolchainRoot = Join-Path $work 'toolchain'
$firstBuild = Join-Path $work 'build-a'
$secondBuild = Join-Path $work 'build-b'
foreach ($directory in @($materials, $work, $toolchainRoot, $firstBuild, $secondBuild)) {
    [IO.Directory]::CreateDirectory($directory) | Out-Null
}

if ([IO.Path]::GetFileName($GoArchive) -cne $goArchiveName) {
    throw "Go toolchain must be the pinned $goArchiveName archive: $GoArchive"
}
$goArchiveItem = Get-Item -LiteralPath $GoArchive
if ($goArchiveItem.Length -ne $goArchiveBytes -or (Get-Sha256Hex $GoArchive) -cne $goArchiveSha256) {
    throw 'Pinned Go archive digest mismatch.'
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($GoArchive)
try {
    foreach ($entry in $zip.Entries) {
        $name = $entry.FullName.Replace('\', '/')
        if (-not $name.StartsWith('go/') -or $name -match '(^|/)\.\.(/|$)' -or $name.Contains(':')) {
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
    $zip.Dispose()
}
$goRootPath = Join-Path $toolchainRoot 'go'
$goExecutable = Join-Path $goRootPath 'bin\go.exe'
if ((Get-Sha256Hex $goExecutable) -cne $goExecutableSha256) {
    throw 'Pinned Go executable digest mismatch.'
}
$goTelemetryDirectory = Join-Path $toolchainRoot 'telemetry'
[IO.Directory]::CreateDirectory($goTelemetryDirectory) | Out-Null
Write-Utf8File (Join-Path $goTelemetryDirectory 'mode') 'off'

$baseEnvironment = New-GoEnvironment -WorkRoot $work -CacheName 'gocache-version' -AllowNetwork:$false
$version = Invoke-NativeProcess -FilePath $goExecutable -Arguments @('version') `
    -Environment $baseEnvironment -WorkingDirectory $repositoryRoot `
    -FailureMessage 'Pinned Go toolchain is unusable'
if (($version -join "`n") -cne "go version $goVersion windows/amd64") {
    throw "Unexpected Go toolchain: $($version -join ' ')"
}

if ($RefreshVendor) {
    Write-Host 'Refreshing Client API UDP vendor/ with the one approved module download.'
    $vendorEnvironment = New-GoEnvironment -WorkRoot $work -CacheName 'gocache-vendor' -AllowNetwork:$true
    if (Test-Path -LiteralPath $vendorRoot) {
        $expectedVendor = [IO.Path]::GetFullPath($vendorRoot)
        if (-not $expectedVendor.StartsWith([IO.Path]::GetFullPath($sourceRoot), [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Vendor cleanup target escaped the source root.'
        }
        Assert-DirectoryTreeHasNoReparsePoint $vendorRoot
        Remove-Item -LiteralPath $vendorRoot -Recurse -Force
    }
    Invoke-NativeProcess -FilePath $goExecutable -Arguments @('mod', 'vendor') `
        -Environment $vendorEnvironment -WorkingDirectory $sourceRoot `
        -FailureMessage 'go mod vendor failed' | Out-Null
}

if (-not (Test-Path -LiteralPath (Join-Path $vendorRoot 'modules.txt') -PathType Leaf)) {
    throw 'transport/client-api-udp/vendor/modules.txt is missing; run once with -RefreshVendor before offline builds.'
}
Assert-DirectoryTreeHasNoReparsePoint $vendorRoot

$firstPartyFiles = @(
    Get-ChildItem -LiteralPath $sourceRoot -File -Force |
    Where-Object { $_.Name -eq 'go.mod' -or $_.Name -eq 'go.sum' -or $_.Name -eq 'README.md' -or $_.Extension -eq '.go' } |
    ForEach-Object { Get-RelativePathPortable -Root $sourceRoot -Path $_.FullName } |
    Sort-Object
)
$sourceManifest = Get-FileManifest -Root $sourceRoot -RelativePaths $firstPartyFiles
$vendorTree = Get-TreeDigest -Root $vendorRoot
$offlineEnvironment = New-GoEnvironment -WorkRoot $work -CacheName 'gocache-metadata' -AllowNetwork:$false
$linkedModules = Read-LinkedModules -Environment $offlineEnvironment -WorkRoot $materials
Copy-Item -LiteralPath (Join-Path $sourceRoot 'go.mod') -Destination (Join-Path $materials 'go.mod')
Copy-Item -LiteralPath (Join-Path $sourceRoot 'go.sum') -Destination (Join-Path $materials 'go.sum')
Copy-Item -LiteralPath (Join-Path $materials 'go-modules.json') -Destination (Join-Path $materials 'linked-go-modules.json')
Copy-LicenseFiles -Modules $linkedModules -Materials $materials
$sourceArchiveFiles = @($firstPartyFiles + @($vendorTree.manifest | ForEach-Object { 'vendor/' + $_.path }))
New-SourceArchive -SourceRootPath $sourceRoot -RelativePaths $sourceArchiveFiles `
    -Destination (Join-Path $materials 'client-api-udp-source.tar.gz') -WorkRoot $work

function Invoke-HelperBuild {
    param(
        [Parameter(Mandatory = $true)] [string] $ResultDirectory,
        [Parameter(Mandatory = $true)] [string] $CacheName
    )
    $environment = New-GoEnvironment -WorkRoot $work -CacheName $CacheName -AllowNetwork:$false
    $artifact = Join-Path $ResultDirectory 'devour-client-api-udp.exe'
    Invoke-NativeProcess -FilePath $goExecutable `
        -Arguments @('build', '-mod=vendor', '-trimpath', '-buildvcs=false',
            '-ldflags=-s -w -buildid=', '-o', $artifact, '.') `
        -Environment $environment -WorkingDirectory $sourceRoot `
        -FailureMessage 'Offline pinned helper build failed' | Out-Null
    $buildInfo = Invoke-NativeProcess -FilePath $goExecutable -Arguments @('version', '-m', $artifact) `
        -Environment $environment -WorkingDirectory $sourceRoot `
        -FailureMessage 'go version -m failed'
    if ($buildInfo.Count -eq 0 -or $buildInfo[0] -cnotmatch (': ' + [regex]::Escape($goVersion) + '$')) {
        throw 'go version -m did not report the expected Go version.'
    }
    $buildInfo[0] = "devour-client-api-udp.exe: $goVersion"
    Write-Utf8File (Join-Path $ResultDirectory 'go-build-info.txt') (($buildInfo -join "`n") + "`n")
    return [ordered]@{
        path = $artifact
        bytes = (Get-Item -LiteralPath $artifact).Length
        sha256 = Get-Sha256Hex $artifact
    }
}

Write-Host 'Building Windows AMD64 helper: first clean-cache offline build.'
$firstResult = Invoke-HelperBuild -ResultDirectory $firstBuild -CacheName 'gocache-build-a'
Write-Host 'Building Windows AMD64 helper: second clean-cache offline build.'
$secondResult = Invoke-HelperBuild -ResultDirectory $secondBuild -CacheName 'gocache-build-b'
if ($firstResult.bytes -ne $secondResult.bytes -or $firstResult.sha256 -cne $secondResult.sha256) {
    throw "The two clean helper builds are not byte-for-byte identical: $($firstResult.bytes)/$($firstResult.sha256) != $($secondResult.bytes)/$($secondResult.sha256)"
}

$postSourceManifest = Get-FileManifest -Root $sourceRoot -RelativePaths $firstPartyFiles
$postVendorTree = Get-TreeDigest -Root $vendorRoot
if (($postSourceManifest | ConvertTo-Json -Depth 8 -Compress) -cne
    ($sourceManifest | ConvertTo-Json -Depth 8 -Compress)) {
    throw 'Client API UDP source changed during the helper build; rerun after source settles.'
}
if ($postVendorTree.files -ne $vendorTree.files -or $postVendorTree.digest -cne $vendorTree.digest) {
    throw 'Client API UDP vendor tree changed during the helper build; rerun after source settles.'
}

$executable = Join-Path $output 'devour-client-api-udp.exe'
Copy-Item -LiteralPath $firstResult.path -Destination $executable
Copy-Item -LiteralPath (Join-Path $firstBuild 'go-build-info.txt') -Destination (Join-Path $materials 'go-build-info.txt')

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
finally {
    $stream.Dispose()
}

$versionText = Get-Content -LiteralPath (Join-Path $materials 'go-build-info.txt') -Raw
if ($versionText -cnotmatch ('(?m)^[^\r\n]*: ' + [regex]::Escape($goVersion) + '\r?$')) {
    throw "Helper was not built by $goVersion."
}
foreach ($required in @(
        "build`t-buildmode=exe",
        "build`t-trimpath=true",
        "build`tCGO_ENABLED=0",
        "build`tGOARCH=amd64",
        "build`tGOOS=windows",
        "build`tGOAMD64=v1")) {
    if ($versionText -cnotmatch ('(?m)^\s*' + [regex]::Escape($required) + '\r?$')) {
        throw "Helper build metadata lacks $required."
    }
}
foreach ($module in $linkedModules) {
    if ($module.Path -eq 'devour/client-api-udp') { continue }
    $pattern = '(?m)^\s*dep\s+' + [regex]::Escape($module.Path) + '\s+' +
        [regex]::Escape($module.Version) + '(\s|$)'
    if ($versionText -cnotmatch $pattern) {
        throw "Helper build metadata lacks dependency $($module.Path) $($module.Version)."
    }
}

$materialFiles = @(Get-ChildItem -LiteralPath $materials -File -Recurse | Sort-Object FullName | ForEach-Object {
        [ordered]@{
            path = (Get-RelativePathPortable -Root $materials -Path $_.FullName)
            bytes = $_.Length
            sha256 = Get-Sha256Hex $_.FullName
        }
    })
$manifest = [ordered]@{
    schema = 2
    contract = 'DEVOUR_CLIENT_API_UDP_WINDOWS_AMD64_V2_NATIVE_VENDOR'
    helper = 'devour-client-api-udp.exe'
    helperBytes = (Get-Item -LiteralPath $executable).Length
    helperSha256 = $firstResult.sha256
    platform = 'windows'
    architecture = 'amd64'
    goAmd64 = 'v1'
    cgo = $false
    goVersion = $goVersion
    goArchive = $goArchiveName
    goArchiveBytes = $goArchiveBytes
    goArchiveSha256 = $goArchiveSha256
    goExecutableSha256 = $goExecutableSha256
    buildFlags = 'CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off -mod=vendor -trimpath -buildvcs=false -ldflags=-s_-w_-buildid='
    sourceDateEpoch = [int64]$sourceDateEpoch
    sourceArchive = 'client-api-udp-source.tar.gz'
    sourceArchiveSha256 = Get-Sha256Hex (Join-Path $materials 'client-api-udp-source.tar.gz')
    sourceFiles = $sourceManifest
    vendorTreeFiles = $vendorTree.files
    vendorTreeDigest = $vendorTree.digest
    linkedModules = @($linkedModules | ForEach-Object { [ordered]@{ path = $_.Path; version = $_.Version } })
    materialFiles = $materialFiles
    reproducible = $true
    firstBuildSha256 = $firstResult.sha256
    secondBuildSha256 = $secondResult.sha256
    independentCompilerCaches = $true
    buildNetwork = $(if ($RefreshVendor) { 'ONE_APPROVED_VENDOR_REFRESH_THEN_OFFLINE_BUILDS' } else { 'OFFLINE_VENDOR_ONLY' })
    acceptance = 'REPRODUCIBLE_BUILD_ONLY_NOT_LIVE_API_ACCEPTANCE'
}
Write-Utf8File (Join-Path $materials 'source-manifest.json') (($sourceManifest | ConvertTo-Json -Depth 8) + "`n")
Write-Utf8File (Join-Path $materials 'vendor-manifest.json') (($vendorTree | ConvertTo-Json -Depth 8) + "`n")
Write-Utf8File (Join-Path $materials 'build-manifest.json') (($manifest | ConvertTo-Json -Depth 10) + "`n")

if (-not $KeepWorkDirectory) {
    $expectedWork = [IO.Path]::GetFullPath((Join-Path $output '.build-work'))
    if ($work -cne $expectedWork -or -not $work.StartsWith($output + [IO.Path]::DirectorySeparatorChar,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Temporary cleanup target escaped the new output directory.'
    }
    Assert-DirectoryTreeHasNoReparsePoint $work
    Remove-Item -LiteralPath $expectedWork -Recurse -Force
}

Write-Host "Verified Windows AMD64 Client API UDP helper: $executable"
Write-Host "sha256=$($firstResult.sha256)"
Write-Host "materials=$materials"
Write-Host 'Two separate clean-cache offline builds are byte-identical. No live API acceptance was attempted.'
