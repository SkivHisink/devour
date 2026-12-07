param(
    [Parameter(Mandatory = $true)]
    [string]$SourceDirectory,

    [Parameter(Mandatory = $true)]
    [string]$GoRoot,

    [Parameter(Mandatory = $true)]
    [string]$LlvmMingwRoot,

    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,

    # Defaults to the exact upstream build dependency extracted by build.cmd.
    # The x64 DLL and its distribution license become part of the RAWG0002
    # runtime bundle because amneziawg-go loads wintun.dll dynamically.
    [string]$WintunRoot,

    [string]$ExpectedSourceCommit =
        '575626d8f8aa5b64114cf378a08e54bf852d909b',

    [string]$ExpectedSourceTree =
        '9e5013072c6b16267f465202e5bb6c4eb3f9b24c',

    [string]$ExpectedSha256 =
        '08988f0c393f00ceedeea847e8c0ffdc60a4fd403f478b71cee7319fc347d260',

    [string]$ExpectedWintunSha256 =
        'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce',

    [string]$ExpectedGoExecutableSha256 =
        '5abae0d3856b884d6db69855d3ec10d0016ea7b848e5945dfba735107db06103',

    [switch]$VerifyReproducible
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# RAWG0002 (module-mode build of an external checkout) is superseded and no
# Windows path calls this script any more.
throw 'Windows AmneziaWG is built offline as RAWG0007 (ABI V2). Prepare inputs with scripts/prepare-windows-engine-security-deps.py and run scripts/build-windows-engines-from-source.ps1 -Engine amneziawg.'

function Resolve-ExistingDirectory([string]$Path, [string]$Label) {
    $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $resolved.Path -PathType Container)) {
        throw "$Label is not a directory: $Path"
    }
    return $resolved.Path
}

function Assert-SafeOutputDirectory([string]$Path) {
    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrWhiteSpace($full) -or
        $full -eq $root -or
        $full.Length -lt ($root.Length + 8)) {
        throw "unsafe output directory: $full"
    }
    return $full
}

function Build-Tunnel(
    [string]$Source,
    [string]$Go,
    [string]$Llvm,
    [string]$Destination,
    [string]$ModFile,
    [bool]$StripSymbols
) {
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    $output = Join-Path $Destination 'tunnel.dll'
    $goExecutable = Join-Path $Go 'bin\go.exe'
    $compilerDirectory = Join-Path $Llvm 'bin'
    $taskGoPath = Join-Path $Destination '.gopath'

    $env:PATH = "$compilerDirectory;$($Go)\bin;$env:PATH"
    $env:PATHEXT = '.exe'
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:GOARM = '7'
    $env:GOPATH = $taskGoPath
    $env:GOROOT = $Go
    # x/crypto v0.56.0 requires Go 1.26. Do not silently download or select a
    # different compiler after verifying the pinned native toolchain below.
    $env:GOTOOLCHAIN = 'local'
    $env:CC = Join-Path $compilerDirectory 'x86_64-w64-mingw32-gcc.exe'
    $env:CGO_ENABLED = '1'
    $env:CGO_CFLAGS =
        '-O3 -Wall -Wno-unused-function -Wno-switch -std=gnu11 -DWINVER=0x0601'
    $env:CGO_LDFLAGS =
        '-Wl,--dynamicbase -Wl,--nxcompat -Wl,--export-all-symbols -Wl,--high-entropy-va'

    Push-Location $Source
    try {
        $ldFlags = if ($StripSymbols) {
            '-w -s -buildid='
        }
        else {
            '-buildid='
        }
        & $goExecutable build `
            -mod=readonly `
            "-modfile=$ModFile" `
            -buildmode c-shared `
            -buildvcs=false `
            "-ldflags=$ldFlags" `
            -trimpath `
            -o $output
        if ($LASTEXITCODE -ne 0) {
            throw "AmneziaWG Go build failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }
    return $output
}

$source = Resolve-ExistingDirectory $SourceDirectory 'source directory'
$go = Resolve-ExistingDirectory $GoRoot 'Go root'
$llvm = Resolve-ExistingDirectory $LlvmMingwRoot 'LLVM-MinGW root'
$outputRoot = Assert-SafeOutputDirectory $OutputDirectory
$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$dependencyOverlay = Join-Path $repositoryRoot `
    'packaging\amneziawg-windows-v3-security'
$dependencyGoMod = Join-Path $dependencyOverlay 'security.mod'
$dependencyGoSum = Join-Path $dependencyOverlay 'security.sum'
$dependencyPins = @{
    $dependencyGoMod = @{
        Bytes = 327
        Sha256 = 'd333001f2f6fce3fddcbcfe8f1fdd7746ff8da818bc848bbfc8ac2c806b53284'
    }
    $dependencyGoSum = @{
        Bytes = 1720
        Sha256 = '4058419c3f5c8a71eb7ffa796aaccf45f80f70feaf9998a67b7642560bb3abc9'
    }
}
foreach ($dependency in $dependencyPins.GetEnumerator()) {
    if (-not (Test-Path -LiteralPath $dependency.Key -PathType Leaf)) {
        throw "Reviewed AmneziaWG dependency overlay is missing: $($dependency.Key)"
    }
    $actualItem = Get-Item -LiteralPath $dependency.Key
    $actualHash = (Get-FileHash -LiteralPath $dependency.Key `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualItem.Length -ne $dependency.Value.Bytes -or
        $actualHash -ne $dependency.Value.Sha256) {
        throw "Reviewed AmneziaWG dependency overlay changed: $($dependency.Key)"
    }
}
if (-not $WintunRoot) {
    $WintunRoot = Join-Path $source '.deps\wintun'
}
$wintun = Resolve-ExistingDirectory $WintunRoot 'Wintun root'
$wintunLibrary = Join-Path $wintun 'bin\amd64\wintun.dll'
$wintunLicense = Join-Path $wintun 'LICENSE.txt'
foreach ($dependency in @($wintunLibrary, $wintunLicense)) {
    if (-not (Test-Path -LiteralPath $dependency -PathType Leaf)) {
        throw "Wintun bundle dependency is missing: $dependency"
    }
}
$actualWintunHash =
    (Get-FileHash -LiteralPath $wintunLibrary -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualWintunHash -ne $ExpectedWintunSha256.ToLowerInvariant()) {
    throw "Wintun x64 digest mismatch: $actualWintunHash"
}
$wintunSignature = Get-AuthenticodeSignature -LiteralPath $wintunLibrary
if ($wintunSignature.Status -ne 'Valid' -or
    $wintunSignature.SignerCertificate.Thumbprint -ne
        'DF98E075A012ED8C86FBCF14854B8F9555CB3D45') {
    throw 'Wintun x64 Authenticode identity is invalid or unexpected'
}

$goExecutable = Join-Path $go 'bin\go.exe'
$goVersion = & $goExecutable version
if ($LASTEXITCODE -ne 0 -or
    $goVersion -notmatch '^go version go1\.26\.6 windows/amd64$') {
    throw "unexpected Go toolchain: $goVersion"
}
$goExecutableSha256 = (Get-FileHash -LiteralPath $goExecutable `
    -Algorithm SHA256).Hash.ToLowerInvariant()
if ($goExecutableSha256 -ne $ExpectedGoExecutableSha256.ToLowerInvariant()) {
    throw "Go executable digest mismatch: $goExecutableSha256"
}

if (Test-Path -LiteralPath (Join-Path $source '.git')) {
    $actualCommit = (& git -C $source rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $actualCommit -ne $ExpectedSourceCommit) {
        throw "AmneziaWG source revision mismatch: $actualCommit"
    }
    $trackedChanges = & git -C $source status --porcelain --untracked-files=no
    if ($LASTEXITCODE -ne 0 -or $trackedChanges) {
        throw 'AmneziaWG tracked source files are modified'
    }
    $actualTree = (& git -C $source rev-parse 'HEAD^{tree}').Trim()
    if ($LASTEXITCODE -ne 0 -or $actualTree -ne $ExpectedSourceTree) {
        throw "AmneziaWG source tree mismatch: $actualTree"
    }
}

$firstDirectory = Join-Path $outputRoot 'x64'
$first = Build-Tunnel $source $go $llvm $firstDirectory `
    $dependencyGoMod $true
$firstHash = (Get-FileHash -LiteralPath $first -Algorithm SHA256).Hash.ToLowerInvariant()
if ($firstHash -ne $ExpectedSha256.ToLowerInvariant()) {
    throw "AmneziaWG tunnel digest mismatch: $firstHash"
}

if ($VerifyReproducible) {
    $secondDirectory = Join-Path $outputRoot 'x64-rebuild'
    $second = Build-Tunnel $source $go $llvm $secondDirectory `
        $dependencyGoMod $true
    $secondHash =
        (Get-FileHash -LiteralPath $second -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($secondHash -ne $firstHash) {
        throw "AmneziaWG rebuild is not reproducible: $firstHash != $secondHash"
    }
}

$symbolAuditDirectory = Join-Path $outputRoot `
    ('.symbol-audit-' + [Guid]::NewGuid().ToString('N'))
try {
    $symbolAudit = Build-Tunnel $source $go $llvm $symbolAuditDirectory `
        $dependencyGoMod $false
    $openPgpSymbols = @(
        & $goExecutable tool nm $symbolAudit 2>&1 |
            Select-String -SimpleMatch 'golang.org/x/crypto/openpgp'
    )
    if ($LASTEXITCODE -ne 0) {
        throw 'AmneziaWG Go symbol audit failed.'
    }
    $goOpenPgpLinked = $openPgpSymbols.Count -ne 0
    if ($goOpenPgpLinked) {
        throw 'AmneziaWG links golang.org/x/crypto/openpgp; refusing candidate.'
    }
}
finally {
    if (Test-Path -LiteralPath $symbolAuditDirectory) {
        Remove-Item -LiteralPath $symbolAuditDirectory -Recurse -Force
    }
}

$bundledWintun = Join-Path $firstDirectory 'wintun.dll'
$bundledWintunLicense = Join-Path $firstDirectory 'wintun-license.txt'
$bundledDependencyGoMod = Join-Path $firstDirectory 'security.mod'
$bundledDependencyGoSum = Join-Path $firstDirectory 'security.sum'
Copy-Item -LiteralPath $wintunLibrary -Destination $bundledWintun -Force
Copy-Item -LiteralPath $wintunLicense -Destination $bundledWintunLicense -Force
Copy-Item -LiteralPath $dependencyGoMod `
    -Destination $bundledDependencyGoMod -Force
Copy-Item -LiteralPath $dependencyGoSum `
    -Destination $bundledDependencyGoSum -Force

$manifest = [ordered]@{
    contract = 'RAWG0002'
    architecture = 'x64'
    sourceCommit = $ExpectedSourceCommit
    sourceTree = $ExpectedSourceTree
    goVersion = 'go1.26.6'
    goExecutableSha256 = $goExecutableSha256
    dependencyGoMod = 'security.mod'
    dependencyGoModBytes = (Get-Item -LiteralPath $dependencyGoMod).Length
    dependencyGoModSha256 = $dependencyPins[$dependencyGoMod].Sha256
    dependencyGoSum = 'security.sum'
    dependencyGoSumBytes = (Get-Item -LiteralPath $dependencyGoSum).Length
    dependencyGoSumSha256 = $dependencyPins[$dependencyGoSum].Sha256
    goOpenPgpLinked = $goOpenPgpLinked
    library = 'tunnel.dll'
    bytes = (Get-Item -LiteralPath $first).Length
    sha256 = $firstHash
    wintunVersion = '0.14.1'
    wintunLibrary = 'wintun.dll'
    wintunBytes = (Get-Item -LiteralPath $bundledWintun).Length
    wintunSha256 = $actualWintunHash
    wintunSignerThumbprint =
        $wintunSignature.SignerCertificate.Thumbprint
    wintunLicense = 'wintun-license.txt'
    wintunLicenseBytes = (Get-Item -LiteralPath $bundledWintunLicense).Length
    wintunLicenseSha256 =
        (Get-FileHash -LiteralPath $bundledWintunLicense `
            -Algorithm SHA256).Hash.ToLowerInvariant()
    acceptance = 'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
}
$manifestPath = Join-Path $firstDirectory 'tunnel.manifest.json'
$manifest | ConvertTo-Json | Set-Content -LiteralPath $manifestPath -Encoding utf8

Write-Output "AmneziaWG tunnel x64 SHA256=$firstHash"
Write-Output $first
Write-Output $bundledWintun
Write-Output $bundledWintunLicense
Write-Output $manifestPath
