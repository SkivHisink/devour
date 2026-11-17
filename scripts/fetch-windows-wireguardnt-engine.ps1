[CmdletBinding()]
param(
    [string] $OutputDirectory =
        'out/.codex-tmp/wireguardnt-engine/windows-amd64',

    [string] $ArchivePath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$version = '1.1'
$distributionUrl =
    'https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip'
$archiveName = 'wireguard-nt-1.1.zip'
[long] $archiveBytes = 1372955
$archiveSha256 =
    'dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace'
[long] $libraryBytes = 1352800
$librarySha256 =
    'b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3'
$signerThumbprintSha1 = '1B3AFA5E2A76BB51F00020002DCCADB165689C33'
$signerCertificateSha256 =
    'c73ffdc13cdb6a85737c68af91ad99c80150d4c09336f01f4d45b04e979b811e'
[long] $licenseBytes = 5445
$licenseSha256 =
    '899d95154986f755d02fea5da6781c6054c83f8b1d32bf28eadeb9fbce0e9003'

function Resolve-RequiredLeaf {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description is unavailable: '$Path'."
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Description must not be a reparse point."
    }
    return $item.FullName
}

function Get-Sha256 {
    param([Parameter(Mandatory = $true)][string] $Path)

    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).
        Hash.ToLowerInvariant()
}

function Get-CertificateSha256 {
    param(
        [Parameter(Mandatory = $true)]
        [Security.Cryptography.X509Certificates.X509Certificate2] $Certificate
    )

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha256.ComputeHash($Certificate.RawData)
        return ([BitConverter]::ToString($digest) -replace '-', '').
            ToLowerInvariant()
    }
    finally {
        $sha256.Dispose()
    }
}

function Assert-ExactFile {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][long] $Bytes,
        [Parameter(Mandatory = $true)][string] $Sha256,
        [Parameter(Mandatory = $true)][string] $Description
    )

    $resolved = Resolve-RequiredLeaf $Path $Description
    $item = Get-Item -LiteralPath $resolved
    $actualHash = Get-Sha256 $resolved
    if ($item.Length -ne $Bytes -or $actualHash -ne $Sha256) {
        throw "$Description failed its exact byte/SHA-256 gate."
    }
    return $resolved
}

function Export-ExactZipEntry {
    param(
        [Parameter(Mandatory = $true)]
        [IO.Compression.ZipArchiveEntry] $Entry,
        [Parameter(Mandatory = $true)][string] $Destination
    )

    $inputStream = $Entry.Open()
    $outputStream = [IO.File]::Open(
        $Destination,
        [IO.FileMode]::Create,
        [IO.FileAccess]::Write,
        [IO.FileShare]::None)
    try {
        $inputStream.CopyTo($outputStream)
        $outputStream.Flush()
    }
    finally {
        $outputStream.Dispose()
        $inputStream.Dispose()
    }
}

$output = if ([IO.Path]::IsPathRooted($OutputDirectory)) {
    [IO.Path]::GetFullPath($OutputDirectory)
}
else {
    [IO.Path]::GetFullPath((Join-Path $PWD $OutputDirectory))
}
if ($output -in @(
        [IO.Path]::GetPathRoot($output),
        [Environment]::GetFolderPath('UserProfile'))) {
    throw 'Refusing an unsafe WireGuardNT output directory.'
}
[IO.Directory]::CreateDirectory($output) | Out-Null

$archive = Join-Path $output $archiveName
if ($ArchivePath) {
    $sourceArchive = Resolve-RequiredLeaf $ArchivePath 'WireGuardNT source archive'
    if (-not $sourceArchive.Equals(
            $archive,
            [StringComparison]::OrdinalIgnoreCase)) {
        if (Test-Path -LiteralPath $archive) {
            throw "Refusing to overwrite existing WireGuardNT archive '$archive'."
        }
        [IO.File]::Copy($sourceArchive, $archive, $false)
    }
}
elseif (-not (Test-Path -LiteralPath $archive -PathType Leaf)) {
    Invoke-WebRequest -UseBasicParsing -Uri $distributionUrl -OutFile $archive
}
$archive = Assert-ExactFile -Path $archive -Bytes $archiveBytes `
    -Sha256 $archiveSha256 -Description 'WireGuardNT 1.1 distribution archive'

Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    $seen = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $zip.Entries) {
        $entryName = $entry.FullName.Replace('\', '/')
        if ([string]::IsNullOrWhiteSpace($entryName) -or
            $entryName.StartsWith('/') -or
            $entryName.Contains(':') -or
            $entryName -match '(^|/)[.][.]?(/|$)' -or
            -not $seen.Add($entryName)) {
            throw "WireGuardNT archive contains an unsafe or duplicate entry '$entryName'."
        }
    }

    $libraryEntryName = 'wireguard-nt/bin/amd64/wireguard.dll'
    $licenseEntryName = 'wireguard-nt/LICENSE.txt'
    $libraryEntries = @($zip.Entries | Where-Object {
            $_.FullName.Replace('\', '/') -ceq $libraryEntryName
        })
    $licenseEntries = @($zip.Entries | Where-Object {
            $_.FullName.Replace('\', '/') -ceq $licenseEntryName
        })
    if ($libraryEntries.Count -ne 1 -or $licenseEntries.Count -ne 1) {
        throw 'WireGuardNT archive lost the exact AMD64 library or license entry.'
    }
    if ($libraryEntries[0].Length -ne $libraryBytes -or
        $licenseEntries[0].Length -ne $licenseBytes) {
        throw 'WireGuardNT archive entry lengths do not match the pinned bundle.'
    }

    $libraryPath = Join-Path $output 'wireguard.dll'
    $licensePath = Join-Path $output 'wireguard-nt-license.txt'
    Export-ExactZipEntry $libraryEntries[0] $libraryPath
    Export-ExactZipEntry $licenseEntries[0] $licensePath
}
finally {
    $zip.Dispose()
}

$libraryPath = Assert-ExactFile -Path $libraryPath -Bytes $libraryBytes `
    -Sha256 $librarySha256 -Description 'WireGuardNT AMD64 library'
$licensePath = Assert-ExactFile -Path $licensePath -Bytes $licenseBytes `
    -Sha256 $licenseSha256 -Description 'WireGuardNT prebuilt-binary license'

$signature = Get-AuthenticodeSignature -LiteralPath $libraryPath
if ($signature.Status.ToString() -ne 'Valid' -or
    $signature.SignatureType.ToString() -ne 'Authenticode' -or
    $null -eq $signature.SignerCertificate -or
    $null -eq $signature.TimeStamperCertificate) {
    throw 'WireGuardNT library must have a valid embedded timestamped Authenticode signature.'
}
$actualThumbprint = $signature.SignerCertificate.Thumbprint.ToUpperInvariant()
$actualCertificateSha256 = Get-CertificateSha256 $signature.SignerCertificate
if ($actualThumbprint -cne $signerThumbprintSha1 -or
    $actualCertificateSha256 -ne $signerCertificateSha256) {
    throw 'WireGuardNT library has an unexpected Authenticode signer identity.'
}
$fileVersion = (Get-Item -LiteralPath $libraryPath).VersionInfo.FileVersion
if ($fileVersion -cne $version) {
    throw "WireGuardNT file version '$fileVersion' does not match '$version'."
}
$timestampCertificateSha256 =
    Get-CertificateSha256 $signature.TimeStamperCertificate

$manifest = [ordered]@{
    contract = 'RWGNT001'
    version = $version
    sourceRepository = 'https://git.zx2c4.com/wireguard-nt'
    distributionUrl = $distributionUrl
    archive = $archiveName
    archiveBytes = $archiveBytes
    archiveSha256 = $archiveSha256
    platform = 'windows'
    architecture = 'amd64'
    library = 'wireguard.dll'
    libraryBytes = $libraryBytes
    librarySha256 = $librarySha256
    fileVersion = $fileVersion
    signatureType = 'AUTHENTICODE_VALID_TIMESTAMPED'
    signerSubject = $signature.SignerCertificate.Subject
    signerThumbprintSha1 = $actualThumbprint
    signerCertificateSha256 = $actualCertificateSha256
    timestampCertificateSha256 = $timestampCertificateSha256
    license = 'LicenseRef-WireGuardNT-Prebuilt'
    licenseFile = 'wireguard-nt-license.txt'
    licenseBytes = $licenseBytes
    licenseSha256 = $licenseSha256
    loading = 'LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR_SYSTEM32'
    packaging = 'SIDE_BY_SIDE_NO_INSTALL_TIME_NETWORK'
    acceptance = 'UPSTREAM_SIGNED_ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
}
$manifestPath = Join-Path $output 'wireguard-nt.manifest.json'
[IO.File]::WriteAllText(
    $manifestPath,
    (($manifest | ConvertTo-Json -Depth 6) + "`n"),
    [Text.UTF8Encoding]::new($false))

Write-Output "RWGNT001 PASS: WireGuardNT $version AMD64 bundle verified"
Write-Output "Bundle: $output"
Write-Output "Library SHA256: $librarySha256"
Write-Output 'Acceptance: UPSTREAM_SIGNED_ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
