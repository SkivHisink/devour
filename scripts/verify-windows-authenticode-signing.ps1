[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $UnsignedZip,

    [Parameter(Mandatory = $true)]
    [string] $SignedZip,

    [Parameter(Mandatory = $true)]
    [string] $OutputDirectory,

    [Parameter(Mandatory = $true)]
    [string] $SignTool,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string] $ExpectedUnsignedZipSha256,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string] $ExpectedCertificateSha256,

    [ValidateSet('Agent', 'Final')]
    [string] $Phase = 'Final'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Resolve-RequiredLeaf {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description is unavailable."
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Description must not be a reparse point."
    }
    return $item.FullName
}

function Get-Sha256 {
    param([Parameter(Mandatory = $true)][string] $Path)

    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-CertificateSha256 {
    param(
        [Parameter(Mandatory = $true)]
        [Security.Cryptography.X509Certificates.X509Certificate2] $Certificate
    )

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha256.ComputeHash($Certificate.RawData)
        return ([BitConverter]::ToString($digest) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $sha256.Dispose()
    }
}

function Test-CodeSigningEku {
    param(
        [Parameter(Mandatory = $true)]
        [Security.Cryptography.X509Certificates.X509Certificate2] $Certificate
    )

    foreach ($extension in $Certificate.Extensions) {
        if ($extension.Oid.Value -ne '2.5.29.37') {
            continue
        }
        $eku = $extension -as `
            [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]
        if ($null -eq $eku) {
            $eku = [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new(
                [Security.Cryptography.AsnEncodedData] $extension,
                $extension.Critical)
        }
        foreach ($usage in $eku.EnhancedKeyUsages) {
            if ($usage.Value -eq '1.3.6.1.5.5.7.3.3') {
                return $true
            }
        }
    }
    return $false
}

function Get-AsciiTokenCount {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Token
    )

    $bytes = [IO.File]::ReadAllBytes($Path)
    $needle = [Text.Encoding]::ASCII.GetBytes($Token)
    [int] $count = 0
    for ([int] $index = 0;
         $index -le $bytes.Length - $needle.Length;
         $index += 1) {
        if ($bytes[$index] -ne $needle[0]) {
            continue
        }
        $matches = $true
        for ([int] $offset = 1; $offset -lt $needle.Length; $offset += 1) {
            if ($bytes[$index + $offset] -ne $needle[$offset]) {
                $matches = $false
                break
            }
        }
        if ($matches) {
            $count += 1
            $index += $needle.Length - 1
        }
    }
    return $count
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string] $Description,
        [Parameter(Mandatory = $true)][string] $Executable,
        [Parameter(Mandatory = $true)][string[]] $Arguments
    )

    $output = @(& $Executable @Arguments 2>&1)
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        throw "$Description failed with exit code $exitCode.`n$($output | Out-String)"
    }
    return ($output | Out-String)
}

function Expand-SafeZip {
    param(
        [Parameter(Mandatory = $true)][string] $ArchivePath,
        [Parameter(Mandatory = $true)][string] $Destination
    )

    [IO.Directory]::CreateDirectory($Destination) | Out-Null
    $destinationRoot = [IO.Path]::GetFullPath($Destination)
    $destinationPrefix = $destinationRoot.TrimEnd(
        [IO.Path]::DirectorySeparatorChar,
        [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    $seen = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    [long] $totalUncompressedBytes = 0
    [int] $fileCount = 0
    $archive = [IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        foreach ($entry in $archive.Entries) {
            $entryName = $entry.FullName.Replace('\', '/')
            if ([string]::IsNullOrWhiteSpace($entryName) -or
                $entryName.Length -gt 4096 -or
                $entryName.StartsWith('/') -or
                $entryName.Contains(':')) {
                throw "ZIP contains an unsafe entry name '$entryName'."
            }
            $parts = @($entryName.Split('/') | Where-Object { $_ -ne '' })
            if ($parts.Count -eq 0 -or
                @($parts | Where-Object { $_ -in @('.', '..') }).Count -ne 0) {
                throw "ZIP contains a non-canonical entry name '$entryName'."
            }
            $relativePath = [string]::Join(
                [IO.Path]::DirectorySeparatorChar,
                $parts)
            $target = [IO.Path]::GetFullPath(
                (Join-Path $destinationRoot $relativePath))
            if (-not $target.StartsWith(
                    $destinationPrefix,
                    [StringComparison]::OrdinalIgnoreCase)) {
                throw "ZIP entry escapes its extraction root: '$entryName'."
            }
            if ($entryName.EndsWith('/')) {
                [IO.Directory]::CreateDirectory($target) | Out-Null
                continue
            }
            if (-not $seen.Add($relativePath)) {
                throw "ZIP contains a duplicate case-insensitive entry '$entryName'."
            }
            if ($entry.Length -lt 0 -or $entry.Length -gt 1073741824) {
                throw "ZIP entry exceeds the one-GiB extraction bound: '$entryName'."
            }
            $totalUncompressedBytes += $entry.Length
            $fileCount += 1
            if ($totalUncompressedBytes -gt 2147483648 -or
                $fileCount -gt 20000) {
                throw 'ZIP exceeds the bounded payload size or file count.'
            }
            [IO.Directory]::CreateDirectory(
                [IO.Path]::GetDirectoryName($target)) | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile(
                $entry,
                $target,
                $false)
        }
    }
    finally {
        $archive.Dispose()
    }
}

function Resolve-SingleArchiveRoot {
    param(
        [Parameter(Mandatory = $true)][string] $ExtractionRoot,
        [Parameter(Mandatory = $true)][string] $Description
    )

    $entries = @(Get-ChildItem -LiteralPath $ExtractionRoot -Force)
    if ($entries.Count -ne 1 -or -not $entries[0].PSIsContainer) {
        throw "$Description must contain exactly one root directory."
    }
    return $entries[0].FullName
}

function Get-RelativeFileMap {
    param([Parameter(Mandatory = $true)][string] $Root)

    $prefix = $Root.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    $map = [Collections.Generic.Dictionary[string, string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($file in Get-ChildItem -LiteralPath $Root -Recurse -Force -File) {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Archive payload contains a reparse point '$($file.FullName)'."
        }
        $relative = $file.FullName.Substring($prefix.Length).Replace('\', '/')
        if ($map.ContainsKey($relative)) {
            throw "Archive payload contains a duplicate path '$relative'."
        }
        $map.Add($relative, $file.FullName)
    }
    return (, $map)
}

Add-Type -AssemblyName System.IO.Compression.FileSystem

$unsignedArchive = Resolve-RequiredLeaf $UnsignedZip 'audited unsigned Windows ZIP'
$signedArchive = Resolve-RequiredLeaf $SignedZip 'signed Windows ZIP'
$signToolPath = Resolve-RequiredLeaf $SignTool 'pinned Windows SDK SignTool'
if ([IO.Path]::GetFileName($signToolPath) -ne 'signtool.exe') {
    throw 'Pinned Windows SDK verifier must be named signtool.exe.'
}
if ([IO.Path]::GetFileName($unsignedArchive) -notmatch
    '^Devour-[0-9]+[.][0-9]+[.][0-9]+-Windows-AMD64[.]zip$') {
    throw 'Unsigned input must be the audited Windows AMD64 release ZIP.'
}
$signedSuffix = if ($Phase -ceq 'Agent') {
    '-agent-signed.zip'
}
else {
    '-signed.zip'
}
$expectedSignedName = [IO.Path]::GetFileName($unsignedArchive) -replace `
    '[.]zip$', $signedSuffix
if ([IO.Path]::GetFileName($signedArchive) -cne $expectedSignedName) {
    throw 'Signed input must preserve the audited Windows package identity.'
}

$unsignedHash = Get-Sha256 $unsignedArchive
$expectedUnsignedHash = $ExpectedUnsignedZipSha256.ToLowerInvariant()
if ($unsignedHash -ne $expectedUnsignedHash) {
    throw 'Audited unsigned Windows ZIP SHA-256 changed before verification.'
}
$signedHash = Get-Sha256 $signedArchive
if ($unsignedHash -eq $signedHash) {
    throw 'Signed ZIP is byte-identical to the unsigned input.'
}

$outputRoot = [IO.Path]::GetFullPath($OutputDirectory)
if ($outputRoot -in @(
        [IO.Path]::GetPathRoot($outputRoot),
        [Environment]::GetFolderPath('UserProfile'))) {
    throw 'Refusing an unsafe Windows signing-proof output directory.'
}
[IO.Directory]::CreateDirectory($outputRoot) | Out-Null
$proofName = if ($Phase -ceq 'Agent') {
    'Devour.windows-agent-signing-proof.json'
}
else {
    'Devour.windows-signing-proof.json'
}
$proofPath = Join-Path $outputRoot $proofName
foreach ($output in @($proofPath, "$proofPath.sha256", "$signedArchive.sha256")) {
    if (Test-Path -LiteralPath $output) {
        throw "Refusing to overwrite existing signing proof '$output'."
    }
}

$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) (
    'devour-windows-signing-' + [Guid]::NewGuid().ToString('N'))
$unsignedExtraction = Join-Path $temporaryRoot 'unsigned'
$signedExtraction = Join-Path $temporaryRoot 'signed'
[IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null

try {
    Expand-SafeZip $unsignedArchive $unsignedExtraction
    Expand-SafeZip $signedArchive $signedExtraction
    $unsignedRoot = Resolve-SingleArchiveRoot $unsignedExtraction 'unsigned ZIP'
    $signedRoot = Resolve-SingleArchiveRoot $signedExtraction 'signed ZIP'
    if ([IO.Path]::GetFileName($unsignedRoot) -ne
        [IO.Path]::GetFileName($signedRoot)) {
        throw 'Signed ZIP changed the package root identity.'
    }

    $unsignedFiles = Get-RelativeFileMap $unsignedRoot
    $signedFiles = Get-RelativeFileMap $signedRoot
    if ($unsignedFiles.Count -ne $signedFiles.Count) {
        throw 'Signed ZIP changed the payload file count.'
    }
    foreach ($relative in $unsignedFiles.Keys) {
        if (-not $signedFiles.ContainsKey($relative)) {
            throw "Signed ZIP removed payload file '$relative'."
        }
    }

    $signedPaths = if ($Phase -ceq 'Agent') {
        @('bin/devour-vpn-agent.exe')
    }
    else {
        @('bin/Devour.exe', 'provision-agent.ps1')
    }
    $allowedChanges = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($signedPath in $signedPaths) {
        [void] $allowedChanges.Add($signedPath)
    }
    foreach ($relative in $unsignedFiles.Keys) {
        $beforeHash = Get-Sha256 $unsignedFiles[$relative]
        $afterHash = Get-Sha256 $signedFiles[$relative]
        if ($allowedChanges.Contains($relative)) {
            if ($beforeHash -eq $afterHash) {
                throw "Expected Authenticode mutation did not occur for '$relative'."
            }
        }
        elseif ($beforeHash -ne $afterHash) {
            throw "Signing changed non-owned payload file '$relative'."
        }
    }

    $expectedCertificate = $ExpectedCertificateSha256.ToLowerInvariant()
    $fileProofs = [Collections.Generic.List[object]]::new()
    foreach ($relative in $signedPaths) {
        if (-not $unsignedFiles.ContainsKey($relative) -or
            -not $signedFiles.ContainsKey($relative)) {
            throw "Signing payload is missing required first-party file '$relative'."
        }
        $unsignedSignature = Get-AuthenticodeSignature -LiteralPath $unsignedFiles[$relative]
        if ($unsignedSignature.Status.ToString() -ne 'NotSigned') {
            throw "Unsigned package input already has an Authenticode signature for '$relative'."
        }
        $signature = Get-AuthenticodeSignature -LiteralPath $signedFiles[$relative]
        if ($signature.Status.ToString() -ne 'Valid' -or
            $null -eq $signature.SignerCertificate) {
            throw "Authenticode verification failed for '$relative': $($signature.Status)."
        }
        if ($signature.SignatureType.ToString() -ne 'Authenticode') {
            throw "Embedded Authenticode signature is required for '$relative'."
        }
        $certificateHash = Get-CertificateSha256 $signature.SignerCertificate
        if ($certificateHash -ne $expectedCertificate) {
            throw "Authenticode certificate SHA-256 mismatch for '$relative'."
        }
        if (-not (Test-CodeSigningEku $signature.SignerCertificate)) {
            throw "Authenticode certificate lacks the code-signing EKU for '$relative'."
        }
        if ($null -eq $signature.TimeStamperCertificate) {
            throw "Authenticode signature has no trusted timestamp for '$relative'."
        }
        if ($relative.EndsWith('.exe', [StringComparison]::OrdinalIgnoreCase)) {
            $signToolArguments = @(
                'verify', '/pa', '/all', '/tw', '/v',
                '/o', '2:10.0.19041.0',
                $signedFiles[$relative]
            )
            $signToolParameters = @{
                Description = "SignTool verification for $relative"
                Executable = $signToolPath
                Arguments = $signToolArguments
            }
            $signToolOutput = Invoke-Checked @signToolParameters
            if ($signToolOutput -notmatch '(?i)sha256') {
                throw "SignTool did not report SHA-256 evidence for '$relative'."
            }
        }
        $fileProofs.Add([ordered]@{
            path = $relative
            sha256 = Get-Sha256 $signedFiles[$relative]
            certificateSha256 = $certificateHash
            timestampCertificateSha256 =
                Get-CertificateSha256 $signature.TimeStamperCertificate
            status = $signature.Status.ToString()
        })
    }

    $immutablePrerequisites = [Collections.Generic.List[object]]::new()
    if ($Phase -ceq 'Final') {
        $agentPath = 'bin/devour-vpn-agent.exe'
        $bindingPath = 'Devour.windows-agent-binding.json'
        foreach ($requiredPath in @($agentPath, $bindingPath)) {
            if (-not $unsignedFiles.ContainsKey($requiredPath) -or
                -not $signedFiles.ContainsKey($requiredPath)) {
                throw "Agent-bound signing input is missing '$requiredPath'."
            }
        }
        $agentHash = Get-Sha256 $unsignedFiles[$agentPath]
        if ((Get-Sha256 $signedFiles[$agentPath]) -cne $agentHash) {
            throw 'Final signing changed the pre-signed privileged agent.'
        }
        $agentSignature = Get-AuthenticodeSignature `
            -LiteralPath $unsignedFiles[$agentPath]
        if ($agentSignature.Status.ToString() -cne 'Valid' -or
            $agentSignature.SignatureType.ToString() -cne 'Authenticode' -or
            $null -eq $agentSignature.SignerCertificate -or
            $null -eq $agentSignature.TimeStamperCertificate -or
            (Get-CertificateSha256 $agentSignature.SignerCertificate) -cne
                $expectedCertificate -or
            -not (Test-CodeSigningEku $agentSignature.SignerCertificate)) {
            throw 'Final signing input does not contain the expected pre-signed privileged agent.'
        }
        $agentSignToolOutput = Invoke-Checked `
            -Description 'SignTool verification for pre-signed privileged agent' `
            -Executable $signToolPath `
            -Arguments @(
                'verify', '/pa', '/all', '/tw', '/v',
                '/o', '2:10.0.19041.0', $unsignedFiles[$agentPath])
        if ($agentSignToolOutput -notmatch '(?i)sha256') {
            throw 'SignTool did not report SHA-256 evidence for the pre-signed privileged agent.'
        }
        $binding = Get-Content -LiteralPath $unsignedFiles[$bindingPath] `
            -Raw -Encoding utf8 | ConvertFrom-Json
        if ($binding.schema -cne 'devour.windows-agent-binding.v1' -or
            $binding.agentPath -cne $agentPath -or
            $binding.agentSha256 -cne $agentHash -or
            $binding.signerCertificateSha256 -cne $expectedCertificate -or
            $binding.clientBinding -cne
                'EXACT_AGENT_SHA256_COMPILED_INTO_CLIENT' -or
            $binding.verdict -cne
                'SIGNED_AGENT_BYTES_BOUND_NOT_INSTALLED_OR_LIVE_ACCEPTED') {
            throw 'Final signing input has an invalid signed-agent binding manifest.'
        }
        if ((Get-AsciiTokenCount -Path $signedFiles['bin/Devour.exe'] `
                -Token $agentHash) -ne 1) {
            throw 'Final signed client does not embed the exact signed-agent SHA-256 once.'
        }
        $immutablePrerequisites.Add([ordered]@{
            path = $agentPath
            sha256 = $agentHash
            certificateSha256 = $expectedCertificate
            timestampCertificateSha256 =
                Get-CertificateSha256 $agentSignature.TimeStamperCertificate
            status = $agentSignature.Status.ToString()
        })
    }

    $proofSchema = if ($Phase -ceq 'Agent') {
        'devour.windows-agent-signing-proof.v1'
    }
    else {
        'devour.windows-signing-proof.v2'
    }
    $proofVerdict = if ($Phase -ceq 'Agent') {
        'SIGNED_AGENT_BYTES_READY_FOR_CLIENT_IDENTITY_BINDING'
    }
    else {
        'AGENT_BOUND_AUTHENTICODE_SHA256_RFC3161_IDENTITY_ACCEPTED'
    }
    $proof = [ordered]@{
        schema = $proofSchema
        phase = $Phase.ToLowerInvariant()
        verdict = $proofVerdict
        inputZip = [IO.Path]::GetFileName($unsignedArchive)
        inputZipSha256 = $unsignedHash
        outputZip = [IO.Path]::GetFileName($signedArchive)
        outputZipSha256 = $signedHash
        expectedCertificateSha256 = $expectedCertificate
        verifiedFiles = @($fileProofs)
        immutablePrerequisites = @($immutablePrerequisites)
    }
    [IO.File]::WriteAllText(
        $proofPath,
        (($proof | ConvertTo-Json -Depth 8) + "`n"),
        [Text.UTF8Encoding]::new($false))
    $signedSidecar = "$signedArchive.sha256"
    [IO.File]::WriteAllText(
        $signedSidecar,
        "$signedHash  $([IO.Path]::GetFileName($signedArchive))`n",
        [Text.UTF8Encoding]::new($false))
    $proofHash = Get-Sha256 $proofPath
    [IO.File]::WriteAllText(
        "$proofPath.sha256",
        "$proofHash  $([IO.Path]::GetFileName($proofPath))`n",
        [Text.UTF8Encoding]::new($false))

    if ($Phase -ceq 'Agent') {
        Write-Output 'RBWSA001 PASS: unsigned package identity and payload set accepted'
        Write-Output 'RBWSA002 PASS: only the privileged-agent signature changed'
        Write-Output 'RBWSA003 PASS: agent Authenticode identity, EKU, and timestamp accepted'
        Write-Output 'RBWSA004 PASS: signed-agent seed and binding-phase proof emitted'
    }
    else {
        Write-Output 'RBWSF001 PASS: agent-bound package identity and payload set accepted'
        Write-Output 'RBWSF002 PASS: only client/script signatures changed'
        Write-Output 'RBWSF003 PASS: immutable signed agent and compiled client hash binding accepted'
        Write-Output 'RBWSF004 PASS: final signed Windows ZIP and signing proof emitted'
    }
}
finally {
    if (Test-Path -LiteralPath $temporaryRoot -PathType Container) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force
    }
}
