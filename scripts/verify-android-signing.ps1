[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $UnsignedApk,

    [Parameter(Mandatory = $true)]
    [string] $UnsignedAab,

    [Parameter(Mandatory = $true)]
    [string] $OutputDirectory,

    [Parameter(Mandatory = $true)]
    [string] $AndroidSdkRoot,

    [Parameter(Mandatory = $true)]
    [string] $JavaHome,

    [Parameter(Mandatory = $true)]
    [string] $Keystore,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9._-]{1,128}$')]
    [string] $KeyAlias,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string] $ExpectedCertificateSha256,

    [ValidatePattern('^[A-Z][A-Z0-9_]{0,127}$')]
    [string] $StorePasswordEnvironmentVariable =
        'DEVOUR_ANDROID_KEYSTORE_PASSWORD',

    [ValidatePattern('^[A-Z][A-Z0-9_]{0,127}$')]
    [string] $KeyPasswordEnvironmentVariable =
        'DEVOUR_ANDROID_KEY_PASSWORD',

    [ValidatePattern('^[0-9]+[.][0-9]+[.][0-9]+$')]
    [string] $BuildToolsVersion = '36.0.0',

    [string] $SignerLineage = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Resolve-RequiredLeaf {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Path,

        [Parameter(Mandatory = $true)]
        [string] $Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description file is unavailable."
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function Resolve-RequiredDirectory {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Path,

        [Parameter(Mandatory = $true)]
        [string] $Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "$Description directory is unavailable."
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Description,

        [Parameter(Mandatory = $true)]
        [string] $Executable,

        [Parameter(Mandatory = $true)]
        [string[]] $Arguments
    )

    $output = @(& $Executable @Arguments 2>&1)
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        $rendered = $output | Out-String
        throw "$Description failed with exit code $exitCode.`n$rendered"
    }
    return ($output | Out-String)
}

function Get-Sha256 {
    param([Parameter(Mandatory = $true)][string] $Path)

    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-Sha256Sidecar {
    param([Parameter(Mandatory = $true)][string] $Path)

    $name = [IO.Path]::GetFileName($Path)
    $hash = Get-Sha256 $Path
    [IO.File]::WriteAllText(
        "$Path.sha256",
        "$hash  $name`n",
        [Text.UTF8Encoding]::new($false))
    return $hash
}

$sourceApk = Resolve-RequiredLeaf $UnsignedApk 'unsigned APK'
$sourceAab = Resolve-RequiredLeaf $UnsignedAab 'unsigned AAB'
$sdkRoot = Resolve-RequiredDirectory $AndroidSdkRoot 'Android SDK root'
$jdkRoot = Resolve-RequiredDirectory $JavaHome 'JDK root'
$keystorePath = Resolve-RequiredLeaf $Keystore 'Android upload keystore'

$apksigner = Resolve-RequiredLeaf `
    (Join-Path $sdkRoot "build-tools/$BuildToolsVersion/apksigner.bat") `
    'pinned apksigner'
$jarsigner = Resolve-RequiredLeaf `
    (Join-Path $jdkRoot 'bin/jarsigner.exe') 'pinned jarsigner'
$keytool = Resolve-RequiredLeaf `
    (Join-Path $jdkRoot 'bin/keytool.exe') 'pinned keytool'
$jar = Resolve-RequiredLeaf `
    (Join-Path $jdkRoot 'bin/jar.exe') 'pinned jar'

if ([IO.Path]::GetExtension($sourceApk) -ne '.apk' -or
    [IO.Path]::GetExtension($sourceAab) -ne '.aab') {
    throw 'Signing inputs must be one APK and one AAB.'
}
if ([IO.Path]::GetFileName($sourceApk) -notmatch '-release-unsigned[.]apk$') {
    throw 'APK input must be the audited release-unsigned artifact.'
}
if ([IO.Path]::GetFileName($sourceAab) -notmatch '-release[.]aab$') {
    throw 'AAB input must be the audited release artifact.'
}

$outputRoot = [IO.Path]::GetFullPath($OutputDirectory)
if ($outputRoot -in @(
        [IO.Path]::GetPathRoot($outputRoot),
        [Environment]::GetFolderPath('UserProfile'))) {
    throw 'Refusing an unsafe Android signing output directory.'
}
[IO.Directory]::CreateDirectory($outputRoot) | Out-Null

$signedApkName = [IO.Path]::GetFileName($sourceApk) -replace
    '-release-unsigned[.]apk$', '-release-signed.apk'
$signedAabName = [IO.Path]::GetFileName($sourceAab) -replace
    '-release[.]aab$', '-release-signed.aab'
$signedApk = Join-Path $outputRoot $signedApkName
$signedAab = Join-Path $outputRoot $signedAabName
$proofPath = Join-Path $outputRoot 'Devour.android-signing-proof.json'
foreach ($output in @(
        $signedApk, $signedAab, "$signedApk.sha256", "$signedAab.sha256",
        $proofPath, "$proofPath.sha256")) {
    if (Test-Path -LiteralPath $output) {
        throw "Refusing to overwrite existing signing output '$output'."
    }
}

$unsignedApkOutput = @(& $apksigner verify --verbose $sourceApk 2>&1)
if ($LASTEXITCODE -eq 0) {
    throw 'APK input is already signed; the production handoff requires the audited unsigned APK.'
}

$aabEntries = Invoke-Checked 'unsigned AAB entry listing' $jar @('tf', $sourceAab)
if ($aabEntries -match '(?im)^META-INF/[^/]+[.](SF|RSA|DSA|EC)$') {
    throw 'AAB input already contains a JAR signature.'
}

$expectedCertificate = $ExpectedCertificateSha256.ToLowerInvariant()
$keytoolOutput = Invoke-Checked 'upload certificate identity check' $keytool @(
    '-J-Duser.language=en',
    '-J-Duser.country=US',
    '-list',
    '-v',
    '-keystore', $keystorePath,
    '-alias', $KeyAlias,
    '-storepass:env', $StorePasswordEnvironmentVariable)
$certificateMatch = [regex]::Match(
    $keytoolOutput,
    '(?im)^\s*SHA256:\s*([0-9A-F:]{95})\s*$')
if (-not $certificateMatch.Success) {
    throw 'Unable to read the upload certificate SHA-256 from keytool.'
}
$actualCertificate = $certificateMatch.Groups[1].Value.Replace(':', '').ToLowerInvariant()
if ($actualCertificate -ne $expectedCertificate) {
    throw 'Android upload certificate SHA-256 does not match the pinned CI identity.'
}

$apkSignArguments = @(
    'sign',
    '--ks', $keystorePath,
    '--ks-key-alias', $KeyAlias,
    '--ks-pass', "env:$StorePasswordEnvironmentVariable",
    '--key-pass', "env:$KeyPasswordEnvironmentVariable",
    '--min-sdk-version', '28',
    '--v1-signing-enabled', 'false',
    '--v2-signing-enabled', 'true',
    '--v3-signing-enabled', 'true',
    '--out', $signedApk)
$lineageApplied = $false
if (-not [string]::IsNullOrWhiteSpace($SignerLineage)) {
    $lineagePath = Resolve-RequiredLeaf $SignerLineage 'APK signer lineage'
    $apkSignArguments += @(
        '--lineage', $lineagePath,
        '--rotation-min-sdk-version', '28')
    $lineageApplied = $true
}
$apkSignArguments += $sourceApk
[void](Invoke-Checked 'APK production signing' $apksigner $apkSignArguments)

$apkVerification = Invoke-Checked 'signed APK verification' $apksigner @(
    'verify',
    '--verbose',
    '--print-certs',
    '--min-sdk-version', '28',
    $signedApk)
foreach ($requiredApkVerdict in @(
        'Verified using v1 scheme (JAR signing): false',
        'Verified using v2 scheme (APK Signature Scheme v2): true',
        'Verified using v3 scheme (APK Signature Scheme v3): true')) {
    if ($apkVerification -notmatch [regex]::Escape($requiredApkVerdict)) {
        throw "Signed APK verification lost '$requiredApkVerdict'."
    }
}
$apkCertificateMatch = [regex]::Match(
    $apkVerification,
    '(?im)^Signer #1 certificate SHA-256 digest:\s*([0-9a-f]{64})\s*$')
if (-not $apkCertificateMatch.Success -or
    $apkCertificateMatch.Groups[1].Value.ToLowerInvariant() -ne
        $expectedCertificate) {
    throw 'Signed APK certificate identity does not match the pinned upload certificate.'
}

[void](Invoke-Checked 'AAB production signing' $jarsigner @(
    '-J-Duser.language=en',
    '-J-Duser.country=US',
    '-keystore', $keystorePath,
    '-storepass:env', $StorePasswordEnvironmentVariable,
    '-keypass:env', $KeyPasswordEnvironmentVariable,
    '-signedjar', $signedAab,
    $sourceAab,
    $KeyAlias))
$aabVerification = Invoke-Checked 'signed AAB verification' $jarsigner @(
    '-J-Duser.language=en',
    '-J-Duser.country=US',
    '-verify',
    '-verbose',
    '-certs',
    $signedAab)
if ($aabVerification -notmatch '(?im)^\s*jar verified[.]\s*$' -or
    $aabVerification -match '(?im)jar is unsigned') {
    throw 'Signed AAB did not pass complete JAR signature verification.'
}

$sourceApkSha256 = Get-Sha256 $sourceApk
$sourceAabSha256 = Get-Sha256 $sourceAab
$signedApkSha256 = Write-Sha256Sidecar $signedApk
$signedAabSha256 = Write-Sha256Sidecar $signedAab
$proof = [ordered]@{
    schema = 'devour.android-signing-proof.v1'
    sourceApk = [IO.Path]::GetFileName($sourceApk)
    sourceApkSha256 = $sourceApkSha256
    sourceAab = [IO.Path]::GetFileName($sourceAab)
    sourceAabSha256 = $sourceAabSha256
    signedApk = $signedApkName
    signedApkSha256 = $signedApkSha256
    signedAab = $signedAabName
    signedAabSha256 = $signedAabSha256
    uploadCertificateSha256 = $expectedCertificate
    minimumSdk = 28
    apkV1 = $false
    apkV2 = $true
    apkV3 = $true
    signerLineageApplied = $lineageApplied
    verdict = 'SIGNED_ARTIFACT_IDENTITY_VERIFIED_NOT_PLAY_ACCEPTANCE'
}
[IO.File]::WriteAllText(
    $proofPath,
    (($proof | ConvertTo-Json -Depth 4) + "`n"),
    [Text.UTF8Encoding]::new($false))
$proofSha256 = Write-Sha256Sidecar $proofPath

Write-Output 'RBAS0001 Android production-signing handoff PASS'
Write-Output "signed_apk_sha256=$signedApkSha256"
Write-Output "signed_aab_sha256=$signedAabSha256"
Write-Output "signing_proof_sha256=$proofSha256"
Write-Output "upload_certificate_sha256=$expectedCertificate"
Write-Output 'verdict=SIGNED_ARTIFACT_IDENTITY_VERIFIED_NOT_PLAY_ACCEPTANCE'
