<#
.SYNOPSIS
Runs the pinned Windows desktop configure/build/lint/test workflow.

.DESCRIPTION
Creates a process-local Visual Studio developer environment, then restores the
explicit Qt, vcpkg, and Ninja paths after VsDevCmd has run. vcpkg downloads use
the repository TLS-preserving helper and remain subject to vcpkg SHA-512
verification. No machine-level environment variables are changed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $QtRoot,

    [Parameter(Mandatory = $true)]
    [string] $VcpkgRoot,

    [string] $PythonExecutable,

    [string] $VisualStudioDevCmd,

    [string] $WireGuardNtLibrary,

    [string] $WireGuardNtManifest,

    [string] $AmneziaWireGuardTunnelLibrary,

    [string] $AmneziaWireGuardTunnelManifest,

    [switch] $AllowOwnerSingleEngineBuild,

    [string] $Hysteria2Executable,

    [string] $Hysteria2Manifest,

    [string] $XrayExecutable,

    [string] $XrayManifest,

    [string] $OpenVpnInstaller,

    [string] $OpenVpnManifest,

    [string] $ClientApiCaPemFile,

    [string] $ClientApiTlsTrustMode = 'ca',

    [string] $ClientApiTlsLeafSha256,

    [string] $ClientApiTlsSpkiSha256,

    [ValidateSet('https-tcp', 'http3-udp')]
    [string] $ClientApiTransport = 'https-tcp',

    [string] $ClientApiUdpHelperExecutable,

    [string] $ClientApiUdpHelperSha256,

    [string] $ManifestSigningKeyId,

    [string] $ManifestSigningPublicKeyHex,

    [string] $ManifestNextSigningKeyId,

    [string] $ManifestNextSigningPublicKeyHex,

    [string] $AgentExpectedSha256,

    [string] $SignedAgentExecutable,

    [string] $ExpectedAgentSigningCertificateSha256,

    [ValidateSet('signed-own-release','unsigned-own-release')]
    [string] $OwnReleaseProfile = 'signed-own-release',
    [string] $UpdateCurrentKeyId,
    [string] $UpdateCurrentPublicKey,
    [string] $UpdateNextKeyId,
    [string] $UpdateNextPublicKey,
    [ValidateSet('stable','canary')][string] $UpdateChannel = 'canary',
    [string] $FixedUpdateVerifier,
    [string] $FixedUpdateVerifierSha256,

    [string] $AgentAdapterGuid,

    [switch] $Fresh,

    [switch] $Package,

    [switch] $ProductionRuntime,

    [switch] $NoDemoContract
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($NoDemoContract -and $Package) {
    throw '-NoDemoContract cannot be combined with -Package.'
}
if ($NoDemoContract -and $ProductionRuntime) {
    throw '-NoDemoContract cannot be combined with -ProductionRuntime.'
}
if ($ClientApiTransport -cnotin @('https-tcp', 'http3-udp')) {
    throw 'Client API transport must be exactly https-tcp or http3-udp.'
}
if ($ClientApiTlsTrustMode -cnotin @('ca', 'leaf-sha256', 'spki-sha256')) {
    throw 'Client API TLS trust must be exactly ca, leaf-sha256 or spki-sha256.'
}
if ($ClientApiTlsSpkiSha256) {
    if ($ClientApiTlsSpkiSha256 -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'Client API TLS SPKI pin must be exact lowercase SHA-256.'
    }
    if ($ClientApiTlsSpkiSha256 -ceq ($ClientApiTlsSpkiSha256.Substring(0, 2) * 32) -or
        $ClientApiTlsSpkiSha256 -ceq 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') {
        throw 'Client API TLS SPKI pin must not be a placeholder.'
    }
}
if ($ClientApiTlsTrustMode -ceq 'leaf-sha256') {
    if ($ClientApiTransport -cne 'http3-udp' -or $ClientApiCaPemFile -or
        $ClientApiTlsLeafSha256 -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'Client API TLS leaf trust requires HTTP/3, exact lowercase SHA-256 and no CA file.'
    }
    if ($ClientApiTlsLeafSha256 -ceq ($ClientApiTlsLeafSha256.Substring(0, 2) * 32) -or
        $ClientApiTlsLeafSha256 -ceq 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') {
        throw 'Client API TLS leaf pin must not be a placeholder.'
    }
}
elseif ($ClientApiTlsTrustMode -ceq 'spki-sha256') {
    if ($ClientApiTransport -cne 'https-tcp' -or -not $ClientApiTlsSpkiSha256 -or
        $ClientApiTlsLeafSha256 -or $ClientApiCaPemFile) {
        throw 'Client API TLS SPKI trust requires HTTPS TCP and an exact SPKI pin without mixed leaf or CA configuration.'
    }
}
elseif ($ClientApiTlsLeafSha256) {
    throw 'Client API CA trust rejects a TLS leaf pin.'
}
if ($ClientApiTransport -ceq 'http3-udp') {
    if (-not $ProductionRuntime -or
        [string]::IsNullOrWhiteSpace($ClientApiUdpHelperExecutable) -or
        $ClientApiUdpHelperSha256 -cnotmatch '\A[0-9A-Fa-f]{64}\z' -or
        ($ClientApiTlsTrustMode -ceq 'ca' -and [string]::IsNullOrWhiteSpace($ClientApiCaPemFile))) {
        throw 'UDP Client API requires -ProductionRuntime, a helper, independent SHA-256 and explicit CA or leaf trust.'
    }
    $ClientApiUdpHelperSha256 = $ClientApiUdpHelperSha256.ToLowerInvariant()
}
elseif ($ClientApiUdpHelperExecutable -or $ClientApiUdpHelperSha256) {
    throw 'TCP Client API must not receive UDP helper configuration.'
}
if ([bool]$WireGuardNtLibrary -ne [bool]$WireGuardNtManifest) {
    throw 'WireGuardNT library and manifest must be supplied together.'
}
if ([bool]$AmneziaWireGuardTunnelLibrary -ne
    [bool]$AmneziaWireGuardTunnelManifest) {
    throw 'AmneziaWireGuard tunnel library and manifest must be supplied together.'
}
if ([bool]$Hysteria2Executable -ne [bool]$Hysteria2Manifest) {
    throw 'Hysteria2 executable and manifest must be supplied together.'
}
if ([bool]$XrayExecutable -ne [bool]$XrayManifest) {
    throw 'Xray executable and manifest must be supplied together.'
}
if ([bool]$OpenVpnInstaller -ne [bool]$OpenVpnManifest) {
    throw 'OpenVPN installer and manifest must be supplied together.'
}
if ($OwnReleaseProfile -ceq 'signed-own-release' -and [bool]$SignedAgentExecutable -ne
    [bool]$ExpectedAgentSigningCertificateSha256) {
    throw 'Signed agent executable and signer certificate SHA-256 must be supplied together.'
}
if ($OwnReleaseProfile -ceq 'unsigned-own-release') {
    if (-not $ProductionRuntime -or -not $SignedAgentExecutable -or $ExpectedAgentSigningCertificateSha256 -or
        $UpdateCurrentKeyId -cnotmatch '\Arb-update-[a-z0-9._-]+\z' -or $UpdateCurrentKeyId -match 'fixture|test' -or
        $UpdateCurrentPublicKey -cnotmatch '\A[0-9A-Fa-f]{64}\z' -or
        $UpdateCurrentPublicKey -ieq $ManifestSigningPublicKeyHex -or
        $UpdateCurrentPublicKey -ieq '79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664' -or
        $UpdateCurrentPublicKey -ieq 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a' -or
        -not $FixedUpdateVerifier -or $FixedUpdateVerifierSha256 -cnotmatch '\A[0-9A-Fa-f]{64}\z') {
        throw 'Unsigned own release requires independent non-fixture authority, verifier-first pin, and exact own-agent bytes; vendor signature gates remain mandatory.'
    }
    $FixedUpdateVerifier = (Resolve-Path -LiteralPath $FixedUpdateVerifier).Path
    if ((Get-FileHash -LiteralPath $FixedUpdateVerifier -Algorithm SHA256).Hash -ine $FixedUpdateVerifierSha256) { throw 'Fixed verifier byte pin mismatch.' }
}
$deriveUnsignedAgentHash =
    $ProductionRuntime -and
    -not $SignedAgentExecutable -and
    [string]::IsNullOrWhiteSpace($AgentExpectedSha256)
if ($ProductionRuntime) {
    $productionInputs = [ordered]@{
        'WireGuardNT library' = $WireGuardNtLibrary
        'WireGuardNT manifest' = $WireGuardNtManifest
        'AmneziaWG tunnel library' = $AmneziaWireGuardTunnelLibrary
        'AmneziaWG tunnel manifest' = $AmneziaWireGuardTunnelManifest
        'Hysteria2 executable' = $Hysteria2Executable
        'Hysteria2 manifest' = $Hysteria2Manifest
        'Xray executable' = $XrayExecutable
        'Xray manifest' = $XrayManifest
        'OpenVPN installer' = $OpenVpnInstaller
        'OpenVPN manifest' = $OpenVpnManifest
        'manifest signing key id' = $ManifestSigningKeyId
        'manifest signing public key' = $ManifestSigningPublicKeyHex
        'installer-owned adapter GUID' = $AgentAdapterGuid
    }
    foreach ($entry in $productionInputs.GetEnumerator()) {
        if ([string]::IsNullOrWhiteSpace($entry.Value)) {
            throw "-ProductionRuntime requires $($entry.Key)."
        }
    }
    if ($ManifestSigningKeyId -cnotmatch '\A[a-z0-9][a-z0-9._-]{0,63}\z') {
        throw 'Manifest signing key id must be a 1-64 character lowercase token.'
    }
    if ($ManifestSigningPublicKeyHex -cnotmatch '\A[0-9A-Fa-f]{64}\z') {
        throw 'Manifest signing public key must contain exactly 64 hexadecimal characters.'
    }
    if ($ManifestNextSigningKeyId -or $ManifestNextSigningPublicKeyHex) {
        if ($ManifestNextSigningKeyId -cnotmatch '\A[a-z0-9][a-z0-9._-]{0,63}\z' -or
            $ManifestNextSigningPublicKeyHex -cnotmatch '\A[0-9A-Fa-f]{64}\z') {
            throw 'Next manifest signing key requires a valid lowercase ID and 64 hexadecimal public-key characters together.'
        }
        if ($ManifestNextSigningKeyId -ceq $ManifestSigningKeyId -or
            $ManifestNextSigningPublicKeyHex -ieq $ManifestSigningPublicKeyHex) {
            throw 'Current and next manifest signing IDs and public keys must be distinct.'
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($AgentExpectedSha256) -and
        $AgentExpectedSha256 -cnotmatch '^[0-9A-Fa-f]{64}$') {
        throw 'Privileged-agent SHA-256 must contain exactly 64 hexadecimal characters.'
    }
    if ($ExpectedAgentSigningCertificateSha256 -and
        $ExpectedAgentSigningCertificateSha256 -cnotmatch
            '^[0-9A-Fa-f]{64}$') {
        throw 'Agent signer certificate SHA-256 must contain exactly 64 hexadecimal characters.'
    }
    if ($AgentAdapterGuid -cnotmatch
        '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[1-5][0-9A-Fa-f]{3}-[89AaBb][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}$') {
        throw 'Installer-owned adapter GUID must be a canonical non-braced RFC 4122 GUID.'
    }
}

function Read-DevourWindowsEngineReleaseReceipt {
    param([string] $Path, [string] $Contract)
    $pinnedSha256 = switch -CaseSensitive ($Contract) {
        'RAWG0007' { '35dc30ce3daa485a1ae73e3920c0ab4c044d37f0807032f14feeecc22759de79' }
        'RHY20005' { 'dc44e690fbbbb97ff621e99659cf5883643fffa9a6601704775e1faee674ea6b' }
        'RXRY0005' { '1d75568a064506e513ee2584ee06864d6878256eb32b10980f7c5cc1e57bb46d' }
        default { throw "Unknown Windows engine release receipt '$Contract'." }
    }
    $receiptBytes = [IO.File]::ReadAllBytes($Path)
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try { $actualSha256 = [BitConverter]::ToString($sha256.ComputeHash($receiptBytes)).Replace('-', '').ToLowerInvariant() }
    finally { $sha256.Dispose() }
    if ($actualSha256 -cne $pinnedSha256) { throw "$Contract Windows engine release receipt differs from the reviewed digest." }

    $receipt = [Text.UTF8Encoding]::new($false, $true).GetString($receiptBytes) | ConvertFrom-Json
    if ($receipt.contract -cne $Contract -or $receipt.platform -cne 'windows' -or
        $receipt.goVersion -cne 'go1.26.11' -or
        $receipt.goExecutableSha256 -cne 'c0ea949d000a24883f37b1dd2db794a9fb2b824fbcff11facb469615a50ca6af' -or
        $receipt.goArchive -cne 'go1.26.11.windows-amd64.zip' -or $receipt.goArchiveBytes -ne 75074581 -or
        $receipt.goArchiveSha256 -cne '71ae086f0137e665f855a811cc119152b6a783e0bbc1b906e709f46d80141eb0' -or
        $receipt.signature -cne 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD' -or
        $receipt.authenticode -cne 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD' -or
        $receipt.acceptance -cne 'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED' -or
        $receipt.goOpenPgpLinked -isnot [bool] -or $receipt.goOpenPgpLinked -or
        $receipt.reproducibilityVerified -isnot [bool] -or -not $receipt.reproducibilityVerified -or
        $receipt.buildCount -ne 2) {
        throw "$Contract Windows engine release requires its recorded reproducibility and symbol audit."
    }
    return $receipt
}

function Assert-DevourWindowsEngineReleaseFile {
    param([string] $Path, [long] $ExpectedBytes, [string] $ExpectedSha256)
    if ((Get-Item -LiteralPath $Path).Length -ne $ExpectedBytes -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSha256) {
        throw "Windows engine release file does not match the reviewed receipt: '$Path'."
    }
}

function Test-DevourAmneziaWireGuardBuildEvidence {
    param($Manifest,[switch]$AllowOwnerSingleEngineBuild)
    if($null -eq $Manifest){return $false}
    $expected=[ordered]@{
        contract='RAWG0006'
        sourceDirectory='third_party/amneziawg-windows'
        sourceTreeDigest='eec7feb45b19d0722f0aa24f0500921b292b8e2fc53655fd803679a77b730d3f'
        sourceTreeFiles='951'
        sourcePatchRecord='packaging/amneziawg-windows-v3-standby/physical-underlay-only.patch'
        sourcePatchRecordBytes='7687'
        sourcePatchRecordSha256='ec7908c8c10a87ed7447f9c95b65564d42f91a61e5b7c25ecc7f333927dd1e2a'
    }
    foreach($entry in $expected.GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or [string]$property.Value -cne $entry.Value){return $false}
    }
    $signature=$Manifest.PSObject.Properties['signature']
    $authenticode=$Manifest.PSObject.Properties['authenticode']
    $openPgp=$Manifest.PSObject.Properties['goOpenPgpLinked']
    if(-not $signature -or -not $authenticode -or -not $openPgp -or
       $signature.Value -isnot [string] -or $authenticode.Value -isnot [string]){return $false}
    if($signature.Value -ceq 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'){
        # No reproducible/audited receipt exists for this V2 source/output pin.
        return $false
    }
    if(-not $AllowOwnerSingleEngineBuild -or
       $signature.Value -cne 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD' -or
       $authenticode.Value -cne 'NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD' -or $null -ne $openPgp.Value){return $false}
    foreach($name in @('reproducibility','goOpenPgpAudit')){
        $property=$Manifest.PSObject.Properties[$name]
        if(-not $property -or $property.Value -isnot [string] -or $property.Value -cne 'NOT_EXECUTED_OWNER_CPU_LIMIT'){return $false}
    }
    foreach($entry in ([ordered]@{buildCount=1;buildParallelism=1;goArchiveBytes=74954710;llvmMingwTreeFiles=5171}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or ($property.Value -isnot [int] -and $property.Value -isnot [long]) -or $property.Value -ne $entry.Value){return $false}
    }
    foreach($entry in ([ordered]@{buildPriority='High';goBuildCache='REUSED_EXISTING_CACHE_NOT_CLEANED';goArchive='go1.26.6.windows-amd64.zip';
        goArchiveSha256='5b6c5b556525810463b5c897b50dc7a82d6a3dc0bfaf55d990a7e9f31d6b2318';
        llvmMingwTreeDigest='fd5a272f59af67f6c061b0da9e254202fcbde988cd7d770322fbacb0813aa1fb'}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or $property.Value -isnot [string] -or $property.Value -cne $entry.Value){return $false}
    }
    return $true
}

function Test-DevourXrayBuildEvidence {
    param($Manifest)
    if ($null -eq $Manifest) { return $false }
    $expected = [ordered]@{
        contract = 'RXRY0004'
        sourceDirectory = 'third_party/xray-core'
        sourceTreeDigest = 'bbc00a2a7e2158d3492cfd8abdd9e4a0b04dad81f264a75aa0b19471fbb314a3'
        dependencyAmneziawgGoVersion = 'v3.0.1'
        amneziawgGoSourceTreeDigest = '4a8a48648896df71c2200dbc8da1d29e08f543a5f7b3239071a7d7f911e7cded'
        signature = 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'
        authenticode = 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD'
        configTransport = 'INHERITED_LENGTH_FRAMED_STDIN_PIPE'
        processContainment = 'JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE'
        applicationRouting = 'XRAY_PROCESS_SPLIT_V1'
    }
    foreach ($entry in $expected.GetEnumerator()) {
        $property = $Manifest.PSObject.Properties[$entry.Key]
        if (-not $property -or $property.Value -isnot [string] -or $property.Value -cne $entry.Value) { return $false }
    }
    foreach ($entry in ([ordered]@{sourceTreeFiles=3815;amneziawgGoSourceTreeFiles=79}).GetEnumerator()) {
        $property = $Manifest.PSObject.Properties[$entry.Key]
        if (-not $property -or ($property.Value -isnot [int] -and $property.Value -isnot [long]) -or
            $property.Value -ne $entry.Value) { return $false }
    }
    foreach ($entry in ([ordered]@{goOpenPgpLinked=$false;reproducibilityVerified=$true}).GetEnumerator()) {
        $property = $Manifest.PSObject.Properties[$entry.Key]
        if (-not $property -or $property.Value -isnot [bool] -or $property.Value -ne $entry.Value) { return $false }
    }
    return $true
}

function Test-DevourHysteria2BuildEvidence {
    param($Manifest,[switch]$AllowOwnerSingleEngineBuild)
    if($null -eq $Manifest){return $false}
    foreach($entry in ([ordered]@{contract='RHY20004';sourceDirectory='third_party/hysteria'}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or $property.Value -isnot [string] -or $property.Value -cne $entry.Value){return $false}
    }
    $signature=$Manifest.PSObject.Properties['signature']
    $authenticode=$Manifest.PSObject.Properties['authenticode']
    $openPgp=$Manifest.PSObject.Properties['goOpenPgpLinked']
    if(-not $signature -or -not $authenticode -or -not $openPgp -or
        $signature.Value -isnot [string] -or $authenticode.Value -isnot [string]){return $false}
    if($signature.Value -ceq 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'){
        if($authenticode.Value -cne 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD' -or
            $openPgp.Value -isnot [bool] -or $openPgp.Value -ne $false){return $false}
        # Frozen legacy audited fixture: do not replace these with the new
        # single-build Windows pins. Removing owner metadata cannot manufacture
        # reproducibility/OpenPGP audit evidence for a new artifact.
        $legacyReproducibleWindowsFixture=[ordered]@{
            sourceTreeDigest='084338daf984b2053f5708d72db63296f6f6e9b5e2053ac233d2685de2dcdc59'
            sourceTreeFiles='3284'
            executableSha256='edd6c64357ab641722053c6f31b80228197a3866c29045b14716593aee661bda'
            executableBytes='23782912'
        }
        foreach($entry in $legacyReproducibleWindowsFixture.GetEnumerator()){
            $property=$Manifest.PSObject.Properties[$entry.Key]
            if(-not $property -or $property.Value -is [Array] -or [string]$property.Value -cne $entry.Value){return $false}
        }
        foreach($name in @('ownerBuildCount','reproducibilityVerified','symbolAudit','ownerCpuLimitMax2','sourceTreeDigestScope','sourceTreeExcludedFiles')){
            if($Manifest.PSObject.Properties[$name]){return $false}
        }
        return $true
    }
    if(-not $AllowOwnerSingleEngineBuild -or
        $signature.Value -cne 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD' -or
        $authenticode.Value -cne 'NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD' -or $null -ne $openPgp.Value){return $false}
    foreach($entry in ([ordered]@{symbolAudit='NOT_RUN_OWNER_CPU_LIMIT';sourceTreeDigestScope='BUILD_INPUTS_EXCLUDING_SECRET_TEST_FIXTURES_V1'}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or $property.Value -isnot [string] -or $property.Value -cne $entry.Value){return $false}
    }
    foreach($entry in ([ordered]@{ownerBuildCount=1}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or ($property.Value -isnot [int] -and $property.Value -isnot [long]) -or $property.Value -ne $entry.Value){return $false}
    }
    # Evidence validates the declaration's type; the full bundle validator
    # compares the count with its canonical pinned source-tree file count.
    $sourceFiles=$Manifest.PSObject.Properties['sourceTreeFiles']
    if(-not $sourceFiles -or ($sourceFiles.Value -isnot [int] -and $sourceFiles.Value -isnot [long]) -or $sourceFiles.Value -le 0){return $false}
    foreach($entry in ([ordered]@{reproducibilityVerified=$false;ownerCpuLimitMax2=$true}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or $property.Value -isnot [bool] -or $property.Value -ne $entry.Value){return $false}
    }
    $excluded=$Manifest.PSObject.Properties['sourceTreeExcludedFiles']
    $expected=@('core/internal/integration_tests/test.key','app/internal/http/test.key','vendor/github.com/subosito/gotenv/.env')
    if(-not $excluded -or $excluded.Value -isnot [Array] -or $excluded.Value.Count -ne $expected.Count){return $false}
    for($i=0;$i -lt $expected.Count;$i++){
        if($excluded.Value[$i] -isnot [string] -or $excluded.Value[$i] -cne $expected[$i]){return $false}
    }
    return $true
}

function Resolve-RequiredDirectory {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Path,

        [Parameter(Mandatory = $true)]
        [string] $Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "$Description directory does not exist: '$Path'."
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function Resolve-RequiredFile {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Path,

        [Parameter(Mandatory = $true)]
        [string] $Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description file does not exist: '$Path'."
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function Resolve-ClientApiUdpHelper {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $ExpectedSha256
    )

    if ($ExpectedSha256 -cnotmatch '\A[0-9A-Fa-f]{64}\z') {
        throw 'UDP helper requires an independent SHA-256.'
    }
    # Reject namespaces, alternate streams, sensitive components and cmd.exe
    # expansion/metacharacters before inspecting or opening any supplied path.
    if ($Path.Length -gt 4096 -or $Path -notmatch '\A[A-Za-z]:[\\/]' -or
        $Path.Substring(0, 2) -ieq 'W:' -or
        $Path -match '[\x00-\x1f\x7f"%!&|<>^;*?]' -or $Path.Substring(2).Contains(':')) {
        throw 'UDP helper path must be an ordinary safe local path outside W:.'
    }
    $parts = $Path.Substring(3).Replace('/', '\').Split('\')
    if ($parts.Count -lt 1 -or $parts.Count -gt 32) {
        throw 'UDP helper path is invalid.'
    }
    foreach ($part in $parts) {
        if ([string]::IsNullOrEmpty($part) -or $part.Length -gt 128 -or
            $part -in @('.', '..') -or $part -match '[. ]\z' -or
            $part -match '\A(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?\z' -or
            $part -ieq 'secrets' -or $part -match '\A\.env|\.(?:key|pem|pfx)\z') {
            throw 'UDP helper path contains a forbidden component.'
        }
    }
    if ([IO.Path]::GetExtension($Path) -ine '.exe') {
        throw 'UDP helper must be an executable file.'
    }
    $fullPath = [IO.Path]::GetFullPath($Path)
    $driveRoot = [IO.Path]::GetPathRoot($fullPath)
    $drive = [IO.DriveInfo]::new($driveRoot)
    if ($drive.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable,
                                 [IO.DriveType]::Ram)) {
        throw 'UDP helper must reside on a local drive.'
    }
    $inspect = {
        $candidate = $driveRoot
        $rootInfo = Get-Item -LiteralPath $candidate -Force
        if (-not $rootInfo.PSIsContainer -or
            ($rootInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'UDP helper directory chain must not contain reparse points.'
        }
        for ($index = 0; $index -lt $parts.Count; $index += 1) {
            $candidate = Join-Path $candidate $parts[$index]
            $info = Get-Item -LiteralPath $candidate -Force
            if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                ($index -lt $parts.Count - 1 -and -not $info.PSIsContainer)) {
                throw 'UDP helper path must not traverse links or non-directory components.'
            }
        }
        if ($info.PSIsContainer -or $info.Length -le 0) {
            throw 'UDP helper must be a nonempty regular file.'
        }
        return $info
    }
    $before = & $inspect
    # Deny writes and replacement while hashing. CMake independently rechecks
    # the same caller-supplied digest before binding and packaging the helper.
    $stream = [IO.File]::Open($fullPath, [IO.FileMode]::Open,
        [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $actual = ([BitConverter]::ToString($sha256.ComputeHash($stream)) -replace '-', '').ToLowerInvariant()
        $after = & $inspect
        if ($before.Length -ne $after.Length -or $after.Length -ne $stream.Length -or
            $before.LastWriteTimeUtc -ne $after.LastWriteTimeUtc -or
            $before.CreationTimeUtc -ne $after.CreationTimeUtc) {
            throw 'UDP helper changed during validation.'
        }
        if ($actual -cne $ExpectedSha256.ToLowerInvariant()) {
            throw 'UDP helper bytes do not match the independent SHA-256.'
        }
    }
    finally {
        $sha256.Dispose()
        $stream.Dispose()
    }
    return $fullPath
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

function Test-Python3Executable {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $false
    }
    try {
        $versionOutput = & $Path --version 2>&1 | Out-String
        return $LASTEXITCODE -eq 0 -and
            $versionOutput.Trim() -match '^Python 3\.'
    }
    catch {
        return $false
    }
}

function New-DeterministicZip {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot,

        [Parameter(Mandatory = $true)]
        [string] $DestinationPath,

        [Parameter(Mandatory = $true)]
        [DateTimeOffset] $Timestamp
    )

    $source = (Resolve-Path -LiteralPath $SourceRoot).Path
    if (Test-Path -LiteralPath $DestinationPath -PathType Leaf) {
        Remove-Item -LiteralPath $DestinationPath -Force
    }
    Add-Type -AssemblyName System.IO.Compression
    $destination = [IO.File]::Open(
        $DestinationPath,
        [IO.FileMode]::CreateNew,
        [IO.FileAccess]::ReadWrite,
        [IO.FileShare]::None)
    try {
        $archive = [IO.Compression.ZipArchive]::new(
            $destination,
            [IO.Compression.ZipArchiveMode]::Create,
            $false)
        try {
            $files = @(Get-ChildItem -LiteralPath $source -File -Recurse |
                Sort-Object FullName)
            foreach ($file in $files) {
                $relative = $file.FullName.Substring($source.Length + 1).
                    Replace('\', '/')
                $entry = $archive.CreateEntry(
                    $relative,
                    [IO.Compression.CompressionLevel]::Optimal)
                $entry.LastWriteTime = $Timestamp
                $entryStream = $entry.Open()
                $inputStream = [IO.File]::OpenRead($file.FullName)
                try {
                    $inputStream.CopyTo($entryStream)
                }
                finally {
                    $inputStream.Dispose()
                    $entryStream.Dispose()
                }
            }
        }
        finally {
            $archive.Dispose()
        }
    }
    finally {
        $destination.Dispose()
    }
}

function Assert-SafeCmdValue {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Value,

        [Parameter(Mandatory = $true)]
        [string] $Description
    )

    if ($Value.IndexOfAny([char[]]@('"', '!')) -ge 0) {
        throw "$Description contains a character that cannot be passed safely to cmd.exe: '$Value'."
    }
}

function Invoke-CmdCommandList {
    param(
        [Parameter(Mandatory = $true)]
        [string[]] $Commands,

        [Parameter(Mandatory = $true)]
        [string] $WorkingDirectory,

        [Parameter(Mandatory = $true)]
        [string] $Description
    )

    [int] $exitCode = -1
    Push-Location $WorkingDirectory
    try {
        # PowerShell 5 surfaces native stderr as ErrorRecord objects. Merge it
        # into stdout so diagnostics stay complete and the native exit code is
        # the single source of truth for the workflow result.
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & cmd.exe /d /v:on /s /c ($Commands -join ' && ') 2>&1 |
                ForEach-Object { $_.ToString() }
            $exitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
    }
    finally {
        Pop-Location
    }

    if ($exitCode -ne 0) {
        throw "$Description failed with exit code $exitCode."
    }
}

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$QtRoot = Resolve-RequiredDirectory -Path $QtRoot -Description 'Qt root'
$VcpkgRoot = Resolve-RequiredDirectory -Path $VcpkgRoot `
    -Description 'vcpkg root'

$null = Resolve-RequiredFile `
    -Path (Join-Path $QtRoot 'lib\cmake\Qt6\Qt6Config.cmake') `
    -Description 'Qt CMake package'
$null = Resolve-RequiredFile `
    -Path (Join-Path $VcpkgRoot 'scripts\buildsystems\vcpkg.cmake') `
    -Description 'vcpkg toolchain'

$qtInstallRoot = Split-Path -Parent (Split-Path -Parent $QtRoot)
$ninjaDirectory = Resolve-RequiredDirectory `
    -Path (Join-Path $qtInstallRoot 'Tools\Ninja') `
    -Description 'Qt Ninja'
$null = Resolve-RequiredFile `
    -Path (Join-Path $ninjaDirectory 'ninja.exe') -Description 'Ninja'

if ($PythonExecutable) {
    $PythonExecutable = Resolve-RequiredFile $PythonExecutable 'Python 3'
}
else {
    foreach ($candidateName in @('py.exe', 'python3.exe', 'python.exe', 'python')) {
        $pythonCommand = Get-Command $candidateName -CommandType Application `
            -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($pythonCommand -and
            (Test-Python3Executable -Path $pythonCommand.Source)) {
            $PythonExecutable = $pythonCommand.Source
            break
        }
    }
}
if (-not $PythonExecutable -or
    -not (Test-Python3Executable -Path $PythonExecutable)) {
    throw 'A working Python 3 executable is required.'
}

if (-not $VisualStudioDevCmd) {
    $programFilesX86 = [Environment]::GetFolderPath(
        [Environment+SpecialFolder]::ProgramFilesX86)
    $vswhere = Resolve-RequiredFile `
        -Path (Join-Path $programFilesX86 `
            'Microsoft Visual Studio\Installer\vswhere.exe') `
        -Description 'vswhere'
    $installationPath = & $vswhere -latest -products '*' `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
        -property installationPath | Select-Object -First 1
    if (-not $installationPath) {
        throw 'No Visual Studio installation with the x64 C++ toolchain was found.'
    }
    $VisualStudioDevCmd = Join-Path $installationPath.Trim() `
        'Common7\Tools\VsDevCmd.bat'
}
$VisualStudioDevCmd = Resolve-RequiredFile -Path $VisualStudioDevCmd `
    -Description 'Visual Studio developer command script'

$downloader = Resolve-RequiredFile `
    -Path (Join-Path $PSScriptRoot 'download-vcpkg-github-asset.ps1') `
    -Description 'verified vcpkg downloader'

if ($WireGuardNtLibrary) {
    $WireGuardNtLibrary = Resolve-RequiredFile `
        -Path $WireGuardNtLibrary -Description 'WireGuardNT library'
    $WireGuardNtManifest = Resolve-RequiredFile `
        -Path $WireGuardNtManifest -Description 'WireGuardNT manifest'
}
if ($AmneziaWireGuardTunnelLibrary) {
    $AmneziaWireGuardTunnelLibrary = Resolve-RequiredFile `
        -Path $AmneziaWireGuardTunnelLibrary `
        -Description 'AmneziaWireGuard tunnel library'
    $AmneziaWireGuardTunnelManifest = Resolve-RequiredFile `
        -Path $AmneziaWireGuardTunnelManifest `
        -Description 'AmneziaWireGuard tunnel manifest'
}
if ($Hysteria2Executable) {
    $Hysteria2Executable = Resolve-RequiredFile `
        -Path $Hysteria2Executable `
        -Description 'Hysteria2 executable'
    $Hysteria2Manifest = Resolve-RequiredFile `
        -Path $Hysteria2Manifest `
        -Description 'Hysteria2 manifest'
}
if ($XrayExecutable) {
    $XrayExecutable = Resolve-RequiredFile `
        -Path $XrayExecutable `
        -Description 'Xray executable'
    $XrayManifest = Resolve-RequiredFile `
        -Path $XrayManifest `
        -Description 'Xray manifest'
}
if ($OpenVpnInstaller) {
    $OpenVpnInstaller = Resolve-RequiredFile `
        -Path $OpenVpnInstaller `
        -Description 'OpenVPN installer'
    $OpenVpnManifest = Resolve-RequiredFile `
        -Path $OpenVpnManifest `
        -Description 'OpenVPN manifest'
}
if ($SignedAgentExecutable) {
    $SignedAgentExecutable = Resolve-RequiredFile `
        -Path $SignedAgentExecutable `
        -Description 'pre-signed privileged-agent executable'
    $signedAgentHash = (Get-FileHash -LiteralPath $SignedAgentExecutable `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($AgentExpectedSha256)) {
        $AgentExpectedSha256 = $signedAgentHash
    }
    elseif ($signedAgentHash -cne $AgentExpectedSha256.ToLowerInvariant()) {
        throw 'Pre-signed privileged-agent SHA-256 must equal the client identity pin.'
    }
    if ($OwnReleaseProfile -ceq 'signed-own-release') {
    $signedAgentSignature = Get-AuthenticodeSignature `
        -LiteralPath $SignedAgentExecutable
    if ($signedAgentSignature.Status.ToString() -cne 'Valid' -or
        $signedAgentSignature.SignatureType.ToString() -cne 'Authenticode' -or
        $null -eq $signedAgentSignature.SignerCertificate -or
        $null -eq $signedAgentSignature.TimeStamperCertificate -or
        (Get-CertificateSha256 $signedAgentSignature.SignerCertificate) -cne
            $ExpectedAgentSigningCertificateSha256.ToLowerInvariant()) {
        throw 'Pre-signed privileged agent failed the exact Authenticode identity/timestamp gate.'
    }
    }
}
if ($ClientApiCaPemFile) {
    $ClientApiCaPemFile = Resolve-RequiredFile `
        -Path $ClientApiCaPemFile -Description 'Client API CA certificate'
}
if ($ClientApiTransport -ceq 'http3-udp') {
    $ClientApiUdpHelperExecutable = Resolve-ClientApiUdpHelper `
        -Path $ClientApiUdpHelperExecutable -ExpectedSha256 $ClientApiUdpHelperSha256
}

$cmdValues = [ordered]@{
    'Qt root' = $QtRoot
    'vcpkg root' = $VcpkgRoot
    'Ninja directory' = $ninjaDirectory
    'Python executable' = $PythonExecutable
    'Visual Studio developer command script' = $VisualStudioDevCmd
    'verified vcpkg downloader' = $downloader
}
if ($WireGuardNtLibrary) {
    $cmdValues['WireGuardNT library'] = $WireGuardNtLibrary
    $cmdValues['WireGuardNT manifest'] = $WireGuardNtManifest
}
if ($AmneziaWireGuardTunnelLibrary) {
    $cmdValues['AmneziaWireGuard tunnel library'] =
        $AmneziaWireGuardTunnelLibrary
    $cmdValues['AmneziaWireGuard tunnel manifest'] =
        $AmneziaWireGuardTunnelManifest
}
if ($Hysteria2Executable) {
    $cmdValues['Hysteria2 executable'] = $Hysteria2Executable
    $cmdValues['Hysteria2 manifest'] = $Hysteria2Manifest
}
if ($XrayExecutable) {
    $cmdValues['Xray executable'] = $XrayExecutable
    $cmdValues['Xray manifest'] = $XrayManifest
}
if ($OpenVpnInstaller) {
    $cmdValues['OpenVPN installer'] = $OpenVpnInstaller
    $cmdValues['OpenVPN manifest'] = $OpenVpnManifest
}
if ($SignedAgentExecutable) {
    $cmdValues['pre-signed privileged-agent executable'] =
        $SignedAgentExecutable
    $cmdValues['agent signer certificate SHA-256'] =
        $ExpectedAgentSigningCertificateSha256
}
$cmdValues['own release profile'] = $OwnReleaseProfile
$cmdValues['update current key id'] = $UpdateCurrentKeyId
$cmdValues['update current public key'] = $UpdateCurrentPublicKey
$cmdValues['update next key id'] = $UpdateNextKeyId
$cmdValues['update next public key'] = $UpdateNextPublicKey
$cmdValues['update channel'] = $UpdateChannel
$cmdValues['fixed verifier path'] = $FixedUpdateVerifier
$cmdValues['fixed verifier byte pin'] = $FixedUpdateVerifierSha256
if ($ProductionRuntime) {
    $cmdValues['Client API transport'] = $ClientApiTransport
    if ($ClientApiTransport -ceq 'http3-udp') {
        $cmdValues['Client API UDP helper executable'] = $ClientApiUdpHelperExecutable
        $cmdValues['Client API UDP helper SHA-256'] = $ClientApiUdpHelperSha256
    }
    if ($ClientApiCaPemFile) {
        $cmdValues['Client API CA certificate'] = $ClientApiCaPemFile
    }
    $cmdValues['manifest signing key id'] = $ManifestSigningKeyId
    $cmdValues['manifest signing public key'] = $ManifestSigningPublicKeyHex
    if ($ManifestNextSigningKeyId) {
        $cmdValues['next manifest signing key id'] = $ManifestNextSigningKeyId
        $cmdValues['next manifest signing public key'] = $ManifestNextSigningPublicKeyHex
    }
    if (-not $deriveUnsignedAgentHash) {
        $cmdValues['privileged-agent SHA-256'] = $AgentExpectedSha256
    }
    $cmdValues['installer-owned adapter GUID'] = $AgentAdapterGuid
}
foreach ($entry in $cmdValues.GetEnumerator()) {
    Assert-SafeCmdValue -Value $entry.Value -Description $entry.Key
}

$tempRoot = Join-Path $repoRoot 'out\.codex-tmp\windows-desktop-workflow'
$binaryCache = Join-Path $repoRoot 'out\vcpkg-cache-pinned'
$downloads = Join-Path $repoRoot 'out\vcpkg-downloads-pinned'
New-Item -ItemType Directory -Force -Path $tempRoot, $binaryCache, $downloads |
    Out-Null

$env:TEMP = $tempRoot
$env:TMP = $tempRoot
$env:VCPKG_DEFAULT_BINARY_CACHE = $binaryCache
$env:VCPKG_DOWNLOADS = $downloads
# Qt's rcc and CPack both honor this standard reproducible-build timestamp.
# Keep it aligned with the checked-in desktop Release presets and only advance
# it intentionally as part of release metadata maintenance.
$env:SOURCE_DATE_EPOCH = '1786233600'
$env:X_VCPKG_ASSET_SOURCES =
    'x-script,powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{0}" -Url {{url}} -Destination {{dst}} -PythonExecutable "{1}";x-block-origin' -f `
        $downloader, $PythonExecutable

$baseCommands = @(
    ('call "' + $VisualStudioDevCmd + '" -arch=x64 -host_arch=x64')
    ('set "VCPKG_ROOT=' + $VcpkgRoot + '"')
    ('set "QT_ROOT=' + $QtRoot + '"')
)
# Delayed expansion is required here. Using %PATH% would expand before
# VsDevCmd runs and would silently discard the MSVC compiler paths it adds.
$baseCommands +=
    'set "PATH=' + $ninjaDirectory + ';' + $QtRoot + '\bin;!PATH!"'

function New-ProductionConfigureCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string] $ExpectedAgentSha256,

        [bool] $UseFresh = $false,
        [ValidateSet('signed-own-release', 'unsigned-own-release')]
        [string] $OwnReleaseProfile = 'signed-own-release',
        [string] $UpdateCurrentKeyId = '',
        [string] $UpdateCurrentPublicKey = '',
        [string] $UpdateNextKeyId = '',
        [string] $UpdateNextPublicKey = '',
        [string] $UpdateChannel = 'canary',
        [string] $FixedUpdateVerifier = '',
        [string] $FixedUpdateVerifierSha256 = ''
    )

    $spkiPin = Get-Variable ClientApiTlsSpkiSha256 -ValueOnly -ErrorAction Ignore
    $productionConfigure = 'cmake --preset desktop-windows-release'
    if ($UseFresh) {
        $productionConfigure += ' --fresh'
    }
    $productionConfigure +=
        ' -DDEVOUR_ENABLE_DEMO_MODE=OFF' +
        ' -DDEVOUR_ENABLE_CLIENT_LIFECYCLE=ON' +
        ' -DDEVOUR_ENABLE_WINDOWS_AGENT_IPC=ON' +
        ' -DDEVOUR_REQUIRE_PRODUCTION_RUNTIME=ON' +
        ' -DDEVOUR_CLIENT_API_TRANSPORT="' + $ClientApiTransport + '"' +
        ' -DDEVOUR_CLIENT_API_TLS_TRUST_MODE="' + $ClientApiTlsTrustMode + '"' +
        ' -DDEVOUR_CLIENT_API_TLS_LEAF_SHA256="' + $ClientApiTlsLeafSha256 + '"' +
        ' -DDEVOUR_CLIENT_API_TLS_SPKI_SHA256="' + $spkiPin + '"' +
        ' -DDEVOUR_CLIENT_API_CA_PEM_FILE="' + $ClientApiCaPemFile + '"' +
        ' -DDEVOUR_CLIENT_API_UDP_HELPER_EXECUTABLE="' + $ClientApiUdpHelperExecutable + '"' +
        ' -DDEVOUR_CLIENT_API_UDP_HELPER_SHA256="' + $ClientApiUdpHelperSha256 + '"' +
        ' -DDEVOUR_MANIFEST_SIGNING_KEY_ID="' + $ManifestSigningKeyId + '"' +
        ' -DDEVOUR_OWN_RELEASE_PROFILE="' + $OwnReleaseProfile + '"' +
        ' -DDEVOUR_UPDATE_CURRENT_KEY_ID="' + $UpdateCurrentKeyId + '"' +
        ' -DDEVOUR_UPDATE_CURRENT_PUBLIC_KEY="' + $UpdateCurrentPublicKey + '"' +
        ' -DDEVOUR_UPDATE_NEXT_KEY_ID="' + $UpdateNextKeyId + '"' +
        ' -DDEVOUR_UPDATE_NEXT_PUBLIC_KEY="' + $UpdateNextPublicKey + '"' +
        ' -DDEVOUR_UPDATE_CHANNEL="' + $UpdateChannel + '"' +
        ' -DDEVOUR_WINDOWS_PACKAGED_UPDATE_VERIFIER="' + $FixedUpdateVerifier + '"' +
        ' -DDEVOUR_WINDOWS_UPDATE_VERIFIER_EXPECTED_SHA256="' + $FixedUpdateVerifierSha256 + '"' +
        ' -DDEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX="' +
        $ManifestSigningPublicKeyHex + '"' +
        ' -DDEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID="' + $ManifestNextSigningKeyId + '"' +
        ' -DDEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX="' +
        $ManifestNextSigningPublicKeyHex + '"' +
        ' -DDEVOUR_WINDOWS_AGENT_EXPECTED_SHA256="' +
        $ExpectedAgentSha256 + '"' +
        ' -DDEVOUR_WINDOWS_AGENT_ADAPTER_GUID="' + $AgentAdapterGuid + '"' +
        ' -DDEVOUR_WINDOWS_WIREGUARDNT_LIBRARY="' +
        $WireGuardNtLibrary + '"' +
        ' -DDEVOUR_WINDOWS_WIREGUARDNT_MANIFEST="' +
        $WireGuardNtManifest + '"' +
        ' -DDEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY="' +
        $AmneziaWireGuardTunnelLibrary + '"' +
        ' -DDEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_MANIFEST="' +
        $AmneziaWireGuardTunnelManifest + '"' +
        ' -DDEVOUR_WINDOWS_HYSTERIA_EXECUTABLE="' +
        $Hysteria2Executable + '"' +
        ' -DDEVOUR_WINDOWS_HYSTERIA_MANIFEST="' +
        $Hysteria2Manifest + '"' +
        ' -DDEVOUR_WINDOWS_XRAY_EXECUTABLE="' + $XrayExecutable + '"' +
        ' -DDEVOUR_WINDOWS_XRAY_MANIFEST="' + $XrayManifest + '"' +
        ' -DDEVOUR_WINDOWS_OPENVPN_INSTALLER="' + $OpenVpnInstaller + '"' +
        ' -DDEVOUR_WINDOWS_OPENVPN_MANIFEST="' + $OpenVpnManifest + '"'
    if ($SignedAgentExecutable) {
        $productionConfigure +=
            ' -DDEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE="' +
            $SignedAgentExecutable + '"' +
            ' -DDEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256="' +
            $ExpectedAgentSigningCertificateSha256 + '"'
    }
    return $productionConfigure
}

function New-ProductionHandoffArguments {
    param([Parameter(Mandatory = $true)][string] $PackageRoot)

    $handoffArguments = [System.Collections.Generic.List[string]]::new()
    foreach ($argument in @('-B', (Join-Path $repoRoot 'scripts/verify-production-handoff.py'),
            '--package-root', $PackageRoot)) {
        $handoffArguments.Add($argument)
    }
    foreach ($argument in @('--expected-current-key-id', $ManifestSigningKeyId,
            '--expected-current-public-key-hex', $ManifestSigningPublicKeyHex)) {
        $handoffArguments.Add($argument)
    }
    if ($ManifestNextSigningKeyId -or $ManifestNextSigningPublicKeyHex) {
        foreach ($argument in @('--expected-next-key-id', $ManifestNextSigningKeyId,
                '--expected-next-public-key-hex', $ManifestNextSigningPublicKeyHex)) {
            $handoffArguments.Add($argument)
        }
    }
    $handoffArguments.Add('--expected-api-transport')
    $handoffArguments.Add($ClientApiTransport)
    $handoffArguments.Add('--expected-tls-trust-mode')
    $handoffArguments.Add($ClientApiTlsTrustMode)
    if ($ClientApiTlsTrustMode -ceq 'leaf-sha256') {
        $handoffArguments.Add('--expected-tls-leaf-sha256')
        $handoffArguments.Add($ClientApiTlsLeafSha256)
    }
    $spkiPin = Get-Variable ClientApiTlsSpkiSha256 -ValueOnly -ErrorAction Ignore
    if ($spkiPin) {
        $handoffArguments.Add('--expected-tls-spki-sha256')
        $handoffArguments.Add($spkiPin)
    }
    $handoffArguments.Add('--expected-adapter-guid')
    $handoffArguments.Add($AgentAdapterGuid)
    if ($ClientApiTransport -ceq 'http3-udp') {
        $handoffArguments.Add('--expected-udp-helper-sha256')
        $handoffArguments.Add($ClientApiUdpHelperSha256)
    }
    return $handoffArguments.ToArray()
}

if ($deriveUnsignedAgentHash) {
    # Build the unsigned seed agent before binding its exact bytes into the
    # client. Requiring a caller-provided hash here made every ordinary source
    # change capable of producing a green build whose GUI rejected its newly
    # rebuilt agent. The placeholder is used only for the seed configure; the
    # complete workflow and package run only after the real hash is configured.
    $seedCommands = [System.Collections.Generic.List[string]]::new()
    foreach ($command in $baseCommands) {
        $seedCommands.Add($command)
    }
    $seedCommands.Add((New-ProductionConfigureCommand `
        -ExpectedAgentSha256 ('0' * 64) -UseFresh:$Fresh `
        -OwnReleaseProfile $OwnReleaseProfile -UpdateCurrentKeyId $UpdateCurrentKeyId `
        -UpdateCurrentPublicKey $UpdateCurrentPublicKey -UpdateNextKeyId $UpdateNextKeyId `
        -UpdateNextPublicKey $UpdateNextPublicKey -UpdateChannel $UpdateChannel `
        -FixedUpdateVerifier $FixedUpdateVerifier -FixedUpdateVerifierSha256 $FixedUpdateVerifierSha256))
    $seedCommands.Add(
        'cmake --build --preset desktop-windows-release --target devour-vpn-agent')
    Invoke-CmdCommandList -Commands $seedCommands.ToArray() `
        -WorkingDirectory $repoRoot `
        -Description 'Windows privileged-agent seed build'

    $seedAgent = Resolve-RequiredFile `
        -Path (Join-Path $repoRoot `
            'out\build\desktop-windows-release\devour-vpn-agent.exe') `
        -Description 'fresh Windows privileged-agent seed'
    $AgentExpectedSha256 = (Get-FileHash -LiteralPath $seedAgent `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-SafeCmdValue -Value $AgentExpectedSha256 `
        -Description 'derived privileged-agent SHA-256'
    Write-Host "Derived current privileged-agent SHA-256: $AgentExpectedSha256"
}

$commands = [System.Collections.Generic.List[string]]::new()
foreach ($command in $baseCommands) {
    $commands.Add($command)
}
if ($ProductionRuntime) {
    $commands.Add((New-ProductionConfigureCommand `
        -ExpectedAgentSha256 $AgentExpectedSha256 `
        -UseFresh:($Fresh -and -not $deriveUnsignedAgentHash) `
        -OwnReleaseProfile $OwnReleaseProfile -UpdateCurrentKeyId $UpdateCurrentKeyId `
        -UpdateCurrentPublicKey $UpdateCurrentPublicKey -UpdateNextKeyId $UpdateNextKeyId `
        -UpdateNextPublicKey $UpdateNextPublicKey -UpdateChannel $UpdateChannel `
        -FixedUpdateVerifier $FixedUpdateVerifier -FixedUpdateVerifierSha256 $FixedUpdateVerifierSha256))
    $commands.Add('cmake --workflow --preset desktop-windows-verify')
    if ($Package) {
        $commands.Add('cpack --preset desktop-windows-release')
    }
}
elseif ($NoDemoContract) {
    if ($Fresh) {
        $commands.Add(
            'cmake --preset desktop-windows-no-demo-contract --fresh')
    }
    $commands.Add('cmake --preset desktop-windows-no-demo-contract' +
        ' -DDEVOUR_CLIENT_API_TRANSPORT="https-tcp"' +
        ' -DDEVOUR_CLIENT_API_TLS_TRUST_MODE="ca"' +
        ' -DDEVOUR_CLIENT_API_TLS_LEAF_SHA256=""' +
        ' -DDEVOUR_CLIENT_API_TLS_SPKI_SHA256=""' +
        ' -DDEVOUR_CLIENT_API_UDP_HELPER_EXECUTABLE=""' +
        ' -DDEVOUR_CLIENT_API_UDP_HELPER_SHA256=""')
    $commands.Add('cmake --build --preset desktop-windows-no-demo-contract')
}
else {
    if ($Fresh) {
        $commands.Add('cmake --preset desktop-windows-release --fresh')
    }
    # A non-production run must not inherit UDP/helper cache entries from an
    # earlier configured release in the same build directory.
    $commands.Add('cmake --preset desktop-windows-release' +
        ' -DDEVOUR_CLIENT_API_TRANSPORT="https-tcp"' +
        ' -DDEVOUR_CLIENT_API_TLS_TRUST_MODE="ca"' +
        ' -DDEVOUR_CLIENT_API_TLS_LEAF_SHA256=""' +
        ' -DDEVOUR_CLIENT_API_TLS_SPKI_SHA256=""' +
        ' -DDEVOUR_CLIENT_API_UDP_HELPER_EXECUTABLE=""' +
        ' -DDEVOUR_CLIENT_API_UDP_HELPER_SHA256=""')
    if ($WireGuardNtLibrary -or $AmneziaWireGuardTunnelLibrary -or
        $Hysteria2Executable -or
        $XrayExecutable -or $OpenVpnInstaller) {
        $candidateConfigure = 'cmake --preset desktop-windows-release'
        if ($WireGuardNtLibrary) {
            $candidateConfigure +=
                ' -DDEVOUR_WINDOWS_WIREGUARDNT_LIBRARY="' +
                $WireGuardNtLibrary + '"' +
                ' -DDEVOUR_WINDOWS_WIREGUARDNT_MANIFEST="' +
                $WireGuardNtManifest + '"'
        }
        if ($AmneziaWireGuardTunnelLibrary) {
            $candidateConfigure +=
                ' -DDEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY="' +
                $AmneziaWireGuardTunnelLibrary + '"' +
                ' -DDEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_MANIFEST="' +
                $AmneziaWireGuardTunnelManifest + '"'
        }
        if ($Hysteria2Executable) {
            $candidateConfigure +=
                ' -DDEVOUR_WINDOWS_HYSTERIA_EXECUTABLE="' +
                $Hysteria2Executable + '"' +
                ' -DDEVOUR_WINDOWS_HYSTERIA_MANIFEST="' +
                $Hysteria2Manifest + '"'
        }
        if ($XrayExecutable) {
            $candidateConfigure +=
                ' -DDEVOUR_WINDOWS_XRAY_EXECUTABLE="' +
                $XrayExecutable + '"' +
                ' -DDEVOUR_WINDOWS_XRAY_MANIFEST="' +
                $XrayManifest + '"'
        }
        if ($OpenVpnInstaller) {
            $candidateConfigure +=
                ' -DDEVOUR_WINDOWS_OPENVPN_INSTALLER="' +
                $OpenVpnInstaller + '"' +
                ' -DDEVOUR_WINDOWS_OPENVPN_MANIFEST="' +
                $OpenVpnManifest + '"'
        }
        $commands.Add($candidateConfigure)
    }
    $commands.Add('cmake --workflow --preset desktop-windows-verify')
    if ($Package) {
        $commands.Add('cpack --preset desktop-windows-release')
    }
}

Invoke-CmdCommandList -Commands $commands.ToArray() `
    -WorkingDirectory $repoRoot `
    -Description 'Windows desktop verification workflow'

if ($NoDemoContract) {
    $contractRoot = Join-Path $repoRoot `
        'out\build\desktop-windows-no-demo-contract'
    $linkGraph = Resolve-RequiredFile `
        -Path (Join-Path $contractRoot 'build.ninja') `
        -Description 'no-demo Ninja link graph'
    $linkGraphContents = Get-Content -LiteralPath $linkGraph -Raw
    if ($linkGraphContents -match 'devour_fake_agent') {
        throw 'No-demo application link graph still contains devour_fake_agent.'
    }
    $contractExecutable = Resolve-RequiredFile `
        -Path (Join-Path $contractRoot 'Devour.exe') `
        -Description 'no-demo Devour executable'
    $statusTranscriptPath = Join-Path $contractRoot 'no-demo-status.txt'
    if (Test-Path -LiteralPath $statusTranscriptPath -PathType Leaf) {
        Remove-Item -LiteralPath $statusTranscriptPath -Force
    }
    $previousTranscriptPath = [Environment]::GetEnvironmentVariable(
        'DEVOUR_CLI_TRANSCRIPT_PATH',
        'Process')
    $previousProcessPath = $env:PATH
    try {
        [Environment]::SetEnvironmentVariable(
            'DEVOUR_CLI_TRANSCRIPT_PATH',
            $statusTranscriptPath,
            'Process')
        $env:PATH = (Join-Path $QtRoot 'bin') + ';' + $previousProcessPath
        $statusProcess = Start-Process `
            -FilePath $contractExecutable `
            -ArgumentList '--status' `
            -PassThru `
            -Wait `
            -WindowStyle Hidden
        $statusExitCode = $statusProcess.ExitCode
    }
    finally {
        $env:PATH = $previousProcessPath
        [Environment]::SetEnvironmentVariable(
            'DEVOUR_CLI_TRANSCRIPT_PATH',
            $previousTranscriptPath,
            'Process')
    }
    if ($statusExitCode -ne 0) {
        throw "No-demo Devour --status failed with exit code $statusExitCode."
    }
    $statusTranscriptFile = Resolve-RequiredFile `
        -Path $statusTranscriptPath `
        -Description 'no-demo CLI transcript'
    $statusTranscript = Get-Content -LiteralPath $statusTranscriptFile -Raw
    if ($statusTranscript -notmatch 'demo mode:\s+no' -or
        $statusTranscript -notmatch 'can start:\s+no') {
        throw "No-demo runtime did not fail closed: $statusTranscript"
    }
    Write-Host 'Windows no-demo application contract PASS.'
}

if ($Package) {
    $buildRoot = Join-Path $repoRoot 'out\build\desktop-windows-release'
    $cpackConfig = Resolve-RequiredFile `
        -Path (Join-Path $buildRoot 'CPackConfig.cmake') `
        -Description 'generated CPack configuration'
    $cpackContents = Get-Content -LiteralPath $cpackConfig -Raw
    if ($cpackContents -notmatch
        'set\(CPACK_PACKAGE_FILE_NAME "([A-Za-z0-9._-]+)"\)') {
        throw 'Generated CPack configuration has no safe package file name.'
    }
    $packageBaseName = $Matches[1]
    $archive = Resolve-RequiredFile `
        -Path (Join-Path $buildRoot ($packageBaseName + '.zip')) `
        -Description 'Windows desktop ZIP'

    $symbolRoot = Join-Path $buildRoot 'symbols'
    $symbolStage = Join-Path $buildRoot 'symbol-package-stage'
    if (Test-Path -LiteralPath $symbolStage) {
        Remove-Item -LiteralPath $symbolStage -Recurse -Force
    }
    New-Item -ItemType Directory -Path $symbolStage | Out-Null
    $symbolEntries = [System.Collections.Generic.List[object]]::new()
    foreach ($symbolContract in @(
            @{
                Binary = (Join-Path $buildRoot 'Devour.exe')
                Symbol = (Join-Path $symbolRoot 'Devour.pdb')
            },
            @{
                Binary = (Join-Path $buildRoot 'devour-vpn-agent.exe')
                Symbol = (Join-Path $symbolRoot 'devour-vpn-agent.pdb')
            })) {
        $binaryPath = Resolve-RequiredFile -Path $symbolContract.Binary `
            -Description 'first-party Windows Release binary'
        $symbolPath = Resolve-RequiredFile -Path $symbolContract.Symbol `
            -Description 'first-party Windows Release PDB'
        $symbolStream = [IO.File]::OpenRead($symbolPath)
        try {
            $headerBytes = [byte[]]::new(32)
            $headerLength = $symbolStream.Read($headerBytes, 0, 32)
        }
        finally {
            $symbolStream.Dispose()
        }
        if ($headerLength -ne 32 -or
            [Text.Encoding]::ASCII.GetString($headerBytes) -notmatch
                '^Microsoft C/C\+\+ MSF 7[.]00') {
            throw "Windows Release symbol is not a PDB 7.0 file: '$symbolPath'."
        }
        $symbolName = [IO.Path]::GetFileName($symbolPath)
        Copy-Item -LiteralPath $symbolPath `
            -Destination (Join-Path $symbolStage $symbolName)
        $symbolEntries.Add([ordered]@{
            binary = [IO.Path]::GetFileName($binaryPath)
            binarySha256 = (Get-FileHash -LiteralPath $binaryPath `
                -Algorithm SHA256).Hash.ToLowerInvariant()
            symbol = $symbolName
            symbolSha256 = (Get-FileHash -LiteralPath $symbolPath `
                -Algorithm SHA256).Hash.ToLowerInvariant()
        })
    }
    $symbolManifest = [ordered]@{
        schema = 'devour.release-symbols.v1'
        platform = 'windows'
        architecture = 'x86_64'
        format = 'PDB_7_0'
        coverage = 'FIRST_PARTY_EXECUTABLES_ONLY_EXTERNAL_ENGINE_SYMBOLS_NOT_INCLUDED'
        entries = @($symbolEntries)
    } | ConvertTo-Json -Depth 5
    $symbolManifestPath = Join-Path $symbolStage 'Devour.symbols.json'
    [IO.File]::WriteAllText(
        $symbolManifestPath,
        $symbolManifest + "`n",
        [Text.UTF8Encoding]::new($false))
    $symbolArchive = Join-Path $buildRoot ($packageBaseName + '.symbols.zip')
    $symbolTimestamp = [DateTimeOffset]::FromUnixTimeSeconds(
        [long]$env:SOURCE_DATE_EPOCH)
    New-DeterministicZip -SourceRoot $symbolStage `
        -DestinationPath $symbolArchive -Timestamp $symbolTimestamp
    $symbolArchive = Resolve-RequiredFile -Path $symbolArchive `
        -Description 'Windows Release symbol archive'
    $symbolArchiveHash = (Get-FileHash -LiteralPath $symbolArchive `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    $symbolSidecar = $symbolArchive + '.sha256'
    $symbolSidecarContents = $symbolArchiveHash + '  ' +
        [IO.Path]::GetFileName($symbolArchive) + "`n"
    [IO.File]::WriteAllText(
        $symbolSidecar,
        $symbolSidecarContents,
        [Text.UTF8Encoding]::new($false))

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($archive)
    try {
        $entryNames = @($zip.Entries | ForEach-Object {
            $_.FullName.Replace('\', '/')
        })
        foreach ($entryName in $entryNames) {
            if ($entryName.StartsWith('/') -or
                $entryName -match '^[A-Za-z]:' -or
                $entryName -match '(^|/)\.\.(/|$)') {
                throw "Windows ZIP contains an unsafe path: '$entryName'."
            }
        }

        $requiredPayload = @(
            '/LICENSE',
            '/NOTICE',
            '/Devour.spdx.json',
            '/Devour.release-materials.json',
            '/bin/Devour.exe',
            '/bin/devour-vpn-agent.exe',
            '/provision-agent.ps1'
        )
        if ($WireGuardNtLibrary) {
            $requiredPayload += @(
                '/bin/engines/wireguard/wireguard.dll',
                '/bin/engines/wireguard/wireguard-nt.manifest.json',
                '/bin/engines/wireguard/wireguard-nt-1.1.zip',
                '/bin/engines/wireguard/wireguard-nt-license.txt'
            )
        }
        if ($SignedAgentExecutable) {
            $requiredPayload += '/Devour.windows-agent-binding.json'
        }
        if ($AmneziaWireGuardTunnelLibrary) {
            $requiredPayload += @(
                '/bin/engines/amneziawg/tunnel.dll',
                '/bin/engines/amneziawg/tunnel.manifest.json',
                '/bin/engines/amneziawg/security.mod',
                '/bin/engines/amneziawg/security.sum',
                '/bin/engines/amneziawg/wintun-license.txt',
                '/bin/wintun.dll'
            )
        }
        if ($Hysteria2Executable) {
            $requiredPayload += @(
                '/bin/engines/hysteria2/hysteria.exe',
                '/bin/engines/hysteria2/hysteria.manifest.json',
                '/bin/engines/hysteria2/hysteria-license.md'
            )
        }
        if ($XrayExecutable) {
            $requiredPayload += @(
                '/bin/engines/xray/xray.exe',
                '/bin/engines/xray/wintun.dll',
                '/bin/engines/xray/xray.manifest.json',
                '/bin/engines/xray/xray-license.txt',
                '/bin/engines/xray/wintun-license.txt'
            )
        }
        if ($OpenVpnInstaller) {
            $requiredPayload += @(
                '/bin/engines/openvpn/OpenVPN-2.7.5-I001-amd64.msi',
                '/bin/engines/openvpn/openvpn.manifest.json',
                '/bin/engines/openvpn/openvpn-license.txt'
            )
        }
        # Compare package-root-relative paths exactly. A suffix match also hits
        # the bundled third-party notices (for example many */LICENSE files).
        $rootRelativeNames = @($entryNames | ForEach-Object {
            $separator = $_.IndexOf('/')
            if ($separator -lt 0) { '/' + $_ } else { $_.Substring($separator) }
        })
        foreach ($suffix in $requiredPayload) {
            $matches = @($rootRelativeNames | Where-Object { $_ -ceq $suffix })
            if ($matches.Count -ne 1) {
                throw "Windows ZIP requires '$suffix' exactly once; found $($matches.Count)."
            }
        }

        # Qt, its plugins/QML modules and the MSVC runtime are linked statically
        # into Devour.exe and the agent. A shared-Qt or windeployqt payload
        # leaking back into the package is a layout regression.
        $forbiddenRuntimeFileNames = @(
            'vc_redist.x64.exe',
            'dxcompiler.dll',
            'dxil.dll',
            'd3dcompiler_47.dll',
            'opengl32sw.dll',
            'icuuc.dll',
            'qt.conf',
            'qwindows.dll',
            'qschannelbackend.dll',
            # RAWG0006/RHY20004/RXRY0004 are built from third_party/ sources.
            # Upstream release archives (Xray-windows-64.zip carries the
            # upstream prebuilt xray.exe), source tarballs and dependency
            # patches must never ship again.
            'Xray-windows-64.zip',
            'Xray-windows-64.zip.dgst',
            'xray-core-v26.3.27.tar.gz',
            'hysteria-app-v2.12.1.tar.gz',
            'compress-v1.18.7.patch',
            'compress-v1.18.7-crypto-v0.56.0.patch'
        )
        $forbiddenPayload = @($entryNames | Where-Object {
            $leafName = ($_ -split '/')[-1]
            $forbiddenRuntimeFileNames -contains $leafName -or
            $_ -match '/engines/xray/go[.](mod|sum)$' -or
            $_ -match '/bin/Qt6[^/]*[.]dll$' -or
            $_ -match '/(plugins|qml)/' -or
            $_ -match '(^|/)qmltooling(/|$)' -or
            $_ -match '[.](pdb|debug|sym)$' -or
            $_ -match '[.]dSYM(/|$)'
        })
        if ($forbiddenPayload.Count -ne 0) {
            throw "Windows ZIP contains forbidden payload: $($forbiddenPayload -join ', ')."
        }

        $expectedTimestamp = [DateTimeOffset]::FromUnixTimeSeconds(
            [long]$env:SOURCE_DATE_EPOCH).UtcDateTime
        $badTimestamps = @($zip.Entries | Where-Object {
            $_.LastWriteTime.UtcDateTime -ne $expectedTimestamp
        })
        if ($badTimestamps.Count -ne 0) {
            throw "Windows ZIP has $($badTimestamps.Count) non-reproducible timestamps."
        }
    }
    finally {
        $zip.Dispose()
    }

    $smokeRoot = Join-Path $tempRoot 'package-smoke'
    if (-not $smokeRoot.StartsWith($tempRoot + [IO.Path]::DirectorySeparatorChar,
        [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to replace unsafe package smoke path '$smokeRoot'."
    }
    if (Test-Path -LiteralPath $smokeRoot) {
        Remove-Item -LiteralPath $smokeRoot -Recurse -Force
    }
    New-Item -ItemType Directory -Path $smokeRoot | Out-Null
    Expand-Archive -LiteralPath $archive -DestinationPath $smokeRoot
    $packagedExecutables = @(Get-ChildItem -LiteralPath $smokeRoot `
        -Filter Devour.exe -File -Recurse)
    if ($packagedExecutables.Count -ne 1) {
        throw "Extracted Windows ZIP requires one Devour.exe; found $($packagedExecutables.Count)."
    }
    if ($ProductionRuntime) {
        $packagedAgents = @(Get-ChildItem -LiteralPath $smokeRoot `
            -Filter devour-vpn-agent.exe -File -Recurse)
        if ($packagedAgents.Count -ne 1) {
            throw "Extracted Windows production ZIP requires one devour-vpn-agent.exe; found $($packagedAgents.Count)."
        }
        $packagedAgentHash = (Get-FileHash `
            -LiteralPath $packagedAgents[0].FullName -Algorithm SHA256).
            Hash.ToLowerInvariant()
        if ($packagedAgentHash -cne $AgentExpectedSha256.ToLowerInvariant()) {
            throw "Packaged Windows privileged-agent SHA-256 '$packagedAgentHash' does not match the application identity pin '$($AgentExpectedSha256.ToLowerInvariant())'."
        }
        if ($SignedAgentExecutable) {
            if ($OwnReleaseProfile -ceq 'signed-own-release') {
            $packagedAgentSignature = Get-AuthenticodeSignature `
                -LiteralPath $packagedAgents[0].FullName
            if ($packagedAgentSignature.Status.ToString() -cne 'Valid' -or
                $packagedAgentSignature.SignatureType.ToString() -cne
                    'Authenticode' -or
                $null -eq $packagedAgentSignature.SignerCertificate -or
                $null -eq $packagedAgentSignature.TimeStamperCertificate -or
                (Get-CertificateSha256 `
                    $packagedAgentSignature.SignerCertificate) -cne
                    $ExpectedAgentSigningCertificateSha256.ToLowerInvariant()) {
                throw 'Packaged Windows privileged agent failed the exact Authenticode identity/timestamp gate.'
            }
            }
            $bindingFiles = @(Get-ChildItem -LiteralPath $smokeRoot `
                -Filter Devour.windows-agent-binding.json -File -Recurse)
            if ($bindingFiles.Count -ne 1) {
                throw "Extracted Windows ZIP requires one signed-agent binding manifest; found $($bindingFiles.Count)."
            }
            $binding = Get-Content -LiteralPath $bindingFiles[0].FullName `
                -Raw -Encoding utf8 | ConvertFrom-Json
            $expectedBindingVerdict = if ($OwnReleaseProfile -ceq 'unsigned-own-release') { 'UNSIGNED_OWN_AGENT_BYTES_BOUND_OFFLINE_RELEASE_AUTHORITY_REQUIRED' } else { 'SIGNED_AGENT_BYTES_BOUND_NOT_INSTALLED_OR_LIVE_ACCEPTED' }
            if ($OwnReleaseProfile -ceq 'unsigned-own-release') {
                $fixedVerifiers = @(Get-ChildItem -LiteralPath $smokeRoot -Filter devour-update-verifier.exe -File -Recurse)
                if ($fixedVerifiers.Count -ne 1 -or
                    (Get-FileHash -LiteralPath $fixedVerifiers[0].FullName -Algorithm SHA256).Hash -ine $FixedUpdateVerifierSha256) { throw 'Unsigned own package lost fixed verifier authority pin.' }
            }
            if ($binding.schema -cne 'devour.windows-agent-binding.v1' -or
                $binding.agentPath -cne 'bin/devour-vpn-agent.exe' -or
                $binding.agentSha256 -cne $packagedAgentHash -or
                $binding.signerCertificateSha256 -cne
                    $ExpectedAgentSigningCertificateSha256.ToLowerInvariant() -or
                $binding.clientBinding -cne
                    'EXACT_AGENT_SHA256_COMPILED_INTO_CLIENT' -or
                $binding.verdict -cne $expectedBindingVerdict) {
                throw 'Packaged Windows signed-agent binding manifest is invalid.'
            }
            if ((Get-AsciiTokenCount -Path $packagedExecutables[0].FullName `
                    -Token $packagedAgentHash) -ne 1) {
                throw 'Packaged Windows client must embed the exact signed-agent SHA-256 once.'
            }
        }

        $releaseMetadataRoots = @(Get-ChildItem -LiteralPath $smokeRoot `
            -Filter Devour.spdx.json -File -Recurse)
        if ($releaseMetadataRoots.Count -ne 1) {
            throw "Extracted Windows production ZIP requires one Devour.spdx.json; found $($releaseMetadataRoots.Count)."
        }
        $metadataRoot = $releaseMetadataRoots[0].DirectoryName
        $publicConfigurationFiles = @(Get-ChildItem -LiteralPath $smokeRoot `
            -Filter Devour.client-public-configuration.json -File -Recurse)
        if ($publicConfigurationFiles.Count -ne 1 -or
            $publicConfigurationFiles[0].DirectoryName -cne $metadataRoot) {
            throw 'Extracted Windows production ZIP requires exactly one public configuration at its release metadata root.'
        }
        $handoffArguments = @(New-ProductionHandoffArguments -PackageRoot $metadataRoot)
        $handoffReport = @(& $PythonExecutable @handoffArguments)
        $handoffExitCode = $LASTEXITCODE
        $handoffReport | ForEach-Object { Write-Host $_ }
        if ($handoffExitCode -ne 0) {
            throw 'Packaged Windows production handoff preflight failed; public configuration or agent binding is not accepted.'
        }
        $sbom = Get-Content -LiteralPath $releaseMetadataRoots[0].FullName `
            -Raw -Encoding utf8 | ConvertFrom-Json
        if ($sbom.spdxVersion -cne 'SPDX-2.3' -or
            $sbom.dataLicense -cne 'CC0-1.0') {
            throw 'Packaged Windows SPDX document has an invalid schema header.'
        }
        $requiredSbomPackages = @(
            'Devour', 'Qt', 'OpenSSL', 'nlohmann-json',
            'WireGuardNT', 'AmneziaWG-Windows', 'Wintun', 'Hysteria2', 'Xray-core',
            'OpenVPN'
        )
        $sbomPackageNames = @($sbom.packages | ForEach-Object { $_.name })
        foreach ($packageName in $requiredSbomPackages) {
            if ($sbomPackageNames -cnotcontains $packageName) {
                throw "Packaged Windows SPDX document is missing '$packageName'."
            }
        }
        $materialsPath = Resolve-RequiredFile `
            -Path (Join-Path $metadataRoot 'Devour.release-materials.json') `
            -Description 'packaged Windows release-materials manifest'
        $materials = Get-Content -LiteralPath $materialsPath -Raw `
            -Encoding utf8 | ConvertFrom-Json
        if ($materials.schema -cne 'devour.release-materials.v1' -or
            -not $materials.productionRuntimeConfigured -or
            $materials.verdict -cne
                'UNSIGNED_BUILD_MATERIALS_NOT_SLSA_PROVENANCE_OR_RELEASE_SIGNATURE') {
            throw 'Packaged Windows release-materials manifest has an invalid contract.'
        }
        foreach ($materialName in @('LICENSE', 'NOTICE', 'Devour.spdx.json')) {
            $materialPath = Resolve-RequiredFile `
                -Path (Join-Path $metadataRoot $materialName) `
                -Description "packaged Windows $materialName"
            $actualMaterialHash = (Get-FileHash -LiteralPath $materialPath `
                -Algorithm SHA256).Hash.ToLowerInvariant()
            $expectedMaterialHash = $materials.materials.$materialName
            if ($actualMaterialHash -cne $expectedMaterialHash) {
                throw "Packaged Windows $materialName failed its release-materials SHA-256 gate."
            }
        }
    }

    if ($WireGuardNtLibrary) {
        $packagedWireGuardNt = @(Get-ChildItem -LiteralPath $smokeRoot `
            -Filter wireguard.dll -File -Recurse)
        if ($packagedWireGuardNt.Count -ne 1 -or
            (Split-Path -Leaf $packagedWireGuardNt[0].DirectoryName) -cne
                'wireguard') {
            throw "Extracted Windows ZIP requires one WireGuardNT wireguard.dll; found $($packagedWireGuardNt.Count)."
        }
        $wireGuardNtHash = (Get-FileHash `
            -LiteralPath $packagedWireGuardNt[0].FullName `
            -Algorithm SHA256).Hash.ToLowerInvariant()
        $wireGuardNtSignature = Get-AuthenticodeSignature `
            -LiteralPath $packagedWireGuardNt[0].FullName
        if ($packagedWireGuardNt[0].Length -ne 1352800 -or
            $wireGuardNtHash -cne
                'b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3' -or
            $wireGuardNtSignature.Status.ToString() -cne 'Valid' -or
            $wireGuardNtSignature.SignatureType.ToString() -cne
                'Authenticode' -or
            $null -eq $wireGuardNtSignature.SignerCertificate -or
            $null -eq $wireGuardNtSignature.TimeStamperCertificate -or
            (Get-CertificateSha256 `
                $wireGuardNtSignature.SignerCertificate) -cne
                'c73ffdc13cdb6a85737c68af91ad99c80150d4c09336f01f4d45b04e979b811e') {
            throw 'Packaged WireGuardNT DLL failed the exact RWGNT001 byte/hash/signer gate.'
        }
        $wireGuardNtRoot = $packagedWireGuardNt[0].DirectoryName
        $wireGuardNtArchive = Resolve-RequiredFile `
            -Path (Join-Path $wireGuardNtRoot 'wireguard-nt-1.1.zip') `
            -Description 'packaged WireGuardNT archive'
        $wireGuardNtLicense = Resolve-RequiredFile `
            -Path (Join-Path $wireGuardNtRoot 'wireguard-nt-license.txt') `
            -Description 'packaged WireGuardNT prebuilt-binary license'
        $wireGuardNtManifest = Resolve-RequiredFile `
            -Path (Join-Path $wireGuardNtRoot `
                'wireguard-nt.manifest.json') `
            -Description 'packaged WireGuardNT manifest'
        if ((Get-Item -LiteralPath $wireGuardNtArchive).Length -ne 1372955 -or
            (Get-FileHash -LiteralPath $wireGuardNtArchive -Algorithm SHA256).
                Hash.ToLowerInvariant() -cne
                'dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace' -or
            (Get-Item -LiteralPath $wireGuardNtLicense).Length -ne 5445 -or
            (Get-FileHash -LiteralPath $wireGuardNtLicense -Algorithm SHA256).
                Hash.ToLowerInvariant() -cne
                '899d95154986f755d02fea5da6781c6054c83f8b1d32bf28eadeb9fbce0e9003') {
            throw 'Packaged WireGuardNT archive/license failed the exact RWGNT001 gate.'
        }
        $manifestContract = Get-Content -LiteralPath $wireGuardNtManifest `
            -Raw -Encoding utf8 | ConvertFrom-Json
        if ($manifestContract.contract -cne 'RWGNT001' -or
            $manifestContract.version -cne '1.1' -or
            $manifestContract.librarySha256 -cne $wireGuardNtHash -or
            $manifestContract.archiveSha256 -cne
                'dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace' -or
            $manifestContract.signerCertificateSha256 -cne
                'c73ffdc13cdb6a85737c68af91ad99c80150d4c09336f01f4d45b04e979b811e' -or
            $manifestContract.packaging -cne
                'SIDE_BY_SIDE_NO_INSTALL_TIME_NETWORK' -or
            $manifestContract.acceptance -cne
                'UPSTREAM_SIGNED_ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED') {
            throw 'Packaged WireGuardNT manifest does not match the verified runtime or acceptance boundary.'
        }
    }

    if ($AmneziaWireGuardTunnelLibrary) {
        $packagedAmneziaWg = @(Get-ChildItem -LiteralPath $smokeRoot `
            -Filter tunnel.dll -File -Recurse)
        if ($packagedAmneziaWg.Count -ne 1) {
            throw "Extracted Windows ZIP requires one tunnel.dll; found $($packagedAmneziaWg.Count)."
        }
        $amneziaWgHash = (Get-FileHash `
            -LiteralPath $packagedAmneziaWg[0].FullName `
            -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ProductionRuntime -and (Get-AsciiTokenCount `
                -Path $packagedAgents[0].FullName -Token $amneziaWgHash) -lt 1) {
            throw 'The packaged VPN agent does not trust the packaged AmneziaWG engine digest.'
        }
        $amneziaWgRoot = $packagedAmneziaWg[0].DirectoryName
        $packagedAmneziaWgManifest = Resolve-RequiredFile `
            -Path (Join-Path $amneziaWgRoot 'tunnel.manifest.json') `
            -Description 'packaged AmneziaWG manifest'
        $packagedAmneziaWgGoMod = Resolve-RequiredFile `
            -Path (Join-Path $amneziaWgRoot 'security.mod') `
            -Description 'packaged AmneziaWG dependency go.mod'
        $packagedAmneziaWgGoSum = Resolve-RequiredFile `
            -Path (Join-Path $amneziaWgRoot 'security.sum') `
            -Description 'packaged AmneziaWG dependency go.sum'
        $manifestContract = Get-Content `
            -LiteralPath $packagedAmneziaWgManifest -Raw -Encoding utf8 |
            ConvertFrom-Json
        if ($manifestContract.contract -ceq 'RAWG0007') {
            $receipt = Read-DevourWindowsEngineReleaseReceipt -Path $packagedAmneziaWgManifest -Contract RAWG0007
            $packagedBin = Split-Path -Parent (Split-Path -Parent $amneziaWgRoot)
            $wintun = Join-Path $packagedBin 'wintun.dll'
            $wintunLicense = Join-Path $amneziaWgRoot 'wintun-license.txt'
            Assert-DevourWindowsEngineReleaseFile $packagedAmneziaWg[0].FullName $receipt.bytes $receipt.sha256
            Assert-DevourWindowsEngineReleaseFile $packagedAmneziaWgGoMod $receipt.dependencyGoModBytes $receipt.dependencyGoModSha256
            Assert-DevourWindowsEngineReleaseFile $packagedAmneziaWgGoSum $receipt.dependencyGoSumBytes $receipt.dependencyGoSumSha256
            Assert-DevourWindowsEngineReleaseFile $wintun $receipt.wintunBytes $receipt.wintunSha256
            Assert-DevourWindowsEngineReleaseFile $wintunLicense $receipt.wintunLicenseBytes $receipt.wintunLicenseSha256
        } elseif ($amneziaWgHash -cne
            'c294acd37b1266cc38f241b02d88f9eb89cf359fbbc93797aafc95e1d2b33185' -or
            $packagedAmneziaWg[0].Length -ne 5309952) {
            throw 'Packaged AmneziaWG DLL failed the exact RAWG0006 byte/hash gate.'
        } elseif ($manifestContract.contract -cne 'RAWG0006' -or
            $manifestContract.managedCapability -cne 'agent_managed_firewall_v1' -or
            $manifestContract.managedAbiSize -ne 40 -or $manifestContract.managedAbiVersion -ne 2 -or
            $manifestContract.managedCapabilityWord -ne 171798822913 -or
            $manifestContract.managedNeutralUnderlay -cne 'AGENT_SELECTED_ROUTED_UNDERLAY_V2' -or
            $manifestContract.managedFirewallMode -ne 1 -or
            $manifestContract.managedEntryPoint -cne 'DevourAgentManagedAwgTunnelServiceV2' -or
            $manifestContract.managedCapabilityEntryPoint -cne 'DevourAgentManagedAwgCapabilityV2' -or
            $manifestContract.legacyEntryPoint -cne 'WireGuardTunnelService' -or
            $manifestContract.acceptance -cne
                'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED' -or
            -not (Test-DevourAmneziaWireGuardBuildEvidence -Manifest $manifestContract -AllowOwnerSingleEngineBuild:$AllowOwnerSingleEngineBuild) -or
            $manifestContract.sourceDirectory -cne
                'third_party/amneziawg-windows' -or
            $manifestContract.sourceTreeDigest -cne
                'eec7feb45b19d0722f0aa24f0500921b292b8e2fc53655fd803679a77b730d3f' -or
            $manifestContract.sourceTreeFiles -ne 951 -or
            $manifestContract.dependencyCryptoVersion -cne 'v0.56.0' -or
            $manifestContract.goVersion -cne 'go1.26.6' -or
            $manifestContract.goExecutableSha256 -cne
                '5abae0d3856b884d6db69855d3ec10d0016ea7b848e5945dfba735107db06103' -or
            $manifestContract.sha256 -cne $amneziaWgHash -or
            $manifestContract.dependencyGoModBytes -ne 327 -or
            $manifestContract.dependencyGoSumBytes -ne 1720 -or
            $manifestContract.dependencyGoModSha256 -cne
                'd333001f2f6fce3fddcbcfe8f1fdd7746ff8da818bc848bbfc8ac2c806b53284' -or
            $manifestContract.dependencyGoSumSha256 -cne
                '4058419c3f5c8a71eb7ffa796aaccf45f80f70feaf9998a67b7642560bb3abc9' -or
            $manifestContract.dependencyGoModSha256 -cne
                (Get-FileHash -LiteralPath $packagedAmneziaWgGoMod `
                    -Algorithm SHA256).Hash.ToLowerInvariant() -or
            $manifestContract.dependencyGoSumSha256 -cne
                (Get-FileHash -LiteralPath $packagedAmneziaWgGoSum `
                    -Algorithm SHA256).Hash.ToLowerInvariant()) {
            throw 'Packaged AmneziaWG manifest does not match the security-reviewed runtime bundle.'
        }
    }

    if ($Hysteria2Executable) {
        $packagedHysteria = @(Get-ChildItem -LiteralPath $smokeRoot `
            -Filter hysteria.exe -File -Recurse)
        if ($packagedHysteria.Count -ne 1) {
            throw "Extracted Windows ZIP requires one hysteria.exe; found $($packagedHysteria.Count)."
        }
        $hysteriaHash = (Get-FileHash `
            -LiteralPath $packagedHysteria[0].FullName `
            -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ProductionRuntime -and (Get-AsciiTokenCount `
                -Path $packagedAgents[0].FullName -Token $hysteriaHash) -lt 1) {
            throw 'The packaged VPN agent does not trust the packaged Hysteria2 engine digest.'
        }
        $hysteriaRoot = $packagedHysteria[0].DirectoryName
        $packagedHysteriaManifest = Resolve-RequiredFile `
            -Path (Join-Path $hysteriaRoot `
                'hysteria.manifest.json') `
            -Description 'packaged Hysteria2 manifest'
        $packagedHysteriaLicense = Resolve-RequiredFile `
            -Path (Join-Path $hysteriaRoot 'hysteria-license.md') `
            -Description 'packaged Hysteria2 license'
        $manifestContract = Get-Content -LiteralPath $packagedHysteriaManifest `
            -Raw -Encoding utf8 | ConvertFrom-Json
        # The overlay record (compress-v1.18.7-crypto-v0.56.0.patch) stays in
        # packaging/; only its review hash travels in the manifest.
        if ($manifestContract.contract -ceq 'RHY20005') {
            $receipt = Read-DevourWindowsEngineReleaseReceipt -Path $packagedHysteriaManifest -Contract RHY20005
            Assert-DevourWindowsEngineReleaseFile $packagedHysteria[0].FullName $receipt.executableBytes $receipt.executableSha256
            Assert-DevourWindowsEngineReleaseFile $packagedHysteriaLicense $receipt.licenseBytes $receipt.licenseSha256
        } elseif ($hysteriaHash -ne
            '628481e52efc862a748272966d42744bd6c14acf64c286f5009d197451914bb2' -or
            $packagedHysteria[0].Length -ne 23809536) {
            throw 'Packaged Hysteria2 executable failed the exact RHY20004 byte/hash gate.'
        } elseif ($manifestContract.contract -cne 'RHY20004' -or
            $manifestContract.acceptance -cne
                'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED' -or
            -not (Test-DevourHysteria2BuildEvidence -Manifest $manifestContract -AllowOwnerSingleEngineBuild:$AllowOwnerSingleEngineBuild) -or
            $manifestContract.sourceDirectory -cne 'third_party/hysteria' -or
            $manifestContract.sourceTreeDigest -cne
                '8d800af21f22d4b54827f43d20f4672e06b18a52b859a378d5b6f624b6ed4c24' -or
            $manifestContract.sourceTreeFiles -ne 3292 -or
            $manifestContract.processContainment -cne 'JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE' -or
            $manifestContract.dependencyCompressVersion -cne 'v1.18.7' -or
            $manifestContract.dependencyCryptoVersion -cne 'v0.56.0' -or
            $manifestContract.dependencyTextVersion -cne 'v0.41.0' -or
            $manifestContract.dependencyOverlayRecordSha256 -cne
                'fac18dc1ef7dfc6b51577125761b1e5626178541be3e1414c1f14ed0c8dfb767' -or
            $manifestContract.goVersion -cne 'go1.26.6' -or
            $manifestContract.goExecutableSha256 -cne
                '5abae0d3856b884d6db69855d3ec10d0016ea7b848e5945dfba735107db06103' -or
            $manifestContract.executableSha256 -cne $hysteriaHash -or
            $manifestContract.licenseSha256 -cne
                (Get-FileHash -LiteralPath $packagedHysteriaLicense `
                    -Algorithm SHA256).Hash.ToLowerInvariant()) {
            throw 'Packaged Hysteria2 manifest does not match the verified executable or acceptance boundary.'
        }
    }
    if ($XrayExecutable) {
        $packagedXray = @(Get-ChildItem -LiteralPath $smokeRoot `
            -Filter xray.exe -File -Recurse)
        if ($packagedXray.Count -ne 1) {
            throw "Extracted Windows ZIP requires one xray.exe; found $($packagedXray.Count)."
        }
        $xrayHash = (Get-FileHash `
            -LiteralPath $packagedXray[0].FullName `
            -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ProductionRuntime -and (Get-AsciiTokenCount `
                -Path $packagedAgents[0].FullName -Token $xrayHash) -lt 1) {
            throw 'The packaged VPN agent does not trust the packaged Xray engine digest.'
        }
        $xrayRoot = $packagedXray[0].DirectoryName
        $packagedWintun = Resolve-RequiredFile `
            -Path (Join-Path $xrayRoot 'wintun.dll') `
            -Description 'packaged Xray Wintun'
        if ((Get-Item -LiteralPath $packagedWintun).Length -ne 427552 -or
            (Get-FileHash -LiteralPath $packagedWintun -Algorithm SHA256).
                Hash.ToLowerInvariant() -ne
                'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce') {
            throw 'Packaged Xray Wintun failed the exact RXRY0004 byte/hash gate.'
        }
        $packagedXrayManifest = Resolve-RequiredFile `
            -Path (Join-Path $xrayRoot 'xray.manifest.json') `
            -Description 'packaged Xray manifest'
        $manifestContract = Get-Content -LiteralPath $packagedXrayManifest `
            -Raw -Encoding utf8 | ConvertFrom-Json
        # go.mod/go.sum are part of the pinned third_party/xray-core tree;
        # only their review hashes travel in the manifest.
        if ($manifestContract.contract -ceq 'RXRY0005') {
            $receipt = Read-DevourWindowsEngineReleaseReceipt -Path $packagedXrayManifest -Contract RXRY0005
            $packagedXrayLicense = Join-Path $xrayRoot 'xray-license.txt'
            $packagedXrayWintunLicense = Join-Path $xrayRoot 'wintun-license.txt'
            Assert-DevourWindowsEngineReleaseFile $packagedXray[0].FullName $receipt.executableBytes $receipt.executableSha256
            Assert-DevourWindowsEngineReleaseFile $packagedWintun $receipt.wintunBytes $receipt.wintunSha256
            Assert-DevourWindowsEngineReleaseFile $packagedXrayLicense $receipt.licenseBytes $receipt.licenseSha256
            Assert-DevourWindowsEngineReleaseFile $packagedXrayWintunLicense $receipt.wintunLicenseBytes $receipt.wintunLicenseSha256
        } elseif ($xrayHash -ne
            '008037dbec99cac9423f59a40eba14e69db1b3b9807de97d24703e865eda4a35' -or
            $packagedXray[0].Length -ne 36254720) {
            throw 'Packaged Xray executable failed the exact RXRY0004 byte/hash gate.'
        } elseif ($manifestContract.contract -cne 'RXRY0004' -or
            $manifestContract.acceptance -cne
                'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED' -or
            -not (Test-DevourXrayBuildEvidence -Manifest $manifestContract) -or
            $manifestContract.sourceDirectory -cne 'third_party/xray-core' -or
            $manifestContract.sourceTreeDigest -cne
                'bbc00a2a7e2158d3492cfd8abdd9e4a0b04dad81f264a75aa0b19471fbb314a3' -or
            $manifestContract.sourceTreeFiles -ne 3815 -or
            $manifestContract.goExecutableSha256 -cne
                '5abae0d3856b884d6db69855d3ec10d0016ea7b848e5945dfba735107db06103' -or
            $manifestContract.executableSha256 -cne $xrayHash -or
            $manifestContract.goModBytes -ne 2073 -or
            $manifestContract.goSumBytes -ne 14362 -or
            $manifestContract.goModSha256 -cne
                '1539aee97266902f76407439a8e5ba04bd9a012f4e96bfe3f180606b53f75ef3' -or
            $manifestContract.goSumSha256 -cne
                '4342f460b89baf4148e183025dc08282b4f9b0865b434a30aff697787a54e04c' -or
            $manifestContract.dependencyGrpcVersion -cne 'v1.83.2' -or
            $manifestContract.dependencyCryptoVersion -cne 'v0.56.0' -or
            $manifestContract.wintunSha256 -cne
                'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce' -or
            $manifestContract.configTransport -cne
                'INHERITED_LENGTH_FRAMED_STDIN_PIPE' -or
            $manifestContract.processContainment -cne 'JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE' -or
            $manifestContract.routingPolicy -cne
                'UNDERLAY_BOUND_JOURNALED_IPHELPER_WFP') {
            throw 'Packaged Xray manifest does not match the verified runtime or acceptance boundary.'
        }
    }
    if ($OpenVpnInstaller) {
        $packagedOpenVpn = @(Get-ChildItem -LiteralPath $smokeRoot `
            -Filter 'OpenVPN-2.7.5-I001-amd64.msi' -File -Recurse)
        if ($packagedOpenVpn.Count -ne 1) {
            throw "Extracted Windows ZIP requires one pinned OpenVPN MSI; found $($packagedOpenVpn.Count)."
        }
        $openVpnHash = (Get-FileHash `
            -LiteralPath $packagedOpenVpn[0].FullName `
            -Algorithm SHA256).Hash.ToLowerInvariant()
        $openVpnSignature = Get-AuthenticodeSignature `
            -LiteralPath $packagedOpenVpn[0].FullName
        if ($packagedOpenVpn[0].Length -ne 5865472 -or
            $openVpnHash -ne
                '20a9b2831cc3be26c250caf60891c230f3bf3e1e7bd6e17b4e182f166026377a' -or
            $openVpnSignature.Status -ne 'Valid' -or
            -not $openVpnSignature.SignerCertificate -or
            $openVpnSignature.SignerCertificate.Thumbprint -cne
                '32BF9F103192726DAA416FEF348066E5F2D831CF') {
            throw 'Packaged OpenVPN installer failed the exact ROVPN001 byte/hash/signer gate.'
        }
        $openVpnRoot = $packagedOpenVpn[0].DirectoryName
        $packagedOpenVpnLicense = Resolve-RequiredFile `
            -Path (Join-Path $openVpnRoot 'openvpn-license.txt') `
            -Description 'packaged OpenVPN license'
        if ((Get-Item -LiteralPath $packagedOpenVpnLicense).Length -ne 48407 -or
            (Get-FileHash -LiteralPath $packagedOpenVpnLicense `
                -Algorithm SHA256).Hash.ToLowerInvariant() -ne
                'd112a2841fddc4bb6f8e4d93b50c9920e04735c240db2bb1416e62d2b9b4d82d') {
            throw 'Packaged OpenVPN combined license failed the exact ROVPN001 gate.'
        }
        $packagedOpenVpnManifest = Resolve-RequiredFile `
            -Path (Join-Path $openVpnRoot 'openvpn.manifest.json') `
            -Description 'packaged OpenVPN manifest'
        $manifestContract = Get-Content `
            -LiteralPath $packagedOpenVpnManifest -Raw -Encoding utf8 |
            ConvertFrom-Json
        if ($manifestContract.contract -cne 'ROVPN001' -or
            $manifestContract.installerSha256 -cne $openVpnHash -or
            $manifestContract.installFeatures -cne
                'OpenVPN,Drivers.OvpnDco,Drivers.TAPWindows6' -or
            -not $manifestContract.PSObject.Properties['tapDriverVersion'] -or
            $manifestContract.tapDriverVersion -cne '9.27.0.0' -or
            $manifestContract.persistentAdapter -cne 'DevourOpenVPN' -or
            $manifestContract.configTransport -cne
                'INHERITED_ANONYMOUS_STDIN_PIPE' -or
            $manifestContract.routingPolicy -cne
                'NEGOTIATED_IPV4_ADOPTED_JOURNALED_IPHELPER_WFP' -or
            $manifestContract.acceptance -cne
                'ENGINE_INSTALLER_VERIFIED_NOT_LIVE_ACCEPTED') {
            throw 'Packaged OpenVPN manifest does not match the verified installer or acceptance boundary.'
        }
    }

    $stdoutPath = Join-Path $smokeRoot 'smoke.stdout.txt'
    $stderrPath = Join-Path $smokeRoot 'smoke.stderr.txt'
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $packagedExecutables[0].FullName
    $startInfo.Arguments = '--help'
    $startInfo.WorkingDirectory = $packagedExecutables[0].DirectoryName
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    if (-not $process.Start()) {
        throw 'Packaged Devour smoke process did not start.'
    }
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(20000)) {
        $process.Kill()
        throw 'Packaged Devour --help smoke exceeded 20 seconds.'
    }
    $stdout.Result | Set-Content -LiteralPath $stdoutPath -Encoding utf8
    $stderr.Result | Set-Content -LiteralPath $stderrPath -Encoding utf8
    if ($process.ExitCode -ne 0) {
        throw "Packaged Devour --help smoke failed with exit code $($process.ExitCode)."
    }

    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    $size = (Get-Item -LiteralPath $archive).Length
    $sidecar = $archive + '.sha256'
    $sidecarContents = $hash.ToLowerInvariant() + '  ' +
        [IO.Path]::GetFileName($archive) + "`n"
    [IO.File]::WriteAllText(
        $sidecar,
        $sidecarContents,
        [Text.UTF8Encoding]::new($false))
    if ([IO.File]::ReadAllText($sidecar) -cne $sidecarContents) {
        throw 'Windows package SHA-256 sidecar write/read verification failed.'
    }
    Write-Host "Windows package audit PASS: $archive"
    Write-Host "Windows package bytes: $size"
    Write-Host "Windows package SHA-256: $hash"
    Write-Host "Windows package checksum: $sidecar"
    Write-Host "Windows symbol archive: $symbolArchive"
    Write-Host "Windows symbol archive SHA-256: $symbolArchiveHash"
    Write-Host "Windows symbol archive checksum: $symbolSidecar"
}
