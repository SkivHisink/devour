[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $BootstrapExecutable,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string] $ExpectedBootstrapSha256,
    [Parameter(Mandatory = $true)][string] $OpenVpnInstallerPath,
    [Parameter(Mandatory = $true)][string] $DevourMsiPath,
    [Parameter(Mandatory = $true)][string] $DevourMsiProofPath,
    [Parameter(Mandatory = $true)][string] $AuditedZipPath,
    [Parameter(Mandatory = $true)][string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'High'
$sourceDirectory = Split-Path -Parent $PSScriptRoot
# This optional sequential Setup canary is bound to the reviewed 0.4.5
# payload. DevourSetup.cpp validates the same footer version and MSI name.
# Current releases use build-windows-msi.ps1 and do not use this wrapper.
$setupVersion = '0.4.5'

function Get-DevourSetupPin {
    param([string] $Text, [string] $Name)
    $pattern = '(?m)^set\(' + [regex]::Escape($Name) + '\s+"([^"\r\n]+)"\)\s*$'
    $matches = [regex]::Matches($Text, $pattern)
    if ($matches.Count -ne 1) { throw "Setup pin is missing or ambiguous: $Name" }
    return $matches[0].Groups[1].Value
}

function Assert-DevourSetupPath {
    param([string] $Path, [bool] $Directory = $false)
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -notmatch '^[A-Za-z]:\\' -or $full.StartsWith('W:\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Setup packaging accepts a local drive path outside W: only.'
    }
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if ([bool]$item.PSIsContainer -ne $Directory) { throw 'Unexpected Setup packaging input type.' }
    $cursor = $item
    while ($null -ne $cursor) {
        if (($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Setup packaging refuses reparse points.' }
        $parent = Split-Path -Parent $cursor.FullName
        if (-not $parent -or $parent -ceq $cursor.FullName) { break }
        $cursor = Get-Item -LiteralPath $parent -Force -ErrorAction Stop
    }
    return $item.FullName
}

function ConvertTo-DevourSetupDigest {
    param([string] $Value)
    if ($Value -cnotmatch '^[0-9a-f]{64}$') { throw 'Setup SHA-256 must be canonical lowercase hexadecimal.' }
    $bytes = [byte[]]::new(32)
    for ($index = 0; $index -lt 32; $index++) { $bytes[$index] = [Convert]::ToByte($Value.Substring($index * 2, 2), 16) }
    return ,$bytes
}

function Get-DevourSetupRegionSha256 {
    param([IO.Stream] $Stream, [UInt64] $Offset, [UInt64] $Length)
    if (-not $Stream.CanSeek -or $Offset -gt [UInt64]$Stream.Length -or $Length -gt [UInt64]$Stream.Length - $Offset) {
        throw 'Setup payload hash range exceeds the input.'
    }
    $saved = $Stream.Position
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $Stream.Position = [Int64]$Offset
        $buffer = [byte[]]::new(65536)
        $remaining = $Length
        while ($remaining -gt 0) {
            $wanted = [int][Math]::Min([UInt64]$buffer.Length, $remaining)
            $read = $Stream.Read($buffer, 0, $wanted)
            if ($read -ne $wanted) { throw 'Setup hash input was truncated.' }
            [void]$sha.TransformBlock($buffer, 0, $read, $buffer, 0)
            $remaining -= [UInt64]$read
        }
        [void]$sha.TransformFinalBlock([byte[]]::new(0), 0, 0)
        return ([BitConverter]::ToString($sha.Hash)).Replace('-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose(); $Stream.Position = $saved }
}

function New-DevourSetupFooter {
    param([UInt64] $BootstrapBytes, [UInt64] $OpenVpnBytes, [UInt64] $DevourBytes,
          [string] $BootstrapSha256, [string] $OpenVpnSha256, [string] $DevourSha256,
          [string] $Version)
    if ($BootstrapBytes -lt 1024 -or $BootstrapBytes -gt 16777216 -or $OpenVpnBytes -ne 5865472 -or
        $DevourBytes -lt 1024 -or $DevourBytes -gt 268435456 -or $Version -cne '0.4.5' -or
        $OpenVpnSha256 -cne '20a9b2831cc3be26c250caf60891c230f3bf3e1e7bd6e17b4e182f166026377a') {
        throw 'Setup footer metadata does not match the accepted native bootstrap contract.'
    }
    $stream = [IO.MemoryStream]::new()
    $writer = [IO.BinaryWriter]::new($stream)
    try {
        $magic = [byte[]]::new(16)
        [Text.Encoding]::ASCII.GetBytes('DEVOUR.SETUP.v1').CopyTo($magic, 0)
        $writer.Write($magic); $writer.Write([UInt32]1); $writer.Write([UInt32]192)
        $writer.Write($BootstrapBytes); $writer.Write($OpenVpnBytes); $writer.Write($DevourBytes)
        $writer.Write((ConvertTo-DevourSetupDigest $OpenVpnSha256))
        $writer.Write((ConvertTo-DevourSetupDigest $DevourSha256))
        $writer.Write((ConvertTo-DevourSetupDigest $BootstrapSha256))
        $versionBytes = [byte[]]::new(32)
        [Text.Encoding]::ASCII.GetBytes($Version).CopyTo($versionBytes, 0)
        $writer.Write($versionBytes); $writer.Write([byte[]]::new(16)); $writer.Flush()
        if ($stream.Length -ne 192) { throw 'Setup footer layout mismatch.' }
        return ,$stream.ToArray()
    }
    finally { $writer.Dispose(); $stream.Dispose() }
}

function Read-DevourSetupFooter {
    param([IO.Stream] $Stream)
    if ($Stream.Length -lt 192) { throw 'Setup footer is truncated.' }
    $saved = $Stream.Position
    $reader = [IO.BinaryReader]::new($Stream, [Text.Encoding]::ASCII, $true)
    try {
        $Stream.Position = $Stream.Length - 192
        $magic = $reader.ReadBytes(16)
        $wantedMagic = [byte[]]::new(16)
        [Text.Encoding]::ASCII.GetBytes('DEVOUR.SETUP.v1').CopyTo($wantedMagic, 0)
        if ([Convert]::ToBase64String($magic) -cne [Convert]::ToBase64String($wantedMagic) -or
            $reader.ReadUInt32() -ne 1 -or $reader.ReadUInt32() -ne 192) { throw 'Unsupported Setup footer.' }
        $result = [ordered]@{ BootstrapBytes = $reader.ReadUInt64(); OpenVpnBytes = $reader.ReadUInt64(); DevourBytes = $reader.ReadUInt64() }
        foreach ($name in @('OpenVpnSha256', 'DevourSha256', 'BootstrapSha256')) {
            $result[$name] = ([BitConverter]::ToString($reader.ReadBytes(32))).Replace('-', '').ToLowerInvariant()
        }
        $versionBytes = $reader.ReadBytes(32)
        $result.Version = [Text.Encoding]::ASCII.GetString($versionBytes).TrimEnd([char]0)
        $canonical = New-DevourSetupFooter @result
        $Stream.Position = $Stream.Length - 192
        $actual = $reader.ReadBytes(192)
        if ([Convert]::ToBase64String($canonical) -cne [Convert]::ToBase64String($actual) -or
            [UInt64]$Stream.Length -ne $result.BootstrapBytes + $result.OpenVpnBytes + $result.DevourBytes + 192) {
            throw 'Setup footer length or reserved metadata differs.'
        }
        return $result
    }
    finally { $reader.Dispose(); $Stream.Position = $saved }
}

function Assert-DevourSetupPayload {
    param([IO.Stream] $Stream)
    $footer = Read-DevourSetupFooter $Stream
    foreach ($part in @(
        @([UInt64]0, $footer.BootstrapBytes, $footer.BootstrapSha256),
        @($footer.BootstrapBytes, $footer.OpenVpnBytes, $footer.OpenVpnSha256),
        @(($footer.BootstrapBytes + $footer.OpenVpnBytes), $footer.DevourBytes, $footer.DevourSha256))) {
        if ((Get-DevourSetupRegionSha256 $Stream $part[0] $part[1]) -cne $part[2]) { throw 'Setup payload SHA-256 mismatch.' }
    }
    return $footer
}

function Assert-DevourSetupMsiProof {
    param($Proof, [string] $MsiName, [string] $MsiSha256, [Int64] $MsiBytes, [string] $ZipName, [string] $ZipSha256)
    if ($Proof.schema -cne 'devour.windows-msi-proof.v1' -or
        $Proof.verdict -cne 'UNSIGNED_MSI_PAYLOAD_AND_METADATA_VERIFIED_NOT_INSTALLER_LIFECYCLE_ACCEPTED' -or
        $Proof.outputMsi -cne $MsiName -or $Proof.outputMsiSha256 -cne $MsiSha256 -or $Proof.outputMsiBytes -ne $MsiBytes -or
        $Proof.inputZip -cne $ZipName -or $Proof.inputZipSha256 -cne $ZipSha256 -or
        $Proof.msi.productVersion -cne '0.4.5' -or $Proof.msi.architecture -cne 'x64' -or
        $Proof.msi.installScope -cne 'perMachine' -or $Proof.msi.upgradeCode -cne '{3293EA6A-A489-504C-B448-46C35EB18FB8}' -or
        $Proof.payload.comparison -cne 'EXACT_RELATIVE_PATH_LENGTH_AND_SHA256_MATCH') {
        throw 'Setup requires the exact verified 0.4.5 Devour MSI and its bound payload ZIP.'
    }
}

function Write-DevourSetupTextNew {
    param([string] $Path, [string] $Text)
    $file = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Text); $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) }
    finally { $file.Dispose() }
}

# Everything below is packaging only. No embedded executable, MSI or installer
# entry point is run; the runtime and Devour install occur on the owner's PC.
$bootstrap = Assert-DevourSetupPath $BootstrapExecutable
$openVpn = Assert-DevourSetupPath $OpenVpnInstallerPath
$devour = Assert-DevourSetupPath $DevourMsiPath
$proofPath = Assert-DevourSetupPath $DevourMsiProofPath
$zip = Assert-DevourSetupPath $AuditedZipPath
$pinsText = Get-Content -LiteralPath (Join-Path $sourceDirectory 'cmake/ProtocolEnginePins.cmake') -Raw
$openVpnName = Get-DevourSetupPin $pinsText 'DEVOUR_OPENVPN_WINDOWS_AMD64_MSI'
$openVpnBytes = [UInt64](Get-DevourSetupPin $pinsText 'DEVOUR_OPENVPN_WINDOWS_AMD64_MSI_BYTES')
$openVpnSha = Get-DevourSetupPin $pinsText 'DEVOUR_OPENVPN_WINDOWS_AMD64_MSI_SHA256'
$openVpnSigner = Get-DevourSetupPin $pinsText 'DEVOUR_OPENVPN_WINDOWS_SIGNER_THUMBPRINT'
$bootstrapSha = (Get-FileHash -LiteralPath $bootstrap -Algorithm SHA256).Hash.ToLowerInvariant()
if ($bootstrapSha -cne $ExpectedBootstrapSha256.ToLowerInvariant()) { throw 'Compiled Setup bootstrap hash differs from the expected build input.' }
if ([IO.Path]::GetFileName($openVpn) -cne $openVpnName -or (Get-Item -LiteralPath $openVpn).Length -ne $openVpnBytes -or
    (Get-FileHash -LiteralPath $openVpn -Algorithm SHA256).Hash.ToLowerInvariant() -cne $openVpnSha) { throw 'Setup OpenVPN MSI differs from ProtocolEnginePins.cmake.' }
$signature = Get-AuthenticodeSignature -LiteralPath $openVpn
if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
    $null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -cne $openVpnSigner) { throw 'Setup OpenVPN MSI Authenticode signer differs from its pin.' }
$msiSha = (Get-FileHash -LiteralPath $devour -Algorithm SHA256).Hash.ToLowerInvariant()
$zipSha = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
$msiBytes = (Get-Item -LiteralPath $devour).Length
$proof = Get-Content -LiteralPath $proofPath -Raw -Encoding utf8 | ConvertFrom-Json
Assert-DevourSetupMsiProof $proof ([IO.Path]::GetFileName($devour)) $msiSha $msiBytes ([IO.Path]::GetFileName($zip)) $zipSha
$proofSha = (Get-FileHash -LiteralPath $proofPath -Algorithm SHA256).Hash.ToLowerInvariant()
$proofSidecar = (Get-Content -LiteralPath (Assert-DevourSetupPath ($proofPath + '.sha256')) -Raw -Encoding utf8).Trim()
if ($proofSidecar -cne ($proofSha + '  ' + [IO.Path]::GetFileName($proofPath))) { throw 'Setup MSI proof sidecar differs.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
if ($output -notmatch '^[A-Za-z]:\\' -or $output.StartsWith('W:\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe Setup output directory.' }
if (-not (Test-Path -LiteralPath $output -PathType Container)) { [void](New-Item -ItemType Directory -Path $output) }
$output = Assert-DevourSetupPath $output $true
$setupPath = Join-Path $output 'Setup.exe'
$footer = New-DevourSetupFooter -BootstrapBytes (Get-Item -LiteralPath $bootstrap).Length -OpenVpnBytes $openVpnBytes -DevourBytes $msiBytes `
    -BootstrapSha256 $bootstrapSha -OpenVpnSha256 $openVpnSha -DevourSha256 $msiSha -Version $setupVersion
$destination = [IO.File]::Open($setupPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
try {
    foreach ($setupInput in @($bootstrap, $openVpn, $devour)) {
        $source = [IO.File]::Open($setupInput, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try { $source.CopyTo($destination, 65536) } finally { $source.Dispose() }
    }
    $destination.Write($footer, 0, $footer.Length); $destination.Flush($true)
    $checked = Assert-DevourSetupPayload $destination
}
finally { $destination.Dispose() }
$setupSha = (Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-DevourSetupTextNew ($setupPath + '.sha256') ($setupSha + '  Setup.exe' + "`n")
$setupProof = [ordered]@{
    schema = 'devour.windows-setup-proof.v1'; version = $setupVersion
    verdict = 'UNSIGNED_SETUP_EXACT_TWO_MSI_PAYLOADS_VERIFIED_NO_INSTALL_EXECUTED'
    output = 'Setup.exe'; outputBytes = (Get-Item -LiteralPath $setupPath).Length; outputSha256 = $setupSha
    bootstrapSha256 = $bootstrapSha; bootstrapBytes = $checked.BootstrapBytes
    openVpn = [ordered]@{ file = $openVpnName; bytes = $openVpnBytes; sha256 = $openVpnSha; signerThumbprint = $openVpnSigner }
    devour = [ordered]@{ file = [IO.Path]::GetFileName($devour); bytes = $msiBytes; sha256 = $msiSha; proofSha256 = $proofSha; inputZipSha256 = $zipSha }
    installOrder = @('PINNED_OPENVPN_MSI_OR_EXACT_EXISTING_RUNTIME', 'DEVOUR_MSI_DEVOUR_ENABLE_OPENVPN_1')
    resultPolicy = '0=continue;3010=continue+reboot-required;1641=stop;timeout=stop-chain-without-killing-msiexec;other=stop'
    appLaunchPolicy = 'EXACT_INSTALLED_PF_SHA256_EXACT_SID_LIMITED_INTERACTIVE_TOKEN_AFTER_INSTALL_NO_AUTOCONNECT_OPTIONAL'
    limitations = @('UNSIGNED_OWNER_CANARY_PUBLISHED_SHA256_REQUIRED', 'NO_MACHINE_INSTALL_OR_SERVICE_LIFECYCLE_ACCEPTANCE_EXECUTED', 'EXISTING_NON_PINNED_SHARED_OPENVPN_IS_REFUSED')
}
$setupProofPath = $setupPath + '.proof.json'
Write-DevourSetupTextNew $setupProofPath (($setupProof | ConvertTo-Json -Depth 8) + "`n")
Write-DevourSetupTextNew ($setupProofPath + '.sha256') ((Get-FileHash -LiteralPath $setupProofPath -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($setupProofPath) + "`n")
Write-Output "RBSETUP001 PASS: exact pinned OpenVPN MSI and verified Devour $setupVersion MSI embedded sequentially"
Write-Output 'RBSETUP002 PASS: bounded footer and all three streamed SHA-256 payload ranges verified'
Write-Output 'RBSETUP003 PASS: unsigned owner canary and no-install proof emitted'
