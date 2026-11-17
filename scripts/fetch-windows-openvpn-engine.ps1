[CmdletBinding()]
param(
    [string]$OutputDirectory =
        'out/.codex-tmp/openvpn-engine/windows-amd64'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$version = '2.7.5'
$tag = 'v2.7.5'
$commit = 'b25bb2a8bda814edab39b4246d4e296330a7a29e'
$tree = '01e6f91ad64dda70f18b55f6d5a9b57e6ad012ad'
$msiName = 'OpenVPN-2.7.5-I001-amd64.msi'
$msiBytes = 5865472
$msiSha256 =
    '20a9b2831cc3be26c250caf60891c230f3bf3e1e7bd6e17b4e182f166026377a'
$openVpnSigner = '32BF9F103192726DAA416FEF348066E5F2D831CF'
$vcRuntimeSigner = 'C774204049D25D30AF9AC2F116B3C1FB88EE00A4'
$dcoVersion = '2.8.3'
$tapDriverVersion = '9.27.0.0'
$licenseBytes = 48407
$licenseSha256 =
    'd112a2841fddc4bb6f8e4d93b50c9920e04735c240db2bb1416e62d2b9b4d82d'

$runtimeFiles = [ordered]@{
    'openvpn.exe' = @{
        Bytes = 1069488
        Sha256 = '49ff9582d272bc72f39dab8d34e092508d6900557c6d5309c118b26b7033394f'
        Signer = $openVpnSigner
    }
    'libcrypto-3-x64.dll' = @{
        Bytes = 5344688
        Sha256 = 'b79db220a4c4f02600935f993a68e34c5622eea9bc9137a15c4c23be9d3f1dd0'
        Signer = $openVpnSigner
    }
    'libssl-3-x64.dll' = @{
        Bytes = 882608
        Sha256 = 'fd2926e5624f2ebf8da8d3cb4ac00ec8b3c833ac802412f5a37fd9a93f0436d4'
        Signer = $openVpnSigner
    }
    'libpkcs11-helper-1.dll' = @{
        Bytes = 112048
        Sha256 = '34026667c0f68611b5dd1207d6802ac3c7b1d22e5246e8d856a940df9ac4f841'
        Signer = $openVpnSigner
    }
    'vcruntime140.dll' = @{
        Bytes = 97152
        Sha256 = 'c51c64dfb7c445ecf0001f69c27e13299ddcfba0780efa72b866a7487b7491c7'
        Signer = $vcRuntimeSigner
    }
    'tapctl.exe' = @{
        Bytes = 46512
        Sha256 = 'adee02ce2a8f19d0f0efc55048b2e0670b4def8b49ca2b930ee30da314961713'
        Signer = $openVpnSigner
    }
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
    $actualHash = (Get-FileHash -Algorithm SHA256 `
        -LiteralPath $Path).Hash.ToLowerInvariant()
    if ($item.Length -ne $Bytes -or $actualHash -ne $Sha256) {
        throw "$Label does not match the pinned bytes/SHA-256"
    }
}

function Assert-Signer {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [string]$Thumbprint,
        [Parameter(Mandatory)] [string]$Label
    )
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne
            [Management.Automation.SignatureStatus]::Valid -or
        $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $Thumbprint) {
        throw "$Label has an invalid or unexpected Authenticode signer."
    }
}

$output = [IO.Path]::GetFullPath((Join-Path $PWD $OutputDirectory))
[IO.Directory]::CreateDirectory($output) | Out-Null
$msiPath = Join-Path $output $msiName
if (-not (Test-Path -LiteralPath $msiPath -PathType Leaf)) {
    Invoke-WebRequest -UseBasicParsing `
        -Uri "https://build.openvpn.net/downloads/releases/$msiName" `
        -OutFile $msiPath
}
Assert-ExactFile -Path $msiPath -Bytes $msiBytes `
    -Sha256 $msiSha256 -Label 'OpenVPN Windows installer'
Assert-Signer -Path $msiPath -Thumbprint $openVpnSigner `
    -Label 'OpenVPN Windows installer'

$verification = Join-Path $output '_verification'
[IO.Directory]::CreateDirectory($verification) | Out-Null
$process = [Diagnostics.ProcessStartInfo]::new()
$process.FileName = "$env:SystemRoot\System32\msiexec.exe"
$process.Arguments =
    "/a `"$msiPath`" /qn TARGETDIR=`"$verification`" ADDLOCAL=OpenVPN"
$process.UseShellExecute = $false
$process.CreateNoWindow = $true
$admin = [Diagnostics.Process]::Start($process)
if (-not $admin.WaitForExit(60000)) {
    $admin.Kill()
    throw 'OpenVPN administrative image extraction timed out.'
}
if ($admin.ExitCode -ne 0) {
    throw "OpenVPN administrative image extraction failed: $($admin.ExitCode)"
}

$runtimeDirectory = Join-Path $verification 'OpenVPN/bin'
foreach ($name in $runtimeFiles.Keys) {
    $pin = $runtimeFiles[$name]
    $path = Join-Path $runtimeDirectory $name
    Assert-ExactFile -Path $path -Bytes $pin.Bytes `
        -Sha256 $pin.Sha256 -Label "OpenVPN runtime $name"
    Assert-Signer -Path $path -Thumbprint $pin.Signer `
        -Label "OpenVPN runtime $name"
}

$licenseSource = Join-Path $verification 'OpenVPN/license.txt'
$licensePath = Join-Path $output 'openvpn-license.txt'
Assert-ExactFile -Path $licenseSource -Bytes $licenseBytes `
    -Sha256 $licenseSha256 -Label 'OpenVPN combined license'
[IO.File]::Copy($licenseSource, $licensePath, $true)
Assert-ExactFile -Path $licensePath -Bytes $licenseBytes `
    -Sha256 $licenseSha256 -Label 'OpenVPN copied combined license'

$versionText = & (Join-Path $runtimeDirectory 'openvpn.exe') `
    --version 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or
    $versionText -notmatch [regex]::Escape("OpenVPN $version") -or
    $versionText -notmatch [regex]::Escape($commit.Substring(0, 12)) -or
    $versionText -notmatch '\[DCO\]') {
    throw 'OpenVPN embedded version/commit/DCO capability does not match.'
}

$payload = [ordered]@{}
foreach ($name in $runtimeFiles.Keys) {
    $pin = $runtimeFiles[$name]
    $payload[$name] = [ordered]@{
        bytes = $pin.Bytes
        sha256 = $pin.Sha256
        signerThumbprint = $pin.Signer
    }
}
$manifest = [ordered]@{
    contract = 'ROVPN001'
    version = $version
    tag = $tag
    sourceRepository = 'https://github.com/OpenVPN/openvpn.git'
    sourceCommit = $commit
    sourceTree = $tree
    platform = 'windows'
    architecture = 'amd64'
    installer = $msiName
    installerBytes = $msiBytes
    installerSha256 = $msiSha256
    installerSignerThumbprint = $openVpnSigner
    installFeatures = 'OpenVPN,Drivers.OvpnDco,Drivers.TAPWindows6'
    dcoVersion = $dcoVersion
    tapDriverVersion = $tapDriverVersion
    persistentAdapter = 'DevourOpenVPN'
    runtimePayload = $payload
    license = 'GPL-2.0-with-OpenSSL-and-Apache-2.0-linking-exceptions'
    licenseFile = 'openvpn-license.txt'
    licenseBytes = $licenseBytes
    licenseSha256 = $licenseSha256
    configTransport = 'INHERITED_ANONYMOUS_STDIN_PIPE'
    processContainment = 'JOB_OBJECT_KILL_ON_CLOSE_GRACEFUL_SERVICE_EVENT'
    routingPolicy = 'NEGOTIATED_IPV4_ADOPTED_JOURNALED_IPHELPER_WFP'
    acceptance = 'ENGINE_INSTALLER_VERIFIED_NOT_LIVE_ACCEPTED'
}
$manifestPath = Join-Path $output 'openvpn.manifest.json'
$json = $manifest | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText(
    $manifestPath,
    $json + "`n",
    [Text.UTF8Encoding]::new($false))

Write-Output "OpenVPN engine bundle: $output"
Write-Output "SHA256: $msiSha256"
Write-Output 'Acceptance: ENGINE_INSTALLER_VERIFIED_NOT_LIVE_ACCEPTED'
