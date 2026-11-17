[CmdletBinding()]
param([Parameter(Mandatory = $true)][string] $SourceDirectory)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
function Get-TestFileSha256 {
    param([Parameter(Mandatory = $true)][string] $LiteralPath)
    $stream = [IO.File]::OpenRead($LiteralPath)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            return ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant()
        } finally { $sha.Dispose() }
    } finally { $stream.Dispose() }
}$scriptPath = Join-Path $SourceDirectory 'scripts/verify-windows-desktop.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw 'Windows release wrapper has PowerShell parse errors.' }
$sourceText = [IO.File]::ReadAllText($scriptPath)
$firstFunction = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Resolve-RequiredDirectory'
}, $false)
if ($null -eq $firstFunction) { throw 'Windows release validation boundary was not found.' }
# Execute only the existing input-validation prefix. It cannot reach path
# resolution, toolchain setup, build commands or artifact mutations.
$validation = [scriptblock]::Create($sourceText.Substring(0, $firstFunction.Extent.StartOffset))
$inputs = @{
    QtRoot = 'test-only'; VcpkgRoot = 'test-only'; ProductionRuntime = $true
    WireGuardNtLibrary = 'test-only'; WireGuardNtManifest = 'test-only'
    AmneziaWireGuardTunnelLibrary = 'test-only'; AmneziaWireGuardTunnelManifest = 'test-only'
    Hysteria2Executable = 'test-only'; Hysteria2Manifest = 'test-only'
    XrayExecutable = 'test-only'; XrayManifest = 'test-only'
    OpenVpnInstaller = 'test-only'; OpenVpnManifest = 'test-only'
    ManifestSigningKeyId = 'current-2026'; ManifestSigningPublicKeyHex = ('a' * 64)
    AgentAdapterGuid = '11111111-1111-4111-8111-111111111111'
    ClientApiTransport = 'https-tcp'; ClientApiUdpHelperExecutable = ''; ClientApiUdpHelperSha256 = ''
    ClientApiTlsTrustMode = 'ca'; ClientApiTlsLeafSha256 = ''
}
$cases = @(
    @{ Name = 'current-only'; NextId = ''; NextHex = ''; Valid = $true }
    @{ Name = 'overlap'; NextId = 'next-2026'; NextHex = ('b' * 64); Valid = $true }
    @{ Name = 'next-id-only'; NextId = 'next-2026'; NextHex = ''; Valid = $false }
    @{ Name = 'next-key-only'; NextId = ''; NextHex = ('b' * 64); Valid = $false }
    @{ Name = 'duplicate-id'; NextId = 'current-2026'; NextHex = ('b' * 64); Valid = $false }
    @{ Name = 'duplicate-bytes'; NextId = 'next-2026'; NextHex = ('A' * 64); Valid = $false }
    @{ Name = 'invalid-id'; NextId = 'Next-2026'; NextHex = ('b' * 64); Valid = $false }
    @{ Name = 'invalid-key'; NextId = 'next-2026'; NextHex = ('g' * 64); Valid = $false }
    @{ Name = 'id-trailing-newline'; NextId = "next-2026`n"; NextHex = ('b' * 64); Valid = $false }
    @{ Name = 'key-trailing-newline'; NextId = 'next-2026'; NextHex = (('b' * 64) + "`n"); Valid = $false }
)
$passed = 0
foreach ($case in $cases) {
    $arguments = $inputs.Clone()
    $arguments.ManifestNextSigningKeyId = $case.NextId
    $arguments.ManifestNextSigningPublicKeyHex = $case.NextHex
    $accepted = $true
    try { & $validation @arguments }
    catch {
        $accepted = $false
        if ($_.Exception.Message -notmatch 'signing') { throw }
    }
    if ($accepted -ne $case.Valid) { throw "Windows validation failed case $($case.Name)." }
    $passed += 1
}

$configureFunction = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'New-ProductionConfigureCommand'
}, $false)
if ($null -eq $configureFunction) { throw 'Production configure function was not found.' }
. ([scriptblock]::Create($configureFunction.Extent.Text))
foreach ($entry in $inputs.GetEnumerator()) { Set-Variable -Name $entry.Key -Value $entry.Value }
$ClientApiCaPemFile = ''
$SignedAgentExecutable = ''
$ManifestNextSigningKeyId = ''
$ManifestNextSigningPublicKeyHex = ''
$command = New-ProductionConfigureCommand -ExpectedAgentSha256 ('0' * 64)
if (-not $command.Contains('-DDEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID=""') -or
    -not $command.Contains('-DDEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX=""')) {
    throw 'Windows current-only command did not explicitly clear a cached next pin.'
}
$passed += 1
$ManifestNextSigningKeyId = 'next-2026'
$ManifestNextSigningPublicKeyHex = 'b' * 64
$command = New-ProductionConfigureCommand -ExpectedAgentSha256 ('0' * 64)
if (-not $command.Contains('-DDEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID="next-2026"') -or
    -not $command.Contains('-DDEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX="' + ('b' * 64) + '"')) {
    throw 'Windows overlap command did not forward both next-pin fields.'
}
$passed += 1
$ManifestNextSigningKeyId = ''
$ManifestNextSigningPublicKeyHex = ''
$command = New-ProductionConfigureCommand -ExpectedAgentSha256 ('0' * 64)
if (-not $command.Contains('-DDEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID=""') -or
    -not $command.Contains('-DDEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX=""') -or
    $command.Contains('next-2026')) {
    throw 'Windows retirement command retained the previous next pin.'
}
$passed += 1
Write-Output "$passed/13 Windows signing-trust wrapper cases passed"

# Extracting the command builder alone must retain safe signed defaults and
# explicitly clear any prior update authority cached by CMake.
$defaultUpdateCommand = New-ProductionConfigureCommand -ExpectedAgentSha256 ('0' * 64)
if (-not $defaultUpdateCommand.Contains('-DDEVOUR_OWN_RELEASE_PROFILE="signed-own-release"') -or
    -not $defaultUpdateCommand.Contains('-DDEVOUR_UPDATE_CURRENT_KEY_ID=""') -or
    -not $defaultUpdateCommand.Contains('-DDEVOUR_WINDOWS_PACKAGED_UPDATE_VERIFIER=""')) {
    throw 'Current-only configure did not clear cached update authority safely.'
}
$explicitUpdateCommand = New-ProductionConfigureCommand -ExpectedAgentSha256 ('0' * 64) `
    -OwnReleaseProfile unsigned-own-release -UpdateCurrentKeyId rb-update-fixture-current `
    -UpdateCurrentPublicKey ('c' * 64) -UpdateChannel stable `
    -FixedUpdateVerifier 'C:\Synthetic Fixture\verifier.bin' -FixedUpdateVerifierSha256 ('d' * 64)
if (-not $explicitUpdateCommand.Contains('-DDEVOUR_OWN_RELEASE_PROFILE="unsigned-own-release"') -or
    -not $explicitUpdateCommand.Contains('-DDEVOUR_UPDATE_CURRENT_KEY_ID="rb-update-fixture-current"') -or
    -not $explicitUpdateCommand.Contains('-DDEVOUR_WINDOWS_PACKAGED_UPDATE_VERIFIER="C:\Synthetic Fixture\verifier.bin"')) {
    throw 'Explicit update release configuration was lost by command construction.'
}
Write-Output 'C12 isolated configure defaults and explicit release snapshot PASS'

$handoffFunction = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'New-ProductionHandoffArguments'
}, $false)
if ($null -eq $handoffFunction) { throw 'Production handoff argument builder was not found.' }
. ([scriptblock]::Create($handoffFunction.Extent.Text))
$repoRoot = $SourceDirectory
$fixturePackageRoot = 'C:\Package With Spaces'
$handoff = @(New-ProductionHandoffArguments -PackageRoot $fixturePackageRoot)
$expected = @('-B', (Join-Path $repoRoot 'scripts/verify-production-handoff.py'),
    '--package-root', $fixturePackageRoot,
    '--expected-current-key-id', $ManifestSigningKeyId,
    '--expected-current-public-key-hex', $ManifestSigningPublicKeyHex,
    '--expected-api-transport', 'https-tcp', '--expected-tls-trust-mode', 'ca',
    '--expected-adapter-guid', $AgentAdapterGuid)
if (($handoff -join "`0") -cne ($expected -join "`0")) {
    throw 'Current-only handoff arguments lost explicit configuration or path boundaries.'
}
if ($command -match 'DEVOUR_CLIENT_API_(BASE_URL|ORIGINS)' -or
    $handoff -contains '--expected-origin') {
    throw 'Windows wrapper still compiles or forwards bootstrap origins.'
}
$ManifestNextSigningKeyId = 'next-2026'
$ManifestNextSigningPublicKeyHex = 'b' * 64
$handoff = @(New-ProductionHandoffArguments -PackageRoot $fixturePackageRoot)
$expected = @('-B', (Join-Path $repoRoot 'scripts/verify-production-handoff.py'),
    '--package-root', $fixturePackageRoot,
    '--expected-current-key-id', $ManifestSigningKeyId,
    '--expected-current-public-key-hex', $ManifestSigningPublicKeyHex,
    '--expected-next-key-id', $ManifestNextSigningKeyId,
    '--expected-next-public-key-hex', $ManifestNextSigningPublicKeyHex,
    '--expected-api-transport', 'https-tcp', '--expected-tls-trust-mode', 'ca',
    '--expected-adapter-guid', $AgentAdapterGuid)
if (($handoff -join "`0") -cne ($expected -join "`0")) {
    throw 'Overlap handoff arguments lost the next pin.'
}
$command = New-ProductionConfigureCommand -ExpectedAgentSha256 ('0' * 64)
# Guard placement is checked without executing extraction or package commands.
$agentHashGate = $sourceText.IndexOf('if ($packagedAgentHash -cne')
$handoffInvocation = $sourceText.IndexOf('$handoffArguments = @(New-ProductionHandoffArguments -PackageRoot $metadataRoot)')
if ($agentHashGate -lt 0 -or $handoffInvocation -le $agentHashGate -or
    -not $sourceText.Contains('if ($handoffExitCode -ne 0)')) {
    throw 'Windows production package no longer requires preflight after the exact agent hash gate.'
}
Write-Output '5/5 Windows production-handoff forwarding and placement checks passed'

# The transport boundary is exercised by parsing/extracting the same wrapper.
# No wrapper top-level toolchain, native helper or production network is run.
$transportCases = @(
    @{ Name = 'udp'; Transport = 'http3-udp'; Helper = 'C:\public\helper.exe'; Hash = ('A' * 64); Ca = 'public-ca'; Production = $true; Valid = $true }
    @{ Name = 'udp-without-helper'; Transport = 'http3-udp'; Helper = ''; Hash = ('a' * 64); Ca = 'public-ca'; Production = $true; Valid = $false }
    @{ Name = 'udp-without-hash'; Transport = 'http3-udp'; Helper = 'C:\public\helper.exe'; Hash = ''; Ca = 'public-ca'; Production = $true; Valid = $false }
    @{ Name = 'udp-malformed-hash'; Transport = 'http3-udp'; Helper = 'C:\public\helper.exe'; Hash = (('a' * 64) + "`n"); Ca = 'public-ca'; Production = $true; Valid = $false }
    @{ Name = 'udp-without-ca'; Transport = 'http3-udp'; Helper = 'C:\public\helper.exe'; Hash = ('a' * 64); Ca = ''; Production = $true; Valid = $false }
    @{ Name = 'udp-nonproduction'; Transport = 'http3-udp'; Helper = 'C:\public\helper.exe'; Hash = ('a' * 64); Ca = 'public-ca'; Production = $false; Valid = $false }
    @{ Name = 'tcp-with-helper'; Transport = 'https-tcp'; Helper = 'C:\public\helper.exe'; Hash = ('a' * 64); Ca = ''; Production = $true; Valid = $false }
    @{ Name = 'tcp-with-hash'; Transport = 'https-tcp'; Helper = ''; Hash = ('a' * 64); Ca = ''; Production = $true; Valid = $false }
    @{ Name = 'transport-case'; Transport = 'HTTP3-UDP'; Helper = 'C:\public\helper.exe'; Hash = ('a' * 64); Ca = 'public-ca'; Production = $true; Valid = $false }
    @{ Name = 'unknown-transport'; Transport = 'auto'; Helper = ''; Hash = ''; Ca = ''; Production = $true; Valid = $false }
)
$transportPassed = 0
foreach ($case in $transportCases) {
    $arguments = $inputs.Clone()
    $arguments.ClientApiTransport = $case.Transport
    $arguments.ClientApiUdpHelperExecutable = $case.Helper
    $arguments.ClientApiUdpHelperSha256 = $case.Hash
    $arguments.ClientApiCaPemFile = $case.Ca
    $arguments.ProductionRuntime = $case.Production
    $accepted = $true
    try { & $validation @arguments }
    catch { $accepted = $false }
    if ($accepted -ne $case.Valid) { throw "Transport validation failed $($case.Name)." }
    $transportPassed += 1
}

$ClientApiTransport = 'http3-udp'
$ClientApiUdpHelperExecutable = 'C:\Public Helper With Spaces\devour-client-api-udp.exe'
$ClientApiUdpHelperSha256 = 'a' * 64
$ClientApiCaPemFile = 'C:\public-ca-source'
$command = New-ProductionConfigureCommand -ExpectedAgentSha256 ('0' * 64)
foreach ($argument in @('-DDEVOUR_CLIENT_API_TRANSPORT="http3-udp"',
        ('-DDEVOUR_CLIENT_API_UDP_HELPER_EXECUTABLE="' + $ClientApiUdpHelperExecutable + '"'),
        ('-DDEVOUR_CLIENT_API_UDP_HELPER_SHA256="' + $ClientApiUdpHelperSha256 + '"'))) {
    if (-not $command.Contains($argument)) { throw 'UDP CMake forwarding lost an explicit transport input.' }
}
$handoff = @(New-ProductionHandoffArguments -PackageRoot $fixturePackageRoot)
$expectedTail = @('--expected-api-transport', 'http3-udp', '--expected-tls-trust-mode', 'ca',
    '--expected-adapter-guid', $AgentAdapterGuid, '--expected-udp-helper-sha256', $ClientApiUdpHelperSha256)
if (($handoff[($handoff.Count - 8)..($handoff.Count - 1)] -join "`0") -cne ($expectedTail -join "`0")) {
    throw 'UDP package preflight lost independent transport/hash expectations.'
}
$transportPassed += 1
$ClientApiTransport = 'https-tcp'
$ClientApiUdpHelperExecutable = ''
$ClientApiUdpHelperSha256 = ''
$command = New-ProductionConfigureCommand -ExpectedAgentSha256 ('0' * 64)
if (-not $command.Contains('-DDEVOUR_CLIENT_API_TRANSPORT="https-tcp"') -or
    -not $command.Contains('-DDEVOUR_CLIENT_API_UDP_HELPER_EXECUTABLE=""') -or
    -not $command.Contains('-DDEVOUR_CLIENT_API_UDP_HELPER_SHA256=""')) {
    throw 'TCP configure did not explicitly clear cached UDP transport/helper state.'
}
$handoff = @(New-ProductionHandoffArguments -PackageRoot $fixturePackageRoot)
$expectedTail = @('--expected-api-transport', 'https-tcp', '--expected-tls-trust-mode', 'ca',
    '--expected-adapter-guid', $AgentAdapterGuid)
if (($handoff[($handoff.Count - 6)..($handoff.Count - 1)] -join "`0") -cne ($expectedTail -join "`0") -or
    $handoff -contains '--expected-udp-helper-sha256') {
    throw 'TCP preflight retained a UDP helper expectation.'
}
$transportPassed += 1

$leafPin = '7d5f556d835a09c15235ff12291746169e1853d1bb7bb0a5584bd7b7070ae648'
$trustCases = @(
    @{ Name = 'leaf'; Mode = 'leaf-sha256'; Pin = $leafPin; Ca = ''; Transport = 'http3-udp'; Valid = $true }
    @{ Name = 'mixed'; Mode = 'leaf-sha256'; Pin = $leafPin; Ca = 'DO_NOT_OPEN'; Transport = 'http3-udp'; Valid = $false }
    @{ Name = 'empty'; Mode = 'leaf-sha256'; Pin = ''; Ca = ''; Transport = 'http3-udp'; Valid = $false }
    @{ Name = 'uppercase'; Mode = 'leaf-sha256'; Pin = $leafPin.ToUpperInvariant(); Ca = ''; Transport = 'http3-udp'; Valid = $false }
    @{ Name = 'short'; Mode = 'leaf-sha256'; Pin = $leafPin.Substring(1); Ca = ''; Transport = 'http3-udp'; Valid = $false }
    @{ Name = 'repeated'; Mode = 'leaf-sha256'; Pin = ('ab' * 32); Ca = ''; Transport = 'http3-udp'; Valid = $false }
    @{ Name = 'tcp'; Mode = 'leaf-sha256'; Pin = $leafPin; Ca = ''; Transport = 'https-tcp'; Valid = $false }
    @{ Name = 'ca-pin'; Mode = 'ca'; Pin = $leafPin; Ca = 'public-ca'; Transport = 'http3-udp'; Valid = $false }
    @{ Name = 'unknown'; Mode = 'auto'; Pin = ''; Ca = 'public-ca'; Transport = 'http3-udp'; Valid = $false }
)
foreach ($case in $trustCases) {
    $arguments = $inputs.Clone()
    $arguments.ClientApiTransport = $case.Transport
    $arguments.ClientApiUdpHelperExecutable = 'C:\public\helper.exe'
    $arguments.ClientApiUdpHelperSha256 = 'a' * 64
    $arguments.ClientApiTlsTrustMode = $case.Mode
    $arguments.ClientApiTlsLeafSha256 = $case.Pin
    $arguments.ClientApiCaPemFile = $case.Ca
    $accepted = $true
    try { & $validation @arguments } catch { $accepted = $false }
    if ($accepted -ne $case.Valid) { throw "TLS wrapper case failed: $($case.Name)" }
}
$ClientApiTransport = 'http3-udp'
$ClientApiTlsTrustMode = 'leaf-sha256'
$ClientApiTlsLeafSha256 = $leafPin
$ClientApiCaPemFile = ''
$command = New-ProductionConfigureCommand -ExpectedAgentSha256 ('0' * 64)
foreach ($argument in @('-DDEVOUR_CLIENT_API_TLS_TRUST_MODE="leaf-sha256"',
        ('-DDEVOUR_CLIENT_API_TLS_LEAF_SHA256="' + $leafPin + '"'),
        '-DDEVOUR_CLIENT_API_CA_PEM_FILE=""')) {
    if (-not $command.Contains($argument)) { throw 'Leaf trust did not forward exact inputs and clear cached CA.' }
}
$handoff = @(New-ProductionHandoffArguments -PackageRoot $fixturePackageRoot)
if ($handoff[$handoff.IndexOf('--expected-tls-trust-mode') + 1] -cne 'leaf-sha256' -or
    $handoff[$handoff.IndexOf('--expected-tls-leaf-sha256') + 1] -cne $leafPin -or
    $handoff[$handoff.IndexOf('--expected-adapter-guid') + 1] -cne $AgentAdapterGuid) {
    throw 'Leaf preflight omitted independent trust or adapter expectations.'
}
Write-Output '11/11 Windows TLS trust validation and forwarding checks passed'

$helperFunction = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Resolve-ClientApiUdpHelper'
}, $false)
if ($null -eq $helperFunction) { throw 'UDP helper validation function was not found.' }
. ([scriptblock]::Create($helperFunction.Extent.Text))
$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
if ([IO.Path]::GetPathRoot($tempBase) -ieq 'W:\') { throw 'Tests cannot write to W:.' }
$fixtureRoot = Join-Path $tempBase ('devour-udp-wrapper-' + [Guid]::NewGuid().ToString('N'))
$helperDirectory = Join-Path $fixtureRoot 'public helper'
$fixtureHelper = Join-Path $helperDirectory 'helper.exe'
$fixtureFileLink = Join-Path $fixtureRoot 'linked.exe'
$fixtureDirectoryLink = Join-Path $fixtureRoot 'linked-directory'
$helperSkipped = 0
[IO.Directory]::CreateDirectory($helperDirectory) | Out-Null
try {
    [IO.File]::WriteAllBytes($fixtureHelper, [Text.Encoding]::ASCII.GetBytes('non-running helper fixture'))
    $expectedHash = Get-TestFileSha256 -LiteralPath $fixtureHelper
    $resolved = Resolve-ClientApiUdpHelper -Path $fixtureHelper -ExpectedSha256 $expectedHash.ToUpperInvariant()
    if ($resolved -cne $fixtureHelper) { throw 'Valid helper with spaces did not preserve its path.' }
    $transportPassed += 1
    $invalidPaths = @('W:\helper.exe', '\\?\C:\helper.exe', '\\server\share\helper.exe',
        'relative\helper.exe', 'C:\helper.exe:stream', 'C:\secrets\helper.exe',
        'C:\.env\helper.exe', 'C:\bundle.pem\helper.exe', 'C:\public\credential.key',
        'C:\public\..\helper.exe', 'C:\public.\helper.exe', 'C:\NUL\helper.exe',
        'C:\%TEMP%\helper.exe', 'C:\public!\helper.exe', 'C:\public;\helper.exe',
        "C:\public`n\helper.exe", 'C:\public\helper.txt')
    foreach ($invalidPath in $invalidPaths) {
        $accepted = $true
        try { $null = Resolve-ClientApiUdpHelper -Path $invalidPath -ExpectedSha256 $expectedHash }
        catch {
            $accepted = $false
            if ($_.Exception.Message -notmatch 'UDP helper') { throw }
        }
        if ($accepted) { throw 'Unsafe helper path was accepted.' }
        $transportPassed += 1
    }
    foreach ($badHash in @(('f' * 64), 'malformed')) {
        $accepted = $true
        try { $null = Resolve-ClientApiUdpHelper -Path $fixtureHelper -ExpectedSha256 $badHash }
        catch { $accepted = $false }
        if ($accepted) { throw 'Missing or mismatched independent helper hash was accepted.' }
        $transportPassed += 1
    }
    [IO.File]::WriteAllBytes($fixtureHelper, [byte[]]@())
    $accepted = $true
    try { $null = Resolve-ClientApiUdpHelper -Path $fixtureHelper -ExpectedSha256 $expectedHash }
    catch { $accepted = $false }
    if ($accepted) { throw 'Empty UDP helper was accepted.' }
    $transportPassed += 1
    [IO.File]::WriteAllBytes($fixtureHelper, [Text.Encoding]::ASCII.GetBytes('non-running helper fixture'))
    foreach ($linkCase in @(
            @{ Link = $fixtureFileLink; Target = $fixtureHelper; Path = $fixtureFileLink }
            @{ Link = $fixtureDirectoryLink; Target = $helperDirectory;
               Path = (Join-Path $fixtureDirectoryLink 'helper.exe') })) {
        try {
            New-Item -ItemType SymbolicLink -Path $linkCase.Link -Value $linkCase.Target | Out-Null
        }
        catch { $helperSkipped += 1; continue }
        $accepted = $true
        try { $null = Resolve-ClientApiUdpHelper -Path $linkCase.Path -ExpectedSha256 $expectedHash }
        catch { $accepted = $false }
        if ($accepted) { throw 'UDP helper link/reparse traversal was accepted.' }
        $transportPassed += 1
    }
}
finally {
    # Only individually named fixtures are removed; never recurse through links.
    foreach ($link in @($fixtureFileLink, $fixtureDirectoryLink)) {
        if (Test-Path -LiteralPath $link) {
            if ((Get-Item -LiteralPath $link -Force).PSIsContainer) {
                [IO.Directory]::Delete($link, $false)
            }
            else { [IO.File]::Delete($link) }
        }
    }
    if (Test-Path -LiteralPath $fixtureHelper) { Remove-Item -LiteralPath $fixtureHelper -Force }
    [IO.Directory]::Delete($helperDirectory, $false)
    [IO.Directory]::Delete($fixtureRoot, $false)
}
Write-Output "$transportPassed Windows UDP transport/helper checks passed; $helperSkipped link checks skipped"
