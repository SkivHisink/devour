[CmdletBinding()]
param([Parameter(Mandatory = $true)][string] $SourceDirectory)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$sourcePath = Join-Path $SourceDirectory 'scripts/windows/install-devour.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $sourcePath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw 'Installer bootstrap has PowerShell parse errors.' }
foreach ($node in $ast.FindAll({ param($item)
    $item -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    if ($node.Name -in @('Read-DevourInstallPackage', 'Get-DevourInstallMode', 'Invoke-DevourInstall')) {
        . ([scriptblock]::Create($node.Extent.Text))
    }
}

# Load only the three production functions above. All machine/filesystem
# operations are in-memory fixtures: no bootstrap entry point, registry,
# service controller, UAC, provisioner or engine is executed.
function Assert-True {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw $Message }
}
function Assert-Rejected {
    param([scriptblock] $Action, [string] $Pattern)
    try { & $Action | Out-Null } catch {
        if ($_.Exception.Message -notmatch $Pattern) { throw }
        return
    }
    throw "Expected rejection: $Pattern"
}
$metadata = [pscustomobject]@{
    schema = 'devour.client-public-configuration.v3'
    platform = 'windows'; architecture = 'AMD64'; localAgentProtocol = 6
    CLIENT_LIFECYCLE = $true; PRODUCTION_RUNTIME = $true
    agentRelativePath = 'bin/devour-vpn-agent.exe'; agentExpectedSha256 = ('a' * 64)
    windowsAgent = [pscustomobject]@{
        adapterGuid = 'e436b30d-28e0-5c4e-8420-d0383a726bf1'
        expectedServiceSid = 'S-1-5-18'; pipeName = '\\.\pipe\Devour.VpnAgent.v1'
    }
}
$script:metadataJson = $metadata | ConvertTo-Json -Depth 4
$script:packageFiles = @()
$script:missingFile = ''
function Assert-DevourLocalPath { param([string] $Path, [bool] $Directory); return $Path }
function Get-DevourPackageFile {
    param([string] $Root, [string] $RelativePath)
    $script:packageFiles += $RelativePath
    if ($RelativePath -ceq $script:missingFile) { throw 'Fixture package file is missing.' }
    return Join-Path $Root $RelativePath
}
function Get-Item { param([string] $LiteralPath, [switch] $Force); return [pscustomobject]@{ Length = 2048 } }
function Get-Content {
    param([string] $LiteralPath, [switch] $Raw, [string] $Encoding)
    return $script:metadataJson
}
function Get-FileHash {
    param([string] $LiteralPath, [string] $Algorithm)
    return [pscustomobject]@{ Hash = ('A' * 64) }
}
function Get-DevourPackageFileHash {param([string]$LiteralPath,[string]$Algorithm);Get-FileHash @PSBoundParameters}
$package = Read-DevourInstallPackage 'C:\FixturePackage'
Assert-True ($package.Arguments.EnableXrayReality -eq $true) 'The package must enable VLESS.'
Assert-True ($package.Arguments.XrayExecutablePath -ceq 'C:\FixturePackage\bin\engines\xray\xray.exe') 'Xray executable path differs from the installed RXRY0004 bundle.'
Assert-True ($package.Arguments.XrayManifestPath -ceq 'C:\FixturePackage\bin\engines\xray\xray.manifest.json') 'Xray manifest path differs from the installed RXRY0004 bundle.'
foreach ($relativePath in @('bin/engines/xray/xray.exe', 'bin/engines/xray/xray.manifest.json',
                           'bin/engines/xray/wintun.dll', 'bin/engines/xray/xray-license.txt',
                           'bin/engines/xray/wintun-license.txt')) {
    Assert-True ($relativePath -cnotin $packageFiles) "Optional Xray file became a core-package gate: $relativePath"
    $script:missingFile = $relativePath
    $withoutOptional=Read-DevourInstallPackage 'C:\FixturePackage'
    Assert-True ($withoutOptional.Arguments.EnableXrayReality -eq $true -and $withoutOptional.Arguments.WireGuardDllPath) 'Optional Xray failure prevented core provisioning or lost component verification request'
}
$script:missingFile = ''
Write-Host 'PASS package requests fixed RXRY0004 VLESS verification without making its files a core-package gate'

$script:service = [pscustomobject]@{ Name = 'DevourVpnAgent' }
$script:serviceBinding = [pscustomobject]@{
    ImagePath = '"' + (Join-Path $env:ProgramData 'DevourAgent\DevourVpnAgent.exe') + '"'
    ObjectName = 'LocalSystem'
}
$script:configuration = [pscustomobject]@{
    PipeName = '\\.\pipe\Devour.VpnAgent.v1'
    AllowedClientSid = 'S-1-5-21-100-200-300-1001'
    IdentityDirectory = (Join-Path $env:ProgramData 'DevourAgent\identity')
    WireGuardAdapterGuid = [byte[]]@(0xf3,0x7d,0x16,0xdf,0x9a,0xaa,0x4a,0xeb,0xae,0xe1,0x05,0x9c,0x03,0x47,0xab,0x20)
    EnableWireGuard = 1; EnableOpenVpn = 0
    EnableAmneziaWireGuard = 0; EnableHysteria2 = 0; EnableXrayReality = 0
}
function Test-DevourLegacyOpenVpn { return $false }
function Get-Service { param([string] $Name, [string] $ErrorAction); return $script:service }
function Test-Path { param([string] $LiteralPath, [string] $ErrorAction); return $true }
function Get-ItemProperty {
    param([string] $LiteralPath, [string] $ErrorAction)
    if ($LiteralPath -ceq 'HKLM:\SOFTWARE\Devour\VpnAgent') { return $script:configuration }
    if ($LiteralPath -ceq 'HKLM:\SYSTEM\CurrentControlSet\Services\DevourVpnAgent') { return $script:serviceBinding }
    throw 'Unexpected fixture registry path.'
}
foreach ($enabled in @(0, 1)) {
    $script:configuration.EnableXrayReality = $enabled
    Assert-True ((Get-DevourInstallMode $package $configuration.AllowedClientSid) -ceq 'Upgrade') 'A normal disabled or enabled Xray installation must be upgradeable.'
}
$script:configuration.EnableXrayReality = 2
Assert-Rejected { Get-DevourInstallMode $package $configuration.AllowedClientSid } 'differs from this package'
$script:configuration.EnableXrayReality = 1
$originalImagePath = $script:serviceBinding.ImagePath
$script:serviceBinding.ImagePath = '"C:\Foreign\agent.exe"'
Assert-Rejected { Get-DevourInstallMode $package $configuration.AllowedClientSid } 'differs from this package'
$script:serviceBinding.ImagePath = $originalImagePath
Write-Host 'PASS normal Xray upgrades are accepted while malformed flags and foreign service ownership fail closed'

$script:fixturePackage = $package
$script:provisioned = $null
function Get-DevourInstallerIdentity {
    return [pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-500'; Elevated = $true }
}
function Resolve-DevourTargetUserSid {
    param([string] $RequestedSid, [string] $CurrentSid, [bool] $Elevated)
    return $RequestedSid
}
function Read-DevourInstallPackage { param([string] $Root); return $script:fixturePackage }
function Try-DevourPreparedPackageResume { param($Package, [string] $Sid); return $false }
function Set-DevourInstallFailureStep {param([string]$Step)}
function Invoke-DevourProvision {
    param($Package, [string] $Sid)
    $script:provisioned = $Package.Arguments.Clone()
}
foreach ($previousXray in @(0, 1)) {
    $script:configuration.EnableXrayReality = $previousXray
    $script:fixturePackage.Arguments.EnableXrayReality = $true
    Invoke-DevourInstall 'C:\FixturePackage' $configuration.AllowedClientSid $true 'C:\FixturePackage\install-devour.ps1' $false $true
    Assert-True ($script:provisioned.EnableXrayReality -eq $true) 'The 0.3.49-to-0.3.50 MSI upgrade must enable VLESS even when the old selection was disabled.'
    Assert-True ($script:provisioned.XrayExecutablePath -ceq $package.Arguments.XrayExecutablePath -and
                 $script:provisioned.XrayManifestPath -ceq $package.Arguments.XrayManifestPath) 'The MSI upgrade lost the Xray bundle paths.'
    Assert-True ($script:provisioned.EnableAmneziaWireGuard -eq $true -and
                 $script:provisioned.EnableHysteria2 -eq $true -and
                 $script:provisioned.EnableOpenVpn -eq $false -and
                 $script:provisioned.RequireExistingOpenVpnRuntime -eq $true) 'The requested bundled engines or retained OpenVPN selection changed, or a nested OpenVPN install was allowed.'
}
Write-Host 'PASS MSI upgrade requests all bundled engines and retains the external OpenVPN policy'
Write-Host 'Windows Xray install package tests passed (3 groups; no machine operation executed).'
