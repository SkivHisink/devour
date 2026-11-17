[CmdletBinding()]
param([Parameter(Mandatory = $true)][string] $SourceDirectory)

. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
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

# Exercise the production package/upgrade functions with in-memory fixtures.
# No entry point, registry, SCM, UAC, provisioner or engine is executed.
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
Assert-True ($package.Arguments.EnableHysteria2 -eq $true) 'The package must enable Hysteria2.'
Assert-True ($package.Arguments.EnableXrayReality -eq $true) 'Adding Hysteria2 must retain VLESS.'
Assert-True ($package.Arguments.Hysteria2ExecutablePath -ceq 'C:\FixturePackage\bin\engines\hysteria2\hysteria.exe') 'Hysteria2 executable path differs from the installed RHY20004 bundle.'
Assert-True ($package.Arguments.Hysteria2ManifestPath -ceq 'C:\FixturePackage\bin\engines\hysteria2\hysteria.manifest.json') 'Hysteria2 manifest path differs from the installed RHY20004 bundle.'
foreach ($relativePath in @('bin/engines/hysteria2/hysteria.exe',
                           'bin/engines/hysteria2/hysteria.manifest.json',
                           'bin/engines/hysteria2/hysteria-license.md')) {
    Assert-True ($relativePath -cnotin $packageFiles) "Optional Hysteria2 file became a core-package gate: $relativePath"
    $script:missingFile = $relativePath
    $withoutOptional=Read-DevourInstallPackage 'C:\FixturePackage'
    Assert-True ($withoutOptional.Arguments.EnableHysteria2 -eq $true -and $withoutOptional.Arguments.WireGuardDllPath) 'Optional Hysteria2 failure prevented core provisioning or lost component verification request'
}
$script:missingFile = ''
Write-Host 'PASS optional Hysteria2 uses fixed RHY20004 paths without vetoing the core package; privileged verification remains requested'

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
    EnableAmneziaWireGuard = 0; EnableHysteria2 = 0; EnableXrayReality = 1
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
    $script:configuration.EnableHysteria2 = $enabled
    Assert-True ((Get-DevourInstallMode $package $configuration.AllowedClientSid) -ceq 'Upgrade') 'A normal disabled or enabled Hysteria2 installation must be upgradeable.'
}
$script:configuration.EnableHysteria2 = 2
Assert-Rejected { Get-DevourInstallMode $package $configuration.AllowedClientSid } 'differs from this package'
$script:configuration.EnableHysteria2 = 1
$originalIdentity = $script:configuration.IdentityDirectory
$script:configuration.IdentityDirectory = 'C:\Foreign\identity'
Assert-Rejected { Get-DevourInstallMode $package $configuration.AllowedClientSid } 'differs from this package'
$script:configuration.IdentityDirectory = $originalIdentity
Write-Host 'PASS Hysteria2 0/1 upgrades are accepted; malformed flags and foreign identity fail closed'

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
function Invoke-DevourProvision {
    param($Package, [string] $Sid)
    Assert-True ($Sid -ceq $configuration.AllowedClientSid) 'The installing administrator replaced the retained app user.'
    $script:provisioned = $Package.Arguments.Clone()
}
foreach ($previousHysteria2 in @(0, 1)) {
    foreach ($retainedOpenVpn in @(0, 1)) {
        $script:configuration.EnableHysteria2 = $previousHysteria2
        $script:configuration.EnableOpenVpn = $retainedOpenVpn
        $script:configuration.EnableAmneziaWireGuard = $retainedOpenVpn
        $script:fixturePackage.Arguments.EnableHysteria2 = $true
        Invoke-DevourInstall 'C:\FixturePackage' $configuration.AllowedClientSid $true 'C:\FixturePackage\install-devour.ps1' $false $true
        Assert-True ($script:provisioned.EnableHysteria2 -eq $true -and $script:provisioned.EnableXrayReality -eq $true) 'The MSI upgrade must enable Hysteria2 and retain enabled VLESS.'
        Assert-True ($script:provisioned.Hysteria2ExecutablePath -ceq $package.Arguments.Hysteria2ExecutablePath -and
                     $script:provisioned.Hysteria2ManifestPath -ceq $package.Arguments.Hysteria2ManifestPath) 'The MSI upgrade lost the Hysteria2 bundle paths.'
        Assert-True ($script:provisioned.EnableAmneziaWireGuard -eq $true -and
                     $script:provisioned.EnableOpenVpn -eq [bool]$retainedOpenVpn -and
                     $script:provisioned.RequireExistingOpenVpnRuntime -eq $true) 'Requested bundled engines or retained OpenVPN selection changed, or a nested OpenVPN install was allowed.'
    }
}
Write-Host 'PASS MSI upgrade requests all bundled engines and retains the intended user/external OpenVPN policy'
Write-Host 'Windows Hysteria2 install package tests passed (3 groups; no machine operation executed).'
