param([Parameter(Mandatory)][string]$SourceDirectory,[string]$ProvisionSource)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility
Import-Module Microsoft.PowerShell.Management
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
if(-not $ProvisionSource){$ProvisionSource=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'}
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($ProvisionSource,[ref]$null,[ref]$errors)
if($errors.Count){throw 'Provisioner parse failed'}
foreach($name in @('ConvertTo-DevourAdapterGuid','Test-DevourOpenVpnAdapterComponent','Get-OpenVpnOwnershipValueName','Get-OpenVpnAdapterDriverContract',
 'Get-OwnedOpenVpnAdapterGuid','Test-DevourOpenVpnAdaptersPreflight','Assert-OpenVpnAdapterIdentity','Assert-OpenVpnLanDhcp')){
 $f=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
 # Optional normalizers let historical source fail inside actual inventory
 # admission before reaching helper-only assertions.
 if(-not$f -and $name -cin @('ConvertTo-DevourAdapterGuid','Test-DevourOpenVpnAdapterComponent')){continue}
 if(-not$f){throw ('Missing function '+$name)}
 . ([scriptblock]::Create($f.Extent.Text))
}
function Check([bool]$Condition,[string]$Message){if(-not$Condition){throw $Message}}
function Refuses([scriptblock]$Action){
 $refused=$false
 try{&$Action|Out-Null}catch{$refused=$true;Check ($_.Exception.Data['DevourFailureCode'] -ceq 'RB_OPENVPN_ADAPTER_REFUSED') 'Wrong refusal code'}
 Check $refused 'Unsafe inventory/ownership accepted'
}
$OpenVpnInterfaceAlias='DevourOpenVPN';$OpenVpnLanInterfaceAlias='DevourOpenVPNLAN'
$PinnedOpenVpnTapDriverVersion='9.27.0.0';$RegistryPath='HKLM:\SYNTHETIC-NOT-OPENED'
$primary='{A0112233-4455-4677-8899-AABBCCDDEEFF}';$lan='{B0112233-4455-4677-8899-AABBCCDDEEFF}'
$script:ownership=[pscustomobject]@{OpenVpnAdapterGuid=$primary;OpenVpnLanAdapterGuid=$lan}
# Match MSFT_NetAdapter: string GUID/component/version/status, UInt32 ifIndex,
# no HardwareId property (the real hardware ID comes from tapctl list instead).
$script:adapters=@(
 [pscustomobject]@{Name='DevourOpenVPN';InterfaceGuid=$primary.ToLowerInvariant();ComponentID='ovpn-dco';DriverVersionString='2.8.3.0';ifIndex=[uint32]2;Status='Disconnected'},
 [pscustomobject]@{Name='DevourOpenVPNLAN';InterfaceGuid=$lan;ComponentID='root\tap0901';DriverVersionString='9.27.0.0';ifIndex=[uint32]3;Status='Disconnected'},
 [pscustomobject]@{Name='ForeignTAP';InterfaceGuid='{C0112233-4455-4677-8899-AABBCCDDEEFF}';ComponentID='tap0901';DriverVersionString='9.24.6.601';ifIndex=[uint32]4;Status='Disconnected'})
function Test-Path {param([string]$LiteralPath);Check ($LiteralPath -ceq $RegistryPath) 'Unexpected path access';return $true}
function Get-ItemProperty {param([string]$LiteralPath,[string]$ErrorAction);Check ($LiteralPath -ceq $RegistryPath) 'Unexpected registry access';return $script:ownership}
# The registry-only inventory fixture has no retained post-uninstall debt.
function Read-DevourUninstalledOpenVpnOwnership {return ,([ordered]@{})}
function Get-NetAdapter {param([switch]$IncludeHidden,[string]$Name,[string]$ErrorAction);if($Name){return @($script:adapters|Where-Object {$_.Name -ceq $Name})};return $script:adapters}
function Get-NetIPInterface {param([uint32]$InterfaceIndex,[string]$AddressFamily,[string]$ErrorAction);return [pscustomobject]@{InterfaceIndex=[uint32]3;InterfaceAlias='DevourOpenVPNLAN';Dhcp='Enabled'}}
function Set-NetIPInterface {throw 'Read-only regression must not change DHCP'}
function New-ItemProperty {throw 'Read-only regression must not write registry'}
function Set-Service {throw 'Read-only regression must not change services'}
function Start-Process {throw 'Read-only regression must not execute a process'}

Check (Test-DevourOpenVpnAdaptersPreflight) 'Real string GUID inventory refused'
$records=@([pscustomobject]@{Guid=$primary;Name='DevourOpenVPN';HardwareId='ovpn-dco'},[pscustomobject]@{Guid=$lan;Name='DevourOpenVPNLAN';HardwareId='root\tap0901'})
Assert-OpenVpnAdapterIdentity 'DevourOpenVPN' $primary $records
Assert-OpenVpnAdapterIdentity 'DevourOpenVPNLAN' $lan $records
Assert-OpenVpnLanDhcp 'DevourOpenVPNLAN' $lan
foreach($component in @('root\tap0901','ROOT\TAP0901','tap0901','TAP0901')){
 $script:adapters[1].ComponentID=$component
 Check (Test-DevourOpenVpnAdaptersPreflight) 'Known TAP component spelling/case refused'
 Assert-OpenVpnAdapterIdentity 'DevourOpenVPNLAN' $lan $records
}
$script:adapters[1].ComponentID='root\foreign-tap'
Refuses {Test-DevourOpenVpnAdaptersPreflight}
$identityRefused=$false;try{Assert-OpenVpnAdapterIdentity 'DevourOpenVPNLAN' $lan $records}catch{$identityRefused=$true}
Check $identityRefused 'Unknown TAP component accepted by exact identity check'
$script:adapters[1].ComponentID='root\tap0901'
$script:adapters[0].ComponentID='OVPN-DCO'
Check (Test-DevourOpenVpnAdaptersPreflight) 'Known DCO component case refused'
Assert-OpenVpnAdapterIdentity 'DevourOpenVPN' $primary $records
$script:adapters[0].ComponentID='ovpn-dco'
foreach($value in @($primary,$primary.Trim('{}').ToLowerInvariant(),[Guid]$primary)){
 Check ((ConvertTo-DevourAdapterGuid $value) -ceq $primary) 'Guid/string normalization diverged'
}
foreach($value in @($null,'',[Guid]::Empty,'not-a-guid',7)){Refuses {ConvertTo-DevourAdapterGuid $value}}
$script:adapters[0].InterfaceGuid=[Guid]$primary
Check (Test-DevourOpenVpnAdaptersPreflight) 'Guid caller compatibility lost'
$script:adapters[0].InterfaceGuid=$primary
$script:adapters[0].ComponentID='foreign-driver';Refuses {Test-DevourOpenVpnAdaptersPreflight};$script:adapters[0].ComponentID='ovpn-dco'
$script:ownership.OpenVpnLanAdapterGuid=$primary;Refuses {Test-DevourOpenVpnAdaptersPreflight};$script:ownership.OpenVpnLanAdapterGuid=$lan
$script:adapters=@($script:adapters|Where-Object {$_.Name -cne 'DevourOpenVPNLAN'})
$script:ownership.PSObject.Properties.Remove('OpenVpnLanAdapterGuid')
Check (-not(Test-DevourOpenVpnAdaptersPreflight)) 'Missing unprovisioned LAN must remain pending; foreign older TAP is not owned'
Write-Output 'OpenVPN MSFT_NetAdapter string GUID regression PASS; Guid compatibility, UInt32 ifIndex, exact ownership/driver, foreign older TAP and pending LAN; fake native boundaries only.'
