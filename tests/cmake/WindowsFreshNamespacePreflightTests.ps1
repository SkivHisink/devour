[CmdletBinding()]
param([Parameter(Mandatory)][string]$SourceDirectory)
function Test-DevourUninstalledProtectionScope {return $false}
function Remove-DevourStalePrivateTemporaryFiles {}
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$source=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$errors)
if($errors.Count){throw 'Provisioner source did not parse'}
$coordinator=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-DevourProvisioningCoordinator'},$false)
if(-not$coordinator){throw 'Provisioning coordinator was not found'}
$preflight=@($coordinator.FindAll({param($n)
 $n -is [Management.Automation.Language.CommandAst] -and
 $n.GetCommandName() -ceq 'Invoke-DevourPreflightAttempt' -and
 $n.CommandElements.Count -eq 2 -and
 $n.CommandElements[1] -is [Management.Automation.Language.ScriptBlockExpressionAst] -and
 $n.CommandElements[1].Extent.Text.Contains('New-DevourPreparedReceipt $candidateValues')
},$true))
if($preflight.Count -ne 1){throw 'The actual first prepared-bootstrap preflight action is ambiguous'}
$action=[scriptblock]::Create($preflight[0].CommandElements[1].ScriptBlock.Extent.Text.Trim().TrimStart('{').TrimEnd('}'))

# Execute the ACTUAL product action. The filesystem/native boundaries below
# model a new empty namespace and a retry over its retained private parent.
# Old ordering reaches the receipt/native boundary with identity absent and
# fails exactly as the SYSTEM check on TrialStation did (RB_BOOT reason 9).
function Assert-DevourProtectedNamespace {
 param([string]$Root,[switch]$Create)
 if(-not$Create -or $Root -cne $InstallRoot){throw 'Wrong namespace admission'}
 $script:model.namespacePrivate=$true
 $script:events.Add('namespace')
}
function Assert-DevourPrivilegedPathChain {
 param([string]$Path,[switch]$CreateDirectory)
 if(-not$CreateDirectory -or $Path -cne $identityDirectory -or -not$script:model.namespacePrivate){throw 'Wrong identity parent admission'}
 if($script:model.identityExists -and -not$script:model.identityPrivate){throw 'Foreign identity parent must be refused'}
 $script:model.identityExists=$true;$script:model.identityPrivate=$true
 $script:events.Add('identity')
}
function Invoke-DevourCutoverStage {param([string]$Code,[scriptblock]$Action);&$Action}
function New-DevourPublicationValues {param($Wg,$Awg,$Hy,$Xr,$Ovpn);return [ordered]@{EnableOpenVpn=@{Type='DWord';Value=0}}}
function New-DevourPreparedReceipt {
 param($Values,$Policy,[string]$AgentTarget,[string]$AgentHash,[string]$ClientPath,[switch]$PreflightOnly,$PendingOpenVpn,[hashtable]$OpenVpnPlan)
 if(-not$script:model.identityExists -or -not$script:model.identityPrivate){throw 'RB_BOOT_PROTECTION_STATE: missing private identity parent before native check'}
 if(-not$PreflightOnly){throw 'The diagnostic must remain preflight-only'}
 $script:events.Add('receipt')
 return [ordered]@{magic='RBPF1';values=$Values}
}
function Get-DevourPreflightPath {return $InstallRoot+'\.preflight.json'}
function Write-DevourPreparedReceipt {param($Document,[string]$Path,[switch]$PreflightOnly);if(-not$PreflightOnly){throw 'Unexpected publication'};$script:events.Add('write-preflight')}
function Invoke-DevourPreparedOptionalOpenVpnSelfCheck {
 param($Prepared,[string]$DocumentPath)
 if(-not$script:model.identityExists -or -not$script:model.identityPrivate){throw 'Native identity parent is unavailable'}
 $script:events.Add('native-readonly')
 return $Prepared
}
$InstallRoot='C:\synthetic\DevourAgent';$identityDirectory=$InstallRoot+'\identity'
$wireGuardPlan=@{Source='C:\synthetic\wireguard.dll'};$WireGuardDllSha256='a'*64
$amneziaPlan=$null;$hysteria2Plan=$null;$xrayPlan=$null;$openVpnPlan=$null
$EnableOpenVpn=$false;$clientUsersPolicy=[pscustomobject]@{LegacySid='S-1-5-21-1-2-3-1001'}
$agentSource='C:\synthetic\devour-vpn-agent.exe';$agentHash='b'*64;$ClientExecutable='C:\synthetic\Devour.exe'
foreach($retry in @($false,$true)){
 $script:model=@{namespacePrivate=$retry;identityExists=$retry;identityPrivate=$retry}
 $script:events=[Collections.Generic.List[string]]::new()
 & $action
 if(($script:events -join ',') -cne 'namespace,identity,receipt,write-preflight,native-readonly'){throw 'Private identity was not admitted before the actual prepared/native bootstrap boundary'}
 if(-not$Script:VerifiedPreflight -or $Script:VerifiedPreflight.magic -cne 'RBPF1'){throw 'The verified preflight was not retained for normal installation'}
}
$script:model=@{namespacePrivate=$true;identityExists=$true;identityPrivate=$false}
$script:events=[Collections.Generic.List[string]]::new();$refused=$false
try{&$action}catch{if($_.Exception.Message -cne 'Foreign identity parent must be refused'){throw};$refused=$true}
if(-not$refused -or $script:events.Contains('receipt') -or $script:events.Contains('native-readonly')){throw 'Foreign parent reached the receipt/bootstrap boundary'}
'PASS fresh/retained private identity parent precedes actual readonly bootstrap; foreign state refuses'
