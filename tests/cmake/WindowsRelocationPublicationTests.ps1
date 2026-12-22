[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SourceDirectory,
    [Parameter(Mandatory)][string]$HelperDirectory
)
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
try {
$script:fixtureScenario='initial dependency and receipt construction'
# Load only the exact already-built unit helper. The inert package DLL below
# remains receipt input and is never loaded or treated as native authority.
$fixtureLoader=Join-Path $HelperDirectory 'devour-installer-native.ps1'
$fixturePin=[regex]::Match([IO.File]::ReadAllText($fixtureLoader),"DevourInstallerNativeExpectedSha256='([a-f0-9]{64})'")
if(-not $fixturePin.Success){throw 'Built fixture loader has no immutable assembly pin'}
$fixtureNativeBytes=[IO.File]::ReadAllBytes((Join-Path $HelperDirectory 'DevourInstallerNative.dll'))
$fixtureSha=[Security.Cryptography.SHA256]::Create()
try{$fixtureHash=[BitConverter]::ToString($fixtureSha.ComputeHash($fixtureNativeBytes)).Replace('-','').ToLowerInvariant()}finally{$fixtureSha.Dispose()}
if($fixtureHash -cne $fixturePin.Groups[1].Value){throw 'Built fixture helper differs from its exact loader pin'}
[void][Reflection.Assembly]::Load($fixtureNativeBytes)
function Initialize-DevourInstallerNative {}
$InstallAttemptId='a26e9ac9-5ba5-49b1-9bc2-7433cf50906d'
# Load exported cmdlets before fake boundaries: first ConvertTo-Json otherwise
# auto-imports Utility and replaces the fixture's Get-FileHash function.
# Management exports must likewise never replace registry/SCM/file mocks later.
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
Import-Module Microsoft.PowerShell.Management -ErrorAction Stop
function Expect([bool]$Ok,[string]$Message){if(-not $Ok){throw $Message}}
function Reject([scriptblock]$Action){$caught=$false;try{& $Action}catch{$caught=$true;$script:lastRefusal=$_.Exception.Message};Expect $caught 'Expected production refusal'}
$source=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'
$Script:ProvisionerSourcePath=$source
$RequireExistingOpenVpnRuntime=$false
$EnableOpenVpn=$false
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$errors)
Expect ($errors.Count -eq 0) 'Production script parse failure'
$names=@('Get-DevourOpenVpnRuntimeNames','Assert-DevourPreparedExistingOpenVpn','Get-DevourPreparedPath','Write-DevourPreparedReceipt','New-DevourPreparedReceipt','Read-DevourPreparedReceipt','Complete-DevourPreparedRelocation','Resume-DevourPreparedRelocation','Publish-DevourPreparedTuple','Start-DevourPreparedAgent','Remove-DevourStoppedLegacyHelper','Get-DevourWindowsUsersProvisioningPolicy','Get-DevourUninstallDeletionPlan','Retain-DevourPrivilegedInput','Assert-DevourPrivilegedExecutable','Test-Hysteria2Bundle','Test-XrayRealityBundle','Test-OpenVpnBundle','Test-AmneziaWireGuardBundle','Install-OpenVpnEngine','Invoke-Uninstall','Invoke-DevourUninstallProtectionCleanup','Remove-DevourCanonicalUninstallFile','Invoke-DevourCutoverStage','Invoke-DevourPreparedSelfCheck','Invoke-DevourPreflightAttempt','New-DevourPreflightScratch','Remove-DevourPreflightScratch','Retire-DevourVerifiedOpenVpnIntent','Remove-DevourVerifiedIntentFile','Get-DevourOpenVpnIntentPath','Read-DevourOpenVpnRecoveryIntent','Initialize-DevourPrivilegedPathNative','Get-DevourPreflightPath','Initialize-DevourPrivilegedPathNative')
$definitions=@{}
$names+=@('Test-DevourOpenVpnRuntimePinPath','Test-DevourPreparedPackageReplacement','Test-DevourPreparedRequiresPackageUpgrade','Get-DevourCorePublicationValues','ConvertTo-DevourCorePrepared','Invoke-DevourOptionalOpenVpnAction')
$names+=@('Get-DevourInstallerDependencyPath','Get-DevourOptionalEnginePinComponent','Invoke-DevourOptionalEngineAction','Get-DevourWithoutOptionalEngineValues','Get-DevourOptionalEngineUnavailableReason')
$names+=@('ConvertTo-DevourWithoutOptionalEnginePrepared','Get-DevourBootstrapProtectionContext','Set-DevourOwnedServiceRegistration','Invoke-DevourScCommand','Invoke-DevourTransientIoRetry','Get-DevourIoWin32','Assert-DevourOpenVpnIntentAuthority','Get-DevourOpenVpnIntentIdentity','Assert-DevourRetainedOpenVpnIntentUnchanged','Test-DevourPublishedRegistryValue')
$names+='Invoke-DevourCommittedUninstallCleanup'
foreach($name in $names){
 $n=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false);Expect ($null -ne $n) $name
 $text=$n.Extent.Text
 if($name -ceq 'Invoke-DevourCommittedUninstallCleanup'){
  # Redirect only the fixed diagnostic debt directory; retain real cleanup
  # decisions and registry/service deletion against the fixture OS maps.
  $text=$text.Replace("[Environment]::GetFolderPath('ProgramFiles')",'$script:FixtureProgramFiles')
 }
 $definitions[$name]=[scriptblock]::Create($text);. $definitions[$name]
}
# Only actual production functions are extracted. Lowest-level registry,
# native executable/SCM and ACL observations below are confined fake boundaries.
# The durable file I/O runs in checkout-local TEMP, never ProgramData.
$InstallRoot=[IO.Path]::GetFullPath((Join-Path $env:TEMP ('r4-publication-'+[Guid]::NewGuid().ToString('N'))))
[void][IO.Directory]::CreateDirectory($InstallRoot)
$script:FixtureProgramFiles=Join-Path $InstallRoot 'fixture-program-files'
[void][IO.Directory]::CreateDirectory($script:FixtureProgramFiles)
# Fixed inert package dependencies exercise the actual resolver without
# probing source-tree loader paths or loading an executable/native helper.
$fixturePackage=Join-Path $InstallRoot 'fixture-package'
[void][IO.Directory]::CreateDirectory($fixturePackage)
foreach($leaf in @('provision-agent.ps1','devour-install-diagnostics.ps1','devour-user-account.ps1','devour-installer-native.ps1','DevourInstallerNative.dll')){
    [IO.File]::WriteAllText((Join-Path $fixturePackage $leaf),('INERT fixture dependency; never loaded: '+$leaf))
}
$Script:ProvisionerSourcePath=Join-Path $fixturePackage 'provision-agent.ps1'
$RegistryPath='HKLM:\TEST-ONLY\R4';$ServiceName='TEST-ONLY-MAIN';$AmneziaWireGuardServiceName='TEST-ONLY-AWG';$PipeName='TEST-ONLY-PIPE'
$AmneziaWireGuardReserveServiceName='TEST-ONLY-AWG-RESERVE'
$ClientExecutable=Join-Path $InstallRoot 'client.exe';$Agent=Join-Path $InstallRoot 'DevourVpnAgent.exe';$Dll=Join-Path $InstallRoot 'wireguard.dll'
$AgentExecutable=$Agent
foreach($path in @($ClientExecutable,$Agent,$Dll)){[IO.File]::WriteAllText($path,'synthetic data; never executable')}
$runtimeFiles=@();$LegacyHysteria2EngineFiles=@();$LegacyXrayEngineFiles=@();$Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
$script:state=@{};$script:services=@{};$script:boundary=0;$script:dieAt=0;$script:trace=@();$script:badPath=''
function Boundary([string]$Name){$script:boundary++;$script:trace+=$Name;if($script:boundary -eq $script:dieAt){throw ('simulated process death: '+$Name)}}
function Assert-DevourProtectedNamespace {param([string]$Root) Expect ($Root -ceq $InstallRoot) 'Escaped temporary namespace'}
function Assert-DevourPrivilegedPathChain {param([string]$Path,[switch]$CreateDirectory) if($Path -ceq $script:badPath){throw 'fake junction/writable chain refused'};if($CreateDirectory){[void][IO.Directory]::CreateDirectory($Path)}}
function Hold-DevourPrivilegedFile {param([string]$Path) if($Path -ceq $script:badPath){throw 'fake reparse/user-writable input'};return ,[IO.MemoryStream]::new()}
function Get-FileHash {param([Alias('Path')][string]$LiteralPath,[string]$Algorithm) $sha=[Security.Cryptography.SHA256]::Create();try{return [pscustomobject]@{Hash=([BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($LiteralPath))) -replace '-','')}}finally{$sha.Dispose()}}
function Test-Path {param([Alias('Path')][string]$LiteralPath,[string]$PathType) if($LiteralPath -ceq $RegistryPath){return $script:state.Count -gt 0};if($PathType -ceq 'Container'){return [IO.Directory]::Exists($LiteralPath)};if($PathType -ceq 'Leaf'){return [IO.File]::Exists($LiteralPath)};return [IO.File]::Exists($LiteralPath) -or [IO.Directory]::Exists($LiteralPath)}
function Get-ItemProperty {param([string]$LiteralPath,[string]$ErrorAction)
 foreach($name in @($AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName)){
  if($LiteralPath -ceq ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$name)){Expect ($script:services.ContainsKey($name)) 'Inspected absent synthetic helper';return $script:services[$name]}
 }
 Expect ($LiteralPath -ceq $RegistryPath) 'Registry escaped fake root';return [pscustomobject]$script:state
}
function New-Item {param([string]$Path,[switch]$Force) Expect ($Path -ceq $RegistryPath) 'Registry escaped fake root';Boundary 'registry-create'}
function New-DevourRestrictedRegistryKey {param($Path) New-Item -Path $Path}
function Get-RegistrySnapshot {
 $values=[ordered]@{}
 foreach($name in $script:state.Keys){
  $value=$script:state[$name]
  $kind=if($value -is [int]){'DWord'}elseif($value -is [byte[]]){'Binary'}elseif($value -is [string[]]){'MultiString'}else{'String'}
  $values[$name]=@{Kind=$kind;Value=$value}
 }
 return [pscustomobject]@{Existed=$script:state.Count -gt 0;Values=$values}
}
function New-ItemProperty {param([Alias('LiteralPath')][string]$Path,[string]$Name,[string]$PropertyType,$Value,[switch]$Force) Expect ($Path -ceq $RegistryPath) 'Registry escaped fake root';$script:state[$Name]=$Value;Boundary ('registry:'+ $Name)}
function Remove-ItemProperty {param([string]$Path,[string]$Name,[string]$ErrorAction) Expect ($Path -ceq $RegistryPath) 'Registry escaped fake root';[void]$script:state.Remove($Name);Boundary ('remove:'+ $Name)}
function Set-Acl {param([string]$LiteralPath,$AclObject) Expect ($LiteralPath -ceq $RegistryPath) 'ACL escaped fake registry';Boundary 'registry-acl'}
function Set-RestrictedRegistryAcl {param([string]$Path) Expect ($Path -ceq $RegistryPath) 'Registry escaped fake root';Boundary 'registry-final-acl'}
function Invoke-DevourPreparedHistory {param([string]$AgentTarget) Expect ($AgentTarget -ceq $Agent) 'Wrong fixed history binary';Boundary 'history'}
function Get-Service {param([string]$Name,[string]$ErrorAction) Expect ($Name -in @($ServiceName,$AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName)) 'SCM escaped fixed names';$service=$script:services[$Name];if($service){Boundary ('scm-get:'+ $Name)};return $service}
function Stop-Service {param([string]$Name,[switch]$Force,[string]$ErrorAction) $script:services[$Name].Status='Stopped';Boundary 'scm-stop'}
function sc.exe {
 param([string]$Command,[string]$Name,[Parameter(ValueFromRemainingArguments=$true)][string[]]$Options)
 Expect ($Name -in @($ServiceName,$AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName)) 'Unsafe SCM service name'
 if($Command -ceq 'delete'){Expect (-not $Options) 'Unexpected delete options';[void]$script:services.Remove($Name);Boundary ('scm-delete:'+ $Name)}
 elseif($Command -cin @('create','config')){
  if($Name -ceq $ServiceName){
   Expect (($Options -join '|') -ceq ('binPath=|"'+$Agent+'"|start=|disabled|obj=|LocalSystem|depend=|BFE/Nsi/Tcpip')) 'Wrong fixed main service configuration'
   if($Command -ceq 'create'){New-Service -Name $Name -BinaryPathName ('"'+$Agent+'"') -StartupType Disabled}
   else{Expect ($script:services.ContainsKey($Name)) 'Configured absent main service';$script:services[$Name]|Add-Member NoteProperty ImagePath ('"'+$Agent+'"') -Force;$script:services[$Name]|Add-Member NoteProperty StartType 'Disabled' -Force;Boundary ('scm-config:'+ $Name)}
  }else{
   $suffix=if($Name -ceq $AmneziaWireGuardServiceName){' --amneziawg-tunnel-helper'}else{' --amneziawg-tunnel-reserve-helper'}
   $image='"'+$Agent+'"'+$suffix
   Expect ($Command -ceq 'config' -and ($Options -join '|') -ceq ('binPath=|'+$image+'|start=|demand|obj=|LocalSystem')) 'Wrong fixed helper repair configuration'
   Expect ($script:services.ContainsKey($Name) -and $script:services[$Name].Status -ceq 'Stopped') 'Repair bypassed helper stop barrier'
   $script:services[$Name].ImagePath=$image;$script:services[$Name].ObjectName='LocalSystem';$script:services[$Name].StartType='DemandStart';Boundary ('scm-config:'+ $Name)
  }
 }else{throw 'Unexpected SCM action'}
 $global:LASTEXITCODE=0
}
function Invoke-DevourBoundedCommand {param([string]$Executable,[string[]]$Arguments,[int]$TimeoutSeconds=30)
 Expect ($Executable -ceq (Join-Path ([Environment]::SystemDirectory) 'sc.exe')) 'Native execution escaped fixed synthetic SCM boundary'
 & sc.exe @Arguments
 return [pscustomobject]@{ExitCode=0;Output=@()}
}
function New-Service {param([string]$Name,[string]$BinaryPathName,[string]$DisplayName,[string]$StartupType) Expect ($Name -ceq $ServiceName -and $BinaryPathName -ceq ('"'+$Agent+'"')) 'Wrong agent tuple';$script:services[$Name]=[pscustomobject]@{Name=$Name;Status='Stopped';ImagePath=$BinaryPathName;ObjectName='LocalSystem';StartType=$StartupType};Boundary 'scm-create'}
function Set-Service {param([string]$Name,[string]$StartupType,[string]$ErrorAction) Expect ($Name -ceq $ServiceName -and $StartupType -ceq 'Automatic') 'Service policy escaped fixed main service';$script:services[$Name].StartType=$StartupType;Boundary 'scm-automatic'}
function Set-AgentServiceRecovery {param([string]$Name) Boundary 'scm-recovery'}
function Set-DevourPublicAgentImageAccess {param($AgentTarget,$AgentHash,$AllowedSids) Expect ($AgentTarget -ceq $Agent) 'Image grant escaped';Boundary 'image-access-restore'}
function Assert-DevourPublicAgentImageAccess {param($AgentTarget,$AgentHash,$AllowedSids) Expect ($AgentTarget -ceq $Agent) 'Image proof escaped';Boundary 'image-access-poststart'}
function Assert-DevourPublishedAgentAdmission {param($Values,$Policy,$AgentTarget,$AgentHash) Assert-DevourPublicAgentImageAccess $AgentTarget $AgentHash $Policy.AllowedSids;Boundary 'kernel-admission-poststart'}
$script:bootstrapExecutables=@()
function Invoke-DevourBootstrapCommand {param([string]$Executable,[string]$DocumentPath) $script:bootstrapExecutables+=$Executable;Boundary 'readonly-bootstrap';return [pscustomobject]@{ExitCode=$script:bootstrapExit;Output=@('RB_BOOT_OK')}}
function Invoke-DevourPreparedOptionalOpenVpnSelfCheck {param($Prepared,$DocumentPath) Invoke-DevourPreparedSelfCheck $Prepared -DocumentPath $DocumentPath;return $Prepared}
# Completion now owns a transaction on direct resume. Keep its OS boundaries
# synthetic: rollback restores only this fixture's maps and checkout-local bytes.
$script:LiveTransaction=$null
function Get-DevourServiceState {
 $exists=$script:services.ContainsKey($ServiceName)
 return [pscustomobject]@{AgentExisted=$exists;AgentWasRunning=($exists -and $script:services[$ServiceName].Status -ceq 'Running');AgentStartType='Automatic'}
}
function Invoke-DevourCaptureReplacementSession {
 # The real incoming pin/verb/authentication is tested by maintenance-origin.
 # This seam is inert and proves the prepared completion calls it before stop.
 Expect ((Get-DevourServiceState).AgentExisted) 'Prepared session capture ran without an installed agent'
 $script:trace+='incoming-session-capture'
}
function Start-LiveTransaction {param([string]$Root)
 Expect ($Root -ceq $InstallRoot) 'Transaction escaped fake root'
 Expect (-not $script:LiveTransaction) 'Nested synthetic transaction'
 $state=@{};foreach($key in $script:state.Keys){$state[$key]=$script:state[$key]}
 $services=@{};foreach($key in $script:services.Keys){$properties=@{};foreach($p in $script:services[$key].PSObject.Properties){$properties[$p.Name]=$p.Value};$services[$key]=[pscustomobject]$properties}
 $script:LiveTransaction=[pscustomobject]@{Files=[Collections.Generic.List[object]]::new();State=$state;Services=$services}
 return $script:LiveTransaction
}
function Backup-LiveFile {param([string]$Path)
 Expect ($Path.StartsWith($InstallRoot+'\')) 'Backup escaped fake root'
 foreach($record in $script:LiveTransaction.Files){if($record.Path -ceq $Path){return}}
 $existed=[IO.File]::Exists($Path);$bytes=if($existed){[IO.File]::ReadAllBytes($Path)}else{$null}
 $script:LiveTransaction.Files.Add([pscustomobject]@{Path=$Path;Existed=$existed;Bytes=$bytes})
}
# The dedicated MSI/prepared-start tests cover opaque protection state/floor
# compensation. Keep this fixture's publication boundary independent of it.
function Backup-DevourProtectionSnapshot {}
function Undo-LiveTransaction {param($PreviousServices,$Failure)
 Expect ($null -ne $script:LiveTransaction) 'Rollback lost its synthetic transaction'
 $transaction=$script:LiveTransaction;$script:LiveTransaction=$null
 Stop-DevourServicesAndWait -Root $InstallRoot
 foreach($record in $transaction.Files){if($record.Existed){[IO.File]::WriteAllBytes($record.Path,[byte[]]$record.Bytes)}elseif([IO.File]::Exists($record.Path)){[IO.File]::Delete($record.Path)}}
 $script:state=$transaction.State;$script:services=$transaction.Services;$script:trace+='synthetic-rollback-restored'
 throw (New-DevourInstallException -SourceFailure $Failure -RollbackResult 'Restored')
}
function Complete-LiveTransaction {Expect ($null -ne $script:LiveTransaction) 'Commit lost its synthetic transaction';$script:LiveTransaction=$null}
$script:scratchBase=Join-Path $env:TEMP ('private-preflight-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($script:scratchBase)
function New-DevourPreflightScratch {
 $p=Join-Path $script:scratchBase ('preflight-'+[Guid]::NewGuid().ToString('N'));[void][IO.Directory]::CreateDirectory($p)
 return [pscustomobject]@{Path=$p;Id='synthetic owned directory'}
}
function Remove-DevourPreflightScratch {param($Scratch)
 Expect ($Scratch.Path.StartsWith($script:scratchBase+'\')) 'Scratch escaped fake boundary'
 $file=Join-Path $Scratch.Path '.bootstrap-preflight-v1.json';if([IO.File]::Exists($file)){[IO.File]::Delete($file)}
 if(@(Get-ChildItem -LiteralPath $Scratch.Path -Force).Count -eq 0){[IO.Directory]::Delete($Scratch.Path)}
}
function Remove-DevourVerifiedIntentFile {param([string]$Path) Expect ($Path -ceq (Get-DevourOpenVpnIntentPath)) 'Intent path escaped';[IO.File]::Delete($Path)}
function Write-DevourPrivateBytes {param([string]$Path,[byte[]]$Bytes,[bool]$Replace=$true) [IO.File]::WriteAllBytes($Path,$Bytes)}
function Get-DevourServiceBootstrapReason {return 8}
function Copy-FileIfDifferent {param([string]$Source,[string]$Destination) if($Source -cne $Destination){Expect ($Source.StartsWith($InstallRoot) -and $Destination -ceq $Agent) 'Escaped fake copy';[IO.File]::WriteAllBytes($Destination,[IO.File]::ReadAllBytes($Source));Boundary 'agent-copy'}}
function Start-Service {param([string]$Name,[string]$ErrorAction) Boundary 'scm-start';if($script:failStart){throw 'Synthetic localized service failure'};$script:services[$Name].Status='Running'}
function Start-DevourServiceAndWait {param([string]$Name) Expect ($Name -ceq $ServiceName) 'Service start escaped fixed main service';Start-Service -Name $Name -ErrorAction Stop;Expect ($script:services[$Name].Status -ceq 'Running') 'Synthetic service did not reach Running'}
$script:bootstrapExit=0;$script:failStart=$false
function Start-Sleep {param([int]$Seconds,[int]$Milliseconds)}
function Stop-DevourServicesAndWait {param([string]$Root) foreach($name in @($ServiceName,$AmneziaWireGuardServiceName)){if($script:services[$name]){$script:services[$name].Status='Stopped'}};$script:trace+='fixed-stop-barrier'}
function Invoke-OwnedWfpCleanup {param([switch]$LegacyNamespace,[string]$PreparedExecutable,[string]$ExpectedSha256) Expect $LegacyNamespace 'Legacy guard cleanup missing';$script:trace+='exact-owned-wfp-cleanup'}
$sid='S-1-5-21-1-2-3-1001';$policy=Get-DevourWindowsUsersProvisioningPolicy $sid @() '' $false $false
$values=[ordered]@{}
foreach($key in @('PipeName','AllowedClientSid','AllowedClientSha256','IdentityDirectory','WireGuardDllPath','WireGuardDllSha256','WireGuardAdapterName','WireGuardTunnelType','ProbePrimaryHost','ProbePrimaryPath','ProbePrimaryFaultDomain','ProbeSecondaryHost','ProbeSecondaryPath','ProbeSecondaryFaultDomain')){$values[$key]=@{Type='String';Value='synthetic'}}
$values.PipeName.Value=$PipeName;$values.AllowedClientSid.Value=$sid;$values.AllowedClientSha256.Value=(Get-FileHash $ClientExecutable).Hash.ToLowerInvariant();$values.IdentityDirectory.Value=Join-Path $InstallRoot 'identity';$values.WireGuardDllPath.Value=$Dll;$values.WireGuardDllSha256.Value=(Get-FileHash $Dll).Hash.ToLowerInvariant();$values.WireGuardTunnelType.Value='Devour'
foreach($key in @('EnableWireGuard','EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality','EnableOpenVpn')){$values[$key]=@{Type='DWord';Value=0}};$values.EnableWireGuard.Value=1
$values.AllowedClientSids=@{Type='MultiString';Value=[string[]]@($sid)};$values.WireGuardAdapterGuid=@{Type='Binary';Value=[byte[]](0..15)}
$values.IndividualUserProofsV1=@{Type='String';Value=('{"magic":"RBUACCT1","sids":["'+$sid+'"]}')}
$receipt=New-DevourPreparedReceipt $values $policy $Agent (Get-FileHash $Agent).Hash.ToLowerInvariant() $ClientExecutable
function Reset-RetainedState {
    $script:LiveTransaction=$null
    $script:state=@{};$script:services=@{$AmneziaWireGuardServiceName=[pscustomobject]@{Name=$AmneziaWireGuardServiceName;Status='Running';ImagePath=('"'+(Join-Path $env:ProgramData 'Devour\VpnAgent\DevourVpnAgent.exe')+'" --amneziawg-tunnel-helper');ObjectName='LocalSystem';StartType='Automatic'}}
    $script:boundary=0;$script:dieAt=0;$script:trace=@();$receipt.phase='Prepared';Write-DevourPreparedReceipt $receipt
}
function Expect-RepairedHelper {
 Expect ($script:services.ContainsKey($AmneziaWireGuardServiceName)) 'Owned helper registration was deleted during repair'
 $helper=$script:services[$AmneziaWireGuardServiceName]
 Expect ($helper.Status -ceq 'Stopped' -and $helper.ImagePath -ceq ('"'+$Agent+'" --amneziawg-tunnel-helper') -and $helper.ObjectName -ceq 'LocalSystem' -and $helper.StartType -ceq 'DemandStart') 'Owned helper did not retain exact stopped in-place DemandStart registration'
 Expect ($script:trace -notcontains ('scm-delete:'+$AmneziaWireGuardServiceName)) 'Repair deleted the owned helper'
}
function New-Invocation {
    # New function invocation scope: only the OS fixture state survives. Receipt
    # is read/validated anew, never an in-memory prepared tuple from first run.
    & { foreach($name in $definitions.Keys){if($name -notin @('New-DevourPreflightScratch','Remove-DevourPreflightScratch','Remove-DevourVerifiedIntentFile')){. $definitions[$name]}};Resume-DevourPreparedRelocation } | Out-Null
}
$script:fixtureScenario='baseline prepared resume'
Reset-RetainedState;New-Invocation;$count=$script:boundary
Expect ($script:services[$ServiceName].Status -ceq 'Running') 'Baseline did not publish'
Expect-RepairedHelper
Expect ($script:trace.IndexOf('exact-owned-wfp-cleanup') -lt $script:trace.IndexOf('scm-config:'+ $AmneziaWireGuardServiceName)) 'Helper repair precedes guard proof'
$script:fixtureScenario='prepared replacement captures existing session before stop'
Reset-RetainedState;$script:services[$ServiceName]=[pscustomobject]@{Name=$ServiceName;Status='Running'}
New-Invocation
Expect ($script:trace.IndexOf('incoming-session-capture') -ge 0 -and $script:trace.IndexOf('incoming-session-capture') -lt $script:trace.IndexOf('fixed-stop-barrier')) 'Existing-agent prepared replacement stopped before incoming session capture'
$script:fixtureScenario='prepared publication after the canonical restart barrier'
Reset-RetainedState
$script:services[$AmneziaWireGuardServiceName]=[pscustomobject]@{
    Name=$AmneziaWireGuardServiceName;Status='Stopped';ImagePath=('"'+$Agent+'" --amneziawg-tunnel-helper')
    ObjectName='LocalSystem';StartType='DemandStart';Start=3
}
foreach($key in $values.Keys){$script:state[$key]=$values[$key].Value}
$script:state.ClientUsersPolicyV1=$policy.PolicyText
$script:state.AllowedClientSha256='b'*64
$stopped=Start-LiveTransaction -Root $InstallRoot
$script:trace=@()
Complete-DevourPreparedRelocation (Read-DevourPreparedReceipt) -RuntimeAlreadyStopped -PreserveCurrentNamespace
Complete-LiveTransaction
Expect ($script:trace -notcontains 'fixed-stop-barrier' -and $script:trace -notcontains 'incoming-session-capture' -and
    $script:trace -notcontains 'exact-owned-wfp-cleanup' -and $script:trace -notcontains ('scm-config:'+$AmneziaWireGuardServiceName)) 'Canonical publication repeated stopped runtime or legacy repair'
$registryWrites=@($script:trace|Where-Object {$_ -like 'registry:*'})
Expect (($registryWrites -join ',') -ceq 'registry:AllowedClientSha256' -and $script:services[$ServiceName].Status -ceq 'Running') 'Canonical publication rewrote unchanged registry values or failed to start'
Write-Host 'PASS canonical publication starts once, preserves unchanged values and skips legacy network cleanup'
for($fault=1;$fault -le $count;$fault++){
    $script:fixtureScenario='publication fault/retry boundary '+$fault
    Reset-RetainedState;$script:dieAt=$fault;Reject {New-Invocation};$script:dieAt=0;New-Invocation
    Expect ($script:services[$ServiceName].Status -ceq 'Running') 'Fresh invocation failed publication';Expect-RepairedHelper
    Expect ($script:state.ClientUsersPolicyV1 -ceq $policy.PolicyText -and $script:state.AllowedClientSids[0] -ceq $sid) 'Policy/epoch/catalogue reset'
    Expect (([IO.File]::ReadAllText((Get-DevourPreparedPath))|ConvertFrom-Json).phase -ceq 'Completed') 'Receipt not completed'
}
$script:fixtureScenario='retained policy, bootstrap and startup refusals'
Reset-RetainedState;$script:state.ClientUsersPolicyV1='different committed policy';Reject {New-Invocation};Expect ($script:services[$AmneziaWireGuardServiceName].Status -ceq 'Running') 'Refusal stopped service'
Reset-RetainedState;$script:bootstrapExit=15;Reject {New-Invocation};$script:bootstrapExit=0
Expect ($script:services[$AmneziaWireGuardServiceName].Status -ceq 'Running' -and $script:state.Count -eq 0 -and $script:trace -notcontains 'fixed-stop-barrier') 'Bootstrap refusal crossed stop/publication barrier'
Reset-RetainedState;$script:failStart=$true;Reject {New-Invocation};$script:failStart=$false
$failed=[IO.File]::ReadAllText((Get-DevourPreparedPath))|ConvertFrom-Json
# Raw stub Start-Service has no primary reason. The later reader returns8,
# but R12 forbids rewriting the frozen unknown0 with a later observation.
Expect ($failed.phase -ceq 'Prepared' -and $failed.bootstrap_reason -eq 0 -and $script:lastRefusal -cmatch '^RB_AGENT_START_FAILED:') 'Undefined/generic or remapped post-cutover start failure'
Expect (-not $script:services.ContainsKey($ServiceName) -and $script:services[$AmneziaWireGuardServiceName].Status -ceq 'Running' -and $script:services[$AmneziaWireGuardServiceName].ImagePath -ceq ('"'+(Join-Path $env:ProgramData 'Devour\VpnAgent\DevourVpnAgent.exe')+'" --amneziawg-tunnel-helper') -and $script:trace -contains 'synthetic-rollback-restored') 'Failed new agent left a half-installed service or lost previous helper'
New-Invocation;Expect ($script:services[$ServiceName].Status -ceq 'Running') 'Same-package retry after restored prepared receipt failed'
# Exact LA04/04b shape: .45 GUI rollback/.48 new agent/protected Prepared v1/
# retained domain proof/old helper absent. All SIDs and file bytes synthetic.
& {
    $oldBytes=[IO.File]::ReadAllBytes($Agent);$new=Join-Path $InstallRoot 'new-package-agent.exe'
    [IO.File]::WriteAllText($new,'synthetic .49; NEVER executable');$AgentExecutable=$new
    function Get-InstalledAgentVersion {param([string]$Executable) if([IO.File]::ReadAllText($Executable) -ceq 'synthetic .49; NEVER executable'){return [version]'0.3.49'};return [version]'0.3.48'}
    $originalClient=[IO.File]::ReadAllBytes($ClientExecutable)
    $replacementBoundaries=0
    for($fault=0;$fault -le $replacementBoundaries;$fault++){
        $script:fixtureScenario='legacy .48 package replacement boundary '+$fault
        [IO.File]::WriteAllBytes($Agent,$oldBytes);[IO.File]::WriteAllBytes($ClientExecutable,$originalClient)
        $script:state=@{};foreach($key in $values.Keys){$script:state[$key]=$values[$key].Value};$script:state.ClientUsersPolicyV1=$policy.PolicyText
        $script:services=@{$ServiceName=[pscustomobject]@{Status='Stopped';ImagePath=('"'+$Agent+'"')}}
        $old=[pscustomobject]($receipt|ConvertTo-Json -Depth 10 -Compress|ConvertFrom-Json)
        $old.magic='RBPREP1';$old.phase='Prepared';foreach($name in @('source_agent','previous_agent_sha256','bootstrap_reason')){$old.PSObject.Properties.Remove($name)}
        Write-DevourPreparedReceipt $old;[IO.File]::WriteAllText($ClientExecutable,'synthetic .49 GUI after .45 rollback')
        $script:boundary=0;$script:dieAt=$fault;$script:trace=@()
        try{Resume-DevourPreparedRelocation -AllowPackageReplacement|Out-Null}catch{if($fault -eq 0){throw}}
        if($fault -eq 0){$replacementBoundaries=$script:boundary}
        $script:dieAt=0;Resume-DevourPreparedRelocation -AllowPackageReplacement|Out-Null
        Expect ($script:services[$ServiceName].Status -ceq 'Running' -and -not $script:services.ContainsKey($AmneziaWireGuardServiceName)) 'Actual .48 intermediate newer-package recovery failed'
        Expect ($script:state.ClientUsersPolicyV1 -ceq $policy.PolicyText -and $script:state.IndividualUserProofsV1 -ceq $values.IndividualUserProofsV1.Value) 'Replacement changed epoch/membership/proof'
    }
    [IO.File]::WriteAllBytes($Agent,$oldBytes);[IO.File]::WriteAllBytes($ClientExecutable,$originalClient)
}
# Actual recovery authoring, fake SCM boundary: deterministic STOPPED refusal
$script:fixtureScenario='service recovery and helper identity refusals'
# must not loop; final repeated action is NONE, not restart forever.
& {
    $n=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Set-AgentServiceRecovery'},$false)
    . ([scriptblock]::Create($n.Extent.Text));$script:recoveryCommands=@()
    function sc.exe {$script:recoveryCommands+=($args -join '|');$global:LASTEXITCODE=0}
    Set-AgentServiceRecovery -Name 'TEST-ONLY-MAIN'
    Expect ($script:recoveryCommands[0] -ceq 'failure|TEST-ONLY-MAIN|reset=|3600|actions=|restart/2000/restart/5000/restart/10000' -and $script:recoveryCommands[1] -ceq 'failureflag|TEST-ONLY-MAIN|1') 'Network readiness errors or repeated crashes would leave the service stopped'
}
Reset-RetainedState;$script:services[$AmneziaWireGuardServiceName].Status='Running';Reject {Remove-DevourStoppedLegacyHelper}
foreach($foreign in @('image','account')){
 Reset-RetainedState;$helper=$script:services[$AmneziaWireGuardServiceName];$helper.Status='Stopped'
 if($foreign -ceq 'image'){$helper.ImagePath='"C:\foreign\agent.exe" --amneziawg-tunnel-helper'}else{$helper.ObjectName='ForeignAccount'}
 $before=$helper|ConvertTo-Json -Compress
 Reject {Remove-DevourStoppedLegacyHelper}
 Expect (($helper|ConvertTo-Json -Compress) -ceq $before -and $script:trace -notcontains ('scm-config:'+$AmneziaWireGuardServiceName) -and $script:trace -notcontains ('scm-delete:'+$AmneziaWireGuardServiceName)) 'Foreign helper was mutated during refused repair'
}
$savedClient=$ClientExecutable;Reset-RetainedState;$ClientExecutable='';New-Invocation;$ClientExecutable=$savedClient
Expect ($script:services[$ServiceName].Status -ceq 'Running') 'Authenticated maintenance/uninstall resume refused retained client pin'
$real=ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path $SourceDirectory 'tests/fixtures/w1/legacy-parent-layout.json')))
Expect (-not $real.parent.protected -and $real.legacyVersions -contains '0.3.45') 'REAL-derived unsafe .45 fixture missing'
foreach($version in $real.legacyVersions){Reset-RetainedState;New-Invocation;Expect-RepairedHelper}
foreach($property in @('Hysteria2ExecutablePath','XrayExecutablePath','IdentityDirectory')){
    Reject {Get-DevourUninstallDeletionPlan ([pscustomobject]@{$property='C:\attacker\engines\xray\xray.exe'})}
}
$engine=Join-Path $InstallRoot 'engines\xray';[void][IO.Directory]::CreateDirectory($engine);$script:badPath=$engine;Reject {Get-DevourUninstallDeletionPlan $null};$script:badPath=''
foreach($input in @('C:\ProgramData\Devour\manifest.json','C:\attacker\manifest.json','C:\junction\manifest.json')){$script:badPath=$input;Reject {Retain-DevourPrivilegedInput $input};Reject {Assert-DevourPrivilegedExecutable $input ('a'*64)}};$script:badPath=''
# Actual engine preflights must refuse a manifest before any hash or process.
$PinnedOpenVpnInstallerName='synthetic-openvpn.msi';$PinnedAmneziaWireGuardTunnelSha256='a'*64
foreach($name in @('hysteria.exe','xray.exe',$PinnedOpenVpnInstallerName,'hysteria-license.md','xray-license.txt','wintun.dll','wintun-license.txt','openvpn-license.txt','manifest.json')){[IO.File]::WriteAllText((Join-Path $InstallRoot $name),'synthetic')}
$manifest=Join-Path $InstallRoot 'manifest.json';$script:badPath=$manifest
Reject {Test-Hysteria2Bundle (Join-Path $InstallRoot 'hysteria.exe') $manifest}
Reject {Test-XrayRealityBundle (Join-Path $InstallRoot 'xray.exe') $manifest}
Reject {Test-OpenVpnBundle (Join-Path $InstallRoot $PinnedOpenVpnInstallerName) $manifest}
$script:badPath=''
# Actual OpenVPN staging path: fake runtime is absent, protected staged bytes
$script:fixtureScenario='OpenVPN protected staging refusal'
# are checked at the launch boundary. Refusal there must cause zero launches.
$savedProgramFiles=$env:ProgramW6432;$env:ProgramW6432=Join-Path $InstallRoot 'fake-program-files'
$PinnedOpenVpnInstallerBytes=9;$PinnedOpenVpnInstallerSha256='a'*64;$PinnedOpenVpnSignerThumbprint='synthetic'
$script:stageChecked=$false;$script:launches=0
function Copy-Item {param([string]$LiteralPath,[string]$Destination,[string]$ErrorAction) Expect ($Destination.StartsWith($InstallRoot+'\')) 'Stage escaped fake root';[IO.File]::Copy($LiteralPath,$Destination,$false)}
function Copy-DevourProtectedFile {param([string]$Source,[string]$Destination) Copy-Item -LiteralPath $Source -Destination $Destination}
function Assert-PinnedOpenVpnFile {param([string]$Path,[long]$ExpectedBytes,[string]$ExpectedSha256,[string]$ExpectedSignerThumbprint)
    if($Path.StartsWith($env:ProgramW6432+'\')){throw 'synthetic runtime absent'}
    Expect ($Path -ceq (Join-Path $InstallRoot ('installers\'+$PinnedOpenVpnInstallerName))) 'MSI source was not protected staged path'
    $script:stageChecked=$true;throw 'synthetic prelaunch refusal'
}
function Start-Process {$script:launches++;throw 'No native process permitted in fixture'}
Reject {Install-OpenVpnEngine @{Installer=(Join-Path $InstallRoot $PinnedOpenVpnInstallerName);ExpectedRuntime=@{'openvpn.exe'=@(1,('a'*64),'synthetic')}}}
Expect ($script:stageChecked -and $script:launches -eq 0) ('Staged MSI re-verification did not precede launch: '+$script:lastRefusal)
$env:ProgramW6432=$savedProgramFiles
# The wrapper's real narrow resume occurs before its ordinary classification.
$script:fixtureScenario='wrapper early prepared resume'
$wrapper=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/windows/install-devour.ps1'),[ref]$null,[ref]$null)
$node=$wrapper.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Try-DevourPreparedPackageResume'},$false);. ([scriptblock]::Create($node.Extent.Text))
function TEST-ONLY-prepared-provision {param([string]$ClientSid,[switch]$TryResumePreparedOnly,[string]$InstallAttemptId,[switch]$RequireExistingOpenVpnRuntime) Expect ($ClientSid -ceq $sid -and $TryResumePreparedOnly -and $InstallAttemptId -ceq 'a26e9ac9-5ba5-49b1-9bc2-7433cf50906d') 'Wrapper widened resume or lost attempt';[pscustomobject]@{PreparedResume=(Resume-DevourPreparedRelocation)}}
Reset-RetainedState;Expect (Try-DevourPreparedPackageResume ([pscustomobject]@{Provision='TEST-ONLY-prepared-provision';Arguments=@{}}) $sid) 'Wrapper failed real early resume'
$node=$wrapper.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-DevourInstall'},$false);. ([scriptblock]::Create($node.Extent.Text))
$script:fakeElevated=$false;$script:elevations=0;$script:classifications=0
function Get-DevourInstallerIdentity {[pscustomobject]@{Sid=$sid;Elevated=$script:fakeElevated}}
function Resolve-DevourTargetUserSid {param($Requested,$Current,$Elevated) return $sid}
function Read-DevourInstallPackage {param($Root) return [pscustomobject]@{Root=$InstallRoot;Provision='TEST-ONLY-prepared-provision';Arguments=@{}}}
function Test-DevourLegacyOpenVpn {return $false}
function Assert-DevourLocalPath {param([string]$Path,[bool]$Directory) return $Path}
function Get-DevourInstallMode {$script:classifications++;throw 'Torn tuple classified before authenticated resume'}
function Invoke-DevourElevation {param($ScriptPath,$Root,$Sid,$Preserve,$WireGuardOnly) $script:elevations++;$script:fakeElevated=$true;Invoke-DevourInstall $Root $Sid $true $ScriptPath}
Reset-RetainedState
Invoke-DevourInstall $InstallRoot $sid $true (Join-Path $InstallRoot 'install-devour.ps1')
Expect ($script:elevations -eq 1 -and $script:classifications -eq 0 -and $script:services[$ServiceName].Status -ceq 'Running') 'Unelevated coordinator failed to reach actual receipt resume before classification'
# Wrapper -> first Pending Prepared reader: a broken optional runtime must be
# diagnosed before its pins can be admitted, then resume only the checked core.
# Never read real shared runtime bytes; metadata/hash observations here are fake.
$OpenVpnInterfaceAlias='DevourOpenVPN';$OpenVpnLanInterfaceAlias='DevourOpenVPNLAN'
$ovBin=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'OpenVPN\bin'
$priorPath=${function:Test-Path};$priorHash=${function:Get-FileHash}
function Test-Path {param([Alias('Path')][string]$LiteralPath,[string]$PathType)
 if($LiteralPath -ieq $script:ovBin){return $true}
 if($LiteralPath.StartsWith($script:ovBin+'\',[StringComparison]::OrdinalIgnoreCase)){return $script:ovCase -cne 'missing'}
 return & $script:priorPath -LiteralPath $LiteralPath -PathType $PathType
}
function Get-FileHash {param([Alias('Path')][string]$LiteralPath,[string]$Algorithm)
 if($LiteralPath.StartsWith($script:ovBin+'\',[StringComparison]::OrdinalIgnoreCase)){return [pscustomobject]@{Hash=('b'*64)}}
 return & $script:priorHash -LiteralPath $LiteralPath -Algorithm $Algorithm
}
function TEST-ONLY-prepared-provision {param([string]$ClientSid,[switch]$TryResumePreparedOnly,[string]$InstallAttemptId,[switch]$RequireExistingOpenVpnRuntime)
 Expect ($ClientSid -ceq $sid -and $TryResumePreparedOnly -and $RequireExistingOpenVpnRuntime -and $InstallAttemptId -ceq 'a26e9ac9-5ba5-49b1-9bc2-7433cf50906d') 'Wrapper widened resume or lost existing-runtime purpose'
 # Match retained OpenVPN selection on entry to the real prepared reader.
 # The optional boundary must discover and disable the faulty runtime itself.
 $EnableOpenVpn=$true
 [pscustomobject]@{PreparedResume=(Resume-DevourPreparedRelocation)}
}
foreach($case in @('missing','different')){
 $script:fixtureScenario='optional OpenVPN prepared fallback '+$case
 Reset-RetainedState;$script:fakeElevated=$true;$script:ovCase=$case;$script:classifications=0
 $script:DevourOptionalOpenVpnRecord=$null;$script:OpenVpnUnavailableReason='';$script:bootstrapExecutables=@()
 $pending=([IO.File]::ReadAllText((Get-DevourPreparedPath))|ConvertFrom-Json)
 $pending.values.EnableOpenVpn.value=1
 $pending.values|Add-Member -NotePropertyName OpenVpnExecutablePath -NotePropertyValue ([pscustomobject]@{type='String';value=(Join-Path $ovBin 'openvpn.exe')})
 foreach($name in @('openvpn.exe','libcrypto-3-x64.dll','libssl-3-x64.dll','libpkcs11-helper-1.dll','vcruntime140.dll','tapctl.exe')){
  $pending.pins|Add-Member -NotePropertyName (Join-Path $ovBin $name) -NotePropertyValue ('a'*64)
 }
 Write-DevourPreparedReceipt $pending
 Invoke-DevourInstall $InstallRoot $sid $true (Join-Path $InstallRoot 'install-devour.ps1') $false $true
 $completed=[IO.File]::ReadAllText((Get-DevourPreparedPath))|ConvertFrom-Json
 $optional=$script:DevourOptionalOpenVpnRecord|ConvertFrom-Json
 Expect ($script:classifications -eq 0 -and $script:services[$ServiceName].Status -ceq 'Running' -and $completed.phase -ceq 'Completed') 'Broken optional runtime prevented authenticated core resume'
 # Public component reasons are bounded stable codes; precise failure code and
 # stage stay in the protected record. Check both publication views exactly.
 Expect ($script:state.EnableOpenVpn -eq 0 -and $completed.values.EnableOpenVpn.value -eq 0 -and $script:state.OpenVpnUnavailableReason -ceq 'component_missing' -and $completed.values.OpenVpnUnavailableReason.value -ceq 'component_missing') 'Optional runtime failure lost disabled state or stable public reason'
 Expect ($optional.optional_component_failure.component_code -ceq 'RB_OPENVPN_EXISTING_REQUIRED' -and $optional.optional_component_failure.step -ceq 'PreparedRuntime') 'Optional diagnostic lost original runtime refusal'
 Expect ($script:state.EnableWireGuard -eq 1 -and $script:state.ClientUsersPolicyV1 -ceq $policy.PolicyText -and $script:state.AllowedClientSha256 -ceq $pending.values.AllowedClientSha256.value) 'Optional fallback weakened retained core policy or pins'
 foreach($pin in $completed.pins.PSObject.Properties){Expect (-not(Test-DevourOpenVpnRuntimePinPath $pin.Name)) 'Disabled runtime retained executable authority'}
 Expect ($script:launches -eq 0 -and @($script:bootstrapExecutables|Where-Object {$_.StartsWith($script:ovBin+'\',[StringComparison]::OrdinalIgnoreCase)}).Count -eq 0) 'Faulty optional runtime was executed'
}
Set-Item Function:\Test-Path $priorPath;Set-Item Function:\Get-FileHash $priorHash
# Actual shared-runtime preflight refuses a substituted directory/leaf before
$script:fixtureScenario='shared-runtime input refusals'
# executing MSI/openvpn/tapctl; successful pin validation retains its handle.
$node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Assert-PinnedOpenVpnFile'},$false);. ([scriptblock]::Create($node.Extent.Text))
$node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-OpenVpnTapctl'},$false);. ([scriptblock]::Create($node.Extent.Text))
$savedProgramFiles=$env:ProgramW6432;$env:ProgramW6432=Join-Path $InstallRoot 'shared-runtime'
$runtimeBin=Join-Path $env:ProgramW6432 'OpenVPN\bin';[void][IO.Directory]::CreateDirectory($runtimeBin)
$runtimeExe=Join-Path $runtimeBin 'openvpn.exe';[IO.File]::WriteAllText($runtimeExe,'synthetic')
foreach($bad in @($runtimeBin,$runtimeExe)){
    $script:badPath=$bad;Reject {Install-OpenVpnEngine @{Installer=(Join-Path $InstallRoot $PinnedOpenVpnInstallerName);ExpectedRuntime=@{'openvpn.exe'=@(9,('a'*64),'synthetic')}}}
    Expect ($script:launches -eq 0) 'Untrusted installed runtime reached MSI launch'
}
$PinnedOpenVpnTapctlBytes=9;$PinnedOpenVpnTapctlSha256='a'*64
$script:badPath=$runtimeExe;Reject {Invoke-OpenVpnTapctl $runtimeExe @('list')}
Expect ($script:lastRefusal -ceq 'fake reparse/user-writable input') 'Tapctl refusal did not come from held input proof'
$script:badPath=''
$heldCount=$Script:PrivilegedPathHandles.Count
Assert-PinnedOpenVpnFile $runtimeExe 9 (Get-FileHash $runtimeExe).Hash.ToLowerInvariant() '' -RetainForUse
Expect ($Script:PrivilegedPathHandles.Count -eq $heldCount+1) 'Runtime pin verified without retained leaf'
$env:ProgramW6432=$savedProgramFiles
# Execute ACTUAL uninstall and deletion planner together. Ambiguous configured
$script:fixtureScenario='ambiguous uninstall ownership retention'
# paths must not prevent owned-guard removal or erase the recovery catalogue.
$Script:NamespacePlan=[pscustomobject]@{LegacyPending=$false;LegacyRoot='C:\ProgramData\Devour\VpnAgent'}
[IO.File]::WriteAllText((Join-Path $InstallRoot '.devour-agent-namespace-v1'),'synthetic')
function Assert-Elevated {}
function Invoke-InstalledStandbyCleanup {param([string]$Root,[switch]$ForUninstall)}
function Remove-DevourOwnedSignInValues {$script:trace+='owned-sign-in-cleanup'}
function Save-DevourUninstalledOpenVpnOwnership {$script:trace+='adapter-debt-save'}
function Remove-OpenVpnAdapters {$script:trace+='adapter-cleanup'}
function Wait-DevourPendingNativeCommands {$script:trace+='native-owners-drained'}
function Remove-DevourUninstalledRecoveryRecords {$script:trace+='recovery-record-cleanup'}
function Get-DevourUninstallServiceRegistration {param([string]$Name);if($script:services.ContainsKey($Name)){return 0};return 1060}
function Remove-Item {param([Alias('Path')][string]$LiteralPath,[switch]$Recurse,[switch]$Force,[string]$ErrorAction)
    if($LiteralPath -ceq $RegistryPath){$script:state=@{};return}
    Expect (-not $Recurse -and $LiteralPath.StartsWith($InstallRoot+'\')) 'Deletion escaped canonical temporary root'
    [IO.File]::Delete($LiteralPath)
}
function Invoke-OwnedWfpCleanup {param([switch]$LegacyNamespace,[string]$PreparedExecutable,[string]$ExpectedSha256) $script:trace+='exact-owned-wfp-cleanup'}
function Invoke-DevourLegacyFirewallCleanup {
    # Inert housekeeping seam: never invoke the real native firewall command.
    Expect ($script:trace -contains 'fixed-stop-barrier' -and $script:trace -contains 'exact-owned-wfp-cleanup') 'Legacy firewall cleanup preceded stopped-service or owned-WFP cleanup proof'
    $script:trace+='legacy-firewall-cleanup'
}
foreach($property in @('XrayExecutablePath','Hysteria2ExecutablePath','IdentityDirectory')){
    Reset-RetainedState;$script:state=@{$property='C:\attacker\engines\xray\xray.exe';ClientUsersPolicyV1=$policy.PolicyText}
    $script:services=@{$ServiceName=[pscustomobject]@{Name=$ServiceName;Status='Running'};$AmneziaWireGuardServiceName=[pscustomobject]@{Name=$AmneziaWireGuardServiceName;Status='Running'}}
    Invoke-Uninstall
    $debtPath=Join-Path $script:FixtureProgramFiles 'DevourInstallLogs/NativeOperations/uninstall-cleanup-debt-v1.json'
    $uninstallDebt=[IO.File]::ReadAllText($debtPath)|ConvertFrom-Json
    Expect ($uninstallDebt.magic -ceq 'RBUNINSTALLDEBT1' -and $uninstallDebt.state -ceq 'PENDING' -and $uninstallDebt.files_pending -and $uninstallDebt.recovery_pending -and $uninstallDebt.registry_remaining -and $uninstallDebt.attempt -ceq $InstallAttemptId) 'Ambiguous uninstall lost its fixed pending cleanup debt'
    Expect ($script:trace -contains 'exact-owned-wfp-cleanup' -and $script:trace -contains 'legacy-firewall-cleanup' -and $script:trace -notcontains 'recovery-record-cleanup' -and $script:services.Count -eq 0 -and $script:state.ContainsKey('ClientUsersPolicyV1') -and $script:state.ClientUsersPolicyV1 -ceq $policy.PolicyText) 'Ambiguous deletion erased records or stranded guard'
}
Write-Output "Actual durable receipt/resume/publisher: $count fault boundaries PASS; REAL .45/.46, exact in-place stopped helper repair, policy retention, canonical deletion and input refusals PASS"
}catch {
 $fixtureUnhandled=$_
 try {
  $fixturePrimary=Get-DevourPrimaryOrigin $fixtureUnhandled
  $fixtureMapped=Get-DevourInstallFailure $fixtureUnhandled
  $fixtureReport=[ordered]@{
   scenario=(Get-Variable fixtureScenario -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
   code=$fixtureMapped.Code;bootstrap_reason=$fixtureMapped.BootstrapReason;rollback_result=$fixtureMapped.RollbackResult
   primary_message=$fixturePrimary.Message
   source_details=$fixturePrimary.Data['DevourFailureDetailsV1']
   exception_details=$fixtureUnhandled.Exception.Data['DevourFailureDetailsV1']
   error_position=$fixtureUnhandled.InvocationInfo.PositionMessage
   script_stack=$fixtureUnhandled.ScriptStackTrace
   boundary=(Get-Variable boundary -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
   fault_at=(Get-Variable dieAt -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
   trace=(Get-Variable trace -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
  }
  [Console]::Error.WriteLine(('Relocation fixture unhandled source failure: '+($fixtureReport|ConvertTo-Json -Depth 8 -Compress)))
 }catch{[Console]::Error.WriteLine('Relocation fixture source-failure projection was unavailable: '+$_.Exception.Message)}
 throw $fixtureUnhandled
}
