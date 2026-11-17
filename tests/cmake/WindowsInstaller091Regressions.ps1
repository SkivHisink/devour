[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SourceDirectory)

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$provisionPath=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($provisionPath,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Provisioning source must parse under Windows PowerShell 5.1.'}
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$nodes=@{}
foreach($name in @('Wait-DevourPendingNativeCommands','Invoke-DevourBoundedCommand','Set-AgentServiceRecovery',
    'Wait-InstallRootProcessesExit','Undo-DevourMsiTransaction','Restore-AgentServices','Get-OwnedOpenVpnAdapterGuid',
    'Get-OpenVpnOwnershipValueName','Invoke-Uninstall','Remove-DevourStaleRecoveryRecords',
    'Read-DevourUninstalledOpenVpnOwnership','Write-DevourUninstalledOpenVpnOwnership')){
    $node=$ast.Find({param($item) $item -is [Management.Automation.Language.FunctionDefinitionAst] -and $item.Name -ceq $name},$false)
    if(-not$node){throw "Missing subject function: $name"}
    $nodes[$name]=$node
    . ([scriptblock]::Create($node.Extent.Text))
}
function Assert-True([bool]$Condition,[string]$Message){if(-not$Condition){throw $Message}}
function Assert-Refused([scriptblock]$Action){
    try {&$Action}catch {return $_}
    throw 'Expected the isolated fake operation to refuse.'
}

# These fake native methods have no process, PnP, registry or network access.
Add-Type -TypeDefinition @'
public sealed class Installer091FakeResult {
    public bool TimedOut; public bool Truncated; public int ExitCode; public string Output = "";
}
public static class DevourInstallerProcess {
    public static int Pending, WaitCalls; public static bool NextTimedOut;
    public static bool WaitForPending(int milliseconds) {
        if (milliseconds != 1000) throw new System.Exception("Unexpected ownership wait interval");
        ++WaitCalls; if (Pending > 0) --Pending; return Pending == 0;
    }
    public static Installer091FakeResult RunBounded(string executable, string[] arguments, int timeout, int bound) {
        if (NextTimedOut) Pending = 3;
        return new Installer091FakeResult { TimedOut = NextTimedOut };
    }
}
public static class DevourOwnedServiceConfiguration {
    public static int RecoveryError; public static bool DependencyFailure, LastFailureOnNonCrash;
    public static int RestoreBestEffortRecovery(string[] dependencies, uint reset, string reboot,
        string command, uint[] actions, uint[] delays, bool failureOnNonCrash) {
        if (DependencyFailure) throw new System.ComponentModel.Win32Exception(5, "Fake mandatory dependency failure");
        LastFailureOnNonCrash = failureOnNonCrash;
        return RecoveryError;
    }
}
'@
function Initialize-DevourInstallerNative {}
function Read-DevourNativeOperationDebt {
    if([DevourInstallerProcess]::Pending -gt 0){return [pscustomobject]@{State='PENDING'}}
    return $null
}
function Invoke-DevourRetainedNativeCommand {
    param($Executable,$Arguments,$TimeoutMilliseconds)
    return [DevourInstallerProcess]::RunBounded($Executable,$Arguments,$TimeoutMilliseconds,65536)
}
$Script:DevourAttemptId='';$Script:DevourAttemptPrimary=$null
$Script:DevourAttemptFailureDetails=$null;$Script:DevourInstallFailureStep='Regression091'
$InstallRoot='C:\TEST-ONLY\DevourAgent'
$ServiceName='TEST-ONLY-Devour';$AmneziaWireGuardServiceName='TEST-ONLY-AWG';$AmneziaWireGuardReserveServiceName='TEST-ONLY-RESERVE'
$OpenVpnInterfaceAlias='DevourOpenVPN';$OpenVpnLanInterfaceAlias='DevourOpenVPNLAN'
$RegistryPath='HKLM:\TEST-ONLY\Devour';$PipeName='\\.\pipe\Devour.VpnAgent.v1'
$InstallAttemptId='00000000-0000-4000-8000-000000000091'
# Match the bounded command's command-scoped input-handle fixture without real file holds.
$Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
$Script:events=[Collections.Generic.List[string]]::new()

[DevourInstallerProcess]::NextTimedOut=$true
$timeout=Assert-Refused {Invoke-DevourBoundedCommand 'C:\TEST-ONLY\tapctl.exe' @('delete','{00000000-0000-4000-8000-000000000091}') 1}
Assert-True ([DevourInstallerProcess]::Pending -gt 0 -and [DevourInstallerProcess]::WaitCalls -eq 0) 'Foreground timeout drained or abandoned retained native ownership.'
$native=Get-DevourNativeIoFailureDetails $timeout
Assert-True ($native.native_error -eq 258 -and $native.native_operation -ceq 'WaitForExit') 'Timeout lost its original Win32/path operation metadata.'
[DevourInstallerProcess]::NextTimedOut=$false
[DevourInstallerProcess]::Pending=0;$Script:DevourNativeOperationPending=$false
$coordinator=$ast.Find({param($item) $item -is [Management.Automation.Language.FunctionDefinitionAst] -and $item.Name -ceq 'Invoke-DevourProvisioningCoordinator'},$false).Extent.Text
Assert-True ($coordinator.LastIndexOf('Wait-DevourPendingNativeCommands') -lt $coordinator.LastIndexOf('$heldAncestor.Dispose()')) 'Coordinator releases protected holds before pending native children finish.'
foreach($name in @('Undo-DevourMsiTransaction','Undo-LiveTransaction')){
    $body=$ast.Find({param($item) $item -is [Management.Automation.Language.FunctionDefinitionAst] -and $item.Name -ceq $name},$false).Extent.Text
    Assert-True ($body.Contains('Wait-DevourPendingNativeCommands')) 'Compensation lacks native ownership barrier.'
}
Assert-True (-not[regex]::IsMatch($ast.Extent.Text,'\.Kill\s*\(')) 'Provisioning still directly terminates a child process.'

$localized=-join ([char[]]@(0x041E,0x0448,0x0438,0x0431,0x043A,0x0430))
foreach($case in @(
    @('Native IO refused (win32=2; operation=Read)','component_missing'),
    @('Native IO refused (WIN32 3)','component_missing'),
    @('Native IO refused (Win32 5)','access_denied'),
    @('Native IO refused (win32=20;)','component_unavailable'),
    @($localized,'component_unavailable'))){
    Assert-True ((Get-DevourOptionalComponentReasonCode -Text $case[0]) -ceq $case[1]) 'Optional diagnostic class lost stable ASCII/native error semantics.'
}

# Independent SCM failures warn, and both optional operations are attempted.
function Invoke-DevourScCommand {
    param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments)
    $Script:events.Add('sc:'+$Arguments[0]);$script:LASTEXITCODE=5
    if($Arguments[0] -ceq 'failure'){throw 'Fake SCM access refusal'}
}
Set-AgentServiceRecovery -Name $ServiceName
Assert-True ($Script:events.Contains('sc:failure') -and $Script:events.Contains('sc:failureflag')) 'Recovery warning skipped its independent optional operation.'
$restoreServices=$ast.Find({param($item) $item -is [Management.Automation.Language.FunctionDefinitionAst] -and $item.Name -ceq 'Restore-AgentServices'},$false).Extent.Text
Assert-True ($restoreServices.Contains('$configuration.FailureOnNonCrash') -and -not$restoreServices.Contains('failureflag $ServiceName 0')) 'Rollback overwrites the captured SCM non-crash flag.'
Assert-True ($restoreServices.Contains('RestoreBestEffortRecovery')) 'Recovery-only compensation errors are still mandatory.'
function Get-Service {param($Name) return [pscustomobject]@{Name=$Name;Status='Stopped'}}
function ConvertTo-DevourOwnedServiceSnapshot {param($Value) return $Value}
function Initialize-DevourServiceStatusReadOnly {}
function Set-Service {param($Name,$StartupType) $Script:events.Add('restore-start-type:'+$StartupType)}
$captured=[pscustomobject]@{AgentExisted=$true;AgentWasRunning=$false;AgentStartType='Disabled';
    AgentConfiguration=[pscustomobject]@{Dependencies=[string[]]@('BFE');ResetPeriod=[uint32]86400;
        RebootMessage='';Command='';ActionTypes=[uint32[]]@(1);ActionDelays=[uint32[]]@(5000);FailureOnNonCrash=$true}}
foreach($case in @(@(5,$true),@(87,$false))){
    [DevourOwnedServiceConfiguration]::RecoveryError=$case[0]
    $captured.AgentConfiguration.FailureOnNonCrash=$case[1]
    Restore-AgentServices $captured -KeepStopped
    Assert-True ([DevourOwnedServiceConfiguration]::LastFailureOnNonCrash -eq $case[1]) 'Optional native recovery restore changed the previous non-crash flag.'
}
[DevourOwnedServiceConfiguration]::DependencyFailure=$true
$null=Assert-Refused {Restore-AgentServices $captured -KeepStopped}
[DevourOwnedServiceConfiguration]::DependencyFailure=$false

$process=[pscustomobject]@{Id=91}
$process|Add-Member ScriptMethod WaitForExit {param($milliseconds) return $false}
$stop=Assert-Refused {Wait-InstallRootProcessesExit @($process) 1}
$stopFailure=Get-DevourInstallFailure $stop
# The public diagnostic contract requires ASCII for every cutover stage.
# Require the actual wait/retry/recovery advice, rather than treating the
# presence of any non-ASCII character as evidence of useful guidance.
Assert-True ($stopFailure.Code -ceq 'RB_CUTOVER_STOP' -and $stopFailure.Message -ceq 'Devour is still stopping. Wait for the operation to finish, then retry the installer. Keep the protected recovery records.') 'Stop barrier lacks stable typed restart advice.'

# MSI rollback: a first WFP failure and one locked backup must not prevent the
# other file/registry/protection restore or the final pinned narrow cleanup.
function Read-DevourMsiTransaction {return $Script:transaction}
function Set-DevourFailureCleanupCandidate {param($Executable,[switch]$TransactionBridge,$ExpectedSha256) $Script:events.Add('candidate')}
function Invoke-DevourFailedInstallSafetyCleanup {param($Failure) return [pscustomobject]@{Stopped=$true;Succeeded=$false;Failure=$null}}
function Copy-DevourProtectedFile {param($Source,$Destination)
    $Script:events.Add('copy:'+[IO.Path]::GetFileName($Destination))
    if($Script:failCopy -and $Destination.EndsWith('second')){throw 'Fake locked first-restored backup'}
}
function Get-Acl {param($LiteralPath) $value=[pscustomobject]@{};$value|Add-Member ScriptMethod SetSecurityDescriptorSddlForm {param($sddl)};return $value}
function Set-Acl {param($LiteralPath,$AclObject)}
function Restore-RegistrySnapshot {param($Snapshot) $Script:events.Add('registry')}
function Restore-DevourProtectionSnapshot {param($Transaction) $Script:events.Add('protection')}
function Invoke-OwnedWfpCleanup {param([switch]$LegacyNamespace,$PreparedExecutable,$ExpectedSha256,[switch]$RecoverableProbe)
    Assert-True $LegacyNamespace 'Rollback cleanup broadened its fixed legacy ownership boundary.'
    $Script:events.Add('wfp')
}
function Restore-AgentServices {param($PreviousServices) $Script:events.Add('restart')}
function Save-DevourMsiTransaction {param($Transaction) $Script:events.Add('saved')}
function Write-DevourMsiRollbackLog {param($Transaction,$Result,$Failure)}
function Get-DevourFirstInstallFailure {param($ErrorRecord,$AttemptId,$DefaultCode) return $ErrorRecord}
$Script:transaction=[pscustomobject]@{Directory=(Join-Path $InstallRoot 'transaction');Phase='Prepared';IncomingAgentSha256=('a'*64);
    Files=@([pscustomobject]@{Path=(Join-Path $InstallRoot 'first');Backup='first';Existed=$true;Sddl=''},[pscustomobject]@{Path=(Join-Path $InstallRoot 'second');Backup='second';Existed=$true;Sddl=''});
    Registry=[pscustomobject]@{};PreviousServices=[pscustomobject]@{};BaselineClientSha256=''}
$Script:events.Clear();$Script:failCopy=$true
$null=Assert-Refused {Undo-DevourMsiTransaction}
foreach($event in @('copy:second','copy:first','registry','protection','wfp')){Assert-True ($Script:events.Contains($event)) ('Rollback skipped '+$event)}
Assert-True (-not$Script:events.Contains('restart')) 'Partially restored tuple restarted.'
$Script:events.Clear();$Script:failCopy=$false
Undo-DevourMsiTransaction
Assert-True ($Script:events.Contains('restart') -and $Script:transaction.Phase -ceq 'RolledBack') 'Successful final narrow cleanup could not recover an earlier independent WFP failure.'

# All uninstall boundaries are fake. No native utility, SCM, HKLM, COM or
# network cmdlet can be reached by this scenario.
$Script:registryExists=$true
$Script:NamespacePlan=[pscustomobject]@{LegacyPending=$false;LegacyRoot=$InstallRoot}
function Assert-Elevated {}
function Assert-DevourProtectedNamespace {param($Root) Assert-True ($Root -ceq $InstallRoot) 'Protected root escaped the fixture.'}
function Assert-DevourPrivilegedPathChain {param($Path)}
function Assert-DevourPartialTupleOwnership {}
function Assert-DevourOwnedServiceRegistration {}
function Test-Path {param($LiteralPath,$Path,$PathType)
    $target=if($LiteralPath){$LiteralPath}else{$Path}
    if($target -ceq $RegistryPath){return $Script:registryExists}
    return $target -ceq $InstallRoot -or $target -ceq (Join-Path $InstallRoot '.devour-agent-namespace-v1')
}
function Get-ItemProperty {param($LiteralPath) return [pscustomobject]@{IdentityDirectory=(Join-Path $InstallRoot 'identity')}}
function Get-DevourUninstallDeletionPlan {param($Configuration) return ,@()}
function Get-Service {param($Name) if($Name -ceq $ServiceName){return [pscustomobject]@{Name=$Name;Status='Stopped'}};return $null}
function Stop-DevourServicesAndWait {param($Root) $Script:events.Add('stop')}
function Invoke-DevourUninstallProtectionCleanup {param($Action,$Fallback,[switch]$RetainPendingCleanup) &$Action}
function Invoke-InstalledStandbyCleanup {param($Root,[switch]$ForUninstall) $Script:events.Add('maintenance')}
function Invoke-OwnedWfpCleanup {param([switch]$LegacyNamespace,[switch]$RecoverableProbe) $Script:events.Add('wfp')}
function Invoke-DevourLegacyFirewallCleanup {Assert-True ($Script:events.Contains('wfp')) 'Legacy firewall COM preceded owned blocking-policy cleanup.';$Script:events.Add('firewall')}
function Save-DevourUninstalledOpenVpnOwnership {$Script:events.Add('guid-debt')}
function Remove-OpenVpnAdapters {Assert-True ($Script:events.Contains('guid-debt')) 'Optional PnP preceded protected GUID evidence.';throw 'Fake adapter remains'}
function Remove-DevourOwnedSignInValues {}
function Remove-DevourUninstalledRecoveryRecords {$Script:events.Add('retire-observations')}
function Invoke-DevourCommittedUninstallCleanup {
    param($Services,$DeletionFiles,[switch]$DeletionRefused,[switch]$Legacy)
    # The .92 post-boundary behavior is exercised in its own fully fake suite.
    Remove-DevourUninstalledRecoveryRecords
    foreach($service in $Services){if($service){Invoke-DevourScCommand delete $service.Name|Out-Null}}
    if(Test-Path -LiteralPath $RegistryPath){Remove-Item -LiteralPath $RegistryPath -Recurse -Force}
}
function Invoke-DevourScCommand {param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments) $script:LASTEXITCODE=0;$Script:events.Add('delete-service')}
function Remove-Item {param($LiteralPath,[switch]$Recurse,[switch]$Force)
    Assert-True ($LiteralPath -ceq $RegistryPath) 'Uninstall deletion escaped fake HKLM.'
    $Script:registryExists=$false;$Script:events.Add('remove-principal')
}
$Script:events.Clear()
Invoke-Uninstall
Assert-True (-not$Script:registryExists -and $Script:events.Contains('retire-observations')) 'Optional adapter cleanup debt retained the machine principal or stale bootstrap observation.'

# A later trusted retry reads exact GUID debt without recreating HKLM.
function Read-DevourUninstalledOpenVpnOwnership {return ,([ordered]@{OpenVpnAdapterGuid='{00000000-0000-4000-8000-000000000091}'})}
Assert-True ((Get-OwnedOpenVpnAdapterGuid $OpenVpnInterfaceAlias) -ceq '{00000000-0000-4000-8000-000000000091}') 'Uninstalled cleanup retry lost exact GUID ownership.'
$reader=$nodes['Read-DevourUninstalledOpenVpnOwnership'].Extent.Text
Assert-True ($reader.Contains('RBOVDEBT1') -and $reader.Contains('4096') -and $reader.Contains('Hold-DevourPrivilegedFile') -and $reader.Contains('ConvertTo-Json')) 'Cleanup debt admission lost protected/canonical/bounded schema checks.'
$stale=$nodes['Remove-DevourStaleRecoveryRecords'].Extent.Text
Assert-True ($stale.IndexOf('Hold-DevourPrivilegedFile') -lt $stale.IndexOf('ConvertFrom-Json') -and
    $stale.Contains("`$spec[1] -cne 'Receipt'") -and $stale.Contains('.retired-prepared-relocation-v1-') -and
    $stale.IndexOf('Copy-DevourProtectedFile $path $backup') -lt $stale.IndexOf('Remove-DevourCanonicalUninstallFile $path')) 'Unreadable receipt retirement lost ownership/type/evidence boundaries.'
$firewall=$ast.Find({param($item) $item -is [Management.Automation.Language.FunctionDefinitionAst] -and $item.Name -ceq 'Invoke-DevourLegacyFirewallCleanup'},$false).Extent.Text
Assert-True ($firewall.Contains('--remove-legacy-userspace-firewall') -and $firewall.Contains('Assert-DevourPrivilegedExecutable')) 'Uninstall legacy firewall cleanup lost its fixed pinned native boundary.'
Write-Host 'Windows Installer 0.3.91 isolated AST/fake regressions passed.'
