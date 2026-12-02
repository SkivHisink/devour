[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SourceDirectory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.ServiceProcess
function Check([bool]$Condition,[string]$Message){if(-not$Condition){throw $Message}}
function Refusal([scriptblock]$Action){try{&$Action}catch{return $_};throw 'Expected an isolated refusal'}
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Provisioner must parse in Windows PowerShell 5.1'
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$nodes=@{}
foreach($name in @('Wait-DevourPendingNativeCommands','Invoke-DevourBoundedCommand','Start-DevourServiceAndWait',
    'Test-DevourInstallNeedsSafetyCleanup','Invoke-DevourCommittedUninstallCleanup')){
    $node=$ast.Find({param($item)$item -is [Management.Automation.Language.FunctionDefinitionAst] -and $item.Name -ceq $name},$false)
    Check ($null -ne $node) ('Missing subject '+$name);$nodes[$name]=$node;. ([scriptblock]::Create($node.Extent.Text))
}
$Script:DevourAttemptId='';$Script:DevourAttemptPrimary=$null;$Script:DevourAttemptFailureDetails=$null
$Script:DevourInstallFailureStep='Installer092Mocks';$Script:DevourNativeOperationPending=$false
$InstallAttemptId='00000000-0000-4000-8000-000000000092';$RegistryPath='HKLM:\TEST-ONLY-NEVER-OPENED\Devour'
$InstallRoot='C:\TEST-ONLY-NEVER-OPENED\DevourAgent'
$ServiceName='TEST-ONLY-AGENT';$AmneziaWireGuardServiceName='TEST-ONLY-AWG';$AmneziaWireGuardReserveServiceName='TEST-ONLY-RESERVE'
$Script:events=[Collections.Generic.List[string]]::new();$Script:debt=$null
$Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
$pendingInput=[IO.MemoryStream]::new();$Script:PrivilegedPathHandles.Add($pendingInput)
function Initialize-DevourInstallerNative {}
function Read-DevourNativeOperationDebt {return $Script:debt}
function Invoke-DevourRetainedNativeCommand {
    param($Executable,$Arguments,$TimeoutMilliseconds)
    Check ($TimeoutMilliseconds -eq 1000) 'Unexpected mock foreground budget'
    $Script:events.Add('dispatch');$Script:debt=[pscustomobject]@{State='PENDING';Attempt=$InstallAttemptId;Mutated=$false;Exit=0}
    return [pscustomobject]@{TimedOut=$true;Truncated=$false;ExitCode=-1;Output=''}
}
$failure=Refusal {Invoke-DevourBoundedCommand 'C:\TEST-ONLY\tapctl.exe' @('list') 1}
Check ($Script:events.Count -eq 1 -and $Script:DevourNativeOperationPending -and $Script:debt.State -ceq 'PENDING') 'Deadline drained or abandoned retained native ownership'
Check ($pendingInput.CanRead -and $Script:PrivilegedPathHandles.Count -eq 1) 'Foreground timeout released the existing admitted native input'
$details=Get-DevourNativeIoFailureDetails $failure
Check ($details.native_error -eq 258 -and $details.native_operation -ceq 'WaitForExit') 'Deadline lost original timeout/path metadata'
$null=Refusal {Wait-DevourPendingNativeCommands}
Check ($Script:debt.State -ceq 'PENDING') 'Retry consumed unfinished native debt'

# A read-only durable baseline must not stop the prior working pair. Once a
# real runtime mutation starts, cleanup is admitted only when native work ended.
$Script:LiveRuntimeMutationEntered=$false;$Script:MsiBaselinePublished=$true
$Script:LiveTransaction=[pscustomobject]@{Files=@()}
Check (-not(Test-DevourInstallNeedsSafetyCleanup)) 'Pending native work admitted competing cleanup'
$Script:DevourNativeOperationPending=$false;$Script:debt=$null
Check (-not(Test-DevourInstallNeedsSafetyCleanup)) 'Baseline-only preflight refusal stopped the working pair'
$Script:LiveRuntimeMutationEntered=$true
Check (Test-DevourInstallNeedsSafetyCleanup) 'Real stopped runtime lost its cleanup boundary'
$Script:LiveRuntimeMutationEntered=$false

# SCM itself is a fake object: no service, process, registry or native API runs.
$Script:service=[pscustomobject]@{Status='Stopped'}
$Script:service|Add-Member ScriptMethod Start {$Script:events.Add('start')}
$Script:service|Add-Member ScriptMethod WaitForStatus {param($Status,$Timeout);$Script:startBudget=$Timeout.TotalSeconds;$this.Status='Running'}
$Script:service|Add-Member ScriptMethod Refresh {}
function Get-Service {param($Name) return $Script:service}
$Script:events.Clear();Start-DevourServiceAndWait -Name 'TEST-ONLY-AGENT'
Check ($Script:startBudget -ge 100 -and $Script:events.Contains('start')) 'SCM start wait is shorter than the agent 90-second deadline'

# Post-boundary cleanup uses in-memory records only. Fail the first file,
# recovery retirement, first SCM deletion and principal deletion; independently
# succeeding operations must still run, without propagating a rollback failure.
$Script:records=[Collections.Generic.List[object]]::new();$Script:failCleanup=$true;$Script:failInitialDebt=$false;$Script:registryExists=$true
function Write-DevourPrivateBytes {
    param($Path,$Bytes)
    if($Script:failInitialDebt){throw 'Fake protected debt write refusal'}
    Check ($Path.EndsWith('DevourInstallLogs\NativeOperations\uninstall-cleanup-debt-v1.json')) 'Debt write escaped its fixed diagnostic leaf'
    $Script:records.Add(([Text.Encoding]::UTF8.GetString($Bytes)|ConvertFrom-Json))
}
function Remove-DevourCanonicalUninstallFile {param($Path);$Script:events.Add('file:'+$Path);if($Script:failCleanup -and $Path -ceq 'first'){throw 'Fake locked inactive file'}}
function Assert-DevourPrivilegedPathChain {param($Path,[switch]$CreateDirectory);Check ($Path.EndsWith('DevourInstallLogs\NativeOperations')) 'Debt directory escaped its fixed private namespace'}
function Remove-DevourUninstalledRecoveryRecords {$Script:events.Add('recovery');if($Script:failCleanup){throw 'Fake protected observation lock'}}
function Invoke-DevourScCommand {
    param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments)
    Check ($Arguments[0] -ceq 'delete' -and $Arguments[1] -cin @('TEST-ONLY-AWG','TEST-ONLY-RESERVE','TEST-ONLY-AGENT')) 'SCM escaped fixed fake ownership'
    $Script:events.Add('delete:'+$Arguments[1]);$script:LASTEXITCODE=if($Script:failCleanup -and $Arguments[1] -ceq 'TEST-ONLY-AWG'){5}else{0}
}
$Script:agentRegistrationPolls=0
$Script:agentDeletionDelays=0
function Get-DevourUninstallServiceRegistration {
    param($Name)
    $Script:events.Add('poll:'+$Name)
    if($Script:failCleanup -and $Name -ceq 'TEST-ONLY-AWG'){return 5}
    if($Name -ceq 'TEST-ONLY-AGENT'){
        ++$Script:agentRegistrationPolls
        if($Script:agentRegistrationPolls -le $Script:agentDeletionDelays){return 1072}
        $Script:events.Add('absent:'+$Name)
    }
    return 1060
}
function Test-Path {param($LiteralPath);Check ($LiteralPath -ceq $RegistryPath) 'Registry probe escaped its fake key';return $Script:registryExists}
function Remove-Item {
    param($LiteralPath,[switch]$Recurse,[switch]$Force)
    Check ($LiteralPath -ceq $RegistryPath) 'Registry removal escaped fake ownership';$Script:events.Add('registry')
    if($Script:failCleanup){throw 'Fake principal removal refusal'};$Script:registryExists=$false
}
$services=@('TEST-ONLY-AWG','TEST-ONLY-RESERVE','TEST-ONLY-AGENT'|ForEach-Object {[pscustomobject]@{Name=$_}})
$Script:events.Clear();Invoke-DevourCommittedUninstallCleanup $services @('first','second')
foreach($event in @('file:first','file:second','recovery','delete:TEST-ONLY-AWG','delete:TEST-ONLY-RESERVE','delete:TEST-ONLY-AGENT','registry')){Check ($Script:events.Contains($event)) ('Cleanup skipped independent '+$event)}
$last=$Script:records[$Script:records.Count-1]
Check ($last.state -ceq 'PENDING' -and $last.registry_remaining -and $last.files_pending -and $last.recovery_pending -and $last.services_remaining.Count -eq 1 -and $last.services_remaining[0] -ceq 'TEST-ONLY-AWG') 'Terminal debt hid actual partial cleanup'
$Script:failCleanup=$false;$Script:events.Clear();Invoke-DevourCommittedUninstallCleanup $services @('first','second')
$last=$Script:records[$Script:records.Count-1]
Check ($last.state -ceq 'COMPLETE' -and -not$last.registry_remaining -and $last.services_remaining.Count -eq 0) 'Trusted retry cannot finish cleanup debt'
$Script:failInitialDebt=$true;$Script:events.Clear()
$null=Refusal {Invoke-DevourCommittedUninstallCleanup $services @('first')}
Check ($Script:events.Count -eq 0) 'Irreversible deletion preceded protected debt flush'

# Feed the real deletion plan through committed cleanup on an inert file map.
& {
    foreach($name in @('Get-DevourUninstallDeletionPlan','Remove-DevourCanonicalUninstallFile')){
        $node=$ast.Find({param($item)$item -is [Management.Automation.Language.FunctionDefinitionAst] -and $item.Name -ceq $name},$false)
        Check ($null -ne $node) ('Missing subject '+$name)
        . ([scriptblock]::Create($node.Extent.Text))
    }
    $agentFile=Join-Path $InstallRoot 'DevourVpnAgent.exe'
    $identityFile=Join-Path $InstallRoot 'identity\agent-encryption-identity.dpapi'
    $markerFile=Join-Path $InstallRoot '.devour-agent-namespace-v1'
    $wireGuardFile=Join-Path $InstallRoot 'wireguard.dll'
    $inventory=@{$agentFile='inert service image';$identityFile='identity bytes';$markerFile='namespace marker';$wireGuardFile='inert engine'}
    $LegacyHysteria2EngineFiles=@();$LegacyXrayEngineFiles=@()
    $failAgentDelete=$false
    function Assert-DevourProtectedNamespace {param($Root);Check ($Root -ceq $InstallRoot) 'Deletion plan escaped the protected test namespace'}
    function Assert-DevourPrivilegedPathChain {
        param($Path,[switch]$CreateDirectory)
        Check ($Path -ceq $InstallRoot -or ($CreateDirectory -and $Path.EndsWith('DevourInstallLogs\NativeOperations'))) 'Deletion plan escaped the fixed test directories'
    }
    function Hold-DevourPrivilegedFile {
        param($Path)
        Check ($inventory.ContainsKey($Path)) 'Delete attempted without a protected file lease'
        return ,[IO.MemoryStream]::new()
    }
    function Invoke-DevourTransientIoRetry {param([scriptblock]$Action);&$Action}
    function Test-Path {
        param($LiteralPath)
        if($LiteralPath -ceq $RegistryPath){return $Script:registryExists}
        return $LiteralPath -ceq $InstallRoot -or $inventory.ContainsKey($LiteralPath)
    }
    function Remove-Item {
        param($LiteralPath,[switch]$Recurse,[switch]$Force)
        if($LiteralPath -ceq $RegistryPath){$Script:registryExists=$false;return}
        Check (-not$Recurse -and $LiteralPath -cin @($agentFile,$wireGuardFile)) 'Committed cleanup targeted retained enrollment state or an unrelated file'
        if($LiteralPath -ceq $agentFile){
            Check (-not$Script:registryExists -and $Script:events.Contains('absent:TEST-ONLY-AGENT')) 'Service image was removed before SCM absence and registry cleanup'
            if($failAgentDelete){throw 'Fake locked service image'}
        }
        $inventory.Remove($LiteralPath)
    }
    $Script:failInitialDebt=$false;$Script:failCleanup=$true;$Script:registryExists=$true
    $files=Get-DevourUninstallDeletionPlan $null
    Check ($files.Count -eq 2 -and $agentFile -cin $files -and $wireGuardFile -cin $files) 'Uninstall plan must select the canonical service image and engine only'
    Invoke-DevourCommittedUninstallCleanup $services $files
    Check ($inventory.ContainsKey($agentFile) -and -not$inventory.ContainsKey($wireGuardFile)) 'Unfinished service cleanup must retain the maintenance image while independent engine cleanup proceeds'
    $Script:failCleanup=$false;$failAgentDelete=$true
    $Script:events.Clear();$Script:agentRegistrationPolls=0;$Script:agentDeletionDelays=2
    Invoke-DevourCommittedUninstallCleanup $services (Get-DevourUninstallDeletionPlan $null)
    $last=$Script:records[$Script:records.Count-1]
    Check ($Script:agentRegistrationPolls -eq 3 -and $last.services_remaining.Count -eq 0) 'Shared SCM wait did not observe delayed service deletion'
    Check ($last.state -ceq 'PENDING' -and $last.files_pending -and $inventory.ContainsKey($agentFile)) 'A locked agent image must prevent cleanup completion'
    $failAgentDelete=$false
    $Script:events.Clear();$Script:agentDeletionDelays=0
    Invoke-DevourCommittedUninstallCleanup @() (Get-DevourUninstallDeletionPlan $null)
    $last=$Script:records[$Script:records.Count-1]
    Check ($last.state -ceq 'COMPLETE' -and -not$inventory.ContainsKey($agentFile)) 'Complete uninstall must remove the canonical service image'
    Check ($inventory.Count -eq 2 -and $inventory[$identityFile] -ceq 'identity bytes' -and $inventory[$markerFile] -ceq 'namespace marker') 'Complete uninstall must preserve the existing identity and namespace bytes'
}

# Source admission assertions complement behavior mocks; no native process or
# compiler is invoked. The existing helper/loader remain the only package inputs.
$native=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/installer-native/InstallerProcess.cs'))
$guard=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/DevourMsiGuard.cpp'))
Check ($native.Contains('DuplicateHandle(') -and $native.Contains('worker.IsBackground=true') -and $native.Contains('RunRetainedChild()') -and $native.Contains('StartRetentionHost') -and $native.Contains('loaderSha256') -and $native.Contains('assemblySha256')) 'Detached retention lost admitted handles, deadline or exact pins'
Check (-not$nodes['Wait-DevourPendingNativeCommands'].Extent.Text.Contains('while(')) 'Foreground still drains native work indefinitely'
Check ($guard.Contains('RetainedNativeOperationPendingNoKillNoCompensation') -and $guard.Contains('preflight-preserve-working-v092-v1') -and $guard.Contains('UninstallCommittedCleanupPendingNoRollback')) 'MSI guard lost finite refusal, preflight preservation or post-delete forward cleanup'
[xml]$wix=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/devour-desktop-shortcut.wxs'))
foreach($spec in @(@('DevourRollbackUninstallTransaction','rollback','check'),@('DevourPrepareUninstallTransaction','deferred','check'),@('DevourRemoveService','commit','ignore'))){
    $action=$wix.SelectSingleNode("//*[local-name()='CustomAction' and @Id='$($spec[0])']")
    Check ($null -ne $action -and $action.Execute -ceq $spec[1] -and $action.Impersonate -ceq 'no' -and $action.Return -ceq $spec[2]) 'Uninstall phase lost its SYSTEM execution or no-rollback return boundary'
}
$rollback=$wix.SelectSingleNode("//*[local-name()='InstallExecuteSequence']/*[local-name()='Custom' and @Action='DevourRollbackUninstallTransaction']")
$prepare=$wix.SelectSingleNode("//*[local-name()='InstallExecuteSequence']/*[local-name()='Custom' and @Action='DevourPrepareUninstallTransaction']")
$remove=$wix.SelectSingleNode("//*[local-name()='InstallExecuteSequence']/*[local-name()='Custom' and @Action='DevourRemoveService']")
Check ($rollback.Before -ceq 'DevourPrepareUninstallTransaction' -and $prepare.Before -ceq 'RemoveFiles' -and $remove.Before -ceq 'DevourCleanupUninstallTransactions') 'Irreversible cleanup can run before MSI commits or reversible preparation lacks rollback'
Check ($guard.Contains('RBUNINSTALLTXN1') -and $guard.Contains('RequireUninstallCommitMode') -and $guard.Contains('VerifyUninstallRollbackAgentSha256') -and $guard.Contains('ReversibleStopOnlyNoOwnedDeletion')) 'Uninstall bridge lost immutable original state, pin admission or runtime phase gate'
Check ($guard.Contains('requiresRollbackInfrastructure(removing,!property(h,L"UPGRADINGPRODUCTCODE").empty())') -and $guard.Contains('MsiGetMode(h,MSIRUNMODE_ROLLBACKENABLED)')) 'Full uninstall can skip required rollback/commit phases when rollback is disabled'
Write-Host 'Windows Installer 0.3.92 isolated fake regressions passed.'
