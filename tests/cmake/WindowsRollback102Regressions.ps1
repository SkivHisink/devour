# Execute the real ownership gate and MSI compensation with inert SCM/registry
# boundaries. No process, service, adapter, WFP or installed-data access.
param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check([bool]$Value,[string]$Message){if(-not$Value){throw $Message}}
function Refuses([scriptblock]$Action,[string]$Message){$caught=$false;try{&$Action}catch{$caught=$true};Check $caught $Message}
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Provisioner parse refused'
foreach($name in @('Get-CanonicalGuidBytes','Assert-DevourPartialTupleOwnership','Get-DevourRetainedMaintenanceAdapterBinding','Undo-DevourMsiTransaction','Restore-AgentServices')){
    $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Check ($null -ne $node) ('Missing production function '+$name)
    . ([scriptblock]::Create($node.Extent.Text))
}
$InstallRoot=Join-Path $env:ProgramData 'DevourAgent'
$RegistryPath='HKLM:\TEST-ONLY-Devour102';$ServiceName='TEST-ONLY-Devour102'
$AdapterGuid='';$RollbackInstallerTransaction=$true;$CommitInstallerTransaction=$false
$PrepareRollbackStateOnly=$false;$Uninstall=$false
$binding=Get-CanonicalGuidBytes '70b8b817-7112-483a-a126-2d66e3d9eb6a'
$script:config=[pscustomobject]@{WireGuardAdapterGuid=[byte[]]$binding}
$script:service=[pscustomobject]@{Status='Stopped';StartType='Disabled'}
$script:events=[Collections.Generic.List[string]]::new()
$script:transaction=[pscustomobject]@{Directory=(Join-Path $InstallRoot 'maintenance\msi-transactions\00000000-0000-4000-8000-000000000102');
    Phase='RollbackPending';Files=@();IncomingAgentSha256=('a'*64);BaselineClientSha256='';
    Registry=[pscustomobject]@{Existed=$true;Values=[ordered]@{WireGuardAdapterGuid=@{Kind='Binary';Value=[byte[]]$binding}}};ProtectionSnapshot=[pscustomobject]@{Inert=$true};
    PreviousServices=[pscustomobject]@{AgentExisted=$true;AgentWasRunning=$true;AgentStartType='Automatic';AgentSha256=('b'*64);RecoverDisabledBaseline=$false}}
$script:retainedDirectoryAvailable=$false
$script:retainedEntryCount=1
$script:retainedAttempt='00000000-0000-4000-8000-000000000102'
$script:retainedDirectory=Join-Path $InstallRoot 'maintenance\msi-transactions'
$script:transactionReadAttempts=[Collections.Generic.List[string]]::new()
$script:preparedPath=Join-Path $env:TEMP ('devour-rollback102-receipt-'+[Guid]::NewGuid().ToString('N')+'.json')
function Test-Path {param($LiteralPath,$PathType)
    if($LiteralPath -ceq $script:retainedDirectory){return $script:retainedDirectoryAvailable}
    if($LiteralPath -ceq $script:preparedPath){return [IO.File]::Exists($script:preparedPath)}
    return $LiteralPath -ceq $RegistryPath
}
function Get-DevourPartialRegistryAcl {return 'synthetic protected policy'}
function Assert-DevourPartialRegistryAcl {param($Security) Check ($Security -ceq 'synthetic protected policy') 'Registry proof changed'}
function Get-ItemProperty {param($LiteralPath,$ErrorAction) Check ($LiteralPath -ceq $RegistryPath) 'Registry query escaped fixture';return $script:config}
function Read-DevourMsiTransaction {param($AttemptId='')
    if($AttemptId){Check ($AttemptId -ceq $script:retainedAttempt) 'Unproved transaction directory entered';$script:transactionReadAttempts.Add($AttemptId)}
    return $script:transaction
}
function Assert-DevourPrivilegedPathChain {param($Path) Check ($Path -ceq $script:retainedDirectory) 'Transaction discovery left fixed protected namespace'}
function Get-ChildItem {param($LiteralPath,[switch]$Directory,$ErrorAction)
    Check ($LiteralPath -ceq $script:retainedDirectory -and $Directory) 'Transaction enumeration escaped fixture'
    for($index=0;$index -lt $script:retainedEntryCount;$index++){[pscustomobject]@{Name=$script:retainedAttempt}}
}
function Get-DevourPreparedPath {return $script:preparedPath}
Assert-DevourPartialTupleOwnership
Check (-not$AdapterGuid) 'Rollback invented a new adapter identity'
$RollbackInstallerTransaction=$false;$CommitInstallerTransaction=$true
Assert-DevourPartialTupleOwnership
$CommitInstallerTransaction=$false
Refuses {Assert-DevourPartialTupleOwnership} 'A non-transaction command borrowed an unprovided adapter binding'
# Exact nested RemoveExistingProducts shape: old MSI has a different attempt
# UUID and only -PrepareRollbackStateOnly, with no Install AdapterGuid.
$InstallAttemptId='54ce007c-c0b4-4af6-9765-c218d9f422bb'
$PrepareRollbackStateOnly=$true;$script:retainedDirectoryAvailable=$true
Assert-DevourPartialTupleOwnership
Check ($script:transactionReadAttempts.Count -eq 1 -and $script:transactionReadAttempts[0] -ceq $script:retainedAttempt) 'Nested old-MSI cleanup did not use independently protected earlier adapter authority'
$script:retainedEntryCount=129
Refuses {Assert-DevourPartialTupleOwnership} 'Maintenance transaction discovery exceeded its fixed 128-record bound'
$script:retainedEntryCount=1
$PrepareRollbackStateOnly=$false;$Uninstall=$true
Assert-DevourPartialTupleOwnership
$script:retainedDirectoryAvailable=$false
Refuses {Assert-DevourPartialTupleOwnership} 'Uninstall adopted a live registry GUID without any retained product authority'
# A canonical Completed receipt remains read-only ownership evidence; its
# fixed agent pin is checked through an inert verifier (nothing is executed).
$preparedAgent=Join-Path $InstallRoot 'DevourVpnAgent.exe'
function Hold-DevourPrivilegedFile {param($Path) Check ($Path -ceq $script:preparedPath) 'Receipt read escaped isolated JSON fixture';return ,[IO.MemoryStream]::new()}
function Get-Item {param($LiteralPath,$ErrorAction) Check ($LiteralPath -ceq $script:preparedPath) 'Receipt stat escaped fixture';return [pscustomobject]@{Length=([IO.FileInfo]$script:preparedPath).Length}}
function Get-FileHash {param($LiteralPath,$Algorithm) Check ($LiteralPath -ceq $preparedAgent) 'Agent hash lookup escaped inert boundary';return [pscustomobject]@{Hash=('A'*64)}}
function Assert-DevourPrivilegedExecutable {param($Path,$ExpectedSha256)
    Check ($Path -ceq $preparedAgent -and $ExpectedSha256 -ceq ('a'*64)) 'Prepared maintenance authority did not prove current fixed agent pin'
    return ,[IO.MemoryStream]::new()
}
$receipt=[ordered]@{magic='RBPREP2';root=$InstallRoot;phase='Completed';agent=$preparedAgent;agent_sha256=('a'*64);previous_agent_sha256=('b'*64);
    values=[ordered]@{PipeName=@{type='String';value='\\.\pipe\Devour.VpnAgent.v1'};IdentityDirectory=@{type='String';value=(Join-Path $InstallRoot 'identity')};WireGuardTunnelType=@{type='String';value='Devour'};WireGuardAdapterGuid=@{type='Binary';value=[byte[]]$binding}};
    pins=[ordered]@{$preparedAgent=('a'*64)}}
try{
    [IO.File]::WriteAllText($script:preparedPath,($receipt|ConvertTo-Json -Depth 10 -Compress),[Text.UTF8Encoding]::new($false))
    Assert-DevourPartialTupleOwnership
    $receipt.values.WireGuardAdapterGuid.value=[byte[]](1..16)
    [IO.File]::WriteAllText($script:preparedPath,($receipt|ConvertTo-Json -Depth 10 -Compress),[Text.UTF8Encoding]::new($false))
    Refuses {Assert-DevourPartialTupleOwnership} 'A foreign prepared adapter binding was adopted'
}finally{[IO.File]::Delete($script:preparedPath)}
$Uninstall=$false
$RollbackInstallerTransaction=$true
$script:config.WireGuardAdapterGuid=[byte[]](1..16)
Refuses {Assert-DevourPartialTupleOwnership} 'A changed live binding borrowed old transaction authority'
$script:config.WireGuardAdapterGuid=[byte[]]$binding
foreach($bad in @([pscustomobject]@{Kind='String';Value=[byte[]]$binding},[pscustomobject]@{Kind='Binary';Value=[byte[]](1..15)},[pscustomobject]@{Kind='Binary';Value=[byte[]]::new(16)})){
    $script:transaction.Registry.Values.WireGuardAdapterGuid=$bad
    Refuses {Assert-DevourPartialTupleOwnership} 'Invalid captured binary adapter authority admitted'
}
$script:transaction.Registry.Values.WireGuardAdapterGuid=@{Kind='Binary';Value=[byte[]]$binding}
function Wait-DevourPendingNativeCommands {Assert-DevourPartialTupleOwnership;$script:events.Add('native-admission')}
function Set-DevourFailureCleanupCandidate {param($Executable,[switch]$TransactionBridge,$ExpectedSha256)
    Check ($TransactionBridge -and $ExpectedSha256 -ceq $script:transaction.IncomingAgentSha256 -and $Executable -ceq (Join-Path $script:transaction.Directory 'bridge\bin\devour-vpn-agent.exe')) 'Recovery candidate authority changed'
}
function Invoke-DevourFailedInstallSafetyCleanup {param($Failure)
    $script:service.Status='Stopped';$script:service.StartType='Disabled'
    return [pscustomobject]@{Stopped=$true;Succeeded=$true}
}
function Restore-RegistrySnapshot {param($Snapshot) Check ($Snapshot -eq $script:transaction.Registry) 'Wrong baseline restored';$script:events.Add('registry')}
function Restore-DevourProtectionSnapshot {param($Transaction) Check ($Transaction -eq $script:transaction) 'Wrong protection baseline restored';$script:events.Add('protection')}
function Invoke-DevourRestoredBaselineMaintenance {Check ($script:events.Contains('protection')) 'Native normalization preceded the captured protection snapshot restore';$script:events.Add('normalized-protection')}
function Invoke-OwnedWfpCleanup {param([switch]$LegacyNamespace,$PreparedExecutable,$ExpectedSha256,[switch]$RecoverableProbe)
    Check ($LegacyNamespace -and $RecoverableProbe -and $ExpectedSha256 -ceq $script:transaction.IncomingAgentSha256) 'Cleanup ownership broadened';$script:events.Add('owned-guards-absent')
}
function Get-Service {param($Name,$ErrorAction) Check ($Name -ceq $ServiceName) 'Service query escaped fixture';return $script:service}
function Set-AgentServiceRecovery {param($Name) Check ($Name -ceq $ServiceName) 'Recovery config escaped fixture'}
function Assert-DevourRestoredBaselineReady {param($PreviousServices)
    Assert-DevourPartialTupleOwnership
    Check ($PreviousServices -eq $script:transaction.PreviousServices -and $script:events.Contains('owned-guards-absent') -and $script:events.Contains('normalized-protection')) 'Restart attempted before matching baseline/normalization/cleanup'
    return $true
}
function Set-Service {param($Name,$StartupType,$ErrorAction) Check ($Name -ceq $ServiceName) 'Service startup mutation escaped fixture';$script:service.StartType=$StartupType}
function Start-DevourServiceAndWait {param($Name)
    Check ($Name -ceq $ServiceName -and $script:service.StartType -ceq 'Automatic') 'Previous automatic registration was not restored first'
    $script:service.Status='Running';$script:events.Add('running')
}
function Save-DevourMsiTransaction {param($Transaction) Check ($Transaction.Phase -ceq 'RolledBack') 'Rollback not committed'}
function Write-DevourMsiRollbackLog {param($Transaction,$Result,$Failure) Check ($Transaction.Phase -ceq 'RolledBack') 'Restored result before actual compensation'}
Undo-DevourMsiTransaction
Check ($script:service.Status -ceq 'Running' -and $script:service.StartType -ceq 'Automatic' -and $script:transaction.Phase -ceq 'RolledBack') 'Fresh rollback invocation left the previous proven working service Disabled'
Check ($script:events.IndexOf('native-admission') -lt $script:events.IndexOf('running')) 'Rollback bypassed native debt ownership admission'
Write-Output 'PASS .102 rollback has no Install-only AdapterGuid; protected captured binding restores Running/Automatic; malformed/foreign bindings refused; no live actions'
