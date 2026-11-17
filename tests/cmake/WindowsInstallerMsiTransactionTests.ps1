param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check([bool]$Ok,[string]$Why){if(-not$Ok){throw $Why}}
function Refuses([scriptblock]$Action,[string]$Why){$failed=$false;try{&$Action}catch{$failed=$true};Check $failed $Why}
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Provisioner parse error'
foreach($name in @('Get-DevourMsiTransactionPath','Save-DevourMsiTransaction','Read-DevourMsiTransaction','Start-DevourMsiTransaction','Start-LiveTransaction','Backup-LiveFile','Get-DevourProtectionSnapshotFiles','Assert-DevourProtectionSnapshot','Backup-DevourProtectionSnapshot','Restore-DevourProtectionSnapshot','Complete-LiveTransaction','Set-DevourFailureCleanupCandidate','Undo-DevourMsiTransaction','Write-DevourMsiRollbackLog','Get-DevourIoWin32','Test-DevourInstallNeedsSafetyCleanup','Wait-DevourPendingNativeCommands')){
    $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Check ($null -ne $node) ('Missing '+$name);. ([scriptblock]::Create($node.Extent.Text))
}
$InstallRoot=[IO.Path]::GetFullPath((Join-Path $env:TEMP ('devour-msitxn-test-'+[Guid]::NewGuid().ToString('N'))))
$InstallAttemptId=[Guid]::NewGuid().ToString('D');$DeferTransactionCommit=$true
$expectedTransactionPath=Join-Path $InstallRoot ('maintenance\msi-transactions\'+$InstallAttemptId)
foreach($format in @('D','B')){
    $presentation=([Guid]$InstallAttemptId).ToString($format).ToUpperInvariant()
    Check ((Get-DevourMsiTransactionPath -AttemptId $presentation) -ceq $expectedTransactionPath) ('Original UUID in '+$format+' form selected another transaction')
}
$savedAttemptId=$InstallAttemptId
try{$InstallAttemptId=([Guid]$savedAttemptId).ToString('B').ToUpperInvariant();Check ((Get-DevourMsiTransactionPath) -ceq $expectedTransactionPath) 'Actual MSI braced default argument was refused'}finally{$InstallAttemptId=$savedAttemptId}
foreach($invalid in @('',[Guid]::Empty.ToString('D'),[Guid]::Empty.ToString('B'),([Guid]$InstallAttemptId).ToString('N'),([Guid]$InstallAttemptId).ToString('P'),(' '+$InstallAttemptId),($InstallAttemptId+' '),'not-a-uuid')){
    Refuses {Get-DevourMsiTransactionPath -AttemptId $invalid} 'Invalid/empty/non-MSI UUID presentation was admitted'
}
$Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
$directory=Get-DevourMsiTransactionPath;$backup=Join-Path $directory 'backup';$bridge=Join-Path $directory 'bridge\bin'
[void][IO.Directory]::CreateDirectory($backup);[void][IO.Directory]::CreateDirectory($bridge)
function Assert-DevourPrivilegedPathChain {param($Path,[switch]$CreateDirectory);Check ($Path.StartsWith($InstallRoot,[StringComparison]::OrdinalIgnoreCase)) 'Protected path escaped fixture';if($CreateDirectory){[void][IO.Directory]::CreateDirectory($Path)}}
function Hold-DevourPrivilegedFile {param($Path);return ,[IO.MemoryStream]::new()}
function Retain-DevourPrivilegedInput {param($Path)}
# Admit the real native-debt gate against an inert empty observation, never machine debt.
$script:nativeDebtReads=0
function Read-DevourNativeOperationDebt {$script:nativeDebtReads++;return $null}
function Get-FileHash {param($LiteralPath,$Algorithm);$sha=[Security.Cryptography.SHA256]::Create();try{return [pscustomobject]@{Hash=([BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($LiteralPath))) -replace '-','')}}finally{$sha.Dispose()}} # Windows emits uppercase hash; stored pins are canonical lowercase.
function Assert-DevourPrivilegedExecutable {param($Path,$ExpectedSha256);$actual=(Get-FileHash $Path).Hash.ToLowerInvariant();Check ($ExpectedSha256 -cmatch '^[a-f0-9]{64}$' -and $actual -ceq $ExpectedSha256) ('Synthetic pin mismatch: '+$Path+'; expected='+$ExpectedSha256+'; actual='+$actual);return ,[IO.MemoryStream]::new()}
function Write-DevourPrivateBytes {param($Path,$Bytes,$Replace=$true);Check ($Path.StartsWith($InstallRoot+'\')) 'Write escaped synthetic root';[IO.File]::WriteAllBytes($Path,$Bytes)}
function Copy-DevourProtectedFile {param($Source,$Destination);Check ($Source.StartsWith($InstallRoot+'\') -and $Destination.StartsWith($InstallRoot+'\')) 'Copy escaped synthetic root';[IO.File]::WriteAllBytes($Destination,[IO.File]::ReadAllBytes($Source))}
function Get-Acl {param($LiteralPath,$ErrorAction);$acl=[pscustomobject]@{Sddl='synthetic ACL'};$acl|Add-Member ScriptMethod SetSecurityDescriptorSddlForm {param($Sddl);$this.Sddl=$Sddl};return $acl}
function Set-Acl {param($LiteralPath,$AclObject,$ErrorAction);Check ($LiteralPath.StartsWith($InstallRoot+'\') -and $AclObject.Sddl -ceq 'synthetic ACL') 'ACL restore escaped the private fixture'}
$ServiceName='SYNTHETIC-AGENT';$script:service=[pscustomobject]@{Status='Stopped'}
function Get-Service {param($Name,$ErrorAction);Check ($Name -ceq $ServiceName) 'Service inspection escaped fixture';return $script:service}
function Assert-DevourMsiMutationMarker {param($Transaction);Check ($Transaction.Attempt -ceq $InstallAttemptId) 'Attempt changed on second deferred pass'}
$script:fullAdmissionFailure=$false
function Assert-DevourPartialTupleOwnership {if($script:fullAdmissionFailure){throw 'Synthetic full admission refused after baseline publication'}}
class DevourInstallLogNative {
    static [object]$Record
    static [int]$FreezeCalls=0
    static [int]$AppendCalls=0
    static [bool]$FailAppend=$false
    static [string]$LastAttempt=''
    static [string]$LastResult=''
    static [string]$LastDetails=''
    static [string] Freeze([string]$id,[string]$json){
        [DevourInstallLogNative]::FreezeCalls++;[DevourInstallLogNative]::LastAttempt=$id
        if($json -cne '{"magic":"RBINSTALLRESULT1","state":"TERMINAL","code":"RB_INSTALL_FAILED","bootstrap_reason":0}'){throw 'Unexpected terminal schema'}
        if([DevourInstallLogNative]::Record.State -ceq 'PENDING'){
            [DevourInstallLogNative]::Record=[pscustomobject]@{State='TERMINAL';Code='RB_INSTALL_FAILED';Reason=0}
        }
        return ''
    }
    static [string] Append([string]$id,[string]$json){
        if([DevourInstallLogNative]::FailAppend){throw 'Synthetic log IO refusal'}
        if($json -ceq '{"magic":"RBINSTALLAUX1","rollback_result":"Restored"}'){[DevourInstallLogNative]::LastResult='Restored'}
        elseif($json -ceq '{"magic":"RBINSTALLAUX1","rollback_result":"Incomplete"}'){[DevourInstallLogNative]::LastResult='Incomplete'}
        elseif($json.StartsWith('{"magic":"RBINSTALLAUX1","failure_cleanup_details":',[StringComparison]::Ordinal) -and $json.Length -le 1600){[DevourInstallLogNative]::LastDetails=$json}
        else{throw 'Unexpected auxiliary schema'}
        [DevourInstallLogNative]::AppendCalls++;[DevourInstallLogNative]::LastAttempt=$id
        return ''
    }
}
$script:foreignAttempt=$false
function Initialize-DevourInstallLogNative {}
function Read-DevourInstallAttempt {
    param($AttemptId)
    Check ($AttemptId -ceq $InstallAttemptId) 'Log escaped same installer attempt'
    if($script:foreignAttempt){throw 'Synthetic foreign record'}
    $record=[DevourInstallLogNative]::Record
    # Match the complete protected-reader contract. The actual first-failure
    # mapper and exception factory must retain the source-origin identity.
    return [pscustomobject]@{State=$record.State;Code=$(if($record.PSObject.Properties['Code']){$record.Code}else{''});Reason=$(if($record.PSObject.Properties['Reason']){$record.Reason}else{0});RollbackResult=$(if([DevourInstallLogNative]::LastResult){[DevourInstallLogNative]::LastResult}else{'NotAttempted'});SecondaryResults=@();FailureDetails=$null}
}
function Protect-DevourInstallFailureText {param($Text,$Limit);return $Text.Substring(0,[Math]::Min($Text.Length,$Limit))}
try{
    $incoming=Join-Path $bridge 'devour-vpn-agent.exe';[IO.File]::WriteAllText($incoming,'INERT fixture; never executed')
    $pin=(Get-FileHash $incoming).Hash.ToLowerInvariant()
    $original=Join-Path $InstallRoot 'DevourVpnAgent.exe';[IO.File]::WriteAllText($original,'OLD private tuple')
    $originalAgentPin=(Get-FileHash $original).Hash.ToLowerInvariant()
    $Script:MsiTransaction=[pscustomobject]@{Root=$InstallRoot;Directory=$directory;BackupDirectory=$backup;Attempt=$InstallAttemptId;Phase='Prepared';Files=[Collections.Generic.List[object]]::new();Registry=[pscustomobject]@{Existed=$true;Values=[ordered]@{AllowedClientSha256=@{Kind='String';Value=('a'*64)};WireGuardAdapterGuid=@{Kind='Binary';Value=[byte[]](1..16)}}};PreviousServices=[pscustomobject]@{AgentExisted=$true;AgentWasRunning=$true;AgentStartType='Automatic';AgentSha256=$originalAgentPin;RecoverDisabledBaseline=$false};BaselineClientSha256=('a'*64);IncomingAgentSha256=$pin;LaunchTargetSid='S-1-5-21-1-2-3-1001';SetupLaunchesApp=$true;Durable=$true}
    Save-DevourMsiTransaction
    $protectionRoot=Join-Path $InstallRoot 'identity\protection-v2';[void][IO.Directory]::CreateDirectory($protectionRoot)
    $protectionRecord=Join-Path $protectionRoot 'protection-state-v2.dpapi';$protectionFloor=Join-Path $protectionRoot 'protection-floor-v2.dpapi'
    $deviceCredential=Join-Path $InstallRoot 'identity\device-credentials.dpapi'
    [IO.File]::WriteAllText($protectionRecord,'OLD opaque protection record schema 2')
    [IO.File]::WriteAllText($protectionFloor,'OLD opaque protection floor schema 2')
    [IO.File]::WriteAllText($deviceCredential,'Current enrollment is not rollback state')
    # Simulate first deferred publication followed by an entirely fresh
    # PowerShell process: the second pass must not take the already-new tuple.
    $null=Start-LiveTransaction $InstallRoot;Backup-LiveFile $original
    Backup-DevourProtectionSnapshot
    [IO.File]::WriteAllText($protectionRecord,'NEW opaque protection record schema 3 mode 4')
    [IO.File]::WriteAllText($protectionFloor,'NEW opaque protection floor schema 3')
    [IO.File]::WriteAllText($original,'NEW private tuple');Complete-LiveTransaction
    $Script:MsiTransaction=$null;$Script:LiveTransaction=$null
    $reopened=Start-DevourMsiTransaction
    Check ($reopened.BaselineClientSha256 -ceq ('a'*64) -and $reopened.PreviousServices.AgentWasRunning -and $reopened.PreviousServices.AgentSha256 -ceq $originalAgentPin -and $reopened.Files.Count -eq 1) 'Second pass captured the new baseline'
    Check ($reopened.Registry.Values.WireGuardAdapterGuid.Value -is [byte[]]) 'Typed registry snapshot was lost'
    Check ([IO.File]::ReadAllText($reopened.Files[0].Backup) -ceq 'OLD private tuple') 'Old backup lost before MSI commit'
    $Script:LiveTransaction=$reopened;Backup-LiveFile $original
    Backup-DevourProtectionSnapshot
    Check ($reopened.ProtectionSnapshot.files.Count -eq 2 -and $reopened.Files.Count -eq 1) 'Protection compatibility snapshot weakened the broad identity exclusion'
    Restore-DevourProtectionSnapshot $reopened
    Check ([IO.File]::ReadAllText($protectionRecord) -ceq 'OLD opaque protection record schema 2' -and [IO.File]::ReadAllText($protectionFloor) -ceq 'OLD opaque protection floor schema 2') 'Deferred reopen backed up migrated state, or failed to restore exact old record/floor'
    Check ([IO.File]::ReadAllText($deviceCredential) -ceq 'Current enrollment is not rollback state') 'Protection rollback modified enrollment credentials'
    $savedLeaf=$reopened.ProtectionSnapshot.files[0].Leaf
    try{$reopened.ProtectionSnapshot.files[0].Leaf='device-credentials.dpapi';Refuses {Restore-DevourProtectionSnapshot $reopened} 'Protection snapshot admitted arbitrary identity leaf'}finally{$reopened.ProtectionSnapshot.files[0].Leaf=$savedLeaf}
    $protectionBackup=(Get-DevourProtectionSnapshotFiles $reopened)[0].Backup
    [IO.File]::WriteAllText($protectionBackup,'tampered protection backup')
    Refuses {Read-DevourMsiTransaction} 'Tampered protection snapshot admitted during deferred reopen'
    [IO.File]::WriteAllText($protectionBackup,'OLD opaque protection record schema 2')
    $script:service.Status='Running'
    try{Refuses {Restore-DevourProtectionSnapshot $reopened} 'Protection rollback wrote while agent was running'}finally{$script:service.Status='Stopped'}
    # Fresh install rollback removes ONLY the known pair created by this
    # attempt. Pending enrollment remains present and byte-identical.
    $freshBackup=Join-Path $InstallRoot 'fresh-protection-backup';[void][IO.Directory]::CreateDirectory($freshBackup)
    $fresh=[pscustomobject]@{BackupDirectory=$freshBackup;Durable=$false}
    [IO.File]::Delete($protectionRecord);[IO.File]::Delete($protectionFloor)
    Backup-DevourProtectionSnapshot $fresh
    [IO.File]::WriteAllText($protectionRecord,'Fresh new record');[IO.File]::WriteAllText($protectionFloor,'Fresh new floor')
    Restore-DevourProtectionSnapshot $fresh
    Check (-not[IO.File]::Exists($protectionRecord) -and -not[IO.File]::Exists($protectionFloor) -and [IO.File]::ReadAllText($deviceCredential) -ceq 'Current enrollment is not rollback state') 'Fresh-install compensation removed unrelated identity or retained incompatible protection leaves'
    Check ($reopened.Files.Count -eq 1) 'Second pass overwrote the original baseline backup'
    Refuses {Backup-LiveFile (Join-Path $InstallRoot 'identity\credentials.dpapi')} 'Identity entered MSI rollback scope'
    $manifest="RBMSIBRIDGE1`n$InstallAttemptId`nbin/devour-vpn-agent.exe`t$pin`n"
    [IO.File]::WriteAllText((Join-Path $directory 'bridge-manifest-v1.txt'),$manifest,[Text.Encoding]::ASCII)
    Set-DevourFailureCleanupCandidate $incoming -TransactionBridge -ExpectedSha256 $pin
    Check ($Script:FailureCleanupCandidate.Executable -ceq $incoming) 'Protected retained bridge was refused'
    Refuses {Set-DevourFailureCleanupCandidate $original} 'Ordinary installed private agent became cleanup authority'
    Refuses {Set-DevourFailureCleanupCandidate $incoming -TransactionBridge -ExpectedSha256 ('0'*64)} 'Mismatched bridge SHA admitted'
    # Durable compensation reports Restored only after the saved phase proves
    # completion. The native log is entirely fake; no Program Files log exists.
    [DevourInstallLogNative]::Record=[pscustomobject]@{State='PENDING'}
    Write-DevourMsiRollbackLog $reopened
    Check ([DevourInstallLogNative]::FreezeCalls -eq 0 -and [DevourInstallLogNative]::AppendCalls -eq 0) 'Incomplete compensation claimed Restored'
    $reopened.Phase='RolledBack';Save-DevourMsiTransaction $reopened
    Write-DevourMsiRollbackLog $reopened
    Check ([DevourInstallLogNative]::FreezeCalls -eq 1 -and [DevourInstallLogNative]::AppendCalls -eq 1 -and [DevourInstallLogNative]::Record.Code -ceq 'RB_INSTALL_FAILED' -and [DevourInstallLogNative]::Record.Reason -eq 0 -and [DevourInstallLogNative]::LastAttempt -ceq $InstallAttemptId) 'Pending MSI compensation did not freeze failure then append same-attempt Restored'
    foreach($code in @('RB_AGENT_START_FAILED','RB_INSTALL_OK')){
        [DevourInstallLogNative]::Record=[pscustomobject]@{State='TERMINAL';Code=$code;Reason=0}
        Write-DevourMsiRollbackLog $reopened
        Check ([DevourInstallLogNative]::FreezeCalls -eq 1 -and [DevourInstallLogNative]::Record.Code -ceq $code) 'Rollback reporting replaced existing terminal code'
    }
    $before=[DevourInstallLogNative]::AppendCalls;$script:foreignAttempt=$true
    Write-DevourMsiRollbackLog $reopened
    Check ([DevourInstallLogNative]::AppendCalls -eq $before -and [DevourInstallLogNative]::FreezeCalls -eq 1) 'Foreign log was replaced or appended'
    $script:foreignAttempt=$false;[DevourInstallLogNative]::FailAppend=$true
    Write-DevourMsiRollbackLog $reopened # Reporting refusal must not escape.
    Check ((Read-DevourMsiTransaction).Phase -ceq 'RolledBack') 'Reporting failure changed confirmed compensation'
    [DevourInstallLogNative]::FailAppend=$false
    $reopened.Phase='RollbackPending';Save-DevourMsiTransaction $reopened
    [DevourInstallLogNative]::Record=[pscustomobject]@{State='PENDING'} # Freezing the terminal record must not overwrite the original Failure object.
    Write-DevourMsiRollbackLog $reopened -Result Incomplete -Failure ([ComponentModel.Win32Exception]::new(5,'Synthetic prior service restoration refused'))
    Check ([DevourInstallLogNative]::LastResult -ceq 'Incomplete' -and [DevourInstallLogNative]::LastDetails.Contains('Synthetic prior service restoration refused') -and [DevourInstallLogNative]::LastDetails.Contains('"win32_error":5')) 'Incomplete restoration lost its bounded precise protected diagnostic'
    # Execute the actual compensation failure boundary. Its later general
    # reporter must receive Incomplete and the already protected first cause.
    [DevourInstallLogNative]::Record=[pscustomobject]@{State='TERMINAL';Code='RB_AGENT_START_FAILED';Reason=12}
    function Invoke-DevourFailedInstallSafetyCleanup {param($Failure);Check ($script:nativeDebtReads -eq 1) 'Compensation bypassed the actual native-debt admission gate';return [pscustomobject]@{Stopped=$false;Succeeded=$false}}
    $rollbackError=$null;try{Undo-DevourMsiTransaction}catch{$rollbackError=$_}
    Check ($rollbackError -and $rollbackError.Exception.Data['RollbackResult'] -ceq 'Incomplete' -and $rollbackError.Exception.Data['DevourPrimaryPairV1'].Item1 -ceq 'RB_AGENT_START_FAILED' -and $rollbackError.Exception.Data['DevourPrimaryPairV1'].Item2 -eq 12 -and [DevourInstallLogNative]::LastResult -ceq 'Incomplete') 'Compensation failure lost first primary or would append misleading NotAttempted'
    $reopened.Phase='RolledBack';Save-DevourMsiTransaction $reopened

    # Full admission is fallible. The complete immutable bridge/first baseline
    # must already exist, so its rejection cannot strand the previous service.
    $originalAttempt=$InstallAttemptId
    try{
        $InstallAttemptId=[Guid]::NewGuid().ToString('D');$Script:MsiTransaction=$null;$Script:LiveTransaction=$null
        $ServiceName='SYNTHETIC-AGENT';$RegistryPath='HKLM:\SYNTHETIC-NEVER-OPENED';$ClientSid='S-1-5-21-1-2-3-1001';$SetupLaunchesApp=$true
        $sourceRoot=Join-Path $InstallRoot 'fixture-source';[void][IO.Directory]::CreateDirectory((Join-Path $sourceRoot 'bin'))
        $Script:ProvisionerSourcePath=Join-Path $sourceRoot 'provision-agent.ps1';$AgentExecutable=Join-Path $sourceRoot 'bin\agent.exe'
        foreach($leaf in @('provision-agent.ps1','devour-install-diagnostics.ps1','devour-user-account.ps1','devour-installer-native.ps1','DevourInstallerNative.dll')){[IO.File]::WriteAllText((Join-Path $sourceRoot $leaf),'INERT fixture dependency '+$leaf)}
        [IO.File]::WriteAllText($AgentExecutable,'INERT incoming fixture agent')
        $script:observedService=[pscustomobject]@{AgentExisted=$true;AgentWasRunning=$true;AgentStartType='Automatic'}
        function Get-DevourServiceState {return [pscustomobject]@{AgentExisted=$script:observedService.AgentExisted;AgentWasRunning=$script:observedService.AgentWasRunning;AgentStartType=$script:observedService.AgentStartType;AgentSha256=(Get-FileHash (Join-Path $InstallRoot 'DevourVpnAgent.exe')).Hash.ToLowerInvariant()}}
        function Assert-DevourProtectedNamespace {param($Root,[switch]$Create);Check ($Root -ceq $InstallRoot) 'Namespace escaped fixture'}
        function Assert-DevourOwnedServiceRegistration {}
        function Test-Path {param([Alias('Path')]$LiteralPath,$PathType);if($LiteralPath -ceq $RegistryPath -or $LiteralPath -ceq ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$ServiceName)){return $true};if($PathType -eq 'Leaf'){return [IO.File]::Exists($LiteralPath)};if($PathType -eq 'Container'){return [IO.Directory]::Exists($LiteralPath)};return [IO.File]::Exists($LiteralPath) -or [IO.Directory]::Exists($LiteralPath)}
        function Get-ItemProperty {param($LiteralPath,$ErrorAction);Check ($LiteralPath -ceq ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$ServiceName)) 'Registry read escaped fixture';return [pscustomobject]@{ImagePath=('"'+$original+'"');ObjectName='LocalSystem'}}
        function Get-DevourNamespacePlan {param($Root,$DataRoot,$ServiceImage,$IdentityPath);Check ($Root -ceq $InstallRoot -and (-not$ServiceImage -or $ServiceImage -ceq ('"'+$original+'"'))) 'Baseline SCM namespace escaped fixture';return [pscustomobject]@{LegacyPending=$false}}
        function Get-DevourPartialRegistryAcl {return [pscustomobject]@{Synthetic=$true}}
        function Assert-DevourPartialRegistryAcl {param($Security);Check $Security.Synthetic 'Registry ownership proof skipped'}
        function Get-RegistrySnapshot {return [pscustomobject]@{Existed=$true;Values=[ordered]@{AllowedClientSha256=@{Kind='String';Value=('a'*64)}}}}
        function Get-DevourInstallerDependencyPath {param($Leaf);return Join-Path $sourceRoot $Leaf}
        $script:fullAdmissionFailure=$true
        Refuses {Start-DevourMsiTransaction} 'Synthetic admission failure did not stop provisioning'
        $retained=Read-DevourMsiTransaction
        Check ($retained -and $retained.PreviousServices.AgentWasRunning -and $retained.PreviousServices.AgentStartType -ceq 'Automatic' -and $retained.PreviousServices.AgentSha256 -ceq (Get-FileHash $original).Hash.ToLowerInvariant()) 'Early admission refused before durable original service/pins capture'
        Check ([IO.File]::Exists((Join-Path $retained.Directory 'bridge-manifest-v1.txt')) -and [IO.File]::Exists((Join-Path $retained.Directory 'preflight-preserve-working-v092-v1')) -and -not(Test-DevourInstallNeedsSafetyCleanup)) 'Read-only preflight baseline lost its bridge or would stop the prior working tuple'
        $script:observedService.AgentWasRunning=$false;$script:observedService.AgentStartType='Disabled';$script:fullAdmissionFailure=$false;$Script:MsiTransaction=$null
        $again=Start-DevourMsiTransaction
        Check ($again.PreviousServices.AgentWasRunning -and $again.PreviousServices.AgentStartType -ceq 'Automatic') 'Second deferred pass overwrote the original working baseline with failed-attempt service state'
    }finally{$InstallAttemptId=$originalAttempt;$Script:MsiTransaction=$reopened;$script:fullAdmissionFailure=$false}
    # Corruption is refused rather than resetting durable authority.
    [IO.File]::WriteAllText($reopened.Files[0].Backup,'tampered backup')
    Refuses {Read-DevourMsiTransaction} 'Tampered private rollback backup admitted'
    Write-Output 'MSI transaction PASS: first baseline, typed reopen, retained backup, exact bridge pin'
}finally{
    foreach($handle in $Script:PrivilegedPathHandles){$handle.Dispose()}
    $full=[IO.Path]::GetFullPath($InstallRoot);$temporary=[IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')+'\'
    if($full.StartsWith($temporary,[StringComparison]::OrdinalIgnoreCase) -and [IO.Path]::GetFileName($full).StartsWith('devour-msitxn-test-')){Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction Stop}
}
