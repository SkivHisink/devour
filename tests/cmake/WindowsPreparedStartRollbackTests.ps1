# Actual prepared completion/start/transaction undo; synthetic files and SCM.
param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
Import-Module Microsoft.PowerShell.Management -ErrorAction Stop
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check-PreparedStart([bool]$Ok,[string]$Why){if(-not $Ok){throw $Why}}
$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$parseErrors)
Check-PreparedStart ($parseErrors.Count -eq 0) 'Provisioner parse failed'
foreach($name in @('Complete-DevourPreparedRelocation','Start-DevourPreparedAgent','Start-LiveTransaction','Backup-LiveFile','Get-DevourProtectionSnapshotFiles','Assert-DevourProtectionSnapshot','Backup-DevourProtectionSnapshot','Restore-DevourProtectionSnapshot','Copy-FileIfDifferent','Undo-LiveTransaction','Restore-AgentServices','Complete-LiveTransaction')){
    $definition=$ast.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$false)
    Check-PreparedStart ($null -ne $definition) ('Missing production function '+$name)
    . ([scriptblock]::Create($definition.Extent.Text))
}
$coordinator=$ast.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Invoke-DevourProvisioningCoordinator'},$false)
$startupBranch=$coordinator.Find({param($node)$node -is [Management.Automation.Language.IfStatementAst] -and $node.Extent.Text.Contains("`$script:LiveTransaction -and (`$DeferTransactionCommit -or (Get-DevourInstallFailure `$r11Caught66).Code -ceq 'RB_AGENT_START_FAILED')")},$true)
Check-PreparedStart ($null -ne $startupBranch) 'Missing actual coordinator startup rollback branch'
$coordinatorStartupRollback=[scriptblock]::Create($startupBranch.Extent.Text)
# Real Windows TEMP can use an 8.3 user path (USERNA~1), while production
# Backup-LiveFile canonicalizes it to the long form. Compare the same canonical
# namespace; a short/long spelling difference is not a copy outside the fixture.
$InstallRoot=[IO.Path]::GetFullPath((Join-Path $env:TEMP ('prepared-start-rollback-'+[Guid]::NewGuid().ToString('N'))))
[void][IO.Directory]::CreateDirectory($InstallRoot)
$ServiceName='TEST-ONLY-PREPARED';$AmneziaWireGuardReserveServiceName='TEST-ONLY-RESERVE'
$RegistryPath='HKLM:\TEST-ONLY-PREPARED';$script:LiveTransaction=$null
$DeferTransactionCommit=$false
$script:failOldStart=$false
$script:baselineReady=$false;$script:safetyCleanups=0;$script:recoverDisabled=$false
$script:preparedReplacementOrder=[Collections.Generic.List[string]]::new()
$agent=Join-Path $InstallRoot 'DevourVpnAgent.exe';$candidate=Join-Path $InstallRoot 'candidate.txt'
$receipt=Join-Path $InstallRoot '.prepared-relocation-v1.json'
$protectionRoot=Join-Path $InstallRoot 'identity\protection-v2';[void][IO.Directory]::CreateDirectory($protectionRoot)
$protectionRecord=Join-Path $protectionRoot 'protection-state-v2.dpapi';$protectionFloor=Join-Path $protectionRoot 'protection-floor-v2.dpapi'
$deviceCredential=Join-Path $InstallRoot 'identity\device-credentials.dpapi';[IO.File]::WriteAllText($deviceCredential,'PENDING ENROLLMENT MUST SURVIVE')
function Get-DevourPreparedPath {return $receipt}
function Invoke-DevourPreparedOptionalOpenVpnSelfCheck {param($Prepared,$DocumentPath) return $Prepared}
function Invoke-DevourCutoverStage {param($Code,[scriptblock]$Action) & $Action}
function Get-DevourServiceState {
    $state=[pscustomobject]@{AgentExisted=[bool]$script:service;AgentWasRunning=[bool]$script:service -and $script:service.Status -eq 'Running';AgentStartType=$(if($script:service){$script:service.StartType}else{$null})}
    if($script:service){$state|Add-Member NoteProperty AgentImagePath ('"'+$agent+'"');$state|Add-Member NoteProperty AgentSha256 ('e'*64);$state|Add-Member NoteProperty RecoverDisabledBaseline $script:recoverDisabled}
    return $state
}
function Invoke-DevourCaptureReplacementSession {
    # Inert incoming-side capture. Authentication/dispatch has its own test;
    # this fixture verifies prepared replacement reaches capture before stop.
    Check-PreparedStart ([bool]$script:service -and [IO.File]::ReadAllText($agent) -ceq 'OLD synthetic agent; never executable') 'Replacement capture followed publication or ran without an installed agent'
    $script:preparedReplacementOrder.Add('capture')
}
function Get-RegistrySnapshot {return [pscustomobject]@{Existed=$true;Values=[ordered]@{tuple=$script:registry}}}
function Restore-RegistrySnapshot {param($Snapshot) $script:registry=$Snapshot.Values.tuple}
function Assert-DevourPrivilegedPathChain {param($Path,[switch]$CreateDirectory) Check-PreparedStart ($Path.StartsWith($InstallRoot+'\')) 'Path escaped fixture';if($CreateDirectory){[void][IO.Directory]::CreateDirectory($Path)}}
function Copy-DevourProtectedFile {param($Source,$Destination) Check-PreparedStart ($Source.StartsWith($InstallRoot+'\') -and $Destination.StartsWith($InstallRoot+'\')) 'Copy escaped fixture';[IO.File]::WriteAllBytes($Destination,[IO.File]::ReadAllBytes($Source))}
function Get-Acl {param([Alias('Path')]$LiteralPath,$ErrorAction);$acl=[pscustomobject]@{Sddl='synthetic-identical-acl'};$acl|Add-Member ScriptMethod SetSecurityDescriptorSddlForm {param($Sddl);$this.Sddl=$Sddl};return $acl}
function Set-Acl {param($LiteralPath,$AclObject,$ErrorAction);Check-PreparedStart ($LiteralPath.StartsWith($InstallRoot+'\') -and $AclObject.Sddl -ceq 'synthetic-identical-acl') 'Protection ACL restore escaped fixture'}
function Hold-DevourPrivilegedFile {param($Path);Check-PreparedStart ($Path.StartsWith($InstallRoot+'\') -and [IO.File]::Exists($Path)) 'Private hold escaped fixture';return ,[IO.MemoryStream]::new()}
function Get-FileHash {
    param([Alias('Path')][string]$LiteralPath,[string]$Algorithm='SHA256')
    # Exercise real byte differences/held-file sharing without cmdlet module
    # autoload. The fixture admits only its own inert generated files/backups.
    $full=[IO.Path]::GetFullPath($LiteralPath)
    Check-PreparedStart ($Algorithm -ceq 'SHA256' -and $full.StartsWith($InstallRoot+'\',[StringComparison]::OrdinalIgnoreCase)) 'Hash escaped the synthetic incoming/installed/backup files'
    $stream=$null;$sha=$null
    try {
        $stream=[IO.FileStream]::new($full,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $sha=[Security.Cryptography.SHA256]::Create()
        return [pscustomobject]@{Hash=([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}
    }finally{if($sha){$sha.Dispose()};if($stream){$stream.Dispose()}}
}
function Write-DevourPreparedReceipt {param($Document) [IO.File]::WriteAllText($receipt,($Document|ConvertTo-Json -Depth 10 -Compress))}
function Stop-DevourServicesAndWait {param($Root) Check-PreparedStart ($Root -ceq $InstallRoot) 'Stop escaped fixture';$script:preparedReplacementOrder.Add('stop');if($script:service){$script:service.Status='Stopped';$script:service.StartType='Disabled'}}
function Wait-DevourPendingNativeCommands {
    # This fixture never starts a native process. Exercise the actual undo
    # admission call without loading the installed native process manager.
    Check-PreparedStart (-not(Get-Variable DevourNativeOperationPending -Scope Script -ValueOnly -ErrorAction SilentlyContinue)) 'Fixture unexpectedly acquired unfinished native work'
}
function Assert-DevourPrivilegedExecutable {param($Path,$ExpectedSha256) return ,[IO.MemoryStream]::new()}
function Invoke-OwnedWfpCleanup {param([switch]$LegacyNamespace,$PreparedExecutable,$ExpectedSha256)}
function Remove-DevourStoppedLegacyHelper {}
function Invoke-InstalledStandbyCleanup {param($Root)}
function Invoke-DevourRestoredBaselineMaintenance {
    Check-PreparedStart ([IO.File]::ReadAllText($protectionRecord) -ceq 'OLD opaque protection schema 2' -and [IO.File]::ReadAllText($protectionFloor) -ceq 'OLD opaque floor schema 2') 'Restored baseline normalization preceded old compatible protection pair'
}
function Invoke-DevourFailedInstallSafetyCleanup {param($Failure) $script:safetyCleanups++;Stop-DevourServicesAndWait -Root $InstallRoot;Invoke-OwnedWfpCleanup -LegacyNamespace;return [pscustomobject]@{Stopped=$true;Succeeded=$true}}
function Set-AgentServiceRecovery {param($Name)}
function Assert-DevourRestoredBaselineReady {param($PreviousServices);$Script:DevourBaselineRefusalReason='Synthetic Strict/unsafe baseline refused by fresh SYSTEM proof';return $script:baselineReady} # The actual typed proof parser is exercised by WindowsInstallerResilienceTests.
function Set-DevourOwnedServiceRegistration {param($AgentTarget);New-Service -Name $ServiceName -BinaryPathName $AgentTarget -DisplayName 'synthetic' -StartupType Disabled}
function Start-DevourServiceAndWait {param($Name);Start-Service -Name $Name -ErrorAction Stop}
function Get-DevourNamespacePlan {param($Root,$DataRoot,$ServiceImage,$IdentityPath);Check-PreparedStart ($Root -ceq $InstallRoot -and $ServiceImage -ceq ('"'+$agent+'"') -and -not$IdentityPath) 'SCM image restoration escaped the synthetic canonical baseline';return [pscustomobject]@{Root=$InstallRoot}}
function Invoke-DevourScCommand {
    param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments)
    Check-PreparedStart ($Arguments.Count -ge 2 -and $Arguments[1] -ceq $ServiceName) 'SCM operation escaped fixture service'
    if($Arguments[0] -ceq 'config'){
        Check-PreparedStart ($Arguments.Count -eq 6 -and $Arguments[2] -ceq 'binPath=' -and $Arguments[3] -ceq ('"'+$agent+'"') -and $Arguments[4] -ceq 'obj=' -and $Arguments[5] -ceq 'LocalSystem') 'SCM config changed image/account or argument shape'
        $script:LASTEXITCODE=0
    }else{Check-PreparedStart ($Arguments.Count -eq 2 -and $Arguments[0] -ceq 'delete') 'Unexpected native SCM operation';sc.exe $Arguments[0] $Arguments[1];$script:LASTEXITCODE=$global:LASTEXITCODE}
}
function Get-AgentDisabledNote {param($PreviousServices) return 'Synthetic previous baseline retained Disabled.'}
function Get-Service {param($Name,$ErrorAction) if($Name -ceq $AmneziaWireGuardReserveServiceName){return $null};Check-PreparedStart ($Name -ceq $ServiceName) 'SCM escaped fixture';return $script:service}
function Set-Service {param($Name,$StartupType,$ErrorAction) Check-PreparedStart ($Name -ceq $ServiceName) 'SCM escaped fixture';$script:service.StartType=$StartupType}
function New-Service {param($Name,$BinaryPathName,$DisplayName,$StartupType) Check-PreparedStart ($Name -ceq $ServiceName) 'SCM escaped fixture';$script:service=[pscustomobject]@{Status='Stopped';StartType=$StartupType}}
function sc.exe {param($Command,$Name) Check-PreparedStart ($Command -ceq 'delete' -and $Name -ceq $ServiceName) 'SCM delete escaped fixture';$script:service=$null;$global:LASTEXITCODE=0}
function Get-DevourServiceBootstrapReason {return 12}
function Start-Service {param($Name,$ErrorAction)
    Check-PreparedStart ($Name -ceq $ServiceName) 'SCM start escaped fixture'
    if([IO.File]::ReadAllText($agent) -ceq 'NEW synthetic agent; never executable'){throw [ComponentModel.Win32Exception]::new(1066)}
    if($script:failOldStart){throw [ComponentModel.Win32Exception]::new(1067)}
    Check-PreparedStart ([IO.File]::ReadAllText($protectionRecord) -ceq 'OLD opaque protection schema 2' -and [IO.File]::ReadAllText($protectionFloor) -ceq 'OLD opaque floor schema 2') 'Old agent restarted before its compatible protection pair was restored'
    $script:service.Status='Running'
}
function Publish-DevourPreparedTuple {param($Values,$Policy,$Agent,$Hash)
    $script:registry='new-private-tuple'
    [IO.File]::WriteAllText($protectionRecord,'NEW opaque protection schema 3 mode 4')
    [IO.File]::WriteAllText($protectionFloor,'NEW opaque floor schema 3')
    New-Service -Name $ServiceName -BinaryPathName $Agent -DisplayName 'synthetic' -StartupType Automatic
    Start-DevourPreparedAgent
}
try {
    foreach($baseline in @('Running','StoppedDisabled','StoppedAutomatic','Absent','RunningRestoreFails')){
        $script:preparedReplacementOrder.Clear()
        $script:DevourAttemptPrimary=$null;$script:DevourAttemptFailureDetails=$null;$script:DevourInstallFailureStep=''
        $script:LiveTransaction=$null;$script:registry='old-private-tuple'
        $script:failOldStart=$baseline -ceq 'RunningRestoreFails'
        $script:baselineReady=$baseline -cne 'StoppedDisabled';$script:safetyCleanups=0;$script:recoverDisabled=$false
        $script:service=if($baseline -ceq 'Absent'){$null}else{[pscustomobject]@{Status=$(if($baseline -cin @('Running','RunningRestoreFails')){'Running'}else{'Stopped'});StartType=$(if($baseline -ceq 'StoppedDisabled'){'Disabled'}else{'Automatic'})}}
        [IO.File]::WriteAllText($agent,'OLD synthetic agent; never executable')
        [IO.File]::WriteAllText($candidate,'NEW synthetic agent; never executable')
        if($baseline -ceq 'Absent'){[IO.File]::Delete($protectionRecord);[IO.File]::Delete($protectionFloor)}
        else{[IO.File]::WriteAllText($protectionRecord,'OLD opaque protection schema 2');[IO.File]::WriteAllText($protectionFloor,'OLD opaque floor schema 2')}
        $originalReceipt='{"magic":"RBPREP2","phase":"Prepared","retained":"original authenticated authority"}'
        [IO.File]::WriteAllText($receipt,$originalReceipt)
        $prepared=[pscustomobject]@{Document=[pscustomobject]@{phase='Prepared';bootstrap_reason=0;agent=$agent;source_agent=$candidate;agent_sha256=('a'*64);values=[pscustomobject]@{EnableOpenVpn=[pscustomobject]@{value=0}}};Values=@{};Policy=@{};CandidatePath=(Join-Path $InstallRoot 'readonly-candidate.json')}
        $failure=$null
        try {Complete-DevourPreparedRelocation $prepared}catch{$failure=$_}
        Check-PreparedStart ($null -ne $failure) ('Failed startup accepted: '+$baseline)
        if($baseline -ceq 'Absent'){
            Check-PreparedStart (-not $script:preparedReplacementOrder.Contains('capture')) 'Fresh prepared publication captured an absent agent'
        }else{
            Check-PreparedStart (@($script:preparedReplacementOrder|Where-Object {$_ -ceq 'capture'}).Count -eq 1 -and $script:preparedReplacementOrder.IndexOf('capture') -lt $script:preparedReplacementOrder.IndexOf('stop')) 'Prepared replacement stopped before its one incoming-side session capture'
        }
        $mapped=Get-DevourInstallFailure $failure
        # A safe prior Normal installation resumes its real original state.
        # An actual old start failure is Incomplete and remains fail-open.
        $expectedRollback=if($baseline -ceq 'RunningRestoreFails'){'Incomplete'}else{'Restored'}
        $primaryOrigin=Get-DevourPrimaryOrigin $failure
        Check-PreparedStart ($mapped.Code -ceq 'RB_AGENT_START_FAILED' -and $mapped.BootstrapReason -eq 0 -and $mapped.RollbackResult -ceq $expectedRollback) ('Lost primary or actual rollback: '+$baseline+'; actual='+($mapped|ConvertTo-Json -Compress)+'; primary='+$primaryOrigin.GetType().FullName+': '+$primaryOrigin.Message+'; details='+[string]$failure.Exception.Data['DevourFailureDetailsV1']+'; at='+$failure.ScriptStackTrace)
        Check-PreparedStart ((Get-DevourPrimaryOrigin $failure).Data['DevourObservedServiceBootstrapReason'] -eq 12) 'Lost separate observed native status'
        Check-PreparedStart ($script:DevourInstallFailureStep -ceq 'AgentStart') 'Stale receipt failure step'
        Check-PreparedStart ([IO.File]::ReadAllText($agent) -ceq 'OLD synthetic agent; never executable' -and $script:registry -ceq 'old-private-tuple') ('Private tuple not restored: '+$baseline)
        Check-PreparedStart ([IO.File]::ReadAllText($receipt) -ceq $originalReceipt) ('Prepared authority not retained byte-identically: '+$baseline)
        if($baseline -ceq 'Absent'){Check-PreparedStart (-not[IO.File]::Exists($protectionRecord) -and -not[IO.File]::Exists($protectionFloor)) 'Fresh prepared rollback retained new protection state/floor'}
        else{Check-PreparedStart ([IO.File]::ReadAllText($protectionRecord) -ceq 'OLD opaque protection schema 2' -and [IO.File]::ReadAllText($protectionFloor) -ceq 'OLD opaque floor schema 2') ('Prepared rollback retained incoming schema before baseline restart: '+$baseline)}
        Check-PreparedStart ([IO.File]::ReadAllText($deviceCredential) -ceq 'PENDING ENROLLMENT MUST SURVIVE') 'Prepared compensation modified enrollment'
        if($baseline -ceq 'Absent'){Check-PreparedStart ($null -eq $script:service) 'Created service survived failed install'}
        elseif($baseline -ceq 'Running'){Check-PreparedStart ($script:service.Status -ceq 'Running' -and $script:service.StartType -ceq 'Automatic') 'Safe previously working installation was not restored'}
        elseif($baseline -ceq 'StoppedAutomatic'){Check-PreparedStart ($script:service.Status -ceq 'Stopped' -and $script:service.StartType -ceq 'Automatic') 'Safe stopped baseline changed its original startup type'}
        else{Check-PreparedStart ($script:service.Status -ceq 'Stopped' -and $script:service.StartType -ceq 'Disabled') 'Failed/disabled baseline was re-armed'}
        Check-PreparedStart ($null -eq $script:LiveTransaction) 'Resume transaction leaked'
        Write-Output ('Prepared startup rollback PASS '+$baseline)
    }
    # Execute the ACTUAL coordinator catch branch with the transaction that
    # surrounds initial receipt publication. The appended hold really denies
    # delete/write sharing, so restoring bytes also proves correct release order.
    foreach($baseline in @('Running','StoppedAutomatic','Absent','NormalRunning','NormalStoppedAutomatic','NormalRunningRestoreFails','UnsafeRunning','RecoverDisabled')){
        $script:failOldStart=$baseline -ceq 'NormalRunningRestoreFails'
        $script:baselineReady=$baseline -cnotin @('UnsafeRunning','Absent');$script:safetyCleanups=0;$script:recoverDisabled=$baseline -ceq 'RecoverDisabled'
        $script:DevourAttemptPrimary=$null;$script:DevourAttemptFailureDetails=$null
        $script:LiveTransaction=$null;$script:registry='old-coordinator-tuple'
        $script:service=if($baseline -ceq 'Absent'){$null}else{[pscustomobject]@{Status=$(if($baseline -cin @('Running','NormalRunning','NormalRunningRestoreFails','UnsafeRunning')){'Running'}else{'Stopped'});StartType=$(if($baseline -ceq 'RecoverDisabled'){'Disabled'}else{'Automatic'})}}
        $previousServices=Get-DevourServiceState
        [IO.File]::WriteAllText($agent,'OLD synthetic agent; never executable')
        if($baseline -ceq 'Absent'){[IO.File]::Delete($protectionRecord);[IO.File]::Delete($protectionFloor)}
        else{[IO.File]::WriteAllText($protectionRecord,'OLD opaque protection schema 2');[IO.File]::WriteAllText($protectionFloor,'OLD opaque floor schema 2')}
        $originalReceipt='{"magic":"RBPREP2","phase":"Prepared","retained":"coordinator authority"}'
        [IO.File]::WriteAllText($receipt,$originalReceipt)
        $null=Start-LiveTransaction -Root $InstallRoot
        Backup-LiveFile -Path $agent;Backup-LiveFile -Path $receipt
        Stop-DevourServicesAndWait -Root $InstallRoot
        Backup-DevourProtectionSnapshot
        [IO.File]::WriteAllText($agent,'NEW synthetic agent; never executable')
        [IO.File]::WriteAllText($protectionRecord,'NEW opaque protection schema 3 mode 4');[IO.File]::WriteAllText($protectionFloor,'NEW opaque floor schema 3')
        [IO.File]::WriteAllText($receipt,'NEW synthetic prepared authority')
        $script:registry='new-coordinator-tuple'
        $script:service=[pscustomobject]@{Status='Stopped';StartType='Automatic'}
        $script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
        $earlierInputProof=[IO.MemoryStream]::new();$script:PrivilegedPathHandles.Add($earlierInputProof)
        $finalPublicationHoldStart=$script:PrivilegedPathHandles.Count
        $installedPublicationHold=[IO.FileStream]::new($agent,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $script:PrivilegedPathHandles.Add($installedPublicationHold)
        $failure=$null
        try {Start-DevourPreparedAgent}catch{$r11Caught66=$_}
        try {. $coordinatorStartupRollback}catch{$failure=$_}
        $mapped=Get-DevourInstallFailure $failure
        $expectedRollback=if($baseline -cin @('NormalRunningRestoreFails','UnsafeRunning')){'Incomplete'}else{'Restored'}
        Check-PreparedStart ($mapped.Code -ceq 'RB_AGENT_START_FAILED' -and $mapped.RollbackResult -ceq $expectedRollback) ('Coordinator startup bypassed actual undo: '+$baseline+'; '+($mapped|ConvertTo-Json -Compress))
        Check-PreparedStart ($script:PrivilegedPathHandles.Count -eq 1 -and $earlierInputProof.CanRead) 'Rollback released an earlier input proof'
        Check-PreparedStart (-not $installedPublicationHold.CanRead) 'Rollback retained its blocking installed-file hold'
        Check-PreparedStart ([IO.File]::ReadAllText($agent) -ceq 'OLD synthetic agent; never executable' -and [IO.File]::ReadAllText($receipt) -ceq $originalReceipt -and $script:registry -ceq 'old-coordinator-tuple') 'Coordinator rollback lost original tuple or authority'
        if($baseline -ceq 'Absent'){Check-PreparedStart (-not[IO.File]::Exists($protectionRecord) -and -not[IO.File]::Exists($protectionFloor)) 'Fresh coordinator rollback retained migrated protection pair'}
        else{Check-PreparedStart ([IO.File]::ReadAllText($protectionRecord) -ceq 'OLD opaque protection schema 2' -and [IO.File]::ReadAllText($protectionFloor) -ceq 'OLD opaque floor schema 2') 'Coordinator rollback did not restore compatible protection pair'}
        Check-PreparedStart ([IO.File]::ReadAllText($deviceCredential) -ceq 'PENDING ENROLLMENT MUST SURVIVE') 'Coordinator rollback modified pending enrollment'
        if($baseline -ceq 'Absent'){Check-PreparedStart ($null -eq $script:service) 'Coordinator retained its newly created service'}
        elseif($baseline -cin @('Running','NormalRunning','RecoverDisabled')){
            Check-PreparedStart ($script:service.Status -ceq 'Running' -and $script:service.StartType -ceq 'Automatic' -and $Script:DevourRestoredWorkingService) 'Verified prior Normal service was not restored'
            Check-PreparedStart ($failure.Exception.Message.Contains('working service restored')) 'Rollback context concealed verified working recovery'
        }elseif($baseline -cin @('StoppedAutomatic','NormalStoppedAutomatic')){
            Check-PreparedStart ($script:service.Status -ceq 'Stopped' -and $script:service.StartType -ceq 'Automatic' -and -not$Script:DevourRestoredWorkingService) 'Verified stopped baseline was started or its prior startup type lost'
        }else{
            Check-PreparedStart ($script:service.Status -ceq 'Stopped' -and $script:service.StartType -ceq 'Disabled') 'Coordinator re-armed unproved old automatic service'
            if($baseline -ceq 'NormalRunningRestoreFails'){Check-PreparedStart ($script:safetyCleanups -ge 2 -and -not$Script:DevourRestoredWorkingService) 'Failed baseline restart skipped independent guard cleanup'}
            else{Check-PreparedStart ($mapped.RollbackResult -ceq 'Incomplete' -and -not$Script:DevourRestoredWorkingService -and $failure.Exception.Message.Contains('Synthetic Strict/unsafe baseline')) 'Unsafe baseline lost its precise refusal or was falsely reported restored'}
        }
        $earlierInputProof.Dispose()
        Write-Output ('Coordinator startup rollback PASS '+$baseline)
    }
}finally{
    # This generated absolute fixture root is the only deletion target.
    $resolvedFixture=[IO.Path]::GetFullPath($InstallRoot)
    Check-PreparedStart ($resolvedFixture.StartsWith([IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')+'\') -and [IO.Path]::GetFileName($resolvedFixture).StartsWith('prepared-start-rollback-')) 'Fixture cleanup escaped TEMP'
    [IO.Directory]::Delete($resolvedFixture,$true)
}
