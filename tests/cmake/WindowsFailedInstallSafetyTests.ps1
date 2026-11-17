# Real failure cleanup/undo functions; all SCM/WFP boundaries are synthetic.
param([Parameter(Mandatory)][string]$SourceDirectory)
# No native processes are launched by this inert fixture; there is no retained
# native owner to drain at the production coordinator/rollback barrier.
function Wait-DevourPendingNativeCommands {}
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check-Safety([bool]$Ok,[string]$Why){if(-not $Ok){throw $Why}}
$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$parseErrors)
Check-Safety ($parseErrors.Count -eq 0) 'Provisioner parse failed'
foreach($name in @('Set-DevourFailureCleanupCandidate','Invoke-DevourFailedInstallSafetyCleanup','Invoke-OwnedWfpCleanup','Assert-DevourPrivilegedExecutable','Undo-LiveTransaction','Restore-AgentServices','Restore-DevourProtectionSnapshot','Test-DevourInstallNeedsSafetyCleanup')){
    $definition=$ast.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$false)
    Check-Safety ($null -ne $definition) ('Missing actual production function '+$name)
    . ([scriptblock]::Create($definition.Extent.Text))
}
$fixture=[IO.Path]::GetFullPath((Join-Path $env:TEMP ('failed-install-safety-'+[Guid]::NewGuid().ToString('N'))))
$InstallRoot=Join-Path $fixture 'private';$packageRoot=Join-Path $fixture 'package'
[void][IO.Directory]::CreateDirectory($InstallRoot);[void][IO.Directory]::CreateDirectory($packageRoot)
$source=Join-Path $packageRoot 'devour-vpn-agent.exe';$installed=Join-Path $InstallRoot 'DevourVpnAgent.exe'
$ServiceName='TEST-ONLY-DEVOUR-SAFETY';$AmneziaWireGuardReserveServiceName='TEST-ONLY-DEVOUR-RESERVE'
$script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
$script:trace=[Collections.Generic.List[string]]::new();$script:ownedBlock=$true
$script:foreignBlock=$true;$script:work='unchanged';$script:cleanupRefusal=$false
$script:fullRecoveryRefusal=$false;$script:registry='current';$script:reservePresent=$false
function Hold-DevourPrivilegedFile {param($Path) Check-Safety ($Path.StartsWith($packageRoot+'\')) 'Privilege escaped synthetic package';return ,[IO.MemoryStream]::new()}
function Retain-DevourPrivilegedInput {param($Path) $script:PrivilegedPathHandles.Add((Hold-DevourPrivilegedFile $Path))}
function Stop-DevourServicesAndWait {param($Root)
    Check-Safety ($Root -ceq $InstallRoot) 'Stop escaped synthetic private root'
    [void]$script:trace.Add('stop-disabled')
    if($script:service){$script:service.Status='Stopped';$script:service.StartType='Disabled'}
}
function Get-Service {param($Name,$ErrorAction)
    if($Name -ceq $AmneziaWireGuardReserveServiceName){if($script:reservePresent){return [pscustomobject]@{Status='Stopped'}};return $null}
    Check-Safety ($Name -ceq $ServiceName) 'SCM escaped fixed synthetic services';return $script:service
}
function New-Service {param($Name,$BinaryPathName,$DisplayName,$StartupType)
    Check-Safety ($Name -ceq $ServiceName) 'Service creation escaped fixture'
    $script:service=[pscustomobject]@{Status='Stopped';StartType=$StartupType}
}
function Set-Service {param($Name,$StartupType,$ErrorAction)
    Check-Safety ($Name -ceq $ServiceName) 'SCM escaped fixture'
    $script:service.StartType=$StartupType
}
function Start-Service {param($Name,$ErrorAction) throw 'A failed install tried to restart the old agent and could re-arm its guard'}
function Set-AgentServiceRecovery {param($Name) Check-Safety ($Name -ceq $ServiceName) 'Recovery escaped fixture'}
function Assert-DevourRestoredBaselineReady {
    param($PreviousServices)
    Check-Safety ($PreviousServices -eq $script:previous) 'Baseline proof escaped the synthetic previous installation'
    $script:DevourBaselineRefusalReason='Synthetic previous runtime has no fresh native safety proof'
    return $false
}
function Invoke-DevourScCommand {param($Command,$Name);sc.exe $Command $Name}
function sc.exe {param($Command,$Name)
    Check-Safety ($Command -ceq 'delete' -and $Name -ceq $ServiceName) 'SCM delete escaped fixture'
    $script:service=$null;$global:LASTEXITCODE=0
}
function Invoke-WfpCleanupAgentCommand {param($Executable,[switch]$LegacyNamespace)
    Check-Safety ($LegacyNamespace -and $Executable -ceq $source) 'Cleanup used an old/foreign executable or broad command'
    Check-Safety ($null -eq $script:service -or ($script:service.Status -ceq 'Stopped' -and $script:service.StartType -ceq 'Disabled')) 'Cleanup ran without stopped/Disabled barrier'
    [void]$script:trace.Add('narrow-current-package')
    if($script:cleanupRefusal){
        $error=[IO.IOException]::new('Owned WFP removal refused; token=synthetic-sensitive-value',[ComponentModel.Win32Exception]::new(5))
        $error.Data['DevourNativeIoPath']=$source;$error.Data['DevourNativeIoOperation']='WfpOwnedDelete'
        throw $error
    }
    $script:ownedBlock=$false
}
function Invoke-InstalledStandbyCleanup {param($Root)
    Check-Safety ($Root -ceq $InstallRoot) 'Maintenance escaped fixture'
    [void]$script:trace.Add('full-maintenance')
    # Reproduce the real failure: maintenance creates a guard, then refuses
    # its recovery. Independent narrow cleanup MUST still follow this throw.
    $script:ownedBlock=$true
    if($script:fullRecoveryRefusal){throw 'Full owned recovery refused (exit 24)'}
}
function Copy-DevourProtectedFile {param($Source,$Destination)
    Check-Safety ($Source.StartsWith($InstallRoot+'\') -and $Destination -ceq $installed) 'Restore escaped fixture'
    Check-Safety (-not $script:ownedBlock) 'Old bytes restored before independent owned-guard cleanup'
    [void]$script:trace.Add('restore-old-bytes')
    [IO.File]::WriteAllBytes($Destination,[IO.File]::ReadAllBytes($Source))
}
function Get-Acl {param([Alias('Path')]$LiteralPath) return [pscustomobject]@{Sddl='synthetic-identical-acl'}}
function Restore-RegistrySnapshot {param($Snapshot) $script:registry=$Snapshot.Values.tuple;[void]$script:trace.Add('restore-old-registry')}
function Get-AgentDisabledNote {param($PreviousServices) return ' Synthetic registration retained Disabled.'}
function Reset-Safety([bool]$PriorExisted=$true,[bool]$FullRefusal=$false){
    $script:DevourAttemptPrimary=$null;$script:DevourAttemptFailureDetails=$null
    $script:DevourInstallFailureStep='AgentStart';$script:trace.Clear()
    $script:service=[pscustomobject]@{Status='Stopped';StartType='Automatic'}
    $script:ownedBlock=$true;$script:foreignBlock=$true;$script:work='unchanged'
    $script:fullRecoveryRefusal=$FullRefusal;$script:reservePresent=$FullRefusal
    $script:cleanupRefusal=$false;$script:registry='current';$script:LiveTransaction=$null
    [IO.File]::WriteAllText($source,'NEW synthetic package executable; never run')
    [IO.File]::WriteAllText($installed,'NEW synthetic private executable; never run')
    Set-DevourFailureCleanupCandidate -Executable $source
    $script:previous=[pscustomobject]@{AgentExisted=$PriorExisted;AgentWasRunning=$PriorExisted;AgentStartType='Automatic'}
    $script:primary=Initialize-DevourPrimaryFailure -Failure ([ComponentModel.Win32Exception]::new(1066)) -DefaultCode 'RB_AGENT_START_FAILED' -Primary
}
function New-SafetyTransaction {
    $backup=Join-Path $InstallRoot ('.backup-'+[Guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($backup)
    $old=Join-Path $backup 'old-agent.bin';[IO.File]::WriteAllText($old,'OLD synthetic private executable; never run')
    $script:LiveTransaction=[pscustomobject]@{BackupDirectory=$backup;Files=@([pscustomobject]@{Path=$installed;Existed=$true;Backup=$old;Sddl='synthetic-identical-acl'});Registry=[pscustomobject]@{Values=@{tuple='previous'}}}
}
try {
    Reset-Safety
    $result=Invoke-DevourFailedInstallSafetyCleanup -Failure $script:primary
    Check-Safety ($result.Succeeded -and $result.Stopped -and -not $script:ownedBlock) 'Owned block survived failed-install cleanup'
    Check-Safety ($script:foreignBlock -and $script:work -ceq 'unchanged') 'Foreign WFP or Work state was changed'
    Check-Safety (($script:trace -join ',') -ceq 'stop-disabled,narrow-current-package') 'Cleanup did not use minimal stopped/current-package sequence'

    foreach($priorExisted in @($true,$false)){
        Reset-Safety -PriorExisted $priorExisted
        New-SafetyTransaction
        $failure=$null;try {Undo-LiveTransaction -PreviousServices $script:previous -Failure $script:primary}catch{$failure=$_}
        $mapped=Get-DevourInstallFailure $failure
        $expectedResult=if($priorExisted){'Incomplete'}else{'Restored'}
        Check-Safety ($mapped.Code -ceq 'RB_AGENT_START_FAILED' -and $mapped.BootstrapReason -eq 0 -and $mapped.RollbackResult -ceq $expectedResult) ('Rollback lost original failure/result: '+($mapped|ConvertTo-Json -Compress)+'; '+$failure.Exception.Message)
        if($priorExisted){Check-Safety ($mapped.SecondaryResults -ccontains 'RollbackFailed' -and $failure.Exception.Message.Contains('Synthetic previous runtime has no fresh native safety proof')) 'Unproved old runtime was treated as a complete working rollback'}
        Check-Safety (-not $script:ownedBlock -and $script:foreignBlock -and $script:work -ceq 'unchanged') 'Rollback violated network ownership invariant'
        Check-Safety ([IO.File]::ReadAllText($installed).StartsWith('OLD ') -and $script:registry -ceq 'previous') 'Rollback did not restore private bytes/registry'
        if($priorExisted){Check-Safety ($script:service.Status -ceq 'Stopped' -and $script:service.StartType -ceq 'Disabled') 'Rollback re-armed old service'}else{Check-Safety ($null -eq $script:service) 'New service survived failed first install'}
        Check-Safety ($script:trace.IndexOf('narrow-current-package') -lt $script:trace.IndexOf('restore-old-bytes')) 'Guard cleanup happened after old bytes were restored'
    }

    Reset-Safety -FullRefusal $true
    New-SafetyTransaction
    $failure=$null;try {Undo-LiveTransaction -PreviousServices $script:previous -Failure $script:primary}catch{$failure=$_}
    $mapped=Get-DevourInstallFailure $failure
    Check-Safety ($mapped.Code -ceq 'RB_AGENT_START_FAILED' -and $mapped.RollbackResult -ceq 'Incomplete') 'Maintenance refusal lost separate rollback incompleteness'
    Check-Safety (-not $script:ownedBlock -and $script:trace.IndexOf('full-maintenance') -lt $script:trace.IndexOf('narrow-current-package')) 'Exit-24 maintenance skipped independent owned-guard cleanup'
    Check-Safety ($script:service.StartType -ceq 'Disabled' -and $script:foreignBlock) 'Maintenance failure re-armed agent or touched foreign filters'

    Reset-Safety
    [IO.File]::WriteAllText($source,'TAMPERED synthetic candidate')
    $result=Invoke-DevourFailedInstallSafetyCleanup -Failure $script:primary
    Check-Safety (-not $result.Succeeded -and $result.Stopped -and -not $script:trace.Contains('narrow-current-package')) 'Tampered candidate executed a privileged cleanup command'
    Check-Safety ($script:service.StartType -ceq 'Disabled') 'Pin refusal left automatic recovery armed'

    Reset-Safety
    $script:cleanupRefusal=$true
    $result=Invoke-DevourFailedInstallSafetyCleanup -Failure $script:primary
    $details=(Get-DevourPrimaryOrigin $script:primary).Data['DevourFailureCleanupDetailsV1']|ConvertFrom-Json
    Check-Safety (-not $result.Succeeded -and $details.win32_error -eq 5 -and $details.native_error -eq 5 -and $details.native_path -ceq $source) 'Native cleanup refusal lost exact Win32/path diagnostic'
    Check-Safety ($details.message -notmatch 'synthetic-sensitive-value' -and $details.message.Contains('[redacted]')) 'Cleanup diagnostic did not redact token text'
    Check-Safety ((Get-DevourInstallFailure $script:primary).Code -ceq 'RB_AGENT_START_FAILED') 'Secondary cleanup refusal replaced primary'

    Reset-Safety
    $refused=$false;try {Set-DevourFailureCleanupCandidate -Executable $installed}catch{$refused=$true}
    Check-Safety $refused 'Old private executable was admitted as incoming failure cleanup authority'

    # Execute the actual final coordinator safety branch; no coordinator or
    # real SCM entry is invoked. This covers forward-retain/no-undo catches.
    Reset-Safety
    $coordinator=$ast.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Invoke-DevourProvisioningCoordinator'},$false)
    $lastSafety=$coordinator.Find({param($node)$node -is [Management.Automation.Language.IfStatementAst] -and $node.Extent.Text.Contains("`$Operation -eq 'Install' -and (Test-DevourInstallNeedsSafetyCleanup)") -and $node.Extent.Text.Contains('Get-Variable FailureCleanupCandidate')},$true)
    Check-Safety ($null -ne $lastSafety) 'Missing final independent cleanup before input-hold disposal'
    $Operation='Install';$r11Final63=$script:primary
    $Script:MsiTransaction=$null;$Script:MsiBaselinePublished=$false;$Script:LiveRuntimeMutationEntered=$true;$Script:DevourRestoredWorkingService=$false
    . ([scriptblock]::Create($lastSafety.Extent.Text))
    Check-Safety (-not $script:ownedBlock -and $script:service.StartType -ceq 'Disabled') 'Final coordinator failure boundary retained an owned block'
    Write-Output 'Failed install safety PASS: only current-package owned cleanup, maintenance-24 finally, no old restart, first-install removal, pin refusal, native diagnostic, final catch'
}finally{
    foreach($held in $script:PrivilegedPathHandles){$held.Dispose()}
    $resolved=[IO.Path]::GetFullPath($fixture)
    Check-Safety ($resolved.StartsWith([IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')+'\') -and [IO.Path]::GetFileName($resolved).StartsWith('failed-install-safety-')) 'Fixture cleanup escaped TEMP'
    [IO.Directory]::Delete($resolved,$true)
}
