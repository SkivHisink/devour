# Production installer decisions, with the real TrialStation diagnostic shape.
# All OS/process/SCM/file/native boundaries below are inert and fail on an
# unexpected target. No executable, installed data, WFP, adapter or network is used.
param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check([bool]$Value,[string]$Message){if(-not$Value){throw $Message}}
function Refuses([scriptblock]$Action,[string]$Message){$caught=$false;try{&$Action}catch{$caught=$true};Check $caught $Message}
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Provisioner parse refused'
foreach($name in @('Get-DevourIoWin32','Get-DevourBaselineInspectionContext','Get-DevourOwnedAdapterRetirementProof','Invoke-DevourBaselineInspection','Write-DevourOwnedAdapterRetirementDebt','Invoke-DevourRestoredBaselineMaintenance','Assert-DevourRestoredBaselineReady','Restore-AgentServices','Invoke-InstalledStandbyCleanup')){
    $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Check ($null -ne $node) ('Missing production function '+$name)
    . ([scriptblock]::Create($node.Extent.Text))
}
$Script:DevourAttemptId='';$Script:DevourBaselineRefusalReason=''
$InstallRoot='C:\inert-Devour104';$RegistryPath='HKLM:\INERT-Devour104';$ServiceName='INERT-Devour104'
$Script:FailureCleanupCandidate=[pscustomobject]@{Executable='C:\inert-package104\devour-vpn-agent.exe';Sha256=('a'*64)}
$script:observations=[Collections.Generic.List[object]]::new()
function Observation([string]$Object,[string]$Operation){return [pscustomobject]@{object=$Object;operation=$Operation;state=0;store_error=0;stage=0;win32_error=0;would_initialize=$false}}
foreach($object in @('network-primary','network-awg-reserve','network-hysteria','network-hysteria-reserve','network-xray','network-xray-reserve','network-openvpn','network-openvpn-lan')){$script:observations.Add((Observation $object 'journal-snapshot'))}
foreach($object in @('awg-primary','awg-reserve')){foreach($operation in @('private-root-initialization','phase-lock-read','phase-record-read','phase-floor-read','phase-decode')){$script:observations.Add((Observation $object $operation))}}
foreach($object in @('hysteria-primary-adapter','hysteria-reserve-adapter','xray-primary-adapter','xray-reserve-adapter','awg-primary-adapter','awg-reserve-adapter')){$script:observations.Add((Observation $object 'adapter-absence'))}
$script:observations.Add((Observation 'bootstrap-protection-release' 'bootstrap-release-admission'))
$script:xray=$script:observations[20]
Check ($script:xray.object -ceq 'xray-primary-adapter') 'Sanitized real object index changed'
$script:xray.state=1;$script:xray.store_error=4;$script:xray.stage=27;$script:xray.win32_error=170
$script:proof=[ordered]@{read_only=$true;system=$true;predicted_success=$false;namespace_valid=$true;scope_receipts_valid=$true;
    safe_baseline_restart=$false;owned_adapter_retirement_debt=$true;owned_adapter_retirement_restart_safe=$true;
    network_mutations=0;service_starts=0;protection_reason=0;protection_mode=4;protection_phase=1;observations=$script:observations}
function NativeResult([int]$Exit=0){
    $detail=if($script:xray.state -eq 0){'{"object":"complete","operation":"complete","store_error":0,"stage":0,"win32_error":0}'}else{'{"object":"xray-primary-adapter","operation":"adapter-absence","store_error":4,"stage":27,"win32_error":170}'}
    return [pscustomobject]@{ExitCode=$Exit;Output=('RB_BOOT_DETAIL1 '+$detail+"`n"+'RB_RUNTIME_INSPECTION1 '+($script:proof|ConvertTo-Json -Compress -Depth 6))}
}

# Old .103 prints Refused, does not certify inert fixed-slot ownership, and
# must never become authority merely because Win32 is ERROR_BUSY (170).
$script:xray.state=2;$script:proof.owned_adapter_retirement_debt=$false
Check ($null -eq (Get-DevourOwnedAdapterRetirementProof (NativeResult 12))) 'Raw .103 ERROR_BUSY was trusted without a native own-debt certificate'
$script:xray.state=1;$script:proof.owned_adapter_retirement_debt=$true
$admitted=Get-DevourOwnedAdapterRetirementProof (NativeResult 0)
Check ($admitted -and $admitted.HasOwnedDebt -and $admitted.Objects.Count -eq 1 -and $admitted.Objects[0] -ceq 'xray-primary-adapter') 'Certified actual stage27/170 own retirement debt refused'
Check ($null -ne (Get-DevourOwnedAdapterRetirementProof (NativeResult 12))) 'Owned-debt proof was inferred from process exit rather than complete native evidence'
foreach($change in @(@('system',$false),@('namespace_valid',$false),@('scope_receipts_valid',$false),@('owned_adapter_retirement_restart_safe',$false),@('protection_reason',9),@('protection_mode',3),@('protection_phase',3),@('network_mutations',1),@('service_starts',1))){
    $old=$script:proof[$change[0]];$script:proof[$change[0]]=$change[1]
    Check ($null -eq (Get-DevourOwnedAdapterRetirementProof (NativeResult 12))) ('Unsafe native field admitted: '+$change[0])
    $script:proof[$change[0]]=$old
}
foreach($change in @(@('object','foreign-adapter'),@('object','awg-primary-adapter'),@('operation','phase-lock-read'),@('state',2),@('store_error',2),@('stage',20),@('win32_error',5))){
    $old=$script:xray.($change[0]);$script:xray.($change[0])=$change[1]
    Check ($null -eq (Get-DevourOwnedAdapterRetirementProof (NativeResult 12))) ('Foreign/unsafe observation admitted: '+$change[0])
    $script:xray.($change[0])=$old
}
$script:observations[0].state=1
Check ($null -eq (Get-DevourOwnedAdapterRetirementProof (NativeResult 12))) 'Nonempty network journal bypassed recovery'
$script:observations[0].state=0
$oldObservations=$script:proof.observations;$script:proof.observations=@($script:xray)
Check ($null -eq (Get-DevourOwnedAdapterRetirementProof (NativeResult 12))) 'Partial native inspection granted authority'
$script:proof.observations=$oldObservations
$duplicate=NativeResult 0;$duplicate.Output=$duplicate.Output.Replace('"system":true','"system":true,"system":true')
Check ($null -eq (Get-DevourOwnedAdapterRetirementProof $duplicate)) 'Duplicate authority field admitted'

$script:inspectCalls=0;$script:delays=[Collections.Generic.List[int]]::new();$script:events=[Collections.Generic.List[string]]::new()
$script:restoredVersion=[version]'0.3.104';$script:oldImageHold=$null;$script:startCalls=0
$script:maintenanceExit=24;$script:cleanupFails=$false;$script:unsafe=$false;$script:maintenanceNormalizes=$false
function Start-Sleep {param($Milliseconds) Check ($Milliseconds -in @(250,500)) 'Inspection retry exceeded its bound';$script:delays.Add($Milliseconds)}
function Invoke-DevourBoundedCommand {param($Executable,$Arguments,$TimeoutSeconds)
    Check ($Executable -ceq $Script:FailureCleanupCandidate.Executable) 'Native command escaped incoming pin'
    if($Arguments.Count -eq 1 -and $Arguments[0] -ceq '--inspect-runtime-recovery-readonly'){
        Check ($TimeoutSeconds -eq 30) 'Read-only inspect deadline changed';$script:inspectCalls++;$script:events.Add('inspect')
        return NativeResult $(if($script:unsafe){12}else{0})
    }
    Check ($TimeoutSeconds -eq 60 -and $Arguments.Count -eq 1 -and $Arguments[0] -cin @('--prepare-internal-replacement-state','--prepare-protection-uninstall')) 'Unexpected maintenance target'
    if($script:maintenanceNormalizes){Check ($script:proof.protection_phase -eq 10) 'Authenticated maintenance did not receive the restored interrupted intent';$script:proof.protection_phase=1}
    $script:events.Add('maintenance');return [pscustomobject]@{ExitCode=$script:maintenanceExit;Output=''}
}
function Assert-DevourPrivilegedExecutable {param($Path,$ExpectedSha256)
    Check (($Path -ceq $Script:FailureCleanupCandidate.Executable -and $ExpectedSha256 -ceq ('a'*64)) -or ($Path -ceq (Join-Path $InstallRoot 'DevourVpnAgent.exe') -and $ExpectedSha256 -ceq ('b'*64))) 'Agent pin/owned fixed path bypassed'
    $held=[IO.MemoryStream]::new()
    if($Path -ceq (Join-Path $InstallRoot 'DevourVpnAgent.exe')){$script:oldImageHold=$held}
    return ,$held
}
function Get-InstalledAgentVersion {param($Executable)
    Check ($Executable -ceq (Join-Path $InstallRoot 'DevourVpnAgent.exe') -and $script:oldImageHold -and $script:oldImageHold.CanRead) 'Version was not read while the previous-image hash admission lease remained held'
    return $script:restoredVersion
}
function Assert-DevourPartialRegistryAcl {param($Security) Check ($Security -ceq 'inert-owned-registry-acl') 'Registry ACL escaped fixture'}
function Get-DevourPartialRegistryAcl {return 'inert-owned-registry-acl'}
function Get-ItemProperty {param($LiteralPath,$ErrorAction) Check ($LiteralPath -ceq $RegistryPath) 'Registry read escaped fixture';return [pscustomobject]@{AllowedClientSha256=('c'*64)}}
function Get-FileHash {param($LiteralPath) Check ($LiteralPath -ceq (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Devour\bin\Devour.exe')) 'Hash read escaped inert client';return [pscustomobject]@{Hash=('C'*64)}}
function Invoke-PreferredInstalledStandbyCleanup {param($Root,[switch]$ForUninstall) Check ($Root -ceq $InstallRoot) 'Old maintenance escaped fixture';throw 'Previous .89 maintenance retained its own adapter debt'}
function Invoke-OwnedWfpCleanup {param([switch]$LegacyNamespace,$PreparedExecutable,$ExpectedSha256,[switch]$RecoverableProbe)
    Check ($LegacyNamespace -and $RecoverableProbe -and $PreparedExecutable -ceq $Script:FailureCleanupCandidate.Executable -and $ExpectedSha256 -ceq ('a'*64)) 'WFP cleanup ownership widened'
    $script:events.Add('owned-wfp-removed');if($script:cleanupFails){throw 'Unproved owned WFP removal'}
}
$previous=[pscustomobject]@{AgentExisted=$true;AgentWasRunning=$true;AgentStartType='Automatic';AgentSha256=('b'*64);RecoverDisabledBaseline=$false}
$script:service=[pscustomobject]@{Status='Stopped';StartType='Disabled'}
function Get-Service {param($Name,$ErrorAction) Check ($Name -ceq $ServiceName) 'Service read escaped fixture';return $script:service}
function Set-Service {param($Name,$StartupType,$ErrorAction) Check ($Name -ceq $ServiceName) 'Service write escaped fixture';$script:service.StartType=$StartupType}
function Set-AgentServiceRecovery {param($Name) Check ($Name -ceq $ServiceName) 'Service recovery escaped fixture'}
function Start-DevourServiceAndWait {param($Name)
    Check ($Name -ceq $ServiceName -and $script:service.StartType -ceq 'Automatic') 'Previous service started before its Automatic type restored'
    # Model the old .89 runtime honestly: it rejects the real leftover shape,
    # even if a newer inspector proves it inert. Never assume Start succeeds.
    $script:startCalls++
    if($script:restoredVersion -lt [version]'0.3.104' -and $script:xray.state -ne 0){throw 'Old .89 bootstrap refuses retained xray adapter-absence debt'}
    $script:service.Status='Running'
}

# The real rollback service path retains tuple/pin/ACL proof, waits bounded,
# and no longer leaves a previously working service Disabled for inert debt.
Restore-AgentServices $previous
Check ($script:service.Status -ceq 'Running' -and $script:service.StartType -ceq 'Automatic' -and $Script:DevourRestoredWorkingService) 'Actual rollback service path stranded the previous working service'
Check ($script:inspectCalls -eq 3 -and ($script:delays -join ',') -ceq '250,500') 'Owned PnP completion was not sampled with the exact bounded retry'
$script:restoredVersion=[version]'0.3.89';$script:service.Status='Stopped';$script:service.StartType='Disabled'
$beforeOldStart=$script:startCalls
Refuses {Restore-AgentServices $previous} 'Old .89 was falsely reported restored with still-retained owned adapter debt'
Check ($script:startCalls -eq $beforeOldStart -and $script:service.Status -ceq 'Stopped' -and $script:service.StartType -ceq 'Disabled' -and
       $Script:DevourBaselineRefusalReason.Contains('0.3.89') -and $Script:DevourBaselineRefusalReason.Contains('xray-primary-adapter') -and $Script:DevourBaselineRefusalReason.Contains('Win32=170')) 'Old-version incompatibility was hidden or an unstartable agent was re-armed'
$script:xray.state=0;$script:xray.store_error=0;$script:xray.stage=0;$script:xray.win32_error=0
$script:proof.predicted_success=$true;$script:proof.safe_baseline_restart=$true;$script:proof.owned_adapter_retirement_debt=$false;$script:proof.owned_adapter_retirement_restart_safe=$false
Restore-AgentServices $previous
Check ($script:startCalls -eq ($beforeOldStart+1) -and $script:service.Status -ceq 'Running' -and $script:service.StartType -ceq 'Automatic') 'Old .89 did not resume after supported physical retirement yielded ordinary clean proof'
$script:xray.state=1;$script:xray.store_error=4;$script:xray.stage=27;$script:xray.win32_error=170
$script:proof.predicted_success=$false;$script:proof.safe_baseline_restart=$false;$script:proof.owned_adapter_retirement_debt=$true;$script:proof.owned_adapter_retirement_restart_safe=$true
$script:restoredVersion=[version]'0.3.104'
$previous.AgentWasRunning=$false;$previous.AgentStartType='Disabled';$previous.RecoverDisabledBaseline=$true
$script:service.Status='Stopped';$script:service.StartType='Disabled'
Restore-AgentServices $previous
Check ($script:service.Status -ceq 'Running' -and $script:service.StartType -ceq 'Automatic') 'Authenticated previous failed-attempt Disabled baseline was not repaired'
$previous.AgentWasRunning=$true;$previous.AgentStartType='Automatic';$previous.RecoverDisabledBaseline=$false
$script:maintenanceExit=0;$script:maintenanceNormalizes=$true;$script:proof.protection_phase=10;$script:events.Clear()
Check ($null -eq (Get-DevourOwnedAdapterRetirementProof (NativeResult 12))) 'ReleasePreparing phase10 was admitted as restartable'
Invoke-DevourRestoredBaselineMaintenance
Check ($script:proof.protection_phase -eq 1 -and $script:events.IndexOf('maintenance') -lt $script:events.IndexOf('owned-wfp-removed') -and (Assert-DevourRestoredBaselineReady $previous)) 'Product maintenance failed to finish the restored intent before own guard verification/restart proof'
$script:maintenanceExit=24;$script:maintenanceNormalizes=$false
$script:inspectCalls=0;$script:delays.Clear();$script:events.Clear()
Invoke-InstalledStandbyCleanup -Root $InstallRoot
Check ($script:inspectCalls -eq 3 -and $script:events.IndexOf('owned-wfp-removed') -lt $script:events.IndexOf('inspect')) 'Incoming exit24 continued before independently removing guards and proving retained owned debt'
$script:proof.owned_adapter_retirement_restart_safe=$false;$script:unsafe=$true
Refuses {Invoke-InstalledStandbyCleanup -Root $InstallRoot} 'Incoming exit24 swallowed unsafe/foreign state'
$script:service.Status='Stopped';$script:service.StartType='Automatic'
Refuses {Restore-AgentServices $previous} 'Rollback restarted the old agent without native safety authority'
Check ($script:service.Status -ceq 'Stopped' -and $script:service.StartType -ceq 'Disabled' -and $Script:DevourBaselineRefusalReason.Contains('stage=27') -and $Script:DevourBaselineRefusalReason.Contains('win32=170')) 'Genuine unsafe restoration lost its precise refusal'
$script:proof.owned_adapter_retirement_restart_safe=$true;$script:unsafe=$false
$script:cleanupFails=$true
Refuses {Invoke-InstalledStandbyCleanup -Root $InstallRoot} 'Incoming exit24 continued with unproved guard removal'
$script:cleanupFails=$false;$script:maintenanceExit=19
Refuses {Invoke-InstalledStandbyCleanup -Root $InstallRoot} 'Unrelated incoming recovery error was treated as own adapter debt'
$script:maintenanceExit=24
Refuses {Invoke-InstalledStandbyCleanup -Root $InstallRoot -ForUninstall} 'Uninstall abandoned its retained debt recovery executable'
Write-Output 'PASS .104 actual own xray stage27 ERROR_BUSY170: bounded retry, pinned SYSTEM proof, nonfatal incoming24, rollback Running/Automatic; foreign/unsafe/partial/raw-busy state refused; no live operations'
