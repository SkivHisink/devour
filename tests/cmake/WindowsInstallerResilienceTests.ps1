# Execute production boundaries against synthetic files/state only; no services,
# adapters, registry, native helpers or network operations are invoked.
param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$Script:DevourAttemptId=''
function Check([bool]$Ok,[string]$Why){if(-not$Ok){throw $Why}}
function Refuses([scriptblock]$Action,[string]$Why){$failed=$false;try{&$Action}catch{$failed=$true};Check $failed $Why}
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Provisioner parse error'
foreach($name in @('Get-DevourIoWin32','Invoke-DevourTransientIoRetry','Wait-InstallRootProcessesExit','Invoke-DevourFailedInstallSafetyCleanup','Invoke-DevourOptionalEngineAction','Get-DevourOptionalEnginePinComponent','Get-DevourOptionalEngineUnavailableReason','Get-DevourWithoutOptionalEngineValues','ConvertTo-DevourWithoutOptionalEnginePrepared','Get-DevourBaselineInspectionContext','Get-DevourOwnedAdapterRetirementProof','Invoke-DevourBaselineInspection','Write-DevourOwnedAdapterRetirementDebt','Assert-DevourRestoredBaselineReady','Get-DevourPartialRegistryAcl','Assert-DevourPartialRegistryAcl','Test-DevourInstallNeedsSafetyCleanup')){
    $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Check ($null -ne $node) ('Missing '+$name);. ([scriptblock]::Create($node.Extent.Text))
}

# Real PS5.1 Get-Acl -LiteralPath fails for an existing HKLM key. Exercise the
# product call boundary without registry access, and the actual ACL predicate
# with the ReadKey/Notify grants emitted by our installer itself.
$RegistryPath='HKLM:\SYNTHETIC-NEVER-OPENED'
function Get-Acl {param($Path,$LiteralPath,$ErrorAction)
    Check (-not$LiteralPath -and $Path -ceq $RegistryPath) 'Registry ACL used broken LiteralPath provider path'
    return $script:registryAcl
}
$script:registryAcl=[Security.AccessControl.RegistrySecurity]::new()
$script:registryAcl.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)')
Assert-DevourPartialRegistryAcl (Get-DevourPartialRegistryAcl)
foreach($rights in @('KW','SD','WD','WO','GW','GA','0x00000002','0x00000004')){
    $unsafe=[Security.AccessControl.RegistrySecurity]::new()
    $unsafe.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;'+$rights+';;;BU)')
    Refuses {Assert-DevourPartialRegistryAcl $unsafe} ('Untrusted registry '+$rights+' writer admitted')
}
$foreign=[Security.AccessControl.RegistrySecurity]::new()
$foreign.SetSecurityDescriptorSddlForm('O:BUG:SYD:P(A;;KR;;;BU)')
Refuses {Assert-DevourPartialRegistryAcl $foreign} 'Foreign registry owner admitted'

# Sharing/access conflicts recover with a bounded retry; policy failures are
# not retried and the original native error survives deadline exhaustion.
$script:tries=0
$result=Invoke-DevourTransientIoRetry -Action {$script:tries++;if($script:tries -lt 3){throw [ComponentModel.Win32Exception]::new(32)};return 'ready'} -TimeoutMilliseconds 1000
Check ($result -ceq 'ready' -and $script:tries -eq 3) 'Transient sharing conflict did not recover'
$script:tries=0
Refuses {Invoke-DevourTransientIoRetry {$script:tries++;throw [InvalidOperationException]::new('foreign state')} 1000} 'Policy refusal was swallowed'
Check ($script:tries -eq 1) 'Policy refusal was retried'
$script:tries=0;$failure=$null
try{Invoke-DevourTransientIoRetry {$script:tries++;throw [ComponentModel.Win32Exception]::new(5)} 1}catch{$failure=$_}
Check ($script:tries -eq 1 -and (Get-DevourIoWin32 $failure) -eq 5) 'Deadline lost the real native failure'

# A failure in retry handling must preserve the original sharing violation.
# The local sleep seam throws immediately; no real wait/process/OS operation.
& {
    function Start-Sleep {param($Milliseconds);throw [IO.IOException]::new('synthetic secondary retry delay failure')}
    $nativeOrigin=[ComponentModel.Win32Exception]::new(32);$caught=$null
    try {Invoke-DevourTransientIoRetry {throw $nativeOrigin} 1000}catch{$caught=$_}
    Check ([Object]::ReferenceEquals((Get-DevourPrimaryOrigin $caught),$nativeOrigin) -and (Get-DevourInstallFailure $caught).SecondaryResults -ccontains 'HandlingFailed') 'Retry-delay failure replaced the original sharing violation'
}

# Even the historical compatibility switch may never terminate a resumed
# service/engine while its driver can be inside native PnP work.
$script:fakeWaits=@();$script:fakeKills=0
$fakeProcess=[pscustomobject]@{Id=7331;Exited=$false}
$fakeProcess|Add-Member ScriptMethod WaitForExit {param($Milliseconds);Check ($Milliseconds -ge 0 -and $Milliseconds -le 1000) 'Process wait exceeded its bounded deadline';$script:fakeWaits+= $Milliseconds;return $this.Exited}
$fakeProcess|Add-Member ScriptMethod Kill {$script:fakeKills++;throw 'A resumed process must never be terminated'}
$caught=$null;try {Wait-InstallRootProcessesExit @($fakeProcess) 1 -StopOwnedOnTimeout}catch{$caught=$_}
Check ($script:fakeKills -eq 0 -and $script:fakeWaits.Count -eq 1 -and $caught -and
       (Get-DevourInstallFailure $caught).Code -ceq 'RB_CUTOVER_STOP' -and
       $caught.Exception.Message.Contains('Процесс Devour ещё завершает работу') -and
       $caught.Exception.Message.Contains('Файлы программы не заменены.')) 'Timed-out service/engine stop killed a process or lost its precise safe refusal'
$fakeProcess.Exited=$true;Wait-InstallRootProcessesExit @($fakeProcess) 1
Check ($script:fakeKills -eq 0 -and $script:fakeWaits.Count -eq 2) 'Gracefully exited process was killed or did not complete its bounded barrier'

# The stop barrier failing must not skip independently scoped own-WFP cleanup.
$InstallRoot='C:\synthetic-DevourAgent';$AgentExecutable='C:\synthetic-package\bin\devour-vpn-agent.exe'
$Script:MsiTransaction=$null;$Script:MsiBaselinePublished=$false;$Script:LiveTransaction=$null;$Script:LiveRuntimeMutationEntered=$false
Check (-not(Test-DevourInstallNeedsSafetyCleanup)) 'Early refusal would stop a prior untouched working installation'
$Script:MsiTransaction=[pscustomobject]@{Phase='Prepared'};Check (-not(Test-DevourInstallNeedsSafetyCleanup)) 'Unpublished transaction would stop the prior installation'
$Script:MsiBaselinePublished=$true;Check (-not(Test-DevourInstallNeedsSafetyCleanup)) 'Read-only durable baseline would stop the prior working installation'
$Script:MsiTransaction=$null;$Script:MsiBaselinePublished=$false;$Script:LiveRuntimeMutationEntered=$true;Check (Test-DevourInstallNeedsSafetyCleanup) 'Entered live mutation did not admit failure cleanup'
$Script:LiveRuntimeMutationEntered=$false
$Script:FailureCleanupCandidate=[pscustomobject]@{Executable=$AgentExecutable;Sha256=('a'*64)}
$script:cleanupCalls=0
function Stop-DevourServicesAndWait {param($Root);throw [IO.IOException]::new('synthetic stop barrier')}
function Invoke-OwnedWfpCleanup {param([switch]$LegacyNamespace,[string]$PreparedExecutable,[string]$ExpectedSha256,[switch]$RecoverableProbe);Check ($LegacyNamespace -and $RecoverableProbe -and $PreparedExecutable -ceq $AgentExecutable -and $ExpectedSha256 -ceq ('a'*64)) 'Cleanup escaped exact incoming authority';$script:cleanupCalls++}
function Get-DevourPrimaryOrigin {param($Failure);if($Failure -is [Exception]){return $Failure};return $Failure.Exception}
function Protect-DevourInstallFailureText {param($Text,$Limit);return $Text}
function Get-DevourNativeIoFailureDetails {param($Failure);return [ordered]@{}}
$failed=[IO.IOException]::new('synthetic provisioning failure')
$safety=Invoke-DevourFailedInstallSafetyCleanup $failed
Check (-not$safety.Stopped -and $safety.Succeeded -and $script:cleanupCalls -eq 1) 'Stop barrier gated independent cleanup'

# One quarantined optional engine never disables another engine/core and never
# changes the primary attempt identifier. Fixed paths alone may be projected.
$Script:DevourAttemptId='synthetic-attempt';$Script:EnableAmneziaWireGuard=$true;$Script:EnableHysteria2=$true;$Script:EnableXrayReality=$true
$script:optionalFailures=@()
function Set-DevourOptionalEngineFailure {param($Component,$Stage,$Failure);$script:optionalFailures+=($Component+':'+$Stage)}
$optional=Invoke-DevourOptionalEngineAction Hysteria2 Candidate {throw [IO.FileNotFoundException]::new('quarantined hysteria.exe')}
Check (-not$optional.Succeeded -and -not$Script:EnableHysteria2 -and $Script:EnableAmneziaWireGuard -and $Script:EnableXrayReality -and $Script:DevourAttemptId -ceq 'synthetic-attempt') 'Optional failure contaminated core or sibling state'
Check ((Get-DevourOptionalEnginePinComponent (Join-Path $InstallRoot 'engines\hysteria2\hysteria.exe')) -ceq 'Hysteria2') 'Owned optional path missed'
Check (-not(Get-DevourOptionalEnginePinComponent (Join-Path $InstallRoot 'DevourVpnAgent.exe'))) 'Core agent became optional'
Check (-not(Get-DevourOptionalEnginePinComponent 'C:\foreign\hysteria.exe')) 'Foreign path became optional'
$hy=Join-Path $InstallRoot 'engines\hysteria2\hysteria.exe';$wg=Join-Path $InstallRoot 'engines\wireguard\wireguard.dll'
$values=[ordered]@{EnableWireGuard=@{Type='DWord';Value=1};EnableHysteria2=@{Type='DWord';Value=1};Hysteria2ExecutablePath=@{Type='String';Value=$hy};Hysteria2ExecutableSha256=@{Type='String';Value=('b'*64)}}
$pins=[ordered]@{};$pins[$hy]='b'*64;$pins[$wg]='c'*64
$prepared=[pscustomobject]@{Document=[pscustomobject]@{values=[pscustomobject]@{};pins=[pscustomobject]$pins};Values=$values}
$projected=ConvertTo-DevourWithoutOptionalEnginePrepared $prepared Hysteria2
Check ($projected.Values.EnableWireGuard.Value -eq 1 -and $projected.Values.EnableHysteria2.Value -eq 0 -and -not$projected.Values.Contains('Hysteria2ExecutablePath') -and $projected.Document.pins.PSObject.Properties[$wg] -and -not$projected.Document.pins.PSObject.Properties[$hy]) 'Prepared optional projection changed core pins'

# Restoring bytes is insufficient to restart a previously Running service.
# Only typed SYSTEM read-only proof of authenticated clean idle permits it;
# Strict additionally needs the native durable maintenance-cleanup proof.
$RegistryPath='HKLM:\SYNTHETIC-NEVER-OPENED'
function Get-ItemProperty {param($LiteralPath,$ErrorAction);return [pscustomobject]@{AllowedClientSha256=('d'*64)}}
function Get-FileHash {param($LiteralPath);return [pscustomobject]@{Hash=('D'*64)}} # Real Windows Get-FileHash emits uppercase hex.
$script:privateAgentMatches=$true
function Assert-DevourPrivilegedExecutable {param($Path,$ExpectedSha256);if($Path -ceq (Join-Path $InstallRoot 'DevourVpnAgent.exe')){Check ($ExpectedSha256 -ceq ('e'*64) -and $script:privateAgentMatches) 'Restored private agent hash mismatch'};return ,[IO.MemoryStream]::new()}
function Get-InstalledAgentVersion {param($Executable);Check ($Executable -ceq (Join-Path $InstallRoot 'DevourVpnAgent.exe')) 'Version lookup escaped the restored fixed image';return [version]'0.3.104'}
$previous=[pscustomobject]@{AgentSha256=('e'*64)}
$script:proof=[ordered]@{read_only=$true;system=$true;predicted_success=$true;namespace_valid=$true;scope_receipts_valid=$true;safe_baseline_restart=$true;network_mutations=0;service_starts=0;protection_reason=0;protection_mode=2;protection_phase=1}
$script:nativeExitCode=0;$script:nativeDetail=''
function Invoke-DevourBoundedCommand {param($Executable,$Arguments,$TimeoutSeconds);return [pscustomobject]@{ExitCode=$script:nativeExitCode;Output=($script:nativeDetail+'RB_RUNTIME_INSPECTION1 '+($script:proof|ConvertTo-Json -Compress -Depth 4))}}
Check (Assert-DevourRestoredBaselineReady $previous) 'Proved Normal baseline was not restartable'
$script:proof.protection_mode=4
Check (Assert-DevourRestoredBaselineReady $previous) 'Proved NoBlocking idle baseline was not restartable'
$script:proof.protection_phase=3
Check (-not(Assert-DevourRestoredBaselineReady $previous)) 'Non-idle NoBlocking state bypassed fresh native restart proof'
$script:proof.protection_mode=0;$script:proof.protection_phase=0
Check (Assert-DevourRestoredBaselineReady $previous) 'Explicitly proved clean absent-state baseline was not restartable'
$script:proof.Remove('safe_baseline_restart');Check (-not(Assert-DevourRestoredBaselineReady $previous)) 'Unknown mode0 was inferred safe without a native proof'
$script:proof.safe_baseline_restart=$true;$script:proof.protection_mode=3;$script:proof.protection_phase=1;Check (Assert-DevourRestoredBaselineReady $previous) 'Natively proved cleaned Strict idle baseline was not restored'
$script:proof.safe_baseline_restart=$false;Check (-not(Assert-DevourRestoredBaselineReady $previous)) 'Strict baseline bypassed native cleanup proof'
$script:proof.safe_baseline_restart=$true
$script:proof.protection_mode='2';Check (-not(Assert-DevourRestoredBaselineReady $previous)) 'String-typed mode was admitted'
$script:proof.protection_mode=2;$script:proof.protection_phase=1;$script:proof.system=$false;Check (-not(Assert-DevourRestoredBaselineReady $previous)) 'Admin-only proof admitted as SYSTEM'
$script:proof.system=$true;$script:privateAgentMatches=$false;Check (-not(Assert-DevourRestoredBaselineReady $previous)) 'Mismatched prior private agent pin was admitted'
Check ($Script:DevourBaselineRefusalReason.Contains('private agent hash mismatch')) 'Precise baseline-restoration refusal was lost'
$script:privateAgentMatches=$true;$script:nativeExitCode=12
$script:nativeDetail='RB_BOOT_DETAIL1 {"object":"network-primary","operation":"phase-lock-read","store_error":2,"stage":4,"win32_error":32,"secret":"NEVER-LOG-FIXTURE"}'+"`n"
$script:proof.observations=@([pscustomobject]@{object='network-xray';operation='phase-record-read';state=2;store_error=3;stage=5;win32_error=5})
Check (-not(Assert-DevourRestoredBaselineReady $previous)) 'Nonzero native exit granted restart despite diagnostic proof'
Check ($Script:DevourBaselineRefusalReason.Contains('exit=12') -and $Script:DevourBaselineRefusalReason.Contains('object=network-primary') -and $Script:DevourBaselineRefusalReason.Contains('operation=phase-lock-read') -and $Script:DevourBaselineRefusalReason.Contains('win32=32') -and -not$Script:DevourBaselineRefusalReason.Contains('NEVER-LOG-FIXTURE') -and $Script:DevourBaselineRefusalReason.Length -le 384) 'Native refusal discarded bounded detail or exposed record contents'
$observationOnly=Get-DevourBaselineInspectionContext ('RB_RUNTIME_INSPECTION1 '+($script:proof|ConvertTo-Json -Compress -Depth 4))
Check ($observationOnly.Contains('object=network-xray') -and $observationOnly.Contains('operation=phase-record-read') -and $observationOnly.Contains('win32=5')) 'Failed observation was lost without RB_BOOT_DETAIL1'
Check (-not(Get-DevourBaselineInspectionContext 'RB_BOOT_DETAIL1 {"object":"NEVER-LOG-FIXTURE","operation":"phase-lock-read","store_error":0,"stage":0,"win32_error":0}')) 'Unknown diagnostic object escaped allowlist'
Write-Output 'Installer resilience PASS: retry, cleanup, optional quarantine, typed NoBlocking/Normal restart proof'
