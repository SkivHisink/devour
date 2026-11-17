param([Parameter(Mandatory)][string]$SourceDirectory)
function Assert-DevourClientPublicationReady {param($Path)}
function Remove-DevourStaleRecoveryRecords {}
# This fixture never launches a native command; the production drain has no
# retained process ownership to await at this inert boundary.
function Wait-DevourPendingNativeCommands {}
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
function Check([bool]$Ok,[string]$Message){if(-not $Ok){throw $Message}}
function Refuses([scriptblock]$Action,[string]$Message){$refused=$false;try{& $Action}catch{$refused=$true};Check $refused $Message}
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Production parse failed'
$functions=@{};foreach($f in $ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]}){$functions[$f.Name]=$f}
foreach($name in @('Test-DevourInstallNeedsSafetyCleanup','Invoke-DevourOptionalOpenVpnAction','Test-DevourOpenVpnRuntimePinPath','Get-DevourOpenVpnRuntimeNames','Get-DevourCorePublicationValues','ConvertTo-DevourCorePrepared','Invoke-DevourPreparedOptionalOpenVpnSelfCheck','Get-DevourPreflightPath','Test-DevourPreparedRequiresPackageUpgrade','Test-DevourPreparedPackageReplacement','Test-DevourPreparedPackageUpgradeReceiptUnchanged','Assert-DevourPreparedPackageUpgradeReady','Invoke-DevourPreparedPackageUpgradeCleanup','Resume-DevourPreparedRelocation','Invoke-DevourPreflightAttempt','Invoke-DevourProvisioningCoordinator','Undo-LiveTransaction','Restore-DevourProtectionSnapshot')){. ([scriptblock]::Create($functions[$name].Extent.Text))}
# Native seams only. No product script body, processes, services, registry,
# filesystem writes, adapters or WFP operations are executed by this test.
$script:Trace=[Collections.Generic.List[string]]::new()
$Script:DevourAttemptId='';$Script:DevourAttemptPrimary=$null;$Script:DevourAttemptFailureDetails=$null
$Script:OpenVpnUnavailableReason='';$Script:DevourOptionalOpenVpnRecord=$null
$Script:PreparedPackageUpgrade=$null;$Script:PreparedPackageUpgradePublished=$false
$Script:EnableOpenVpn=[Management.Automation.SwitchParameter]::new($true)
$OpenVpnSetupFailureHex=''
$AgentExecutable='C:\incoming-package-agent.exe';$ClientExecutable='C:\incoming-package-client.exe';$InstallAttemptId='';$DeferTransactionCommit=$false
$script:OldVersion=[version]'0.3.48';$PinnedAmneziaWireGuardTunnelSha256='f'*64
$script:IncomingVersion=[version]'0.3.59';$script:VersionQueries=0
function Get-InstalledAgentVersion {param([string]$Executable);$script:VersionQueries++;if($Executable -ceq 'C:\incoming-package-agent.exe'){return $script:IncomingVersion};return $script:OldVersion}
# Regression: before 0.3.59 the reader required a different agent hash, so a
# failed same-package attempt could never repair MSI-restored GUI/script pins.
$script:VersionQueries=0
Check (Test-DevourPreparedPackageReplacement -IncomingHash ('a'*64) -PreparedHash ('a'*64) -IncomingAgent 'C:\incoming-package-agent.exe' -InstalledAgent 'C:\retained-agent.exe') 'Identical authenticated package must be eligible for exact-tuple retry'
Check ($script:VersionQueries -eq 0) 'Same-package admission must use the authenticated hash rather than mutable version metadata'
Check (Test-DevourPreparedPackageReplacement -IncomingHash ('b'*64) -PreparedHash ('a'*64) -IncomingAgent 'C:\incoming-package-agent.exe' -InstalledAgent 'C:\retained-agent.exe') 'Strictly newer package admission regressed'
$script:IncomingVersion=$script:OldVersion
Check (-not(Test-DevourPreparedPackageReplacement -IncomingHash ('b'*64) -PreparedHash ('a'*64) -IncomingAgent 'C:\incoming-package-agent.exe' -InstalledAgent 'C:\retained-agent.exe')) 'Different same-version bytes must not supersede retained authority'
$script:IncomingVersion=[version]'0.3.47'
Check (-not(Test-DevourPreparedPackageReplacement -IncomingHash ('b'*64) -PreparedHash ('a'*64) -IncomingAgent 'C:\incoming-package-agent.exe' -InstalledAgent 'C:\retained-agent.exe')) 'Older package must not supersede retained authority'
Refuses {Test-DevourPreparedPackageReplacement -IncomingHash 'invalid' -PreparedHash ('a'*64)} 'Malformed replacement evidence must refuse'
$script:IncomingVersion=[version]'0.3.59'
function Set-DevourInstallFailureStep {param([string]$Step)}
function Set-DevourOptionalOpenVpnFailure {param($Failure,[string]$Stage);$Script:OpenVpnUnavailableReason='Synthetic optional '+$Stage}
function Write-DevourOptionalOpenVpnResult {param([string]$AttemptId,[switch]$CoreFailed)}
function Invoke-DevourPreparedSelfCheck {param($Prepared,[string]$DocumentPath);throw 'Native bootstrap must not execute in this legacy admission fixture'}
function Write-DevourPreparedReceipt {param($Receipt,[string]$Path,[switch]$PreflightOnly);throw 'Receipt publication must not execute in this legacy admission fixture'}
function Initialize-DevourPrimaryFailure {param($Failure,[string]$DefaultCode,[switch]$Primary);return $Failure}
# Undo now distinguishes actual startup failures from this pre-publication
# copy failure. Keep that added pure diagnostic seam synthetic as well.
function Get-DevourInstallFailure {param($Failure);return [pscustomobject]@{Code='RB_PROVISION_FAILED'}}
function New-DevourInstallException {param([string]$Code,$SourceFailure,[string]$RollbackResult,[string]$ContextMessage,[string]$SecondaryResult);$e=[Exception]::new($ContextMessage);$e.Data['RollbackResult']=$RollbackResult;return $e}
function Get-DevourPrimaryOrigin {param($Failure);if($Failure -is [Exception]){return $Failure};return $Failure.Exception}
function Throw-DevourPrimaryFailure {param($Primary,$Secondary,[string]$Result,[string]$DefaultCode);if($Primary){throw $Primary};throw $Secondary}
function Assert-Elevated {$script:Trace.Add('Elevated')}
function Set-DevourFailureCleanupCandidate {param($Executable);Check ($Executable -ceq $AgentExecutable) 'Cleanup admission escaped the synthetic incoming package'}
function Read-DevourOpenVpnRecoveryIntent {return $null}
function New-DevourPreflightScratch {return [pscustomobject]@{Path=(Join-Path $env:TEMP 'legacy-upgrade-fake-scratch-not-created');Id='fake'}}
function Remove-DevourPreflightScratch {param($Scratch)}
function Invoke-DevourCutoverStage {param([string]$Code,[scriptblock]$Action);& $Action}
function Complete-DevourPreparedRelocation {param($Prepared);throw 'Old runtime tuple must never be completed'}
$script:Values=[ordered]@{}
foreach($key in @('EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality','EnableOpenVpn')){$script:Values[$key]=@{Type='DWord';Value=0}}
$script:Values.EnableAmneziaWireGuard.Value=1
$script:Values.AmneziaWireGuardDllSha256=@{Type='String';Value=('1'*64)}
$document=[pscustomobject]@{magic='RBPREP1';phase='Prepared';agent='C:\synthetic-old-agent-never-executed.exe'}
Check (Test-DevourPreparedRequiresPackageUpgrade $document $script:Values $true) 'Authenticated old AWG tuple needs full current-package preflight'
Check (-not(Test-DevourPreparedRequiresPackageUpgrade $document $script:Values $false)) 'Same/older package must not supersede pending authority'
$document.magic='RBPREP2';Check (-not(Test-DevourPreparedRequiresPackageUpgrade $document $script:Values $true)) 'Unknown/newer receipt must keep exact recovery';$document.magic='RBPREP1'
$script:OldVersion=[version]'0.3.53';Check (-not(Test-DevourPreparedRequiresPackageUpgrade $document $script:Values $true)) 'Reserve-capable tuple cannot enter legacy cleanup';$script:OldVersion=[version]'0.3.48'
$script:Values.EnableOpenVpn.Value=1;Check (-not(Test-DevourPreparedRequiresPackageUpgrade $document $script:Values $true)) 'Legacy OpenVPN authority must keep its exact intent';$script:Values.EnableOpenVpn.Value=0
$script:Values.AmneziaWireGuardDllSha256.Value=$PinnedAmneziaWireGuardTunnelSha256;Check (-not(Test-DevourPreparedRequiresPackageUpgrade $document $script:Values $true)) 'Compatible current runtime should use ordinary exact resume';$script:Values.AmneziaWireGuardDllSha256.Value='1'*64
$script:Marker=[pscustomobject]@{Document=$document;Values=$script:Values;NeedsPackageUpgrade=$true;ReceiptSha256=('2'*64)}
function Read-DevourPreparedReceipt {param([switch]$AllowPackageReplacement);Check $AllowPackageReplacement.IsPresent 'Newer-package authentication was not requested';$script:AdmissionHold=[IO.MemoryStream]::new();$Script:PrivilegedPathHandles.Add($script:AdmissionHold);return $script:Marker}
$Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
$outer=[IO.MemoryStream]::new();$Script:PrivilegedPathHandles.Add($outer)
$result=Resume-DevourPreparedRelocation -AllowPackageReplacement
Check (-not $result -and [Object]::ReferenceEquals($Script:PreparedPackageUpgrade,$script:Marker)) 'Prepared resume must defer into normal package provisioning'
Check ($outer.CanRead -and -not $script:AdmissionHold.CanRead -and $Script:PrivilegedPathHandles.Count -eq 1) 'Deferral must release only old admission holds'
$outer.Dispose();$Script:PrivilegedPathHandles.Clear()
$savedProgramData=$env:ProgramData
try {
    $env:ProgramData=Join-Path $env:TEMP 'legacy-upgrade-fake-data-not-created';$InstallRoot=Join-Path $env:ProgramData 'DevourAgent'
    $TryResumePreparedOnly=$true;$RequireExistingOpenVpnRuntime=$true
    $EnableOpenVpn=[Management.Automation.SwitchParameter]::new($true);$EnableHysteria2=$true;$EnableXrayReality=$true
    $result=Invoke-DevourProvisioningCoordinator -Operation Install
    Check (-not $result.PreparedResume -and $EnableOpenVpn -and $EnableHysteria2 -and $EnableXrayReality) 'FIRST resume must defer without replacing current Setup engine selection with old disabled flags'
} finally {$env:ProgramData=$savedProgramData}

$Script:PreparedPackageUpgrade=$script:Marker;$Script:VerifiedPreflight=[pscustomobject]@{magic='RBPF1'}
$AmneziaWireGuardReserveServiceName='DevourAmneziaWireGuardReserveTunnel'
$InstallRoot='C:\synthetic-protected-root';$RegistryPath='HKLM:\synthetic-not-opened'
$script:ReceiptUnchanged=$true;$script:ReserveDebt=$false;$script:RegistryMismatch=$false
function Get-DevourPreparedPath {return 'C:\synthetic-receipt-not-opened.json'}
function Hold-DevourPrivilegedFile {param([string]$Path);return [IO.MemoryStream]::new()}
function Get-FileHash {param([string]$LiteralPath,[string]$Algorithm);return [pscustomobject]@{Hash=$(if($script:ReceiptUnchanged){'2'*64}else{'3'*64})}}
function Get-Service {param([string]$Name,[string]$ErrorAction);if($script:ReserveDebt){return [pscustomobject]@{Name=$Name}};return $null}
function Test-Path {param([string]$LiteralPath);return $false}
$script:Registry=[pscustomobject]@{}
$script:Registry|Add-Member ScriptMethod GetValueNames {return [string[]]@($script:Values.Keys)}
$script:Registry|Add-Member ScriptMethod GetValueKind {param($Name);return [Microsoft.Win32.RegistryValueKind]([Enum]::Parse([Microsoft.Win32.RegistryValueKind],$script:Values[$Name].Type))}
$script:Registry|Add-Member ScriptMethod GetValue {param($Name,$Default,$Options);if($script:RegistryMismatch -and $Name -ceq 'EnableAmneziaWireGuard'){return 0};return $script:Values[$Name].Value}
function Get-Item {param([string]$LiteralPath,[string]$ErrorAction);return $script:Registry}
function Invoke-OwnedWfpCleanup {param([switch]$LegacyNamespace,[string]$PreparedExecutable,[string]$ExpectedSha256);Check ($LegacyNamespace.IsPresent -and $PreparedExecutable -ceq 'C:\current-package-agent.exe' -and $ExpectedSha256 -ceq ('4'*64)) 'Cleanup must use the pinned current package and scoped legacy mode';$script:Trace.Add('ScopedCurrentCleanup')}
function Remove-DevourStoppedLegacyHelper {$script:Trace.Add('StoppedLegacyHelper')}
function Invoke-InstalledStandbyCleanup {param($Root);$script:Trace.Add('AuthenticatedCurrentRecovery')}
$script:Trace.Clear();Invoke-DevourPreparedPackageUpgradeCleanup -Executable 'C:\current-package-agent.exe' -ExpectedSha256 ('4'*64)
Check (($script:Trace -join ',') -ceq 'AuthenticatedCurrentRecovery,ScopedCurrentCleanup,StoppedLegacyHelper') 'Prepared upgrade must authenticate debt before scoped cleanup and in-place helper repair'
$Script:VerifiedPreflight=$null;Refuses {Assert-DevourPreparedPackageUpgradeReady} 'Missing full preflight must refuse';$Script:VerifiedPreflight=[pscustomobject]@{magic='RBPF1'}
$script:ReceiptUnchanged=$false;Refuses {Assert-DevourPreparedPackageUpgradeReady} 'Changed/corrupt old receipt must refuse';$script:ReceiptUnchanged=$true
$script:ReserveDebt=$true;Assert-DevourPreparedPackageUpgradeReady;$script:ReserveDebt=$false # Existence alone is not corruption; native current recovery proves ownership.
$script:RegistryMismatch=$true;Refuses {Assert-DevourPreparedPackageUpgradeReady} 'Changed retained registry tuple must refuse';$script:RegistryMismatch=$false

function Stop-DevourServicesAndWait {param([string]$Root);$script:Trace.Add('StopOnly')}
function Invoke-DevourFailedInstallSafetyCleanup {param($Failure);Stop-DevourServicesAndWait -Root $InstallRoot;Invoke-OwnedWfpCleanup -LegacyNamespace -PreparedExecutable 'C:\current-package-agent.exe' -ExpectedSha256 ('4'*64);return [pscustomobject]@{Stopped=$true;Succeeded=$true}}
function Restore-AgentServices {param($PreviousServices);throw 'Failed legacy agent must not restart or be reenabled'}
function Remove-Item {param($LiteralPath,[switch]$Recurse,[switch]$Force,$ErrorAction);Check ($LiteralPath -ceq 'C:\synthetic-backup-not-opened' -and $Recurse -and $Force -and $ErrorAction -ceq 'Stop') 'Backup retirement escaped its inert fixture';$script:Trace.Add('PrivateBackupRetired')}
$Script:LiveTransaction=[pscustomobject]@{Files=[Collections.Generic.List[object]]::new();Registry=$null;BackupDirectory='C:\synthetic-backup-not-opened'}
$failure=[IO.IOException]::new('synthetic copy failure');$rollback=''
try {Undo-LiveTransaction -PreviousServices ([pscustomobject]@{AgentExisted=$true;AgentWasRunning=$true}) -Failure $failure -KeepAgentStopped}catch{$rollback=$_.Exception.Data['RollbackResult']}
Check ($rollback -ceq 'Restored') 'Before-new-receipt failure must restore private tuple without restarting legacy agent'

# Admission's deferral is AFTER original pin/runtime/registry checks. Normal
# provisioning remains responsible for current bundle checks before stop/copy.
$read=$functions['Read-DevourPreparedReceipt'].Extent.Text
Check ($read.Contains('$replacement=Test-DevourPreparedPackageReplacement -IncomingHash $newHash -PreparedHash $doc.agent_sha256')) 'Reader does not use authenticated same-package retry admission'
Check ($read.IndexOf('foreach($pin in $doc.pins.PSObject.Properties)') -lt $read.IndexOf('if($replacement){')) 'Replacement bypasses retained core pin checks'
Check ($read.IndexOf('Test-DevourPreparedRequiresPackageUpgrade $doc $values $replacement') -gt $read.IndexOf('foreach($key in $values.Keys)')) 'Deferral bypasses exact retained tuple admission'
$normal=$functions['Invoke-DevourProvisioningCoordinator'].Extent.Text
$verifiedIndex=$normal.IndexOf('$Script:VerifiedPreflight=$verified.Document')
$cleanupIndex=$normal.IndexOf('Invoke-DevourPreparedPackageUpgradeCleanup -Executable $agentSource')
Check ($verifiedIndex -ge 0 -and $cleanupIndex -gt $verifiedIndex) 'Cleanup moved before full current-package preflight'
Check ($normal.Contains('Backup-LiveFile -Path (Get-DevourPreparedPath)') -and $normal.Contains('-or $Script:PreparedPackageUpgrade)') -and $normal.Contains('-KeepAgentStopped')) 'Current prepared publication/old receipt backup/stopped rollback missing'
Write-Output 'Authenticated legacy AWG full-package supersession, scoped cleanup and stopped rollback PASS; all native boundaries fake'
