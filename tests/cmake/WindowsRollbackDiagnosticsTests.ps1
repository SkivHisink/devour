# Actual rollback/mapper/log/decoder, fake SCM and registry only. Synthetic bytes.
param([Parameter(Mandatory)][string]$SourceDirectory,[string]$BinaryDirectory=(Join-Path $SourceDirectory 'out/build/desktop-windows-release'))
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
# Use the exact already-built helper; never run a source-tree loader,
# compile C#, or access installed services, registry or WFP.
$fixtureHelper=Join-Path $BinaryDirectory 'installer-native'
$fixtureLoader=Join-Path $fixtureHelper 'devour-installer-native.ps1'
$fixturePin=[regex]::Match([IO.File]::ReadAllText($fixtureLoader),"DevourInstallerNativeExpectedSha256='([a-f0-9]{64})'")
if(-not $fixturePin.Success){throw 'Built fixture loader has no immutable assembly pin'}
$fixtureNativeBytes=[IO.File]::ReadAllBytes((Join-Path $fixtureHelper 'DevourInstallerNative.dll'))
$fixtureSha=[Security.Cryptography.SHA256]::Create()
try{$fixtureHash=[BitConverter]::ToString($fixtureSha.ComputeHash($fixtureNativeBytes)).Replace('-','').ToLowerInvariant()}finally{$fixtureSha.Dispose()}
if($fixtureHash -cne $fixturePin.Groups[1].Value){throw 'Built fixture helper differs from its exact loader pin'}
[void][Reflection.Assembly]::Load($fixtureNativeBytes)
function Initialize-DevourInstallerNative {}
function Assert-R10([bool]$ok,[string]$why){if(-not $ok){throw $why}}
$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$parseErrors)
Assert-R10 ($parseErrors.Count -eq 0) 'Production provisioner parse'
foreach($name in @('Undo-LiveTransaction','Invoke-DevourCutoverStage','Initialize-DevourPrivilegedPathNative','Restore-DevourProtectionSnapshot','Wait-DevourPendingNativeCommands')){
 $n=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
 Assert-R10 ($null -ne $n) ('Missing production '+$name);. ([scriptblock]::Create($n.Extent.Text))
}
function Stop-DevourServicesAndWait {param($Root) $script:RollbackTrace.Add('stop');if($script:Incomplete){throw 'synthetic stop refusal'}}
$AmneziaWireGuardReserveServiceName='TEST-ONLY-RESERVE'
function Get-Service {param($Name,$ErrorAction) Assert-R10 ($Name -ceq $AmneziaWireGuardReserveServiceName) 'Rollback SCM query escaped fixed reserve';return $null}
function Invoke-InstalledStandbyCleanup {param($Root) $script:RollbackTrace.Add('maintenance')}
function Restore-AgentServices {param($PreviousServices) $script:RollbackTrace.Add('restore');if($script:Incomplete){throw 'synthetic restore refusal'}}
function Restore-RegistrySnapshot {param($Snapshot) $script:RollbackTrace.Add('registry')}
function Get-AgentDisabledNote {param($PreviousServices) return 'synthetic disabled note'}
# The actual rollback now passes its native-debt gate before compensation.
# Supply an inert empty observation; never inspect machine operation debt.
$script:rollbackDebtReads=0
function Read-DevourNativeOperationDebt {$script:rollbackDebtReads++;return $null}
function Invoke-DevourFailedInstallSafetyCleanup {
 param($Failure)
 Assert-R10 ($script:rollbackDebtReads -eq 1) 'Rollback bypassed or repeated its actual native-debt gate'
 $primary=Get-DevourInstallFailure $Failure
 Assert-R10 ($primary.Code -cin @('RB_AGENT_IMAGE_ACCESS','RB_AGENT_ADMISSION') -and $primary.BootstrapReason -eq 15) 'Safety cleanup lost the synthetic primary'
 $script:RollbackTrace.Add('owned-safety-cleanup')
 return [pscustomobject]@{Stopped=(-not $script:Incomplete);Succeeded=(-not $script:Incomplete)}
}
function Remove-Item {param([string]$LiteralPath,[switch]$Recurse,[switch]$Force,[string]$ErrorAction)
 if($script:BackupCleanupFails){throw 'synthetic redundant backup cleanup refusal'}
 Microsoft.PowerShell.Management\Remove-Item -LiteralPath $LiteralPath -Recurse:$Recurse -Force:$Force -ErrorAction Stop
}
$InstallRoot=Join-Path $env:TEMP ('rollback-diagnostics-'+[Guid]::NewGuid().ToString('N'))
Initialize-DevourPrivilegedPathNative
[void][DevourPrivilegedPathNative]::CreatePrivateScratchDirectory($InstallRoot)
# Storage is projected only into the fixture root. Record validation and
# transitions use the loaded DLL's actual pure methods; private file writes
# use its unchanged atomic writer. No Program Files log is opened.
class DevourDiagnosticFixtureLog {
    static [string]$Root
    static [string] Leaf([string]$id){
        $parsed=[Guid]::Empty
        if(-not[Guid]::TryParseExact($id,'D',[ref]$parsed) -or $parsed -eq [Guid]::Empty){throw 'Invalid fixture attempt id'}
        return [IO.Path]::Combine([DevourDiagnosticFixtureLog]::Root,'DevourInstallLogs',($parsed.ToString('D')+'.json'))
    }
    static [string] Read([string]$id){
        $path=[DevourDiagnosticFixtureLog]::Leaf($id)
        if(-not[IO.File]::Exists($path)){return $null}
        $io='DevourPrivilegedPathNative' -as [type]
        $policy='DevourInstallLogNative' -as [type]
        $held=$io::Hold($path,$false)
        try{return $policy::ValidateRecord([IO.File]::ReadAllText($path,[Text.UTF8Encoding]::new($false,$true)))}finally{$held.Dispose()}
    }
    static [string] Store([string]$id,[string]$json,[bool]$append,[bool]$create,[bool]$commit){
        $path=[DevourDiagnosticFixtureLog]::Leaf($id);$directory=[IO.Path]::GetDirectoryName($path)
        $io='DevourPrivilegedPathNative' -as [type]
        $policy='DevourInstallLogNative' -as [type]
        if(-not[IO.Directory]::Exists($directory)){
            if(-not$create){return $null}
            [void]$io::CreatePrivateScratchDirectory($directory)
        }
        $prior=[DevourDiagnosticFixtureLog]::Read($id);if($null -eq $prior){$prior=''}
        $next=if($append){$policy::MergeMetadata($prior,$json)}else{$policy::MergeResult($prior,$json,$commit)}
        $io::WritePrivateAtomic($path,[Text.UTF8Encoding]::new($false).GetBytes($next),$true)
        return $next
    }
    static [string] Write([string]$id,[string]$json){return [DevourDiagnosticFixtureLog]::Store($id,$json,$false,$true,$false)}
    static [string] Freeze([string]$id,[string]$json){return [DevourDiagnosticFixtureLog]::Store($id,$json,$false,$false,$false)}
    static [string] Append([string]$id,[string]$json){return [DevourDiagnosticFixtureLog]::Store($id,$json,$true,$false,$false)}
    static [string] CommitSuccess([string]$id){return [DevourDiagnosticFixtureLog]::Store($id,'{"magic":"RBINSTALLRESULT1","state":"TERMINAL","code":"RB_INSTALL_OK","bootstrap_reason":0}',$false,$false,$true)}
}
[DevourDiagnosticFixtureLog]::Root=$InstallRoot
$fixtureLogAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1'),[ref]$null,[ref]$null)
$fixtureLogFunctions=0
foreach($node in $fixtureLogAst.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$false)){
    if($node.Extent.Text.Contains('[DevourInstallLogNative]::')){
        . ([scriptblock]::Create($node.Extent.Text.Replace('[DevourInstallLogNative]::','[DevourDiagnosticFixtureLog]::')))
        $fixtureLogFunctions++
    }
}
Assert-R10 ([DevourDiagnosticFixtureLog]::Root -ceq $InstallRoot) 'Log test projection boundary changed'
Assert-R10 ($fixtureLogFunctions -gt 0) 'Log ancestor projection boundary changed'
$decoder=Join-Path $BinaryDirectory 'devour_windows_msi_guard_boundary_tests.exe'
foreach($code in @('RB_AGENT_IMAGE_ACCESS','RB_AGENT_ADMISSION')){
 foreach($outcome in @('Restored','Incomplete','BeforeTransactionRestored','BeforeTransactionIncomplete','RestoredBackupRetained')){
  $script:rollbackDebtReads=0
  $script:RollbackTrace=[Collections.Generic.List[string]]::new();$script:Incomplete=$outcome.EndsWith('Incomplete')
  $script:DevourRestoredWorkingService=$false
  $script:BackupCleanupFails=$outcome -ceq 'RestoredBackupRetained'
  $script:LiveTransaction=if($outcome.StartsWith('BeforeTransaction')){$null}else{[pscustomobject]@{Files=@();Registry=@{synthetic=1};BackupDirectory=$(if($script:BackupCleanupFails){$InstallRoot}else{''})}}
  $id=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'));Write-DevourPendingInstallAttempt $id
  $id=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'));Write-DevourPendingInstallAttempt $id
 $source=New-DevourInstallException -Code $code;$source.Data['BootstrapReason']=15
  try {Undo-LiveTransaction -PreviousServices ([pscustomobject]@{AgentExisted=$true}) -Failure ([pscustomobject]@{Exception=$source});throw 'TEST accepted'}catch{$errorResult=$_}
  $failure=Get-DevourInstallFailure $errorResult 'RB_PROVISION_FAILED'
  Assert-R10 ($failure.Code -ceq $code -and $failure.BootstrapReason -eq 15 -and $failure.RollbackResult -ceq $outcome) 'Actual rollback lost structured cause/outcome'
  if($outcome -ceq 'Incomplete'){Assert-R10 ($errorResult.Exception.Message.Contains('synthetic disabled note')) 'Incomplete rollback lost existing disabled recovery context'}
  Assert-R10 ($script:RollbackTrace.Count -gt 0) 'Rollback was bypassed'
  $writer=[IO.StringWriter]::new();$old=[Console]::Out
  try {[Console]::SetOut($writer);Write-DevourStableInstallFailure $errorResult $id 'RB_PROVISION_FAILED'}finally{[Console]::SetOut($old)}
  $last=$writer.ToString().TrimEnd()
  Assert-R10 ($last -ceq ($code+': '+$failure.Message+' [RB_BOOT_SCOPE_RECEIPT]') -and $last -cmatch '^[\x20-\x7E]+$') 'Exact ASCII last stdout line'
  $path=Join-Path $InstallRoot ('DevourInstallLogs\'+$id+'.json')
  Assert-R10 ([IO.File]::Exists($path)) 'Real protected attempt log missing'
  $record=Read-DevourInstallAttempt $id
  Assert-R10 ($record.code -ceq $code -and $record.Reason -eq 15 -and $record.RollbackResult -ceq $outcome) 'Protected attempt log lost reason or rollback result'
  $acl=Get-Acl -LiteralPath $path
  Assert-R10 ($acl.AreAccessRulesProtected) 'Attempt log is not protected'
  $decoded=(& $decoder --decode-attempt $path | Out-String).Trim()
  Assert-R10 ($LASTEXITCODE -eq 0 -and $decoded -ceq ($code+'/RB_BOOT_SCOPE_RECEIPT')) 'Actual MSI guard decode lost reason'
  # A parent process can have only a generic failure. The protected child record
  # remains authoritative for reporting; preserve its separate rollback result.
  $generic=[Exception]::new('raw parent error; no verified reason')
  $writer.GetStringBuilder().Clear()|Out-Null
  try {[Console]::SetOut($writer);Write-DevourStableInstallFailure (Get-DevourFirstInstallFailure $generic $id) $id 'RB_INSTALL_FAILED'}finally{[Console]::SetOut($old)}
  Assert-R10 ($writer.ToString().TrimEnd() -ceq $last) 'Parent wrapper lost retained child reason'
  Write-Output ('R10 actual rollback/log/native decode PASS '+$code+' '+$outcome+'; '+$last)
 }
}
# Raw prefix/path is never recognized, unbounded/incorrect typed fields refused.
$bad=[Exception]::new('RB_AGENT_ADMISSION: C:\private\raw payload')
$bad.Data['BootstrapReason']='15';$bad.Data['RollbackResult']='Incomplete C:\private'
$failure=Get-DevourInstallFailure $bad 'RB_PROVISION_FAILED'
Assert-R10 ($failure.Code -ceq 'RB_PROVISION_FAILED' -and $failure.BootstrapReason -eq 0 -and $failure.RollbackResult -ceq 'NotAttempted') 'Raw/unverified diagnostic data admitted'
$bad.Data['DevourFailureCode']='rb_agent_admission'
Assert-R10 ((Get-DevourInstallFailure $bad 'RB_PROVISION_FAILED').Code -ceq 'RB_PROVISION_FAILED') 'Non-canonical code spelling admitted'
# Differential dictionary coverage through actual decoder behavior; this fails
# if either fixed allowlist drifts. The input is synthetic, not an MSI session.
$dictionary=Get-DevourInstallFailureMessages
$corpus=Join-Path $InstallRoot 'synthetic-decoder-corpus.json'
foreach($code in @($dictionary.Keys)+@('RB_NOT_A_REAL_REASON')){
 [IO.File]::WriteAllText($corpus,('{"magic":"RBINSTALLRESULT1","code":"'+$code+'","bootstrap_reason":0}'),[Text.UTF8Encoding]::new($false))
 $decoded=(& $decoder --decode-attempt $corpus|Out-String).Trim()
 $decodeExit=$LASTEXITCODE
 # The public message dictionary includes success. The failure-only native
 # decoder must refuse success as a failure code, just like an unknown code.
 $expectedCode=if($dictionary.ContainsKey($code) -and $code -cne 'RB_INSTALL_OK'){$code}else{'RB_INSTALL_SCRIPT_FAILED'}
 Assert-R10 ($decodeExit -eq 0 -and $decoded -ceq $expectedCode) ('PowerShell/native fixed diagnostic allowlists differ; code='+$code+'; expected='+$expectedCode+'; decoded='+$decoded+'; exit='+$decodeExit)
 if($code -ceq 'RB_INSTALL_OK'){Assert-R10 ($decoded -ceq 'RB_INSTALL_SCRIPT_FAILED') 'Failure-only native decoder admitted RB_INSTALL_OK as a failure'}
}
foreach($code in @('RB_AGENT_IMAGE_ACCESS','RB_AGENT_ADMISSION','RB_OPENVPN_VERIFY_FAILED')){
 $id=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'));Write-DevourPendingInstallAttempt $id
 $source=New-DevourInstallException -Code $code;$source.Data['BootstrapReason']=15
 $source.Data['OpenVpnAfterStop']=$true
 try {Invoke-DevourCutoverStage 'RB_CUTOVER_SCM' {throw $source}}catch{$stageError=$_;$failure=Get-DevourInstallFailure $_}
 Assert-R10 ($failure.Code -ceq $code -and $failure.BootstrapReason -eq 15) 'Stage wrapper changed a verified inner reason'
 Assert-R10 ($stageError.Exception.Data['OpenVpnAfterStop'] -eq $true) 'Stage lost forward-recovery control marker'
 # The removed, uncalled relocation helper is not a production edge.
 # Actual forward branches are covered by the coordinator property.

}
Write-Output 'R10 structured rollback outcomes + wrapper propagation PASS; no SCM/registry/WFP action'
