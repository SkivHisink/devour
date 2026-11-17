# Production completion/resume/receipt writer/scratch remover; synthetic state.
param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
# Use the exact already-built helper; never run a source-tree loader,
# compile C#, or access installed services, registry or WFP.
$fixtureHelper=Join-Path $SourceDirectory 'out/build/desktop-windows-release/installer-native'
$fixtureLoader=Join-Path $fixtureHelper 'devour-installer-native.ps1'
$fixturePin=[regex]::Match([IO.File]::ReadAllText($fixtureLoader),"DevourInstallerNativeExpectedSha256='([a-f0-9]{64})'")
if(-not $fixturePin.Success){throw 'Built fixture loader has no immutable assembly pin'}
$fixtureNativeBytes=[IO.File]::ReadAllBytes((Join-Path $fixtureHelper 'DevourInstallerNative.dll'))
$fixtureSha=[Security.Cryptography.SHA256]::Create()
try{$fixtureHash=[BitConverter]::ToString($fixtureSha.ComputeHash($fixtureNativeBytes)).Replace('-','').ToLowerInvariant()}finally{$fixtureSha.Dispose()}
if($fixtureHash -cne $fixturePin.Groups[1].Value){throw 'Built fixture helper differs from its exact loader pin'}
[void][Reflection.Assembly]::Load($fixtureNativeBytes)
function Initialize-DevourInstallerNative {}
# Exercise each real native atomic write once. Retry timing is covered by its
# own fixture; combined fault tests do not wait through AV retry deadlines.
function Invoke-DevourTransientIoRetry {param([scriptblock]$Action,[int]$TimeoutMilliseconds=12000) & $Action}
function Check-R11([bool]$ok,[string]$why){if(-not $ok){throw $why}}
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check-R11 ($errors.Count -eq 0) 'Production parse'
foreach($name in @('Initialize-DevourPrivilegedPathNative','Write-DevourPrivateBytes','Write-DevourPreparedReceipt','Get-DevourPreparedPath','Get-DevourPreflightPath','Remove-DevourPreflightScratch','Invoke-DevourPreflightAttempt','Invoke-DevourCutoverStage','Complete-DevourPreparedRelocation','Resume-DevourPreparedRelocation','Test-OpenVpnBundle')){
 $n=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
 Check-R11 ($null -ne $n) $name;. ([scriptblock]::Create($n.Extent.Text))
}
Initialize-DevourPrivilegedPathNative
$InstallRoot=Join-Path $env:TEMP ('r11-double-fault-'+[Guid]::NewGuid().ToString('N'))
[void][DevourPrivilegedPathNative]::CreatePrivateScratchDirectory($InstallRoot)
$script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
$InstallAttemptId=[Guid]::NewGuid().ToString('D')
# This diagnostic fixture exercises completion inside the coordinator's
# transaction. Dedicated prepared-start tests own the resume rollback path.
$script:LiveTransaction=[pscustomobject]@{Fixture='synthetic outer coordinator transaction';ReceiptBackups=[Collections.Generic.List[object]]::new()}
function Get-DevourServiceState {
 Check-R11 ($script:LiveTransaction.Fixture -ceq 'synthetic outer coordinator transaction') 'Service observation escaped the fixture outer transaction'
 return [pscustomobject]@{AgentExisted=$true}
}
function Start-LiveTransaction {param($Root) throw 'Prepared completion replaced the fixture outer transaction'}
function Backup-LiveFile {
 param($Path)
 Check-R11 ($script:LiveTransaction.Fixture -ceq 'synthetic outer coordinator transaction' -and $Path -ceq (Get-DevourPreparedPath)) 'Prepared completion backed up outside its transaction owner'
 # The production writer enrolls its one canonical receipt in the already
 # owned transaction. Record that enrollment without expanding backup scope.
 $existed=[IO.File]::Exists($Path)
 $script:LiveTransaction.ReceiptBackups.Add([pscustomobject]@{Path=$Path;Existed=$existed;Bytes=$(if($existed){[IO.File]::ReadAllBytes($Path)}else{$null})})
}
# Dedicated MSI/prepared-start tests exercise the real two-leaf protection
# snapshot. This fixture projects that outer transaction's existing snapshot.
function Backup-DevourProtectionSnapshot {Check-R11 ($script:LiveTransaction.Fixture -ceq 'synthetic outer coordinator transaction') 'Protection snapshot escaped outer diagnostic transaction'}
function Undo-LiveTransaction {param($PreviousServices,$Failure) throw 'Prepared completion rolled back a transaction it does not own'}
function Complete-LiveTransaction {throw 'Prepared completion committed a transaction it does not own'}
function Assert-DevourProtectedNamespace {param($Root) Check-R11 ($Root -ceq $InstallRoot) 'Root escaped fixture'}
# Production leaf writer/remover below retain/read back actual private handles.
# Only enclosing package/Program Files ancestor proof is projected to TEMP.
function Assert-DevourPrivilegedPathChain {param($Path,[switch]$ProgramDataAncestor) Check-R11 ($Path.StartsWith($InstallRoot)) 'Parent escaped protected fixture'}
function Hold-DevourPrivilegedFile {param($Path) return ,[DevourPrivilegedPathNative]::Hold($Path,$false)}
function Invoke-DevourPreparedSelfCheck {param($Prepared,$DocumentPath)}
function Invoke-DevourPreparedOptionalOpenVpnSelfCheck {param($Prepared,$DocumentPath) Invoke-DevourPreparedSelfCheck $Prepared -DocumentPath $DocumentPath;return $Prepared}
function Retire-DevourVerifiedOpenVpnIntent {param($Prepared)}
function Invoke-DevourCaptureReplacementSession {
 Check-R11 ($script:stopCount -eq 0 -and $script:captureCount -eq 0) 'Prepared capture did not precede the first Stop exactly once'
 $script:captureCount++
}
function Stop-DevourServicesAndWait {param($Root)
 Check-R11 ($Root -ceq $InstallRoot -and $script:captureCount -eq 1) 'Stop escaped the fixture or preceded incoming capture'
 $script:stopCount++
}
function Invoke-OwnedWfpCleanup {param([switch]$LegacyNamespace,$PreparedExecutable,$ExpectedSha256)}
function Remove-DevourStoppedLegacyHelper {}
function Read-DevourPreparedReceipt {param([switch]$AllowPackageReplacement,[switch]$AllowOptionalOpenVpnFallback)
 Check-R11 $AllowOptionalOpenVpnFallback 'Prepared resume lost explicit optional fallback admission'
 return $script:prepared
}
function Publish-DevourPreparedTuple {param($Values,$Policy,$Agent,$Hash)
 if($script:primaryCode){$error=New-DevourInstallException -Code $script:primaryCode;$error.Data['BootstrapReason']=15;throw $error}
}
function New-DevourPreflightScratch {
 $p=Join-Path $InstallRoot ('preflight-'+[Guid]::NewGuid().ToString('N'))
 $id=[DevourPrivilegedPathNative]::CreatePrivateScratchDirectory($p)
 if($script:refuseScratch){[DevourPrivilegedPathNative]::WritePrivateAtomic((Join-Path $p '.bootstrap-preflight-v1.json'),[Text.Encoding]::ASCII.GetBytes('synthetic unproven scratch record'),$false)}
 # The ACTUAL production remover must refuse an unproven candidate. No fake
 # remover throws on its behalf; unknown bytes are never deleted/adopted.
 $script:lastScratch=$p;return [pscustomobject]@{Path=$p;Id=$id}
}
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
Check-R11 ([DevourDiagnosticFixtureLog]::Root -ceq $InstallRoot -and $fixtureLogFunctions -gt 0) 'Projection drift'
$decoder=Join-Path $SourceDirectory 'out/build/desktop-windows-release/devour_windows_msi_guard_boundary_tests.exe'
function Get-R11TranscriptPrimaryLine([string]$Text,[string]$Expected,[string]$Code,[int]$Reason,[string]$BootstrapCode,[string]$ImmutableDetails){
 $lines=@([regex]::Split($Text.TrimEnd(), '\r?\n'))
 $bootstrap=$Code -ceq 'RB_PREFLIGHT_BOOTSTRAP'
 $count=if($bootstrap){3}else{1}
 Check-R11 ($lines.Count -eq $count -and $Text.TrimEnd() -cmatch '^[\x20-\x7E\r\n]+$') 'Diagnostic transcript count/ASCII differs'
 Check-R11 ($lines[0] -ceq $Expected -and $Expected -cmatch '^[\x20-\x7E]+$') 'Final ASCII line differs'
 if($bootstrap){
  # The production bootstrap contract appends two fixed records after the
  # unchanged primary line. Require their exact order and immutable cause.
  Check-R11 ($lines[1] -ceq ('RB_BOOT_FAILURE reason='+$Reason+'; code='+$BootstrapCode)) 'Bootstrap stdout reason/code differs'
  Check-R11 ([Text.Encoding]::UTF8.GetByteCount($ImmutableDetails) -le 2048 -and
      [Text.Encoding]::UTF8.GetByteCount($lines[2]) -le 4096 -and $lines[2].StartsWith('RB_INSTALL_DETAIL1 ',[StringComparison]::Ordinal)) 'Bootstrap detail missing or unbounded'
  $first=$ImmutableDetails|ConvertFrom-Json -ErrorAction Stop
  $expectedDetail=[ordered]@{}
  foreach($field in @('step','exception_type','message','source_file','native_operation','native_command')){
   if($first.PSObject.Properties[$field]){
    Check-R11 ($first.$field -is [string] -and $first.$field.Length -le 384) 'Fixture first-detail string exceeds the documented output projection'
    $expectedDetail[$field]=$first.$field
   }
  }
  foreach($field in @('hresult','source_line','native_error','native_exit_code')){
   if($first.PSObject.Properties[$field]){
    Check-R11 ($first.$field -is [ValueType]) 'Fixture first-detail number lost its type'
    $expectedDetail[$field]=[long]$first.$field
   }
  }
  foreach($field in @('step','exception_type','message','source_file','hresult','source_line')){
   Check-R11 ($expectedDetail.Contains($field)) 'Immutable bootstrap detail omitted a required cause field'
  }
  # Canonical JSON equality rejects altered, missing and extra detail fields;
  # comparing the original snapshot also rejects a secondary fault's cause.
  Check-R11 ($lines[2] -ceq ('RB_INSTALL_DETAIL1 '+($expectedDetail|ConvertTo-Json -Depth 2 -Compress))) 'Bootstrap stdout detail differs from the immutable first cause'
 }
 return $lines[0]
}
$script:transcriptMutationChecks=$false
function Assert-R11TranscriptMutations([string]$Text,[string]$Expected,[string]$Code,[int]$Reason,[string]$BootstrapCode,[string]$ImmutableDetails){
 $lines=@([regex]::Split($Text.TrimEnd(), '\r?\n'))
 $mutations=@(
  ($lines[0]+"`n"+$lines[2]),
  ($lines[0]+"`n"+$lines[1]),
  ($Text.TrimEnd()+"`nEXTRA_DIAGNOSTIC"),
  ($lines[0]+"`n"+$lines[2]+"`n"+$lines[1]),
  ('ALTERED_PRIMARY'+"`n"+$lines[1]+"`n"+$lines[2]),
  ($lines[0]+"`nRB_BOOT_FAILURE reason=0; code="+$BootstrapCode+"`n"+$lines[2]),
  ($lines[0]+"`nRB_BOOT_FAILURE reason="+$Reason+"; code=RB_BOOT_ENVIRONMENT`n"+$lines[2]),
  ($lines[0]+"`n"+$lines[1]+"`nRB_INSTALL_DETAIL1 {invalid JSON}"),
  ($lines[0]+"`n"+$lines[1]+"`nRB_INSTALL_DETAIL1 "+('x'*4097))
 )
 $detail=$lines[2].Substring('RB_INSTALL_DETAIL1 '.Length)|ConvertFrom-Json
 foreach($kind in @('altered','missing','extra')){
  $copy=$detail|ConvertTo-Json -Depth 2 -Compress|ConvertFrom-Json
  if($kind -ceq 'altered'){$copy.step='SecondaryFaultStep'}
  elseif($kind -ceq 'missing'){$copy.PSObject.Properties.Remove('message')}
  else{$copy|Add-Member NoteProperty unexpected 'unverified detail'}
  $mutations+=($lines[0]+"`n"+$lines[1]+"`nRB_INSTALL_DETAIL1 "+($copy|ConvertTo-Json -Depth 2 -Compress))
 }
 foreach($changed in $mutations){
  $refused=$false
  try{[void](Get-R11TranscriptPrimaryLine $changed $Expected $Code $Reason $BootstrapCode $ImmutableDetails)}catch{$refused=$true}
  Check-R11 $refused 'Bootstrap transcript accepted an altered/missing/extra/reordered cause record'
 }
 Check-R11 ($mutations.Count -eq 12) 'Bootstrap transcript mutation coverage changed'
 Write-Output 'PASS exact bootstrap transcript rejects 12 altered/missing/extra/reordered/oversize records'
}
function Check-Reporting($ErrorRecord,[string]$Code,[int]$Reason,[string[]]$Results){
 $failure=Get-DevourInstallFailure $ErrorRecord
 Check-R11 ($failure.Code -ceq $Code -and $failure.BootstrapReason -eq $Reason) ('Primary code/reason lost: expected '+$Code+'/'+$Reason+' actual '+$failure.Code+'/'+$failure.BootstrapReason)
 foreach($result in $Results){Check-R11 ($failure.SecondaryResults -ccontains $result) ('Missing secondary '+$result)}
 $id=$InstallAttemptId;$writer=[IO.StringWriter]::new();$old=[Console]::Out
 try{[Console]::SetOut($writer);Write-DevourStableInstallFailure $ErrorRecord $id}finally{[Console]::SetOut($old)}
 $expected=$Code+': '+$failure.Message+$(if($Reason){' ['+$failure.BootstrapCode+']'}else{''})
 $details=$ErrorRecord.Exception.Data['DevourFailureDetailsV1']
 $primaryLine=Get-R11TranscriptPrimaryLine $writer.ToString() $expected $Code $Reason $failure.BootstrapCode $details
 Check-R11 ($primaryLine -ceq $expected -and $expected -cmatch '^[\x20-\x7E]+$') 'Final ASCII line differs'
 if($Code -ceq 'RB_PREFLIGHT_BOOTSTRAP' -and -not$script:transcriptMutationChecks){
  Assert-R11TranscriptMutations $writer.ToString() $expected $Code $Reason $failure.BootstrapCode $details
  $script:transcriptMutationChecks=$true
 }
 $path=Join-Path $InstallRoot ('DevourInstallLogs\'+$id+'.json');$record=Read-DevourInstallAttempt $id
 Check-R11 ($record.code -ceq $Code -and $record.Reason -eq $Reason -and (Get-Acl $path).AreAccessRulesProtected) 'Protected log lost primary'
 foreach($result in $Results){Check-R11 ($record.SecondaryResults -ccontains $result) 'Protected log lost separate secondary'}
 $decoded=(& $decoder --decode-attempt $path|Out-String).Trim();$suffix=if($Reason){'/'+$failure.BootstrapCode}else{''}
 Check-R11 ($LASTEXITCODE -eq 0 -and $decoded -ceq ($Code+$suffix)) 'Native MSI decode lost primary'
 Write-Output ('R11 PRIMARY WINS PASS '+$Code+'; '+($Results -join ',')+'; '+$expected)
}
$receipt=Get-DevourPreparedPath
foreach($code in @('RB_AGENT_IMAGE_ACCESS','RB_AGENT_ADMISSION','RB_AGENT_START_FAILED')){
 foreach($fault in @('receipt','scratch','both')){
  $InstallAttemptId=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'));Write-DevourPendingInstallAttempt $InstallAttemptId
  $script:primaryCode=$code;$script:refuseScratch=$fault -cin @('scratch','both');$script:stopCount=0;$script:captureCount=0
  $doc=[ordered]@{magic='RBPREP2';phase='Prepared';bootstrap_reason=0;root=$InstallRoot;agent=(Join-Path $InstallRoot 'synthetic-agent-not-executed');agent_sha256=('a'*64);policy='retained synthetic policy';values=@{epoch=7;floor=19;EnableOpenVpn=@{value=0}}}
  Write-DevourPreparedReceipt $doc;$before=[IO.File]::ReadAllBytes($receipt)
  $script:prepared=[pscustomobject]@{Document=($doc|ConvertTo-Json -Depth 10|ConvertFrom-Json);Values=@{};Policy=@{}}
  $held=$null
  if($fault -cin @('receipt','both')){$held=[IO.FileStream]::new($receipt,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)}
  try {try {Resume-DevourPreparedRelocation|Out-Null;throw 'TEST accepted'}catch{$actual=$_}}finally{if($held){$held.Dispose()}}
  Check-R11 ($script:stopCount -eq 2) 'Prepared completion or failed-publication stop barrier was bypassed'
  Check-R11 ($script:captureCount -eq 1) 'Double-fault completion did not preserve its one pre-stop capture'
  $results=@();if($fault -cin @('receipt','both')){
   $results+='ReceiptWriteFailed'
   Check-R11 ([Convert]::ToBase64String([IO.File]::ReadAllBytes($receipt)) -ceq [Convert]::ToBase64String($before)) 'Failed native publication changed authenticated receipt bytes'
  }else{$results+='ReceiptWriteSucceeded';Check-R11 (([IO.File]::ReadAllText($receipt)|ConvertFrom-Json).phase -ceq 'StartFailed') 'Saved failed phase lost'}
  $results+= $(if($script:refuseScratch){'ScratchCleanupRefused'}else{'ScratchCleanupSucceeded'})
  if($script:refuseScratch){Check-R11 ([IO.File]::Exists((Join-Path $script:lastScratch '.bootstrap-preflight-v1.json'))) 'Refusing remover deleted unproven record'}
  Check-Reporting $actual $code 15 $results
 }
}
$InstallAttemptId=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'));Write-DevourPendingInstallAttempt $InstallAttemptId
$script:primaryCode='';$script:refuseScratch=$true
try {Invoke-DevourPreflightAttempt {$error=New-DevourInstallException -Code 'RB_PREFLIGHT_BOOTSTRAP';$error.Data['BootstrapReason']=15;throw $error};throw 'TEST accepted'}catch{$actual=$_}
Check-Reporting $actual 'RB_PREFLIGHT_BOOTSTRAP' 15 @('ScratchCleanupRefused')
# Cleanup failure alone is still fail-closed; no successful result is returned.
$InstallAttemptId=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'));Write-DevourPendingInstallAttempt $InstallAttemptId
try {Invoke-DevourPreflightAttempt {};throw 'TEST accepted'}catch{$actual=$_}
Check-Reporting $actual 'RB_PREFLIGHT_SCRATCH' 0 @('ScratchCleanupRefused')
# Completed receipt write failure alone: same production writer, blocked rename.
$InstallAttemptId=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'));Write-DevourPendingInstallAttempt $InstallAttemptId
$script:refuseScratch=$false;$script:stopCount=0;$script:captureCount=0;$doc.phase='Prepared';Write-DevourPreparedReceipt $doc
$before=[Convert]::ToBase64String([IO.File]::ReadAllBytes($receipt));$script:prepared.Document.phase='Prepared'
$held=[IO.FileStream]::new($receipt,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {try {Resume-DevourPreparedRelocation|Out-Null;throw 'TEST accepted'}catch{$actual=$_}}finally{$held.Dispose()}
Check-R11 ([Convert]::ToBase64String([IO.File]::ReadAllBytes($receipt)) -ceq $before) 'Sole native receipt failure reset state'
Check-R11 ($script:captureCount -eq 1 -and $script:stopCount -eq 1) ('Final receipt failure lost its capture or initial stopped-service barrier: capture='+$script:captureCount+' stop='+$script:stopCount)
Check-Reporting $actual 'RB_CUTOVER_RECEIPT' 0 @('ScratchCleanupSucceeded')
foreach($generic in @('RB_PROVISION_FAILED','RB_INSTALL_FAILED')){
 $InstallAttemptId=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'));Write-DevourPendingInstallAttempt $InstallAttemptId
 $inner=New-DevourInstallException -Code $generic;$inner.Data['BootstrapReason']=15
 try {Invoke-DevourCutoverStage 'RB_OPENVPN_CANDIDATE' {throw $inner}}catch{$actual=$_}
 Check-Reporting $actual 'RB_OPENVPN_CANDIDATE' 15 @()
}
# Reach the ACTUAL contextual manifest parse catch after synthetic pin admission;
# parsing really fails, then its structured generic must become candidate code.
$PinnedOpenVpnInstallerName='OpenVPN-synthetic-never-run.msi';$PinnedOpenVpnInstallerBytes=1;$PinnedOpenVpnInstallerSha256='a'*64;$PinnedOpenVpnSignerThumbprint='synthetic'
$PinnedOpenVpnLicenseBytes=1;$PinnedOpenVpnLicenseSha256='b'*64
function Retain-DevourPrivilegedInput {param($Path) Check-R11 ($Path.StartsWith($InstallRoot)) 'Manifest fixture escaped'}
function Assert-PinnedOpenVpnFile {param($Path,$ExpectedBytes,$ExpectedSha256,$ExpectedSignerThumbprint) Retain-DevourPrivilegedInput $Path}
$installer=Join-Path $InstallRoot $PinnedOpenVpnInstallerName;$manifest=Join-Path $InstallRoot 'openvpn.manifest.json'
[IO.File]::WriteAllText($installer,'synthetic inert bytes');[IO.File]::WriteAllText((Join-Path $InstallRoot 'openvpn-license.txt'),'synthetic license');[IO.File]::WriteAllText($manifest,'{invalid JSON')
$InstallAttemptId=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'));Write-DevourPendingInstallAttempt $InstallAttemptId
try {Invoke-DevourCutoverStage 'RB_OPENVPN_CANDIDATE' {Test-OpenVpnBundle $installer $manifest};throw 'TEST accepted'}catch{$actual=$_}
Check-Reporting $actual 'RB_OPENVPN_CANDIDATE' 0 @()
Check-R11 $script:transcriptMutationChecks 'Bootstrap transcript negative controls were not executed'
Write-Output 'R11 combined faults: real atomic writer rename failure + production scratch refusal, all reporting sinks PASS. No SCM/WFP/registry/installed paths.'
