param([Parameter(Mandatory)][string]$SourceDirectory,[string]$HelperDirectory='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$path=Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1'
. $path
function Check-Details([bool]$Condition,[string]$Message){if(-not $Condition){throw $Message}}
$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$parseErrors)
Check-Details ($parseErrors.Count -eq 0) 'Diagnostics source parse failed'
# Load only exact already-built helper bytes pinned by its generated loader.
# The source-tree bootstrap intentionally has no sibling DLL/loader. Invoke
# ONLY pure MergeMetadata; all native/file IO below stays in-memory fake.
if(-not $HelperDirectory){$HelperDirectory=Join-Path $SourceDirectory 'out/build/desktop-windows-release/installer-native'}
$fixtureHelper=$HelperDirectory
$fixtureLoader=Join-Path $fixtureHelper 'devour-installer-native.ps1'
$fixturePin=[regex]::Match([IO.File]::ReadAllText($fixtureLoader),"DevourInstallerNativeExpectedSha256='([a-f0-9]{64})'")
Check-Details $fixturePin.Success 'Built fixture loader has no immutable helper pin'
$fixtureBytes=[IO.File]::ReadAllBytes((Join-Path $fixtureHelper 'DevourInstallerNative.dll'))
$fixtureSha=[Security.Cryptography.SHA256]::Create()
try{$fixtureHash=[BitConverter]::ToString($fixtureSha.ComputeHash($fixtureBytes)).Replace('-','').ToLowerInvariant()}finally{$fixtureSha.Dispose()}
Check-Details ($fixtureHash -ceq $fixturePin.Groups[1].Value) 'Built fixture helper differs from its exact generated loader pin'
[void][Reflection.Assembly]::Load($fixtureBytes)
function Initialize-DevourInstallerNative {}
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
public static class DevourInstallLogFake {
 static readonly Dictionary<string,string> Records=new Dictionary<string,string>();
 public static Func<string,string,string> Merge;
 public static string Read(string id){string value;return Records.TryGetValue(id,out value)?value:null;}
 public static string Write(string id,string json){return Freeze(id,json);}
 public static string Freeze(string id,string json){
  string old=Read(id);
  if(old!=null&&old.IndexOf("\"state\":\"TERMINAL\"",StringComparison.Ordinal)>=0){
   if(json.IndexOf("\"state\":\"PENDING\"",StringComparison.Ordinal)>=0||old.Split('\n')[0]==json)return old;
   throw new InvalidOperationException("Terminal primary conflict");
  }
  Records[id]=json;return json;
 }
 public static string Append(string id,string json){string value=Merge(Read(id)??"",json);Records[id]=value;return value;}
}
'@
# WinPS 5.1 Add-Type does not automatically reference an earlier in-memory
# dynamic assembly. Bind the actual production pure method on the same test
# thread, without a second native implementation or file-based assembly.
[DevourInstallLogFake]::Merge={param($old,$next)[DevourInstallLogNative]::MergeMetadata($old,$next)}
foreach($name in @('Read-DevourInstallAttempt','Write-DevourPendingInstallAttempt','Save-DevourAttemptPrimary','Write-DevourStableInstallFailure')){
    $function=$ast.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$false)
    Check-Details ($null -ne $function) ('Missing production function '+$name)
    . ([scriptblock]::Create($function.Extent.Text.Replace('[DevourInstallLogNative]::','[DevourInstallLogFake]::')))
}
$id=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'))
Write-DevourPendingInstallAttempt $id
Set-DevourInstallFailureStep -Step 'Preflight.ValidatePreparedReceipt'
function Invoke-SyntheticNativeFailure {
    $inner=[ComponentModel.Win32Exception]::new(5,'Отказ доступа; password="synthetic-private-value"; Authorization: Bearer synthetic-private-bearer')
    throw [InvalidOperationException]::new('System error wrapper',$inner)
}
try {Invoke-SyntheticNativeFailure}catch{$first=$_}
[void](Initialize-DevourPrimaryFailure $first 'RB_CUTOVER_PREFLIGHT' -Primary)
$record=Read-DevourInstallAttempt $id
Check-Details ($record.Code -ceq 'RB_CUTOVER_PREFLIGHT' -and $record.Reason -eq 0) 'Primary pair changed'
Check-Details ($record.FailureDetails.step -ceq 'Preflight.ValidatePreparedReceipt') 'Precise first stage lost'
Check-Details ($record.FailureDetails.exception_type -ceq 'System.ComponentModel.Win32Exception' -and $record.FailureDetails.native_error -eq 5) 'Underlying native error lost'
Check-Details ($record.FailureDetails.message -like '*Отказ доступа*') 'Original localized exception lost'
Check-Details ($record.FailureDetails.source_file -ceq 'WindowsInstallFailureDetailsTests.ps1' -and $record.FailureDetails.source_line -gt 0) 'ErrorRecord source filename/line lost'
$raw=[DevourInstallLogFake]::Read($id)
Check-Details ($raw -notmatch 'synthetic-private-value|synthetic-private-bearer') 'Common credential values leaked'
$originalDetails=$first.Exception.Data['DevourFailureDetailsV1']
$wrapped=New-DevourInstallException -Code 'RB_INSTALL_FAILED' -SourceFailure $first -ContextMessage 'System error'
Set-DevourInstallFailureStep -Step 'Wrapper.FinalReporting'
try {Throw-DevourPrimaryFailure -Primary $wrapped -Secondary ([Exception]::new('secondary cleanup failed'))}catch{$outgoing=$_}
Check-Details ($outgoing.Exception.Data['DevourFailureDetailsV1'] -ceq $originalDetails) 'Wrapping or secondary replaced origin'
$writer=[IO.StringWriter]::new();$previous=[Console]::Out
try {[Console]::SetOut($writer);Write-DevourStableInstallFailure $outgoing $id}finally{[Console]::SetOut($previous)}
Check-Details ($writer.ToString() -match '^RB_CUTOVER_PREFLIGHT: ' -and $writer.ToString() -notmatch 'Отказ|synthetic-private|Win32Exception|Preflight.ValidatePreparedReceipt') 'Raw detail reached stdout'
$firstHeader=([DevourInstallLogFake]::Read($id) -split "`n")[0]
Check-Details ($firstHeader -ceq '{"magic":"RBINSTALLRESULT1","state":"TERMINAL","code":"RB_CUTOVER_PREFLIGHT","bootstrap_reason":0}') 'Canonical first line changed'
# A fresh parent scope receives only a generic child-exit error. The protected
# record must restore its first origin, not manufacture details from that error.
[void](Start-DevourInstallAttempt $id)
$parent=Get-DevourFirstInstallFailure ([Exception]::new('System error')) $id
Check-Details ($parent.Data['DevourFailureDetailsV1'] -ceq $originalDetails) 'Parent import lost child origin'
$writer=[IO.StringWriter]::new();$previous=[Console]::Out
try {[Console]::SetOut($writer);Write-DevourStableInstallFailure $parent $id}finally{[Console]::SetOut($previous)}
$after=[DevourInstallLogFake]::Read($id)
Check-Details ((@($after -split "`n"|Where-Object {$_ -like '*"failure_details":*'})).Count -eq 1) 'Repeated reporting appended a second origin'
Check-Details ((Read-DevourInstallAttempt $id).FailureDetails.message -like '*Отказ доступа*') 'Repeated reporting overwrote native origin'
# Exercise the exact failure class missed by the earlier fixture: a property of
# a never-initialized script variable under StrictMode, with no helper seeding.
$strictId=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'));Write-DevourPendingInstallAttempt $strictId
Set-DevourInstallFailureStep -Step 'Preflight.HoldCount'
try {$null=$script:DevourFailureDetailsNeverInitialized.Count}catch{$strictFailure=$_}
[void](Initialize-DevourPrimaryFailure $strictFailure 'RB_PROVISION_FAILED' -Primary)
$strictRecord=Read-DevourInstallAttempt $strictId
Check-Details ($strictRecord.FailureDetails.step -ceq 'Preflight.HoldCount' -and $strictRecord.FailureDetails.error_id -match 'VariableIsUndefined' -and $strictRecord.FailureDetails.source_line -gt 0) 'StrictMode origin collapsed into generic wrapper'
# Native metadata admission uses UTF-8 bytes, not UTF-16 character counts.
$oversized='{"magic":"RBINSTALLAUX1","result":"'+('я'*2100)+'"}'
$refused=$false;try {[void][DevourInstallLogNative]::MergeMetadata($firstHeader,$oversized)}catch{$refused=$true}
Check-Details $refused 'Native metadata admitted more than 4096 UTF-8 bytes'
$changedOrigin='{"magic":"RBINSTALLAUX1","failure_details":{"step":"Later"}}'
Check-Details ([DevourInstallLogNative]::MergeMetadata($after,$changedOrigin) -ceq $after) 'Native metadata replaced first origin'
$huge=[Exception]::new(('я'*1800)+' password=synthetic-tail-secret')
Initialize-DevourInstallFailureDetails $huge
Check-Details ([Text.Encoding]::UTF8.GetByteCount($huge.Data['DevourFailureDetailsV1']) -le 2048) 'Detail byte bound exceeded'
Write-Output 'Protected failure details: first origin, native error, strict-mode source, secret redaction, wrapper/parent preservation, canonical primary and UTF-8 bounds PASS. In-memory IO only.'
