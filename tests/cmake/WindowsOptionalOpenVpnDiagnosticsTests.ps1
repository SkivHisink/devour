param([Parameter(Mandatory)][string]$SourceDirectory,[Parameter(Mandatory)][string]$HelperDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$path=Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1'
. $path
. (Join-Path $SourceDirectory 'tests/helpers/WindowsInstallerNativeFixture.ps1')
$null=Import-DevourInstallerNativeFixture $HelperDirectory
function Initialize-DevourInstallerNative {}
function Check([bool]$Condition,[string]$Message){if(-not $Condition){throw $Message}}
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Diagnostics parse failed'
# Use the built native helper only for its pure metadata merge policy. All log
# IO is replaced with this in-memory fake before the result writer executes.
Initialize-DevourInstallLogNative
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
public static class DevourOptionalLogFake {
 static readonly Dictionary<string,string> Records=new Dictionary<string,string>();
 public static Func<string,string,string> Merge;
 public static Func<string,string,bool,string> Transition;
 public static string Read(string id){string value;return Records.TryGetValue(id,out value)?value:null;}
 public static string Write(string id,string json){Records[id]=json;return json;}
 public static string Append(string id,string json){var result=Merge(Read(id)??"",json);Records[id]=result;return result;}
 public static string CommitSuccess(string id){var result=Transition(Read(id)??"","{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"TERMINAL\",\"code\":\"RB_INSTALL_OK\",\"bootstrap_reason\":0}",true);Records[id]=result;return result;}
}
'@
[DevourOptionalLogFake]::Merge={param($old,$next)[DevourInstallLogNative]::MergeMetadata($old,$next)}
[DevourOptionalLogFake]::Transition={param($old,$next,$required)[DevourInstallLogNative]::MergeResult($old,$next,$required)}
foreach($name in @('Read-DevourInstallAttempt','Write-DevourOptionalOpenVpnResult','Write-DevourCommittedInstallSuccess')){
    $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Check ([bool]$node) ('Missing function '+$name)
    . ([scriptblock]::Create($node.Extent.Text.Replace('[DevourInstallLogNative]::','[DevourOptionalLogFake]::')))
}
function Initialize-DevourInstallLogNative {}
$text='RB_OPENVPN_SETUP: driver failed; password=synthetic-private-value'
$hex=[BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($text)).Replace('-','')
$decoded=Get-DevourOpenVpnSetupFailureReason $hex
Check ($decoded -like '*driver failed*' -and $decoded -notlike '*synthetic-private-value*') 'Setup reason was lost or not redacted'
foreach($invalid in @('1','0g',('aa'*601),'ff')){
    Check ((Get-DevourOpenVpnSetupFailureReason $invalid) -like 'RB_OPENVPN_SETUP: Invalid*') 'Malformed setup metadata did not disable only its component'
}
$id=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'))
$script:DevourOptionalOpenVpnRecord=$null;$script:OpenVpnUnavailableReason=''
[void][DevourOptionalLogFake]::Write($id,'{"magic":"RBINSTALLRESULT1","state":"PENDING"}')
Set-DevourInstallFailureStep -Step 'OpenVPN.AdapterIdentity'
try {throw [InvalidOperationException]::new('driver identity mismatch password=synthetic-private-value')}catch{$source=$_}
Initialize-DevourInstallFailureDetails $source
Set-DevourOptionalOpenVpnFailure -Failure $source -Stage 'PreflightRuntime'
$first=$script:DevourOptionalOpenVpnRecord
Check ($script:OpenVpnUnavailableReason -ceq 'component_unavailable') 'Public reason escaped the fixed component classifier'
Check (-not $script:DevourAttemptPrimary -and (Read-DevourInstallAttempt $id).State -ceq 'PENDING') 'Optional diagnostic terminalized the core attempt'
$details=($first|ConvertFrom-Json).optional_component_failure
Check ($details.message -like '*driver identity mismatch*' -and $details.message -notlike '*synthetic-private-value*') 'Protected reason lost its detail or leaked a credential'
Check ($details.source_file -ceq 'WindowsOptionalOpenVpnDiagnosticsTests.ps1' -and $details.source_line -gt 0) 'Optional origin source was not retained'
Set-DevourOptionalOpenVpnFailure -Failure ([Exception]::new('later failure')) -Stage 'PublicationValues'
Check ($script:DevourOptionalOpenVpnRecord -ceq $first) 'Later optional error replaced the original cause'
Write-DevourOptionalOpenVpnResult -AttemptId $id -CoreFailed
Check ((Read-DevourInstallAttempt $id).State -ceq 'PENDING') 'Failure trap falsely recorded core success'
Write-DevourOptionalOpenVpnResult -AttemptId $id
$queued=[DevourOptionalLogFake]::Read($id)
Check ((Read-DevourInstallAttempt $id).State -ceq 'PENDING' -and $queued.Contains('optional_component_failure')) 'Deferred optional result prematurely published core success or lost its pending reason'
Write-DevourCommittedInstallSuccess -AttemptId $id
$result=[DevourOptionalLogFake]::Read($id)
Check ((Read-DevourInstallAttempt $id).Code -ceq 'RB_INSTALL_OK' -and $result.Contains('optional_component_failure')) 'Committed core lost its success or optional details'
Check ([DevourInstallLogNative]::MergeMetadata(($result -split "`n")[0],$first).Contains('optional_component_failure')) 'Native policy refused committed core success with optional details'
$badSuccess=$false
try {[void][DevourInstallLogNative]::MergeMetadata('{"magic":"RBINSTALLRESULT1","state":"TERMINAL","code":"RB_INSTALL_OK","bootstrap_reason":9}',$first)}catch{$badSuccess=$true}
Check $badSuccess 'Native success admitted a nonzero bootstrap failure reason'
Check ($result -notmatch 'synthetic-private-value') 'Protected optional diagnostic leaked credential value'
$failedId=[Guid]::NewGuid().ToString('D')
$terminal='{"magic":"RBINSTALLRESULT1","state":"TERMINAL","code":"RB_PREFLIGHT_BOOTSTRAP","bootstrap_reason":9}'
[void][DevourOptionalLogFake]::Write($failedId,$terminal)
Write-DevourOptionalOpenVpnResult -AttemptId $failedId -CoreFailed
Check (([DevourOptionalLogFake]::Read($failedId) -split "`n")[0] -ceq $terminal) 'Optional metadata replaced a genuine core terminal failure'
Write-Output 'PASS optional diagnostic hex bounds/redaction, exact source, first cause, deferred core success and immutable core failure; in-memory IO only.'
