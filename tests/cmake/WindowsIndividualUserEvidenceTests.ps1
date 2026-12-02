param([Parameter(Mandatory)][string]$SourceDirectory,[Parameter(Mandatory)][string]$HelperDirectory)
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-user-account.ps1')
. (Join-Path $SourceDirectory 'tests/helpers/WindowsInstallerNativeFixture.ps1')
$null=Import-DevourInstallerNativeFixture $HelperDirectory
function Initialize-DevourInstallerNative {}
function Check([bool]$ok,[string]$m){if(-not $ok){throw $m}}
foreach($kind in @('local','domain','entra','group','alias','computer','service','unknown','disabled','missing-profile','retained')){
 $e=[pscustomobject]@{Canonical=$true;Local=($kind -in @('local','disabled'));NormalSamUser=$true;Disabled=($kind -eq 'disabled');NonUser=($kind -in @('group','alias','computer','service'));ProtectedProfile=($kind -ne 'missing-profile');InteractiveUser=($kind -in @('domain','entra'));RetainedUserProof=($kind -eq 'retained')}
 $wanted=$kind -in @('local','domain','entra','retained');Check ((Test-DevourIndividualUserEvidence $e) -eq $wanted) ('Individual-user kind '+$kind)
}
# Actual local read-only OS evidence, works without a reachable DC.
foreach($sid in @('S-1-12-1-0-0-0-0','S-1-5-21-0-2-3-1001','S-1-12-1-4294967296-1-1-1','S-1-12-1-01-1-1-1','S-1-5-32-544')){
 Check (-not (Test-DevourCanonicalIndividualUserSid $sid)) 'Invalid SID admitted by proof reader'
 $caught=$false;try{ConvertFrom-DevourIndividualUserProof ('{"magic":"RBUACCT1","sids":["'+$sid+'"]}')|Out-Null}catch{$caught=$true};Check $caught 'Reader/writer SID discrepancy'
}
Check (Test-DevourCanonicalIndividualUserSid 'S-1-12-1-0-0-1-0') 'Valid Entra zero component refused'
foreach($raw in @('{"MAGIC":"RBUACCT1","sids":["S-1-12-1-1-1-1-1"]}','{"magic":"RBUACCT1","SIDS":[]}','null','{bad json')){
 $caught=$false;try{ConvertFrom-DevourIndividualUserProof $raw|Out-Null}catch{$caught=$_.Exception.Message.StartsWith('RB_ACCOUNT_PROOF_CORRUPT:')};Check $caught 'Exact native schema/ASCII refusal discrepancy'
}
$rows=@(1..255|ForEach-Object {'S-1-12-1-1-1-1-'+$_})
$raw=New-DevourIndividualUserProofText $rows @('S-1-12-1-1-1-1-256')
Check ((ConvertFrom-DevourIndividualUserProof $raw).Count -eq 256) 'Bounded merged proof store refused'
$original=$raw;$caught=$false
try{New-DevourIndividualUserProofText $rows @('S-1-12-1-1-1-1-256','S-1-12-1-1-1-1-257')|Out-Null}catch{$caught=$_.Exception.Message.StartsWith('RB_ACCOUNT_PROOF_CORRUPT:')}
Check ($caught -and $raw -ceq $original) 'Merged overflow must refuse without changing retained authority'
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;$e=Get-DevourIndividualUserEvidence $sid
Check (Test-DevourIndividualUserEvidence $e) 'Real current individual account refused'
Write-Output ('Real current user read-only: local='+$e.Local+' profile='+$e.ProtectedProfile+' interactive='+$e.InteractiveUser+' (SID/name omitted)')
Write-Output 'Individual-user local/domain/Entra/type/profile/offline evidence PASS'
