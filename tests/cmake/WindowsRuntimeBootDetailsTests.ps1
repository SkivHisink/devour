param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check-BootDetail([bool]$Condition,[string]$Message){if(-not $Condition){throw $Message}}
# Metadata admission and first-origin projection only. No service, scheduled
# task, registry, WFP, journal, identity or protected-state operation is invoked.
$now=[datetime]::SpecifyKind([datetime]'2026-10-16T12:00:00',[DateTimeKind]::Utc)
$started=$now.AddSeconds(-10)
$hash='a'*64
function New-BootDetail {
    return [ordered]@{magic='RB_BOOT_DETAIL1';image_sha256=$hash;timestamp_filetime=$now.AddSeconds(-1).ToFileTimeUtc();process_id=1234;object='awg-primary';operation='private-root-initialization';store_error=3;failure_stage=0;win32=5}
}
function Read-BootDetail($Value){
    return ConvertFrom-DevourServiceBootstrapDetail -Json ($Value|ConvertTo-Json -Compress -Depth 3) -ExpectedAgentSha256 $hash -StartedUtc $started -NowUtc $now
}
$valid=Read-BootDetail (New-BootDetail)
Check-BootDetail ($valid -ceq 'RB_BOOT_DETAIL1: object=awg-primary; operation=private-root-initialization; store_error=3; stage=0; Win32=5') 'Fixed runtime branch or actual native error was lost'
$generic=New-BootDetail;$generic.object='UserspaceRecovery';$generic.operation='Recover';$generic.store_error=0;$generic.win32=0
Check-BootDetail ((Read-BootDetail $generic) -like '*object=UserspaceRecovery; operation=Recover;*Win32=0') 'Explicit unavailable native error was replaced'
# Exact public diagnostic shape produced by the real .62 agent, including its
# uppercase native hash and a 64-bit FILETIME rather than a string fixture.
$realJson='{"failure_stage":0,"image_sha256":"BDCD1DA4B2F6EA1CDC8D7CA8208FA2956C1D3E9F1FA0F8D45E1A22663F0B4E99","magic":"RB_BOOT_DETAIL1","object":"WireGuardRecovery","operation":"Recover","process_id":32212,"store_error":0,"timestamp_filetime":134366273967716137,"win32":0}'
$realHash='bdcd1da4b2f6ea1cdc8d7ca8208fa2956c1d3e9f1fa0f8d45e1a22663f0b4e99'
$realTime=[datetime]::FromFileTimeUtc([long]134366273967716137)
foreach($expectedCase in @($realHash,$realHash.ToUpperInvariant())){
    $realDetail=ConvertFrom-DevourServiceBootstrapDetail -Json $realJson -ExpectedAgentSha256 $expectedCase -StartedUtc $realTime.AddSeconds(-1) -NowUtc $realTime.AddSeconds(1)
    Check-BootDetail ($realDetail -ceq 'RB_BOOT_DETAIL1: object=WireGuardRecovery; operation=Recover; store_error=0; stage=0; Win32=0') 'The actual uppercase native image hash or 64-bit FILETIME rejected real startup detail'
}
$upper=New-BootDetail;$upper.image_sha256=$hash.ToUpperInvariant()
Check-BootDetail ((Read-BootDetail $upper) -ceq $valid) 'Equivalent uppercase image hash was rejected'
Check-BootDetail ($null -eq (ConvertFrom-DevourServiceBootstrapDetail -Json $realJson -ExpectedAgentSha256 ('g'*64) -StartedUtc $realTime.AddSeconds(-1) -NowUtc $realTime.AddSeconds(1))) 'Non-hex expected identity was normalized into authority'
foreach($case in @('WrongImage','NonHexImage','PaddedImage','Stale','Future','UnknownObject','UnknownOperation','NativeString','NativeNegative','NativeOverflow','ZeroPid','ExtraField','ArrayImage','MissingField')){
    $value=New-BootDetail
    switch($case){
        WrongImage {$value.image_sha256='b'*64}
        NonHexImage {$value.image_sha256='g'*64}
        PaddedImage {$value.image_sha256=' '+$hash}
        Stale {$value.timestamp_filetime=$started.AddTicks(-1).ToFileTimeUtc()}
        Future {$value.timestamp_filetime=$now.AddSeconds(2).ToFileTimeUtc()}
        UnknownObject {$value.object='untrusted-config-password'}
        UnknownOperation {$value.operation='C:\private\object'}
        NativeString {$value.win32='5'}
        NativeNegative {$value.win32=-1}
        NativeOverflow {$value.win32=[long][uint32]::MaxValue+1}
        ZeroPid {$value.process_id=0}
        ExtraField {$value['secret']='synthetic-never-persist'}
        ArrayImage {$value.image_sha256=@($hash)}
        MissingField {$value.Remove('magic')}
    }
    Check-BootDetail ($null -eq (Read-BootDetail $value)) ('Untrusted or stale metadata admitted: '+$case)
}
$raw=(New-BootDetail)|ConvertTo-Json -Compress
$duplicate=$raw.Substring(0,$raw.Length-1)+',"win32":32}'
Check-BootDetail ($null -eq (ConvertFrom-DevourServiceBootstrapDetail -Json $duplicate -ExpectedAgentSha256 $hash -StartedUtc $started -NowUtc $now)) 'Duplicate native code was admitted'
Check-BootDetail ($null -eq (ConvertFrom-DevourServiceBootstrapDetail -Json ('x'*1025) -ExpectedAgentSha256 $hash -StartedUtc $started -NowUtc $now)) 'Diagnostic metadata byte bound was ignored'

$script:DevourAttemptId='';$script:DevourAttemptPrimary=$null;$script:DevourAttemptFailureDetails=$null
Set-DevourInstallFailureStep 'AgentStart'
$failure=[InvalidOperationException]::new('Synthetic SCM start refusal')
$failure.Data['DevourFailureCode']='RB_AGENT_START_FAILED'
$failure.Data['DevourObservedServiceBootstrapReason']=[int]12
$failure.Data['DevourServiceBootstrapDetail']=$valid
[void](Initialize-DevourPrimaryFailure $failure)
$frozen=$failure.Data['DevourFailureDetailsV1']
$details=$frozen|ConvertFrom-Json
$pair=Get-DevourInstallFailure $failure
Check-BootDetail ($details.service_bootstrap_detail -ceq $valid -and $details.service_bootstrap_reason -eq 12) 'The precise service startup observation did not reach protected failure details'
Check-BootDetail ($pair.Code -ceq 'RB_AGENT_START_FAILED' -and $pair.BootstrapReason -eq 0) 'Service detail replaced the immutable public first failure pair'
$failure.Data['DevourServiceBootstrapDetail']='RB_BOOT_DETAIL1: object=LaterFailure; operation=Recover; store_error=9; stage=9; Win32=9'
Initialize-DevourInstallFailureDetails $failure
Check-BootDetail ($failure.Data['DevourFailureDetailsV1'] -ceq $frozen) 'A later observation replaced the first frozen startup branch'
$unsafe=[Exception]::new('Synthetic failure')
$unsafe.Data['DevourServiceBootstrapDetail']='RB_BOOT_DETAIL1: object=token=synthetic-secret; operation=Recover; store_error=0; stage=0; Win32=0'
Initialize-DevourInstallFailureDetails $unsafe
Check-BootDetail ($unsafe.Data['DevourFailureDetailsV1'] -notmatch 'synthetic-secret') 'Unbounded arbitrary detail reached the protected result'
Check-BootDetail ([Text.Encoding]::UTF8.GetByteCount($frozen) -le 2048) 'Runtime startup details exceeded the protected diagnostic budget'
Write-Output 'PASS bounded fresh pinned runtime startup details, exact branch/Win32, stale/foreign/duplicate rejection, and immutable first failure projection; no OS state operations.'
