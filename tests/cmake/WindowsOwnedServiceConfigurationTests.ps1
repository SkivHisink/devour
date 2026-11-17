param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
function Check([bool]$Ok,[string]$Why){if(-not$Ok){throw $Why}}
function Refuses([scriptblock]$Action,[string]$Why){$caught=$false;try{&$Action}catch{$caught=$true};Check $caught $Why}
# Compile and execute managed validation only. Capture/Restore methods
# are deliberately never called: no real SCM, service, registry or file IO.
Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/installer-native/ServiceStatusReadOnly.cs')))
$snapshot=[DevourOwnedServiceSnapshot]::new();$snapshot.Dependencies=@('BFE','Nsi','Tcpip');$snapshot.ResetPeriod=86400
$snapshot.RebootMessage='';$snapshot.Command='';$snapshot.ActionTypes=@(1,1,1);$snapshot.ActionDelays=@(5000,15000,60000);$snapshot.FailureOnNonCrash=$true
[DevourOwnedServiceConfiguration]::Validate($snapshot)
$snapshot.Dependencies=@();$snapshot.ActionTypes=@();$snapshot.ActionDelays=@();[DevourOwnedServiceConfiguration]::Validate($snapshot)
$snapshot.ActionTypes=@(1);Refuses {[DevourOwnedServiceConfiguration]::Validate($snapshot)} 'Mismatched recovery action/delay arrays accepted'
$snapshot.ActionDelays=@(1);$snapshot.ActionTypes=@(4);Refuses {[DevourOwnedServiceConfiguration]::Validate($snapshot)} 'Unsupported SCM recovery action accepted'
$snapshot.ActionTypes=@(1);$snapshot.Dependencies=@(('BFE'+[char]0+'Foreign'));Refuses {[DevourOwnedServiceConfiguration]::Validate($snapshot)} 'Embedded NUL dependency accepted'
$snapshot.Dependencies=@('BFE');$snapshot.Command='x'*32768;Refuses {[DevourOwnedServiceConfiguration]::Validate($snapshot)} 'Unbounded SCM recovery command accepted'
Write-Output 'Owned service configuration PASS: managed native-helper compilation and bounded rollback configuration admission only'
