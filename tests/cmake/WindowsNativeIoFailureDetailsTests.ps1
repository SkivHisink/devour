param([Parameter(Mandatory)][string]$SourceDirectory,[string]$HelperDirectory='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$path=Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1'
. $path
function Check-NativeIo([bool]$Condition,[string]$Message){if(-not $Condition){throw $Message}}
function Initialize-DevourInstallerNative {throw 'Inert diagnostic fixture forbids the production native initializer'}
function Initialize-DevourInstallLogNative {throw 'Inert diagnostic fixture forbids protected native log initialization'}
# This test constructs exceptions and inspects JSON in memory. It never calls
# the native log writer or any filesystem, adapter, service or registry writer.
$script:DevourAttemptId='';$script:DevourAttemptPrimary=$null
$script:DevourAttemptFailureDetails=$null
$script:DevourOptionalOpenVpnRecord=$null;$script:OpenVpnUnavailableReason=''
Set-DevourInstallFailureStep -Step 'Preflight.PrivatePublication'
$target='C:\ProgramData\DevourAgent\.openvpn-recovery-intent-v1.json'
$native=[ComponentModel.Win32Exception]::new(183,'MoveFileExW refused: the target already exists.')
$native.Data['DevourNativeIoPath']=$target
$native.Data['DevourNativeIoOperation']='MoveFileExW'
$io=[IO.IOException]::new('Private publication refused',$native)
$io.Data['DevourNativeIoPath']=$target
$io.Data['DevourNativeIoOperation']='MoveFileExW'
$cleanupTarget='C:\ProgramData\DevourAgent\preflight\publication-attempt.tmp'
# Cleanup annotations deliberately exist only on the primary IOException. The
# diagnostic source is the deeper Win32Exception and must not lose them.
$io.Data['DevourNativeIoCleanupPath']=$cleanupTarget
$io.Data['DevourNativeIoCleanupOperation']='DeleteFileW'
$io.Data['DevourNativeIoCleanupWin32']=[int]5
try {throw [InvalidOperationException]::new('System error wrapper',$io)}catch{$first=$_}
[void](Initialize-DevourPrimaryFailure $first 'RB_CUTOVER_PREFLIGHT')
$frozen=$first.Exception.Data['DevourFailureDetailsV1']
$details=$frozen|ConvertFrom-Json
Check-NativeIo ($details.native_error -eq 183) 'Native error code was dropped through the invocation wrapper'
Check-NativeIo ($details.native_path -ceq $target -and $details.native_operation -ceq 'MoveFileExW') 'Exact native operation or target path was dropped'
Check-NativeIo ($details.native_cleanup_error -eq 5 -and $details.native_cleanup_path -ceq $cleanupTarget -and $details.native_cleanup_operation -ceq 'DeleteFileW') 'The deeper native origin dropped secondary cleanup provenance'
Check-NativeIo ($details.exception_type -ceq 'System.ComponentModel.Win32Exception') 'The deepest concrete native origin was replaced by a generic wrapper'
Check-NativeIo ($details.source_file -ceq 'WindowsNativeIoFailureDetailsTests.ps1' -and $details.source_line -gt 0) 'Native failure lost its script source'

$wrapped=New-DevourInstallException -Code 'RB_INSTALL_FAILED' -SourceFailure $first -ContextMessage 'Later generic wrapper'
$secondary=[ComponentModel.Win32Exception]::new(5,'Later cleanup failure')
$secondary.Data['DevourNativeIoPath']='C:\Unrelated\later.json'
$secondary.Data['DevourNativeIoOperation']='DeleteFileW'
try {Throw-DevourPrimaryFailure -Primary $wrapped -Secondary $secondary}catch{$outgoing=$_}
Check-NativeIo ($outgoing.Exception.Data['DevourFailureDetailsV1'] -ceq $frozen) 'A later native error replaced the frozen original object or code'
$mapped=Get-DevourInstallFailure $outgoing 'RB_INSTALL_FAILED'
Check-NativeIo ($mapped.Code -ceq 'RB_CUTOVER_PREFLIGHT') 'Native metadata changed the immutable public failure pair'

Set-DevourOptionalOpenVpnFailure -Failure $outgoing -Stage 'IntentPublication'
$optionalRaw=$script:DevourOptionalOpenVpnRecord
$optional=($optionalRaw|ConvertFrom-Json).optional_component_failure
Check-NativeIo ($optional.native_error -eq 183 -and $optional.native_path -ceq $target -and $optional.native_operation -ceq 'MoveFileExW') 'Optional boundary dropped the native error, operation or path'
Check-NativeIo ($optional.native_cleanup_error -eq 5 -and $optional.native_cleanup_path -ceq $cleanupTarget -and $optional.native_cleanup_operation -ceq 'DeleteFileW') 'Optional boundary dropped secondary cleanup provenance'
# Public reasons are the fixed ASCII classifier persisted for GUI/native
# readers. Win32 183 and its private object remain in protected JSON above;
# neither a display sentence nor an arbitrary path is a public reason code.
Check-NativeIo ($script:OpenVpnUnavailableReason -ceq 'component_unavailable' -and $script:OpenVpnUnavailableReason -notlike '*ProgramData*' -and $script:OpenVpnUnavailableReason -notlike '*.json*') 'A private native path or noncanonical classifier reached the public component reason'
Check-NativeIo (-not $script:DevourAttemptPrimary) 'Optional diagnostic terminalized a core attempt'
Set-DevourOptionalOpenVpnFailure -Failure $secondary -Stage 'PreparedRuntime'
Check-NativeIo ($script:DevourOptionalOpenVpnRecord -ceq $optionalRaw) 'A later optional error replaced its native first origin'

# A parent can receive only the protected JSON, with no live InnerException.
$script:DevourOptionalOpenVpnRecord=$null;$script:OpenVpnUnavailableReason=''
$imported=[Exception]::new('Child failed')
$imported.Data['DevourFailureDetailsV1']=$frozen
$imported.Data['DevourPrimaryPairV1']=[Tuple[string,int]]::new('RB_CUTOVER_PREFLIGHT',0)
Set-DevourOptionalOpenVpnFailure -Failure $imported -Stage 'IntentAdmission'
$importedOptional=($script:DevourOptionalOpenVpnRecord|ConvertFrom-Json).optional_component_failure
Check-NativeIo ($importedOptional.native_error -eq 183 -and $importedOptional.native_path -ceq $target -and $importedOptional.native_operation -ceq 'MoveFileExW') 'A protected-record import dropped native provenance'
Check-NativeIo ($importedOptional.native_cleanup_error -eq 5 -and $importedOptional.native_cleanup_path -ceq $cleanupTarget -and $importedOptional.native_cleanup_operation -ceq 'DeleteFileW') 'A protected-record import dropped secondary cleanup provenance'
Check-NativeIo ($script:OpenVpnUnavailableReason -ceq 'component_unavailable') 'Protected-record import exposed private native details as a public component reason'

# Some native wrappers annotate only their outer IOException. Its metadata is
# still useful even when the innermost exception supplies the Win32 error code.
$outerOnlyNative=[ComponentModel.Win32Exception]::new(32,'Sharing violation')
$outerOnly=[IO.IOException]::new('Private file open refused',$outerOnlyNative)
$outerOnly.Data['DevourNativeIoPath']='C:\ProgramData\DevourAgent\preflight\held.json'
$outerOnly.Data['DevourNativeIoOperation']='CreateFileW'
$outerDetails=Get-DevourNativeIoFailureDetails $outerOnly
Check-NativeIo ($outerDetails.native_error -eq 32 -and $outerDetails.native_operation -ceq 'CreateFileW' -and $outerDetails.native_path -like '*\held.json') 'Outer native IO annotations were ignored'

$bounded=[ComponentModel.Win32Exception]::new(5,('я'*1800)+' password=synthetic-message-secret')
$bounded.Data['DevourNativeIoPath']='C:\ProgramData\DevourAgent\token=synthetic-path-secret '+('я'*600)+"`r`n"
$bounded.Data['DevourNativeIoOperation']='MoveFileExW'+("`r`n"*40)+('x'*100)
$bounded.Data['DevourNativeIoCleanupPath']='C:\ProgramData\DevourAgent\password=synthetic-cleanup-secret '+('я'*600)+"`r`n"
$bounded.Data['DevourNativeIoCleanupOperation']='DeleteFileW'+("`r`n"*40)+('y'*100)
$bounded.Data['DevourNativeIoCleanupWin32']=[int]32
Initialize-DevourInstallFailureDetails $bounded
$boundedRaw=$bounded.Data['DevourFailureDetailsV1']
$boundedDetails=$boundedRaw|ConvertFrom-Json
Check-NativeIo ($boundedDetails.native_path.Length -le 320 -and $boundedDetails.native_operation.Length -le 64) 'Native diagnostic field bounds were exceeded'
Check-NativeIo ($boundedDetails.native_path -notmatch '[\x00-\x1F\x7F]' -and $boundedDetails.native_operation -cmatch '^[A-Za-z0-9_.:-]+$') 'Native metadata admitted control characters'
Check-NativeIo ($boundedRaw -notmatch 'synthetic-message-secret|synthetic-path-secret|synthetic-cleanup-secret') 'Native metadata leaked a synthetic credential'
Check-NativeIo ([Text.Encoding]::UTF8.GetByteCount($boundedRaw) -le 2048) 'Core native diagnostic exceeded its protected UTF-8 budget'
Check-NativeIo ($boundedDetails.native_error -eq 5 -and $boundedDetails.native_cleanup_error -eq 32 -and $boundedDetails.native_cleanup_operation.Length -le 64 -and $boundedDetails.native_cleanup_path.Length -le 160) 'Bounding diagnostics replaced the primary code or dropped secondary cleanup provenance'
$script:DevourOptionalOpenVpnRecord=$null;$script:OpenVpnUnavailableReason=''
Set-DevourOptionalOpenVpnFailure -Failure $bounded -Stage 'IntentPublication'
$boundedOptionalRaw=$script:DevourOptionalOpenVpnRecord
$boundedOptional=($boundedOptionalRaw|ConvertFrom-Json).optional_component_failure
Check-NativeIo ([Text.Encoding]::UTF8.GetByteCount($boundedOptionalRaw) -le 1600) 'Optional native diagnostic exceeded its protected UTF-8 budget'
Check-NativeIo ($boundedOptional.native_error -eq 5 -and $boundedOptional.native_operation -like 'MoveFileExW*' -and $boundedOptional.native_path.StartsWith('C:\ProgramData\DevourAgent\token=[redacted]',[StringComparison]::Ordinal)) 'Bounding optional diagnostics dropped the native object or code'
Check-NativeIo ($boundedOptional.native_error -eq 5 -and $boundedOptional.native_cleanup_error -eq 32 -and $boundedOptional.native_cleanup_operation -like 'DeleteFileW*' -and $boundedOptional.native_cleanup_path.StartsWith('C:\ProgramData\DevourAgent\password=[redacted]',[StringComparison]::Ordinal)) 'Bounding optional diagnostics replaced the primary code or dropped secondary cleanup provenance'
Check-NativeIo ($boundedOptionalRaw -notmatch 'synthetic-message-secret|synthetic-path-secret|synthetic-cleanup-secret') 'Bounded optional metadata leaked a synthetic credential'
Check-NativeIo ($script:OpenVpnUnavailableReason -ceq 'access_denied') 'Native Win32 5 did not produce the exact public classifier without private diagnostic text'
# The service-specific exit code is an observation of failed startup, while
# the originally frozen public pair remains unchanged across wrappers.
$startFailure=[InvalidOperationException]::new('Synthetic SCM startup failure')
$startFailure.Data['DevourFailureCode']='RB_AGENT_START_FAILED'
$startFailure.Data['DevourObservedServiceBootstrapReason']=[int]12
Initialize-DevourInstallFailureDetails $startFailure
$startDetails=$startFailure.Data['DevourFailureDetailsV1']|ConvertFrom-Json
$startMapped=Get-DevourInstallFailure $startFailure
Check-NativeIo ($startDetails.service_bootstrap_reason -eq 12 -and $startMapped.BootstrapReason -eq 0 -and $startMapped.Code -ceq 'RB_AGENT_START_FAILED') 'SCM observation was omitted or replaced the first failure pair'
# Read the already-built assembly and its immutable pin as test inputs. Never
# execute a loader, compile C#, or initialize protected native state. Only the
# pure exception factories below run, as in the existing commit/rollback tests.
if(-not $HelperDirectory){$HelperDirectory=Join-Path $SourceDirectory 'out/build/desktop-windows-release/installer-native'}
$fixtureHelper=$HelperDirectory
$fixtureLoader=Join-Path $fixtureHelper 'devour-installer-native.ps1'
$fixturePin=[regex]::Match([IO.File]::ReadAllText($fixtureLoader),"DevourInstallerNativeExpectedSha256='([a-f0-9]{64})'")
Check-NativeIo $fixturePin.Success 'Built fixture loader has no immutable assembly pin'
$fixtureNativeBytes=[IO.File]::ReadAllBytes((Join-Path $fixtureHelper 'DevourInstallerNative.dll'))
$fixtureSha=[Security.Cryptography.SHA256]::Create()
try{$fixtureHash=[BitConverter]::ToString($fixtureSha.ComputeHash($fixtureNativeBytes)).Replace('-','').ToLowerInvariant()}finally{$fixtureSha.Dispose()}
Check-NativeIo ($fixtureHash -ceq $fixturePin.Groups[1].Value) 'Built fixture helper differs from its exact loader pin'
[void][Reflection.Assembly]::Load($fixtureNativeBytes)
$flags=[Reflection.BindingFlags]::Static -bor [Reflection.BindingFlags]::NonPublic
$factory=[DevourInstallLogNative].GetMethod('IoFailure',$flags)
Check-NativeIo ($null -ne $factory) 'Production native IO exception factory is missing'
$factoryFailure=$factory.Invoke($null,@('MoveFileExW',$target,[int]183,'Private publication refused'))
Check-NativeIo ($factoryFailure -is [IO.IOException] -and $factoryFailure.InnerException -is [ComponentModel.Win32Exception] -and $factoryFailure.InnerException.NativeErrorCode -eq 183) 'Production IO factory lost its actual Win32 error'
Check-NativeIo ($factoryFailure.Data['DevourNativeIoPath'] -ceq $target -and $factoryFailure.InnerException.Data['DevourNativeIoPath'] -ceq $target -and $factoryFailure.InnerException.Data['DevourNativeIoOperation'] -ceq 'MoveFileExW') 'Production IO factory did not annotate both exception layers'
$policyFailure=$factory.Invoke($null,@('CheckLogPolicy',$target,[int]0,'Unowned log namespace policy refusal'))
Check-NativeIo ($policyFailure.InnerException.NativeErrorCode -eq 0 -and $policyFailure.Message -like '*policy*') 'A policy refusal invented a native Win32 error'
$managedError=[DevourInstallLogNative].GetMethod('ManagedNativeError',$flags)
$sharing=[IO.IOException]::new('Sharing violation',-2147024864)
Check-NativeIo ($managedError.Invoke($null,@($sharing)) -eq 32) 'Managed FileStream failure did not preserve its HRESULT Win32 code'
Write-Output 'PASS native IO first-origin Win32 code/path/operation and secondary cleanup, wrapper and protected-record import, optional isolation, redaction and bounds; in-memory operations only.'
& (Join-Path $PSScriptRoot 'WindowsNativeRecoveryCensusTests.ps1') -SourceDirectory $SourceDirectory
& (Join-Path $PSScriptRoot 'WindowsWfpCleanupFailureDetailsTests.ps1') -SourceDirectory $SourceDirectory
