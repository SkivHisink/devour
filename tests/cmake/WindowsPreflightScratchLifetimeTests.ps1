[CmdletBinding()]
param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# Actual product control flow, with only native/filesystem boundary fakes.
# No native DLL, registry, scheduled task, service or filesystem mutation.
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
if($errors.Count){throw 'Provisioner did not parse.'}
foreach($name in @('Assert-DevourPrivilegedPathChain','Retain-DevourPrivilegedInput','Invoke-DevourPreflightAttempt','Invoke-DevourRetainedNativeCommand','Invoke-DevourBoundedCommand')){
 $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
 if(-not$node){throw "Product function missing: $name"}
 . ([scriptblock]::Create($node.Extent.Text))
}
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$processSource=Get-Content -LiteralPath (Join-Path $SourceDirectory 'packaging/windows/installer-native/InstallerProcess.cs') -Raw
$classifierStart=$processSource.IndexOf(' public static string FileArgumentPath(',[StringComparison]::Ordinal)
$classifierEnd=$processSource.IndexOf(' static bool RetainForChild(', $classifierStart,[StringComparison]::Ordinal)
if($classifierStart -lt 0 -or $classifierEnd -le $classifierStart){throw 'Actual native argument classifier is missing.'}
$classifierSource=$processSource.Substring($classifierStart,$classifierEnd-$classifierStart)
Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Collections.Generic;
using System.Security.AccessControl;
public sealed class PreflightScratchTestLease : IDisposable {
 public string Path; public bool Directory; public int DisposeCount;
 public PreflightScratchTestLease(string path,bool directory){Path=path;Directory=directory;}
 public void Dispose(){DisposeCount++;}
}
public sealed class PreflightScratchCommandResult {
 public bool TimedOut; public bool Truncated=false; public int ExitCode=0; public string Output="RB_BOOT_OK";
}
public static class DevourInstallLogNative {public static string JoinedDomainAdministratorsSid {get{return "";}}}
public static class DevourInstallerProcess {
$classifierSource
 public static int Calls=0; public static bool NextTimedOut=false; public static int NextExitCode=0; public static string[] LastArguments; public static string[] LiveInputPaths;
 public static PreflightScratchCommandResult RunRetained(string exe,string[] args,int timeout,int max,string loader,string loaderHash,string nativeHash,string debt,string attempt,bool mutated,Microsoft.Win32.SafeHandles.SafeFileHandle[] handles){
  Calls++;LastArguments=(string[])args.Clone();LiveInputPaths=DevourPrivilegedPathNative.Holds.FindAll(h=>h.DisposeCount==0).ConvertAll(h=>h.Path).ToArray();return new PreflightScratchCommandResult{TimedOut=NextTimedOut,ExitCode=NextExitCode};
 }
}
public static class DevourPrivilegedPathNative {
 public static readonly List<PreflightScratchTestLease> Holds=new List<PreflightScratchTestLease>();
 public static PreflightScratchTestLease Hold(string path,bool directory){var h=new PreflightScratchTestLease(path,directory);Holds.Add(h);return h;}
 public static byte[] Security(IDisposable held){var d=new RawSecurityDescriptor("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)");var bytes=new byte[d.BinaryLength];d.GetBinaryForm(bytes,0);return bytes;}
 public static bool IsImmutableVolumeRoot(string path,IDisposable held){return path.Length<=3;}
}
"@
function Assert-True {param([bool]$Value,[string]$Message);if(-not$Value){throw $Message}}
function Initialize-DevourPrivilegedPathNative {}
function Initialize-DevourInstallerNative {}
function Wait-DevourPendingNativeCommands {
 $Script:WaitCalls++
 if($Script:BlockPostWait -and $Script:WaitCalls -eq 2){$Script:DevourNativeOperationPending=$true;throw [TimeoutException]::new('fixture native host still pending')}
}
function Complete-DevourNativeOperation {
 param($Result)
 # This fixture owns handle lifetimes only. The CL1 regression suite runs the
 # product completion proof with real kernel identities/retained native work.
 Assert-True ($null -ne $Result -and -not$Result.TimedOut) 'Completed-command boundary received pending work'
 Wait-DevourPendingNativeCommands
}
function Get-DevourInstallerDependencyPath {param([string]$Leaf);return ('C:\Program Files\Devour\'+$Leaf)}
function Get-DevourNativeOperationDebtPath {return 'C:\ProgramData\DevourAgent-unit\native-ops\debt.json'}
function Get-FileHash {param([string]$LiteralPath);return [pscustomobject]@{Hash=('a'*64)}}
$InstallAttemptId='00000000-0000-4000-8000-000000000001'
$Script:DevourInstallerNativeExpectedSha256='b'*64

function Test-Path {param([string]$LiteralPath);return $true}
function Test-DevourPrivilegedPathAcl {param($OwnerSid,$Rules,$StrictDirectory,$ImmutableVolumeRoot);return $true}
function Hold-DevourPrivilegedFile {param([string]$Path);return ,([DevourPrivilegedPathNative]::Hold($Path,$false))}
function Set-DevourInstallFailureStep {param([string]$Step);$Script:DevourInstallFailureStep=$Step}
function Invoke-DevourCutoverStage {param([string]$Code,[scriptblock]$Action);&$Action}
function New-DevourPreflightScratch {return [pscustomobject]@{Path='C:\ProgramData\DevourPreflight-unit\nonce';Identity='fixture-object-id'}}
function Remove-DevourPreflightScratch {
 param($Scratch)
 Assert-True ($Scratch.Identity -ceq 'fixture-object-id') 'Scratch identity was lost.'
 $Script:RemoveCalls++
 foreach($held in $Script:Marked){Assert-True ($held.DisposeCount -eq 1) 'Scratch removal ran while own nonce leases were still held, or a lease was double disposed.'}
 Assert-True ($Script:Package.DisposeCount -eq 0) 'Package authority was released before scratch deletion.'
 if($Script:FailRemove){throw [IO.IOException]::new('fixture secondary cleanup refusal')}
}
$InstallRoot='C:\ProgramData\DevourAgent-unit'
function Reset-Case {
 [DevourPrivilegedPathNative]::Holds.Clear()
 $Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
 $Script:Package=[DevourPrivilegedPathNative]::Hold('C:\Program Files\Devour\provision-agent.ps1',$false)
 $Script:PrivilegedPathHandles.Add($Script:Package)
 $Script:DevourNativeOperationPending=$false
 $Script:RemoveCalls=0;$Script:Marked=@();$Script:FailRemove=$false
 $Script:WaitCalls=0;$Script:BlockPostWait=$false;[DevourInstallerProcess]::Calls=0;[DevourInstallerProcess]::NextTimedOut=$false;[DevourInstallerProcess]::NextExitCode=0
 $Script:DevourPrimaryStageDefault='RB_PROVISION_FAILED'
 Remove-Variable PreflightCreatedNamespaceId -Scope Script -ErrorAction SilentlyContinue
}
function Register-ActualInputs {
 # Repeated rewrites/native calls retain the same nonce file and directory more
 # than once. Every distinct lease must be released; OS ancestors must remain.
 Assert-DevourPrivilegedPathChain ([IO.Path]::GetDirectoryName($Script:PreflightAttemptPath))
 Assert-DevourPrivilegedPathChain ([IO.Path]::GetDirectoryName($Script:PreflightAttemptPath))
 Retain-DevourPrivilegedInput $Script:PreflightAttemptPath
 Retain-DevourPrivilegedInput $Script:PreflightAttemptPath
 Retain-DevourPrivilegedInput 'C:\Program Files\Devour\bin\devour-vpn-agent.exe'
 Retain-DevourPrivilegedInput 'C:\ProgramData\DevourPreflight-unit\another-nonce\.bootstrap-preflight-v1.json'
 $Script:Marked=@($Script:PreflightScratchHandles)
 Assert-True ($Script:Marked.Count -eq 4) 'Exact nonce directory/file leases were not registered for every retain.'
 foreach($held in $Script:Marked){
  Assert-True (($held.Directory -and [StringComparer]::OrdinalIgnoreCase.Equals($held.Path,[IO.Path]::GetDirectoryName($Script:PreflightAttemptPath))) -or
     (-not$held.Directory -and [StringComparer]::OrdinalIgnoreCase.Equals($held.Path,$Script:PreflightAttemptPath))) 'Foreign/package/ancestor handle was registered as nonce scratch.'
 }
}
Reset-Case
Invoke-DevourPreflightAttempt {Register-ActualInputs}
Assert-True ($Script:RemoveCalls -eq 1) 'Successful scratch was not deleted exactly once.'
Assert-True ($Script:PrivilegedPathHandles.Count -gt 1) 'Successful preflight discarded package or ancestor authority.'
foreach($held in [DevourPrivilegedPathNative]::Holds){
 if($Script:Marked -contains $held){Assert-True ($held.DisposeCount -eq 1) 'Nonce lease survived successful deletion.'}
 else{Assert-True ($held.DisposeCount -eq 0) 'Success closed a foreign/package/ancestor lease.'}
}
'PASS actual success: repeated nonce retains close before identity-checked delete; package, executable, ancestors and other nonce stay held'

foreach($secondary in @($false,$true)){
 Reset-Case;$Script:FailRemove=$secondary
 $Script:CasePrimary=New-DevourInstallException -Code 'RB_PREFLIGHT_BOOTSTRAP' -ContextMessage 'fixture original bootstrap failure'
 $Script:CasePrimary.Data['BootstrapReason']=9
 $caught=$null
 try {Invoke-DevourPreflightAttempt {Register-ActualInputs;throw $Script:CasePrimary}}catch{$caught=$_}
 Assert-True ($null -ne $caught) 'Primary action failure disappeared.'
 $failure=Get-DevourInstallFailure $caught
 Assert-True ($failure.Code -ceq 'RB_PREFLIGHT_BOOTSTRAP' -and $failure.BootstrapReason -eq 9) 'Scratch cleanup replaced primary bootstrap code/reason.'
 Assert-True ((Get-DevourPrimaryOrigin $caught).Message -ceq 'fixture original bootstrap failure') 'Primary bootstrap text was replaced.'
 Assert-True ($Script:RemoveCalls -eq 1 -and $Script:Package.DisposeCount -eq 0) 'Failure cleanup deleted wrongly or closed the original package lease.'
 Assert-True ($Script:PrivilegedPathHandles.Count -eq 1 -and [Object]::ReferenceEquals($Script:PrivilegedPathHandles[0],$Script:Package)) 'Failed attempt did not unwind only its own remaining leases.'
 if($secondary){Assert-True ($failure.SecondaryResults -contains 'ScratchCleanupRefused') 'Secondary scratch refusal was not recorded separately.'}
}
'PASS actual failure: original bootstrap reason/text preserved; secondary cleanup is separate; original package authority remains'

Reset-Case
Invoke-DevourPreflightAttempt {Register-ActualInputs;$Script:DevourNativeOperationPending=$true}
Assert-True ($Script:RemoveCalls -eq 0) 'Pending native operation lost its scratch directory.'
foreach($held in [DevourPrivilegedPathNative]::Holds){Assert-True ($held.DisposeCount -eq 0) 'Pending native operation lost an input or ancestor lease.'}
Assert-True ($Script:PrivilegedPathHandles.Count -eq [DevourPrivilegedPathNative]::Holds.Count) 'Pending native leases were removed from retained ownership.'
'PASS actual pending path: no scratch deletion; all nonce/package/native authority remains retained'

# Reproduce the optional fallback: native validation -> republish same document
# -> native validation. Run the real retained+bounded functions, faking only
# the process/IO boundary; the nonce DIR remains held across the rewrite.
Reset-Case
Invoke-DevourPreflightAttempt {
 Register-ActualInputs
 $Script:AllNonceFiles=[Collections.Generic.List[IDisposable]]::new()
 foreach($lease in $Script:PreflightScratchFileHandles){$Script:AllNonceFiles.Add($lease)}
 $first=Invoke-DevourBoundedCommand 'C:\Program Files\Devour\bin\devour-vpn-agent.exe' @('--check-prepared-bootstrap',$Script:PreflightAttemptPath) 30
 Assert-True ($first.ExitCode -eq 0 -and [DevourInstallerProcess]::Calls -eq 1) 'First actual retained validation did not finish.'
 foreach($lease in $Script:AllNonceFiles){Assert-True ($lease.DisposeCount -eq 1) 'First native call left a document FILE lease blocking rewrite.'}
 Assert-True ($Script:PreflightScratchFileHandles.Count -eq 0) 'Completed FILE lease list was not cleared.'
 foreach($lease in $Script:PreflightScratchHandles){Assert-True ($lease.Directory -and $lease.DisposeCount -eq 0) 'Completed native call closed nonce DIR authority or kept FILE authority.'}
 foreach($lease in $Script:PrivilegedPathHandles){Assert-True ($lease.DisposeCount -eq 0) 'Completed native call disposed an unrelated retained authority.'}
 # The writer's sharing check: no exact document file may remain held.
 foreach($lease in [DevourPrivilegedPathNative]::Holds){if(-not$lease.Directory -and $lease.Path -ieq $Script:PreflightAttemptPath){Assert-True ($lease.DisposeCount -eq 1) 'Optional fallback cannot rewrite the existing exact preflight document.'}}
 $second=Invoke-DevourBoundedCommand 'C:\Program Files\Devour\bin\devour-vpn-agent.exe' @('--check-prepared-bootstrap',$Script:PreflightAttemptPath) 30
 Assert-True ($second.ExitCode -eq 0 -and [DevourInstallerProcess]::Calls -eq 2) 'Second actual retained validation did not finish.'
 $Script:Marked=@([DevourPrivilegedPathNative]::Holds|Where-Object {$_.Path -ieq $Script:PreflightAttemptPath -or ($_.Directory -and $_.Path -ieq [IO.Path]::GetDirectoryName($Script:PreflightAttemptPath))})
 foreach($lease in $Script:Marked){if($lease.Directory){Assert-True ($lease.DisposeCount -eq 0) 'Nonce DIR was closed before finalizer.'}else{Assert-True ($lease.DisposeCount -eq 1) 'A document lease survived the second terminal native call.'}}
}
Assert-True ($Script:RemoveCalls -eq 1 -and $Script:Package.DisposeCount -eq 0) 'Two-stage native validation lost package authority or scratch deletion.'
foreach($lease in $Script:Marked){Assert-True ($lease.DisposeCount -eq 1) 'Two-stage native validation double-disposed or retained a nonce lease.'}
'PASS actual retained+bounded terminal path: native -> document rewrite -> native; FILE leases close once, DIR/package/ancestors survive until finalizer'

foreach($postWaitPending in @($false,$true)){
 Reset-Case;$Script:BlockPostWait=$postWaitPending;[DevourInstallerProcess]::NextTimedOut=-not$postWaitPending
 $caught=$null
 try {
  Invoke-DevourPreflightAttempt {
   Register-ActualInputs
   Invoke-DevourBoundedCommand 'C:\Program Files\Devour\bin\devour-vpn-agent.exe' @('--check-prepared-bootstrap',$Script:PreflightAttemptPath) 30
  }
 }catch{$caught=$_}
 Assert-True ($null -ne $caught -and $Script:DevourNativeOperationPending -and [DevourInstallerProcess]::Calls -eq 1) 'Actual bounded timeout/pending did not retain native ownership.'
 Assert-True ($Script:RemoveCalls -eq 0) 'Actual bounded timeout/pending deleted scratch.'
 foreach($lease in [DevourPrivilegedPathNative]::Holds){Assert-True ($lease.DisposeCount -eq 0) 'Actual bounded timeout/pending closed a FILE/DIR/package lease.'}
 Assert-True ($Script:PrivilegedPathHandles.Count -eq [DevourPrivilegedPathNative]::Holds.Count) 'Actual bounded timeout/pending lost a retained lease.'
}
'PASS actual retained+bounded timeout and post-exit pending: FILE/DIR/package/ancestors all remain held; no scratch removal'

# Installed maintenance executables are future publication targets. A terminal
# command must drop its duplicate target lease, even outside preflight scratch.
# Caller-owned/package leases that predate that command remain caller-owned.
foreach($terminalExit in @(0,24)){
 Reset-Case
 $oldLive='C:\ProgramData\DevourAgent\devour-vpn-agent.exe'
 $caller=[DevourPrivilegedPathNative]::Hold($oldLive,$false)
 $Script:PrivilegedPathHandles.Add($caller)
 $before=@($Script:PrivilegedPathHandles)
 [DevourInstallerProcess]::NextExitCode=$terminalExit
 $terminal=Invoke-DevourBoundedCommand $oldLive @('--remove-legacy-owned-wfp-policy') 30
 Assert-True ($terminal.ExitCode -eq $terminalExit -and [DevourInstallerProcess]::Calls -eq 1) 'Known terminal maintenance status was lost.'
 Assert-True ($Script:PrivilegedPathHandles.Count -eq $before.Count) 'Terminal maintenance retained a duplicate installed executable or command-only authority.'
 for($i=0;$i -lt $before.Count;$i++){
  Assert-True ([Object]::ReferenceEquals($Script:PrivilegedPathHandles[$i],$before[$i]) -and $before[$i].DisposeCount -eq 0) 'Terminal maintenance closed a pre-existing caller/package lease.'
 }
 $commandAdded=@([DevourPrivilegedPathNative]::Holds|Where-Object {$before -notcontains $_})
 Assert-True ($commandAdded.Count -gt 1) 'Actual retained command failed to acquire target/dependency/ancestor authority.'
 foreach($lease in $commandAdded){Assert-True ($lease.DisposeCount -eq 1) 'Terminal maintenance left a new target/dependency/ancestor lease locking publication.'}
 $targetLeases=@([DevourPrivilegedPathNative]::Holds|Where-Object {$_.Path -ieq $oldLive})
 Assert-True ($targetLeases.Count -eq 2 -and $caller.DisposeCount -eq 0) 'Installed target was not held by both caller and actual retained native command.'
 # The caller now releases its original scoped lease exactly as publication
 # does. No hidden duplicate remains to cause Win32 ERROR_ACCESS_DENIED/32.
 $caller.Dispose();[void]$Script:PrivilegedPathHandles.Remove($caller)
 foreach($lease in $targetLeases){Assert-True ($lease.DisposeCount -eq 1) 'Installed target remains locked after the caller releases its own lease.'}
 Assert-True ($Script:Package.DisposeCount -eq 0) 'Installed target release discarded immutable package authority.'
}
'PASS actual terminal maintenance: installed target/dependency/ancestor command leases close once; pre-existing caller/package leases preserved; replacement target becomes unlocked'

foreach($postWaitPending in @($false,$true)){
 Reset-Case;$Script:BlockPostWait=$postWaitPending;[DevourInstallerProcess]::NextTimedOut=-not$postWaitPending
 $oldLive='C:\ProgramData\DevourAgent\devour-vpn-agent.exe'
 $caught=$null
 try{Invoke-DevourBoundedCommand $oldLive @('--remove-legacy-owned-wfp-policy') 30}catch{$caught=$_}
 Assert-True ($null -ne $caught -and $Script:DevourNativeOperationPending -and [DevourInstallerProcess]::Calls -eq 1) 'Maintenance timeout/pending lost native ownership.'
 foreach($lease in [DevourPrivilegedPathNative]::Holds){Assert-True ($lease.DisposeCount -eq 0) 'Maintenance timeout/pending released an executable/dependency/ancestor lease.'}
 Assert-True ($Script:PrivilegedPathHandles.Count -eq [DevourPrivilegedPathNative]::Holds.Count) 'Maintenance timeout/pending removed retained authority.'
}
'PASS actual maintenance timeout and post-exit pending: executable/package/dependency/ancestor authority all remains retained'
# sc.exe receives binPath as one quoted argument, while the privilege boundary
# must hold the actual unquoted file path. Invalid path-shaped SCM values are
# ordinary argv, not file-authority input, and must pass through byte-for-byte.
Reset-Case
$scExecutable='C:\Windows\System32\sc.exe'
$serviceBinary='C:\ProgramData\DevourAgent\bin with spaces\DevourVpnAgent.exe'
$quotedBinary='"'+$serviceBinary+'"'
$scArguments=@('create','DevourVpnAgent','binPath=',$quotedBinary,'start=','auto',
 'DisplayName=','"Devour service"','description=','text with "inner" quote',
 ('control'+[char]1+'value'),('nul'+[char]0+'value'),'C:\invalid"path',
 '"C:\invalid\path.exe"suffix','not=a_path')
$scResult=Invoke-DevourBoundedCommand $scExecutable $scArguments 30
Assert-True ($scResult.ExitCode -eq 0 -and [DevourInstallerProcess]::Calls -eq 1) 'SCM-shaped arguments failed before the native process boundary.'
Assert-True ([DevourInstallerProcess]::LastArguments.Count -eq $scArguments.Count) 'SCM arguments were dropped during input admission.'
for($i=0;$i -lt $scArguments.Count;$i++){
 Assert-True ([StringComparer]::Ordinal.Equals([DevourInstallerProcess]::LastArguments[$i],$scArguments[$i])) 'Path normalization changed the argv sent to sc.exe.'
}
Assert-True ([DevourInstallerProcess]::LiveInputPaths -contains $serviceBinary) 'Quoted SCM binPath was not retained by its actual unquoted absolute file path.'
Assert-True ([DevourInstallerProcess]::LiveInputPaths -notcontains $quotedBinary) 'Quoted SCM binPath was retained as a literal quoted filesystem path.'
foreach($bad in $scArguments[10..($scArguments.Count-1)]){
 Assert-True ([DevourInstallerProcess]::LiveInputPaths -notcontains $bad) 'Nonfile or invalid SCM token was admitted as filesystem authority.'
}
Assert-True ($Script:PrivilegedPathHandles.Count -eq 1 -and $Script:Package.DisposeCount -eq 0) 'SCM command failed to release command-only leases or discarded package authority.'
foreach($held in [DevourPrivilegedPathNative]::Holds){if(-not[Object]::ReferenceEquals($held,$Script:Package)){Assert-True ($held.DisposeCount -eq 1) 'SCM command kept a terminal-only input lease.'}}
'PASS actual SCM-shaped native command: quoted spaced binPath held unquoted, original argv unchanged, nonfile/control/invalid tokens never reach PathAPI failure'
'PASS bounded targeted scratch lifetime regression; no machine mutations'
