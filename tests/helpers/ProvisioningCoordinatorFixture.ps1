param([Alias('SourceDirectory')][string]$R13FixtureSourceDirectory,[string]$R13FixtureProductionDirectory)
$ErrorActionPreference='Stop'
Import-Module Microsoft.PowerShell.Utility;Import-Module Microsoft.PowerShell.Management
# Get-Service normally loads this type; the SCM primitive is fake here.
if(-not('System.ServiceProcess.ServiceControllerStatus' -as [type])){Add-Type -AssemblyName System.ServiceProcess}
if(-not $R13FixtureProductionDirectory){$R13FixtureProductionDirectory=$R13FixtureSourceDirectory}
if([IO.Path]::GetFullPath($R13FixtureProductionDirectory).TrimEnd('\') -ine [IO.Path]::GetFullPath($R13FixtureSourceDirectory).TrimEnd('\')){
 $R13FixtureCopyRoot=[IO.Path]::GetFullPath($R13FixtureProductionDirectory).TrimEnd('\')
 $R13FixtureTempRoot=[IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
 if(-not $R13FixtureCopyRoot.StartsWith($R13FixtureTempRoot+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Mutant production copies must be under local TEMP'}
 $R13FixtureCursor=$R13FixtureCopyRoot
 while($R13FixtureCursor.Length -ge $R13FixtureTempRoot.Length){if(([IO.File]::GetAttributes($R13FixtureCursor) -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Mutant copy reparse refused'};$R13FixtureCursor=[IO.Path]::GetDirectoryName($R13FixtureCursor)}
}
. (Join-Path $R13FixtureProductionDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$originFailures=$null;$script:ProductionAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $R13FixtureProductionDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$originFailures)
if($originFailures.Count){throw 'Production parse'}
$script:FixtureRoot=Join-Path $env:TEMP ('r13-coordinator-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($FixtureRoot)
$script:DataRoot=Join-Path $FixtureRoot 'ProgramData';$script:FilesRoot=Join-Path $FixtureRoot 'ProgramFiles'
foreach($p in @($DataRoot,$FilesRoot)){[void][IO.Directory]::CreateDirectory($p)}
$env:ProgramData=$DataRoot;$env:ProgramW6432=$FilesRoot;$env:ProgramFiles=$FilesRoot
# Project only OS observations, not any coordinator branch/stage/handler.
$script:ProjectedFunctions=@{}
foreach($f in $ProductionAst.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]}){
 $text=$f.Extent.Text
 $replacements=@($f.FindAll({param($n)$n -is [Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Static -and $n.Expression -is [Management.Automation.Language.TypeExpressionAst] -and $n.Expression.TypeName.FullName -cin @('DevourPrivilegedPathNative','DevourServiceStatusReadOnly','DevourOwnedServiceConfiguration')},$true)|Sort-Object {$_.Extent.EndOffset-$_.Extent.StartOffset} -Descending)
 foreach($n in $replacements){$method=$n.Member.Extent.Text;$argsText=@($n.Arguments|ForEach-Object {$_.Extent.Text}) -join ',';$dispatch=if($n.Expression.TypeName.FullName -ceq 'DevourServiceStatusReadOnly'){'Invoke-R13ServiceOs'}elseif($n.Expression.TypeName.FullName -ceq 'DevourOwnedServiceConfiguration'){'Invoke-R13ConfigurationOs'}else{'Invoke-R13FileOs'};$text=$text.Replace($n.Extent.Text,('('+ $dispatch+' -Operation '+[char]39+$method+[char]39+' -Arguments @('+$argsText+'))'))}
 $text=$text.Replace('$PSScriptRoot','$script:Bundle').Replace('$PSCommandPath','$script:ProvisionerSourcePath')
 if($f.Name -cin @('Initialize-DevourPrivilegedPathNative','Initialize-DevourServiceStatusReadOnly')){$text='function '+$f.Name+' {}'}else{
  $text=$text.Replace('[DevourPrivilegedPathNative]','[R13FileOs]').Replace('[DevourServiceStatusReadOnly]','[R13ServiceOs]')
  $text=$text.Replace("[Environment]::GetFolderPath('ProgramFiles')",'$script:FilesRoot').Replace("[Environment]::GetFolderPath('CommonApplicationData')",'$script:DataRoot')
  $text=$text.Replace('[Security.Principal.WindowsIdentity]::GetCurrent()','(Get-R13Token)').Replace('[Security.Principal.WindowsPrincipal]::new($identity)','(Get-R13Principal)')
  $text=$text.Replace('[Diagnostics.Process]::new()','(New-R13Process)').Replace('$process.Start()','(Invoke-R13ProcessStart $process)').Replace('([IO.DirectoryInfo]::new($part)).Create($acl)','New-R13Directory $part $acl')
  $text=$text.Replace('[Microsoft.Win32.RegistryKey]::OpenBaseKey(', '[R13RegistryOs]::OpenBaseKey(')
  $text=$text.Replace('[Microsoft.Win32.Registry]::LocalMachine','(New-R13RegistryKey)').Replace('[Diagnostics.Process]::GetProcesses()','(Get-R13ProcessInventory)')
  if($f.Name -ceq 'Invoke-DevourBoundedCommand'){
   # Model the retained host at its launch and completion boundaries. Injected
   # failures at this effect are pre-launch refusals without retained debt.
   $launch='    try {$result=Invoke-DevourRetainedNativeCommand $Executable $Arguments ($TimeoutSeconds*1000)}'
   $finish='    Complete-DevourNativeOperation $result'
   if(-not($text.Contains($launch) -and $text.Contains($finish))){throw 'Retained native host fixture boundary changed'}
   $text=$text.Replace('    Initialize-DevourInstallerNative','')
   $text=$text.Replace($launch,'    $completedCommand=Invoke-R13RetainedCommand $Executable $Arguments; try {$result=$completedCommand}')
   $text=$text.Replace($finish,'    Confirm-R13CompletedCommand $result')
  }
  if($f.Name -cin @('Get-InstallRootProcesses','Get-ServiceProcesses')){
   $text=$text.Replace('    Initialize-DevourInstallerNative','')
  }
  foreach($exe in @('LocalPath','TapctlPath','Path','Executable','AgentTarget')){
   $text=$text.Replace('& $'+$exe+' ', 'Invoke-R13Executable $'+$exe+' ')
  }
 }
 $ProjectedFunctions[$f.Name]=[scriptblock]::Create($text);. $ProjectedFunctions[$f.Name]
}
# Production parameter defaults and constants (assignment only; no script body).
foreach($p in $ProductionAst.ParamBlock.Parameters){$name=$p.Name.VariablePath.UserPath;$value=$null;if($p.DefaultValue){$value=& ([scriptblock]::Create($p.DefaultValue.Extent.Text))};if($p.Attributes.TypeName.FullName -contains 'switch'){$value=[Management.Automation.SwitchParameter]::new([bool]$value)};Set-Variable -Name $name -Value $value -Scope Script}
foreach($a in $ProductionAst.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.AssignmentStatementAst]}){
 if($a.Left.Extent.Text -cmatch '^\$(?:Pinned|Legacy|ServiceName|AmneziaWireGuard(?:Reserve)?ServiceName|RegistryPath|PipeName|OpenVpnInterfaceAlias|OpenVpnLanInterfaceAlias|Script:Sid)'){. ([scriptblock]::Create($a.Extent.Text))}
}
$script:CoordinatorInitialState=@($ProductionAst.EndBlock.Statements|Where-Object {
 $_ -is [Management.Automation.Language.AssignmentStatementAst] -and
 $_.Left.Extent.Text -cmatch '^\$[Ss]cript:(?:LiveTransaction|PrivilegedPathHandles|PreparedPackageUpgrade|PreparedPackageUpgradePublished|FailureCleanupCandidate|LastVerifiedOwnedCleanupAgent|MsiTransaction|MsiBaselinePublished|LiveRuntimeMutationEntered|DevourRestoredWorkingService|DevourNativeOperationPending|DevourBaselineRefusalReason|OpenVpnUnavailableReason|DevourOptionalOpenVpnRecord)$'
}|ForEach-Object {[scriptblock]::Create($_.Extent.Text)})
$script:RowsTrace=[Collections.Generic.List[object]]::new();$script:Seen=@{};$script:FaultTarget='';$script:PrimaryRaised=$false;$script:R13FixtureRequestedFaults=@();$script:SecondaryTriggered=@();$script:R13FixturePrimaryKind='raw';$script:R13FixturePrimarySequence=-1;$script:R13FixtureInjections=[Collections.Generic.List[object]]::new();$script:CollectRawFrames=$true;$script:ReplayPrefix=$null;$script:ReplayTargetPrimitive='';$script:ReplayTargetSequence=-1;$script:ReplayTargetVerified=$false;$script:ReplayProtocolFailure=$null;$script:ReplayBoundaryIndex=0
function Get-R13FixtureValue([string]$Name){
 $allowed=@('FixtureRoot','FilesRoot','InstallRoot','InstallAttemptId','ProductionAst','RowsTrace','Seen','ReplayBoundaryIndex','ReplayPrefix','ReplayTargetPrimitive','ReplayTargetSequence','ReplayTargetVerified','ReplayProtocolFailure','CollectRawFrames','FaultTarget','RefuseOwnedFallback','PrimaryRaised','InjectedOriginFailure','SecondaryTriggered','DevourAttemptPrimary','DevourChildAttemptStarted','R13FixtureInjections','R13FixturePrimarySequence')
 if($Name -cnotin $allowed){throw 'Unknown fixture observation'}
 return ,(Get-Variable -Name $Name -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
}
function Set-R13FixtureControl([string]$Name,$Value){
 $allowed=@('Seen','ReplayBoundaryIndex','ReplayPrefix','ReplayTargetPrimitive','ReplayTargetSequence','ReplayTargetVerified','ReplayProtocolFailure','CollectRawFrames','FaultTarget','RefuseOwnedFallback','PrimaryRaised','DevourChildAttemptStarted')
 if($Name -cnotin $allowed){throw 'Unknown fixture control'}
 Set-Variable -Name $Name -Scope Script -Value $Value
}
function Set-R13FixtureRequest([string]$PrimaryKind,[string[]]$RequestedFaults,[string]$TargetKey){
 if($PrimaryKind -cnotin @('RB_AGENT_IMAGE_ACCESS','RB_AGENT_ADMISSION','RB_PROVISION_FAILED','RB_INSTALL_FAILED','raw')){throw 'Unknown fixture primary kind'}
 if(@($RequestedFaults|Where-Object {$_ -cnotin @('receipt','scratch','reader','rollback')}).Count){throw 'Unknown fixture secondary request'}
 $script:R13FixturePrimaryKind=$PrimaryKind
 $script:R13FixtureRequestedFaults=[Collections.ObjectModel.ReadOnlyCollection[string]]::new([string[]]@($RequestedFaults))
 $script:FaultTarget=$TargetKey
 $script:R13FixtureInjections=[Collections.Generic.List[object]]::new()
}
function Os-Boundary([string]$Primitive){
 # Baseline keeps EVERY actual stack. Replay checks the actual primitive
 # prefix; only other primitives BEFORE the origin omit stack collection.
 # Target-primitive ordinals and the exact target stack remain actual; after
 # injection every stack/secondary edge is observed as before.
 $sequence=$script:ReplayBoundaryIndex;$script:ReplayBoundaryIndex++
 if(-not$script:CollectRawFrames -and -not$PrimaryRaised -and $script:ReplayPrefix -and -not$script:ReplayProtocolFailure){
  if($sequence -ge $script:ReplayPrefix.Count -or $Primitive -cne $script:ReplayPrefix[$sequence]){
   if(-not$script:ReplayProtocolFailure){$script:ReplayProtocolFailure=[pscustomobject]@{Kind='PREFIX_MISMATCH';Sequence=$sequence;Primitive=$Primitive}}
   $script:RowsTrace.Add([pscustomobject]@{Key=('protocol-mismatch/'+$sequence);Primitive=$Primitive;Frames=@();Functions=@();RawFrames=@();Sequence=$sequence;Capture='PROTOCOL_MISMATCH';OrdinalScope='NOT_CAPTURED'})
   throw 'Replay primitive prefix differs from actual production baseline'
  }
  if($Primitive -cne $script:ReplayTargetPrimitive){
   $script:RowsTrace.Add([pscustomobject]@{Key=('pre-origin/'+$sequence+'/'+$Primitive);Primitive=$Primitive;Frames=@();Functions=@();RawFrames=@();Sequence=$sequence;Capture='PRIMITIVE_PREFIX_ONLY';OrdinalScope='NOT_CAPTURED'})
   return
  }
 }
 $rawStack=Get-PSCallStack;$frames=[Collections.Generic.List[string]]::new();$names=[Collections.Generic.List[string]]::new();$rawFrames=[Collections.Generic.List[object]]::new()
 foreach($frame in $rawStack){
  if($ProjectedFunctions.ContainsKey($frame.FunctionName)){$frames.Add($frame.FunctionName+':'+$frame.ScriptLineNumber);$names.Add($frame.FunctionName)}
  if($script:CollectRawFrames){$rawFrames.Add([pscustomobject]@{Function=$frame.FunctionName;Line=$frame.ScriptLineNumber})}
 }
 $key=$Primitive+'|'+($frames -join '>');$ordinal=1;if($script:Seen.ContainsKey($key)){$ordinal+=$script:Seen[$key]};$script:Seen[$key]=$ordinal;$key+='@'+$ordinal
 $script:RowsTrace.Add([pscustomobject]@{Key=$key;Primitive=$Primitive;Frames=$frames.ToArray();Functions=$names.ToArray();RawFrames=$rawFrames.ToArray();Sequence=$sequence;Capture='ACTUAL_STACK';OrdinalScope=$(if($script:CollectRawFrames -or -not$script:ReplayPrefix -or $Primitive -ceq $script:ReplayTargetPrimitive){'FULL_ATTEMPT'}else{'STACK_COLLECTED_OCCURRENCES'})})
 if(-not$PrimaryRaised -and $key -ceq $FaultTarget){
  if($script:ReplayPrefix){
   if($sequence -ne $script:ReplayTargetSequence){if(-not$script:ReplayProtocolFailure){$script:ReplayProtocolFailure=[pscustomobject]@{Kind='TARGET_SEQUENCE_MISMATCH';Sequence=$sequence;Primitive=$Primitive}};throw 'Replay target location/ordinal reached at different sequence'}
   $script:ReplayTargetVerified=$true
  }
  $script:PrimaryRaised=$true;$script:R13FixturePrimarySequence=$sequence;$originFailure=if($R13FixturePrimaryKind -ceq 'raw'){[IO.IOException]::new('synthetic primary')}else{New-DevourInstallException -Code $R13FixturePrimaryKind}
  $script:InjectedOriginFailure=$originFailure # observation only; no routing/handling change
  if($R13FixturePrimaryKind -cne 'raw'){$originFailure.Data['BootstrapReason']=15};throw $originFailure
 }
 if($PrimaryRaised){
  $secondary=if($names.ToArray() -ccontains 'Write-DevourPreparedReceipt' -and $Primitive -ceq 'WritePrivateAtomic'){'receipt'}elseif($names.ToArray() -ccontains 'Remove-DevourPreflightScratch' -and $Primitive -ceq 'RemovePrivateScratch'){'scratch'}elseif($Primitive -ceq 'BootstrapReason'){'reader'}elseif($names.ToArray() -ccontains 'Undo-LiveTransaction' -and $Primitive -cin @('Set-Service','New-ItemProperty','WritePrivateAtomic')){'rollback'}else{''}
  if($secondary -and $R13FixtureRequestedFaults -ccontains $secondary){
   $script:SecondaryTriggered+= $secondary
   $injected=[IO.IOException]::new('synthetic secondary '+$secondary);$marker=[guid]::NewGuid().ToString('D');$injected.Data['R13SecondaryInjection']=$marker
   $script:R13FixtureInjections.Add([pscustomobject]@{Fault=$secondary;Key=$key;Primitive=$Primitive;Sequence=$sequence;PrimarySequence=$R13FixturePrimarySequence;Marker=$marker;Injected=$true;Fired=$true})
   throw $injected
  }
 }
}
class R13FileOs {
 static [object] Hold([string]$path,[bool]$dir){No-R13Boundary 'Hold';$m=[IO.MemoryStream]::new();$m|Add-Member NoteProperty Path $path;return $m}
 static [byte[]] Security([object]$h){No-R13Boundary 'Security';$sd=[Security.AccessControl.RawSecurityDescriptor]::new('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)');$b=[byte[]]::new($sd.BinaryLength);$sd.GetBinaryForm($b,0);return $b}
 static [bool] IsImmutableVolumeRoot([string]$p,[object]$h){return $false}
 static [bool] CreateProtectedFresh([string]$p){No-R13Boundary 'CreateProtectedFresh';if([IO.Directory]::Exists($p)){return $false};[void][IO.Directory]::CreateDirectory($p);return $true}
 static [string] DirectoryIdentity([string]$p){return $p}
 static [string] ObjectIdentity([string]$p,[bool]$d){return $p}
 static [void] WritePrivateAtomic([string]$p,[byte[]]$b,[bool]$r){No-R13Boundary 'WritePrivateAtomic';[IO.File]::WriteAllBytes($p,$b)}
 static [string] CreatePrivateScratchDirectory([string]$p){No-R13Boundary 'CreatePrivateScratchDirectory';[void][IO.Directory]::CreateDirectory($p);return $p}
 static [void] RemovePrivateScratch([string]$p,[string]$id,[string]$file){No-R13Boundary 'RemovePrivateScratch';$f=Join-Path $p '.bootstrap-preflight-v1.json';if([IO.File]::Exists($f)){[IO.File]::Delete($f)};[IO.Directory]::Delete($p)}
 static [void] RemovePrivateObject([string]$p,[bool]$d,[string]$id){No-R13Boundary 'RemovePrivateObject';if($d){[IO.Directory]::Delete($p)}else{[IO.File]::Delete($p)}}
 static [void] RestorePublicImageAccess([string]$p,[string[]]$s){No-R13Boundary 'RestorePublicImageAccess'}
 static [bool] VerifyPublicImageAccess([string]$p,[string[]]$s){No-R13Boundary 'VerifyPublicImageAccess';return $true}
 static [bool] VerifyRunningAdmission([uint32]$fixturePid,[string]$p,[string[]]$s){No-R13Boundary 'VerifyRunningAdmission';return $true}
}
class R13ServiceOs {static [int] Read(){No-R13Boundary 'BootstrapReason';return 15}
static [uint32] ReadPid(){return 123}}
class R13RegistryOs {static [object] OpenBaseKey([object]$h,[object]$v){return (New-R13RegistryKey)}}
function Get-R13Token {return [pscustomobject]@{User=[pscustomobject]@{Value='S-1-5-18'}}}
function Get-R13Principal {$p=[pscustomobject]@{};$p|Add-Member ScriptMethod IsInRole {param($r) return $true};return $p}
function New-R13Process {
 $p=[pscustomobject]@{StartInfo=$null;ExitCode=0;StandardOutput=[IO.StringReader]::new("RB_BOOT_OK`n");StandardError=[IO.StringReader]::new('')}
 $p|Add-Member ScriptMethod Start {Os-Boundary 'Process.Start';return $true};$p|Add-Member ScriptMethod WaitForExit {param($n) return $true};$p|Add-Member ScriptMethod Kill {}; $p|Add-Member ScriptMethod Dispose {};return $p
}
function New-R13RegistryKey {
 $r=[pscustomobject]@{};$r|Add-Member ScriptMethod GetValueNames {return [string[]]@($script:Reg.Keys)};$r|Add-Member ScriptMethod GetValue {param($n,$d,$opts) return ,$script:Reg[$n]};$r|Add-Member ScriptMethod GetValueKind {param($n) if($n -ceq 'AllowedClientSids'){return [Microsoft.Win32.RegistryValueKind]::MultiString};if($n -cmatch '^Enable'){return [Microsoft.Win32.RegistryValueKind]::DWord};if($n -ceq 'WireGuardAdapterGuid'){return [Microsoft.Win32.RegistryValueKind]::Binary};return [Microsoft.Win32.RegistryValueKind]::String};$r|Add-Member ScriptMethod OpenSubKey {param($n) return $null};$r|Add-Member ScriptMethod Dispose {};return $r
}
function Test-Path {param([Alias('Path')][string]$LiteralPath,[string]$PathType) if($LiteralPath.StartsWith('HKLM:')){return $LiteralPath -ceq $RegistryPath -or $LiteralPath -ceq ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$ServiceName)};if($PathType -ceq 'Leaf'){return [IO.File]::Exists($LiteralPath)};if($PathType -ceq 'Container'){return [IO.Directory]::Exists($LiteralPath)};return [IO.File]::Exists($LiteralPath)-or[IO.Directory]::Exists($LiteralPath)}
function Get-ItemProperty {param([Alias('Path')][string]$LiteralPath,$Name,$ErrorAction) Os-Boundary 'Get-ItemProperty';if($LiteralPath -like '*Services*'){return [pscustomobject]@{ImagePath=$script:Service.ImagePath;ObjectName='LocalSystem';Type=16}};return [pscustomobject]$script:Reg}
function Get-Item {param([Alias('Path')][string]$LiteralPath) Os-Boundary 'Get-Item';if($LiteralPath.StartsWith('HKLM:')){return New-R13RegistryKey};$i=Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath;$length=if($i.PSIsContainer){0}else{$i.Length};if($script:Sizes.ContainsKey($i.Name)){$length=$Sizes[$i.Name]};return [pscustomobject]@{FullName=$i.FullName;Name=$i.Name;Length=$length;Attributes=$i.Attributes;PSIsContainer=$i.PSIsContainer;VersionInfo=[pscustomobject]@{ProductVersion=$(if($i.Name -ceq 'DevourVpnAgent.exe'){'0.3.48'}else{'0.3.49'});FileVersion='0.3.49'}}}
function Get-ChildItem {param([Alias('Path')][string]$LiteralPath,$Filter,[switch]$File,[switch]$Force,$ErrorAction) return Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $LiteralPath -Filter $Filter -File:$File -Force:$Force -ErrorAction SilentlyContinue}
function Resolve-Path {param([Alias('Path')][string]$LiteralPath) $r=[pscustomobject]@{Path=[IO.Path]::GetFullPath($LiteralPath);ProviderPath=[IO.Path]::GetFullPath($LiteralPath)};$r|Add-Member ScriptMethod ToString {return $this.Path} -Force;return $r}
function Get-FileHash {param([Alias('Path')][string]$LiteralPath,$Algorithm) Os-Boundary 'Get-FileHash';$name=[IO.Path]::GetFileName($LiteralPath);if($script:Hashes.ContainsKey($name)){return [pscustomobject]@{Hash=$script:Hashes[$name]}};return Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $LiteralPath -Algorithm SHA256}
function Get-AuthenticodeSignature {param([Alias('Path')][string]$LiteralPath) Os-Boundary 'Get-AuthenticodeSignature';if([IO.Path]::GetFileName($LiteralPath) -ceq 'wireguard.dll'){return $script:WireGuardSignature};$thumb=if([IO.Path]::GetFileName($LiteralPath) -ceq 'vcruntime140.dll'){$PinnedOpenVpnVcRuntimeSignerThumbprint}else{$PinnedOpenVpnSignerThumbprint};return [pscustomobject]@{Status='Valid';SignerCertificate=[pscustomobject]@{Thumbprint=$thumb;RawData=[byte[]]@(1)}}}
function Get-Acl {param([Alias('Path')][string]$LiteralPath) Os-Boundary 'Get-Acl';if($LiteralPath.StartsWith('HKLM:')){$a=[Security.AccessControl.RegistrySecurity]::new();$a.SetSecurityDescriptorBinaryForm($script:RegistrySecurity);return $a};$a=[Security.AccessControl.FileSecurity]::new();$a.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)');return $a}
function Set-Acl {param([Alias('Path')][string]$LiteralPath,$AclObject) Os-Boundary 'Set-Acl';if($LiteralPath.StartsWith('HKLM:')){$script:RegistrySecurity=$AclObject.GetSecurityDescriptorBinaryForm()}}
function New-Item {param([Alias('LiteralPath')][string]$Path,$ItemType,[switch]$Force) Os-Boundary 'New-Item';if($Path.StartsWith('HKLM:')){return};[void][IO.Directory]::CreateDirectory($Path)}
function New-ItemProperty {param([Alias('LiteralPath')][string]$Path,$Name,$PropertyType,$Value,[switch]$Force) Os-Boundary 'New-ItemProperty';$script:Reg[$Name]=switch($PropertyType){'Binary'{,([byte[]]$Value)} 'MultiString'{,([string[]]$Value)} default{,$Value}}}
function Remove-ItemProperty {param([Alias('LiteralPath')][string]$Path,$Name,$ErrorAction) Os-Boundary 'Remove-ItemProperty';[void]$script:Reg.Remove($Name)}
function Remove-Item {param([Alias('Path')][string]$LiteralPath,[switch]$Recurse,[switch]$Force,$ErrorAction) Os-Boundary 'Remove-Item';if($LiteralPath.StartsWith('HKLM:')){$script:Reg=@{};return};if([IO.Directory]::Exists($LiteralPath)){[IO.Directory]::Delete($LiteralPath,[bool]$Recurse)}elseif([IO.File]::Exists($LiteralPath)){[IO.File]::Delete($LiteralPath)}}
function Get-Service {param($Name,$ErrorAction) if($Name -cin @($AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName)){return $null};return $script:Service}
function Get-CimInstance {param($ClassName,$Filter,$ErrorAction) if($ClassName -ceq 'Win32_Service'){return [pscustomobject]@{Name=$ServiceName;ProcessId=0;PathName=$script:Service.ImagePath;State=$script:Service.Status;StartMode='Auto'}};return @()}
function Stop-Service {param($Name,[switch]$Force,$ErrorAction) Os-Boundary 'Stop-Service';$script:Service.Status='Stopped'}
function Start-Service {param($Name,$ErrorAction) Os-Boundary 'Start-Service';$script:Service.Status='Running'}
function Set-Service {param($Name,$StartupType,$ErrorAction) Os-Boundary 'Set-Service';$script:Service.StartType=$StartupType}
function New-Service {param($Name,$BinaryPathName,$DisplayName,$StartupType) Os-Boundary 'New-Service';$script:Service.ImagePath=$BinaryPathName;$script:Service.Status='Stopped'}
function sc.exe {Os-Boundary 'sc.exe';$global:LASTEXITCODE=0}
function Start-Sleep {param($Seconds,$Milliseconds)}
function Invoke-R13Executable {param([string]$Exe,[Parameter(ValueFromRemainingArguments)]$Args) if($script:RefuseOwnedFallback -and $Args -contains '--remove-legacy-owned-wfp-policy'){throw [IO.IOException]::new('synthetic owned fallback refusal')};Os-Boundary ('Executable:'+$(if($Args.Count){$Args[0]}else{'no-arguments'}));$global:LASTEXITCODE=0;if($Args -contains '--version'){return 'OpenVPN 2.7.5 [git:v2.7.5/b25bb2a8bda814ed] [DCO]'};if($Args -contains 'list'){foreach($a in $script:Adapters){Write-Output (([guid]$a.InterfaceGuid).ToString('B')+[char]9+$a.Name+[char]9+$a.HardwareId)}}}
function Get-NetAdapter {param([switch]$IncludeHidden,$Name,$ErrorAction) if($Name){return @($script:Adapters|Where-Object {$_.Name -ceq $Name})};return $script:Adapters}
function Get-NetIPInterface {param($InterfaceIndex,$AddressFamily,$ErrorAction) return [pscustomobject]@{Dhcp='Enabled';InterfaceIndex=$InterfaceIndex;InterfaceAlias=$OpenVpnLanInterfaceAlias}}
function Set-NetIPInterface {param($InterfaceIndex,$AddressFamily,$Dhcp,$ErrorAction) Os-Boundary 'Set-NetIPInterface'}
function Start-Process {param($FilePath,$ArgumentList,[switch]$Wait,[switch]$PassThru,[switch]$NoNewWindow) Os-Boundary 'Start-Process';foreach($n in $expectedRuntime.Keys){[IO.File]::WriteAllText((Join-Path $script:FilesRoot ('OpenVPN/bin/'+$n)),'synthetic installed runtime')};return [pscustomobject]@{ExitCode=0}}
$script:Bundle=Join-Path $FixtureRoot 'package';[void][IO.Directory]::CreateDirectory($Bundle)
$script:ProvisionerSourcePath=Join-Path $Bundle 'provision-agent.ps1';[IO.File]::WriteAllText($ProvisionerSourcePath,'synthetic never executed provisioner marker')
$PSScriptRoot=$Bundle;$PSCommandPath=$ProvisionerSourcePath
Copy-Item (Join-Path $R13FixtureProductionDirectory 'scripts/windows/devour-install-diagnostics.ps1') (Join-Path $Bundle 'devour-install-diagnostics.ps1')
foreach($fixtureLeaf in @('devour-installer-native.ps1','DevourInstallerNative.dll')){
 [IO.File]::WriteAllText((Join-Path $Bundle $fixtureLeaf),'synthetic inert package dependency')
}
Copy-Item (Join-Path $R13FixtureProductionDirectory 'scripts/windows/devour-user-account.ps1') (Join-Path $Bundle 'devour-user-account.ps1')
$hp=Join-Path $Bundle 'devour-user-account.ps1'
$hs=[IO.File]::ReadAllText($hp).Replace('    Initialize-DevourInstallerNative','')
$hs=$hs.Replace('[DevourIndividualUserNative]::ProtectedRegistry($RegistryKey)','(Test-R13RegistryProof $RegistryKey)')
$hs=$hs.Replace('[DevourIndividualUserNative]::Observe($Sid)','(Get-R13IndividualUserEvidence $Sid)')
[IO.File]::WriteAllText($hp,$hs,[Text.UTF8Encoding]::new($true))
function Test-R13RegistryProof {param($Key) Os-Boundary 'RegistryProof';return $true}
function Get-R13IndividualUserEvidence([string]$Sid){
 Os-Boundary 'UserAccount.Observe'
 $known=$Sid -ceq 'S-1-5-21-1-2-3-1001'
 return [pscustomobject]@{Canonical=$known;NonUser=(-not$known);Disabled=$false;Local=$true;NormalSamUser=$known;RetainedUserProof=$false}
}
$AgentExecutable=Join-Path $Bundle 'source-agent.exe';$ClientExecutable=Join-Path $Bundle 'client.exe'
[IO.File]::WriteAllText($AgentExecutable,'synthetic NEW never executed');[IO.File]::WriteAllText($ClientExecutable,'synthetic GUI never executed')
$WireGuardDllPath=Join-Path $Bundle 'wireguard.dll'
$wireGuardFixtureZip=Join-Path $R13FixtureSourceDirectory 'out/releases/devour-0.5.7-20261124/Devour-0.5.7-Windows-AMD64.zip'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$wireGuardArchive=[IO.Compression.ZipFile]::OpenRead($wireGuardFixtureZip)
try {
 $entries=@($wireGuardArchive.Entries|Where-Object {$_.FullName -ceq 'Devour-0.5.7-Windows-AMD64/bin/engines/wireguard/wireguard.dll'})
 if($entries.Count -ne 1 -or $entries[0].Length -ne $PinnedWireGuardNtDllBytes){throw 'Read-only WireGuard signed candidate unavailable'}
 [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0],$WireGuardDllPath)
}finally{$wireGuardArchive.Dispose()}
$script:WireGuardSignature=Microsoft.PowerShell.Security\Get-AuthenticodeSignature $WireGuardDllPath
$script:Hashes=@{};$script:Sizes=@{}
if((Microsoft.PowerShell.Utility\Get-FileHash $WireGuardDllPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $WireGuardDllSha256 -or $script:WireGuardSignature.Status -ne 'Valid'){
 throw 'Read-only WireGuard candidate differs from the production pin or signature policy'
}
$OpenVpnInstallerPath=Join-Path $Bundle $PinnedOpenVpnInstallerName;$OpenVpnManifestPath=Join-Path $Bundle 'openvpn.manifest.json'
$ovpn=$ProductionAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-OpenVpnBundle'},$false)
foreach($name in @('expectedManifest','expectedRuntime')){
 $a=$ovpn.Find({param($n)$n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq ('$'+$name)},$true);. ([scriptblock]::Create($a.Extent.Text))
}
$payload=[ordered]@{};foreach($e in $expectedRuntime.GetEnumerator()){$payload[$e.Key]=@{bytes=[string]$e.Value[0];sha256=$e.Value[1];signerThumbprint=$e.Value[2]};$Hashes[$e.Key]=$e.Value[1];$Sizes[$e.Key]=$e.Value[0]}
$expectedManifest.runtimePayload=$payload;[IO.File]::WriteAllText($OpenVpnManifestPath,($expectedManifest|ConvertTo-Json -Depth 6 -Compress))
foreach($x in @(@($PinnedOpenVpnInstallerName,$PinnedOpenVpnInstallerBytes,$PinnedOpenVpnInstallerSha256),@('openvpn-license.txt',$PinnedOpenVpnLicenseBytes,$PinnedOpenVpnLicenseSha256))){$Hashes[$x[0]]=$x[2];$Sizes[$x[0]]=$x[1];[IO.File]::WriteAllText((Join-Path $Bundle $x[0]),'synthetic inert payload')}
$bin=Join-Path $FilesRoot 'OpenVPN/bin';[void][IO.Directory]::CreateDirectory($bin)
foreach($name in $expectedRuntime.Keys){[IO.File]::WriteAllText((Join-Path $bin $name),'synthetic runtime never executed')}
$InstallRoot=Join-Path $DataRoot 'DevourAgent';$Sid='S-1-5-21-1-2-3-1001'
$script:PolicyText=([ordered]@{allowed=@();epoch=7;known=@($Sid);legacy_sid=$Sid;magic='RBUSER1'}|ConvertTo-Json -Compress)
$AdapterGuid='00000001-0002-0003-0004-000000000005';$AdapterName='Devour';$ClientSid=$Sid
function Reset-Coordinator([string]$Class){
 $script:RefuseOwnedFallback=$false
 if(-not$InstallRoot.StartsWith($FixtureRoot+'\')){throw 'Fixture escaped'}
 if([IO.Directory]::Exists($InstallRoot)){[IO.Directory]::Delete($InstallRoot,$true)}
 [void][IO.Directory]::CreateDirectory($InstallRoot);[IO.File]::WriteAllText((Join-Path $InstallRoot '.devour-agent-namespace-v1'),"RBAGENTNS1:DevourAgent`n");[IO.File]::WriteAllText((Join-Path $InstallRoot 'DevourVpnAgent.exe'),'synthetic OLD never executed')
 $script:Reg=@{AllowedClientSid=$Sid;AllowedClientSids=[string[]]@();ClientUsersPolicyV1=$PolicyText;IndividualUserProofsV1='{"magic":"RBUACCT1","sids":[]}';IdentityDirectory=Join-Path $InstallRoot 'identity'}
 $acl=[Security.AccessControl.RegistrySecurity]::new()
 $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)')
 $script:RegistrySecurity=$acl.GetSecurityDescriptorBinaryForm()
 $root=if($Class.StartsWith('legacy')){Join-Path $DataRoot 'Devour/VpnAgent'}else{$InstallRoot}
 if($Class.StartsWith('legacy')){
  [void][IO.Directory]::CreateDirectory($root)
  [IO.File]::WriteAllText((Join-Path $root 'DevourVpnAgent.exe'),'synthetic legacy agent never executed')
 }
 $script:Reg.IdentityDirectory=Join-Path $root 'identity'
 $script:Service=[pscustomobject]@{Name=$ServiceName;ImagePath='"'+(Join-Path $root 'DevourVpnAgent.exe')+'"';Status='Running';StartType='Automatic'}
 $Service|Add-Member ScriptMethod WaitForStatus {param($state,$t) $this.Status=[string]$state}
 $Service|Add-Member ScriptMethod Start {Os-Boundary 'Start-Service';$this.Status='Running'}
 $Service|Add-Member ScriptMethod Stop {Os-Boundary 'Stop-Service';$this.Status='Stopped'}
 $Service|Add-Member ScriptMethod Refresh {}
 $script:EnableOpenVpn=[Management.Automation.SwitchParameter]::new($Class -like '*openvpn*')
 $script:RequireExistingOpenVpnRuntime=[Management.Automation.SwitchParameter]::new($Class -like '*existing*')
 $script:Adapters=@()
 foreach($name in @($OpenVpnInterfaceAlias,$OpenVpnLanInterfaceAlias)){
  $driver=Get-OpenVpnAdapterDriverContract $name;$g=[guid]::NewGuid();$script:Adapters += [pscustomobject]@{Name=$name;InterfaceGuid=$g.ToString('B').ToUpperInvariant();ComponentID=$driver.CreateHardwareId;DriverVersionString=$driver.DriverVersion;InterfaceIndex=2;ifIndex=2;HardwareId=$driver.HardwareIds[0]}
  $script:Reg[(Get-OpenVpnOwnershipValueName $name)]=$g.ToString('B').ToUpperInvariant()
 }
 $script:ReplayPrefix=$null;$script:ReplayTargetPrimitive='';$script:ReplayTargetSequence=-1;$script:ReplayTargetVerified=$false;$script:ReplayProtocolFailure=$null;$script:ReplayBoundaryIndex=0;
 $script:FaultTarget='';$script:R13FixtureRequestedFaults=@();$script:R13FixturePrimarySequence=-1;$script:R13FixtureInjections=[Collections.Generic.List[object]]::new();$script:RowsTrace.Clear();$script:Seen=@{};$script:PrimaryRaised=$false;$script:InjectedOriginFailure=$null;$script:SecondaryTriggered=@();$script:DevourPrimaryStageDefault=$null
 foreach($assignment in $CoordinatorInitialState){. $assignment}
 $script:InstallAttemptId=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'))
 if($Class -like '*cold*'){[IO.File]::Delete((Join-Path $script:FilesRoot 'OpenVPN/bin/openvpn.exe'))}else{[IO.File]::WriteAllText((Join-Path $script:FilesRoot 'OpenVPN/bin/openvpn.exe'),'synthetic runtime never executed')}
 $global:LASTEXITCODE=0
 if($Class -like '*intent*'){
  # Production RBOVINT1 pending intent, not a fake coordinator route.
  $plan=Test-OpenVpnBundle $OpenVpnInstallerPath $OpenVpnManifestPath
  $policy=Get-DevourWindowsUsersProvisioningPolicy $Sid @() $PolicyText $true $true
  $clientHash=(Get-FileHash $ClientExecutable).Hash.ToLowerInvariant();$identityDirectory=Join-Path $InstallRoot 'identity';$guidBytes=Get-CanonicalGuidBytes $AdapterGuid;$clientUsersPolicy=$policy;$Script:IndividualUserProofsText='{"magic":"RBUACCT1","sids":[]}'
  $runtimeFiles=@()
  $v=New-DevourPublicationValues @{Path=$WireGuardDllPath;Sha256=$WireGuardDllSha256} $null $null $null (New-R13OpenVpnObservation)
  $empty=@($v.Keys|Where-Object {$_ -cmatch '(?:Dll|Executable|Wintun)Path$' -and -not$v[$_].Value});if($empty.Count){throw ('Bad synthetic seed path: '+($empty -join ','))}
  $pre=New-DevourPreparedReceipt $v $policy $AgentExecutable ((Get-FileHash $AgentExecutable).Hash.ToLowerInvariant()) $ClientExecutable -PreflightOnly -OpenVpnPlan $plan
  Write-DevourOpenVpnRecoveryIntent $pre
 }
}
# Compile only the native FILE logger, never the general installer assembly.
# Its original protected Begin/Freeze/Append/Read contract stays real; only
# ProgramFiles and ancestor enumeration are projected to this fresh TEMP root.
$R13FixtureTempBoundary=[IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
$R13FixtureLogBoundary=[IO.Path]::GetFullPath($FilesRoot)
if($R13FixtureTempBoundary -cnotmatch '\\out\\diag\\tmp(?:\\|$)' -or
   -not$R13FixtureLogBoundary.StartsWith($R13FixtureTempBoundary+'\',[StringComparison]::OrdinalIgnoreCase) -or
   -not$R13FixtureLogBoundary.StartsWith([IO.Path]::GetFullPath($FixtureRoot)+'\',[StringComparison]::OrdinalIgnoreCase)){
 throw 'Native logger fixture must stay in its fresh checkout out/diag/tmp tree'
}
$R13FixtureNativeLogSource=[IO.File]::ReadAllText((Join-Path $R13FixtureSourceDirectory 'packaging/windows/installer-native/InstallLogNative.cs'))
$R13FixtureProgramFilesToken='string data=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);'
$R13FixtureAncestorToken='var chain=new List<string>();string cursor=data;while(cursor!=null){chain.Add(cursor);var parent=Directory.GetParent(cursor);cursor=parent==null?null:parent.FullName;}chain.Reverse();'
foreach($R13FixtureToken in @($R13FixtureProgramFilesToken,$R13FixtureAncestorToken)){
 if(([regex]::Matches($R13FixtureNativeLogSource,[regex]::Escape($R13FixtureToken))).Count -ne 1){throw 'Exact native logger projection anchor drift'}
}
$R13FixtureNativeLogSource=$R13FixtureNativeLogSource.Replace($R13FixtureProgramFilesToken,('string data="'+$R13FixtureLogBoundary.Replace('\','\\')+'";')).Replace($R13FixtureAncestorToken,'var chain=new List<string>{data};')
if($R13FixtureNativeLogSource.Contains('Environment.GetFolderPath(') -or
   $R13FixtureNativeLogSource.Contains('CleanupAll') -or
   $R13FixtureNativeLogSource.Contains('DevourSignInCleanupNative') -or
   ('DevourSignInCleanupNative' -as [type])){throw 'Non-file native initializer or unprojected machine path refused'}
# Fixture root itself has a private descriptor; never alter an OS root.
$a=[Security.AccessControl.DirectorySecurity]::new();$a.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)');Microsoft.PowerShell.Security\Set-Acl -LiteralPath $FilesRoot -AclObject $a
Add-Type -TypeDefinition $R13FixtureNativeLogSource
function Initialize-DevourInstallLogNative {
 if(-not('DevourInstallLogNative' -as [type])){throw 'Projected file logger type missing'}
}
function Initialize-DevourInstallerNative {throw 'General installer native initializer forbidden in R13 file-only fixture'}
$R13FixtureGeneralNativeRefused=$false
try{Initialize-DevourInstallerNative}catch{$R13FixtureGeneralNativeRefused=$_.Exception.Message -ceq 'General installer native initializer forbidden in R13 file-only fixture'}
if(-not$R13FixtureGeneralNativeRefused){throw 'General native initializer negative guard failed'}
Write-Output ('R13 FILE LOGGER BOUNDARY '+$R13FixtureLogBoundary+'; general native initializer refused')

function New-R13Directory {param($Path,$Acl) Os-Boundary 'Directory.Create';[void][IO.Directory]::CreateDirectory($Path)}
function Seed-PreparedCoordinator([switch]$Replacement){
 $clientHash=(Microsoft.PowerShell.Utility\Get-FileHash $ClientExecutable -Algorithm SHA256).Hash.ToLowerInvariant();$identityDirectory=Join-Path $InstallRoot 'identity';$runtimeFiles=@();$guidBytes=Get-CanonicalGuidBytes $AdapterGuid
 $library=@{Path=$WireGuardDllPath;Sha256=$WireGuardDllSha256}
 $clientUsersPolicy=Get-DevourWindowsUsersProvisioningPolicy $Sid @() $PolicyText $true $true;$Script:IndividualUserProofsText='{"magic":"RBUACCT1","sids":[]}'
 $values=New-DevourPublicationValues $library $null $null $null $(if($EnableOpenVpn){New-R13OpenVpnObservation}else{$null})
 $policy=Get-DevourWindowsUsersProvisioningPolicy $Sid @() $PolicyText $true $true
 $target=Join-Path $InstallRoot 'DevourVpnAgent.exe';$oldHash=(Microsoft.PowerShell.Utility\Get-FileHash $target -Algorithm SHA256).Hash.ToLowerInvariant();$newHash=(Microsoft.PowerShell.Utility\Get-FileHash $AgentExecutable -Algorithm SHA256).Hash.ToLowerInvariant()
 $doc=New-DevourPreparedReceipt $values $policy $target $oldHash $ClientExecutable
 if(-not$Replacement){$doc.agent_sha256=$newHash;$doc.pins[$target]=$newHash};$doc.previous_agent_sha256=$oldHash
 foreach($key in $values.Keys){New-ItemProperty -LiteralPath $RegistryPath -Name $key -PropertyType $values[$key].Type -Value $values[$key].Value};$script:Reg.ClientUsersPolicyV1=$policy.PolicyText
 Write-DevourPreparedReceipt $doc
}

function No-R13Boundary {param($Ignored)}
function Invoke-R13ProcessStart {param($Process) Os-Boundary 'Process.Start';return $true}
function Invoke-R13ServiceOs {
 param($Operation,$Arguments)
 if($Operation -ceq 'Read'){Os-Boundary 'BootstrapReason';return 15}
 if($Operation -ceq 'ReadPid'){return [uint32]0}
 throw 'Unexpected fixture service inspection'
}
function Get-R13ProcessInventory {return @()}
function Invoke-R13RetainedCommand([string]$Executable,[string[]]$Arguments){
 $leaf=[IO.Path]::GetFileName($Executable)
 $output=if($leaf -ceq 'sc.exe'){
  sc.exe @Arguments
 }elseif($leaf -ceq 'msiexec.exe'){
  $null=Start-Process -FilePath $Executable -ArgumentList $Arguments -Wait -PassThru
 }elseif($Arguments.Count -gt 0 -and $Arguments[0] -in @('--check-prepared-bootstrap','--check-prepared-bootstrap-uninstalled','--retire-uninstalled-protection-owner')){
  Os-Boundary 'Process.Start'
  'RB_BOOT_OK'
 }else{Invoke-R13Executable $Executable @Arguments}
 return [pscustomobject]@{ExitCode=0;Output=(@($output) -join "`n");Truncated=$false;TimedOut=$false;FixtureCompletedHost=$true}
}
function Confirm-R13CompletedCommand($Result){
 if(-not$Result.FixtureCompletedHost){throw 'Retained native command escaped the coordinator fixture'}
}
function Invoke-R13ConfigurationOs {param($Operation,$Arguments)
 Os-Boundary ('ServiceConfiguration'+$Operation)
 if($Operation -ceq 'Capture'){return [pscustomobject]@{Dependencies=@('BFE','Nsi','Tcpip');ResetPeriod=86400;RebootMessage='';Command='';ActionTypes=@(1,1,1);ActionDelays=@(5000,15000,60000);FailureOnNonCrash=$true}}
 if($Operation -ceq 'RestoreBestEffortRecovery'){return [uint32]0}
 if($Operation -cne 'Restore'){throw 'Unknown service configuration boundary'}
}
function Invoke-R13FileOs {
 param([string]$Operation,[object[]]$Arguments)
 Os-Boundary $Operation
 switch($Operation){
  Hold {return ,[R13FileOs]::Hold($Arguments[0],$Arguments[1])}
  Security {return ,[R13FileOs]::Security($Arguments[0])}
  IsImmutableVolumeRoot {return $false}
  HardenHeld {return}
  CreateProtectedFresh {return [R13FileOs]::CreateProtectedFresh($Arguments[0])}
  DirectoryIdentity {return [R13FileOs]::DirectoryIdentity($Arguments[0])}
  ObjectIdentity {return [R13FileOs]::ObjectIdentity($Arguments[0],$Arguments[1])}
  WritePrivateAtomic {[R13FileOs]::WritePrivateAtomic($Arguments[0],$Arguments[1],$Arguments[2]);return}
  CreatePrivateScratchDirectory {return [R13FileOs]::CreatePrivateScratchDirectory($Arguments[0])}
  RemovePrivateScratch {[R13FileOs]::RemovePrivateScratch($Arguments[0],$Arguments[1],$Arguments[2]);return}
  RemovePrivateObject {[R13FileOs]::RemovePrivateObject($Arguments[0],$Arguments[1],$Arguments[2]);return}
  RestorePublicImageAccess {return}
  VerifyPublicImageAccess {return $true}
  VerifyRunningAdmission {return $true}
  default {throw ('Unknown fixture OS instruction '+$Operation)}
 }
}

# Seed data only; production selection/check/install code is never replaced.
function New-R13OpenVpnObservation {
 return @{Path=(Join-Path $FilesRoot 'OpenVPN\bin\openvpn.exe');Sha256=$PinnedOpenVpnExecutableSha256;LibCryptoSha256=$PinnedOpenVpnLibCryptoSha256;LibSslSha256=$PinnedOpenVpnLibSslSha256;Pkcs11Sha256=$PinnedOpenVpnPkcs11Sha256;VcRuntimeSha256=$PinnedOpenVpnVcRuntimeSha256}
}
