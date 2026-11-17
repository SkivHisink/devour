[CmdletBinding()]
param([Parameter(Mandatory)][string]$SourceDirectory,[Parameter(Mandatory)][string]$GuardBoundaryExecutable)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Check([bool]$ok,[string]$why){if(-not $ok){throw $why}}
$programFiles=[Environment]::GetFolderPath('ProgramFiles')
$fixture=[IO.Path]::GetFullPath((Join-Path $programFiles ('DevourGuardFixture-'+[Guid]::NewGuid().ToString('D'))))
$expectedParent=[IO.Path]::GetFullPath($programFiles).TrimEnd('\')
Check ([IO.Path]::GetDirectoryName($fixture) -ceq $expectedParent) 'Fixture must be a direct fresh Program Files child'
Check (-not(Test-Path -LiteralPath $fixture)) 'Fixture must never adopt a pre-existing directory'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
Check ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'BLOCKED: real protected log IO fixture requires an elevated test token'
$utf8=[Text.UTF8Encoding]::new($false)
$id='00000000-0000-4000-8000-000000000001'
$pending='{"magic":"RBINSTALLRESULT1","state":"PENDING"}'
$logs=Join-Path $fixture 'DevourInstallLogs'
function ProtectedDirectory([string]$path){
 $acl=[Security.AccessControl.DirectorySecurity]::new()
 $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
 $acl.SetAccessRuleProtection($true,$false)
 foreach($sid in @('S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
 [void][IO.Directory]::CreateDirectory($path,$acl)
 DescribeProtectedFixture $path
}
function ProtectedFile([string]$path,[string]$content){
 $full=CheckOwnedFixture $path
 Check (-not(Test-Path -LiteralPath $full)) 'Protected scratch file must be fresh'
 $acl=[Security.AccessControl.FileSecurity]::new()
 $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
 $acl.SetAccessRuleProtection($true,$false)
 foreach($sid in @('S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))}
 # Match production private creation: explicit owner and protected DACL exist
 # on the first visible file. Parent inheritance alone does not set its owner.
 $stream=[IO.FileStream]::new($full,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough,$acl)
 try{$bytes=$utf8.GetBytes($content);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
 DescribeProtectedFixture $full
}
function DescribeProtectedFixture([string]$path){
 $full=CheckOwnedFixture $path
 $acl=Get-Acl -LiteralPath $full
 $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
 $sections=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Access
 $sddl=$acl.GetSecurityDescriptorSddlForm($sections)
 Check ($sddl.Length -le 4096) 'Scratch ACL readback must be bounded'
 [Console]::WriteLine('[ACL_SHAPE] leaf='+[IO.Path]::GetFileName($full)+'; owner='+$owner+'; stored='+$sddl)
 Check ($owner -ceq 'S-1-5-32-544') 'Protected scratch object must have explicit Administrators owner'
 Check $acl.AreAccessRulesProtected 'Protected scratch object must block inherited ACLs'
}
function CheckOwnedFixture([string]$path){
 $full=[IO.Path]::GetFullPath($path)
 Check ($full -ceq $fixture -or $full.StartsWith($fixture+'\',[StringComparison]::Ordinal)) 'Cleanup escaped exact fresh fixture root'
 Check (([IO.File]::GetAttributes($fixture)-band[IO.FileAttributes]::ReparsePoint)-eq 0) 'Fixture root changed into reparse point'
 return $full
}
function ResetLogs {
 if(Test-Path -LiteralPath $logs){$full=CheckOwnedFixture $logs;Remove-Item -LiteralPath $full -Recurse -Force}
 & $GuardBoundaryExecutable --create-log-fixture $fixture $id
 Check ($LASTEXITCODE -eq 0) 'Actual Guard fixture creation failed'
 Check ([IO.File]::ReadAllText((Join-Path $logs 'namespace.marker')) -ceq "RBINSTALLLOG1`n") 'Guard must publish namespace marker before its first leaf'
 DescribeProtectedFixture $logs
 DescribeProtectedFixture (Join-Path $logs 'namespace.marker')
 DescribeProtectedFixture (Join-Path $logs ($id+'.guard.jsonl'))
}
function RefusedWrite([string]$why,[string]$expectedDetail=''){
 $refused=$false;$detail='';try{[void][DevourInstallLogNative]::Write($id,$pending)}catch{$refused=$true;$detail=$_.Exception.ToString()}
 Check $refused $why
 if($expectedDetail){Check ($detail.Contains($expectedDetail)) 'Negative fixture refused for the wrong policy reason'}
 Check (-not(Test-Path -LiteralPath (Join-Path $logs 'namespace.marker'))) 'Unsafe legacy namespace must not receive an ownership marker'
}
try{
 ProtectedDirectory $fixture
 # Compile the exact source into a separate fixture assembly. The one test
 # define injects only ProgramFiles; all real ancestors, native ACL/reparse,
 # marker, inventory and exclusive FileStream checks execute unchanged.
 $source=Join-Path $SourceDirectory 'packaging/windows/installer-native/InstallLogNative.cs'
 $assembly=Join-Path $fixture 'InstallLogNativeFixture.dll'
 $compiler=Join-Path ([Environment]::GetFolderPath('Windows')) 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
 $start=[Diagnostics.ProcessStartInfo]::new($compiler,('/nologo /target:library /define:DEVOUR_INSTALLER_TEST /out:"'+$assembly+'" "'+$source+'"'))
 $start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
 $process=[Diagnostics.Process]::Start($start);$outputTask=$process.StandardOutput.ReadToEndAsync();$errorTask=$process.StandardError.ReadToEndAsync()
 Check ($process.WaitForExit(30000)) 'Fixture C# compilation exceeded budget'
 $stdout=$outputTask.GetAwaiter().GetResult();$stderr=$errorTask.GetAwaiter().GetResult()
 Check ($process.ExitCode -eq 0) ('Exact source fixture compile failed: '+$stdout+$stderr);$process.Dispose()
 [void][Reflection.Assembly]::Load([IO.File]::ReadAllBytes($assembly))
 [DevourInstallLogNative].GetField('TestProgramFiles',[Reflection.BindingFlags]'Static,NonPublic').SetValue($null,$fixture)
 ResetLogs
 Check ([DevourInstallLogNative]::Write($id,$pending) -ceq $pending) 'Actual Guard-created marker + guard journal must admit actual Write'
 Check ([DevourInstallLogNative]::Read($id) -ceq $pending) 'Actual protected log readback'
 # Legacy root from a failed pre-marker Guard: real guard JSONL plus native
 # result and protected NativeOperations journal must be adopted together.
 Remove-Item -LiteralPath (Join-Path $logs 'namespace.marker')
 ProtectedFile (Join-Path $logs ($id+'.native.json')) '{"code":"RB_POWERSHELL_POLICY_REFUSED","magic":"RBMSIGUARDRESULT1"}'
 $operations=Join-Path $logs 'NativeOperations';ProtectedDirectory $operations
 ProtectedFile (Join-Path $operations 'native-operation-v1.json') ('{"magic":"RBNATIVE1","state":"TERMINAL","attempt":"'+$id+'","mutated":false,"exit":0}')
 Check ([DevourInstallLogNative]::Write($id,$pending) -ceq $pending) 'Actual Write must safely adopt exact previous Guard/native/NativeOperations shape'
 Check ([IO.File]::ReadAllText((Join-Path $logs 'namespace.marker')) -ceq "RBINSTALLLOG1`n") 'Legacy adoption publishes exact identity'
 ResetLogs;Remove-Item -LiteralPath (Join-Path $logs 'namespace.marker')
 ProtectedFile (Join-Path $logs 'foreign.txt') 'foreign';RefusedWrite 'Unknown namespace leaf must refuse adoption even when its ACL is private'
 # Reproduce the original failing OS shape intentionally: inherited trusted
 # ACEs do not turn a per-user file owner into a trusted privileged owner.
 if($identity.User.Value -notin @('S-1-5-18','S-1-5-32-544')){
  ResetLogs;Remove-Item -LiteralPath (Join-Path $logs 'namespace.marker')
  $operations=Join-Path $logs 'NativeOperations';ProtectedDirectory $operations
  $journal=Join-Path $operations 'native-operation-v1.json'
  [IO.File]::WriteAllText($journal,('{"magic":"RBNATIVE1","state":"TERMINAL","attempt":"'+$id+'","mutated":false,"exit":0}'),$utf8)
  $owned=Get-Acl -LiteralPath $journal;$owned.SetOwner($identity.User);Set-Acl -LiteralPath $journal -AclObject $owned
  $observed=Get-Acl -LiteralPath $journal
  Check ($observed.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $identity.User.Value) 'Owner-only negative fixture must retain its actual untrusted user owner'
  $sections=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Access
  [Console]::WriteLine('[ACL_SHAPE] intentional untrusted owner; stored='+$observed.GetSecurityDescriptorSddlForm($sections))
  RefusedWrite 'Actual per-user owner must refuse protected legacy journal adoption' ('Unsafe log owner/ACL policy refusal; SID='+$identity.User.Value+'; mask=0x00080000')
 }
 ResetLogs;Remove-Item -LiteralPath (Join-Path $logs 'namespace.marker')
 [IO.File]::WriteAllText((Join-Path $logs ($id+'.guard.jsonl')),"{`"magic`":`"FOREIGN`"}`n",$utf8);RefusedWrite 'Known filename with foreign content must refuse adoption'
 ResetLogs;Remove-Item -LiteralPath (Join-Path $logs 'namespace.marker')
 $operations=Join-Path $logs 'NativeOperations';ProtectedDirectory $operations
 $unsafe=Get-Acl -LiteralPath $operations
 $unsafe.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'),'Write','ContainerInherit,ObjectInherit','None','Allow'))
 Set-Acl -LiteralPath $operations -AclObject $unsafe;RefusedWrite 'Writable known child must refuse adoption'
 ResetLogs;Remove-Item -LiteralPath (Join-Path $logs 'namespace.marker')
 $target=Join-Path $fixture 'synthetic-reparse-target';ProtectedDirectory $target
 $junction=Join-Path $logs 'NativeOperations'
 try{
  [void](New-Item -ItemType Junction -Path $junction -Value $target)
  RefusedWrite 'Reparse NativeOperations must refuse adoption'
 }finally{if(Test-Path -LiteralPath $junction){[IO.Directory]::Delete((CheckOwnedFixture $junction))}}
 'PASS actual Guard namespace + real InstallLogNative.Write; exact legacy guard/native/debt adoption; foreign/owner/writable/reparse refusal'
}finally{
 if(Test-Path -LiteralPath $fixture){$full=CheckOwnedFixture $fixture;Remove-Item -LiteralPath $full -Recurse -Force}
}
