param([Parameter(Mandatory)][string]$SourceDirectory,[Parameter(Mandatory)][string]$HelperDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
function Check-Cl1([bool]$Value,[string]$Why){if(-not$Value){throw $Why}}
function Refuse-Cl1([scriptblock]$Action,[string]$Pattern){$failure=$null;try{&$Action}catch{$failure=$_};Check-Cl1 ($null -ne $failure -and $failure.Exception.Message -match $Pattern) ('Expected bounded refusal: '+$Pattern);return $failure}
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check-Cl1 ($errors.Count -eq 0) 'Provisioner syntax'
function Import-Cl1([string[]]$Names){foreach($name in $Names){$node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false);Check-Cl1 ($null -ne $node) ('Missing product function '+$name);. ([scriptblock]::Create($node.Extent.Text))}}
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
Add-Type -AssemblyName System.ServiceProcess
$helperLoader=Join-Path $HelperDirectory 'devour-installer-native.ps1'
$helperPin=[regex]::Match([IO.File]::ReadAllText($helperLoader),"DevourInstallerNativeExpectedSha256='([a-f0-9]{64})'")
Check-Cl1 $helperPin.Success 'Built fixture loader has no immutable helper pin'
$helperBytes=[IO.File]::ReadAllBytes((Join-Path $HelperDirectory 'DevourInstallerNative.dll'))
$helperSha=[Security.Cryptography.SHA256]::Create()
try{$helperHash=[BitConverter]::ToString($helperSha.ComputeHash($helperBytes)).Replace('-','').ToLowerInvariant()}finally{$helperSha.Dispose()}
Check-Cl1 ($helperHash -ceq $helperPin.Groups[1].Value) 'Built fixture helper differs from its exact generated loader pin'
[void][Reflection.Assembly]::Load($helperBytes)
[DevourInstallerProcess]::SuppressNativeErrorDialogs()
Add-Type -Path (Join-Path $SourceDirectory 'tests/unit/WindowsSignInCleanupTests.cs') -ReferencedAssemblies (Join-Path $HelperDirectory 'DevourInstallerNative.dll')
[WindowsSignInCleanupTests]::Run()
Add-Type -Path (Join-Path $SourceDirectory 'tests/helpers/WindowsCl1ServiceFixture.cs') -ReferencedAssemblies ([ServiceProcess.ServiceController].Assembly.Location)

& {
 . Import-Cl1 @('Wait-DevourServiceStartSettled','Stop-DevourServiceAndWait','Start-DevourServiceAndWait')
 function New-Cl1Service([string]$State,[string]$Settled='Running'){
  # A real CLR method throws the same exception shape as ServiceController.
  # ScriptMethod adds ScriptMethodRuntimeException and cannot model the
  # product's typed ServiceProcess.TimeoutException catch.
  return [WindowsCl1ServiceFixture]::new($State,$Settled)
 }
 function Get-Service {param($Name,$ErrorAction);Check-Cl1 ($Name -ceq 'fixture-cl1-agent') 'Service read escaped fixture';return $script:service}
 $script:service=New-Cl1Service 'StartPending';$null=Stop-DevourServiceAndWait 'fixture-cl1-agent'
 Check-Cl1 ($service.StartSeconds -eq 30 -and $service.StopCalls -eq 1 -and $service.StopSeconds -eq 30 -and $service.Status -ceq 'Stopped') '30-second START_PENDING stop failed'
 $script:service=New-Cl1Service 'StartPending' 'Stopped';$null=Stop-DevourServiceAndWait 'fixture-cl1-agent';Check-Cl1 ($service.StartSeconds -eq 30 -and $service.StopCalls -eq 0) 'Startup that stopped received STOP'
 $script:service=New-Cl1Service 'StopPending';$null=Stop-DevourServiceAndWait 'fixture-cl1-agent';Check-Cl1 ($service.StopCalls -eq 0 -and $service.StopSeconds -eq 30) 'STOP_PENDING received a second STOP'
 $script:service=New-Cl1Service 'StartPending';Start-DevourServiceAndWait 'fixture-cl1-agent';Check-Cl1 ($service.StartSeconds -eq 30 -and $service.StartCalls -eq 0) 'Already starting service received START'
 'PASS C21: actual Stop/Start control flow waits a logical 30-second START_PENDING, accepts startup stop, waits STOP_PENDING 30 seconds and never sends unsupported controls'
}

& {
 . Import-Cl1 @('Get-DevourNamespacePlan','Get-DevourNativeRecoveryRoot','Assert-DevourLegacyNativeProcessInventory','Get-DevourBootstrapAclContext')
 $ServiceName='DevourVpnAgent';$InstallRoot=Join-Path $env:ProgramData 'DevourAgent';$legacy=Join-Path $env:ProgramData 'Devour\VpnAgent';$image='"'+(Join-Path $legacy 'DevourVpnAgent.exe')+'"'
 function Test-Path {param($LiteralPath);Check-Cl1 ($LiteralPath -ceq 'HKLM:\SYSTEM\CurrentControlSet\Services\DevourVpnAgent') 'Recovery path read escaped fixture';return $true}
 function Get-ItemProperty {param($LiteralPath,$ErrorAction);return [pscustomobject]@{ImagePath=$image}}
 Check-Cl1 ((Get-DevourNativeRecoveryRoot) -ceq $legacy) 'LegacyPending did not use old registered ImagePath'
 $awgImage=$image+' --amneziawg-tunnel-helper';$helper=[pscustomobject]@{Name='DevourVpnAgent.exe';ProcessId=7001;CommandLine=$awgImage}
 $scm=[pscustomobject]@{ProcessId=7001;ImagePath=$awgImage}
 Check-Cl1 (-not(Assert-DevourLegacyNativeProcessInventory @($helper) -CurrentProcessId 7000 -OwnedServiceProcesses @($scm))) 'SCM helper invented MSI ancestry'
 $null=Refuse-Cl1 {Assert-DevourLegacyNativeProcessInventory @($helper) -CurrentProcessId 7000 -OwnedServiceProcesses @([pscustomobject]@{ProcessId=7002;ImagePath=$awgImage})} 'live Devour native maintenance'
 $null=Refuse-Cl1 {Assert-DevourLegacyNativeProcessInventory @($helper) -CurrentProcessId 7000 -OwnedServiceProcesses @([pscustomobject]@{ProcessId=7001;ImagePath=($awgImage+' extra')})} 'live Devour native maintenance'
 $acl=Get-DevourBootstrapAclContext @('RB_ACL_DETAIL1 {"detail":"path=C:\\fixture\\ancestor; sid=S-1-5-21-10-20-30-512; mask=0x001f01ff; reason=UntrustedWriteRights"}')
 Check-Cl1 ($acl -match '^sid=S-1-5-21-10-20-30-512; mask=0x001f01ff;' -and $acl -match 'path=C:') 'ACL detail lost SID/mask/path'
 'PASS C4a/C4v: real registered AWG argv with exact SCM PID is admitted; mismatched PID/ImagePath remain maintenance owners; LegacyPending chooses old ImagePath; C17 ACL projection preserves SID/mask'
}

# All native writes below stay in this randomly named test directory. Valid
# compiler/tiny-EXE children inherit SetErrorMode and CREATE_NO_WINDOW; they
# never call SCM, WFP, PnP or a registry API.
$fixtureRoot=Join-Path ([IO.Path]::GetTempPath()) ('devour-cl1-'+[Guid]::NewGuid().ToString('N'))
$null=[DevourPrivilegedPathNative]::CreateProtectedFresh($fixtureRoot)
$tiny=Join-Path $fixtureRoot 'cl1-inert.exe';$debtPath=Join-Path $fixtureRoot 'native-operation.json';$loader=Join-Path $fixtureRoot 'fixture-loader.ps1';$badLoader=Join-Path $fixtureRoot 'fixture-policy-loader.ps1'
$dll=Join-Path $HelperDirectory 'DevourInstallerNative.dll';$dllHash=(Get-FileHash -LiteralPath $dll).Hash.ToLowerInvariant();$attempt=[Guid]::NewGuid().ToString('D')
try {
 $csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
 $compile=[DevourInstallerProcess]::RunBounded($csc,@('/nologo','/target:exe','/platform:x64',('/out:'+$tiny),(Join-Path $SourceDirectory 'tests/helpers/WindowsCl1InertProcess.cs')),15000,16384)
 Check-Cl1 (-not$compile.TimedOut -and $compile.ExitCode -eq 0 -and [IO.File]::Exists($tiny)) ('Valid inert EXE compilation failed: '+$compile.Output)
 $literal=$dll.Replace("'","''")
 [IO.File]::WriteAllText($loader,('$Script:DevourInstallerNativeExpectedSha256='''+$dllHash+'''`r`nfunction Initialize-DevourInstallerNative { $p='''+$literal+''';$h=(Get-FileHash -LiteralPath $p).Hash.ToLowerInvariant();if($h -cne $Script:DevourInstallerNativeExpectedSha256){throw ''Fixture DLL pin mismatch''};[void][Reflection.Assembly]::Load([IO.File]::ReadAllBytes($p)) }').Replace('`r`n',"`r`n"),[Text.UTF8Encoding]::new($true))
 $loaderHash=(Get-FileHash -LiteralPath $loader).Hash.ToLowerInvariant()
 & {
  . Import-Cl1 @('Read-DevourNativeOperationDebt','Remove-DevourNativeOperationDebt','Wait-DevourPendingNativeCommands','Complete-DevourNativeOperation','Invoke-DevourBoundedCommand','Invoke-DevourOptionalEngineAction')
  $InstallAttemptId=$attempt;$Script:DevourNativeOperationPending=$false;$Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new();$Script:DevourAttemptId='';$Script:EnableXrayReality=[Management.Automation.SwitchParameter]::new($true)
  function Initialize-DevourInstallerNative {}
  function Get-DevourNativeOperationDebtPath {return $debtPath}
  function Hold-DevourPrivilegedFile {param($Path);Check-Cl1 ($Path -ceq $debtPath) 'Debt proof escaped test directory';return ,[DevourPrivilegedPathNative]::Hold($Path,$false)}
  function Invoke-DevourRetainedNativeCommand {param($Executable,$Arguments,$TimeoutMilliseconds);Check-Cl1 ($Executable -ceq $tiny) 'Native launch escaped valid fixture';return [DevourInstallerProcess]::RunRetained($tiny,$Arguments,$TimeoutMilliseconds,4096,$loader,$loaderHash,$dllHash,$debtPath,$attempt,$false,[Microsoft.Win32.SafeHandles.SafeFileHandle[]]@())}
  $script:foreignNativeInventory=@([pscustomobject]@{Name='sc.exe';ProcessId=7009;ExecutablePath=(Join-Path ([Environment]::SystemDirectory) 'sc.exe');CommandLine='sc.exe query unrelated-service'})
  $script:censusCalls=0;$script:pnpCalls=0
  function Get-CimInstance {$script:censusCalls++;throw 'C4 regression: foreign system sc.exe / transient WMI must not gate fresh completion'}
  function Enter-DevourLegacyNativeReconciliation {$script:pnpCalls++;throw 'C4 regression: foreign PnP queue activity must not gate fresh completion'}
  function Get-DevourRetainedMaintenanceAdapterBinding {throw 'C4g regression: completed uninstall command required an OpenVPN adapter receipt'}
  function Set-DevourOptionalEngineFailure {throw 'C4b regression: unrelated activity disabled optional VLESS'}
  $action=Invoke-DevourOptionalEngineAction -Component VLESS -Stage Version -Action {Invoke-DevourBoundedCommand $tiny @('ok') 30}
  Check-Cl1 ($action.Succeeded -and $action.Value.Output -match 'RB_CL1_INERT_OK' -and -not[IO.File]::Exists($debtPath) -and $Script:EnableXrayReality) 'Fresh successful native operation did not retire only its exact debt'
  $Script:DevourNativeOperationPending=$true
  $null=Refuse-Cl1 {Invoke-DevourOptionalEngineAction -Component VLESS -Stage Version -Action {throw [IO.IOException]::new('fixture recovery WMI transient')}} 'fixture recovery WMI transient'
  Check-Cl1 $Script:EnableXrayReality 'Recovery WMI refusal silently disabled optional VLESS';$Script:DevourNativeOperationPending=$false
  . Import-Cl1 @('Invoke-Uninstall','Invoke-DevourCommittedUninstallCleanup','Invoke-DevourUninstallProtectionCleanup')
  $ServiceName='fixture-cl1-agent';$AmneziaWireGuardServiceName='fixture-cl1-awg';$AmneziaWireGuardReserveServiceName='fixture-cl1-awg-reserve'
  $InstallRoot=Join-Path $fixtureRoot 'inert-installed';$RegistryPath='HKLM:\FIXTURE-NEVER-OPENED\Devour';$Script:NamespacePlan=[pscustomobject]@{LegacyPending=$false}
  $script:registryExists=$true;$script:serviceExists=$true;$script:uninstallTrace=[Collections.Generic.List[string]]::new();$script:uninstallDebt=$null
  function Assert-Elevated {}
  function Assert-DevourProtectedNamespace {param($Root);Check-Cl1 ($Root -ceq $InstallRoot) 'Uninstall namespace escaped fixture'}
  function Assert-DevourPrivilegedPathChain {param($Path,[switch]$CreateDirectory)}
  function Test-Path {param($LiteralPath,$PathType,$ErrorAction)
   if($LiteralPath -ceq $debtPath){return [IO.File]::Exists($debtPath)}
   if($LiteralPath -ceq $RegistryPath){return $script:registryExists}
   if($LiteralPath -ceq $InstallRoot -or $LiteralPath -ceq (Join-Path $InstallRoot '.devour-agent-namespace-v1')){return $true}
   Check-Cl1 ($LiteralPath -ceq (Join-Path $InstallRoot 'identity\awg-reserve') -or $LiteralPath -ceq (Join-Path $InstallRoot '.openvpn-uninstalled-adapters-v1.json')) 'Uninstall path escaped exact fixture set';return $false
  }
  function Get-ItemProperty {param($LiteralPath,$ErrorAction);Check-Cl1 ($LiteralPath -ceq $RegistryPath) 'Registry configuration escaped fixture';return [pscustomobject]@{EnableOpenVpn=0;WireGuardAdapterGuid=[byte[]](1..16)}}
  function Get-DevourUninstallDeletionPlan {param($Configuration);Check-Cl1 ($Configuration.EnableOpenVpn -eq 0) 'Uninstall fixture unexpectedly enabled OpenVPN';return @()}
  function Get-Service {param($Name,$ErrorAction);Check-Cl1 ($Name -in @($ServiceName,$AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName)) 'SCM read escaped fixture';if($Name -ceq $ServiceName -and $script:serviceExists){return [pscustomobject]@{Name=$ServiceName;Status='Stopped'}};return $null}
  function Get-DevourUninstallServiceRegistration {param($Name);if($Name -ceq $ServiceName -and $script:serviceExists){return 0};return 1060}
  function Stop-DevourServicesAndWait {param($Root);Check-Cl1 ($Root -ceq $InstallRoot) 'Stop boundary escaped fixture';Wait-DevourPendingNativeCommands;$script:uninstallTrace.Add('stopped')}
  function Invoke-InstalledStandbyCleanup {param($Root,[switch]$ForUninstall);Check-Cl1 ($ForUninstall -and $script:uninstallTrace.Contains('stopped')) 'Protection cleanup preceded stop';$null=Invoke-DevourBoundedCommand $tiny @('ok') 30;$script:uninstallTrace.Add('standby')}
  function Invoke-OwnedWfpCleanup {param([switch]$RecoverableProbe,[switch]$LegacyNamespace);$null=Invoke-DevourBoundedCommand $tiny @('ok') 30;$script:uninstallTrace.Add('wfp')}
  function Invoke-DevourLegacyFirewallCleanup {$script:uninstallTrace.Add('firewall')}
  function Save-DevourUninstalledOpenVpnOwnership {$script:uninstallTrace.Add('adapter-snapshot-empty')}
  function Remove-OpenVpnAdapters {$script:uninstallTrace.Add('adapters-empty')}
  function Remove-DevourOwnedSignInValues {$script:uninstallTrace.Add('sign-in')}
  function Remove-DevourUninstalledRecoveryRecords {$script:uninstallTrace.Add('recovery')}
  function Write-DevourPrivateBytes {param($Path,$Bytes);Check-Cl1 ($Path.EndsWith('DevourInstallLogs\NativeOperations\uninstall-cleanup-debt-v1.json')) 'Cleanup debt escaped inert writer';$script:uninstallDebt=[Text.Encoding]::UTF8.GetString($Bytes)|ConvertFrom-Json}
  function Invoke-DevourScCommand {param($Action,$Name);Check-Cl1 ($Action -ceq 'delete' -and $Name -ceq $ServiceName -and $script:uninstallTrace.Contains('wfp')) 'SCM deletion escaped stopped owned fixture';$result=Invoke-DevourBoundedCommand $tiny @('ok') 30;$global:LASTEXITCODE=$result.ExitCode;$script:serviceExists=$false;$script:uninstallTrace.Add('delete-service')}
  function Remove-Item {param($LiteralPath,[switch]$Recurse,[switch]$Force,$ErrorAction);Check-Cl1 ($LiteralPath -ceq $RegistryPath -and -not$script:serviceExists) 'Registry cleanup escaped fixture or preceded service delete';$script:registryExists=$false;$script:uninstallTrace.Add('delete-registry')}
  Invoke-Uninstall
  Check-Cl1 (-not$script:serviceExists -and -not$script:registryExists -and $script:uninstallDebt.state -ceq 'COMPLETE' -and -not[IO.File]::Exists($debtPath) -and $script:censusCalls -eq 0 -and $script:pnpCalls -eq 0) 'Actual no-OpenVPN uninstall did not delete stopped fixture service/key after real native completion without machine census'
  'PASS C4b/C4g: actual Invoke-Uninstall without OpenVPN runs real WaitPending/protected debt parser/empty-job completion around valid native children, then deletes only inert stopped service/key; WMI/PnP/adapter binding are forbidden; optional VLESS stays enabled'
 }
 [IO.File]::WriteAllText($badLoader,('$Script:DevourInstallerNativeExpectedSha256='''+$dllHash+'''`r`n[Console]::Error.Write((''x''*12000));function Initialize-DevourInstallerNative {throw [UnauthorizedAccessException]::new(''RB_CL1_POLICY_DENIED: отказ политики, Win32=5'')}').Replace('`r`n',"`r`n"),[Text.UTF8Encoding]::new($true))
 $badHash=(Get-FileHash -LiteralPath $badLoader).Hash.ToLowerInvariant();$caught=$null
 try {[DevourInstallerProcess]::RunRetained($tiny,@('ok'),30000,4096,$badLoader,$badHash,$dllHash,$debtPath,$attempt,$false,[Microsoft.Win32.SafeHandles.SafeFileHandle[]]@())|Out-Null}catch{$caught=$_}
 Check-Cl1 ($null -ne $caught) 'Retention policy refusal became success'
 $details=Get-DevourNativeIoFailureDetails $caught
 Check-Cl1 ($details.powershell_language_mode -ceq 'FullLanguage' -and $details.retention_host_exit -ne 0 -and $details.retention_stderr_truncated -and $details.retention_stderr -match 'RB_CL1_POLICY_DENIED') 'Retention failure lost real host exit/language/truncation/policy cause'
 $origin=$caught.Exception;while($origin -and -not$origin.Data['DevourRetentionStderr']){$origin=$origin.InnerException}
 Check-Cl1 ($null -ne $origin -and ([string]$origin.Data['DevourRetentionStderr']).Length -le 8192 -and $origin.Data['DevourRetentionStderr'] -match 'RB_CL1_POLICY_DENIED' -and $origin.Data['DevourRetentionStderr'] -match 'отказ политики') 'Bounded UTF8 host stderr lost its real policy cause'
 'PASS C36: actual retained PowerShell refusal keeps bounded stderr tail, UTF8 reason, host path/exit and reported LanguageMode even after 12000 stderr characters'
} finally {
 # Paths were constructed under one fresh fixture root; no recursive removal.
 foreach($leaf in @($tiny,$debtPath,$loader,$badLoader)){if([IO.File]::Exists($leaf)){[IO.File]::Delete($leaf)}}
 if([IO.Directory]::Exists($fixtureRoot)){[IO.Directory]::Delete($fixtureRoot,$false)}
}
'PASS Windows installer CL1 focused regressions; no installed app/service/profile/hive/WFP/PnP state was read or changed.'
