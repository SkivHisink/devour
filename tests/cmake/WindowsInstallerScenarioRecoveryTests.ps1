param([Parameter(Mandatory)][string]$SourceDirectory,[string]$HelperDirectory='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility
Import-Module Microsoft.PowerShell.Management
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
# Load the exact pinned built helper for CleanupProfiles with an explicit
# in-memory backend. The top-level native entry remains forbidden.
if(-not $HelperDirectory){$HelperDirectory=Join-Path $SourceDirectory 'out/build/desktop-windows-release/installer-native'}
$fixtureHelper=$HelperDirectory
$fixtureLoader=Join-Path $fixtureHelper 'devour-installer-native.ps1'
$fixturePin=[regex]::Match([IO.File]::ReadAllText($fixtureLoader),"DevourInstallerNativeExpectedSha256='([a-f0-9]{64})'")
if(-not $fixturePin.Success){throw 'Built fixture loader has no immutable assembly pin'}
$fixtureNativeBytes=[IO.File]::ReadAllBytes((Join-Path $fixtureHelper 'DevourInstallerNative.dll'))
$fixtureSha=[Security.Cryptography.SHA256]::Create()
try{$fixtureHash=[BitConverter]::ToString($fixtureSha.ComputeHash($fixtureNativeBytes)).Replace('-','').ToLowerInvariant()}finally{$fixtureSha.Dispose()}
if($fixtureHash -cne $fixturePin.Groups[1].Value){throw 'Built fixture helper differs from its exact loader pin'}
[void][Reflection.Assembly]::Load($fixtureNativeBytes)
Add-Type -Path (Join-Path $SourceDirectory 'tests/unit/WindowsSignInCleanupTests.cs') -ReferencedAssemblies (Join-Path $fixtureHelper 'DevourInstallerNative.dll')
function Initialize-DevourInstallerNative {throw 'Native top-level cleanup is forbidden in the scenario fixture'}
function Initialize-DevourInstallLogNative {throw 'Inert scenario fixture forbids protected native log initialization'}
function Check([bool]$Ok,[string]$Why){if(-not$Ok){throw $Why}}
function Refuses([scriptblock]$Action,[string]$Why){$caught=$false;try{&$Action|Out-Null}catch{$caught=$true};Check $caught $Why}
function Assert-ScenarioSignInFixtureBoundary {
 Check ([WindowsSignInCleanupTests].GetNestedType('Backend',[Reflection.BindingFlags]::NonPublic).GetInterface('IDevourSignInCleanupBackend') -eq [IDevourSignInCleanupBackend]) 'Scenario cleanup requires the audited in-memory backend'
}
function Invoke-ScenarioSignInCleanup {
 Assert-ScenarioSignInFixtureBoundary
 $backendType=[WindowsSignInCleanupTests].GetNestedType('Backend',[Reflection.BindingFlags]::NonPublic)
 $backend=[Activator]::CreateInstance($backendType,$true)
 $add=$backendType.GetMethod('Add',[Reflection.BindingFlags]'Instance,NonPublic')
 $owned=$add.Invoke($backend,@(1001,[string]$script:run[$run1],[uint32]1))
 $foreign=$add.Invoke($backend,@(1002,[string]$script:run[$run2],[uint32]1))
 $failures=@([DevourSignInCleanupNative]::CleanupProfiles($backend,('"'+$canonical+'" --at-sign-in')))
 Check ($failures.Count -eq 0) 'In-memory sign-in cleanup failed'
 $deleted=$owned.GetType().GetField('Deleted',[Reflection.BindingFlags]'Instance,NonPublic')
 if($deleted.GetValue($owned) -eq 1){$script:removedRun+=$run1}
 if($deleted.GetValue($foreign) -eq 1){$script:removedRun+=$run2}
}
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Production installer parse failed'
foreach($name in @('Remove-DevourStaleRecoveryRecords','Remove-DevourStalePrivateTemporaryFiles','Assert-DevourClientPublicationReady','Remove-DevourOwnedSignInValues','Remove-DevourUninstalledRecoveryRecords','ConvertTo-DevourOwnedServiceSnapshot','Get-DevourOptionalEnginePinComponent','Get-DevourOptionalEngineUnavailableReason','Get-DevourWithoutOptionalEngineValues','ConvertTo-DevourWithoutOptionalEnginePrepared','Get-DevourCorePublicationValues','ConvertTo-DevourCorePrepared','Test-DevourOpenVpnRuntimePinPath','Get-DevourOpenVpnRuntimeNames','Invoke-DevourOptionalEngineAction','Invoke-DevourOptionalOpenVpnAction','Invoke-DevourPreparedOptionalEngineSelfCheck','Invoke-DevourPreparedOptionalOpenVpnSelfCheck')){
 $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
 Check ([bool]$node) ('Missing production '+$name)
 $text=$node.Extent.Text
 if($name -ceq 'Remove-DevourOwnedSignInValues'){
  $statements=$node.Body.EndBlock.Statements
  Check ($statements.Count -eq 2 -and $statements[0].Extent.Text -ceq 'Initialize-DevourInstallerNative' -and $statements[1].Extent.Text -ceq '[DevourSignInCleanupNative]::CleanupAll()') 'Unreviewed top-level sign-in cleanup shape'
  $body=$node.Body.Extent.Text
  $unprojected=[scriptblock]::Create($body.Substring(1,$body.Length-2))
  $guardFailure=$null;try{&$unprojected}catch{$guardFailure=$_}
  Check ($guardFailure -and $guardFailure.Exception.Message -ceq 'Native top-level cleanup is forbidden in the scenario fixture') 'Unprojected native cleanup did not stop at the negative guard'
  $text=$text.Replace('Initialize-DevourInstallerNative','Assert-ScenarioSignInFixtureBoundary').Replace('[DevourSignInCleanupNative]::CleanupAll()','Invoke-ScenarioSignInCleanup')
  Check (-not$text.Contains('CleanupAll')) 'Live sign-in entry escaped the inert projection'
 }
 . ([scriptblock]::Create($text))
}
$InstallRoot=[IO.Path]::GetFullPath((Join-Path $env:TEMP ('devour-installer-scenarios-'+[Guid]::NewGuid().ToString('N'))))
[void][IO.Directory]::CreateDirectory($InstallRoot)
$RegistryPath='HKLM:\SYNTHETIC-NEVER-OPENED';$PipeName='\\.\pipe\Devour.VpnAgent.v1';$Script:LiveTransaction=[pscustomobject]@{Durable=$true}
$script:current=$null;$script:deleted=[Collections.Generic.List[string]]::new();$script:backups=[Collections.Generic.List[string]]::new()
function Assert-DevourProtectedNamespace {param($Root);Check ($Root -ceq $InstallRoot) 'Namespace escaped fixture'}
function Assert-DevourPartialTupleOwnership {}
function Assert-DevourPrivilegedPathChain {param($Path);Check ($Path -ceq $InstallRoot -or $Path.StartsWith($InstallRoot+'\')) 'Temporary-file inspection escaped fixture'}
function Hold-DevourPrivilegedFile {param($Path);Check ($Path.StartsWith($InstallRoot+'\')) 'Hold escaped fixture';return ,[IO.MemoryStream]::new()}
function Backup-LiveFile {param($Path);$script:backups.Add($Path)}
function Remove-DevourCanonicalUninstallFile {param($Path);Check ($Path.StartsWith($InstallRoot+'\')) 'Deletion escaped own fixture';$script:deleted.Add($Path);[IO.File]::Delete($Path)}
function Test-Path {param($LiteralPath,$PathType)
 if($LiteralPath -ceq $RegistryPath){return $null -ne $script:current}
 if($LiteralPath -like 'Registry::*'){return $true}
 return $(if($PathType){Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -PathType $PathType}else{Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath})
}
function Get-ItemProperty {param($LiteralPath,$ErrorAction)
 if($LiteralPath -ceq $RegistryPath){return $script:current}
 if($LiteralPath -like '*Session Manager'){return $script:pending}
 return [pscustomobject]@{'Devour'=$script:run[$LiteralPath]}
}
try {
 $receipt=Join-Path $InstallRoot '.prepared-relocation-v1.json';$intent=Join-Path $InstallRoot '.openvpn-recovery-intent-v1.json'
 $values=[ordered]@{PipeName=@{type='String';value=$PipeName};IdentityDirectory=@{type='String';value=(Join-Path $InstallRoot 'identity')};AllowedClientSha256=@{type='String';value=('a'*64)}}
 $doc=[ordered]@{magic='RBPREP2';phase='Prepared';root=$InstallRoot;agent=(Join-Path $InstallRoot 'DevourVpnAgent.exe');agent_sha256=('b'*64);policy='own-policy';values=$values}
 [IO.File]::WriteAllText($receipt,($doc|ConvertTo-Json -Depth 8 -Compress))
 $preflight=$doc|ConvertTo-Json -Depth 8 -Compress|ConvertFrom-Json;$preflight.magic='RBPF1';$preflight.phase='Preflight'
 [IO.File]::WriteAllText($intent,([ordered]@{magic='RBOVINT1';phase='Pending';preflight=$preflight}|ConvertTo-Json -Depth 9 -Compress))
 Remove-DevourStaleRecoveryRecords
 Check ($script:deleted.Count -eq 2 -and $script:backups.Count -eq 2 -and -not[IO.File]::Exists($receipt) -and -not[IO.File]::Exists($intent)) 'A3: uncommitted own receipt/intent poisoned repair instead of being backed up and retired'
 $script:current=[pscustomobject]@{ClientUsersPolicyV1='current-policy';PipeName=$PipeName;IdentityDirectory=(Join-Path $InstallRoot 'identity');AllowedClientSha256=('c'*64)}
 [IO.File]::WriteAllText($receipt,($doc|ConvertTo-Json -Depth 8 -Compress));Remove-DevourStaleRecoveryRecords
 Check (-not[IO.File]::Exists($receipt) -and $script:current.ClientUsersPolicyV1 -ceq 'current-policy') 'A3: stale receipt imported/changed committed policy'
 [IO.File]::WriteAllText($doc.agent,'inert authenticated installed fixture')
 $doc.agent_sha256=(Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $doc.agent -Algorithm SHA256).Hash.ToLowerInvariant();$doc.policy='current-policy';$values.AllowedClientSha256.value='c'*64
 [IO.File]::WriteAllText($receipt,($doc|ConvertTo-Json -Depth 8 -Compress));$before=$script:deleted.Count
 Remove-DevourStaleRecoveryRecords
 Check ([IO.File]::Exists($receipt) -and $script:deleted.Count -eq $before) 'A3: matching live recovery authority was retired'
 $doc.root='C:\FOREIGN';[IO.File]::WriteAllText($receipt,($doc|ConvertTo-Json -Depth 8 -Compress))
 Refuses {Remove-DevourStaleRecoveryRecords} 'R2: foreign receipt namespace was adopted'
 Check ([IO.File]::Exists($receipt)) 'R2: foreign record was changed'
 [IO.File]::Delete($receipt)
 $ownedTemp=Join-Path $InstallRoot ('DevourVpnAgent.exe.'+('a'*32)+'.tmp');$foreignTemp=Join-Path $InstallRoot 'foreign.tmp'
 [IO.File]::WriteAllText($ownedTemp,'inert own interrupted write');[IO.File]::WriteAllText($foreignTemp,'foreign data')
 [IO.File]::SetLastWriteTimeUtc($ownedTemp,[DateTime]::UtcNow.AddMinutes(-20))
 Remove-DevourStalePrivateTemporaryFiles
 Check (-not[IO.File]::Exists($ownedTemp) -and [IO.File]::ReadAllText($foreignTemp) -ceq 'foreign data') 'A3/R2: temporary cleanup retained exact own scratch or changed foreign scratch'

 $canonical=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Devour\bin\Devour.exe'
 $script:pending=[pscustomobject]@{PendingFileRenameOperations=@('\??\C:\Foreign\Devour.exe','')}
 Assert-DevourClientPublicationReady $canonical
 $script:pending=[pscustomobject]@{PendingFileRenameOperations2=@('\??\C:\temporary-new-gui.tmp',('!\??\'+$canonical))}
 Refuses {Assert-DevourClientPublicationReady $canonical} 'A7: pending GUI replacement pinned old executable'

 $good=[pscustomobject]@{Dependencies=@('BFE','Nsi','Tcpip');ResetPeriod=86400;RebootMessage='';Command='';ActionTypes=@(1,1,1);ActionDelays=@(5000,15000,60000);FailureOnNonCrash=$true}
 $snapshot=ConvertTo-DevourOwnedServiceSnapshot $good
 Check (($snapshot.Dependencies -join '/') -ceq 'BFE/Nsi/Tcpip' -and $snapshot.ActionDelays[2] -eq 60000 -and $snapshot.FailureOnNonCrash) 'B1/G4: rollback lost recovery/dependency configuration'
 $bad=$good|ConvertTo-Json -Compress|ConvertFrom-Json;$bad.ActionTypes=@(4)
 Refuses {ConvertTo-DevourOwnedServiceSnapshot $bad} 'Recovery snapshot accepted unsupported action/mismatched arrays'
 $bad=$good|ConvertTo-Json -Compress|ConvertFrom-Json;$bad.Dependencies=@(('BFE'+[char]0+'Foreign'))
 Refuses {ConvertTo-DevourOwnedServiceSnapshot $bad} 'Recovery snapshot admitted embedded NUL dependency'

 # Execute the actual isolation algorithm. Only Hysteria is quarantined;
 # the independent mandatory core succeeds and healthy siblings survive.
 $AgentExecutable=Join-Path $InstallRoot 'package\agent.exe';$Script:DevourAttemptId='';$Script:DevourOptionalEngineRecords=$null;$Script:DevourOptionalEngineUnavailableReasons=$null
 $Script:EnableAmneziaWireGuard=[Management.Automation.SwitchParameter]::new($true);$Script:EnableHysteria2=[Management.Automation.SwitchParameter]::new($true);$Script:EnableXrayReality=[Management.Automation.SwitchParameter]::new($true);$Script:EnableOpenVpn=[Management.Automation.SwitchParameter]::new($false)
 $Script:OpenVpnUnavailableReason='';$script:coreFails=$false;$script:checks=[Collections.Generic.List[string]]::new()
 function Get-DevourPreflightPath {return (Join-Path $InstallRoot '.inert-preflight.json')}
 function Get-DevourPreparedPath {return (Join-Path $InstallRoot '.inert-prepared.json')}
 function Write-DevourPreparedReceipt {param($Receipt,$Path,[switch]$PreflightOnly);Check ($PreflightOnly -and $Path -ceq (Get-DevourPreflightPath)) 'Isolation attempted live publication'}
 function Invoke-DevourPreparedSelfCheck {param($Prepared,$DocumentPath)
  $v=$Prepared.Document.values;$script:checks.Add(([string]$v.EnableAmneziaWireGuard.value+[string]$v.EnableHysteria2.value+[string]$v.EnableXrayReality.value))
  if($script:coreFails){throw [InvalidOperationException]::new('MANDATORY-CORE-REFUSAL')}
  if($v.EnableHysteria2.value -eq 1){throw [ComponentModel.Win32Exception]::new(32,'quarantined hysteria.exe')}
 }
 $v=[ordered]@{EnableWireGuard=@{type='DWord';value=1};EnableAmneziaWireGuard=@{type='DWord';value=1};EnableHysteria2=@{type='DWord';value=1};EnableXrayReality=@{type='DWord';value=1};EnableOpenVpn=@{type='DWord';value=0}}
 $corePin=Join-Path $InstallRoot 'DevourVpnAgent.exe';$hyPin=Join-Path $InstallRoot 'engines\hysteria2\hysteria.exe'
 $pins=[ordered]@{};$pins[$corePin]='a'*64;$pins[$AgentExecutable]='b'*64;$pins[(Join-Path $InstallRoot 'package\Devour.exe')]='c'*64;$pins[$hyPin]='d'*64
 $prepared=[pscustomobject]@{Document=([ordered]@{magic='RBPF1';phase='Preflight';values=$v;pins=$pins}|ConvertTo-Json -Depth 8 -Compress|ConvertFrom-Json)}
 $outcome=Invoke-DevourPreparedOptionalOpenVpnSelfCheck $prepared -DocumentPath (Get-DevourPreflightPath)
 Check ($outcome.Document.values.EnableWireGuard.value -eq 1 -and $outcome.Document.values.EnableAmneziaWireGuard.value -eq 1 -and $outcome.Document.values.EnableXrayReality.value -eq 1 -and $outcome.Document.values.EnableHysteria2.value -eq 0 -and $outcome.Document.values.Hysteria2UnavailableReason.value) 'A5: quarantine erased healthy engines/core or omitted the durable reason'
 Check (($script:checks -join ',') -ceq '111,000,100,010,001,101') 'A5: optional failure was classified without mandatory core and independent component proofs'
 Check ($outcome.Document.pins.PSObject.Properties[$corePin].Value -ceq ('a'*64) -and -not$outcome.Document.pins.PSObject.Properties[$hyPin]) 'A5: optional isolation retained the failed runtime pin or changed mandatory authority'
 $script:coreFails=$true;$Script:DevourOptionalEngineRecords=$null;$Script:DevourOptionalEngineUnavailableReasons=$null
 Refuses {Invoke-DevourPreparedOptionalOpenVpnSelfCheck $prepared -DocumentPath (Get-DevourPreflightPath)} 'A5: core policy refusal was swallowed as optional'
 Check (-not$Script:DevourOptionalEngineRecords) 'A5: core refusal was attributed to an optional engine'

 [void][IO.Directory]::CreateDirectory((Join-Path $InstallRoot 'identity'))
 $retainedIdentity=Join-Path $InstallRoot 'identity\inert-identity-fixture.txt';[IO.File]::WriteAllText($retainedIdentity,'retained activation identity sentinel')
 foreach($leaf in @('.prepared-relocation-v1.json','.openvpn-recovery-intent-v1.json','.retired-prepared-relocation-v1.json','.retired-openvpn-recovery-intent-v1.json')){[IO.File]::WriteAllText((Join-Path $InstallRoot $leaf),'inactive own recovery observation')}
 Remove-DevourUninstalledRecoveryRecords
 Check (-not[IO.File]::Exists($receipt) -and -not[IO.File]::Exists($intent) -and [IO.File]::ReadAllText($retainedIdentity) -ceq 'retained activation identity sentinel' -and [IO.File]::Exists($foreignTemp)) 'J1/A4: recovery cleanup retained owner observations or changed identity/foreign data'

 # Loaded user hives: remove only the exact app-created command/value.
 $sid1='S-1-5-21-1-2-3-1001';$sid2='S-1-5-21-1-2-3-1002';$script:run=@{};$script:removedRun=@()
 $run1='Registry::HKEY_USERS\'+$sid1+'\Software\Microsoft\Windows\CurrentVersion\Run';$run2='Registry::HKEY_USERS\'+$sid2+'\Software\Microsoft\Windows\CurrentVersion\Run'
 $script:run[$run1]='"'+$canonical+'" --at-sign-in';$script:run[$run2]='"C:\Foreign\Devour.exe" --at-sign-in'
 function Get-ChildItem {param($LiteralPath,$ErrorAction);Check ($LiteralPath -ceq 'Registry::HKEY_USERS') 'User hive enumeration escaped fixed root';return @([pscustomobject]@{PSChildName=$sid1},[pscustomobject]@{PSChildName=$sid2},[pscustomobject]@{PSChildName='S-1-5-18'})}
 function Remove-ItemProperty {param($LiteralPath,$Name,$ErrorAction);Check ($Name -ceq 'Devour') 'Removed foreign Run value';$script:removedRun+= $LiteralPath}
 Remove-DevourOwnedSignInValues
 Check ($script:removedRun.Count -eq 1 -and $script:removedRun[0] -ceq $run1) 'J1/R2: exact owned sign-in command was retained or foreign command removed'
 Write-Output 'Installer scenario recovery PASS: A3 stale own records, A5 isolated quarantine/core refusal, A7 pending GUI, SCM rollback types, J1 exact Run ownership'
}finally{
 $resolved=[IO.Path]::GetFullPath($InstallRoot)
 Check ($resolved.StartsWith([IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')+'\') -and [IO.Path]::GetFileName($resolved).StartsWith('devour-installer-scenarios-')) 'Fixture cleanup escaped TEMP'
 [IO.Directory]::Delete($resolved,$true)
}
