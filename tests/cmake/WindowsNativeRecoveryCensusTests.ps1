param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Initialize-DevourInstallerNative {throw 'Inert census fixture forbids the production native initializer'}
function Initialize-DevourInstallLogNative {throw 'Inert census fixture forbids protected native log initialization'}
function Check-Census([bool]$Value,[string]$Why){if(-not$Value){throw $Why}}
function Refuse-Census([scriptblock]$Action,[string]$Pattern){
 $caught=$null;try{&$Action}catch{$caught=$_}
 Check-Census ($null -ne $caught) ('Unsafe census admitted: '+$Pattern)
 Check-Census ($caught.Exception.Message -match $Pattern) ('Unexpected census refusal: '+$caught.Exception.Message)
}
# Source extraction only. Every inventory/ownership/lease boundary below is
# inert; this test starts no process and reads no installed/privileged state.
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check-Census ($errors.Count -eq 0) 'Provisioner syntax'
foreach($name in @('Assert-DevourLegacyNativeProcessInventory','Resolve-DevourOrphanedNativeOperation')){
 $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
 Check-Census ($null -ne $node) ('Missing product census function '+$name)
 . ([scriptblock]::Create($node.Extent.Text))
}
$foreignShell=[pscustomobject]@{Name='powershell.exe';ProcessId=7001;CommandLine=$null}
Check-Census (-not(Assert-DevourLegacyNativeProcessInventory @($foreignShell) -CurrentProcessId 7000 -KnownOwnerQuiescent)) 'Modern quiescent owner inferred MSI authority from a foreign shell'
Refuse-Census {Assert-DevourLegacyNativeProcessInventory @($foreignShell) -CurrentProcessId 7000} 'pid=7001; name=powershell.exe'
$foreignAgent=[pscustomobject]@{Name='DevourVpnAgent.exe';ProcessId=7002;CommandLine=$null}
Check-Census (-not(Assert-DevourLegacyNativeProcessInventory @($foreignAgent) -CurrentProcessId 7000 -KnownOwnerQuiescent)) 'Modern quiescent owner inferred MSI authority from an unreadable agent'
Refuse-Census {Assert-DevourLegacyNativeProcessInventory @($foreignAgent) -CurrentProcessId 7000} 'pid=7002; name=devourvpnagent.exe'
foreach($name in @('powershell.exe','pwsh.exe','DevourVpnAgent.exe','devour-vpn-agent.exe')){
 $unknownOwner=[pscustomobject]@{Name=$name;ProcessId=7006;CommandLine=$null}
 Check-Census (-not(Assert-DevourLegacyNativeProcessInventory @($unknownOwner) -CurrentProcessId 7000 -KnownOwnerQuiescent)) ('Modern completed job blocked by unrelated unreadable '+$name)
 Refuse-Census {Assert-DevourLegacyNativeProcessInventory @($unknownOwner) -CurrentProcessId 7000} ('pid=7006; name='+[regex]::Escape($name.ToLowerInvariant()))
}
foreach($name in @('DevourVpnAgent.exe','devour-vpn-agent.exe')){
 $maintenance=[pscustomobject]@{Name=$name;ProcessId=7007;CommandLine=($name+' --remove-owned-wfp-policy')}
 Refuse-Census {Assert-DevourLegacyNativeProcessInventory @($maintenance) -CurrentProcessId 7000 -KnownOwnerQuiescent} 'live Devour native maintenance'
 Refuse-Census {Assert-DevourLegacyNativeProcessInventory @($maintenance) -CurrentProcessId 7000} 'live Devour native maintenance'
}
$retainedShell=[pscustomobject]@{Name='powershell.exe';ProcessId=7003;CommandLine='powershell.exe -Command RunRetainedChild'}
Refuse-Census {Assert-DevourLegacyNativeProcessInventory @($retainedShell) -CurrentProcessId 7000} 'live Devour retention'
Refuse-Census {Assert-DevourLegacyNativeProcessInventory @($retainedShell) -CurrentProcessId 7000 -KnownOwnerQuiescent} 'live Devour retention'
$msiImage=Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'
$msi=[pscustomobject]@{Name='msiexec.exe';ProcessId=7004;ExecutablePath=$msiImage;CommandLine=$null}
Refuse-Census {Assert-DevourLegacyNativeProcessInventory @($msi) -CurrentProcessId 7000 -KnownOwnerQuiescent} 'possible MSI owner'
$msi.CommandLine='msiexec.exe /i C:\fixture\OpenVPN-2.7.5-I001-amd64.msi'
Refuse-Census {Assert-DevourLegacyNativeProcessInventory @($msi) -CurrentProcessId 7000 -KnownOwnerQuiescent} 'retained OpenVPN MSI'
$msi.CommandLine='msiexec.exe /i other.msi';$msi.ExecutablePath='C:\fixture\msiexec.exe'
Refuse-Census {Assert-DevourLegacyNativeProcessInventory @($msi) -CurrentProcessId 7000 -KnownOwnerQuiescent} 'possible MSI owner'
foreach($name in @('tapctl.exe','pnputil.exe','devcon.exe','dism.exe','sc.exe')){
 $mutator=[pscustomobject]@{Name=$name;ProcessId=7005;CommandLine=$null}
 Refuse-Census {Assert-DevourLegacyNativeProcessInventory @($mutator) -CurrentProcessId 7000 -KnownOwnerQuiescent} 'live native installer/mutator'
}
$InstallRoot=Join-Path $env:ProgramData 'DevourAgent'
$script:censusTrace=[Collections.Generic.List[string]]::new();$script:msiBusy=$false
$script:mutationHold=$null;$script:msiHold=$null
function Enter-DevourLegacyNativeReconciliation {$script:censusTrace.Add('mutation');$script:mutationHold=[IO.MemoryStream]::new();return ,$script:mutationHold}
function Enter-DevourLegacyMsiExecutionReconciliation {$script:censusTrace.Add('msi');if($script:msiBusy){throw [IO.IOException]::new('inert MSI busy')};$script:msiHold=[IO.MemoryStream]::new();return ,$script:msiHold}
function Get-DevourNativeRecoveryRoot {return $InstallRoot}
function Get-DevourNativeRecoveryServiceProcesses {param($Root);Check-Census ($Root -ceq $InstallRoot) 'Service census escaped inert root';return @()}
function Get-CimInstance {param($ClassName,$OperationTimeoutSec,$ErrorAction);Check-Census ($ClassName -ceq 'Win32_Process' -and $OperationTimeoutSec -eq 30) 'Unbounded census';return @($foreignShell,$foreignAgent)}
function Test-Path {param($LiteralPath);Check-Census ($LiteralPath -ceq $InstallRoot) 'Namespace escaped';return $true}
function Assert-DevourProtectedNamespace {param($Root);$script:censusTrace.Add('namespace')}
function Assert-DevourPartialTupleOwnership {$script:censusTrace.Add('tuple')}
function Assert-DevourOwnedServiceRegistration {param($Root);$script:censusTrace.Add('services')}
function Remove-DevourNativeOperationDebt {param($Debt)
 Check-Census ($script:mutationHold.CanRead -and $script:msiHold.CanRead -and $Debt.Identity -ceq 'observed-inert-identity') 'Debt retired without held leases or original identity'
 $script:censusTrace.Add('retire')
}
$modern=[pscustomobject]@{OwnerKnown=$true;State='TERMINAL';Identity='observed-inert-identity'}
$legacy=[pscustomobject]@{OwnerKnown=$false;State='TERMINAL';Identity='observed-inert-identity'}
Resolve-DevourOrphanedNativeOperation $modern -KnownOwnerQuiescent
Check-Census (($script:censusTrace -join ',') -ceq 'mutation,msi,namespace,tuple,services,retire' -and -not$script:mutationHold.CanRead -and -not$script:msiHold.CanRead) 'Modern orphan omitted held serialization/ownership proof'
$script:censusTrace.Clear();$script:msiBusy=$true
Refuse-Census {Resolve-DevourOrphanedNativeOperation $modern -KnownOwnerQuiescent} 'inert MSI busy'
Check-Census (-not$script:censusTrace.Contains('retire') -and -not$script:mutationHold.CanRead) 'Busy MSI server released debt or leaked mutation hold'
$script:censusTrace.Clear();$script:msiBusy=$false
Refuse-Census {Resolve-DevourOrphanedNativeOperation $legacy -Legacy} 'pid=7001; name=powershell.exe'
Check-Census (-not$script:censusTrace.Contains('retire')) 'Unknown legacy host released debt'
Refuse-Census {Resolve-DevourOrphanedNativeOperation $legacy -KnownOwnerQuiescent} 'requires a modern owner identity'
Refuse-Census {Resolve-DevourOrphanedNativeOperation $modern -Legacy -KnownOwnerQuiescent} 'requires a modern owner identity'
'PASS inert native recovery census: proven modern orphan admits null command line for all four shell/agent names; legacy unknown owner and readable retention/maintenance still refuse; MSI RPC/native mutators and retained serialization/ownership gates preserved.'
