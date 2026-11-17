param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Initialize-DevourInstallerNative {throw 'Inert cleanup fixture forbids the production native initializer'}
function Initialize-DevourInstallLogNative {throw 'Inert cleanup fixture forbids protected native log initialization'}
function Check-WfpDetail([bool]$Value,[string]$Why){if(-not$Value){throw $Why}}
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check-WfpDetail ($errors.Count -eq 0) 'Provisioner syntax'
foreach($name in @('Invoke-WfpCleanupAgentCommand','Invoke-OwnedWfpCleanup','Invoke-DevourCutoverStage')){
 $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
 Check-WfpDetail ($null -ne $node) ('Missing production cleanup function '+$name)
 . ([scriptblock]::Create($node.Extent.Text))
}
# All executable/path/dispatch/log boundaries are in memory. Never launch an
# executable, load a native helper, or touch actual WFP, services or registry.
$script:DevourAttemptId='';$script:DevourAttemptPrimary=$null;$script:DevourAttemptFailureDetails=$null
$CleanupAgentExecutable='C:\inert-fixture\devour-vpn-agent.exe';$InstallRoot='C:\inert-fixture'
$script:fixtureMode='exit';$script:releaseFails=$false;$script:fixtureOrigin=$null;$script:earlyDetails=''
$script:wfpTrace=[Collections.Generic.List[string]]::new()
function Test-Path {param($LiteralPath,$PathType);Check-WfpDetail ($LiteralPath -ceq $CleanupAgentExecutable) 'Cleanup path escaped';return $true}
function Get-Item {param($LiteralPath,[switch]$Force,$ErrorAction);Check-WfpDetail ($LiteralPath -ceq $CleanupAgentExecutable) 'Agent lookup escaped';return [pscustomobject]@{FullName='C:\';Attributes=[IO.FileAttributes]::Normal}}
function Assert-DevourPrivilegedExecutable {param($Path,$ExpectedSha256)
 Check-WfpDetail ($Path -ceq $CleanupAgentExecutable -and $ExpectedSha256 -ceq ('a'*64)) 'Agent pin omitted'
 $script:wfpTrace.Add('pin')
 $handle=[pscustomobject]@{Disposed=$false}
 $handle|Add-Member ScriptMethod Dispose {$this.Disposed=$true;$script:wfpTrace.Add('release');if($script:releaseFails){throw [ComponentModel.Win32Exception]::new(32,'Inert agent hold release failed')}}
 return $handle
}
function Invoke-DevourBoundedCommand {param([string]$Executable,[string[]]$Arguments,[int]$TimeoutSeconds)
 Check-WfpDetail ($Executable -ceq $CleanupAgentExecutable -and @($Arguments).Count -eq 1 -and $Arguments[0] -ceq '--remove-legacy-owned-wfp-policy' -and $TimeoutSeconds -eq 30) 'Cleanup dispatch changed authority or deadline'
 $script:wfpTrace.Add('command')
 switch($script:fixtureMode){
  'exit' {return [pscustomobject]@{ExitCode=19}}
  'ok' {return [pscustomobject]@{ExitCode=0}}
  'native' {
   $native=[ComponentModel.Win32Exception]::new(5,'Inert process admission denied')
   $script:fixtureOrigin=[IO.IOException]::new('Inert dispatch failed',$native)
   $script:fixtureOrigin.Data['DevourNativeIoOperation']='CreateProcessW'
   $script:fixtureOrigin.Data['DevourNativeIoPath']=$Executable
   throw $script:fixtureOrigin
  }
  'pre-frozen' {
   Set-DevourInstallFailureStep 'NativeRecovery.ProcessInventory'
   $script:fixtureOrigin=[InvalidOperationException]::new('Legacy native recovery cannot read a possible owner command line; pid=7001; name=powershell.exe')
   [void](Initialize-DevourPrimaryFailure $script:fixtureOrigin)
   $script:earlyDetails=$script:fixtureOrigin.Data['DevourFailureDetailsV1']
   throw $script:fixtureOrigin
  }
  default {throw 'Unexpected inert mode'}
 }
}
function Invoke-WfpDetailCase {
 $caught=$null
 try{Invoke-DevourCutoverStage 'RB_CUTOVER_OWNED_CLEANUP' {Invoke-OwnedWfpCleanup -LegacyNamespace -PreparedExecutable $CleanupAgentExecutable -ExpectedSha256 ('a'*64)}}catch{$caught=$_}
 Check-WfpDetail ($null -ne $caught) 'Synthetic failure was admitted as success'
 Check-WfpDetail ((Get-DevourInstallFailure $caught).Code -ceq 'RB_CUTOVER_OWNED_CLEANUP') 'Cleanup replaced the first public failure pair'
 Check-WfpDetail (($script:wfpTrace -join ',') -ceq 'pin,command,release') 'Cleanup did not retain/release its pinned agent'
 return $caught
}
Set-DevourInstallFailureStep 'PriorStage';$Script:DevourInstallNativeCommand='prior-context'
$exitFailure=Invoke-WfpDetailCase
$exitDetails=$exitFailure.Exception.Data['DevourFailureDetailsV1']|ConvertFrom-Json
Check-WfpDetail ($exitDetails.step -ceq 'OwnedWfpCleanup.Command' -and $exitDetails.native_command -ceq '--remove-legacy-owned-wfp-policy' -and $exitDetails.native_exit_code -eq 19) 'Nonzero command exit lost its precise command/step/exit'
Check-WfpDetail (-not$exitDetails.PSObject.Properties['native_error']) 'A command exit was incorrectly reported as a Win32 error'
Check-WfpDetail ($Script:DevourInstallNativeCommand -ceq 'prior-context' -and $Script:DevourInstallFailureStep -ceq 'PriorStage') 'Command/stage diagnostic context leaked into later work'
$script:wfpTrace.Clear();$script:fixtureMode='native';$script:releaseFails=$true
$nativeFailure=Invoke-WfpDetailCase
$nativeDetails=$nativeFailure.Exception.Data['DevourFailureDetailsV1']|ConvertFrom-Json
Check-WfpDetail ($nativeDetails.native_error -eq 5 -and $nativeDetails.native_operation -ceq 'CreateProcessW' -and $nativeDetails.native_command -ceq '--remove-legacy-owned-wfp-policy') 'Dispatch exception lost actual Win32 operation or maintenance command'
Check-WfpDetail ([object]::ReferenceEquals((Get-DevourPrimaryOrigin $nativeFailure),$script:fixtureOrigin)) 'Release failure replaced the original native exception object'
Check-WfpDetail ((Get-DevourInstallFailure $nativeFailure).SecondaryResults -contains 'FinalizerFailed') 'Release failure was not retained as a secondary result'
$script:wfpTrace.Clear();$script:fixtureMode='pre-frozen';$script:releaseFails=$false
$earlyFailure=Invoke-WfpDetailCase
$earlyRaw=$earlyFailure.Exception.Data['DevourFailureDetailsV1'];$early=$earlyRaw|ConvertFrom-Json
Check-WfpDetail ($earlyRaw -ceq $script:earlyDetails -and $early.step -ceq 'NativeRecovery.ProcessInventory' -and $early.native_command -ceq '--remove-legacy-owned-wfp-policy') 'Early census freeze lost command context or was replaced by a generic wrapper'
Check-WfpDetail ($early.message -match 'pid=7001; name=powershell.exe') 'Unknown-owner details omitted PID/name'
# Stable stdout exposes only bounded, redacted first-origin diagnostics. The
# protected writer boundary deliberately refuses; that is secondary only.
$stdout=[IO.StringWriter]::new();$previousOut=[Console]::Out
try{[Console]::SetOut($stdout);Write-DevourStableInstallFailure -ErrorRecord $earlyFailure -AttemptId ''}finally{[Console]::SetOut($previousOut)}
$projection=$stdout.ToString()
Check-WfpDetail ($projection -match 'RB_CUTOVER_OWNED_CLEANUP:' -and $projection -match 'RB_INSTALL_DETAIL1 ' -and $projection -match 'NativeRecovery.ProcessInventory' -and $projection -match '\-\-remove-legacy-owned-wfp-policy') 'MSI-visible output hid the first cleanup failure details'
Check-WfpDetail ($earlyFailure.Exception.Data['DevourFailureDetailsV1'] -ceq $earlyRaw -and (Get-DevourInstallFailure $earlyFailure).Code -ceq 'RB_CUTOVER_OWNED_CLEANUP') 'Diagnostic reporting replaced the first failure'
$script:wfpTrace.Clear();$script:fixtureMode='ok'
Invoke-DevourCutoverStage 'RB_CUTOVER_OWNED_CLEANUP' {Invoke-OwnedWfpCleanup -LegacyNamespace -PreparedExecutable $CleanupAgentExecutable -ExpectedSha256 ('a'*64)}
Check-WfpDetail (($script:wfpTrace -join ',') -ceq 'pin,command,release') 'Successful cleanup skipped executable authority checks'
'PASS inert WFP cleanup diagnostics: exact first step/exception/Win32/command exit, early census freeze, finalizer secondary, MSI projection and unchanged successful authority checks.'
