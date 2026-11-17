param([Parameter(Mandatory)][string]$SourceDirectory)
function Assert-DevourClientPublicationReady {param($Path)}
function Remove-DevourStaleRecoveryRecords {}
# No native processes are launched by this inert fixture; there is no retained
# native owner to drain at the production coordinator/rollback barrier.
function Wait-DevourPendingNativeCommands {}
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
function Check([bool]$Ok,[string]$Message){if(-not $Ok){throw $Message}}
$source=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Production provisioner parse refused'
$functions=@{}
foreach($f in $ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]}){$functions[$f.Name]=$f}
$initializers=@($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -ceq '$Script:PrivilegedPathHandles'})
Check ($initializers.Count -eq 1) 'One invocation-level held-handle initialization is required'
$entry=@($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.PipelineAst] -and $_.Extent.Text -cmatch '^Invoke-DevourProvisioningCoordinator\b'})
Check ($entry.Count -eq 1 -and $initializers[0].Extent.EndOffset -lt $entry[0].Extent.StartOffset) 'Handles must exist before the first prepared resume'
foreach($name in @('Test-DevourInstallNeedsSafetyCleanup','Invoke-DevourPreflightAttempt','Resume-DevourPreparedRelocation','Invoke-DevourProvisioningCoordinator')){
    . ([scriptblock]::Create($functions[$name].Extent.Text))
}
# Fake every reachable native boundary. The actual coordinator returns from
# TryResumePreparedOnly before namespace planning, services, engines or registry.
$script:Trace=[Collections.Generic.List[string]]::new()
$script:ScratchCounter=0
$script:Steps=[Collections.Generic.List[string]]::new()
function Set-DevourInstallFailureStep {param([string]$Step);$script:Steps.Add($Step)}
function Assert-Elevated {$script:Trace.Add('Elevated')}
function Set-DevourFailureCleanupCandidate {param($Executable);Check ($Executable -ceq $AgentExecutable) 'Early cleanup admission escaped fixture incoming executable'}
function Write-DevourOptionalOpenVpnResult {param($AttemptId);Check ($AttemptId -ceq $InstallAttemptId) 'Resume diagnostic changed the attempt'}
function Read-DevourOpenVpnRecoveryIntent {throw 'Disabled OpenVPN must not read or import recovery intent'}
function New-DevourPreflightScratch {
    $script:Trace.Add('Scratch')
    $script:ScratchCounter++
    return [pscustomobject]@{Path=(Join-Path $env:TEMP ('devour-startup-fake-scratch-not-created-'+$script:ScratchCounter));Id='fake-id'}
}
function Remove-DevourPreflightScratch {param($Scratch);$script:Trace.Add('RemoveScratch')}
function Invoke-DevourCutoverStage {param([string]$Code,[scriptblock]$Action);& $Action}
function Read-DevourPreparedReceipt {
    param([switch]$AllowPackageReplacement)
    Check $AllowPackageReplacement.IsPresent 'Prepared replacement permission was lost before first resume'
    Check ($script:RetainedReceipt.Document.magic -ceq 'RBPREP1' -and $script:RetainedReceipt.Document.phase -ceq 'Prepared') 'Old prepared receipt fixture was not selected'
    $script:Trace.Add('ReadReceipt');return $script:RetainedReceipt
}
function Complete-DevourPreparedRelocation {
    param($Prepared)
    Check ([Object]::ReferenceEquals($Prepared,$script:RetainedReceipt)) 'First resume must retain the exact selected receipt'
    Check ($Script:PrivilegedPathHandles.Count -eq 0) 'Fresh invocation inherited unrelated holds'
    $script:Trace.Add('Complete')
}
function Initialize-DevourPrimaryFailure {param($Failure,[string]$DefaultCode,[switch]$Primary);return $Failure}
function Throw-DevourPrimaryFailure {param($Primary,$Secondary,[string]$Result,[string]$DefaultCode);if($Primary){throw $Primary};throw $Secondary}
$script:RetainedReceipt=[pscustomobject]@{Document=[pscustomobject]@{magic='RBPREP1';phase='Prepared';fixtureAgentVersion='0.3.48'}}
$savedProgramData=$env:ProgramData
try {
    $env:ProgramData=Join-Path $env:TEMP 'devour-startup-fake-data-not-created'
    $InstallRoot=Join-Path $env:ProgramData 'DevourAgent'
    $AgentExecutable=Join-Path $env:TEMP 'devour-startup-inert-package-agent.exe';$ClientExecutable=Join-Path $env:TEMP 'devour-startup-inert-package-client.exe'
    $DeferTransactionCommit=$false;$InstallAttemptId=''
    $TryResumePreparedOnly=$true;$RequireExistingOpenVpnRuntime=$true;$EnableOpenVpn=$false
    Remove-Variable PrivilegedPathHandles -Scope Script -ErrorAction SilentlyContinue
    # Execute the actual top-level production initialization, not the older
    # coordinator fixture's compensating setup that hid the startup regression.
    . ([scriptblock]::Create($initializers[0].Extent.Text))
    $result=Invoke-DevourProvisioningCoordinator -Operation Install
    Check ($result.PreparedResume -eq $true) 'Retained .48 receipt did not take the FIRST resume path'
    Check (($script:Trace -join ',') -ceq 'Elevated,Scratch,ReadReceipt,Complete,RemoveScratch') 'Native-free first-resume ordering changed or disabled optional intent was imported'

    # A nested successful preflight must keep both the list identity and every
    # already-held resource. It may not reset outer holds to fix fresh startup.
    $outer=[IO.MemoryStream]::new();$nested=[IO.MemoryStream]::new()
    $Script:PrivilegedPathHandles.Add($outer);$original=$Script:PrivilegedPathHandles
    Invoke-DevourPreflightAttempt {
        $Script:PrivilegedPathHandles.Add($nested)
        $outerScratch=$Script:PreflightScratchHandles;$outerScratchFiles=$Script:PreflightScratchFileHandles;$outerScratchPath=$Script:PreflightAttemptPath
        Invoke-DevourPreflightAttempt {
            Check ([Object]::ReferenceEquals($original,$Script:PrivilegedPathHandles)) 'Nested preflight reset the held-handle list'
            Check ($outer.CanRead -and $nested.CanRead) 'Nested preflight released a live outer hold'
        }
        Check ([Object]::ReferenceEquals($outerScratch,$Script:PreflightScratchHandles) -and [Object]::ReferenceEquals($outerScratchFiles,$Script:PreflightScratchFileHandles) -and $outerScratchPath -ceq $Script:PreflightAttemptPath) 'Nested preflight discarded the parent scratch context'
    }
    Check ([Object]::ReferenceEquals($original,$Script:PrivilegedPathHandles) -and $original.Count -eq 2) 'Successful nested preflight lost holds'
    Check ($outer.CanRead -and $nested.CanRead) 'Successful preflight disposed a retained resource'
    Check ($script:Steps -ccontains 'PreparedResume' -and $script:Steps -ccontains 'PreflightScratch' -and $script:Steps -ccontains 'PreflightAction') 'Fixed startup step breadcrumbs are missing'
} finally {
    $env:ProgramData=$savedProgramData
    if(Get-Variable PrivilegedPathHandles -Scope Script -ErrorAction SilentlyContinue){foreach($held in $Script:PrivilegedPathHandles){$held.Dispose()};$Script:PrivilegedPathHandles.Clear()}
}
Write-Output 'Fresh-scope .48 RBPREP1 first resume and retained nested holds PASS; no native operations'
