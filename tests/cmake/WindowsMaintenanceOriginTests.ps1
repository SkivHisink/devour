# Inert execution of production provisioner functions. No service, filesystem,
# registry, network or native executable is reached by this regression.
param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop'; Set-StrictMode -Version Latest
# Load inbox commands before installing inert mocks. Windows PowerShell 5.1
# can otherwise auto-import Get-FileHash over its fixture function later.
Import-Module Microsoft.PowerShell.Utility,Microsoft.PowerShell.Management -ErrorAction Stop
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check([bool]$Value,[string]$Message) {if(-not$Value){throw $Message}}
$errors=$null
$source=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Production provisioner parse failed'
foreach($name in @('Invoke-InstalledStandbyCleanupCommand','Invoke-InstalledProtectionUninstallCommand','Invoke-PreferredInstalledStandbyCleanup','Invoke-InstalledStandbyCleanup','Invoke-DevourCaptureReplacementSession','Invoke-DevourPreflightAttempt')) {
    $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Check ($null -ne $node) ('Missing production function '+$name)
    . ([scriptblock]::Create($node.Extent.Text))
}
$deferred=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-DevourDeferredUpgradeMaintenance'},$false)
if($deferred){. ([scriptblock]::Create($deferred.Extent.Text))}
$InstallRoot='C:\inert-round9-agent';$AmneziaWireGuardReserveServiceName='inert-round9-reserve'
$ServiceName='inert-round9-main'
$script:installed=Join-Path $InstallRoot 'DevourVpnAgent.exe';$script:incoming='C:\inert-round9-package\bin\devour-vpn-agent.exe'
$Script:DevourAttemptId='';$script:leases=[Collections.Generic.List[IO.MemoryStream]]::new()
$script:calls=[Collections.Generic.List[string]]::new();$script:oldInstalled=$false;$script:nativeFailure=0;$script:captureFailure=0
$Script:FailureCleanupCandidate=$null
function Resolve-InstalledAgentExecutable {param($Root) Check ($Root -ceq $InstallRoot) 'Installed root escaped fixture';return $script:installed}
function Assert-DevourPrivilegedPathChain {param($Path) Check ($Path -ceq $InstallRoot) 'Path admission escaped fixture'}
function Get-FileHash {param($LiteralPath,$Algorithm) Check ($LiteralPath -ceq $script:installed -and $Algorithm -ceq 'SHA256') 'Unexpected hash target';return [pscustomobject]@{Hash=('a'*64)}}
function Assert-DevourPrivilegedExecutable {param($Path,$ExpectedSha256)
    Check (($Path -ceq $script:installed -and $ExpectedSha256 -ceq ('a'*64)) -or ($Path -ceq $script:incoming -and $ExpectedSha256 -ceq ('b'*64))) 'Unpinned maintenance executable'
    $lease=[IO.MemoryStream]::new();$script:leases.Add($lease);return ,$lease
}
function Get-Service {param($Name,$ErrorAction)
    if($Name -ceq $ServiceName){return [pscustomobject]@{Status='Running'}}
    Check ($Name -ceq $AmneziaWireGuardReserveServiceName) 'Service access escaped fixture'
}
function Test-Path {param($LiteralPath,$PathType)
    if($LiteralPath -ceq (Join-Path $InstallRoot 'identity\awg-reserve')){return $false}
    if($LiteralPath -ceq $script:installed){return $true}
    Check ($LiteralPath.EndsWith('bin\devour-vpn-agent.exe') -and $PathType -ceq 'Leaf') 'File probe escaped fixture';return $true
}
$script:installedVersion=[version]'0.4.37'
$script:incomingVersion=[version]'0.7.6'
function Get-InstalledAgentVersion {param($Executable)
    if($Executable -ceq $script:installed){return $script:installedVersion}
    Check ($Executable.EndsWith('bin\devour-vpn-agent.exe')) 'Version target escaped fixture'
    return $script:incomingVersion
}
function Hold-DevourPrivilegedFile {param($Path)
    Check ($Path -ceq $script:installed) 'Version admission escaped installed image'
    $lease=[IO.MemoryStream]::new();$script:leases.Add($lease);return ,$lease
}
function Invoke-DevourBoundedCommand {param($Executable,$Arguments,$TimeoutSeconds)
    Check ($TimeoutSeconds -eq 60 -and $Arguments.Count -eq 1) 'Maintenance budget/argument shape changed'
    Check ($Executable -cin @($script:installed,$script:incoming)) 'Maintenance execution escaped fixture'
    $verb=[string]$Arguments[0];$script:calls.Add($Executable+'|'+$verb)
    if($verb -ceq '--capture-internal-replacement-state'){
        Check ($Executable -ceq $script:incoming) 'Capture executed OLD installed bytes instead of admitted incoming bytes'
        return [pscustomobject]@{ExitCode=$script:captureFailure;Output=''}
    }
    if($script:oldInstalled -and $Executable -ceq $script:installed -and $verb -ceq '--prepare-internal-replacement-state'){return [pscustomobject]@{ExitCode=3;Output=''}}
    return [pscustomobject]@{ExitCode=$script:nativeFailure;Output=''}
}
function Reset-R9 {
    $script:calls.Clear();$script:oldInstalled=$false;$script:nativeFailure=0;$script:captureFailure=0;$Script:FailureCleanupCandidate=$null;$script:cachedAdmission=$false
    foreach($lease in $script:leases){Check (-not$lease.CanRead) 'Privileged executable lease leaked'}
    $script:leases.Clear()
}
Reset-R9
Invoke-InstalledStandbyCleanup -Root $InstallRoot
Check ($script:calls.Count -eq 1 -and $script:calls[0] -ceq ($script:installed+'|--prepare-internal-replacement-state')) 'Internal replacement used external maintenance at actual installed dispatch'
Write-Host 'PASS supported installed agent uses internal replacement command'
Reset-R9;$script:oldInstalled=$true
$Script:FailureCleanupCandidate=[pscustomobject]@{Executable=$script:incoming;Sha256=('b'*64)}
Invoke-InstalledStandbyCleanup -Root $InstallRoot
Check ($script:calls.Count -eq 1 -and $script:calls[0] -ceq ($script:incoming+'|--prepare-internal-replacement-state')) 'Old installed bytes executed preparation instead of pinned incoming capsule-aware implementation'
Write-Host 'PASS old installed agent uses pinned incoming internal cleanup and capsule import'
Reset-R9
$Script:FailureCleanupCandidate=[pscustomobject]@{Executable=$script:incoming;Sha256=('b'*64)}
Invoke-InstalledStandbyCleanup -Root $InstallRoot
Check ($script:calls.Count -eq 1 -and $script:calls[0] -ceq ($script:incoming+'|--prepare-internal-replacement-state')) 'Supported OLD installed internal verb bypassed capsule-aware incoming implementation'
Write-Host 'PASS supported old internal verb still prepares through incoming capsule-aware agent'
Reset-R9
Invoke-InstalledStandbyCleanup -Root $InstallRoot -ForUninstall
Check ($script:calls.Count -eq 1 -and $script:calls[0] -ceq ($script:installed+'|--prepare-protection-uninstall')) 'Real uninstall lost external typed consent'
Write-Host 'PASS real uninstall retains typed external command'
Reset-R9
function Assert-Elevated {}
function Set-DevourFailureCleanupCandidate {param($Executable)
    Check ($Executable.EndsWith('bin\devour-vpn-agent.exe')) 'Cached replacement input escaped fixed package slot'
    $script:cachedAdmission=$true
    $Script:FailureCleanupCandidate=[pscustomobject]@{Executable=$script:incoming;Sha256=('b'*64)}
}
function Assert-DevourProtectedNamespace {param($Root) Check ($Root -ceq $InstallRoot) 'Prepare-only root escaped fixture'}
function Assert-DevourOwnedServiceRegistration {param($Root) Check ($Root -ceq $InstallRoot) 'SCM ownership proof escaped fixture'}
function Get-DevourServiceState {return [pscustomobject]@{AgentExisted=$true}}
function Stop-DevourServicesAndWait {param($Root) Check ($Root -ceq $InstallRoot -and $script:cachedAdmission -and $null -ne $Script:FailureCleanupCandidate) 'Prepare-only stop preceded pinned incoming admission or escaped fixture';Check ($script:calls.Count -ge 1 -and $script:calls[0] -ceq ($script:incoming+'|--capture-internal-replacement-state')) 'Service stop preceded incoming authenticated session capture';$script:prepareStopped=$true}
function Restore-AgentServices {param($PreviousServices) throw 'Successful prepare-only unexpectedly restored services'}
$prepareRoute=$ast.Find({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text.StartsWith("if (`$Operation -eq 'PrepareRollbackStateOnly') {")},$true)
Check ($null -ne $prepareRoute) 'Actual prepare-only dispatch missing'
$Script:NamespacePlan=[pscustomobject]@{LegacyPending=$false}
$Operation='PrepareRollbackStateOnly'
# AST-created scriptblocks lose the automatic source-file directory. Bind
# that automatic location to the real source directory; no branch changes.
$prepareText=$prepareRoute.Extent.Text.Replace('$PSScriptRoot',("'"+(Join-Path $SourceDirectory 'scripts').Replace("'","''")+"'"))
Reset-R9;$script:prepareStopped=$false;$script:oldInstalled=$true
& ([scriptblock]::Create($prepareText))
Check ($script:prepareStopped -and $script:calls.Count -eq 2 -and $script:calls[0] -ceq ($script:incoming+'|--capture-internal-replacement-state') -and $script:calls[1] -ceq ($script:incoming+'|--prepare-internal-replacement-state')) 'Cached MSI prepare-only argv lost incoming pre-stop capture or capsule-aware internal preparation'
Write-Host 'PASS cached prepare-only argv uses internal cleanup'
Reset-R9;$script:prepareStopped=$false;$script:captureFailure=20
$caughtCapture=$null
try {& ([scriptblock]::Create($prepareText))}catch {$caughtCapture=$_}
Check ($null -ne $caughtCapture -and -not $script:prepareStopped -and $script:calls.Count -eq 1) 'Refused incoming capture still stopped installed agent or entered maintenance'
Write-Host 'PASS refused capture leaves installed agent alive before native mutation'
Reset-R9
foreach($previous in @('0.6.11','0.7.0','0.7.1','0.7.2','0.7.3','0.7.4','0.7.5')){
    $script:installedVersion=[version]$previous;$script:prepareStopped=$false
    & ([scriptblock]::Create($prepareText))
    Check ($script:cachedAdmission -and -not $script:prepareStopped -and $script:calls.Count -eq 0) 'Forward upgrade cached action did not defer maintenance to the incoming transaction'
    Write-Host "PASS forward $previous to 0.7.6 cached action leaves the service and its baseline alive"
    Reset-R9
}
$script:installedVersion=[version]'0.7.7';$script:prepareStopped=$false
& ([scriptblock]::Create($prepareText))
Check ($script:prepareStopped -and $script:calls.Count -eq 2) 'Downgrade silently deferred the compatibility maintenance'
Write-Host 'PASS cached downgrade performs compatibility maintenance'
Reset-R9
$cutover=$ast.Find({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text.StartsWith('if(-not $Script:NamespacePlan.LegacyPending){') -and $n.Extent.Text.Contains('Backup-DevourProtectionSnapshot')},$true)
Check ($null -ne $cutover) 'Actual normal installation cutover missing'
$cutoverStatements=@($cutover.Clauses[0].Item2.Statements)
Check ($cutoverStatements.Count -ge 3 -and $cutoverStatements[1].Extent.Text -ceq 'if($previousServices.AgentExisted){Invoke-DevourCaptureReplacementSession}' -and $cutoverStatements[2].Extent.Text -ceq 'Stop-DevourServicesAndWait -Root $InstallRoot') 'Normal installation no longer captures before its actual Stop statement'
$Script:PreparedPackageUpgrade=$false;$previousServices=[pscustomobject]@{AgentExisted=$true}
$Script:FailureCleanupCandidate=[pscustomobject]@{Executable=$script:incoming;Sha256=('b'*64)};$script:cachedAdmission=$true;$script:prepareStopped=$false
foreach($statement in $cutoverStatements[0..2]){& ([scriptblock]::Create($statement.Extent.Text))}
Check ($script:prepareStopped -and $script:calls.Count -eq 1 -and $script:calls[0] -ceq ($script:incoming+'|--capture-internal-replacement-state')) 'Normal real cutover executed installed capture or stopped before incoming capture'
Write-Host 'PASS actual normal Install cutover captures incoming intent before OLD service Stop'
Reset-R9
$wix=[xml][IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/devour-desktop-shortcut.wxs'))
$ns=[Xml.XmlNamespaceManager]::new($wix.NameTable);$ns.AddNamespace('w','http://wixtoolset.org/schemas/v4/wxs')
$prepare=$wix.SelectSingleNode('//w:SetProperty[@Id="DevourPrepareRollbackState"]',$ns)
# The cached action is executed by a later MSI against whatever script that
# package published, including an older same-version or downgrade package.
# Its argv is therefore frozen to the historical parameters every released
# provisioner binds; the internal origin comes from the route itself.
$frozenCachedArgv='"[System64Folder]WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "[INSTALL_ROOT]provision-agent.ps1" -PrepareRollbackStateOnly -InstallAttemptId [DevourInstallAttempt]'
Check ($prepare.Value -ceq $frozenCachedArgv -and $prepare.Condition -ceq 'REMOVE~="ALL" AND UPGRADINGPRODUCTCODE') 'Cached major-upgrade action argv departed from the frozen cross-version contract'
$declared=@($ast.ParamBlock.Parameters | ForEach-Object {$_.Name.VariablePath.UserPath})
foreach($bound in @('PrepareRollbackStateOnly','InstallAttemptId')){Check ($declared -ccontains $bound) ('Current provisioner no longer binds cached argv parameter '+$bound)}
$text=[IO.File]::ReadAllText($source)
Check ($text.Contains('Set-DevourFailureCleanupCandidate -Executable $AgentExecutable')) 'Normal install no longer admits incoming agent before cleanup'
Write-Host 'PASS cached MSI major upgrade keeps frozen argv bound by every provisioner'
# A secondary context-restoration failure must not replace the action primary.
function New-DevourPreflightScratch {return [pscustomobject]@{Path="C:\inert-round9-preflight";Id="fake"}}
function Remove-DevourPreflightScratch {param($Scratch) Check ($Scratch.Path -ceq "C:\inert-round9-preflight") "Scratch removal escaped fixture"}
function Invoke-DevourCutoverStage {param($Code,[scriptblock]$Action) & $Action}
$Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
$Script:PreflightScratchHandles=[Collections.Generic.List[IDisposable]]::new()
$Script:PreflightScratchFileHandles=[Collections.Generic.List[IDisposable]]::new()
$Script:DevourAttemptPrimary=$null;$Script:DevourAttemptFailureDetails=$null
$Script:restorationFailureHit=0
function Set-Variable {param($Name,$Scope,$Value)
    if($Name -ceq "PreflightScratchHandles"){$Script:restorationFailureHit++;throw [IO.IOException]::new("synthetic secondary restoration refusal")}
    Microsoft.PowerShell.Utility\Set-Variable -Name $Name -Scope $Scope -Value $Value
}
$caught=$null
try {
    Invoke-DevourPreflightAttempt {throw (New-DevourInstallException -Code "RB_AGENT_START_FAILED" -ContextMessage "synthetic action primary")}
}catch {$caught=$_}
finally {
    Microsoft.PowerShell.Management\Remove-Item Function:\Set-Variable
    foreach($name in @("PreflightScratchHandles","PreflightScratchFileHandles","PreflightAttemptPath","PreflightCreatedNamespaceId","PreflightScratchFileId")){Microsoft.PowerShell.Utility\Remove-Variable -Name $name -Scope Script -ErrorAction SilentlyContinue}
}
Check ($null -ne $caught -and $Script:restorationFailureHit -eq 1) "Restoration failure mutation did not execute"
$details=Get-DevourInstallFailure $caught
Check ($details.Code -ceq "RB_AGENT_START_FAILED" -and $details.SecondaryResults -contains "FinalizerFailed") "Secondary context restoration failure replaced or hid the original primary"
Write-Host "PASS restoration refusal retains original action primary and reports secondary finalizer failure"
Write-Host 'PASS 9/9 maintenance origin provisioner regressions'
