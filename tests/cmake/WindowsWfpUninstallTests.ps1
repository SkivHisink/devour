[CmdletBinding()]
param([Parameter(Mandatory = $true)][string] $SourceDirectory)
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.ServiceProcess
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $SourceDirectory 'scripts/provision-agent.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'Provisioning script has parse errors.' }
$definitions = @{}
foreach ($name in @('Invoke-Uninstall', 'Invoke-OwnedWfpCleanup', 'Invoke-WfpCleanupAgentCommand', 'Set-AgentServiceRecovery','Invoke-DevourScCommand','Assert-DevourOwnedServiceRegistration',
        'Resolve-InstalledAgentExecutable', 'Get-InstalledAgentVersion', 'Invoke-InstalledStandbyCleanup','Invoke-PreferredInstalledStandbyCleanup',
        'Invoke-InstalledStandbyCleanupCommand', 'Invoke-InstalledProtectionUninstallCommand', 'Stop-DevourServicesAndWait', 'Stop-DevourServiceAndWait',
        'Get-DevourServiceState', 'Disable-AgentServiceStart', 'Undo-LiveTransaction','Restore-DevourProtectionSnapshot','Invoke-DevourUninstallProtectionCleanup','Invoke-DevourCommittedUninstallCleanup')) {
    $node = $ast.Find({ param($item)
        $item -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $item.Name -ceq $name
    }, $false)
    if (-not $node) { throw "Missing function $name." }
    $definitions[$name] = [scriptblock]::Create($node.Extent.Text)
    . $definitions[$name]
}
# Only extracted functions run. Every service, registry, filesystem and native
# boundary below is mocked; this test cannot alter the host's network policy.
$ServiceName = 'TEST-ONLY-Devour'
$AmneziaWireGuardServiceName = 'TEST-ONLY-AWG'
$AmneziaWireGuardReserveServiceName = 'TEST-ONLY-AWG-RESERVE'
$RegistryPath = 'HKLM:\TEST-ONLY\Devour'
$InstallRoot = 'C:\TEST-ONLY\installed'
$CleanupAgentExecutable = 'C:\TEST-ONLY\package\bin\devour-vpn-agent.exe'
$InstallAttemptId='00000000-0000-4000-8000-000000000092'
function Assert-True { param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw $Message }
}
function Assert-Rejected { param([scriptblock] $Action, [string] $Pattern)
    try { & $Action } catch {
        if ($_.Exception.Message -notmatch $Pattern) { throw }
        return
    }
    throw "Expected rejection: $Pattern"
}
function Reset-Fixture {
    $script:operations = @(); $script:registryExists = $true
    $Script:NamespacePlan=[pscustomobject]@{Root=$InstallRoot;LegacyRoot=$InstallRoot;LegacyPending=$false}
    $script:expectedCleanupArgument='--remove-owned-wfp-policy'
    $script:services = @{}; $script:stopFailure = ''; $script:waitFailure = ''
    $script:cleanupFailure = $false; $script:adapterFailure = $false; $script:adapterDebt=$false
    $script:deleteFailure = ''; $script:fileExists = $true; $script:engineFileExists=$true; $script:reparsePath = ''
    $script:nativeExit = 0; $global:LASTEXITCODE = 0
    $script:rollbackFailure = $false; $script:installedAgentProductVersion = '0.3.46.0'
    $script:nrptFailure = $false; $script:nrptRequests = 0
    $script:markerPresent=$true
    $script:recoveryFailure = ''
    $script:enumerations = 0; $script:stuckProcessOnEnumeration = 0
    foreach ($name in @($ServiceName, $AmneziaWireGuardServiceName)) {
        $service = [pscustomobject]@{ Name = $name; Status = 'Running'; StartType = 'Automatic' }
        $service | Add-Member ScriptMethod Stop {Stop-Service -Name $this.Name -Force -ErrorAction Stop}
        $service | Add-Member ScriptMethod Start {Start-Service -Name $this.Name -ErrorAction Stop}
        $service | Add-Member ScriptMethod Refresh {Assert-True ($script:services.ContainsKey($this.Name)) 'Refresh escaped an owned fixture service.'}
        $service | Add-Member ScriptMethod WaitForStatus {
            param($state, $timeout)
            $target=$state.ToString()
            Assert-True (($target -ceq 'Stopped' -and $timeout.TotalSeconds -in @(5,30)) -or ($target -ceq 'Running' -and $this.Name -ceq $ServiceName -and $timeout.TotalSeconds -eq 30)) 'Unsafe service wait.'
            $script:operations += 'wait:' + $this.Name
            if ($script:waitFailure -ceq $this.Name) { throw 'Test-only wait failure.' }
            Assert-True ($this.Status -ceq $target) 'Service wait returned before the requested state.'
        }
        $script:services[$name] = $service
    }
}
function Assert-Elevated { }
function Assert-DevourProtectedNamespace { param([string]$Root) Assert-True ($Root -ceq $InstallRoot) 'Namespace proof escaped fake root';if(-not $script:markerPresent){throw 'Namespace marker missing'} }
function Assert-DevourPrivilegedPathChain { param([string]$Path,[switch]$CreateDirectory) }
function Write-DevourPrivateBytes {param($Path,$Bytes);Assert-True ($Path.EndsWith('DevourInstallLogs\NativeOperations\uninstall-cleanup-debt-v1.json')) 'Debt write escaped fixed inert boundary';$Script:uninstallDebt=[Text.Encoding]::UTF8.GetString($Bytes)|ConvertFrom-Json}
function Get-DevourUninstallDeletionPlan {param($Configuration)
    if($script:fileExists -and $script:engineFileExists){return ,@((Join-Path $InstallRoot 'engines\xray\xray.exe'))}
    return ,@()
}
function Remove-DevourCanonicalUninstallFile {param($Path)
    Assert-True ($Path -ceq (Join-Path $InstallRoot 'engines\xray\xray.exe') -and $script:engineFileExists) 'File cleanup escaped its exact owned inert leaf.'
    Assert-True (@($script:services.Values|Where-Object Status -ne 'Stopped').Count -eq 0 -and ('wfp' -in $script:operations -or 'legacy-wfp' -in $script:operations) -and @($script:operations|Where-Object {$_ -like 'delete:*'}).Count -eq 0) 'File cleanup raced a live service, preceded guard removal or followed SCM deletion.'
    $script:engineFileExists=$false;$script:operations+='files'
}
function Remove-DevourOwnedSignInValues {}
function Remove-DevourUninstalledRecoveryRecords {}
function Get-DevourUninstallServiceRegistration {
    param([string]$Name)
    Assert-True ($Name -in @($ServiceName,$AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName)) 'Unexpected SCM registration probe.'
    if($Name -ceq $script:deleteFailure){return 5}
    if($script:services.ContainsKey($Name)){return 0}
    return 1060
}
function Wait-DevourPendingNativeCommands {}
function Save-DevourUninstalledOpenVpnOwnership {$script:adapterDebt=$true}
function Read-DevourUninstalledOpenVpnOwnership {return ,([ordered]@{})}
function Remove-DevourUninstalledOpenVpnOwnershipValue {param($ValueName)}
function Invoke-DevourLegacyFirewallCleanup {
    Assert-True (@($script:services.Values|Where-Object Status -ne 'Stopped').Count -eq 0 -and
        ('wfp' -in $script:operations -or 'legacy-wfp' -in $script:operations)) 'Legacy firewall cleanup preceded stop/owned-policy removal.'
}
function Retain-DevourPrivilegedInput { param([string]$Path) }
function Assert-DevourPrivilegedExecutable { param([string]$Path,[string]$ExpectedSha256)
    $script:lastExecutableHold = [IO.MemoryStream]::new()
    return ,$script:lastExecutableHold
}
function Get-FileHash { param([string]$LiteralPath,[string]$Algorithm) return [pscustomobject]@{Hash=('a'*64)} }
function Invoke-InstalledLegacyStandbyCleanupCommand { param([string]$Executable) Invoke-InstalledStandbyCleanupCommand -Executable $Executable }

function Get-Service { param([string] $Name, [string] $ErrorAction)
    Assert-True ($Name -in @($ServiceName, $AmneziaWireGuardServiceName, $AmneziaWireGuardReserveServiceName)) 'Unexpected service access.'
    return $script:services[$Name]
}
# A queued SCM recovery restart can only be refused by a Disabled start type.
function Set-Service { param([string] $Name, [string] $StartupType, [string] $ErrorAction)
    Assert-True ($Name -ceq $ServiceName -and $StartupType -ceq 'Disabled' -and $ErrorAction -ceq 'Stop') 'Unsafe start type change.'
    $script:operations += 'disable:' + $Name
    $script:services[$Name].StartType = 'Disabled'
}
function Stop-Service { param([string] $Name, [switch] $Force, [string] $ErrorAction)
    Assert-True ($script:services.ContainsKey($Name) -and $Force -and $ErrorAction -ceq 'Stop') 'Ignored service stop failure or foreign service control.'
    $script:operations += 'stop:' + $Name
    if ($script:stopFailure -ceq $Name) { throw 'Test-only stop failure.' }
    $script:services[$Name].Status = 'Stopped'
}
function Start-Service {param($Name,$ErrorAction)
    Assert-True ($Name -ceq $ServiceName -and $script:services.ContainsKey($Name) -and $ErrorAction -ceq 'Stop') 'Restart escaped the fixture agent.'
    $script:operations+= 'start:'+$Name;$script:services[$Name].Status='Running'
}
# Process barrier: initial, post-agent and final install-root enumerations.
function Get-InstallRootProcesses { param([string] $Root, [string[]] $ServiceNames)
    Assert-True ($Root -ceq $InstallRoot) 'Enumerated outside the install root.'
    $script:enumerations++
    $script:operations += 'processes'
    if ($script:enumerations -eq $script:stuckProcessOnEnumeration) {
        return [pscustomobject]@{ Id = 4242; ProcessName = 'TEST-ONLY-helper'; HasExited = $false }
    }
    return @()
}
function Get-ServiceProcesses { param([string[]] $ServiceNames)
    Assert-True (($ServiceNames -join '|') -ceq $ServiceName) 'Agent process not captured first.'
    $script:operations += 'service-processes'
    return @()
}
function Wait-InstallRootProcessesExit { param([object[]] $Processes, [int] $TimeoutSeconds)
    Assert-True ($TimeoutSeconds -eq 30) 'Unsafe process exit wait.'
    $script:operations += 'exit-wait:' + @($Processes).Count
}
function Test-Path { param([Alias('Path')][string] $LiteralPath, [string] $PathType)
    foreach($name in @($ServiceName,$AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName)){
        if($LiteralPath -ceq ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$name)){return $script:services.ContainsKey($name)}
    }
    if ($LiteralPath -ceq (Join-Path $InstallRoot 'identity\awg-reserve')) { return $false }
    if ($LiteralPath -ceq $RegistryPath) { return $script:registryExists }
    if($LiteralPath -ceq (Join-Path $InstallRoot '.openvpn-uninstalled-adapters-v1.json')){return $script:adapterDebt}
    if($LiteralPath -ceq (Join-Path $InstallRoot '.devour-agent-namespace-v1')){return $script:markerPresent}
    Assert-True ($LiteralPath -like 'C:\TEST-ONLY\*') 'Filesystem test escaped fixture.'
    return $script:fileExists
}
function Get-ItemProperty { param([string] $LiteralPath, [string] $ErrorAction)
    foreach($pair in @(@($ServiceName,''),@($AmneziaWireGuardServiceName,' --amneziawg-tunnel-helper'),@($AmneziaWireGuardReserveServiceName,' --amneziawg-tunnel-reserve-helper'))){
        if($LiteralPath -ceq ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$pair[0])){return [pscustomobject]@{ImagePath=('"'+(Join-Path $InstallRoot 'DevourVpnAgent.exe')+'"'+$pair[1]);ObjectName='LocalSystem'}}
    }
    Assert-True ($LiteralPath -ceq $RegistryPath) 'Registry read escaped fixture.'
    return [pscustomobject]@{}
}
function Get-Item { param([string] $LiteralPath, [switch] $Force, [string] $ErrorAction)
    Assert-True ($LiteralPath -eq 'C:\' -or $LiteralPath -like 'C:\TEST-ONLY*') 'Path validation escaped fixture.'
    return [pscustomobject]@{ FullName = $LiteralPath
        Attributes = $(if ($LiteralPath -ceq $script:reparsePath) { [IO.FileAttributes]::ReparsePoint } else { [IO.FileAttributes]::Normal })
        VersionInfo = [pscustomobject]@{ ProductVersion = $script:installedAgentProductVersion; FileVersion = '9.9.9.9' } }
}
function Invoke-InstalledStandbyCleanup { param([string] $Root, [switch] $ForUninstall)
    Assert-True ($Root -ceq $InstallRoot) 'Rollback cleanup escaped install root.'
    Assert-True (@($script:services.Values | Where-Object Status -ne 'Stopped').Count -eq 0) 'Rollback cleanup raced a service.'
    $script:operations += 'prepare-rollback'
    if ($script:rollbackFailure) { throw 'Test-only rollback cleanup failure.' }
}
function Invoke-OwnedWfpCleanup { param([switch]$LegacyNamespace,[switch]$IncludeNrpt)
    Assert-True (@($script:services.Values | Where-Object Status -ne 'Stopped').Count -eq 0) 'WFP cleanup raced a service.'
    $script:operations += $(if($LegacyNamespace){'legacy-wfp'}else{'wfp'})
    if ($script:cleanupFailure) { throw 'Test-only WFP cleanup failure.' }
    if ($IncludeNrpt) {
        $script:nrptRequests++
        if ($script:nrptFailure) { throw 'Test-only NRPT cleanup failure.' }
    }
}
function Invoke-DevourFailedInstallSafetyCleanup {param($Failure)
    Stop-DevourServicesAndWait -Root $InstallRoot
    Invoke-OwnedWfpCleanup -LegacyNamespace
    return [pscustomobject]@{Stopped=$true;Succeeded=$true}
}
function Remove-OpenVpnAdapters {
    $script:operations += 'adapters'
    if ($script:adapterFailure) { throw 'Test-only adapter failure.' }
    $script:adapterDebt=$false
}
function Invoke-DevourBoundedCommand {param($Executable,$Arguments,$TimeoutSeconds)
    if($Executable -ceq (Join-Path ([Environment]::SystemDirectory) 'sc.exe')){
        Assert-True ($Arguments.Count -ge 2) 'Bounded SCM execution omitted fixed arguments'
        $output=@(& sc.exe @Arguments)
    }elseif($Executable -ceq $CleanupAgentExecutable -and $TimeoutSeconds -eq 30 -and
        $Arguments.Count -eq 1 -and $Arguments[0] -cin @('--remove-owned-wfp-policy','--remove-legacy-owned-wfp-policy','--remove-owned-network-policy')){
        # Late rollback runs the real independent cleanup wrapper. Keep its
        # exact protected candidate/command proof, but never execute a file.
        $script:operations += 'native-independent-cleanup'
        $global:LASTEXITCODE=$script:nativeExit
        $output=@()
    }else{
        Assert-True (($Executable -ceq 'TEST-ONLY-agent' -and $TimeoutSeconds -eq 30) -or ($Executable -ceq 'TEST-ONLY-protection-agent' -and $TimeoutSeconds -eq 60)) 'Bounded native execution escaped its exact inert command/deadline'
        $output=@(& $Executable @Arguments)
    }
    return [pscustomobject]@{ExitCode=$global:LASTEXITCODE;Output=$output}
}
function sc.exe { param([string] $Operation, [string] $Name)
    if ($Operation -in @('failure', 'failureflag')) {
        Assert-True ($Name -ceq $ServiceName) 'Recovery configuration escaped fixture.'
        $expectedArguments = if ($Operation -ceq 'failure') {
            'reset= 3600 actions= restart/2000/restart/5000/restart/10000'
        } else { '1' }
        Assert-True (($args -join ' ') -ceq $expectedArguments) 'Incorrect recovery configuration.'
        $script:operations += 'recovery:' + $Operation
        $global:LASTEXITCODE = $(if ($Operation -ceq $script:recoveryFailure) { 5 } else { 0 })
        return
    }
    Assert-True ($Operation -ceq 'delete' -and $script:services[$Name].Status -ceq 'Stopped') 'Unsafe service deletion.'
    $script:operations += 'delete:' + $Name
    $global:LASTEXITCODE = $(if ($Name -ceq $script:deleteFailure) { 5 } else { 0 })
    if ($global:LASTEXITCODE -eq 0) { $script:services.Remove($Name) }
}
function Remove-Item { param([Alias('LiteralPath')][string] $Path, [switch] $Recurse, [switch] $Force)
    $retainedDebt=$script:services.Count -eq 0 -or ($Script:uninstallDebt.magic -ceq 'RBUNINSTALLDEBT1' -and $Script:uninstallDebt.state -ceq 'PENDING' -and
        @($script:services.Keys|Where-Object {$_ -cnotin $Script:uninstallDebt.services_remaining}).Count -eq 0)
    Assert-True ($Path -ceq $RegistryPath -and @($script:services.Values|Where-Object Status -ne 'Stopped').Count -eq 0 -and $retainedDebt) 'Forgot exact stopped-service cleanup debt before independent principal removal.'
    $script:operations += 'registry'; $script:registryExists = $false
}
$cases = [ordered]@{
    'recovery repeats a bounded final delay and retries ordinary error stops' = {
        Set-AgentServiceRecovery -Name $ServiceName
        Assert-True (($script:operations -join '|') -ceq 'recovery:failure|recovery:failureflag') 'Incomplete recovery configuration.'
    }
    'failure actions configuration errors warn and preserve core installation' = {
        $script:recoveryFailure = 'failure'
        Set-AgentServiceRecovery -Name $ServiceName
        Assert-True (($script:operations -join '|') -ceq 'recovery:failure|recovery:failureflag') 'Recovery failure skipped the independent optional flag configuration.'
    }
    'error-stop recovery configuration errors warn and preserve core installation' = {
        $script:recoveryFailure = 'failureflag'
        Set-AgentServiceRecovery -Name $ServiceName
        Assert-True (($script:operations -join '|') -ceq 'recovery:failure|recovery:failureflag') 'Wrong recovery failure sequence.'
    }
    'both service stops and WFP verification precede deletion' = {
        Invoke-Uninstall
        Assert-True (($script:operations -join '|') -ceq
            "processes|disable:$ServiceName|stop:$ServiceName|wait:$ServiceName|processes|stop:$AmneziaWireGuardServiceName|wait:$AmneziaWireGuardServiceName|exit-wait:0|processes|prepare-rollback|wfp|adapters|files|delete:$AmneziaWireGuardServiceName|delete:$ServiceName|registry") 'Unsafe uninstall sequence: capture/stop barrier, guards, owned adapters/files, SCM, then registry authority must remain ordered.'
        Assert-True ($script:nrptRequests -eq 1 -and $Script:uninstallDebt.state -ceq 'COMPLETE' -and -not $Script:uninstallDebt.nrpt_pending) 'Uninstall did not require positive owned NRPT proof.'
    }
    'helper started while the agent stopped is captured and awaited' = {
        $script:stuckProcessOnEnumeration = 2
        Invoke-Uninstall
        $sequence = $script:operations -join '|'
        Assert-True ($sequence.Contains("stop:$AmneziaWireGuardServiceName|wait:$AmneziaWireGuardServiceName|exit-wait:1|processes|prepare-rollback|wfp")) 'Late helper was not awaited before cleanup.'
    }
    'install-root process left after both stops blocks cleanup' = {
        $script:stuckProcessOnEnumeration = 3
        $caught=$false
        try {Invoke-Uninstall}catch {
            $caught=$true
            Assert-True ((Get-DevourInstallFailure $_).Code -ceq 'RB_CUTOVER_STOP') 'Remaining process lost typed restart advice.'
        }
        Assert-True $caught 'Remaining install-root process was accepted.'
        Assert-True ('wfp' -notin $script:operations -and $script:registryExists -and $script:services.Count -eq 2) 'Cleanup raced a live install-root process.'
    }
    'AWG stop failure preserves all cleanup state' = {
        $script:stopFailure = $AmneziaWireGuardServiceName
        Assert-Rejected { Invoke-Uninstall } 'stop failure'
        Assert-True ('wfp' -notin $script:operations -and $script:registryExists -and $script:services.Count -eq 2) 'Proceeded after AWG stop failure.'
    }
    'agent stop timeout blocks WFP and deletion' = {
        $script:waitFailure = $ServiceName
        Assert-Rejected { Invoke-Uninstall } 'wait failure'
        Assert-True ('wfp' -notin $script:operations -and $script:services.Count -eq 2 -and $script:registryExists) 'Proceeded after agent timeout.'
    }
    'rollback cleanup failure still removes exact owned guards independently' = {
        $script:rollbackFailure = $true
        Invoke-Uninstall
        Assert-True (-not $script:registryExists -and $script:services.Count -eq 0 -and 'legacy-wfp' -in $script:operations -and 'wfp' -notin $script:operations) 'Failed journal parser stranded owned guard.'
        Assert-True ($Script:uninstallDebt.state -ceq 'PENDING' -and $Script:uninstallDebt.network_pending -and -not $Script:uninstallDebt.nrpt_pending) 'Independent guard cleanup incorrectly certified the journaled network cleanup.'
    }
    'existing markerless namespace refuses before service mutation' = {
        $script:markerPresent=$false
        Assert-Rejected {Invoke-Uninstall} 'marker missing'
        Assert-True ($script:operations.Count -eq 0 -and $script:registryExists -and $script:services.Count -eq 2) 'Marker refusal mutated services'
    }
    'absent fresh namespace still allows independent orphan guard cleanup' = {
        $script:fileExists=$false;$script:markerPresent=$false;$script:registryExists=$false;$script:services=@{}
        Invoke-Uninstall
        Assert-True ('wfp' -in $script:operations -and 'registry' -notin $script:operations) 'Absent directory stranded orphan guard'
    }
    'journal failure plus unproven WFP ownership retains cleanup state' = {
        $script:rollbackFailure=$true;$script:cleanupFailure=$true
        $caught=$false
        try {Invoke-Uninstall}catch{
            $caught=$true;$failure=Get-DevourInstallFailure $_ 'RB_PROVISION_FAILED'
            Assert-True ($failure.Code -ceq 'RB_PROVISION_FAILED' -and $failure.SecondaryResults -ccontains 'HandlingFailed') 'Double-fault cleanup lost primary or secondary result'
        }
        Assert-True $caught 'Ambiguous cleanup double fault was accepted'
        Assert-True ($script:registryExists -and $script:services.Count -eq 2 -and 'legacy-wfp' -in $script:operations -and 'adapters' -notin $script:operations) 'Ambiguous guard removal lost retry records'
    }
    'owned NRPT failure is visible before irreversible uninstall' = {
        $script:nrptFailure = $true
        Assert-Rejected { Invoke-Uninstall } 'NRPT cleanup failure'
        Assert-True ($script:nrptRequests -eq 2 -and $script:registryExists -and $script:services.Count -eq 2 -and 'adapters' -notin $script:operations) 'NRPT failure allowed payload or ownership deletion.'
    }
    'cleanup failure retains ownership and can be retried' = {
        $script:cleanupFailure = $true
        Assert-Rejected { Invoke-Uninstall } 'WFP cleanup failure'
        Assert-True ($script:registryExists -and $script:services.Count -eq 2 -and 'adapters' -notin $script:operations) 'Cleanup failure lost retry state.'
        $script:cleanupFailure = $false
        Invoke-Uninstall
        Assert-True (-not $script:registryExists -and $script:services.Count -eq 0) 'Retry failed.'
    }
    'orphan WFP is cleaned even without service or registry' = {
        $script:services = @{}; $script:registryExists = $false
        Invoke-Uninstall
        Assert-True (($script:operations -join '|') -ceq 'processes|processes|exit-wait:0|processes|prepare-rollback|wfp|files') 'Skipped orphan policy/file cleanup or accessed absent SCM/registry authority.'
    }
    'unknown adapter debt does not prevent removal of proven product guards' = {
        $script:adapterFailure = $true
        Invoke-Uninstall
        Assert-True (-not $script:registryExists -and $script:adapterDebt -and $script:services.Count -eq 0 -and 'wfp' -in $script:operations -and 'registry' -in $script:operations) 'Optional adapter debt retained the principal or lost exact protected cleanup evidence'
        $script:adapterFailure = $false
        Invoke-Uninstall
        Assert-True (-not $script:registryExists -and -not $script:adapterDebt -and $script:services.Count -eq 0) 'Pending exact adapter cleanup retry failed'
    }
    'SCM deletion failure leaves retry debt and independent principal cleanup' = {
        $script:deleteFailure = $ServiceName
        Invoke-Uninstall
        Assert-True (-not$script:registryExists -and $script:services.ContainsKey($ServiceName) -and $Script:uninstallDebt.state -ceq 'PENDING' -and $Script:uninstallDebt.services_remaining -ccontains $ServiceName) 'Post-boundary SCM debt was lost or requested rollback.'
    }
}
foreach ($case in $cases.GetEnumerator()) {
    Reset-Fixture; & $case.Value; Write-Host "PASS $($case.Key)"
}
$realLayout=ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path $SourceDirectory 'tests/fixtures/w1/legacy-parent-layout.json')))
Assert-True (-not $realLayout.parent.protected -and $realLayout.parent.owner -notin @('S-1-5-18','S-1-5-32-544')) 'REAL unsafe parent fixture missing'
foreach($version in $realLayout.legacyVersions){
    Reset-Fixture;$Script:NamespacePlan.LegacyPending=$true
    Invoke-Uninstall
    Assert-True (-not $script:registryExists -and $script:services.Count -eq 0 -and 'legacy-wfp' -in $script:operations -and 'prepare-rollback' -notin $script:operations -and 'adapters' -notin $script:operations) 'Legacy uninstall trusted old journals or left guard'
    Reset-Fixture;$Script:NamespacePlan.LegacyPending=$true;$script:cleanupFailure=$true
    Assert-Rejected {Invoke-Uninstall} 'WFP cleanup failure'
    Assert-True ($script:registryExists -and $script:services.Count -eq 2 -and 'registry' -notin $script:operations) 'Ambiguous legacy guard ownership lost records'
    Write-Host "PASS REAL-derived $version unsafe legacy uninstall and live-ownership failure"
}
. $definitions['Invoke-OwnedWfpCleanup']
function Invoke-WfpCleanupAgentCommand { param([string] $Executable)
    Assert-True ($Executable -ceq $CleanupAgentExecutable) 'Substituted cleanup agent.'
    $script:operations += 'verified-command'
}
Reset-Fixture
Invoke-OwnedWfpCleanup
Assert-True (($script:operations -join '|') -ceq 'verified-command') 'Did not invoke validated path.'
foreach ($invalid in @('relative\devour-vpn-agent.exe', '\\server\share\devour-vpn-agent.exe', 'C:devour-vpn-agent.exe', '\devour-vpn-agent.exe', 'C:\TEST-ONLY\other.exe')) {
    $CleanupAgentExecutable = $invalid
    Assert-Rejected { Invoke-OwnedWfpCleanup } 'absolute local Devour'
}
$CleanupAgentExecutable = 'C:\TEST-ONLY\package\bin\devour-vpn-agent.exe'
$script:fileExists = $false
Assert-Rejected { Invoke-OwnedWfpCleanup } 'agent is missing'
$script:fileExists = $true; $script:reparsePath = 'C:\TEST-ONLY\package'
Assert-Rejected { Invoke-OwnedWfpCleanup } 'reparse points'
Write-Host 'PASS cleanup executable validation'
. $definitions['Invoke-WfpCleanupAgentCommand']
function TEST-ONLY-agent { param([string] $Argument)
    Assert-True ($Argument -ceq $script:expectedCleanupArgument) 'Wrong native cleanup command.'
    $global:LASTEXITCODE = $script:nativeExit
}
Reset-Fixture
Invoke-WfpCleanupAgentCommand -Executable TEST-ONLY-agent
$script:expectedCleanupArgument='--remove-legacy-owned-wfp-policy'
Invoke-WfpCleanupAgentCommand -Executable TEST-ONLY-agent -LegacyNamespace
$script:nativeExit = 19
Assert-Rejected { Invoke-WfpCleanupAgentCommand -Executable TEST-ONLY-agent -LegacyNamespace } 'exit 19'
$script:expectedCleanupArgument='--remove-owned-network-policy'
$script:nativeExit=0
Invoke-WfpCleanupAgentCommand -Executable TEST-ONLY-agent -IncludeNrpt
$script:nativeExit=30
Assert-Rejected { Invoke-WfpCleanupAgentCommand -Executable TEST-ONLY-agent -IncludeNrpt } 'network policy \(WFP and NRPT\) cleanup failed \(exit 30\)'
Write-Host 'PASS native cleanup errors are propagated'
. $definitions['Invoke-InstalledProtectionUninstallCommand']
function TEST-ONLY-protection-agent { param([string] $Argument)
    Assert-True ($Argument -ceq '--prepare-protection-uninstall') 'Wrong typed uninstall command.'
    $global:LASTEXITCODE = $script:nativeExit
}
Reset-Fixture
Invoke-InstalledProtectionUninstallCommand -Executable TEST-ONLY-protection-agent
$script:nativeExit = 20
Assert-Rejected { Invoke-InstalledProtectionUninstallCommand -Executable TEST-ONLY-protection-agent } 'exit 20'
Write-Host 'PASS fixed typed uninstall arguments and native failures'
. $definitions['Resolve-InstalledAgentExecutable']
. $definitions['Get-InstalledAgentVersion']
. $definitions['Invoke-InstalledStandbyCleanup']
function Invoke-InstalledStandbyCleanupCommand { param([string] $Executable)
    Assert-True ($Executable -ceq 'C:\TEST-ONLY\installed\DevourVpnAgent.exe') 'Did not use installed agent executable.'
    $script:operations += 'native-prepare'
    if ($script:rollbackFailure) { throw 'rollback command exit 17' }
}
function Invoke-InstalledProtectionUninstallCommand { param([string] $Executable)
    Assert-True ($Executable -ceq 'C:\TEST-ONLY\installed\DevourVpnAgent.exe') 'Protected uninstall escaped installed executable.'
    $script:operations += 'native-protection-uninstall'
    if ($script:rollbackFailure) { throw 'protected uninstall command exit 20' }
}
Reset-Fixture
$script:installedAgentProductVersion = '0.3.47'
Invoke-InstalledStandbyCleanup -Root $InstallRoot -ForUninstall
Assert-True (($script:operations -join '|') -ceq 'native-protection-uninstall') '0.3.47 uninstall bypassed typed protection consent.'
Reset-Fixture
$script:installedAgentProductVersion = '0.3.47'
Invoke-InstalledStandbyCleanup -Root $InstallRoot
Assert-True (($script:operations -join '|') -ceq 'native-prepare') 'Rollback route accidentally granted uninstall consent.'
Reset-Fixture
$script:installedAgentProductVersion = '0.3.47'
$script:rollbackFailure = $true
Assert-Rejected { Invoke-InstalledStandbyCleanup -Root $InstallRoot -ForUninstall } 'protected uninstall command exit 20'
Reset-Fixture
Invoke-InstalledStandbyCleanup -Root $InstallRoot
Assert-True (($script:operations -join '|') -ceq 'native-prepare') 'Did not invoke installed new-agent cleanup.'
Reset-Fixture
$script:installedAgentProductVersion = '0.3.45.0'
Invoke-InstalledStandbyCleanup -Root $InstallRoot
Assert-True ($script:operations.Count -eq 0) 'Old 0.3.45 agent should skip extension cleanup.'
Reset-Fixture
$script:fileExists = $false
Assert-Rejected { Invoke-InstalledStandbyCleanup -Root $InstallRoot } 'agent is missing'
Reset-Fixture
$script:reparsePath = 'C:\TEST-ONLY\installed'
Assert-Rejected { Invoke-InstalledStandbyCleanup -Root $InstallRoot } 'reparse points'
Reset-Fixture
$script:installedAgentProductVersion = '0.3.46-beta'
Assert-Rejected { Invoke-InstalledStandbyCleanup -Root $InstallRoot } 'ProductVersion is missing or invalid'
Reset-Fixture
$script:rollbackFailure = $true
Assert-Rejected { Invoke-InstalledStandbyCleanup -Root $InstallRoot } 'rollback command exit 17'
Write-Host 'PASS installed rollback cleanup validation'
foreach ($productVersion in @('0.3.45.0','0.3.46.0','0.3.47.0','0.3.46-beta')) {
    Reset-Fixture; $script:installedAgentProductVersion=$productVersion
    try { Invoke-InstalledStandbyCleanup -Root $InstallRoot } catch {
        if($productVersion -ne '0.3.46-beta'){throw}
    }
    Assert-True (-not $script:lastExecutableHold.CanRead) "Executable hold leaked for $productVersion"
}
foreach ($productVersion in @('0.3.46.0','0.3.47.0')) {
    Reset-Fixture; $script:installedAgentProductVersion=$productVersion; $script:rollbackFailure=$true
    Assert-Rejected {Invoke-InstalledStandbyCleanup -Root $InstallRoot} 'command exit'
    Assert-True (-not $script:lastExecutableHold.CanRead) 'Cleanup exception leaked executable hold'
}
# Differing-byte replacement failure goes through the real rollback function;
# all service/filesystem effects remain mocked and no live file is touched.
function Restore-AgentServices { param($PreviousServices)
    foreach($s in $script:services.Values){$s.Status='Running';$s.StartType='Automatic'}
    $script:operations += 'rollback-restart'
}
foreach($withTransaction in @($false,$true)) {
    Reset-Fixture; $script:installedAgentProductVersion='0.3.45.0'
    Stop-DevourServicesAndWait -Root $InstallRoot
    Invoke-InstalledStandbyCleanup -Root $InstallRoot
    Assert-True (-not $script:lastExecutableHold.CanRead) '.45 replacement would hit a sharing violation'
    $script:LiveTransaction=if($withTransaction){[pscustomobject]@{Files=@();Registry=$null;BackupDirectory=''}}else{$null}
    try {throw [IO.IOException]::new('fake differing-byte replacement failure')}catch{$copyFailure=$_}
    Assert-Rejected {Undo-LiveTransaction -PreviousServices ([pscustomobject]@{AgentExisted=$true}) -Failure $copyFailure} 'restored|restarted'
    Assert-True (@($script:services.Values | Where-Object Status -ne 'Running').Count -eq 0) 'Replacement failure stranded stopped services'
}
Write-Host 'PASS executable lifetime and .45 replacement rollback fixtures'
$provisionText = Get-Content -LiteralPath (Join-Path $SourceDirectory 'scripts/provision-agent.ps1') -Raw
$prepareOnly = $provisionText.Substring($provisionText.IndexOf("if (`$Operation -eq 'PrepareRollbackStateOnly')"))
$prepareOnly = $prepareOnly.Substring(0, $prepareOnly.IndexOf("if (`$Operation -eq 'Uninstall')"))
Assert-True ($prepareOnly.Contains('Assert-Elevated') -and $prepareOnly.Contains('Stop-DevourServicesAndWait -Root $InstallRoot') -and $prepareOnly.Contains('Invoke-InstalledStandbyCleanup -Root $InstallRoot') -and $prepareOnly.Contains('return')) 'Prepare-only route missing safe calls.'
Assert-True ($prepareOnly -notmatch 'Start-LiveTransaction|Remove-OpenVpnAdapters|Remove-Item|Copy-FileIfDifferent|sc\.exe') 'Prepare-only route performs install/uninstall mutation.'
Assert-True ($prepareOnly.Contains('Stop-DevourServicesAndWait -Root $Script:NamespacePlan.LegacyRoot') -and $prepareOnly.Contains('Invoke-OwnedWfpCleanup -LegacyNamespace')) 'Legacy prepare cannot remove guards without old authority'
$replacementBody=$provisionText.Substring($provisionText.IndexOf('# The stop phase is under recovery control'))
$replacementStop = $replacementBody.IndexOf('Stop-DevourServicesAndWait -Root $InstallRoot')
$replacementPrepare = $replacementBody.IndexOf('Invoke-InstalledStandbyCleanup -Root $InstallRoot', $replacementStop + 1)
$replacementTransaction = $replacementBody.IndexOf('Start-LiveTransaction -Root $InstallRoot')
$replacementSnapshot = $replacementBody.IndexOf('Backup-DevourProtectionSnapshot')
Assert-True ($replacementStop -ge 0 -and $replacementTransaction -gt $replacementStop -and $replacementSnapshot -gt $replacementTransaction -and $replacementPrepare -gt $replacementSnapshot) 'Replacement must stop runtime, establish rollback authority and snapshot compatible protection state before native maintenance cleanup.'
Write-Host 'PASS rollback frontend AST order checks'
$agentText = Get-Content -LiteralPath (Join-Path $SourceDirectory 'agent/windows/AgentServiceMain.cpp') -Raw
$rawCleanup = $agentText.Substring($agentText.IndexOf('int removeOwnedWfpPolicyFromCommandLine()'))
$rawCleanup = $rawCleanup.Substring(0,$rawCleanup.IndexOf('bool protectionRecoveryDebtRecognized'))
Assert-True ($rawCleanup.Contains('loadConfiguration(true)') -and $rawCleanup.Contains('processHasElevatedAdminOrSystemToken()') -and
    $rawCleanup.Contains('serviceIsStoppedOrAbsent') -and $rawCleanup.Contains('removeWindowsWfpOwnedPolicy(*nativeApi)')) 'Final uninstall cleanup lost bounded independent configuration/ownership/barriers'
Write-Host 'PASS corrupt allowlist final cleanup boundary'
# Bound the proof to this operation's definition. Unrelated maintenance
# functions may legitimately read authenticated records, so the next function
# name is not a safe end delimiter for this live-WFP-only command.
$legacyDefinition=[regex]::Match($agentText,'(?ms)^\[\[nodiscard\]\] int removeLegacyOwnedWfpPolicyFromCommandLine\(\) noexcept\r?\n\{.*?^\}')
Assert-True $legacyDefinition.Success 'Independent recovery definition boundary was not found'
$legacyRaw=$legacyDefinition.Value
$legacyExecutableLines=($legacyRaw -split '\r?\n'|Where-Object {-not $_.TrimStart().StartsWith('//')}) -join "`n"
Assert-True ($legacyRaw.Contains('processHasElevatedAdminOrSystemToken()') -and $legacyRaw.Contains('serviceIsStoppedOrAbsent') -and $legacyRaw.Contains('removeWindowsWfpOwnedPolicy(nativeApi)') -and $legacyExecutableLines -notmatch 'loadConfiguration\(|\.load\(|readFile\(') 'Independent recovery lost live-only ownership boundary'
Assert-True ($agentText -match '(?s)int removeOwnedNetworkPolicyFromCommandLine\(\).*?removeLegacyOwnedWfpPolicyFromCommandLine\(\).*?cleanupOwnedNrpt\(\).*?return nrpt \? 0 : 30;') 'Independent native cleanup can report success with owned NRPT still installed.'
Assert-True ($agentText -match '(?s)bool cleanupOwnedNrpt\(\).*?WindowsProfileDnsPolicy::cleanup\(\).*?WindowsInverseDnsService::cleanupOwnedRules\(\)') 'Maintenance must remove both profile and inverse NRPT ownership families.'
Write-Host 'PASS independent current-agent cleanup has no old filesystem authority'
[xml] $wix = Get-Content -LiteralPath (Join-Path $SourceDirectory 'packaging/windows/devour-desktop-shortcut.wxs')
$namespaces = New-Object Xml.XmlNamespaceManager($wix.NameTable)
$namespaces.AddNamespace('w', $wix.DocumentElement.NamespaceURI)
$removeAction = $wix.SelectSingleNode('//w:CustomAction[@Id="DevourRemoveService"]', $namespaces)
$removeCommand = $wix.SelectSingleNode('//w:SetProperty[@Id="DevourRemoveService"]', $namespaces)
$prepareAction = $wix.SelectSingleNode('//w:CustomAction[@Id="DevourPrepareRollbackState"]', $namespaces)
$prepareCommand = $wix.SelectSingleNode('//w:SetProperty[@Id="DevourPrepareRollbackState"]', $namespaces)
$prepareSequence = $wix.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="DevourPrepareRollbackState"]', $namespaces)
$removeSequence = $wix.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="DevourRemoveService"]', $namespaces)
Assert-True ($prepareAction -and $prepareCommand -and $prepareSequence -and $removeSequence) 'MSI rollback-state cleanup action is missing.'
Assert-True ($prepareAction.Return -ceq 'check' -and $prepareAction.Impersonate -ceq 'no' -and
    $prepareAction.Execute -ceq 'deferred' -and $prepareAction.DllEntry -ceq 'WixQuietExec') 'MSI rollback-state cleanup is not elevated and checked.'
Assert-True ($prepareCommand.Value.Contains('-PrepareRollbackStateOnly') -and
    -not $prepareCommand.Value.Contains('-Uninstall') -and
    -not $prepareCommand.Value.Contains('-CleanupAgentExecutable') -and
    -not $prepareCommand.Value.Contains('-InstallRoot') -and
    $prepareCommand.Value.Contains('[INSTALL_ROOT]provision-agent.ps1')) 'MSI rollback-state cleanup command is not prepare-only from the cached script.'
Assert-True ($prepareCommand.Condition -ceq 'REMOVE~="ALL" AND UPGRADINGPRODUCTCODE' -and
    $prepareSequence.Condition -ceq 'REMOVE~="ALL" AND UPGRADINGPRODUCTCODE' -and
    $removeCommand.Condition -ceq 'REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE' ) 'MSI rollback-state cleanup must also run during major-upgrade removal.'
Assert-True ($prepareSequence.Before -ceq 'RemoveFiles' -and
    $removeSequence.Before -ceq 'DevourCleanupUninstallTransactions') 'Upgrade preparation must precede RemoveFiles; irreversible full removal must stay in commit.'
$provisionSource = Get-Content -LiteralPath (Join-Path $SourceDirectory 'scripts/provision-agent.ps1') -Raw
Assert-True ($provisionSource -match "(?s)ParameterSetName = 'PrepareRollbackStateOnly'.*?\[string\]\s+\`$InstallRoot\s*=\s*`"\`$env:ProgramData\\DevourAgent`"") 'Prepare-only route lost the protected namespace default.'
Assert-True ($removeAction.Return -ceq 'ignore' -and $removeAction.Impersonate -ceq 'no') 'MSI can request rollback after irreversible cleanup.'
Assert-True ($removeAction.BinaryRef -ceq 'DevourMsiGuardBinary' -and $removeAction.DllEntry -ceq 'DevourRemoveInstallerService' -and $removeAction.Execute -ceq 'commit' -and $removeCommand.Value -ceq '[DevourInstallAttempt]') 'MSI uninstall did not enter its protected commit guard with only the attempt identity.'
$guardSource=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/DevourMsiGuard.cpp'))
Assert-True ($guardSource.Contains('L"-CleanupAgentExecutable"') -and $guardSource.Contains('L"--remove-owned-network-policy"') -and $guardSource.Contains('DevourRemoveInstallerService(MSIHANDLE h)')) 'Native uninstall guard lost explicit current-package cleanup binding and independent owned-policy fallback.'
$checkedPrepare = $wix.SelectSingleNode('//w:CustomAction[@Id="DevourPrepareUninstallTransaction"]', $namespaces)
Assert-True ($checkedPrepare.Return -ceq 'check' -and $guardSource -match '(?s)void prepareUninstallServices\(.*?--remove-owned-network-policy.*?ReleaseOwnedNetworkBeforePayloadRemoval.*?saveUninstallPhase\(transaction,"Stopped"\)') 'Native checked uninstall must fail before payload removal when the WFP/NRPT sweep fails.'
Assert-True ($guardSource -match '(?s)void removeServicesNative\(.*?--remove-owned-network-policy.*?--prepare-protection-uninstall.*?--remove-owned-network-policy.*?irreversible=true') 'PowerShell-free uninstall must prove WFP and NRPT cleanup before irreversible service removal.'
Assert-True ($guardSource -match '(?s)void rollbackUninstallServices\(.*?allStopped.*?ReleaseOwnedNetworkBeforeUninstallRollback.*?ChangeServiceConfigW') 'Uninstall rollback must retry the owned network policy proof before restoring stopped services.'
Write-Host 'PASS MSI propagates rollback-state cleanup and full cleanup failure'
$provisionText = Get-Content -LiteralPath (Join-Path $SourceDirectory 'scripts/provision-agent.ps1') -Raw
Assert-True ($provisionText.Contains('Set-AgentServiceRecovery -Name $ServiceName')) 'Installer did not invoke checked recovery configuration.'
Write-Host 'PASS installation invokes checked service recovery'
Write-Host 'Windows WFP uninstall, rollback frontend and service recovery tests passed (extended groups; no machine mutations).'
