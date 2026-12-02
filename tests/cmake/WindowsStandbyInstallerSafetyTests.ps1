[CmdletBinding()]
param([Parameter(Mandatory)][string]$SourceDirectory)
function Remove-DevourOwnedSignInValues {}
function Remove-DevourUninstalledRecoveryRecords {}
function Get-DevourUninstallServiceRegistration {
    param([string]$Name)
    if($Name -ceq $script:deleteFailure){return 5}
    if($script:services.ContainsKey($Name)){return 0}
    return 1060
}
function Initialize-DevourServiceStatusReadOnly {}
function Get-DevourOwnedServiceConfiguration {return $null}
# This fixture never launches a native command; the production drain has no
# retained process ownership to await at this inert boundary.
function Wait-DevourPendingNativeCommands {}
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Management -ErrorAction Stop
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
Add-Type -AssemblyName System.ServiceProcess
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Expect([bool]$Value,[string]$Message){if(-not $Value){throw $Message}}
function Reject([scriptblock]$Action,[string]$Pattern){
    try {& $Action}catch {
        Expect ($_.Exception.Message -match $Pattern) ('Unexpected refusal: '+$_.Exception.Message)
        $script:lastFailure=$_
        return
    }
    throw ('Expected refusal: '+$Pattern)
}

# Extract production functions only. Every service, process, registry, path,
# executable and network boundary is an in-memory fake. Never run provisioning.
$source=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$errors)
Expect ($errors.Count -eq 0) 'Production script has parse errors'
foreach($name in @('Get-DevourServiceState','Disable-AgentServiceStart','Stop-DevourServiceAndWait',
    'Stop-DevourServicesAndWait','Restore-AgentServices','Undo-LiveTransaction','Get-AgentDisabledNote',
    'Remove-DevourStoppedLegacyHelper','Invoke-DevourUninstallProtectionCleanup','Invoke-DevourCommittedUninstallCleanup','Invoke-Uninstall',
    'Get-InstalledAgentVersion','Invoke-InstalledStandbyCleanup','Invoke-PreferredInstalledStandbyCleanup','Invoke-DevourScCommand','Restore-DevourProtectionSnapshot','Assert-DevourOwnedServiceRegistration')){
    $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Expect ($null -ne $node) ('Missing production function '+$name)
    . ([scriptblock]::Create($node.Extent.Text))
}
foreach($name in @('ServiceName','AmneziaWireGuardServiceName','AmneziaWireGuardReserveServiceName')){
    $node=$ast.Find({param($n)$n -is [Management.Automation.Language.AssignmentStatementAst] -and
        $n.Left -is [Management.Automation.Language.VariableExpressionAst] -and $n.Left.VariablePath.UserPath -ceq $name},$false)
    Expect ($null -ne $node) ('Missing fixed service name '+$name)
    . ([scriptblock]::Create($node.Extent.Text))
}
Expect ($AmneziaWireGuardReserveServiceName -ceq 'DevourAmneziaWireGuardReserveTunnel') 'Reserve SCM identity changed'
$InstallRoot='C:\TEST-ONLY\reserve-installer'
$RegistryPath='HKLM:\TEST-ONLY\reserve-installer'
$InstallAttemptId='00000000-0000-4000-8000-000000000009'
$reserveDirectory=Join-Path $InstallRoot 'identity\awg-reserve'
$agentPath=Join-Path $InstallRoot 'DevourVpnAgent.exe'
$allNames=@($ServiceName,$AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName)
function Reset-Fixture([bool]$Reserve=$true){
    $script:trace=[Collections.Generic.List[string]]::new()
    $script:services=@{}
    $script:reserveDirectoryPresent=$Reserve
    $script:registryPresent=$true
    $script:filesRetained=$true
    $script:maintenanceFailure=$false
    $script:guardFailure=$false
    $script:stopFailure=''
    $script:deleteFailure='';$script:repairFailure=''
    $script:stuckReserveProcess=$false
    $script:version='0.3.53.0'
    $script:lastFailure=$null
    $script:LiveTransaction=$null
    $script:reserveProcess=[pscustomobject]@{Id=453;ProcessName='FAKE-reserve';HasExited=$false}
    $Script:NamespacePlan=[pscustomobject]@{LegacyPending=$false;LegacyRoot=$InstallRoot}
    foreach($name in $allNames){
        if(-not $Reserve -and $name -ceq $AmneziaWireGuardReserveServiceName){continue}
        $service=[pscustomobject]@{Name=$name;Status='Running';StartType='Automatic'}
        $service|Add-Member ScriptMethod Stop {Stop-Service -Name $this.Name -Force -ErrorAction Stop}
        $service|Add-Member ScriptMethod Start {Start-Service -Name $this.Name -ErrorAction Stop}
        $service|Add-Member ScriptMethod Refresh {Expect ($script:services.ContainsKey($this.Name)) 'Refresh escaped an owned fixture service'}
        $service|Add-Member ScriptMethod WaitForStatus {
            param($State,$Timeout)
            $target=$State.ToString()
            Expect (($target -ceq 'Stopped' -and $Timeout.TotalSeconds -in @(5,30)) -or ($target -ceq 'Running' -and $this.Name -ceq $ServiceName -and $Timeout.TotalSeconds -eq 30)) 'Unsafe service wait'
            Expect ($this.Status -ceq $target) 'Service did not reach the requested bounded state'
        }
        $script:services[$name]=$service
    }
}
function Get-Service {param($Name,$ErrorAction)
    Expect ($Name -cin $allNames) 'SCM query escaped fixed identities'
    return $script:services[$Name]
}
function Set-Service {param($Name,$StartupType,$ErrorAction)
    Expect ($Name -ceq $ServiceName) 'Helper startup type changed'
    [void]$script:trace.Add('startup:'+ $StartupType)
    $script:services[$Name].StartType=$StartupType
}
function Stop-Service {param($Name,[switch]$Force,$ErrorAction)
    Expect ($Name -cin $allNames -and $Force -and $ErrorAction -ceq 'Stop') 'Unsafe stop'
    [void]$script:trace.Add('stop:'+ $Name)
    if($Name -ceq $script:stopFailure){throw 'Fake reserve stop refused'}
    $script:services[$Name].Status='Stopped'
    if($Name -ceq $AmneziaWireGuardReserveServiceName -and -not $script:stuckReserveProcess){$script:reserveProcess.HasExited=$true}
}
function Start-Service {param($Name,$ErrorAction)
    Expect ($Name -ceq $ServiceName) 'Rollback started a helper directly'
    [void]$script:trace.Add('start:'+ $Name)
    $script:services[$Name].Status='Running'
}
function Set-AgentServiceRecovery {param($Name) Expect ($Name -ceq $ServiceName) 'Recovery target changed'}
function Assert-DevourRestoredBaselineReady {param($PreviousServices)
    Expect ($PreviousServices.AgentSha256 -ceq ('a'*64)) 'Restart proof did not receive the captured own executable pin'
    Assert-Stopped
    Expect (-not$script:maintenanceFailure) 'Restart proof bypassed unresolved maintenance debt'
    return $true
}
function Start-DevourServiceAndWait {param($Name);Start-Service -Name $Name -ErrorAction Stop}
function Restore-RegistrySnapshot {param($Snapshot) [void]$script:trace.Add('registry-restored')}
function Get-InstallRootProcesses {param($Root,$ServiceNames)
    Expect ($Root -ceq $InstallRoot -and ($ServiceNames -join '|') -ceq ($allNames -join '|')) 'Process capture omitted reserve helper'
    [void]$script:trace.Add('capture')
    if($script:services.ContainsKey($AmneziaWireGuardReserveServiceName) -and -not $script:reserveProcess.HasExited){return $script:reserveProcess}
    return @()
}
function Get-ServiceProcesses {param($ServiceNames)
    Expect (($ServiceNames -join '|') -ceq $ServiceName) 'Agent must exit before helper recapture'
    return @()
}
function Wait-InstallRootProcessesExit {param($Processes,$TimeoutSeconds)
    Expect ($TimeoutSeconds -eq 30) 'Unexpected process timeout'
    if(@($Processes|Where-Object {-not $_.HasExited}).Count){throw 'Fake reserve process remains mapped'}
    [void]$script:trace.Add('processes-exited')
}
function Assert-Elevated {}
function Assert-DevourProtectedNamespace {param($Root) Expect ($Root -ceq $InstallRoot) 'Namespace escaped fake root'}
function Assert-DevourPrivilegedPathChain {param($Path,[switch]$CreateDirectory)
    $debtDirectory=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DevourInstallLogs\NativeOperations'
    Expect (($Path -ceq $InstallRoot -and -not$CreateDirectory) -or ($Path -ceq $debtDirectory -and $CreateDirectory)) 'Path proof escaped fake root/debt directory'
}
function Write-DevourPrivateBytes {param($Path,$Bytes)
    $debtPath=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DevourInstallLogs\NativeOperations\uninstall-cleanup-debt-v1.json'
    Expect ($Path -ceq $debtPath) 'Debt publication escaped fixed inert path'
    $record=[Text.Encoding]::UTF8.GetString($Bytes)|ConvertFrom-Json
    Expect ($record.magic -ceq 'RBUNINSTALLDEBT1' -and $record.attempt -ceq $InstallAttemptId) 'Debt publication lost typed attempt'
}
function Save-DevourUninstalledOpenVpnOwnership {Assert-Stopped}
function Get-DevourUninstallDeletionPlan {param($Configuration) return ,@((Join-Path $InstallRoot 'engine.dll'))}
function Test-Path {param([Alias('Path')]$LiteralPath,$PathType)
    foreach($name in $allNames){if($LiteralPath -ceq ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$name)){return $script:services.ContainsKey($name)}}
    if($LiteralPath -ceq $reserveDirectory){return $script:reserveDirectoryPresent}
    if($LiteralPath -ceq $RegistryPath){return $script:registryPresent}
    if($LiteralPath -ceq $InstallRoot -or $LiteralPath -ceq (Join-Path $InstallRoot '.devour-agent-namespace-v1')){return $true}
    if($LiteralPath -ceq $agentPath){Expect ($PathType -ceq 'Leaf') 'Agent existence probe was not a file';return $true}
    throw ('Filesystem boundary escaped: '+$LiteralPath)
}
function Get-ItemProperty {param($LiteralPath,$ErrorAction)
    foreach($pair in @(@($ServiceName,''),@($AmneziaWireGuardServiceName,' --amneziawg-tunnel-helper'),@($AmneziaWireGuardReserveServiceName,' --amneziawg-tunnel-reserve-helper'))){
        if($LiteralPath -ceq ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$pair[0])){return [pscustomobject]@{ImagePath=('"'+$agentPath+'"'+$pair[1]);ObjectName='LocalSystem'}}
    }
    Expect ($LiteralPath -ceq $RegistryPath) 'Registry read escaped';return [pscustomobject]@{}
}
function Get-Item {param($LiteralPath,[switch]$Force,$ErrorAction)
    Expect ($LiteralPath -ceq $agentPath) 'Version read escaped'
    return [pscustomobject]@{VersionInfo=[pscustomobject]@{ProductVersion=$script:version}}
}
function Resolve-InstalledAgentExecutable {param($Root) Expect ($Root -ceq $InstallRoot) 'Executable root escaped';return $agentPath}
function Get-FileHash {param($LiteralPath,$Algorithm='SHA256') Expect ($LiteralPath -ceq $agentPath -and $Algorithm -ceq 'SHA256') 'Pin read escaped';return [pscustomobject]@{Hash=('a'*64)}}
function Assert-DevourPrivilegedExecutable {param($Path,$ExpectedSha256)
    Expect ($Path -ceq $agentPath -and $ExpectedSha256 -ceq ('a'*64)) 'Executable pin bypassed'
    $script:heldExecutable=[IO.MemoryStream]::new()
    return ,$script:heldExecutable
}
function Assert-Stopped {Expect (@($script:services.Values|Where-Object {$_.Status -cne 'Stopped'}).Count -eq 0) 'Cleanup raced a running helper'}
function Invoke-InstalledStandbyCleanupCommand {param($Executable)
    Expect ($Executable -ceq $agentPath) 'Maintenance executable escaped'
    Assert-Stopped
    [void]$script:trace.Add('maintenance')
    if($script:maintenanceFailure){throw 'Fake reserve phase cleanup refused'}
}
function Invoke-InstalledProtectionUninstallCommand {param($Executable) Invoke-InstalledStandbyCleanupCommand $Executable}
function Invoke-InstalledLegacyStandbyCleanupCommand {param($Executable) Invoke-InstalledStandbyCleanupCommand $Executable}
function Invoke-OwnedWfpCleanup {param([switch]$LegacyNamespace,[switch]$RecoverableProbe)
    Assert-Stopped
    [void]$script:trace.Add($(if($LegacyNamespace){'independent-owned-guards'}else{'owned-guards'}))
    if($script:guardFailure){throw 'Fake owned guard cleanup refused'}
}
function Invoke-DevourFailedInstallSafetyCleanup {param($Failure)
    Stop-DevourServicesAndWait -Root $InstallRoot
    Invoke-OwnedWfpCleanup -LegacyNamespace -RecoverableProbe
    return [pscustomobject]@{Stopped=$true;Succeeded=$true}
}
function Invoke-DevourLegacyFirewallCleanup {
    Assert-Stopped
    Expect ($script:trace.Contains('independent-owned-guards') -or $script:trace.Contains('owned-guards')) 'Legacy firewall cleanup preceded guard removal'
}
function Remove-OpenVpnAdapters {[void]$script:trace.Add('adapters')}
function Remove-DevourCanonicalUninstallFile {param($Path)
    Expect ($Path -ceq (Join-Path $InstallRoot 'engine.dll')) 'File removal escaped'
    $script:filesRetained=$false
    [void]$script:trace.Add('files')
}
function Remove-Item {param([Alias('LiteralPath')]$Path,[switch]$Recurse,[switch]$Force)
    Expect ($Path -ceq $RegistryPath) 'Registry delete escaped'
    $script:registryPresent=$false
    [void]$script:trace.Add('registry')
}
function sc.exe {param($Operation,$Name)
    if($Operation -ceq 'config'){
        $suffix=if($Name -ceq $AmneziaWireGuardServiceName){' --amneziawg-tunnel-helper'}elseif($Name -ceq $AmneziaWireGuardReserveServiceName){' --amneziawg-tunnel-reserve-helper'}else{throw 'Registration repair escaped owned helpers'}
        Expect ($script:services[$Name].Status -ceq 'Stopped' -and ($args -join '|') -ceq ('binPath=|"'+$agentPath+'"'+$suffix+'|start=|demand|obj=|LocalSystem')) 'Helper repair changed image/account/startup contract or raced a live helper'
        [void]$script:trace.Add('repair:'+ $Name)
        $global:LASTEXITCODE=if($Name -ceq $script:repairFailure){5}else{0}
        if(-not$global:LASTEXITCODE){$script:services[$Name].StartType='Manual'}
        return
    }
    Expect ($Operation -ceq 'delete' -and $Name -cin $allNames) 'Native command escaped fake SCM'
    Expect ($script:services[$Name].Status -ceq 'Stopped') 'Deleting a running helper'
    [void]$script:trace.Add('delete:'+ $Name)
    $global:LASTEXITCODE=if($Name -ceq $script:deleteFailure){5}else{0}
    if(-not $global:LASTEXITCODE){[void]$script:services.Remove($Name)}
}
function Invoke-DevourBoundedCommand {param($Executable,$Arguments)
    Expect ($Executable -ceq (Join-Path ([Environment]::SystemDirectory) 'sc.exe') -and $Arguments.Count -ge 2) 'SCM execution escaped fixed native executable'
    $output=@(& sc.exe @Arguments)
    return [pscustomobject]@{ExitCode=$global:LASTEXITCODE;Output=$output}
}
function Start-Sleep {param($Milliseconds) Expect ($Milliseconds -eq 100) 'Unexpected wait'}

Reset-Fixture
$before=Get-DevourServiceState
Expect ($before.HelperWasRunning -and $before.ReserveHelperWasRunning) 'Reserve state was not captured'
Stop-DevourServicesAndWait $InstallRoot
Expect ($script:trace.IndexOf('stop:'+ $ServiceName) -lt $script:trace.IndexOf('stop:'+ $AmneziaWireGuardReserveServiceName)) 'Reserve stopped before agent exit'
Restore-AgentServices $before
Expect ($script:services[$ServiceName].Status -ceq 'Running' -and $script:services[$AmneziaWireGuardReserveServiceName].Status -ceq 'Stopped') 'Rollback restarted a helper'
Write-Host 'PASS reserve capture and process barrier; rollback starts only the agent'

Reset-Fixture
$script:services[$AmneziaWireGuardServiceName].Status='Stopped'
Reject {Remove-DevourStoppedLegacyHelper} '^Owned AWG helper must stop before registration repair$'
Expect ($script:services.Count -eq 3 -and $script:trace.Count -eq 0) 'Reserve refusal partially deleted primary registration'
Stop-DevourServicesAndWait $InstallRoot
$script:repairFailure=$AmneziaWireGuardReserveServiceName
Reject {Remove-DevourStoppedLegacyHelper} '^Owned AWG service repair refused; Win32=5$'
Expect ($script:services.Count -eq 3 -and $script:services.ContainsKey($AmneziaWireGuardReserveServiceName) -and @($script:trace|Where-Object {$_ -like 'delete:*'}).Count -eq 0) 'Reserve repair failure lost owned registrations or deleted a service'
$script:repairFailure=''
Remove-DevourStoppedLegacyHelper
Expect ($script:services.Count -eq 3 -and $script:services[$AmneziaWireGuardServiceName].Status -ceq 'Stopped' -and $script:services[$AmneziaWireGuardReserveServiceName].Status -ceq 'Stopped' -and $script:services[$AmneziaWireGuardServiceName].StartType -ceq 'Manual' -and $script:services[$AmneziaWireGuardReserveServiceName].StartType -ceq 'Manual') 'Publication failed to repair owned demand-start helpers in place without starting/deleting them'
Write-Host 'PASS reserve running/repair refusal and in-place helper repair retry'

Reset-Fixture
$script:stopFailure=$AmneziaWireGuardReserveServiceName
Reject {Invoke-Uninstall} 'stop refused'
Expect ($script:registryPresent -and $script:filesRetained -and $script:services.Count -eq 3 -and -not $script:trace.Contains('maintenance')) 'Reserve stop failure crossed cleanup barrier'
Reset-Fixture
$script:stuckReserveProcess=$true
Reject {Invoke-Uninstall} 'remains mapped'
Expect ($script:registryPresent -and $script:filesRetained -and -not $script:trace.Contains('maintenance')) 'Reserve mapped process crossed cleanup barrier'
Write-Host 'PASS reserve service/process refusal retains uninstall authority'

Reset-Fixture
$script:maintenanceFailure=$true
Reject {Invoke-Uninstall} 'Reserve maintenance cleanup remains pending'
 $pendingOrigin=Get-DevourPrimaryOrigin $script:lastFailure
 $pendingDetails=$pendingOrigin.Data['DevourFailureDetailsV1']|ConvertFrom-Json
 Expect ((Get-DevourInstallFailure $script:lastFailure).Code -ceq 'RB_PROVISION_FAILED' -and $pendingOrigin.Data['DevourReserveCleanupPending'] -eq $true -and $pendingDetails.message -match 'Fake reserve phase cleanup refused') 'Reserve failure lost its original typed cause, precise detail or pending authority marker'
Expect ($script:trace.Contains('independent-owned-guards') -and $script:registryPresent -and $script:filesRetained -and $script:services.Count -eq 3) 'Maintenance failure erased reserve retry authority'
Expect ($script:services[$ServiceName].StartType -ceq 'Disabled' -and -not $script:heldExecutable.CanRead) 'Maintenance failure reopened service or leaked executable pin'
$maintenanceFailure=$script:lastFailure
$before=[pscustomobject]@{AgentExisted=$true;AgentWasRunning=$true;AgentStartType='Automatic'}
Reject {Undo-LiveTransaction $before $maintenanceFailure} 'Reserve cleanup remains pending'
Expect (-not $script:trace.Contains('start:'+ $ServiceName) -and $script:services[$ServiceName].StartType -ceq 'Disabled') 'Rollback restarted agent with pending reserve debt'
$script:maintenanceFailure=$false
Invoke-Uninstall
Expect ($script:services.Count -eq 0 -and -not $script:registryPresent -and -not $script:filesRetained) 'Clean reserve uninstall retry failed'
Write-Host 'PASS failed reserve cleanup releases owned guards, retains retry authority and refuses rollback restart'

Reset-Fixture
$before=Get-DevourServiceState
$script:LiveTransaction=[pscustomobject]@{Files=@();Registry=@{retained='previous tuple'};BackupDirectory=''}
$failure=[IO.IOException]::new('Fake post-start publication failure')
Reject {Undo-LiveTransaction $before $failure} 'previous private files/registry/receipt restored'
Expect ((Get-DevourInstallFailure $script:lastFailure).RollbackResult -ceq 'Restored') 'Successful reserve rollback did not publish its typed Restored outcome'
Expect ($script:trace.IndexOf('maintenance') -lt $script:trace.IndexOf('registry-restored') -and $script:trace.IndexOf('registry-restored') -lt $script:trace.IndexOf('start:'+ $ServiceName)) 'Rollback restored old tuple before reserve maintenance'
Reset-Fixture
$before=Get-DevourServiceState
$script:maintenanceFailure=$true
$script:LiveTransaction=[pscustomobject]@{Files=@();Registry=@{retained='previous tuple'};BackupDirectory='C:\TEST-ONLY\retained-backup'}
Reject {Undo-LiveTransaction $before $failure} 'Rollback incomplete'
Expect ($script:registryPresent -and $script:filesRetained -and $script:services.Count -eq 3 -and $script:services[$ServiceName].StartType -ceq 'Disabled' -and $script:trace.Contains('registry-restored') -and -not $script:trace.Contains('start:'+ $ServiceName) -and (Get-DevourInstallFailure $script:lastFailure).RollbackResult -ceq 'Incomplete') 'Rollback maintenance refusal did not restore prior private authority or restarted an unsafe agent'
Write-Host 'PASS rollback cleans newly created reserve debt before restoring old tuple; refusal retains backup authority'

Reset-Fixture $false
$script:reserveDirectoryPresent=$true
$script:maintenanceFailure=$true
Reject {Invoke-Uninstall} 'Reserve maintenance cleanup remains pending'
Expect ($script:registryPresent -and $script:filesRetained -and $script:services.Count -eq 2) 'Missing SCM entry hid reserve directory debt'
Reset-Fixture $false
$script:maintenanceFailure=$true
Reject {Invoke-Uninstall} 'Reserve maintenance cleanup remains pending'
Expect ($script:registryPresent -and $script:filesRetained -and $script:services.Count -eq 2) 'Missing reserve directory/SCM entry hid shared-journal debt'
Reset-Fixture
$script:version='0.3.52.0'
Stop-DevourServicesAndWait $InstallRoot
Reject {Invoke-InstalledStandbyCleanup $InstallRoot} 'predates reserve maintenance'
Expect (-not $script:trace.Contains('maintenance') -and -not $script:heldExecutable.CanRead) 'Old agent executed with unsupported reserve debt'
Write-Host 'PASS reserve directory debt and older-agent recovery refusal'

Reset-Fixture
$Script:NamespacePlan.LegacyPending=$true
Reject {Invoke-Uninstall} 'Reserve maintenance cleanup remains pending'
Expect ($script:trace.Contains('independent-owned-guards') -and $script:registryPresent -and $script:services.Count -eq 3) 'Unsafe legacy path forgot reserve authority'
Reset-Fixture $false
$Script:NamespacePlan.LegacyPending=$true
$script:version='0.3.46.0'
Invoke-Uninstall
Expect ($script:services.Count -eq 0 -and -not $script:registryPresent -and -not $script:trace.Contains('maintenance')) 'Legacy no-reserve uninstall changed'
Reset-Fixture $false
$script:version='0.3.46.0'
Invoke-Uninstall
Expect ($script:services.Count -eq 0 -and -not $script:registryPresent -and -not $script:filesRetained -and $script:trace.Contains('maintenance')) 'Normal no-reserve uninstall changed'
Write-Host 'PASS protected and legacy no-reserve uninstall paths'
Write-Host 'Windows standby installer safety: 8/8 focused groups PASS (fake boundaries only)'
