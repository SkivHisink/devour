param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility
Import-Module Microsoft.PowerShell.Management
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check([bool]$Ok,[string]$Message){if(-not $Ok){throw $Message}}
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Production parse failed'
foreach($name in @('Invoke-DevourOptionalOpenVpnAction','Invoke-DevourCutoverStage','Get-DevourCorePublicationValues','ConvertTo-DevourCorePrepared','Test-DevourOpenVpnRuntimePinPath','Get-DevourOpenVpnRuntimeNames','Get-DevourOptionalEngineUnavailableReason','Invoke-DevourPreparedOptionalOpenVpnSelfCheck','New-DevourPublicationValues','Invoke-DevourOpenVpnPostStopStage')){
    $f=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Check ([bool]$f) ('Missing actual function '+$name);. ([scriptblock]::Create($f.Extent.Text))
}
# All external effects are fake. The real diagnostics freeze path can attempt
# this seam only for the later mandatory core failure, never optional failures.
$script:NativeLogCalls=0
function Initialize-DevourInstallLogNative {$script:NativeLogCalls++;throw 'FAKE: native install logger must not execute'}
function Reset-Optional {
    $script:InstallAttemptId=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'))
    $script:DevourOptionalOpenVpnRecord=$null;$script:OpenVpnUnavailableReason=''
    $script:EnableOpenVpn=[Management.Automation.SwitchParameter]::new($true)
    $script:NativeLogCalls=0
}
function Test-OpenVpnBundle {throw (New-DevourInstallException -Code 'RB_OPENVPN_CANDIDATE')}
function Install-OpenVpnEngine {param([hashtable]$Plan);throw (New-DevourInstallException -Code 'RB_OPENVPN_INSTALL_FAILED')}
Reset-Optional
$id=$script:DevourAttemptId
$ok=Invoke-DevourOptionalOpenVpnAction -Stage Candidate -Action {return @{Pinned='synthetic'}}
Check ($ok.Succeeded -and $ok.Value.Pinned -ceq 'synthetic' -and $script:DevourAttemptId -ceq $id -and $script:EnableOpenVpn) 'Optional success changed the enabled component/attempt'
foreach($stage in @('Candidate','PostStopRuntime')){
    Reset-Optional;$id=$script:DevourAttemptId
    $outcome=if($stage -ceq 'Candidate'){
        Invoke-DevourOptionalOpenVpnAction -Stage $stage -Action {Invoke-DevourCutoverStage 'RB_OPENVPN_CANDIDATE' {Test-OpenVpnBundle}}
    }else{
        Invoke-DevourOptionalOpenVpnAction -Stage $stage -Action {Invoke-DevourOpenVpnPostStopStage -Plan @{}}
    }
    Check (-not $outcome.Succeeded -and -not $script:EnableOpenVpn -and $script:OpenVpnUnavailableReason) 'Optional component failure was not projected as unavailable'
    Check ($script:DevourAttemptId -ceq $id -and -not $script:DevourAttemptPrimary -and $script:NativeLogCalls -eq 0) 'Optional component froze/wrote the core terminal attempt'
}

# Execute the actual publication builder after component failure. Existing
# ownership and foreign adapters have no delete/clear seam anywhere here.
$PipeName='\\.\pipe\SYNTHETIC';$identityDirectory='C:\synthetic-identity'
$clientUsersPolicy=[pscustomobject]@{LegacySid='S-1-5-21-1-2-3-1001';AllowedSids=@('S-1-5-21-1-2-3-1001')}
$Script:IndividualUserProofsText='{"magic":"RBUACCT1","sids":[]}'
$clientHash='a'*64;$AdapterName='Synthetic';$guidBytes=[byte[]](1..16)
$PrimaryProbeHost='synthetic.invalid';$PrimaryProbePath='/';$SecondaryProbeHost='synthetic2.invalid';$SecondaryProbePath='/'
$EnableAmneziaWireGuard=[Management.Automation.SwitchParameter]::new($true)
$EnableHysteria2=[Management.Automation.SwitchParameter]::new($true)
$EnableXrayReality=[Management.Automation.SwitchParameter]::new($true)
$coreRuntime=@{Path='C:\synthetic-runtime';Sha256=('b'*64);WintunPath='C:\synthetic-wintun';WintunSha256=('c'*64)}
$values=New-DevourPublicationValues $coreRuntime $coreRuntime $coreRuntime $coreRuntime $null
Check ($values.EnableOpenVpn.Value -eq 0 -and $values.OpenVpnUnavailableReason.Type -ceq 'String' -and $values.OpenVpnUnavailableReason.Value) 'Core publication omitted the precise optional reason'
Check ($values.EnableWireGuard.Value -eq 1 -and $values.EnableAmneziaWireGuard.Value -eq 1 -and $values.EnableHysteria2.Value -eq 1 -and $values.EnableXrayReality.Value -eq 1) 'Optional failure disabled another protocol'
Check (-not $values.Contains('OpenVpnExecutablePath') -and -not $values.Contains('OpenVpnAdapterGuid')) 'Disabled optional runtime leaked executable/ownership into prepared config'
function Remove-ItemProperty {throw 'Optional fallback must not clear ownership'}
function Remove-OpenVpnAdapters {throw 'Optional fallback must not delete adapters'}
function Get-DevourPreflightPath {return 'C:\synthetic-core-preflight-not-written.json'}
function Get-DevourPreparedPath {return 'C:\synthetic-prepared-not-opened.json'}
$script:Checks=[Collections.Generic.List[int]]::new();$script:CoreFails=$false
function Write-DevourPreparedReceipt {
    param($Receipt,[string]$Path,[switch]$PreflightOnly)
    Check ($PreflightOnly.IsPresent -and $Receipt.magic -ceq 'RBPF1' -and $Receipt.values.EnableOpenVpn.value -eq 0) 'Fallback did not publish an inert core-only preflight'
}
function Invoke-DevourPreparedSelfCheck {
    param($Prepared,[string]$DocumentPath)
    $script:Checks.Add([int]$Prepared.Document.values.EnableOpenVpn.value)
    Invoke-DevourCutoverStage 'RB_PREFLIGHT_BOOTSTRAP' {
        if($Prepared.Document.values.EnableOpenVpn.value -eq 1 -or $script:CoreFails){
            $failure=New-DevourInstallException -Code 'RB_PREFLIGHT_BOOTSTRAP'
            $failure.Data['BootstrapReason']=$(if($Prepared.Document.values.EnableOpenVpn.value -eq 1){2}else{9})
            throw $failure
        }
    }
}
function New-SyntheticPrepared {
    $bin=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'OpenVPN\bin'
    $pins=[ordered]@{'C:\synthetic-core-agent.exe'=('a'*64)}
    $pins[(Join-Path $bin 'openvpn.exe')]='b'*64
    $doc=[pscustomobject]@{
        magic='RBPREP2';phase='Prepared';source_agent='C:\synthetic-core-agent.exe'
        values=[pscustomobject]@{
            EnableWireGuard=[pscustomobject]@{type='DWord';value=1}
            EnableOpenVpn=[pscustomobject]@{type='DWord';value=1}
            OpenVpnExecutablePath=[pscustomobject]@{type='String';value=(Join-Path $bin 'openvpn.exe')}
        }
        pins=[pscustomobject]$pins
    }
    return [pscustomobject]@{Document=$doc;Values=[ordered]@{};Policy='unchanged-core-policy';CandidatePath=''}
}
Reset-Optional;$script:Checks.Clear()
$prepared=Invoke-DevourPreparedOptionalOpenVpnSelfCheck (New-SyntheticPrepared) -DocumentPath 'C:\synthetic-old-preflight.json'
Check (($script:Checks -join ',') -ceq '1,0' -and $prepared.Document.values.EnableOpenVpn.value -eq 0) 'Full bootstrap refusal did not trigger a fresh mandatory core bootstrap'
Check ($prepared.Policy -ceq 'unchanged-core-policy' -and $prepared.Document.values.EnableWireGuard.value -eq 1 -and $prepared.Values.OpenVpnUnavailableReason.Value) 'Fallback changed core authority or lost optional reason'
Check (-not $script:DevourAttemptPrimary -and $script:NativeLogCalls -eq 0) 'Successful core fallback retained an optional terminal failure'
Reset-Optional;$script:Checks.Clear();$script:CoreFails=$true
$rejected=$false
try {Invoke-DevourPreparedOptionalOpenVpnSelfCheck (New-SyntheticPrepared) -DocumentPath 'C:\synthetic-old-preflight.json'|Out-Null}catch{
    $rejected=$true;$failure=Get-DevourInstallFailure $_
    Check ($failure.Code -ceq 'RB_PREFLIGHT_BOOTSTRAP' -and $failure.BootstrapReason -eq 9) 'Core failure was replaced by optional configuration refusal'
}
Check ($rejected -and $script:DevourAttemptPrimary.Item2 -eq 9 -and $script:NativeLogCalls -gt 0) 'Mandatory core proof was swallowed or stayed inside optional boundary'

$coordinator=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-DevourProvisioningCoordinator'},$false).Extent.Text
foreach($stage in @('IntentAdmission','Compatibility','Inputs','Candidate','PreflightRuntime','IntentPublication','PostStopRuntime')){Check ($coordinator.Contains("-Stage '"+$stage+"'")) ('Missing bounded pipeline component stage '+$stage)}
Check ($coordinator.Contains('-not $Script:OpenVpnUnavailableReason -and (Test-Path $RegistryPath)')) 'Optional failure may remove disabled adapters'
Write-Output 'Optional OpenVPN candidate/post-stop failure, core reason publication and mandatory core bootstrap retry PASS; native boundaries fake'
