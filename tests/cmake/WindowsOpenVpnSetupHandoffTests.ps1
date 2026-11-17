[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SourceDirectory)

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
Import-Module Microsoft.PowerShell.Management -ErrorAction Stop
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')

function Expect([bool]$Condition,[string]$Message){if(-not$Condition){throw $Message}}
Expect ((Get-DevourInstallFailureMessages).RB_OPENVPN_EXISTING_REQUIRED -match 'Setup\.exe') 'Prerequisite refusal must point to Setup.exe.'
function Reject([scriptblock]$Action,[string]$Pattern){
    try{&$Action|Out-Null}catch{
        Expect ($_.Exception.Message -match $Pattern) ('Unexpected refusal: '+$_.Exception.Message)
        return
    }
    throw ('Expected refusal: '+$Pattern)
}
function Load-ProductionFunctions([string]$RelativePath,[string[]]$Names){
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory $RelativePath),[ref]$tokens,[ref]$errors)
    Expect ($errors.Count -eq 0) ('Source parse failed: '+$RelativePath)
    foreach($name in $Names){
        $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
        Expect ($null -ne $node) ('Missing production function: '+$name)
        # Define functions in the caller's script scope, without executing any
        # script entry point, Add-Type, registry, service or adapter action.
        . ([scriptblock]::Create(('function script:'+ $name + $node.Body.Extent.Text)))
    }
}
Load-ProductionFunctions 'scripts/provision-agent.ps1' @(
    'Get-DevourInstallerDependencyPath','Get-DevourOptionalEnginePinComponent','Get-DevourOpenVpnRuntimeNames','Test-DevourOpenVpnRuntimePinPath','Invoke-DevourOptionalOpenVpnAction','Get-DevourCorePublicationValues','Get-DevourOpenVpnPreflightState',
    'Install-OpenVpnEngine','New-DevourPreparedReceipt','Assert-DevourPreparedExistingOpenVpn')
Load-ProductionFunctions 'scripts/windows/install-devour.ps1' @(
    'New-DevourElevationCommand','ConvertTo-DevourOptionalOpenVpnFailureHex','Invoke-DevourInstall')

# Every OS seam is an in-memory fake. No runtime, tapctl, Windows Installer,
# service, WFP or real registry read/write can execute in this test.
$InstallRoot='C:\Fixture\DevourAgent'
$AgentExecutable='C:\Fixture\Package\agent.exe'
$ClientExecutable='C:\Fixture\Package\client.exe'
$Script:ProvisionerSourcePath='C:\Fixture\Package\provision-agent.ps1'
$runtimeFiles=@()
$RequireExistingOpenVpnRuntime=$true
$PinnedOpenVpnInstallerName='OpenVPN-2.7.5-I001-amd64.msi'
$PinnedOpenVpnInstallerBytes=1234
$PinnedOpenVpnInstallerSha256='a'*64
$PinnedOpenVpnSignerThumbprint='synthetic'
$PinnedOpenVpnExecutableSha256='b'*64
$PinnedOpenVpnLibCryptoSha256='b'*64
$PinnedOpenVpnLibSslSha256='b'*64
$PinnedOpenVpnPkcs11Sha256='b'*64
$PinnedOpenVpnVcRuntimeSha256='b'*64
$OpenVpnInterfaceAlias='DevourOpenVPN'
$OpenVpnLanInterfaceAlias='DevourOpenVPNLAN'
$script:bin=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'OpenVPN\bin'
$savedProgramFiles=$env:ProgramW6432
$env:ProgramW6432=[Environment]::GetFolderPath('ProgramFiles')
$script:plan=@{Installer=('C:\Fixture\Package\'+$PinnedOpenVpnInstallerName);Manifest='C:\Fixture\Package\openvpn.manifest.json';ExpectedRuntime=[ordered]@{}}
foreach($name in (Get-DevourOpenVpnRuntimeNames)){$plan.ExpectedRuntime[$name]=@(7,('b'*64),'synthetic')}
$script:runtimePinned=$true
$script:adaptersReady=$false
$script:owned=@{}
$script:events=@()
$script:invalidRuntimeName=''

function Retain-DevourPrivilegedInput {param([string]$Path) $script:events+=('hold:'+ $Path)}
function Hold-DevourPrivilegedFile {param([string]$Path) return ,[IO.MemoryStream]::new()}
function Assert-DevourPrivilegedPathChain {param([string]$Path,[switch]$CreateDirectory)}
function Assert-DevourProtectedNamespace {param([string]$Root)}
function Test-Path {param([Alias('Path')][string]$LiteralPath,[string]$PathType) return $true}
function Get-FileHash {param([string]$LiteralPath,[string]$Algorithm) return [pscustomobject]@{Hash=$(if($LiteralPath.StartsWith($script:bin+'\')){'b'*64}else{'a'*64})}}
function Assert-PinnedOpenVpnFile {
    param([string]$Path,[long]$ExpectedBytes,[string]$ExpectedSha256,[string]$ExpectedSignerThumbprint,[switch]$RetainForUse)
    $script:events+=('pin:'+ [IO.Path]::GetFileName($Path))
    if($Path -ceq $script:plan.Installer){return}
    if(-not$script:runtimePinned -or [IO.Path]::GetFileName($Path) -ceq $script:invalidRuntimeName){throw 'Synthetic absent/foreign runtime'}
    Expect ($ExpectedSha256 -ceq ('b'*64)) 'Wrong expected runtime hash.'
    if($RetainForUse){$script:events+=('retain:'+ [IO.Path]::GetFileName($Path))}
}
function Test-DevourOpenVpnAdaptersPreflight {
    param([hashtable]$RecordedGuids)
    $script:events+='adapter-read'
    if($RecordedGuids){
        foreach($alias in @($OpenVpnInterfaceAlias,$OpenVpnLanInterfaceAlias)){
            Expect ($RecordedGuids[$alias] -ceq $script:owned[$alias]) 'Prepared adapter identity changed.'
        }
    }
    return $script:adaptersReady
}
function Invoke-DevourCutoverStage {param([string]$Code,[scriptblock]$Action) &$Action}
function Get-DevourOpenVpnVersionText {param([string]$Path) return [pscustomobject]@{Text='OpenVPN 2.7.5 [git:v2.7.5/b25bb2a8bda814ed] [DCO]';ExitCode=0}}
function Ensure-OpenVpnAdapters {
    param([string]$TapctlPath)
    Expect ($TapctlPath -ceq (Join-Path $script:bin 'tapctl.exe')) 'Adapter stage did not use pinned tapctl.'
    Expect (@($script:events|Where-Object {$_ -like 'retain:*'}).Count -eq 6) 'Adapter creation preceded retaining all six runtime pins.'
    $script:events+='provision-owned-adapters'
    $script:owned[$OpenVpnInterfaceAlias]='11111111-1111-4111-8111-111111111111'
    $script:owned[$OpenVpnLanInterfaceAlias]='22222222-2222-4222-8222-222222222222'
    $script:adaptersReady=$true
}
function Start-Process {throw 'No Windows Installer/process invocation is permitted in existing-only mode.'}
function Copy-DevourProtectedFile {throw 'No shared MSI staging is permitted in existing-only mode.'}
function Get-Item {throw 'No shared-product replacement is permitted in existing-only mode.'}

try{
    # A fresh Setup handoff has exact prerequisite bytes but no Devour adapters.
    # It must carry the durable pending/prepared flow while never repairing MSI.
    $pending=Get-DevourOpenVpnPreflightState $plan
    Expect ($null -ne $pending -and -not $plan.ForceInstall) 'Fresh installed runtime refused or requested nested MSI repair.'
    Expect ($events -notcontains 'provision-owned-adapters') 'Preflight created an adapter.'
    $engine=Install-OpenVpnEngine $plan
    Expect ($engine.Path -ceq (Join-Path $script:bin 'openvpn.exe') -and $adaptersReady) 'Existing runtime did not provision owned adapters.'
    $values=[ordered]@{
        AllowedClientSha256=@{Type='String';Value=('a'*64)}
        EnableOpenVpn=@{Type='DWord';Value=1}
        OpenVpnExecutablePath=@{Type='String';Value=$engine.Path}
        OpenVpnAdapterGuid=@{Type='String';Value=$owned[$OpenVpnInterfaceAlias]}
        OpenVpnLanAdapterGuid=@{Type='String';Value=$owned[$OpenVpnLanInterfaceAlias]}
    }
    $receipt=New-DevourPreparedReceipt $values ([pscustomobject]@{PolicyText='synthetic'}) $AgentExecutable ('a'*64) $ClientExecutable
    $document=$receipt|ConvertTo-Json -Depth 10 -Compress|ConvertFrom-Json
    Expect ($receipt.magic -ceq 'RBPREP2' -and -not$receipt.Contains('openvpn_pending')) 'Pending adapter stage leaked to final publication.'
    foreach($name in (Get-DevourOpenVpnRuntimeNames)){
        Expect ($receipt.pins[(Join-Path $script:bin $name)] -ceq ('b'*64)) ('Prepared receipt omitted '+$name)
    }
    Assert-DevourPreparedExistingOpenVpn $document $values
    Write-Output 'PASS fresh Setup handoff: exact existing runtime -> owned adapters -> six-file prepared receipt; no nested MSI.'

    # Ordinary updates need no pending work, and any of the six mismatches
    # refuses before adapter creation or shared-product replacement.
    Expect ($null -eq (Get-DevourOpenVpnPreflightState $plan)) 'Pinned owned update unexpectedly requires pending work.'
    foreach($name in (Get-DevourOpenVpnRuntimeNames)){
        $script:events=@();$script:invalidRuntimeName=$name
        Reject {Get-DevourOpenVpnPreflightState $plan} 'RB_OPENVPN_EXISTING_REQUIRED'
        Expect ($events -notcontains 'adapter-read') 'Invalid prerequisite reached adapter classification.'
    }
    $script:invalidRuntimeName=''
    $script:runtimePinned=$false;$script:events=@()
    Reject {Install-OpenVpnEngine $plan} 'RB_OPENVPN_EXISTING_REQUIRED'
    Expect ($events -notcontains 'provision-owned-adapters') 'Runtime drift reached adapter provisioning.'
    $script:runtimePinned=$true;$plan.ForceInstall=$true
    Reject {Install-OpenVpnEngine $plan} 'RB_OPENVPN_EXISTING_REQUIRED'
    $plan.ForceInstall=$false
    Write-Output 'PASS pinned update and all six foreign/missing runtime refusals; post-preflight drift cannot invoke MSI.'

    # Exercise the real normal installer coordinator through fully fake seams.
    $InstallAttemptId='setup-handoff-unit'
    $script:mode='Install';$script:legacy=$false;$script:elevated=$true
    $script:provisioned=$null;$script:resumes=0;$script:retainedOpenVpn=0
    $script:fixturePackage=[pscustomobject]@{Root='C:\Fixture\Package';Arguments=@{EnableOpenVpn=$true;EnableAmneziaWireGuard=$true;EnableHysteria2=$true;EnableXrayReality=$true}}
    function Get-DevourInstallerIdentity {return [pscustomobject]@{Sid='S-1-5-21-1-2-3-1001';Elevated=$script:elevated}}
    function Resolve-DevourTargetUserSid {param($RequestedSid,$CurrentSid,$Elevated) return $CurrentSid}
    function Read-DevourInstallPackage {param($Root) return $script:fixturePackage}
    function Try-DevourPreparedPackageResume {param($Package,$Sid)
        Expect ($Package.Arguments.RequireExistingOpenVpnRuntime -eq $true) 'Existing-only purpose was set after prepared resume.'
        $script:resumes++;return $false
    }
    function Test-DevourLegacyOpenVpn {return $script:legacy}
    function Get-DevourInstallMode {param($Package,$Sid,$Preserve,$WireGuardOnly) return $script:mode}
    function Get-ItemProperty {param($LiteralPath,$ErrorAction) return [pscustomobject]@{EnableOpenVpn=$script:retainedOpenVpn;EnableAmneziaWireGuard=1}}
    function Invoke-DevourProvision {param($Package,$Sid) $script:provisioned=$Package.Arguments.Clone()}
    function Assert-DevourLocalPath {param($Path,$Directory) return $Path}
    function Invoke-DevourElevation {param($ScriptPath,$Root,$Sid,$PreserveLegacyOpenVpn,$WireGuardOnly,$EnableExistingOpenVpn)
        Expect ($EnableExistingOpenVpn -eq $true -and $WireGuardOnly -eq $true) 'Setup intent was lost before UAC.'
        $script:events+='fake-elevation'
    }
    foreach($selectedMode in @('Install','Upgrade')){
        $script:mode=$selectedMode;$script:provisioned=$null
        Invoke-DevourInstall 'C:\Fixture\Package' '' $true 'C:\Fixture\Package\install-devour.ps1' $false $true $true
        Expect ($provisioned.EnableOpenVpn -eq $true -and $provisioned.RequireExistingOpenVpnRuntime -eq $true) 'Setup did not enable installed OpenVPN on fresh install/upgrade.'
    }
    $script:provisioned=$null
    Invoke-DevourInstall 'C:\Fixture\Package' '' $true 'C:\Fixture\Package\install-devour.ps1' $false $true
    Expect ($provisioned.EnableOpenVpn -eq $false -and $provisioned.RequireExistingOpenVpnRuntime -eq $true) 'MSI-only update changed retained OpenVPN selection.'
    $script:retainedOpenVpn=1
    Invoke-DevourInstall 'C:\Fixture\Package' '' $true 'C:\Fixture\Package\install-devour.ps1' $false $true
    Expect ($provisioned.EnableOpenVpn -eq $true) 'MSI-only update lost enabled OpenVPN.'
    $script:legacy=$true
    foreach($preserve in @($false,$true)){
        Invoke-DevourInstall 'C:\Fixture\Package' '' $true 'C:\Fixture\Package\install-devour.ps1' $preserve $true $true
        Expect ($provisioned.EnableOpenVpn -eq $false -and $provisioned.OpenVpnSetupFailureHex -cmatch '^[0-9a-f]+$') 'Legacy OpenVPN must disable only its component and retain a precise reason.'
    }
    $script:legacy=$false;$script:elevated=$false
    Invoke-DevourInstall 'C:\Fixture\Package' '' $true 'C:\Fixture\Package\install-devour.ps1' $false $true $true
    Expect ($events -contains 'fake-elevation') 'Setup intent did not reach the mocked elevation boundary.'
    $encoded=New-DevourElevationCommand 'C:\Fixture\install-devour.ps1' 'C:\Fixture' 'S-1-5-21-1-2-3-1001' $false $true $true
    $decoded=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
    Expect ($decoded.EndsWith(' -WireGuardOnly -EnableExistingOpenVpn')) 'Encoded UAC command lost explicit existing-only intent.'
    Write-Output 'PASS normal installer Setup opt-in, retained MSI updates, optional legacy fallback, UAC propagation; no machine action.'
}finally{
    $env:ProgramW6432=$savedProgramFiles
}
