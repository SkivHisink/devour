[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SourceDirectory)

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
Import-Module Microsoft.PowerShell.Management -ErrorAction Stop
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')

function Expect([bool]$Condition,[string]$Message){if(-not $Condition){throw $Message}}
$source=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'
$errors=$null;$tokens=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
Expect ($errors.Count -eq 0) 'Provisioning script parse failed.'
# Run the real receipt creation, serialization and reader. Extract definitions
# only: top-level provisioning, SCM, registry and adapter commands never run.
foreach($name in @('Get-DevourOpenVpnRuntimeNames','Get-DevourPreparedPath','Get-DevourPreflightPath',
    'Get-DevourInstallerDependencyPath','Get-DevourOptionalEnginePinComponent',
    'Get-DevourOptionalEngineUnavailableReason','Get-DevourWithoutOptionalEngineValues',
    'ConvertTo-DevourWithoutOptionalEnginePrepared','Get-DevourCorePublicationValues',
    'ConvertTo-DevourCorePrepared','Test-DevourOpenVpnRuntimePinPath',
    'Invoke-DevourOptionalEngineAction','Invoke-DevourOptionalOpenVpnAction',
    'New-DevourPreparedReceipt','Write-DevourPreparedReceipt',
    'Assert-DevourPreparedExistingOpenVpn','Read-DevourPreparedReceipt')){
    $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Expect ($null -ne $node) ('Missing production function '+$name)
    . ([scriptblock]::Create($node.Extent.Text))
}

$script:TempParent=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$script:FixtureRoot=Join-Path $script:TempParent ('devour-openvpn-receipt-'+[Guid]::NewGuid().ToString('N'))
$InstallRoot=Join-Path $script:FixtureRoot 'agent'
$script:FixtureBin=Join-Path $script:FixtureRoot 'runtime'
$script:RuntimeBin=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'OpenVPN\bin'
[void][IO.Directory]::CreateDirectory($InstallRoot)
[void][IO.Directory]::CreateDirectory($script:FixtureBin)
$Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
$runtimeFiles=@();$RequireExistingOpenVpnRuntime=$true
$EnableOpenVpn=[Management.Automation.SwitchParameter]::new($true)
$AgentExecutable=Join-Path $InstallRoot 'DevourVpnAgent.exe'
$ClientExecutable=Join-Path $InstallRoot 'client.exe'
$Script:ProvisionerSourcePath=Join-Path $InstallRoot 'provision-agent.ps1'
$script:DependencyLeaves=@('devour-install-diagnostics.ps1','devour-user-account.ps1','devour-installer-native.ps1','DevourInstallerNative.dll')
$wireGuard=Join-Path $InstallRoot 'wireguard.dll'
$RegistryPath='HKLM:\TEST-ONLY\OpenVpnReceipt'
$PipeName='TEST-ONLY-PIPE'
$OpenVpnInterfaceAlias='DevourOpenVPN';$OpenVpnLanInterfaceAlias='DevourOpenVPNLAN'
$script:AdapterReadbacks=0
$script:CoreReadbacks=0

function Resolve-FixtureFile([string]$Path){
    $full=[IO.Path]::GetFullPath($Path)
    if($full -ieq $script:RuntimeBin){return $script:FixtureBin}
    if($full.StartsWith($script:RuntimeBin+'\',[StringComparison]::OrdinalIgnoreCase)){
        $full=Join-Path $script:FixtureBin $full.Substring($script:RuntimeBin.Length+1)
    }
    Expect ($full.StartsWith($script:FixtureRoot+'\',[StringComparison]::OrdinalIgnoreCase)) 'File observation escaped fixture.'
    return $full
}
function Get-FileHash {param([Alias('Path')][string]$LiteralPath,[string]$Algorithm='SHA256')
    return Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath (Resolve-FixtureFile $LiteralPath) -Algorithm $Algorithm
}
function Test-Path {param([Alias('Path')][string]$LiteralPath,[string]$PathType)
    if($LiteralPath -ceq $RegistryPath){return $false}
    $file=Resolve-FixtureFile $LiteralPath
    if($PathType -ceq 'Container'){return [IO.Directory]::Exists($file)}
    if($PathType -ceq 'Leaf'){return [IO.File]::Exists($file)}
    return [IO.Directory]::Exists($file) -or [IO.File]::Exists($file)
}
function Hold-DevourPrivilegedFile {param([string]$Path)
    return ,[IO.FileStream]::new((Resolve-FixtureFile $Path),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
}
function Retain-DevourPrivilegedInput {param([string]$Path)
    $Script:PrivilegedPathHandles.Add((Hold-DevourPrivilegedFile $Path))
}
function Assert-DevourPrivilegedExecutable {param([string]$Path,[string]$ExpectedSha256)
    Expect ((Get-FileHash $Path).Hash.ToLowerInvariant() -ceq $ExpectedSha256) 'Fixture executable pin mismatched.'
    return ,(Hold-DevourPrivilegedFile $Path)
}
function Assert-DevourPrivilegedPathChain {param([string]$Path) [void](Resolve-FixtureFile $Path)}
function Assert-DevourProtectedNamespace {param([string]$Root) Expect ($Root -ceq $InstallRoot) 'Wrong fixture namespace.'}
function Write-DevourPrivateBytes {param([string]$Path,[byte[]]$Bytes) [IO.File]::WriteAllBytes((Resolve-FixtureFile $Path),$Bytes)}
function Save-DevourAttemptPrimary {param($Failure)}
function Get-DevourWindowsUsersProvisioningPolicy {param($ClientSid,$AllowedClientSids,$RetainedPolicy,$RequireRetained,$Exact)
    Expect ($RetainedPolicy -ceq 'fixture retained policy') 'Unexpected retained policy.'
    return [pscustomobject]@{PolicyText=$RetainedPolicy}
}
function Test-DevourOpenVpnAdaptersPreflight {param($RecordedGuids)
    Expect ($RecordedGuids[$OpenVpnInterfaceAlias] -ceq '11111111-1111-4111-8111-111111111111') 'Wrong primary adapter proof.'
    Expect ($RecordedGuids[$OpenVpnLanInterfaceAlias] -ceq '22222222-2222-4222-8222-222222222222') 'Wrong LAN adapter proof.'
    $script:AdapterReadbacks++
    return $true
}
function Invoke-DevourPreparedSelfCheck {param($Prepared,$DocumentPath)
    Expect ($DocumentPath -ceq (Get-DevourPreflightPath) -and $Prepared.Document.magic -ceq 'RBPF1' -and $Prepared.Document.phase -ceq 'Preflight') 'Readonly core proof escaped its inert candidate.'
    Expect ($Prepared.Document.values.EnableOpenVpn.value -eq 0 -and -not $Prepared.Document.values.PSObject.Properties['OpenVpnExecutablePath']) 'Readonly core proof retained unavailable OpenVPN authority.'
    foreach($pin in $Prepared.Document.pins.PSObject.Properties){Expect (-not(Test-DevourOpenVpnRuntimePinPath $pin.Name)) 'Readonly core proof retained a shared OpenVPN pin.'}
    $script:CoreReadbacks++
}
function Close-FixtureHandles {
    foreach($held in $Script:PrivilegedPathHandles){$held.Dispose()}
    $Script:PrivilegedPathHandles.Clear()
}

try{
    foreach($path in @($AgentExecutable,$ClientExecutable,$Script:ProvisionerSourcePath,$wireGuard)){
        [IO.File]::WriteAllText($path,'synthetic fixture; never executed: '+[IO.Path]::GetFileName($path))
    }
    foreach($leaf in $script:DependencyLeaves){
        [IO.File]::WriteAllText((Join-Path $InstallRoot $leaf),'synthetic installer dependency; never loaded or executed: '+$leaf)
    }
    foreach($name in (Get-DevourOpenVpnRuntimeNames)){
        [IO.File]::WriteAllText((Join-Path $script:FixtureBin $name),'synthetic shared runtime; never executed: '+$name)
    }
    $values=[ordered]@{}
    foreach($key in @('PipeName','AllowedClientSid','AllowedClientSha256','IdentityDirectory','WireGuardDllPath','WireGuardDllSha256','WireGuardAdapterName','WireGuardTunnelType','ProbePrimaryHost','ProbePrimaryPath','ProbePrimaryFaultDomain','ProbeSecondaryHost','ProbeSecondaryPath','ProbeSecondaryFaultDomain')){
        $values[$key]=@{Type='String';Value='fixture'}
    }
    $values.PipeName.Value=$PipeName
    $values.AllowedClientSid.Value='S-1-5-21-1-2-3-1001'
    $values.AllowedClientSha256.Value=(Get-FileHash $ClientExecutable).Hash.ToLowerInvariant()
    $values.IdentityDirectory.Value=Join-Path $InstallRoot 'identity'
    $values.WireGuardDllPath.Value=$wireGuard
    $values.WireGuardDllSha256.Value=(Get-FileHash $wireGuard).Hash.ToLowerInvariant()
    $values.WireGuardTunnelType.Value='Devour'
    $values.AllowedClientSids=@{Type='MultiString';Value=[string[]]@($values.AllowedClientSid.Value)}
    $values.WireGuardAdapterGuid=@{Type='Binary';Value=[byte[]](0..15)}
    foreach($key in @('EnableWireGuard','EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality','EnableOpenVpn')){$values[$key]=@{Type='DWord';Value=0}}
    $values.EnableWireGuard.Value=1;$values.EnableOpenVpn.Value=1
    $values.OpenVpnExecutablePath=@{Type='String';Value=(Join-Path $script:RuntimeBin 'openvpn.exe')}
    $values.OpenVpnExecutableSha256=@{Type='String';Value=(Get-FileHash $values.OpenVpnExecutablePath.Value).Hash.ToLowerInvariant()}
    $values.OpenVpnAdapterGuid=@{Type='String';Value='11111111-1111-4111-8111-111111111111'}
    $values.OpenVpnLanAdapterGuid=@{Type='String';Value='22222222-2222-4222-8222-222222222222'}
    $agentHash=(Get-FileHash $AgentExecutable).Hash.ToLowerInvariant()
    $receipt=New-DevourPreparedReceipt $values ([pscustomobject]@{PolicyText='fixture retained policy'}) $AgentExecutable $agentHash $ClientExecutable
    foreach($leaf in $script:DependencyLeaves){
        $dependency=Join-Path $InstallRoot $leaf
        Expect ($receipt.pins.Contains($dependency) -and $receipt.pins[$dependency] -ceq (Get-FileHash $dependency).Hash.ToLowerInvariant()) ('Prepared writer omitted or changed actual installer dependency pin: '+$leaf)
    }
    $tapctl=Join-Path $script:RuntimeBin 'tapctl.exe'
    Expect ($receipt.pins.Contains($tapctl)) 'Prepared writer omitted tapctl.exe.'
    Expect ($receipt.pins[$tapctl] -ceq (Get-FileHash $tapctl).Hash.ToLowerInvariant()) 'Prepared tapctl pin does not match runtime bytes.'
    Write-DevourPreparedReceipt $receipt
    Close-FixtureHandles
    $read=Read-DevourPreparedReceipt
    Expect ($read.Values.EnableOpenVpn.Value -eq 1 -and $read.Document.phase -ceq 'Prepared') 'Production reader refused the enabled existing runtime.'
    Expect ($script:AdapterReadbacks -eq 1) 'Existing runtime skipped the adapter proof.'
    Close-FixtureHandles

    # The newly included tool remains authenticated on a later invocation.
    [IO.File]::AppendAllText((Join-Path $script:FixtureBin 'tapctl.exe'),'changed')
    $strictRejected=$false
    try{Assert-DevourPreparedExistingOpenVpn $read.Document $read.Values}catch{
        $strictRejected=$true
        Expect ($_.Exception.Data['DevourFailureCode'] -ceq 'RB_OPENVPN_EXISTING_REQUIRED') 'Strict changed-tool admission lost its required-runtime refusal.'
    }
    Expect $strictRejected 'Strict existing-runtime helper accepted changed tapctl.exe.'
    $receiptBefore=[IO.File]::ReadAllBytes((Get-DevourPreparedPath))
    $coreReadbacksBefore=$script:CoreReadbacks
    $rejected=$false
    try{[void](Read-DevourPreparedReceipt)}catch{
        $rejected=$true
        Expect ($_.Exception.Data['DevourFailureCode'] -ceq 'RB_OPENVPN_EXISTING_REQUIRED') 'Changed tapctl produced the wrong refusal.'
    }
    Expect $rejected 'Changed tapctl.exe was accepted.'
    Expect ($EnableOpenVpn -and $script:CoreReadbacks -eq $coreReadbacksBefore) 'Strict receipt admission silently disabled OpenVPN or selected a core fallback.'
    Close-FixtureHandles

    # The orchestration opt-in may continue only with independently checked
    # core authority. The retained receipt itself remains byte-identical.
    $fallback=Read-DevourPreparedReceipt -AllowOptionalOpenVpnFallback
    Expect ($fallback.Values.EnableOpenVpn.Value -eq 0 -and $fallback.Document.values.EnableOpenVpn.value -eq 0) 'Explicit optional fallback did not disable OpenVPN in both admitted views.'
    Expect ($script:CoreReadbacks -eq ($coreReadbacksBefore+1) -and $fallback.CandidatePath -ceq (Get-DevourPreflightPath)) 'Explicit optional fallback skipped the separate readonly core proof.'
    foreach($pin in $fallback.Document.pins.PSObject.Properties){Expect (-not(Test-DevourOpenVpnRuntimePinPath $pin.Name)) 'Explicit fallback retained unavailable shared-runtime authority.'}
    Expect ([Convert]::ToBase64String([IO.File]::ReadAllBytes((Get-DevourPreparedPath))) -ceq [Convert]::ToBase64String($receiptBefore)) 'Optional fallback overwrote the original recovery receipt.'
    $optional=$Script:DevourOptionalOpenVpnRecord|ConvertFrom-Json
    Expect ($optional.optional_component_failure.component_code -ceq 'RB_OPENVPN_EXISTING_REQUIRED' -and $optional.optional_component_failure.step -ceq 'PreparedRuntime' -and $Script:OpenVpnUnavailableReason -ceq 'component_missing') 'Optional fallback lost its protected original code/stage or stable public reason.'
    Close-FixtureHandles

    # The same opt-in never admits a changed core pin.
    $EnableOpenVpn=[Management.Automation.SwitchParameter]::new($true)
    [IO.File]::AppendAllText($wireGuard,'changed core')
    $coreRejected=$false
    try{[void](Read-DevourPreparedReceipt -AllowOptionalOpenVpnFallback)}catch{$coreRejected=$true}
    Expect ($coreRejected -and $script:CoreReadbacks -eq ($coreReadbacksBefore+1)) 'Optional fallback admitted a changed core pin or ran core proof before authenticating it.'
    Write-Output 'PASS: enabled existing-only OpenVPN production receipt writer -> reader, including tapctl pin and changed-tool refusal.'
    Write-Output 'PASS: strict default refuses changed optional runtime; explicit fallback proves core, preserves receipt bytes and refuses changed core authority.'
}finally{
    Close-FixtureHandles
    $full=[IO.Path]::GetFullPath($script:FixtureRoot)
    $prefix=$script:TempParent.TrimEnd('\')+'\devour-openvpn-receipt-'
    Expect ($full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) 'Unsafe fixture cleanup target.'
    if([IO.Directory]::Exists($full)){[IO.Directory]::Delete($full,$true)}
}
