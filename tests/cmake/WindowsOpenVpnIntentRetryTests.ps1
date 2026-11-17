param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility
Import-Module Microsoft.PowerShell.Management
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check([bool]$Ok,[string]$Message){if(-not $Ok){throw $Message}}
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Provisioner parse failed'
foreach($name in @('Get-DevourWindowsUsersProvisioningPolicy','Assert-DevourOpenVpnIntentAuthority','Assert-DevourRetainedOpenVpnIntentUnchanged','Read-DevourOpenVpnRecoveryIntent','Write-DevourOpenVpnRecoveryIntent')){
    $f=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Check ([bool]$f) ('Missing actual function '+$name);. ([scriptblock]::Create($f.Extent.Text))
}
$base=Join-Path (Join-Path $SourceDirectory 'out/diag') ('openvpn-intent-retry-test-'+[Guid]::NewGuid().ToString('N'))
$InstallRoot=Join-Path $base 'private';$package=Join-Path $base 'package';$shared=Join-Path $base 'shared'
$null=New-Item -ItemType Directory -Path $InstallRoot,$package,$shared
$AgentExecutable=Join-Path $package 'devour-vpn-agent.exe';$ClientExecutable=Join-Path $package 'Devour.exe'
$Script:ProvisionerSourcePath=Join-Path $package 'provision-agent.ps1'
$RegistryPath='HKLM:\SYNTHETIC-NOT-OPENED';$script:DevourAttemptId=''
$script:Identity='fixture-file-id-1';$script:NativeCalls=0;$script:Writes=0;$script:LastReplace=$false
function Get-DevourOpenVpnIntentPath {Join-Path $InstallRoot '.openvpn-recovery-intent-v1.json'}
function Backup-LiveFile {param($Path);Check ($Path -ceq (Get-DevourOpenVpnIntentPath)) 'Intent backup escaped the fixed owned record'}
function Get-DevourOpenVpnIntentIdentity {param([string]$Path);return $script:Identity}
function Assert-DevourProtectedNamespace {param([string]$Root);Check ($Root -ceq $InstallRoot) 'Unexpected private root'}
function Hold-DevourPrivilegedFile {param([string]$Path);return [IO.MemoryStream]::new()}
function Assert-DevourPrivilegedExecutable {
    param([string]$Path,[string]$ExpectedSha256)
    Check ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $ExpectedSha256) 'Pinned non-package content was changed'
    return [IO.MemoryStream]::new()
}
function Test-Path {
    param([string]$LiteralPath,[string]$PathType)
    if($LiteralPath -ceq $RegistryPath){return $true}
    if($PathType){return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -PathType $PathType}
    return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
}
function Get-ItemProperty {param([string]$LiteralPath,[string]$ErrorAction);Check ($LiteralPath -ceq $RegistryPath) 'Unexpected registry query';return [pscustomobject]@{ClientUsersPolicyV1=$script:CommittedPolicy}}
function Invoke-DevourPreparedSelfCheck {
    param($Prepared,[string]$DocumentPath)
    $script:NativeCalls++
    foreach($pin in $Prepared.Document.pins.PSObject.Properties){
        Check ((Get-FileHash -LiteralPath $pin.Name -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $pin.Value) 'Old source must never be executed after a package change'
    }
}
function Write-DevourPrivateBytes {
    param([string]$Path,[byte[]]$Bytes,[bool]$Replace=$true)
    Check ($Replace -or -not(Test-Path -LiteralPath $Path)) 'CREATE_NEW publication poisoned the retry'
    $script:Writes++;$script:LastReplace=$Replace;[IO.File]::WriteAllBytes($Path,$Bytes)
}
function Refuses([scriptblock]$Action,[string]$Message){$refused=$false;try{&$Action|Out-Null}catch{$refused=$true};Check $refused $Message}
function Hash([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
try {
    foreach($path in @($AgentExecutable,$ClientExecutable,$Script:ProvisionerSourcePath)){[IO.File]::WriteAllText($path,'old protected package')}
    $wg=Join-Path $package 'wireguard.dll';$external=Join-Path $shared 'external.dll'
    [IO.File]::WriteAllText($wg,'wireguard');[IO.File]::WriteAllText($external,'shared')
    $sid='S-1-5-21-1-2-3-1001'
    $policy=Get-DevourWindowsUsersProvisioningPolicy $sid @($sid) '' $false $false
    $script:CommittedPolicy=$policy.PolicyText
    $values=[ordered]@{
        AllowedClientSid=@{type='String';value=$sid};AllowedClientSids=@{type='MultiString';value=@($sid)}
        AllowedClientSha256=@{type='String';value=(Hash $ClientExecutable)};IdentityDirectory=@{type='String';value=(Join-Path $InstallRoot 'identity')}
        EnableWireGuard=@{type='DWord';value=1};EnableOpenVpn=@{type='DWord';value=1}
        WireGuardDllPath=@{type='String';value=$wg};WireGuardDllSha256=@{type='String';value=(Hash $wg)}
    }
    $pins=[ordered]@{};foreach($path in @($AgentExecutable,$ClientExecutable,$Script:ProvisionerSourcePath,$wg,$external)){$pins[$path]=Hash $path}
    $old=[ordered]@{magic='RBPF1';source_agent=$AgentExecutable;previous_agent_sha256=(Hash $AgentExecutable);bootstrap_reason=0;root=$InstallRoot;phase='Preflight';policy=$policy.PolicyText;values=$values;agent=$AgentExecutable;agent_sha256=(Hash $AgentExecutable);client=$ClientExecutable;script=$Script:ProvisionerSourcePath;pins=$pins;openvpn_pending=$null}
    $oldText=[ordered]@{magic='RBOVINT1';phase='Pending';preflight=$old}|ConvertTo-Json -Depth 12 -Compress
    [IO.File]::WriteAllText((Get-DevourOpenVpnIntentPath),$oldText,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($AgentExecutable,'new protected package')
    $retained=Read-DevourOpenVpnRecoveryIntent -AllowPackageReplacement
    Check ($null -eq $retained -and $script:NativeCalls -eq 0 -and $script:RetainedOpenVpnIntent) 'Superseded own intent was not retained without executing old source'
    $next=$old|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json
    $next.agent_sha256=Hash $AgentExecutable;$next.previous_agent_sha256=$next.agent_sha256;$next.pins.PSObject.Properties[$AgentExecutable].Value=$next.agent_sha256
    Refuses {Write-DevourOpenVpnRecoveryIntent $next -AllowPackageReplacement} 'Replacement without fresh native proof accepted'
    $Script:VerifiedPreflight=$next
    Write-DevourOpenVpnRecoveryIntent $next -AllowPackageReplacement
    Check ($script:Writes -eq 1 -and $script:LastReplace) 'Existing stale own intent was not atomically replaced'
    Write-DevourOpenVpnRecoveryIntent $next -AllowPackageReplacement
    Check ($script:Writes -eq 1) 'Same candidate retry rewrote valid intent'
    # Re-admit the original stale bytes for each adversarial case. Only
    # disposable fixture files are written; no machine ACL/registry/driver IO.
    [IO.File]::WriteAllText((Get-DevourOpenVpnIntentPath),$oldText,[Text.UTF8Encoding]::new($false))
    $null=Read-DevourOpenVpnRecoveryIntent -AllowPackageReplacement
    $script:Identity='fixture-file-id-2'
    Refuses {Write-DevourOpenVpnRecoveryIntent $next -AllowPackageReplacement} 'File identity replacement accepted'
    $script:Identity='fixture-file-id-1'
    [IO.File]::AppendAllText((Get-DevourOpenVpnIntentPath),' ')
    Refuses {Write-DevourOpenVpnRecoveryIntent $next -AllowPackageReplacement} 'Changed stale receipt bytes accepted'
    [IO.File]::WriteAllText((Get-DevourOpenVpnIntentPath),$oldText,[Text.UTF8Encoding]::new($false))
    $script:CommittedPolicy='foreign policy'
    Refuses {Read-DevourOpenVpnRecoveryIntent -AllowPackageReplacement} 'Different committed policy accepted'
    $script:CommittedPolicy=$policy.PolicyText
    [IO.File]::WriteAllText($external,'changed shared content')
    Refuses {Read-DevourOpenVpnRecoveryIntent -AllowPackageReplacement} 'Changed pin outside superseded package accepted'
    Write-Output 'OpenVPN intent retry PASS: stale own record replaced after fresh proof, same candidate reused, foreign policy / changed bytes / file identity / shared pins refused.'
} finally {
    if([IO.Path]::GetFullPath($base).StartsWith([IO.Path]::GetFullPath((Join-Path $SourceDirectory 'out/diag'))+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){
        Remove-Item -LiteralPath $base -Recurse -Force
    }
}
