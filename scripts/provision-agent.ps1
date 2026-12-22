<#
.SYNOPSIS
Installs and configures the Devour privileged VPN agent on this machine.

.DESCRIPTION
This is the bring-up path the audit lists as a P0 blocker: the agent is a
LocalSystem service that reads its whole configuration from a protected
registry key, and nothing until now created either. It is deliberately a
script and not an MSI - an MSI has to be signed and versioned before it is
worth writing, and this exists so the tunnel can be exercised on a real
machine first.

What it does, in order, stopping at the first failure:

  1. verifies elevation and that the binaries exist;
  2. resolves the selected WireGuard/AWG/Hysteria2/Xray/OpenVPN engines and checks pins;
  3. creates the identity directory with inheritance broken;
  4. writes HKLM\SOFTWARE\Devour\VpnAgent and restricts it;
  5. registers the service as LocalSystem and starts it;
  6. prints the CMake flags the matching client build needs.

Run -Uninstall to take all of it back off.

.NOTES
Not a production installer. Reprovisioning an existing matching agent stops
and replaces its service while retaining the identity directory, but it is
not transactional and has no rollback. There is no Authenticode check on the
agent itself, and it trusts whatever binaries you point it at.
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)]
    [string] $AgentExecutable,

    # Hashed into AllowedClientSha256: the agent refuses IPC from any other
    # image, so this must be the exact client binary that will connect.
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)]
    [string] $ClientExecutable,

    # Explicit A8 opt-in only. Shipped GUI/MSI calls omit all three fields.
    [Parameter(ParameterSetName = 'Install')]
    [string] $RuntimeExecutable,
    [Parameter(ParameterSetName = 'Install')]
    [string] $RuntimeSha256,
    [Parameter(ParameterSetName = 'Install')]
    [uint64] $AgentTrustEpoch = 0,

    [Parameter(ParameterSetName = 'Install')]
    [switch] $TryResumePreparedOnly,

    [Parameter(ParameterSetName = 'Install')]
    [switch] $DeferTransactionCommit,
    [Parameter(ParameterSetName = 'Install')]
    [switch] $RepairOwnedPartialTuple,
    [Parameter(ParameterSetName = 'Install')]
    [switch] $SetupLaunchesApp,

    [Parameter(ParameterSetName = 'Install')]
    [Parameter(ParameterSetName = 'Uninstall')]
    [Parameter(ParameterSetName = 'PrepareRollbackStateOnly')]
    [Parameter(ParameterSetName = 'CommitInstallerTransaction')]
    [Parameter(ParameterSetName = 'RollbackInstallerTransaction')]
    [string] $InstallRoot = "$env:ProgramData\DevourAgent",

    # A new package supplies its own agent: an older installed agent may not
    # implement the cleanup command. Never take an executable path from the
    # configuration registry while performing elevated uninstall cleanup.
    [Parameter(ParameterSetName = 'Uninstall')]
    [string] $CleanupAgentExecutable,

    # WireGuardNT is a kernel driver. Production packages carry the exact
    # upstream-signed DLL and license; a network fetch is an explicit local
    # bring-up fallback rather than an implicit install-time dependency.
    [Parameter(ParameterSetName = 'Install')]
    [string] $WireGuardDllUrl = 'https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip',

    # The full archive and extracted AMD64 DLL have different hashes. Both are
    # pinned so a substituted download or wrong-architecture entry is refused.
    [Parameter(ParameterSetName = 'Install')]
    [string] $WireGuardArchiveSha256 =
        'dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace',

    [Parameter(ParameterSetName = 'Install')]
    [string] $WireGuardDllSha256 =
        'b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3',

    [Parameter(ParameterSetName = 'Install')]
    [string] $WireGuardDllPath,

    [Parameter(ParameterSetName = 'Install')]
    [switch] $AllowPinnedWireGuardDownload,

    # AWG is opt-in until the exact engine/helper combination has passed the
    # live elevated tunnel gate on the target Windows release. The packaged
    # deterministic candidate can be supplied here; arbitrary tunnel.dll
    # builds are refused by the default pin.
    [Parameter(ParameterSetName = 'Install')]
    [switch] $EnableAmneziaWireGuard,

    # Owner CPU-limited RAWG0006 evidence is weaker than the default two-build
    # proof. Opt in explicitly; exact DLL/source/toolchain pins still apply.
    [Parameter(ParameterSetName = 'Install')]
    [switch] $AllowOwnerSingleEngineBuild,

    [Parameter(ParameterSetName = 'Install')]
    [string] $AmneziaWireGuardTunnelPath,

    [Parameter(ParameterSetName = 'Install')]
    [string] $AmneziaWireGuardWintunPath,

    [Parameter(ParameterSetName = 'Install')]
    [string] $AmneziaWireGuardWintunLicensePath,

    [Parameter(ParameterSetName = 'Install')]
    [string] $AmneziaWireGuardTunnelSha256,

    # Hysteria2 is opt-in until an elevated live endpoint gate has passed on
    # the target Windows build. Only the exact RHY20004 reproducible source
    # build is accepted; the protected agent passes its configuration over a
    # one-shot LocalSystem-only named pipe.
    [Parameter(ParameterSetName = 'Install')]
    [switch] $EnableHysteria2,

    [Parameter(ParameterSetName = 'Install')]
    [string] $Hysteria2ExecutablePath,

    [Parameter(ParameterSetName = 'Install')]
    [string] $Hysteria2ManifestPath,

    # Xray/REALITY is opt-in until a live elevated endpoint gate passes. Only
    # the exact RXRY0004 reproducible stable-source bundle is accepted; credentials are
    # delivered to Xray through inherited anonymous stdin.
    [Parameter(ParameterSetName = 'Install')]
    [switch] $EnableXrayReality,

    [Parameter(ParameterSetName = 'Install')]
    [string] $XrayExecutablePath,

    [Parameter(ParameterSetName = 'Install')]
    [string] $XrayManifestPath,

    # OpenVPN 2.7/DCO is opt-in because installing the pinned upstream MSI can
    # upgrade a shared machine-wide OpenVPN installation. Only the exact
    # ROVPN001 candidate is accepted. OpenVPN + ovpn-dco + TAP-Windows6 are
    # selected. The primary DCO and dedicated LAN TAP adapters are managed
    # separately so uninstall never removes the shared OpenVPN product.
    [Parameter(ParameterSetName = 'Install')]
    [switch] $EnableOpenVpn,

    # MSI/WireGuardOnly must retain an existing pinned runtime without ever
    # entering a nested Windows Installer transaction.
    [Parameter(ParameterSetName = 'Install')]
    [switch] $RequireExistingOpenVpnRuntime,

    [Parameter(ParameterSetName = 'Install')]
    [string] $OpenVpnInstallerPath,

    [Parameter(ParameterSetName = 'Install')]
    [string] $OpenVpnManifestPath,

    # Canonical GUID string. The client pins the same value at build time and
    # derives every slot GUID from it, so the two must match exactly.
    [Parameter(ParameterSetName = 'Install')]
    [string] $AdapterGuid,

    # Upstream warns that adapters named "WireGuard" clash with official
    # deployments, so the default is ours and the script rejects theirs.
    [Parameter(ParameterSetName = 'Install')]
    [string] $AdapterName = 'Devour',

    [Parameter(ParameterSetName = 'Install')]
    [string] $ClientSid,

    # Health probes run inside the tunnel. Two independent fault domains, so a
    # single provider outage does not read as "the tunnel is dead".
    [Parameter(ParameterSetName = 'Install')]
    [string] $PrimaryProbeHost = 'www.gstatic.com',

    [Parameter(ParameterSetName = 'Install')]
    [string] $PrimaryProbePath = '/generate_204',

    [Parameter(ParameterSetName = 'Install')]
    [string] $SecondaryProbeHost = 'cp.cloudflare.com',

    [Parameter(ParameterSetName = 'Install')]
    [string] $SecondaryProbePath = '/generate_204',

    [Parameter(ParameterSetName = 'Uninstall')]
    [switch] $Uninstall,

    [Parameter(ParameterSetName = 'PrepareRollbackStateOnly')]
    [switch] $PrepareRollbackStateOnly,
    [Parameter(ParameterSetName = 'CommitInstallerTransaction', Mandatory = $true)]
    [switch] $CommitInstallerTransaction,
    [Parameter(ParameterSetName = 'RollbackInstallerTransaction', Mandatory = $true)]
    [switch] $RollbackInstallerTransaction,
    [string] $InstallAttemptId,
    [string] $OpenVpnSetupFailureHex
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
trap {
    $failure=$_
    if(-not(Get-Command Write-DevourStableInstallFailure -ErrorAction SilentlyContinue)){
        $message=[string]$failure.Exception.Message;if($message.Length -gt 1024){$message=$message.Substring(0,1024)}
        $early='RB_INSTALL_EARLY_FAILURE1 host='+$PSHOME+'; LanguageMode='+$ExecutionContext.SessionState.LanguageMode+'; error='+$message
        try {[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);[Console]::Error.WriteLine($early)}
        catch {Write-Error -Message $early -ErrorAction Continue}
        exit 1
    }
    try {
        # Already loaded from the fixed package at entry. Do not turn a later
        # helper-file IO failure into loss of the original structured reason.
        Write-DevourStableInstallFailure $failure $InstallAttemptId 'RB_PROVISION_FAILED'
        Write-DevourOptionalOpenVpnResult -AttemptId $InstallAttemptId -CoreFailed
        Write-DevourOptionalEngineResults -AttemptId $InstallAttemptId -CoreFailed
    }catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught0=(Initialize-DevourPrimaryFailure -Failure $failure -Primary)
        try {
        $mapped=Get-DevourInstallFailure $failure 'RB_PROVISION_FAILED'
        $suffix=if($mapped.BootstrapReason){' ['+$mapped.BootstrapCode+']'}else{''}
        [Console]::Error.WriteLine($mapped.Code+': '+$mapped.Message+$suffix+'; '+(Protect-DevourInstallFailureText $failure.Exception.Message 768))
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught0 -Secondary $_ -Result 'HandlingFailed'}
    }
    exit 1
}
if([string]$ExecutionContext.SessionState.LanguageMode -cne 'FullLanguage'){throw ('Devour provisioning requires FullLanguage; actual LanguageMode='+$ExecutionContext.SessionState.LanguageMode)}
# Keep Cyrillic diagnostic text intact through redirected native/MSI pipes.
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$OutputEncoding=[Text.UTF8Encoding]::new($false)
$installPrefix=[Text.Encoding]::ASCII.GetBytes("RB_INSTALL_BEGIN`r`n")
[Console]::OpenStandardOutput().Write($installPrefix,0,$installPrefix.Length)
$diagnostics=Join-Path $PSScriptRoot 'devour-install-diagnostics.ps1'
if(-not (Test-Path -LiteralPath $diagnostics -PathType Leaf)){$diagnostics=Join-Path $PSScriptRoot 'windows\devour-install-diagnostics.ps1'}
. $diagnostics
$InstallAttemptId=Start-DevourInstallAttempt $InstallAttemptId
Set-DevourInstallFailureStep -Step 'ProvisionInvocation'

$ServiceName = 'DevourVpnAgent'
$AmneziaWireGuardServiceName = 'DevourAmneziaWireGuardTunnel'
$AmneziaWireGuardReserveServiceName = 'DevourAmneziaWireGuardReserveTunnel'
$PinnedWireGuardNtArchiveBytes = 1372955
$PinnedWireGuardNtDllBytes = 1352800
$PinnedWireGuardNtSignerCertificateSha256 =
    'c73ffdc13cdb6a85737c68af91ad99c80150d4c09336f01f4d45b04e979b811e'
$PinnedAmneziaWireGuardTunnelSha256 =
    'c294acd37b1266cc38f241b02d88f9eb89cf359fbbc93797aafc95e1d2b33185'
$PinnedAmneziaWireGuardTunnelBytes = 5309952
$PinnedAmneziaWireGuardSourceTreeDigest =
    'eec7feb45b19d0722f0aa24f0500921b292b8e2fc53655fd803679a77b730d3f'
$PinnedAmneziaWireGuardWintunSha256 =
    'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
$PinnedAmneziaWireGuardWintunLicenseSha256 =
    '183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2'
$PinnedAmneziaWireGuardWintunSignerThumbprint =
    'DF98E075A012ED8C86FBCF14854B8F9555CB3D45'
# RHY20004/RXRY0004 are built from the repository's vendored third_party/
# sources by scripts/build-windows-engines-from-source.ps1; their bundles
# carry no source archive, dependency patch or upstream release archive.
$script:LiveTransaction = $null
$PinnedEngineGoExecutableSha256 =
    '5abae0d3856b884d6db69855d3ec10d0016ea7b848e5945dfba735107db06103'
$PinnedEngineBuildSignature =
    'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'
$PinnedHysteria2Sha256 =
    '628481e52efc862a748272966d42744bd6c14acf64c286f5009d197451914bb2'
$PinnedHysteria2Bytes = 23809536
$PinnedHysteria2SourceTreeDigest =
    '8d800af21f22d4b54827f43d20f4672e06b18a52b859a378d5b6f624b6ed4c24'
$PinnedHysteria2SourceTreeFiles = 3292
# compress-v1.18.7-crypto-v0.56.0.patch: review record of the vendored tree.
$PinnedHysteria2OverlayRecordSha256 =
    'fac18dc1ef7dfc6b51577125761b1e5626178541be3e1414c1f14ed0c8dfb767'
$PinnedHysteria2LicenseSha256 =
    'b279cfdac4db4b077f0660b5d8156d50a8bc7bd410036dc356499af43c4e84f5'
$PinnedHysteria2LicenseBytes = 1052
# RHY20003 shipped these beside hysteria.exe; an upgrade removes them.
$LegacyHysteria2EngineFiles = @(
    'hysteria-app-v2.12.1.tar.gz',
    'compress-v1.18.7.patch',
    'compress-v1.18.7-crypto-v0.56.0.patch')
$PinnedXraySha256 =
    '008037dbec99cac9423f59a40eba14e69db1b3b9807de97d24703e865eda4a35'
$PinnedXrayBytes = 36254720
$PinnedXraySourceTreeDigest =
    'bbc00a2a7e2158d3492cfd8abdd9e4a0b04dad81f264a75aa0b19471fbb314a3'
$PinnedXraySourceTreeFiles = 3815
$PinnedXrayGoModSha256 =
    '1539aee97266902f76407439a8e5ba04bd9a012f4e96bfe3f180606b53f75ef3'
$PinnedXrayGoModBytes = 2073
$PinnedXrayGoSumSha256 =
    '4342f460b89baf4148e183025dc08282b4f9b0865b434a30aff697787a54e04c'
$PinnedXrayGoSumBytes = 14362
# RXRY0002 shipped these beside xray.exe. Xray-windows-64.zip contains the
# upstream prebuilt xray.exe and must not survive an upgrade.
$LegacyXrayEngineFiles = @(
    'Xray-windows-64.zip',
    'Xray-windows-64.zip.dgst',
    'xray-core-v26.3.27.tar.gz',
    'go.mod',
    'go.sum')
$PinnedXrayWintunSha256 =
    'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
$PinnedXrayWintunBytes = 427552
$PinnedXrayWintunSignerThumbprint =
    'DF98E075A012ED8C86FBCF14854B8F9555CB3D45'
$PinnedXrayLicenseSha256 =
    '1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5'
$PinnedXrayLicenseBytes = 16725
$PinnedXrayWintunLicenseSha256 =
    '183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2'
$PinnedXrayWintunLicenseBytes = 5431
$PinnedOpenVpnInstallerName = 'OpenVPN-2.7.5-I001-amd64.msi'
$PinnedOpenVpnInstallerBytes = 5865472
$PinnedOpenVpnInstallerSha256 =
    '20a9b2831cc3be26c250caf60891c230f3bf3e1e7bd6e17b4e182f166026377a'
$PinnedOpenVpnSignerThumbprint =
    '32BF9F103192726DAA416FEF348066E5F2D831CF'
$PinnedOpenVpnExecutableBytes = 1069488
$PinnedOpenVpnExecutableSha256 =
    '49ff9582d272bc72f39dab8d34e092508d6900557c6d5309c118b26b7033394f'
$PinnedOpenVpnLibCryptoBytes = 5344688
$PinnedOpenVpnLibCryptoSha256 =
    'b79db220a4c4f02600935f993a68e34c5622eea9bc9137a15c4c23be9d3f1dd0'
$PinnedOpenVpnLibSslBytes = 882608
$PinnedOpenVpnLibSslSha256 =
    'fd2926e5624f2ebf8da8d3cb4ac00ec8b3c833ac802412f5a37fd9a93f0436d4'
$PinnedOpenVpnPkcs11Bytes = 112048
$PinnedOpenVpnPkcs11Sha256 =
    '34026667c0f68611b5dd1207d6802ac3c7b1d22e5246e8d856a940df9ac4f841'
$PinnedOpenVpnVcRuntimeBytes = 97152
$PinnedOpenVpnVcRuntimeSha256 =
    'c51c64dfb7c445ecf0001f69c27e13299ddcfba0780efa72b866a7487b7491c7'
$PinnedOpenVpnVcRuntimeSignerThumbprint =
    'C774204049D25D30AF9AC2F116B3C1FB88EE00A4'
$PinnedOpenVpnTapctlBytes = 46512
$PinnedOpenVpnTapctlSha256 =
    'adee02ce2a8f19d0f0efc55048b2e0670b4def8b49ca2b930ee30da314961713'
$PinnedOpenVpnLicenseBytes = 48407
# Exact MSI tap0901_Version=9.27.0; upstream tap-windows6/9.27.0
# version.m4 pins PRODUCT_VERSION_RESOURCE=9,27,0,0 and component tap0901.
$PinnedOpenVpnTapDriverVersion = '9.27.0.0'
$PinnedOpenVpnLicenseSha256 =
    'd112a2841fddc4bb6f8e4d93b50c9920e04735c240db2bb1416e62d2b9b4d82d'
$OpenVpnInterfaceAlias = 'DevourOpenVPN'
$OpenVpnLanInterfaceAlias = 'DevourOpenVPNLAN'
$Script:ProvisionerSourcePath=$PSCommandPath
# Prepared recovery is the FIRST coordinator operation, before any path-chain
# check can create this list. Initialize it once per invocation; nested
# preflight attempts must retain this same list and its already-held handles.
$Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
$Script:PreparedPackageUpgrade=$null
$Script:PreparedPackageUpgradePublished=$false
$Script:FailureCleanupCandidate=$null
$Script:LastVerifiedOwnedCleanupAgent=$null
$Script:MsiTransaction=$null
$Script:MsiBaselinePublished=$false
$Script:LiveRuntimeMutationEntered=$false
$Script:DevourRestoredWorkingService=$false
$Script:DevourNativeOperationPending=$false
$Script:DevourBaselineRefusalReason=''
$Script:OpenVpnUnavailableReason=''
$Script:DevourOptionalOpenVpnRecord=$null
if($OpenVpnSetupFailureHex){
    $setupReason=Get-DevourOpenVpnSetupFailureReason -Hex $OpenVpnSetupFailureHex
    Set-DevourOptionalOpenVpnFailure -Failure ([Exception]::new($setupReason)) -Stage 'SetupPrerequisite'
    $EnableOpenVpn=[Management.Automation.SwitchParameter]::new($false)
}
$RegistryPath = 'HKLM:\SOFTWARE\Devour\VpnAgent'
$PipeName = '\\.\pipe\Devour.VpnAgent.v1'

function Get-DevourNamespacePlan {
    param([string]$RequestedRoot,[string]$DataRoot,[string]$ServiceImage,[string]$IdentityPath)
    $fresh=[IO.Path]::GetFullPath((Join-Path $DataRoot 'DevourAgent')).TrimEnd('\')
    $legacy=[IO.Path]::GetFullPath((Join-Path $DataRoot 'Devour\VpnAgent')).TrimEnd('\')
    $requested=[IO.Path]::GetFullPath($RequestedRoot).TrimEnd('\')
    if($requested -ine $fresh -and $requested -ine $legacy){throw 'Use the canonical protected DevourAgent namespace'}
    $oldImage='"'+(Join-Path $legacy 'DevourVpnAgent.exe')+'"'
    $newImage='"'+(Join-Path $fresh 'DevourVpnAgent.exe')+'"'
    if($ServiceImage -and $ServiceImage -ine $oldImage -and $ServiceImage -ine $newImage){throw 'Unknown agent SCM path; use protected package recovery'}
    if($IdentityPath -and $IdentityPath -ine (Join-Path $legacy 'identity') -and $IdentityPath -ine (Join-Path $fresh 'identity')){throw 'Unknown identity namespace; use protected package recovery'}
    return [pscustomobject]@{Root=$fresh;LegacyRoot=$legacy;LegacyPending=($ServiceImage -ieq $oldImage -or $IdentityPath -ieq (Join-Path $legacy 'identity'))}
}

function Test-DevourNamespaceDescriptor {
    param([string]$Owner,[object[]]$Rules,[bool]$Protected,[bool]$Reparse,[bool]$MarkerValid)
    return $MarkerValid -and -not $Reparse -and $Protected -and $Owner -in @('S-1-5-18','S-1-5-32-544') -and
        $Rules.Count -eq 2 -and @($Rules|Where-Object {
            $_.Sid -notin @('S-1-5-18','S-1-5-32-544') -or $_.Type -cne 'Allow' -or
            [uint32]$_.Rights -ne 0x1f01ff -or $_.Inherited -or $_.InheritOnly -or [int]$_.Inheritance -ne 3
        }).Count -eq 0 -and @($Rules|ForEach-Object {$_.Sid}|Sort-Object -Unique).Count -eq 2
}

function Assert-DevourNonLegacyInput {
    param([string]$Path,[string]$DataRoot)
    if(-not $Path){return}
    $legacy=[IO.Path]::GetFullPath((Join-Path $DataRoot 'Devour')).TrimEnd('\')
    $full=[IO.Path]::GetFullPath($Path)
    if($full -ieq $legacy -or $full.StartsWith($legacy+'\',[StringComparison]::OrdinalIgnoreCase)){
        throw 'Old namespace cannot supply code, configuration, credentials or migration authority'
    }
}

function Invoke-DevourUninstallProtectionCleanup {
    param([scriptblock]$ValidatedCleanup,[scriptblock]$IndependentOwnedCleanup,
          [switch]$RetainPendingCleanup)
    try { $null = & $ValidatedCleanup; return $true }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught3=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        Write-Warning 'Validated journals unavailable. Removing only exactly owned live product guards; retained state/floors are not imported/reset. Native network restoration remains pending.'
        $null = & $IndependentOwnedCleanup
        if($RetainPendingCleanup -or (Get-DevourPrimaryOrigin $r11Caught3).Data['DevourReserveCleanupPending'] -eq $true){
            throw (New-DevourInstallException -SourceFailure $r11Caught3 -SecondaryResult 'RollbackFailed' -ContextMessage 'Reserve maintenance cleanup remains pending. Owned guard cleanup succeeded; installed services, files and ownership records are retained for retry.')
        }
        return $false
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught3 -Secondary $_ -Result 'HandlingFailed'}
    }
}

function Get-DevourInstallerDependencyPath {
    param([string]$Leaf)
    if($Leaf -cnotin @('devour-install-diagnostics.ps1','devour-user-account.ps1','devour-installer-native.ps1','DevourInstallerNative.dll')){throw 'Unknown installer dependency'}
    $root=Split-Path -Parent $Script:ProvisionerSourcePath
    foreach($relative in @($Leaf,('windows\'+$Leaf),('bin\'+$Leaf))){
        $path=Join-Path $root $relative
        if(Test-Path -LiteralPath $path -PathType Leaf){return $path}
    }
    throw ('Required pinned installer dependency is missing: '+$Leaf)
}

function Install-DevourRecoveryBridge {
    param([string]$Root,[string]$AgentSource,[string]$AgentHash,[object[]]$RuntimeFiles,[string]$ScriptSource)
    $bridge=Join-Path $Root 'maintenance';$bin=Join-Path $bridge 'bin'
    Assert-DevourPrivilegedPathChain -Path $bridge -CreateDirectory
    Assert-DevourPrivilegedPathChain -Path $bin -CreateDirectory
    $scriptHash=(Get-FileHash -LiteralPath $ScriptSource -Algorithm SHA256).Hash.ToLowerInvariant()
    $sourceHandle=Assert-DevourPrivilegedExecutable $ScriptSource $scriptHash
    $r11Final4=$null
    try {Copy-FileIfDifferent -Source $ScriptSource -Destination (Join-Path $bridge 'provision-agent.ps1')
    }catch {$r11Final4=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {$sourceHandle.Dispose()
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final4 -Secondary $_ -Result 'FinalizerFailed'}
    }
    Copy-FileIfDifferent -Source $AgentSource -Destination (Join-Path $bin 'devour-vpn-agent.exe')
    foreach($leaf in @('devour-install-diagnostics.ps1','devour-user-account.ps1','devour-installer-native.ps1','DevourInstallerNative.dll')){
        Copy-FileIfDifferent -Source (Get-DevourInstallerDependencyPath $leaf) -Destination (Join-Path $bridge $leaf)
    }
    foreach($file in $RuntimeFiles){Copy-FileIfDifferent -Source $file.FullName -Destination (Join-Path $bin $file.Name)}
    $agentHandle=Assert-DevourPrivilegedExecutable (Join-Path $bin 'devour-vpn-agent.exe') $AgentHash
    $Script:PrivilegedPathHandles.Add($agentHandle)
    Write-Host 'Protected maintenance bridge retained for recovery/uninstall after an explicit older-agent downgrade. Use its current script; never an old MSI default namespace.'
}

function Assert-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this from an elevated PowerShell: it registers a LocalSystem service.'
    }
}

function Get-CanonicalGuidBytes {
    param([string] $Value)

    # Byte order matters and is not the obvious one. The client parses this
    # string left to right into 16 bytes, and the agent memcpy's the same 16
    # bytes onto a Windows GUID struct - so the adapter Windows ends up showing
    # is this string with its first three groups byte-swapped. That is expected.
    # Both sides use the array identically, which is what makes the endpoint
    # resolver able to recognise and exclude our own adapters. Do not "correct"
    # one side without the other, or the client stops excluding its own tunnel
    # and the endpoint route can quietly go through it.
    $text = $Value.Trim('{', '}')
    if ($text -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
        throw "Adapter GUID must be canonical 8-4-4-4-12 hex: '$Value'"
    }
    $hex = $text -replace '-', ''
    $bytes = [byte[]]::new(16)
    for ($index = 0; $index -lt 16; $index++) {
        $bytes[$index] = [Convert]::ToByte($hex.Substring($index * 2, 2), 16)
    }
    if (($bytes | Where-Object { $_ -ne 0 }).Count -eq 0) {
        throw 'Adapter GUID must not be all zero.'
    }
    return $bytes
}

# Well-known SIDs, never account names. 'BUILTIN\Administrators' is spelled
# 'BUILTIN\РђРґРјРёРЅРёСЃС‚СЂР°С‚РѕСЂС‹' on a Russian Windows and differently again on every
# other localisation, so name lookups throw IdentityNotMappedException and the
# installer dies on exactly the machines most of our users have. SIDs are the
# same everywhere.
$Script:SidSystem         = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$Script:SidAdministrators = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$Script:SidUsers          = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')

function Test-DevourPrivilegedPathAcl {
    param([string]$OwnerSid, [object[]]$Rules, [bool]$StrictDirectory = $true,[bool]$ImmutableVolumeRoot = $false,
          [string]$VerifiedDomainAdministratorsSid='')
    $trusted = @('S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if(-not$StrictDirectory -and $VerifiedDomainAdministratorsSid -cmatch '^S-1-5-21-([0-9]{1,10})-([0-9]{1,10})-([0-9]{1,10})-512$'){
        $valid=$true;foreach($part in @($Matches[1],$Matches[2],$Matches[3])){[uint32]$number=0;if(-not[uint32]::TryParse($part,[ref]$number)){$valid=$false}}
        if($valid){$trusted+=$VerifiedDomainAdministratorsSid}
    }
    if ($OwnerSid -notin $trusted -or $null -eq $Rules -or $Rules.Count -eq 0) { return $false }
    foreach ($rule in $Rules) {
        if ($rule.InheritOnly) { continue }
        # Unknown/object/callback ACEs are not an authorization shortcut.
        if ($rule.Type -cne 'Allow') { return $false }
        if ($rule.Sid -in $trusted) { continue }
        [uint32]$dangerous = 0x000D0040 # DELETE, WRITE_DAC, WRITE_OWNER, DELETE_CHILD
        # A proven fixed NTFS volume root cannot itself be deleted/renamed.
        # DELETE_CHILD/WRITE_DAC/WRITE_OWNER remain forbidden there. This is
        # never selected for ProgramData or a replaceable product ancestor.
        if($ImmutableVolumeRoot -and -not $StrictDirectory){$dangerous=0x000C0040}
        if ($StrictDirectory) { $dangerous = $dangerous -bor 0x00000116 }
        if (([uint32]$rule.Rights -band $dangerous) -ne 0 -or
            ([uint32]$rule.Rights -band 0x50000000) -ne 0) { return $false }
    }
    return $true
}

function Get-DevourLegacyParentMigrationDecision {
    param([string]$OwnerSid,[object[]]$Rules,[bool]$Reparse,[bool]$Protected,[bool]$ExactLegacyProductProof)
    if ($Reparse -or -not (Test-DevourPrivilegedPathAcl $OwnerSid $Rules $true)) { return 'Refuse' }
    if ($Protected) { return 'Protected' }
    if (-not $ExactLegacyProductProof) { return 'Refuse' }
    return 'HardenLegacy'
}

function Invoke-DevourLegacyParentHardening {
    param([string]$Decision,[scriptblock]$HardenHeld,[scriptblock]$VerifyHeld)
    if ($Decision -ceq 'Refuse') {
        throw 'Unsafe legacy Devour parent: no service was stopped or ACL changed. Use the protected-namespace recovery runbook before upgrade/repair/uninstall.'
    }
    if ($Decision -ceq 'HardenLegacy') {
        & $HardenHeld
        if (-not (& $VerifyHeld)) { throw 'Held legacy parent hardening readback refused; no service was stopped' }
    } elseif ($Decision -cne 'Protected') { throw 'Unknown parent migration decision' }
}

function Test-DevourExactLegacyProductRoot {
    param([string]$Parent)
    $root=Join-Path $Parent 'VpnAgent';$exe=Join-Path $root 'DevourVpnAgent.exe'
    $heldRoot=$null;$heldExe=$null
    $r11Final5=$null
    try {try {
        # SetSecurityInfo may propagate inheritance. The legacy parent must
        # contain only its protected product root; never traverse unknown or
        # reparse children while hardening a namespace.
        $children=@(Get-ChildItem -LiteralPath $Parent -Force -ErrorAction Stop)
        if ($children.Count -ne 1 -or $children[0].Name -cne 'VpnAgent' -or
            -not $children[0].PSIsContainer -or ($children[0].Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
        $heldRoot=[DevourPrivilegedPathNative]::Hold($root,$true)
        $rootAcl=[Security.AccessControl.DirectorySecurity]::new()
        $rootAcl.SetSecurityDescriptorBinaryForm([DevourPrivilegedPathNative]::Security($heldRoot))
        if (-not $rootAcl.AreAccessRulesProtected) { return $false }
        $rules=@($rootAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | ForEach-Object {
            [pscustomobject]@{Sid=$_.IdentityReference.Value;Type=$_.AccessControlType.ToString();
                Rights=[BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$_.FileSystemRights),0);
                InheritOnly=($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)-ne 0}
        })
        if (-not (Test-DevourPrivilegedPathAcl ($rootAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value) $rules)) { return $false }
        $heldExe=[DevourPrivilegedPathNative]::Hold($exe,$false)
        $fileAcl=[Security.AccessControl.FileSecurity]::new()
        $fileAcl.SetSecurityDescriptorBinaryForm([DevourPrivilegedPathNative]::Security($heldExe))
        $rules=@($fileAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | ForEach-Object {
            [pscustomobject]@{Sid=$_.IdentityReference.Value;Type=$_.AccessControlType.ToString();
                Rights=[BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$_.FileSystemRights),0);InheritOnly=$false}
        })
        if (-not (Test-DevourPrivilegedPathAcl ($fileAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value) $rules)) { return $false }
        $hash=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
        return $hash -cin @('f0472926293fbc50554e9b89bd32a29305438388eae4beb187b9aaaf557190af',
            '3cb3859fa193332fcb994a1909ace62b017b823f0fc4f93c0d69b10b0ebba80c')
    } catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught5=(Initialize-DevourPrimaryFailure -Failure $_)
        try { return $false 
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught5 -Secondary $_ -Result 'HandlingFailed'}
    }
    }catch {$r11Final5=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {if($heldExe){$heldExe.Dispose()};if($heldRoot){$heldRoot.Dispose()}
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final5 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Initialize-DevourPrivilegedPathNative {
    Initialize-DevourInstallerNative
}

function Assert-DevourPrivilegedPathChain {
    param([Parameter(Mandatory)][string]$Path, [switch]$CreateDirectory,[switch]$ProgramDataAncestor)
    Initialize-DevourPrivilegedPathNative
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $legacyTree=[IO.Path]::GetFullPath((Join-Path $env:ProgramData 'Devour')).TrimEnd('\')
    if($full -ieq $legacyTree -or $full.StartsWith($legacyTree+'\',[StringComparison]::OrdinalIgnoreCase)){
        throw 'Legacy namespace is never privileged code or authority. Use protected DevourAgent relocation/recovery.'
    }
    if($ProgramDataAncestor -and $full -ine [IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')){
        throw 'Sibling creation exception is restricted to the ProgramData OS ancestor'
    }
    if ($full -notmatch '^[A-Za-z]:\\' -or $full.StartsWith('\\')) { throw 'Local privileged path required' }
    $chain = [Collections.Generic.List[string]]::new()
    for ($part=$full; $part; $part=[IO.Path]::GetDirectoryName($part)) {
        $chain.Insert(0,$part)
        if ($part -eq [IO.Path]::GetPathRoot($part).TrimEnd('\')) { break }
    }
    if (-not (Get-Variable PrivilegedPathHandles -Scope Script -ErrorAction SilentlyContinue)) { $Script:PrivilegedPathHandles = [Collections.Generic.List[IDisposable]]::new() }
    foreach ($part in $chain) {
        if (-not (Test-Path -LiteralPath $part)) {
            if (-not $CreateDirectory) { throw 'Privileged ancestor absent' }
            $acl=[Security.AccessControl.DirectorySecurity]::new()
            $acl.SetAccessRuleProtection($true,$false);$acl.SetOwner($Script:SidAdministrators)
            foreach($sid in @($Script:SidSystem,$Script:SidAdministrators)) {
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
            }
            # DirectoryInfo.Create(DirectorySecurity) sets the descriptor at
            # creation. If a concurrent creator wins, held readback refuses it.
            ([IO.DirectoryInfo]::new($part)).Create($acl)
        }
        $handle=[DevourPrivilegedPathNative]::Hold($part,$true)
        $Script:PrivilegedPathHandles.Add($handle)
        if((Get-Variable PreflightScratchHandles -Scope Script -ErrorAction SilentlyContinue) -and
           (Get-Variable PreflightAttemptPath -Scope Script -ErrorAction SilentlyContinue) -and
           [StringComparer]::OrdinalIgnoreCase.Equals($part,[IO.Path]::GetDirectoryName($Script:PreflightAttemptPath))){
            $Script:PreflightScratchHandles.Add($handle)
        }
        $acl=[Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorBinaryForm([DevourPrivilegedPathNative]::Security($handle))
        $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | ForEach-Object {
            [pscustomobject]@{Sid=$_.IdentityReference.Value;Type=$_.AccessControlType.ToString();Rights=[BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$_.FileSystemRights),0);
                InheritOnly=($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0}
        })
        # OS ancestors may permit creation of unrelated children, never
        # replacement/delete-child/DACL/owner changes. Product ancestors are
        # strict. Every ancestor is checked and held without delete sharing.
        $strict = ($part -ieq $full -and -not $ProgramDataAncestor) -or $part -match '\\(?:Devour|DevourAgent)(?:\\|$)'
        $volumeRoot=$part -ieq [IO.Path]::GetPathRoot($full) -and [DevourPrivilegedPathNative]::IsImmutableVolumeRoot($part,$handle)
        $domainAdministrators=if($strict){''}else{[DevourInstallLogNative]::JoinedDomainAdministratorsSid}
        $ownerSid=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if (-not (Test-DevourPrivilegedPathAcl -OwnerSid $ownerSid -Rules $rules -StrictDirectory $strict -ImmutableVolumeRoot $volumeRoot -VerifiedDomainAdministratorsSid $domainAdministrators)) {
            $badSid=$ownerSid;$badMask=[uint32]0
            foreach($rule in $rules){if(-not$rule.InheritOnly -and $rule.Type -ceq 'Allow' -and
                -not(Test-DevourPrivilegedPathAcl -OwnerSid 'S-1-5-18' -Rules @($rule) -StrictDirectory $strict -ImmutableVolumeRoot $volumeRoot -VerifiedDomainAdministratorsSid $domainAdministrators)){$badSid=$rule.Sid;$badMask=[uint32]$rule.Rights;break}}
            $detail='sid='+$badSid+'; mask=0x'+$badMask.ToString('x8')+'; path='+$part
            $failure=[IO.IOException]::new('Untrusted privileged ancestor; '+$detail)
            $failure.Data['DevourAclDetail']=$detail
            throw $failure
        }
    }
}

function Assert-DevourProtectedNamespace {
    param([string]$Root,[switch]$Create)
    Assert-DevourPrivilegedPathChain -Path ([IO.Path]::GetDirectoryName($Root)) -ProgramDataAncestor
    $created=$false
    if($Create){$created=[DevourPrivilegedPathNative]::CreateProtectedFresh($Root)}
    Assert-DevourPrivilegedPathChain -Path $Root
    $held=[DevourPrivilegedPathNative]::Hold($Root,$true)
    $Script:PrivilegedPathHandles.Add($held)
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorBinaryForm([DevourPrivilegedPathNative]::Security($held))
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|ForEach-Object {
        [pscustomobject]@{Sid=$_.IdentityReference.Value;Type=$_.AccessControlType.ToString();Rights=[uint32][int]$_.FileSystemRights;
            Inherited=$_.IsInherited;InheritOnly=($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0;Inheritance=[int]$_.InheritanceFlags}
    })
    # Prove there is no untrusted writer before repairing our canonical ACL.
    # Extra read-only grants and a lost marker are repairable previous state.
    # A foreign owner/reparse/untrusted write grant never becomes authority.
    if(-not (Test-DevourNamespaceDescriptor $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value $rules $acl.AreAccessRulesProtected $false $true)){
        if(-not(Test-DevourPrivilegedPathAcl $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value $rules $true)){
            throw 'Foreign/unprotected namespace; retain it and use protected package recovery'
        }
        Invoke-DevourTransientIoRetry {[DevourPrivilegedPathNative]::HardenHeld($Root)}
        $acl.SetSecurityDescriptorBinaryForm([DevourPrivilegedPathNative]::Security($held))
        $repairedRules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|ForEach-Object {
            [pscustomobject]@{Sid=$_.IdentityReference.Value;Type=$_.AccessControlType.ToString();Rights=[uint32][int]$_.FileSystemRights;
                Inherited=$_.IsInherited;InheritOnly=($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0;Inheritance=[int]$_.InheritanceFlags}
        })
        if(-not(Test-DevourNamespaceDescriptor $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value $repairedRules $acl.AreAccessRulesProtected $false $true)){throw 'Owned namespace ACL repair readback refused'}
    }
    if($created -and (Get-Variable PreflightAttemptPath -Scope Script -ErrorAction SilentlyContinue)){
        $Script:PreflightCreatedNamespaceId=[DevourPrivilegedPathNative]::DirectoryIdentity($Root)
    }
    $marker=Join-Path $Root '.devour-agent-namespace-v1'
    $bytes=[Text.Encoding]::ASCII.GetBytes("RBAGENTNS1:DevourAgent`n")
    if(-not(Test-Path -LiteralPath $marker -PathType Leaf)){
        Write-DevourPrivateBytes $marker $bytes $false
    }
    $sha=[Security.Cryptography.SHA256]::Create()
    $r11Final6=$null
    try {$digest=([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-','').ToLowerInvariant()
    }catch {$r11Final6=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {$sha.Dispose()
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final6 -Secondary $_ -Result 'FinalizerFailed'}
    }
    $markerHandle=Assert-DevourPrivilegedExecutable -Path $marker -ExpectedSha256 $digest
    $Script:PrivilegedPathHandles.Add($markerHandle)
}

function Hold-DevourPrivilegedFile {
    param([Parameter(Mandatory)][string]$Path)
    $Path=[IO.Path]::GetFullPath($Path)
    Assert-DevourNonLegacyInput $Path $env:ProgramData
    Assert-DevourPrivilegedPathChain -Path ([IO.Path]::GetDirectoryName($Path))
    $handle=Invoke-DevourTransientIoRetry {[DevourPrivilegedPathNative]::Hold($Path,$false)}
    try {
        $acl=[Security.AccessControl.FileSecurity]::new()
        $acl.SetSecurityDescriptorBinaryForm([DevourPrivilegedPathNative]::Security($handle))
        $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | ForEach-Object {
            [pscustomobject]@{Sid=$_.IdentityReference.Value;Type=$_.AccessControlType.ToString();Rights=[BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$_.FileSystemRights),0);InheritOnly=$false}
        })
        if(-not (Test-DevourPrivilegedPathAcl -OwnerSid ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) -Rules $rules)) {throw 'Privileged input ACL refused'}
        return ,$handle
    } catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught7=(Initialize-DevourPrimaryFailure -Failure $_)
        try {$handle.Dispose();throw
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught7 -Secondary $_ -Result 'HandlingFailed'}
    }
}

function Retain-DevourPrivilegedInput {
    param([Parameter(Mandatory)][string]$Path)
    $handle=Hold-DevourPrivilegedFile $Path
    $Script:PrivilegedPathHandles.Add($handle)
    if((Get-Variable PreflightScratchHandles -Scope Script -ErrorAction SilentlyContinue) -and
       (Get-Variable PreflightAttemptPath -Scope Script -ErrorAction SilentlyContinue) -and
       [StringComparer]::OrdinalIgnoreCase.Equals([IO.Path]::GetFullPath($Path),[IO.Path]::GetFullPath($Script:PreflightAttemptPath))){
        $Script:PreflightScratchHandles.Add($handle)
        $Script:PreflightScratchFileHandles.Add($handle)
    }
}

function Assert-DevourPrivilegedExecutable {
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][string]$ExpectedSha256)
    $handle=Hold-DevourPrivilegedFile $Path
    try {
        if($ExpectedSha256 -cnotmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSha256){throw 'Privileged executable pin refused'}
        return ,$handle
    } catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught8=(Initialize-DevourPrimaryFailure -Failure $_)
        try {$handle.Dispose();throw
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught8 -Secondary $_ -Result 'HandlingFailed'}
    }
}

function Set-RestrictedAcl {
    param([string] $Path)

    # SYSTEM and Administrators only, inheritance broken. The agent holds its
    # X25519 identity here; a user-writable parent would let an unprivileged
    # process swap the key the client encrypts credentials to.
    $acl = Get-Acl -Path $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) {
        [void]$acl.RemoveAccessRule($rule)
    }
    foreach ($sid in @($Script:SidSystem, $Script:SidAdministrators)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    $acl.SetOwner($Script:SidAdministrators)
    Set-Acl -Path $Path -AclObject $acl
}

function Set-RestrictedRegistryAcl {
    param([string] $Path)

    $acl = Get-Acl -Path $Path
    $sections=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Access
    $before=$acl.GetSecurityDescriptorSddlForm($sections)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) {
        [void]$acl.RemoveAccessRule($rule)
    }
    foreach ($sid in @($Script:SidSystem, $Script:SidAdministrators)) {
        $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new(
                $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    # Everyone else may read: the values are pins and paths, not secrets, and
    # read access keeps diagnostics possible without elevation.
    $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new(
            $Script:SidUsers, 'ReadKey', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    # Object creator policy can otherwise leave the elevated administrator as
    # owner until final tuple publication. A partial OpenVPN key must already
    # be recognizable by the same trusted-owner predicate after interruption.
    $acl.SetOwner($Script:SidAdministrators)
    $expectedDescriptor=$acl.GetSecurityDescriptorSddlForm($sections)
    if($before -ceq $expectedDescriptor){return}
    Set-Acl -Path $Path -AclObject $acl
    $readback=Get-Acl -Path $Path -ErrorAction Stop
    Assert-DevourPartialRegistryAcl $readback
    if(-not$readback.AreAccessRulesProtected -or $readback.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $Script:SidAdministrators.Value -or
        $readback.GetSecurityDescriptorSddlForm($sections) -cne $expectedDescriptor){throw 'Restricted registry owner/DACL readback refused'}
}

function Open-DevourMachineRegistry {
    return [Microsoft.Win32.Registry]::LocalMachine
}

function New-DevourRestrictedRegistryKey {
    param([Parameter(Mandatory)][string]$Path)
    if($Path -cne 'HKLM:\SOFTWARE\Devour\VpnAgent'){throw 'Only the fixed Devour product registry key may be created'}
    # Supply owner+DACL to RegCreateKeyEx through the managed overload. The
    # first visible key is already trusted under Object creator policy; there
    # is no New-Item -> Set-Acl interruption window for an OpenVPN partial key.
    $security=[Security.AccessControl.RegistrySecurity]::new()
    $security.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)')
    $key=$null
    $r11Final90062=$null
    try {
        $machine=Open-DevourMachineRegistry
        $key=$machine.CreateSubKey('SOFTWARE\Devour\VpnAgent',[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,$security)
        if(-not$key){throw 'Restricted Devour registry creation failed'}
        $readback=$key.GetAccessControl()
        Assert-DevourPartialRegistryAcl $readback
        $sections=[Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Access
        if($readback.GetSecurityDescriptorSddlForm($sections) -cne $security.GetSecurityDescriptorSddlForm($sections)){throw 'Restricted registry creation owner/DACL readback refused'}
    }catch {$r11Final90062=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try {if($key){$key.Dispose()}}
        catch {Throw-DevourPrimaryFailure -Primary $r11Final90062 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Copy-FileIfDifferent {
    param([string] $Source, [string] $Destination)

    $resolvedSource = (Resolve-Path -LiteralPath $Source).Path
    $fullDestination = [IO.Path]::GetFullPath($Destination)
    if ((Test-Path -LiteralPath $fullDestination) -and
        (Get-FileHash -LiteralPath $resolvedSource -Algorithm SHA256).Hash -eq
        (Get-FileHash -LiteralPath $fullDestination -Algorithm SHA256).Hash) {
        return
    }
    if (-not $resolvedSource.Equals(
            $fullDestination,
            [StringComparison]::OrdinalIgnoreCase)) {
        Backup-LiveFile -Path $fullDestination
        Copy-DevourProtectedFile $resolvedSource $fullDestination
    }
}

function Copy-DevourProtectedFile {
    param([string]$Source,[string]$Destination)
    # Backing up a live destination must not leave an immutable read handle
    # on that same file: FILE_SHARE_READ would block its following atomic move.
    # Package input holds owned by the caller remain in place independently.
    $sourceHold=Hold-DevourPrivilegedFile $Source
    $r11Final590=$null
    try {
        Assert-DevourPrivilegedPathChain -Path ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Destination)))
        if(Test-Path -LiteralPath $Destination){$held=Hold-DevourPrivilegedFile $Destination;$held.Dispose()}
        $contents=Invoke-DevourTransientIoRetry {,[IO.File]::ReadAllBytes($Source)}
        Write-DevourPrivateBytes $Destination $contents
    }catch {$r11Final590=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try {$sourceHold.Dispose()}
        catch {Throw-DevourPrimaryFailure -Primary $r11Final590 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Remove-LegacyEngineFiles {
    param([string] $EngineRoot, [string[]] $Names, [string] $Contract)

    # Fixed leaf names only, inside the restricted engine directory this
    # script owns: never a wildcard or a configured path.
    foreach ($name in $Names) {
        if ([IO.Path]::GetFileName($name) -cne $name) {
            throw "Legacy engine file name must be a leaf name: '$name'."
        }
        $path = Join-Path $EngineRoot $name
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Remove-Item -LiteralPath $path -Force -ErrorAction Stop
            Write-Host "Removed legacy $Contract engine file $name."
        }
    }
}

function Remove-LegacyEngineBundles {
    param([string] $Root)

    # Runs before any service is stopped or any live engine/agent byte is
    # replaced; a failure therefore leaves the previous installation intact.
    $legacyBundles = @(
        @{ Directory = 'engines\hysteria2'; Names = $LegacyHysteria2EngineFiles; Contract = 'RHY20003' },
        @{ Directory = 'engines\xray'; Names = $LegacyXrayEngineFiles; Contract = 'RXRY0002' })
    foreach ($bundle in $legacyBundles) {
        $engineRoot = Join-Path $Root $bundle.Directory
        if (-not (Test-Path -LiteralPath $engineRoot -PathType Container)) {
            continue
        }
        try {
            Remove-LegacyEngineFiles -EngineRoot $engineRoot `
                -Names $bundle.Names -Contract $bundle.Contract
        }
        catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught9=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
            throw (New-DevourInstallException -SourceFailure $_ -ContextMessage "Could not remove legacy $($bundle.Contract) files from '$engineRoot': $($_.Exception.Message) Nothing was replaced; the previous installation is intact.")
        
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught9 -Secondary $_ -Result 'HandlingFailed'}
    }
    }
}

function Get-FileHash {
    # Deliberately script-local compatibility boundary: no Utility module is
    # needed, and existing call sites still receive the documented Hash field.
    param([string]$LiteralPath,[string]$Path,[string]$Algorithm='SHA256')
    if($Algorithm -ine 'SHA256'){throw 'Only SHA256 is admitted for installer pins'}
    $target=if($LiteralPath){$LiteralPath}else{$Path}
    return [pscustomobject]@{Hash=(Get-DevourFileSha256 -Path $target)}
}

function Get-DevourIoWin32 {
    param($Failure)
    $currentException=if($Failure -is [Exception]){$Failure}else{$Failure.Exception}
    for($depth=0;$currentException -and $depth -lt 8;$depth++){
        if($currentException.Data.Contains('DevourNativeIoWin32')){return [int]$currentException.Data['DevourNativeIoWin32']}
        if($currentException -is [ComponentModel.Win32Exception]){return $currentException.NativeErrorCode}
        if(([uint32]([long]$currentException.HResult -band 0xffffffffL) -band 0xffff0000L) -eq 0x80070000L){return [int]($currentException.HResult -band 0xffff)}
        $currentException=$currentException.InnerException
    }
    return 0
}

function Invoke-DevourTransientIoRetry {
    param([Parameter(Mandatory)][scriptblock]$Action,[int]$TimeoutMilliseconds=12000)
    $clock=[Diagnostics.Stopwatch]::StartNew();$delay=50
    while($true){
        try {return (& $Action)} catch {
$r11Caught90001=(Initialize-DevourPrimaryFailure -Failure $_)
try {
            $native=Get-DevourIoWin32 $_
            if($native -notin @(5,32,33) -or $clock.ElapsedMilliseconds+$delay -ge $TimeoutMilliseconds){throw}
            Start-Sleep -Milliseconds $delay
            $delay=[Math]::Min(400,$delay*2)
        
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90001 -Secondary $_ -Result 'HandlingFailed'}
}
    }
}

function Get-DevourNativeOperationDebtPath {
    return Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DevourInstallLogs\NativeOperations\native-operation-v1.json'
}

function Read-DevourNativeOperationDebt {
    $path=Get-DevourNativeOperationDebtPath
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){return $null}
    $held=Hold-DevourPrivilegedFile $path
    $r11Final90063=$null
    try {
        if((Get-Item -LiteralPath $path).Length -gt 768){throw 'Native operation debt exceeds bound'}
        $text=[IO.File]::ReadAllText($path,[Text.Encoding]::ASCII)
        $pattern='^\{"magic":"RBNATIVE1","state":"(PENDING|TERMINAL)","attempt":"([a-f0-9-]{36})","mutated":(true|false)(?:,"boot":"([a-f0-9-]{36})","owner":([1-9][0-9]{0,9}),"birth":([1-9][0-9]{0,18}),"lease":"([a-f0-9-]{36})")?(?:,"exit":(-?[0-9]{1,11}))?\}\z'
        $match=[regex]::Match($text,$pattern);$id=[Guid]::Empty;$exit=0
        if(-not$match.Success -or -not[Guid]::TryParseExact($match.Groups[2].Value,'D',[ref]$id) -or $id -eq [Guid]::Empty -or
           ($match.Groups[1].Value -ceq 'TERMINAL') -ne $match.Groups[8].Success -or
           ($match.Groups[8].Success -and -not[int]::TryParse($match.Groups[8].Value,[ref]$exit))){throw 'Native operation debt is not canonical'}
        $owner=0;$birth=[long]0;$boot=[Guid]::Empty;$lease=[Guid]::Empty
        if($match.Groups[4].Success -and (-not[Guid]::TryParseExact($match.Groups[4].Value,'D',[ref]$boot) -or $boot -eq [Guid]::Empty -or
            -not[int]::TryParse($match.Groups[5].Value,[ref]$owner) -or -not[long]::TryParse($match.Groups[6].Value,[ref]$birth) -or
            -not[Guid]::TryParseExact($match.Groups[7].Value,'D',[ref]$lease) -or $lease -eq [Guid]::Empty)){throw 'Native operation owner identity is not canonical'}
        $ownership=if($match.Groups[4].Success){',"boot":"'+$boot.ToString('D')+'","owner":'+$owner.ToString([Globalization.CultureInfo]::InvariantCulture)+',"birth":'+$birth.ToString([Globalization.CultureInfo]::InvariantCulture)+',"lease":"'+$lease.ToString('D')+'"'}else{''}
        $canonical='{"magic":"RBNATIVE1","state":"'+$match.Groups[1].Value+'","attempt":"'+$match.Groups[2].Value+'","mutated":'+$match.Groups[3].Value+$ownership+$(if($match.Groups[8].Success){',"exit":'+$exit.ToString([Globalization.CultureInfo]::InvariantCulture)}else{''})+'}'
        if($text -cne $canonical){throw 'Native operation debt is not canonical'}
        return [pscustomobject]@{State=$match.Groups[1].Value;Attempt=$match.Groups[2].Value;Mutated=($match.Groups[3].Value -ceq 'true');Exit=$exit;
            OwnerKnown=$match.Groups[4].Success;Boot=$boot.ToString('D');Owner=$owner;Birth=$birth;Lease=$lease.ToString('D');Identity=[DevourPrivilegedPathNative]::ObjectIdentity($path,$false)}
    }catch {$r11Final90063=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try {$held.Dispose()}
        catch {Throw-DevourPrimaryFailure -Primary $r11Final90063 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Assert-DevourLegacyNativeProcessInventory {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Processes,[int]$CurrentProcessId=$PID,[switch]$KnownOwnerQuiescent,
          [object[]]$OwnedServiceProcesses=@())
    if($Processes.Count -gt 8192){throw 'Legacy native recovery process inventory exceeds bound'}
    # The coordinator can be the child of MSI's SYSTEM custom-action server.
    # Prove the observed, birth-ordered SYSTEM MSI server ancestry. MSI's UI
    # client uses RPC and need not be our ancestor. Generic canonical clients
    # are serialized by the current execute transaction or the retained MSI
    # execute lease acquired by the direct-script reconciliation below.
    $byId=@{};$ancestors=[Collections.Generic.HashSet[int]]::new()
    foreach($record in $Processes){$recordId=[int]$record.ProcessId;if($byId.ContainsKey($recordId)){throw 'Legacy native recovery process identity is ambiguous'};$byId[$recordId]=$record}
    if($byId.ContainsKey($CurrentProcessId)){
        $cursor=$byId[$CurrentProcessId];$visited=[Collections.Generic.HashSet[int]]::new();[void]$visited.Add($CurrentProcessId)
        for($depth=0;$depth -lt 64;$depth++){
            if(-not$cursor.PSObject.Properties['ParentProcessId'] -or -not$cursor.PSObject.Properties['CreationDate'] -or $null -eq $cursor.CreationDate){break}
            $parentId=[int]$cursor.ParentProcessId
            if($parentId -le 0 -or -not$byId.ContainsKey($parentId)){break}
            if(-not$visited.Add($parentId)){throw 'Legacy native recovery process ancestry is cyclic'}
            $parent=$byId[$parentId]
            if(-not$parent.PSObject.Properties['CreationDate'] -or $null -eq $parent.CreationDate -or
                ([DateTime]$parent.CreationDate).ToUniversalTime() -gt ([DateTime]$cursor.CreationDate).ToUniversalTime()){break}
            [void]$ancestors.Add($parentId);$cursor=$parent
            if($depth -eq 63){throw 'Legacy native recovery process ancestry exceeds bound'}
        }
    }
    $systemMsi=Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'
    $wowMsi=Join-Path (Join-Path ([IO.Path]::GetDirectoryName([Environment]::SystemDirectory)) 'SysWOW64') 'msiexec.exe'
    $insideMsiExecution=$false
    foreach($process in $Processes){
        if([int]$process.ProcessId -eq $CurrentProcessId){continue}
        $name=([string]$process.Name).ToLowerInvariant()
        if($name -ceq 'msiexec.exe'){
            if(-not$process.PSObject.Properties['ExecutablePath'] -or
                ([string]$process.ExecutablePath -ine $systemMsi -and [string]$process.ExecutablePath -ine $wowMsi) -or
                -not$process.PSObject.Properties['CommandLine'] -or [string]::IsNullOrWhiteSpace([string]$process.CommandLine)){throw 'Legacy native recovery cannot prove a possible MSI owner'}
            $msiCommand=[string]$process.CommandLine
            # Frozen legacy99 RunRetained msiexec argv installs only this
            # exact staged optional MSI (Install-OpenVpnEngine). Never exempt
            # that native work merely because the MSI UI client is readable.
            if($msiCommand.IndexOf('OpenVPN-2.7.5-I001-amd64.msi',[StringComparison]::OrdinalIgnoreCase) -ge 0){throw 'Legacy native recovery found the retained OpenVPN MSI operation'}
            if($ancestors.Contains([int]$process.ProcessId) -and $process.PSObject.Properties['SessionId'] -and [int]$process.SessionId -eq 0 -and
                $msiCommand -match '(?i)(?:^|\s)(?:/V\s*$|-Embedding\s+[a-f0-9]{32}(?:\s|$))'){$insideMsiExecution=$true}
            continue
        }
        if($name -in @('tapctl.exe','pnputil.exe','devcon.exe','dism.exe','sc.exe')){throw 'Legacy native recovery found a live native installer/mutator'}
        if($name -notin @('powershell.exe','pwsh.exe','devourvpnagent.exe','devour-vpn-agent.exe')){continue}
        # A modern record identifies its retention host by boot, PID/birth and
        # its descendant job. Only a proven orphan may use this branch. A
        # shell/agent record without a command line is not evidence of that
        # completed job's work. MSI RPC servers remain outside the job and
        # are checked above. Readable retention/maintenance commands below
        # continue to refuse concurrent Devour work.
        # Old records have no such identity and retain the full host census.
        $command=[string]$process.CommandLine
        if(-not$command){
            if($KnownOwnerQuiescent){continue}
            throw ('Legacy native recovery cannot read a possible owner command line; pid='+[int]$process.ProcessId+'; name='+$name)
        }
        if($name -in @('powershell.exe','pwsh.exe')){
            $encoded=[regex]::Match($command,'(?i)(?:^|\s)-(?:EncodedCommand|enc|e)\s+([A-Za-z0-9+/=]+)(?:\s|$)')
            if($encoded.Success){try{$command+=' '+[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded.Groups[1].Value))}catch{throw 'Legacy native recovery cannot decode a possible retention owner'}}
            if($command -match '(?i)RunRetainedChild|devour-installer-native|provision-agent\.ps1'){throw 'Legacy native recovery found a live Devour retention/provisioning owner'}
        }elseif($command -match '--'){
            # A running AWG helper is normal SCM-owned runtime work. Admit it
            # only when BOTH the SCM PID and complete registered ImagePath
            # match this exact observation; a helper-shaped argv alone is not
            # authority to exempt a native maintenance process.
            $owned=@($OwnedServiceProcesses|Where-Object {
                [int]$_.ProcessId -eq [int]$process.ProcessId -and
                [StringComparer]::OrdinalIgnoreCase.Equals([string]$_.ImagePath,$command)
            })
            if($owned.Count -ne 1){throw 'Legacy native recovery found a live Devour native maintenance owner'}
        }
    }
    return $insideMsiExecution
}

function Enter-DevourLegacyNativeReconciliation {
    Initialize-DevourInstallerNative
    return [DevourInstallerProcess]::AcquireLegacyReconciliationLease()
}

function Enter-DevourLegacyMsiExecutionReconciliation {
    Initialize-DevourInstallerNative
    return [DevourInstallerProcess]::AcquireLegacyMsiExecutionLease()
}

function Remove-DevourNativeOperationDebt {
    param([Parameter(Mandatory)]$Debt)
    $path=Get-DevourNativeOperationDebtPath
    $identity=if($Debt.PSObject.Properties['Identity']){$Debt.Identity}else{[DevourPrivilegedPathNative]::ObjectIdentity($path,$false)}
    [DevourPrivilegedPathNative]::RemovePrivateObject($path,$false,$identity)
}

function Get-DevourNativeRecoveryRoot {
    $serviceKey='HKLM:\SYSTEM\CurrentControlSet\Services\'+$ServiceName
    $image=if(Test-Path -LiteralPath $serviceKey){[string](Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop).ImagePath}else{''}
    $plan=Get-DevourNamespacePlan $InstallRoot $env:ProgramData $image ''
    if($plan.LegacyPending){return $plan.LegacyRoot}
    return $plan.Root
}

function Get-DevourNativeRecoveryServiceProcesses {
    param([Parameter(Mandatory)][string]$Root)
    Assert-DevourOwnedServiceRegistration -Root $Root
    Initialize-DevourServiceStatusReadOnly
    foreach($name in @($ServiceName,$AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName)){
        $key='HKLM:\SYSTEM\CurrentControlSet\Services\'+$name
        if(-not(Test-Path -LiteralPath $key)){continue}
        $registration=Get-ItemProperty -LiteralPath $key -ErrorAction Stop
        $serviceProcessId=[DevourServiceStatusReadOnly]::ReadPid($name)
        if($serviceProcessId -gt 0){[pscustomobject]@{ProcessId=[int]$serviceProcessId;ImagePath=[string]$registration.ImagePath}}
    }
}

function Complete-DevourNativeOperation {
    param([Parameter(Mandatory)]$Result)
    # Only this just-returned command supplies the one-use receipt. Kernel
    # owner/job quiescence plus the canonical protected debt identity proves
    # completion without demanding idle WMI, foreign sc.exe or system PnP.
    $debt=Read-DevourNativeOperationDebt
    if(-not$debt -or -not$debt.OwnerKnown -or $debt.State -cne 'TERMINAL' -or
       $debt.Boot -cne $Result.NativeBoot -or $debt.Owner -ne $Result.NativeOwner -or
       $debt.Birth -ne $Result.NativeBirth -or $debt.Lease -cne $Result.NativeLease -or
       $debt.Attempt -cne ([Guid]$InstallAttemptId).ToString('D') -or
       [DevourInstallerProcess]::ObserveNativeOperationOwner($debt.Boot,$debt.Owner,$debt.Birth,$debt.Lease,$true) -cne 'Orphaned'){
        $Script:DevourNativeOperationPending=$true
        throw [TimeoutException]::new('Devour native command completion identity or empty job could not be proved; retry after its retained operation finishes.')
    }
    Remove-DevourNativeOperationDebt $debt
    $Script:DevourNativeOperationPending=$false
}

function Resolve-DevourOrphanedNativeOperation {
    param([Parameter(Mandatory)]$Debt,[switch]$Legacy,[switch]$KnownOwnerQuiescent)
    $lease=$null;$msiLease=$null
    $r11Final90064=$null
    try {
        if($KnownOwnerQuiescent -and ($Legacy -or -not$Debt.PSObject.Properties['OwnerKnown'] -or -not$Debt.OwnerKnown)){throw 'Native recovery quiescence proof requires a modern owner identity'}
        Set-DevourInstallFailureStep 'NativeRecovery.MutationLease'
        $lease=Enter-DevourLegacyNativeReconciliation
        # MSI's RPC server is outside the retained client's descendant job.
        # Even a modern exact-owner/empty-job proof cannot establish that its
        # server finished after client/helper death. Both record formats need
        # the bounded current-MSI ancestry proof or a retained execute lease,
        # plus native census, owned mutation lease and idle OS PnP.
        Set-DevourInstallFailureStep 'NativeRecovery.ProcessInventory'
        $recoveryRoot=Get-DevourNativeRecoveryRoot
        $serviceProcesses=@(Get-DevourNativeRecoveryServiceProcesses -Root $recoveryRoot)
        $processes=@(Get-CimInstance -ClassName Win32_Process -OperationTimeoutSec 30 -ErrorAction Stop)
        $insideMsiExecution=Assert-DevourLegacyNativeProcessInventory $processes -KnownOwnerQuiescent:$KnownOwnerQuiescent -OwnedServiceProcesses $serviceProcesses
        if(-not$insideMsiExecution){Set-DevourInstallFailureStep 'NativeRecovery.MsiExecutionLease';$msiLease=Enter-DevourLegacyMsiExecutionReconciliation}
        Set-DevourInstallFailureStep 'NativeRecovery.NamespaceOwnership'
        $canonical=[IO.Path]::GetFullPath((Join-Path $env:ProgramData 'DevourAgent')).TrimEnd('\')
        if([IO.Path]::GetFullPath($InstallRoot).TrimEnd('\') -ine $canonical){throw 'Native recovery requires the canonical Devour namespace'}
        if(Test-Path -LiteralPath $InstallRoot){Assert-DevourProtectedNamespace -Root $InstallRoot}
        Assert-DevourPartialTupleOwnership
        Assert-DevourOwnedServiceRegistration -Root $recoveryRoot
        # Reconciliation retires only this identity-checked observation. The
        # coordinator then performs its normal pinned install/uninstall path.
        Set-DevourInstallFailureStep 'NativeRecovery.RetireDebt'
        Remove-DevourNativeOperationDebt $Debt
        $Script:DevourNativeOperationPending=$false
    }catch {$r11Final90064=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try {
            $r11Final90065=$null
            try {if($msiLease){$msiLease.Dispose()}}
            catch {$r11Final90065=(Initialize-DevourPrimaryFailure -Failure $_);throw}
            finally {
                try {if($lease){$lease.Dispose()}}
                catch {Throw-DevourPrimaryFailure -Primary $r11Final90065 -Secondary $_ -Result 'FinalizerFailed'}
            }
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final90064 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Wait-DevourPendingNativeCommands {
    # No foreground drain: the detached host retains admitted native inputs,
    # pipes and same-thread PnP lease. Refuse compensation/retry while it works.
    try{$debt=Read-DevourNativeOperationDebt}catch{$Script:DevourNativeOperationPending=$true;throw}
    if(-not$debt){return}
    $alreadyPending=[bool](Get-Variable DevourNativeOperationPending -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
    # An unreadable owner/census or refused reconciliation is still debt: no
    # competing rollback/safety cleanup may run after this gate throws.
    $Script:DevourNativeOperationPending=$true
    $ownerKnown=$debt.PSObject.Properties['OwnerKnown'] -and $debt.OwnerKnown
    if($ownerKnown){
        Initialize-DevourInstallerNative
        if([DevourInstallerProcess]::ObserveNativeOperationOwner($debt.Boot,$debt.Owner,$debt.Birth,$debt.Lease,($debt.State -ceq 'TERMINAL')) -ceq 'Orphaned'){
            # A terminal native client can leave its MSI RPC server running.
            # Owner/job quiescence admits reconciliation, never direct delete.
            Resolve-DevourOrphanedNativeOperation $debt -KnownOwnerQuiescent
            return
        }
    }elseif($debt.State -ceq 'TERMINAL' -or ($debt.State -ceq 'PENDING' -and -not$alreadyPending)){
        Initialize-DevourInstallerNative
        Resolve-DevourOrphanedNativeOperation $debt -Legacy
        return
    }
    throw [TimeoutException]::new('Windows ещё завершает операцию с драйвером или сетью Devour. Повторите установку после завершения операции. Файлы установки и защищённые записи сохранены; незавершённая операция не прерывалась.',[ComponentModel.Win32Exception]::new(258))
}

function Invoke-DevourRetainedNativeCommand {
    param([string]$Executable,[string[]]$Arguments,[int]$TimeoutMilliseconds)
    $loader=Get-DevourInstallerDependencyPath 'devour-installer-native.ps1'
    Assert-DevourPrivilegedPathChain -Path ([IO.Path]::GetDirectoryName((Get-DevourNativeOperationDebtPath))) -CreateDirectory
    Retain-DevourPrivilegedInput $loader
    Retain-DevourPrivilegedInput (Get-DevourInstallerDependencyPath 'DevourInstallerNative.dll')
    Retain-DevourPrivilegedInput $Executable
    Retain-DevourPrivilegedInput (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe')
    foreach($argument in $Arguments){
        # SCM grammar and composed command lines are data, never filenames.
        # The native helper shares one classifier with child-handle retention;
        # it normalizes only the admission path and leaves original argv intact.
        $inputPath=[DevourInstallerProcess]::FileArgumentPath($argument)
        if($inputPath -and (Test-Path -LiteralPath $inputPath -PathType Leaf)){
            Retain-DevourPrivilegedInput $inputPath
        }
    }
    $loaderHash=(Get-FileHash -LiteralPath $loader).Hash.ToLowerInvariant()
    $attempt=([Guid]$InstallAttemptId).ToString('D').ToLowerInvariant()
    $mutated=[bool](Get-Variable LiveRuntimeMutationEntered -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
    $holds=[Microsoft.Win32.SafeHandles.SafeFileHandle[]]@($Script:PrivilegedPathHandles|Where-Object {$_ -is [Microsoft.Win32.SafeHandles.SafeFileHandle]})
    return [DevourInstallerProcess]::RunRetained($Executable,$Arguments,$TimeoutMilliseconds,65536,$loader,$loaderHash,$Script:DevourInstallerNativeExpectedSha256,(Get-DevourNativeOperationDebtPath),$attempt,$mutated,$holds)
}

function Invoke-DevourBoundedCommand {
    param([Parameter(Mandatory)][string]$Executable,[string[]]$Arguments=@(),
          [ValidateRange(1,120)][int]$TimeoutSeconds=30)
    Initialize-DevourInstallerNative
    Wait-DevourPendingNativeCommands
    $commandFirstHold=$Script:PrivilegedPathHandles.Count
    try {$result=Invoke-DevourRetainedNativeCommand $Executable $Arguments ($TimeoutSeconds*1000)}
    catch {$Script:DevourNativeOperationPending=$true;throw}
    if($result.TimedOut){
        $pendingFailure=[TimeoutException]::new('Privileged command exceeded its '+$TimeoutSeconds+' second deadline: '+[IO.Path]::GetFileName($Executable)+'. Windows may still be completing driver or network work; no process was terminated.',[ComponentModel.Win32Exception]::new(258))
        $pendingFailure.Data['DevourNativeIoPath']=$Executable
        $pendingFailure.Data['DevourNativeIoOperation']='WaitForExit'
        $pendingFailure.Data['DevourNativeIoWin32']=258
        [void](Initialize-DevourPrimaryFailure -Failure $pendingFailure)
        $Script:DevourNativeOperationPending=$true
        $pendingFailure.Data['DevourNativeOperationPending']=$true
        Write-Warning 'Операция с драйвером или сетью Devour превысила время ожидания. Установщик завершает ожидание; защищённый помощник продолжит операцию без принудительного прерывания. Повторите установку после её завершения. Файлы и записи восстановления сохранены.' -WarningAction Continue
        throw $pendingFailure
    }
    Complete-DevourNativeOperation $result
    # All handles added by this native invocation are command-scoped. In
    # particular an installed maintenance executable is a later publication
    # TARGET, not immutable package input. RunRetained plus WaitPending prove
    # the host has exited; pre-existing caller/code/ancestor holds stay intact.
    for($i=$Script:PrivilegedPathHandles.Count-1;$i -ge $commandFirstHold;$i--){
        $held=$Script:PrivilegedPathHandles[$i]
        $held.Dispose();$Script:PrivilegedPathHandles.RemoveAt($i)
        if(Get-Variable PreflightScratchHandles -Scope Script -ErrorAction SilentlyContinue){[void]$Script:PreflightScratchHandles.Remove($held)}
        if(Get-Variable PreflightScratchFileHandles -Scope Script -ErrorAction SilentlyContinue){[void]$Script:PreflightScratchFileHandles.Remove($held)}
    }
    # RunRetained has now observed the native host exit. Release only this
    # attempt's exact document FILE leases, so an optional fallback can publish
    # it again. The nonce directory and all code/ancestor authority stay held.
    # Timeout/pending paths above deliberately retain every lease.
    if(Get-Variable PreflightScratchFileHandles -Scope Script -ErrorAction SilentlyContinue){
        foreach($held in $Script:PreflightScratchFileHandles){
            $held.Dispose()
            [void]$Script:PrivilegedPathHandles.Remove($held)
            [void]$Script:PreflightScratchHandles.Remove($held)
        }
        $Script:PreflightScratchFileHandles.Clear()
    }
    if($result.Truncated){throw ('Privileged command output exceeded 64 KiB: '+[IO.Path]::GetFileName($Executable))}
    return $result
}

function Get-InstallRootProcesses {
    param([string]$Root,[string[]]$ServiceNames)
    Initialize-DevourInstallerNative
    $prefix=[IO.Path]::GetFullPath($Root).TrimEnd('\')+'\'
    $serviceIds=[Collections.Generic.HashSet[int]]::new()
    foreach($name in $ServiceNames){$serviceProcessId=[DevourServiceStatusReadOnly]::ReadPid($name);if($serviceProcessId -gt 0){[void]$serviceIds.Add([int]$serviceProcessId)}}
    $captured=[Collections.Generic.List[object]]::new()
    foreach($process in [Diagnostics.Process]::GetProcesses()){
        $retained=$false;$underOwnedRoot=$false
        $r11Final90003=$null;try {try {
            $path=$process.MainModule.FileName
            if($path -and [IO.Path]::GetFullPath($path).StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){
                $underOwnedRoot=$true
                if([IO.Path]::GetFileName($path) -inotin @('DevourVpnAgent.exe','devour-vpn-agent.exe','hysteria.exe','xray.exe','openvpn.exe')){throw 'Unknown process image inside owned root; replacement refused'}
                $null=$process.Handle
                $captured.Add($process);$retained=$true
            }elseif($serviceIds.Contains($process.Id)){throw 'Owned service PID resolved outside its canonical product root'}
        }catch [ArgumentException]{} catch [InvalidOperationException]{} catch {
$r11Caught90002=(Initialize-DevourPrimaryFailure -Failure $_)
try {
            if($underOwnedRoot -or $serviceIds.Contains($process.Id)){
                foreach($held in $captured){$held.Dispose()}
                throw
            }
        
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90002 -Secondary $_ -Result 'HandlingFailed'}
}
}catch {$r11Final90003=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {if(-not$retained){$process.Dispose()}} catch {Throw-DevourPrimaryFailure -Primary $r11Final90003 -Secondary $_ -Result 'FinalizerFailed'}}
    }
    return $captured.ToArray()
}

function Wait-InstallRootProcessesExit {
    param([object[]]$Processes,[int]$TimeoutSeconds,[switch]$StopOwnedOnTimeout)
    # Keep the compatibility switch inert: terminating a resumed service or
    # engine can interrupt PnP work and damage another VPN's driver state.
    # A timed-out stop refuses replacement and preserves recovery authority.
    $clock=[Diagnostics.Stopwatch]::StartNew()
    foreach($process in $Processes){
        $remaining=[int][Math]::Max(0,$TimeoutSeconds*1000-$clock.ElapsedMilliseconds)
        if(-not$process.WaitForExit($remaining)){
            throw (New-DevourInstallException -Code 'RB_CUTOVER_STOP' -ContextMessage 'Процесс Devour ещё завершает работу с драйвером или сетью Windows. Дождитесь завершения операции и запустите установщик ещё раз. Файлы программы не заменены.')
        }
    }
}

function Get-ServiceProcesses {
    param([string[]]$ServiceNames,[string]$Root=$InstallRoot)
    Initialize-DevourInstallerNative
    $prefix=[IO.Path]::GetFullPath($Root).TrimEnd('\')+'\';$captured=@()
    foreach($name in $ServiceNames){
        $serviceProcessId=[DevourServiceStatusReadOnly]::ReadPid($name)
        if($serviceProcessId -le 0){continue}
        $process=$null
        $r11Final90004=$null;try {try {
            $process=[Diagnostics.Process]::GetProcessById([int]$serviceProcessId);$null=$process.Handle
            if(-not$process.MainModule.FileName.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){throw 'Owned SCM process image escaped its canonical product root'}
            $captured+=$process;$process=$null
        }catch [ArgumentException]{} catch [InvalidOperationException]{}
        
}catch {$r11Final90004=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {if($process){$process.Dispose()}} catch {Throw-DevourPrimaryFailure -Primary $r11Final90004 -Secondary $_ -Result 'FinalizerFailed'}}
    }
    return $captured
}

function Wait-DevourServiceStartSettled {
    param([Parameter(Mandatory)]$Service)
    # START_PENDING does not accept STOP. Poll Running in bounded one-second
    # slices so an agent that finishes startup by stopping is accepted too.
    $clock=[Diagnostics.Stopwatch]::StartNew()
    while([string]$Service.Status -ceq 'StartPending'){
        $remaining=105000-$clock.ElapsedMilliseconds
        if($remaining -le 0){throw [TimeoutException]::new('Devour service startup is still pending after 105 seconds; retry after Windows finishes starting it.')}
        try {$Service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromMilliseconds([Math]::Min(1000,$remaining)))}
        catch [ServiceProcess.TimeoutException] { }
        $Service.Refresh()
    }
}

function Stop-DevourServiceAndWait {
    param([string]$Name)
    $service=Get-Service -Name $Name -ErrorAction SilentlyContinue
    if(-not$service){return $false}
    $wasRunning=[string]$service.Status -ne 'Stopped'
    if([string]$service.Status -ceq 'StartPending'){Wait-DevourServiceStartSettled $service}
    if([string]$service.Status -ne 'Stopped'){
        if([string]$service.Status -ne 'StopPending'){$service.Stop()}
        $service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(30))
    }
    return $wasRunning
}

function Start-DevourServiceAndWait {
    param([string]$Name=$ServiceName)
    $service=Get-Service -Name $Name -ErrorAction Stop
    # AgentServiceLifetime permits 90 seconds; include SCM/reporting slack.
    if([string]$service.Status -ceq 'StopPending'){$service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(30));$service.Refresh()}
    if([string]$service.Status -ceq 'StartPending'){Wait-DevourServiceStartSettled $service}
    if([string]$service.Status -ne 'Running'){$service.Start();$service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(105))}
    $service.Refresh()
    if([string]$service.Status -ne 'Running'){throw 'Agent did not reach Running within its service start deadline'}
}

function Get-DevourServiceState {
    $agent = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    $helper = Get-Service -Name $AmneziaWireGuardServiceName -ErrorAction SilentlyContinue
    $reserveHelper = Get-Service -Name $AmneziaWireGuardReserveServiceName -ErrorAction SilentlyContinue
    $snapshot=[pscustomobject]@{
        AgentExisted = [bool]$agent
        AgentWasRunning = [bool]$agent -and [string]$agent.Status -eq 'Running'
        AgentStartType = if ($agent) { [string]$agent.StartType } else { $null }
        HelperWasRunning = [bool]$helper -and [string]$helper.Status -ne 'Stopped'
        ReserveHelperWasRunning = [bool]$reserveHelper -and [string]$reserveHelper.Status -ne 'Stopped'
    }
    $oldAgent=Join-Path $InstallRoot 'DevourVpnAgent.exe'
    if($agent -and (Test-Path -LiteralPath $oldAgent -PathType Leaf)){
        $oldHash=(Get-FileHash -LiteralPath $oldAgent).Hash.ToLowerInvariant()
        $hold=Assert-DevourPrivilegedExecutable $oldAgent $oldHash;$hold.Dispose()
        $snapshot|Add-Member NoteProperty AgentSha256 $oldHash
    }
    if($agent -and $ServiceName -ceq 'DevourVpnAgent'){
        $configuration=Get-DevourOwnedServiceConfiguration
        if($configuration){$snapshot|Add-Member NoteProperty AgentConfiguration $configuration}
    }
    return $snapshot
}

function Get-DevourOwnedServiceConfiguration {
    Initialize-DevourServiceStatusReadOnly
    return [DevourOwnedServiceConfiguration]::Capture()
}

function ConvertTo-DevourOwnedServiceSnapshot {
    param($Value)
    $names=@('Dependencies','ResetPeriod','RebootMessage','Command','ActionTypes','ActionDelays','FailureOnNonCrash')
    if(-not$Value -or @($Value.PSObject.Properties).Count -ne $names.Count){throw 'Invalid owned service configuration snapshot'}
    foreach($name in $names){if(-not$Value.PSObject.Properties[$name]){throw 'Incomplete owned service configuration snapshot'}}
    if($Value.FailureOnNonCrash -isnot [bool]){throw 'Invalid owned service failure flag'}
    foreach($number in @($Value.ResetPeriod)+@($Value.ActionTypes)+@($Value.ActionDelays)){
        if(($number -isnot [uint32] -and $number -isnot [int] -and $number -isnot [long]) -or $number -lt 0 -or $number -gt [uint32]::MaxValue){throw 'Invalid owned service numeric configuration'}
    }
    if(@($Value.Dependencies).Count -gt 64 -or @($Value.ActionTypes).Count -gt 32 -or @($Value.ActionTypes).Count -ne @($Value.ActionDelays).Count){throw 'Owned service configuration bound exceeded'}
    foreach($dependency in @($Value.Dependencies)){if($dependency -isnot [string] -or -not$dependency -or $dependency.Length -gt 256 -or $dependency.Contains([string][char]0)){throw 'Invalid owned service dependency type'}}
    foreach($action in @($Value.ActionTypes)){if($action -gt 3){throw 'Invalid owned service action type'}}
    foreach($text in @($Value.RebootMessage,$Value.Command)){if($null -ne $text -and ($text -isnot [string] -or $text.Length -gt 32767 -or $text.Contains([string][char]0))){throw 'Invalid owned service recovery text'}}
    return [pscustomobject]@{Dependencies=[string[]]@($Value.Dependencies);ResetPeriod=[uint32]$Value.ResetPeriod;
        RebootMessage=$Value.RebootMessage;Command=$Value.Command;ActionTypes=[uint32[]]@($Value.ActionTypes);
        ActionDelays=[uint32[]]@($Value.ActionDelays);FailureOnNonCrash=$Value.FailureOnNonCrash}
}

# Stopping a service does not cancel a recovery restart the SCM has already
# queued (restart/5000 after a crash or error stop). Disabled refuses every
# start, including that one, so the agent cannot come back while files or
# configuration are being replaced, rolled back or removed. The start type
# is restored only when a complete tuple is ready for an intentional start.
# Both AWG helpers are demand-started by the agent only and have no recovery
# actions; with the agent held Disabled nothing can start either helper.
function Disable-AgentServiceStart {
    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($service -and [string]$service.StartType -ne 'Disabled') {
        Set-Service -Name $ServiceName -StartupType Disabled -ErrorAction Stop
    }
}

function Get-AgentDisabledNote {
    param($PreviousServices)

    try {
        $agent = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($agent -and [string]$agent.StartType -eq 'Disabled') {
            $startType = if ($PreviousServices -and $PreviousServices.AgentStartType -and
                $PreviousServices.AgentStartType -ne 'Disabled') {
                $PreviousServices.AgentStartType
            } else {
                'Automatic'
            }
            return " The $ServiceName service was left Disabled so the SCM cannot start it on an incomplete installation; after fixing the cause re-run provisioning, or re-enable it with: Set-Service -Name $ServiceName -StartupType $startType"
        }
    }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught13=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught13 -Secondary $_ -Result 'HandlingFailed'}
    }
    return ''
}

function Stop-DevourServicesAndWait {
    param([string]$Root)
    Wait-DevourPendingNativeCommands
    Assert-DevourOwnedServiceRegistration -Root $Root
    $serviceNames=@($ServiceName,$AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName)
    $initial=@();$second=@();$remaining=@()
    $r11Final90005=$null;try {
        # Prove and retain our processes BEFORE disabling queued SCM restarts.
        # SCM PID and .NET process queries do not depend on WMI health.
        $initial=@(Get-InstallRootProcesses -Root $Root -ServiceNames $serviceNames)
        $transaction=Get-Variable MsiTransaction -Scope Script -ValueOnly -ErrorAction SilentlyContinue
        if($transaction){
            $preserve=Join-Path $transaction.Directory 'preflight-preserve-working-v092-v1'
            if(Test-Path -LiteralPath $preserve -PathType Leaf){Remove-DevourCanonicalUninstallFile $preserve}
        }
        $Script:LiveRuntimeMutationEntered=$true
        Disable-AgentServiceStart
        foreach($name in $serviceNames){
            try {$null=Stop-DevourServiceAndWait -Name $name}
            catch {
$r11Caught90006=(Initialize-DevourPrimaryFailure -Failure $_)
try {
                $stopFailure=$_
                try {
                    $owned=@(Get-ServiceProcesses -Root $Root -ServiceNames @($name))
                    $r11Final90008=$null;try {Wait-InstallRootProcessesExit -Processes $owned -TimeoutSeconds 30
}catch {$r11Final90008=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {foreach($held in $owned){$held.Dispose()}} catch {Throw-DevourPrimaryFailure -Primary $r11Final90008 -Secondary $_ -Result 'FinalizerFailed'}}
                    $service=Get-Service -Name $name -ErrorAction SilentlyContinue
                    if($service){$service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(5))}
                }catch{Throw-DevourPrimaryFailure -Primary $r11Caught90006 -Secondary $_ -Result 'HandlingFailed'}
            
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90006 -Secondary $_ -Result 'HandlingFailed'}
}
            if($name -ceq $ServiceName){
                $second=@(Get-InstallRootProcesses -Root $Root -ServiceNames $serviceNames)
            }
        }
        Wait-InstallRootProcessesExit -Processes ($initial+$second) -TimeoutSeconds 30
        $remaining=@(Get-InstallRootProcesses -Root $Root -ServiceNames $serviceNames)
        if(@($remaining|Where-Object {-not$_.HasExited}).Count){throw (New-DevourInstallException -Code 'RB_CUTOVER_STOP' -ContextMessage 'Процесс Devour ещё завершает работу с драйвером или сетью Windows. Дождитесь завершения операции и запустите установщик ещё раз. Файлы программы не заменены.')}
    
}catch {$r11Final90005=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {
        foreach($held in @($initial)+@($second)+@($remaining)){if($held -is [IDisposable]){$held.Dispose()}}
    } catch {Throw-DevourPrimaryFailure -Primary $r11Final90005 -Secondary $_ -Result 'FinalizerFailed'}}
}

function Get-DevourMsiTransactionPath {
    param([string]$AttemptId=$InstallAttemptId)
    $guid=[Guid]::Empty
    # MSI supplies B ({...}); retained bridge/native commands use D. Accept
    # only those two exact presentations of the SAME nonempty UUID.
    if([string]::IsNullOrEmpty($AttemptId) -or $AttemptId -cne $AttemptId.Trim() -or
       ((-not[Guid]::TryParseExact($AttemptId,'D',[ref]$guid)) -and (-not[Guid]::TryParseExact($AttemptId,'B',[ref]$guid))) -or
       $guid -eq [Guid]::Empty){throw 'Installer transaction requires its original UUID in D or B form'}
    return Join-Path $InstallRoot ('maintenance\msi-transactions\'+$guid.ToString('D').ToLowerInvariant())
}

function Assert-DevourOwnedServiceRegistration {
    param([string]$Root=$InstallRoot)
    $image='"'+(Join-Path $Root 'DevourVpnAgent.exe')+'"'
    foreach($pair in @(@($ServiceName,''),@($AmneziaWireGuardServiceName,' --amneziawg-tunnel-helper'),@($AmneziaWireGuardReserveServiceName,' --amneziawg-tunnel-reserve-helper'))){
        $key='HKLM:\SYSTEM\CurrentControlSet\Services\'+$pair[0]
        if(-not(Test-Path -LiteralPath $key)){continue}
        $value=Get-ItemProperty -LiteralPath $key -ErrorAction Stop
        if($value.ImagePath -ine ($image+$pair[1]) -or $value.ObjectName -cne 'LocalSystem'){throw 'Foreign or conflicting service registration; no service was controlled'}
    }
}

function Save-DevourMsiTransaction {
    param($Transaction=$Script:MsiTransaction)
    $document=[ordered]@{magic='RBMSITXN1';attempt=$Transaction.Attempt;root=$InstallRoot;phase=$Transaction.Phase;
        services=$Transaction.PreviousServices;registry=$Transaction.Registry;files=$Transaction.Files.ToArray();
        baseline_client_sha256=$Transaction.BaselineClientSha256;incoming_agent_sha256=$Transaction.IncomingAgentSha256;
        launch_target_sid=$Transaction.LaunchTargetSid;setup_launches_app=[bool]$Transaction.SetupLaunchesApp;
        protection_snapshot=$(if($Transaction.PSObject.Properties['ProtectionSnapshot']){$Transaction.ProtectionSnapshot}else{$null})}
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($document|ConvertTo-Json -Depth 12 -Compress))
    if($bytes.Length -gt 262144 -or $Transaction.Files.Count -gt 128){throw 'Installer transaction bound exceeded'}
    Write-DevourPrivateBytes (Join-Path $Transaction.Directory 'transaction-v1.json') $bytes
}

function Get-DevourPartialRegistryAcl {
    # RegistryPath is our fixed HKLM product key, never a caller pattern.
    # Windows PowerShell 5.1's Registry provider mis-resolves -LiteralPath for
    # Get-Acl even when Test-Path/OpenSubKey prove that the key exists.
    return Get-Acl -Path $RegistryPath -ErrorAction Stop
}

function Assert-DevourPartialRegistryAcl {
    param([Parameter(Mandatory)][Security.AccessControl.RegistrySecurity]$Security)
    if($Security.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')){throw 'Foreign registry owner; partial repair refused'}
    foreach($rule in $Security.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        # Notify belongs to ReadKey. Match the native verifier's write mask,
        # including GenericWrite/GenericAll, while admitting our own read ACEs.
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and
           (([int]$rule.RegistryRights -band 0x500d0026) -ne 0)){throw 'Untrusted registry writer; partial repair refused'}
    }
}

function Assert-DevourPartialTupleOwnership {
    $canonical=[IO.Path]::GetFullPath((Join-Path $env:ProgramData 'DevourAgent')).TrimEnd('\')
    if([IO.Path]::GetFullPath($InstallRoot).TrimEnd('\') -ine $canonical){throw 'Partial repair requires the canonical product namespace'}
    if(Test-Path -LiteralPath $RegistryPath){
        $acl=Get-DevourPartialRegistryAcl
        Assert-DevourPartialRegistryAcl $acl
        $config=Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop
        if($config.PSObject.Properties['PipeName'] -and $config.PipeName -cne '\\.\pipe\Devour.VpnAgent.v1'){throw 'Conflicting pipe binding; partial repair refused'}
        if($config.PSObject.Properties['AllowedClientSha256'] -and $config.AllowedClientSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Conflicting client pin; partial repair refused'}
        if($config.PSObject.Properties['IdentityDirectory']){$null=Get-DevourNamespacePlan $InstallRoot $env:ProgramData '' $config.IdentityDirectory}
        if($config.PSObject.Properties['WireGuardAdapterGuid']){
            if($AdapterGuid){$expected=Get-CanonicalGuidBytes $AdapterGuid}
            else{
                # Commit/rollback starts a fresh PowerShell invocation and has
                # no Install-only AdapterGuid argument. Its authority is the
                # first protected baseline, never the current registry value.
                $isTransactionCommand=[bool](Get-Variable RollbackInstallerTransaction -ValueOnly -ErrorAction SilentlyContinue) -or
                    [bool](Get-Variable CommitInstallerTransaction -ValueOnly -ErrorAction SilentlyContinue)
                $isMaintenanceCommand=[bool](Get-Variable PrepareRollbackStateOnly -ValueOnly -ErrorAction SilentlyContinue) -or
                    [bool](Get-Variable Uninstall -ValueOnly -ErrorAction SilentlyContinue)
                if($isTransactionCommand){
                    $transaction=Read-DevourMsiTransaction
                    if(-not$transaction -or -not$transaction.Registry.Existed -or
                       -not$transaction.Registry.Values.Contains('WireGuardAdapterGuid')){throw 'Protected transaction has no previous adapter binding'}
                    $binding=$transaction.Registry.Values.WireGuardAdapterGuid
                }elseif($isMaintenanceCommand){
                    # RemoveExistingProducts has a new MSI attempt id and no
                    # Install arguments. Locate matching prior product authority;
                    # never turn an arbitrary current registry GUID into proof.
                    $binding=Get-DevourRetainedMaintenanceAdapterBinding -LiveBinding $config.WireGuardAdapterGuid
                    if(-not$binding){throw 'Protected maintenance records have no matching adapter binding'}
                }else{throw 'Adapter ownership requires its installation binding'}
                if($binding.Kind -cne 'Binary' -or $binding.Value -isnot [byte[]] -or $binding.Value.Length -ne 16 -or
                   -not@($binding.Value|Where-Object {$_ -ne 0}).Count){throw 'Protected transaction adapter binding is invalid'}
                $expected=[byte[]]$binding.Value
            }
            if($config.WireGuardAdapterGuid -isnot [byte[]] -or -not[Linq.Enumerable]::SequenceEqual([byte[]]$config.WireGuardAdapterGuid,[byte[]]$expected)){throw 'Conflicting adapter binding; partial repair refused'}
        }
    }
    $serviceKey='HKLM:\SYSTEM\CurrentControlSet\Services\'+$ServiceName
    if(Test-Path -LiteralPath $serviceKey){
        $service=Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
        $null=Get-DevourNamespacePlan $InstallRoot $env:ProgramData $service.ImagePath ''
        if($service.ObjectName -cne 'LocalSystem' -or [int]$service.Type -ne 16){throw 'Foreign service type or identity; partial repair refused'}
    }
}

function Get-DevourRetainedMaintenanceAdapterBinding {
    param($LiveBinding)
    if($LiveBinding -isnot [byte[]] -or $LiveBinding.Length -ne 16 -or -not@($LiveBinding|Where-Object {$_ -ne 0}).Count){throw 'Invalid current maintenance adapter binding'}
    $bindingMatches={param($Value)
        return $Value -is [byte[]] -and $Value.Length -eq 16 -and
            [Linq.Enumerable]::SequenceEqual([byte[]]$Value,[byte[]]$LiveBinding)
    }
    $directory=Join-Path $InstallRoot 'maintenance\msi-transactions'
    if(Test-Path -LiteralPath $directory){
        Assert-DevourPrivilegedPathChain -Path $directory
        $entries=@(Get-ChildItem -LiteralPath $directory -Directory -ErrorAction Stop)
        if($entries.Count -gt 128){throw 'Retained installer authority directory bound exceeded'}
        foreach($entry in $entries){
            $id=[Guid]::Empty
            if(-not[Guid]::TryParseExact($entry.Name,'D',[ref]$id) -or $id -eq [Guid]::Empty -or $entry.Name -cne $id.ToString('D')){continue}
            $transaction=Read-DevourMsiTransaction -AttemptId $entry.Name
            if(-not$transaction -or -not$transaction.Registry.Existed -or -not$transaction.Registry.Values.Contains('WireGuardAdapterGuid')){continue}
            $binding=$transaction.Registry.Values.WireGuardAdapterGuid
            if($binding.Kind -ceq 'Binary' -and (&$bindingMatches $binding.Value)){return $binding}
        }
    }
    # Completed/prepared receipts can outlive their transaction. Read only the
    # canonical, protected product document and require its actual agent pin;
    # this does not resume a tuple, execute an agent or mutate private state.
    $path=Get-DevourPreparedPath
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){return $null}
    $hold=Hold-DevourPrivilegedFile $path
    $r11Final90066=$null
    try{
        if((Get-Item -LiteralPath $path -ErrorAction Stop).Length -gt 131072){throw 'Prepared maintenance authority exceeds bound'}
        $text=[IO.File]::ReadAllText($path,[Text.UTF8Encoding]::new($false,$true))
        $doc=$text|ConvertFrom-Json -ErrorAction Stop
        if(($doc|ConvertTo-Json -Depth 10 -Compress) -cne $text -or $doc.magic -cnotin @('RBPREP1','RBPREP2') -or
           $doc.root -cne $InstallRoot -or $doc.phase -cnotin @('Prepared','StartFailed','Completed') -or
           $doc.agent -cne (Join-Path $InstallRoot 'DevourVpnAgent.exe') -or $doc.agent_sha256 -cnotmatch '^[a-f0-9]{64}$' -or
           $doc.values.PipeName.value -cne '\\.\pipe\Devour.VpnAgent.v1' -or $doc.values.IdentityDirectory.value -cne (Join-Path $InstallRoot 'identity') -or
           $doc.values.WireGuardTunnelType.value -cne 'Devour' -or $doc.values.WireGuardAdapterGuid.type -cne 'Binary' -or
           $doc.pins.PSObject.Properties[$doc.agent].Value -cne $doc.agent_sha256){throw 'Invalid protected prepared maintenance authority'}
        $raw=@($doc.values.WireGuardAdapterGuid.value)
        if($raw.Count -ne 16){throw 'Invalid prepared maintenance adapter binding'}
        foreach($byte in $raw){if(($byte -isnot [int] -and $byte -isnot [long]) -or $byte -lt 0 -or $byte -gt 255){throw 'Invalid prepared maintenance adapter byte'}}
        $binding=[byte[]]$raw
        if(-not(&$bindingMatches $binding)){return $null}
        $hash=(Get-FileHash -LiteralPath $doc.agent -Algorithm SHA256).Hash.ToLowerInvariant()
        $pin=$doc.agent_sha256
        if($hash -cne $pin -and $doc.magic -ceq 'RBPREP2' -and $doc.phase -ceq 'Prepared' -and $doc.previous_agent_sha256 -cmatch '^[a-f0-9]{64}$'){$pin=$doc.previous_agent_sha256}
        $agentHold=Assert-DevourPrivilegedExecutable -Path $doc.agent -ExpectedSha256 $pin
        $r11Final90067=$null
        try {return @{Kind='Binary';Value=$binding}}
        catch {$r11Final90067=(Initialize-DevourPrimaryFailure -Failure $_);throw}
        finally {
            try {$agentHold.Dispose()}
            catch {Throw-DevourPrimaryFailure -Primary $r11Final90067 -Secondary $_ -Result 'FinalizerFailed'}
        }
    }catch {$r11Final90066=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try {$hold.Dispose()}
        catch {Throw-DevourPrimaryFailure -Primary $r11Final90066 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Read-DevourMsiTransaction {
    param([string]$AttemptId=$InstallAttemptId)
    $directory=Get-DevourMsiTransactionPath -AttemptId $AttemptId
    $path=Join-Path $directory 'transaction-v1.json'
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){return $null}
    Assert-DevourPrivilegedPathChain -Path $directory
    $hold=Hold-DevourPrivilegedFile $path
    $r11Final90009=$null;try {
        if((Get-Item -LiteralPath $path).Length -gt 262144){throw 'Installer transaction bound exceeded'}
        $doc=[IO.File]::ReadAllText($path,[Text.UTF8Encoding]::new($false,$true))|ConvertFrom-Json
    
}catch {$r11Final90009=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$hold.Dispose()} catch {Throw-DevourPrimaryFailure -Primary $r11Final90009 -Secondary $_ -Result 'FinalizerFailed'}}
    if($doc.magic -cne 'RBMSITXN1' -or $doc.attempt -cne ([Guid]$AttemptId).ToString('D').ToLowerInvariant() -or
       $doc.root -cne $InstallRoot -or $doc.phase -cnotin @('Prepared','Provisioned','RollbackPending','RolledBack','Committed') -or
       $doc.incoming_agent_sha256 -cnotmatch '^[a-f0-9]{64}$' -or @($doc.files).Count -gt 128){throw 'Foreign or invalid installer transaction'}
    if($doc.registry.Existed -isnot [bool] -or $doc.services.AgentExisted -isnot [bool] -or
       $doc.services.AgentWasRunning -isnot [bool] -or
       ($doc.services.AgentExisted -and $doc.services.AgentStartType -cnotin @('Automatic','Manual','Disabled')) -or
       ($doc.baseline_client_sha256 -and $doc.baseline_client_sha256 -cnotmatch '^[a-f0-9]{64}$')){throw 'Invalid installer baseline types'}
    if($doc.services.PSObject.Properties['AgentImagePath']){
        $null=Get-DevourNamespacePlan $InstallRoot $env:ProgramData ([string]$doc.services.AgentImagePath) ''
    }
    if($doc.services.PSObject.Properties['AgentSha256'] -and $doc.services.AgentSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Invalid baseline agent pin'}
    if($doc.services.PSObject.Properties['RecoverDisabledBaseline'] -and $doc.services.RecoverDisabledBaseline -isnot [bool]){throw 'Invalid disabled-baseline recovery flag'}
    if($doc.services.PSObject.Properties['AgentConfiguration']){$null=ConvertTo-DevourOwnedServiceSnapshot $doc.services.AgentConfiguration}
    $launchSid='';$setupLaunches=$false
    if($doc.PSObject.Properties['launch_target_sid']){
        if($doc.launch_target_sid -isnot [string] -or ($doc.launch_target_sid -and $doc.launch_target_sid -cnotmatch '^(?:S-1-5-21|S-1-12-1)-[0-9]+-[0-9]+-[0-9]+-[0-9]+$')){throw 'Invalid installer launch target'}
        $launchSid=$doc.launch_target_sid
    }
    if($doc.PSObject.Properties['setup_launches_app']){if($doc.setup_launches_app -isnot [bool]){throw 'Invalid installer launch flag'};$setupLaunches=$doc.setup_launches_app}
    $registry=[pscustomobject]@{Existed=[bool]$doc.registry.Existed;Values=[ordered]@{}}
    foreach($property in $doc.registry.Values.PSObject.Properties){
        $kind=[string]$property.Value.Kind;$value=$property.Value.Value
        switch($kind){
            'Binary' {$value=[byte[]]$value}
            'MultiString' {$value=[string[]]$value}
            'DWord' {$value=[int]$value}
            'QWord' {$value=[long]$value}
            {$_ -in @('String','ExpandString')} {$value=[string]$value}
            default {throw 'Invalid registry snapshot kind'}
        }
        $registry.Values[$property.Name]=@{Kind=$kind;Value=$value}
    }
    $files=[Collections.Generic.List[object]]::new();$prefix=$InstallRoot.TrimEnd('\')+'\'
    foreach($record in @($doc.files)){
        if(-not([IO.Path]::GetFullPath($record.Path).StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) -or
           $record.Path -match '\\identity\\' -or $record.Path.StartsWith($directory+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'Invalid private rollback target'}
        if($record.Existed){
            $backup=Join-Path (Join-Path $directory 'backup') ([IO.Path]::GetFileName($record.Backup))
            if($backup -cne $record.Backup -or $record.Sha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Invalid private rollback backup'}
            $pin=Assert-DevourPrivilegedExecutable $backup $record.Sha256;$pin.Dispose()
        }
        $files.Add($record)
    }
    $transaction=[pscustomobject]@{Root=$InstallRoot;Directory=$directory;BackupDirectory=(Join-Path $directory 'backup');
        Attempt=$doc.attempt;Phase=$doc.phase;Files=$files;Registry=$registry;PreviousServices=$doc.services;
        BaselineClientSha256=[string]$doc.baseline_client_sha256;IncomingAgentSha256=$doc.incoming_agent_sha256;
        LaunchTargetSid=$launchSid;SetupLaunchesApp=$setupLaunches;Durable=$true;
        ProtectionSnapshot=$(if($doc.PSObject.Properties['protection_snapshot']){$doc.protection_snapshot}else{$null})}
    Assert-DevourProtectionSnapshot $transaction
    return $transaction
}

function Start-DevourMsiTransaction {
    $retained=Read-DevourMsiTransaction
    if($retained){
        $Script:MsiTransaction=$retained
        $Script:MsiBaselinePublished=$true
        Assert-DevourMsiMutationMarker $retained
        Assert-DevourPartialTupleOwnership
        return $retained
    }
    Assert-DevourProtectedNamespace -Root $InstallRoot -Create
    $directory=Get-DevourMsiTransactionPath;$bridge=Join-Path $directory 'bridge';$backup=Join-Path $directory 'backup'
    Assert-DevourPrivilegedPathChain -Path $bridge -CreateDirectory
    Assert-DevourPrivilegedPathChain -Path $backup -CreateDirectory
    $serviceKey='HKLM:\SYSTEM\CurrentControlSet\Services\'+$ServiceName
    $previous=Get-DevourServiceState
    if(Test-Path -LiteralPath $serviceKey){
        $service=Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop
        $plan=Get-DevourNamespacePlan $InstallRoot $env:ProgramData $service.ImagePath ''
        $previous|Add-Member NoteProperty AgentImagePath ([string]$service.ImagePath) -Force
        if($service.ObjectName -cne 'LocalSystem'){throw 'Foreign service account; transaction refused'}
        if($plan.LegacyPending){$previous.AgentWasRunning=$false;$previous.AgentStartType='Disabled'}
        else {Assert-DevourOwnedServiceRegistration}
    }
    # Minimal ownership is essential before capturing restoration authority;
    # full tuple/compatibility admission follows the durable first baseline.
    if(Test-Path -LiteralPath $RegistryPath){Assert-DevourPartialRegistryAcl (Get-DevourPartialRegistryAcl)}
    $registry=Get-RegistrySnapshot;$clientPin=''
    if($registry.Existed){
        $identity=if($registry.Values.Contains('IdentityDirectory')){[string]$registry.Values.IdentityDirectory.Value}else{''}
        $null=Get-DevourNamespacePlan $InstallRoot $env:ProgramData '' $identity
        if($registry.Values.Contains('PipeName') -and $registry.Values.PipeName.Value -cne '\\.\pipe\Devour.VpnAgent.v1'){throw 'Foreign registry binding; transaction refused'}
    }
    if($registry.Existed -and $registry.Values.Contains('AllowedClientSha256')){$clientPin=[string]$registry.Values.AllowedClientSha256.Value}
    if($clientPin -cnotmatch '^[a-f0-9]{64}$'){$clientPin='';$previous.AgentWasRunning=$false}
    if($previous.AgentExisted -and -not$plan.LegacyPending){
        $oldAgent=Join-Path $InstallRoot 'DevourVpnAgent.exe'
        if(Test-Path -LiteralPath $oldAgent -PathType Leaf){
            $oldHash=(Get-FileHash -LiteralPath $oldAgent).Hash.ToLowerInvariant()
            $oldHold=Assert-DevourPrivilegedExecutable $oldAgent $oldHash;$oldHold.Dispose()
            $previous|Add-Member NoteProperty AgentSha256 $oldHash -Force
            # A complete own tuple disabled by an earlier failed install can
            # repair itself; restart still requires fresh native safety proof.
            $previous|Add-Member NoteProperty RecoverDisabledBaseline ([bool]($clientPin -and -not$previous.AgentWasRunning -and $previous.AgentStartType -ceq 'Disabled')) -Force
        }
    }
    $pins=[ordered]@{}
    $sources=[ordered]@{'provision-agent.ps1'=$Script:ProvisionerSourcePath}
    foreach($leaf in @('devour-install-diagnostics.ps1','devour-user-account.ps1','devour-installer-native.ps1','DevourInstallerNative.dll')){
        $sources[$leaf]=Get-DevourInstallerDependencyPath $leaf
    }
    $sources['bin/devour-vpn-agent.exe']=$AgentExecutable
    foreach($file in @(Get-ChildItem -LiteralPath ([IO.Path]::GetDirectoryName($AgentExecutable)) -Filter '*.dll' -File)){$sources['bin/'+$file.Name]=$file.FullName}
    $relativeNames=[string[]]@($sources.Keys);[Array]::Sort($relativeNames,[StringComparer]::Ordinal)
    foreach($relative in $relativeNames){
        $source=$sources[$relative];$hash=(Get-FileHash -LiteralPath $source).Hash.ToLowerInvariant()
        $held=Assert-DevourPrivilegedExecutable $source $hash
        $r11Final90010=$null;try {
            $target=Join-Path $bridge $relative.Replace('/','\')
            Assert-DevourPrivilegedPathChain -Path ([IO.Path]::GetDirectoryName($target)) -CreateDirectory
            Copy-DevourProtectedFile $source $target
            $verified=Assert-DevourPrivilegedExecutable $target $hash;$verified.Dispose();$pins[$relative]=$hash
        
}catch {$r11Final90010=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$held.Dispose()} catch {Throw-DevourPrimaryFailure -Primary $r11Final90010 -Secondary $_ -Result 'FinalizerFailed'}}
    }
    $attempt=([Guid]$InstallAttemptId).ToString('D').ToLowerInvariant()
    $manifest=@('RBMSIBRIDGE1',$attempt)+@($pins.Keys|ForEach-Object {$_+"`t"+$pins[$_]})
    Write-DevourPrivateBytes (Join-Path $directory 'bridge-manifest-v1.txt') ([Text.Encoding]::ASCII.GetBytes(($manifest -join "`n")+"`n"))
    $Script:MsiTransaction=[pscustomobject]@{Root=$InstallRoot;Directory=$directory;BackupDirectory=$backup;
        Attempt=$attempt;Phase='Prepared';Files=[Collections.Generic.List[object]]::new();Registry=$registry;
        PreviousServices=$previous;BaselineClientSha256=$clientPin;IncomingAgentSha256=$pins['bin/devour-vpn-agent.exe'];
        LaunchTargetSid=$ClientSid;SetupLaunchesApp=[bool]$SetupLaunchesApp;Durable=$true}
    Save-DevourMsiTransaction
    # Distinguish this release's read-only baseline from older interrupted
    # transactions. The stop barrier removes it before the first SCM change.
    Write-DevourPrivateBytes (Join-Path $directory 'preflight-preserve-working-v092-v1') ([Text.Encoding]::ASCII.GetBytes($attempt+"`n")) $false
    $Script:MsiBaselinePublished=$true
    Assert-DevourMsiMutationMarker $Script:MsiTransaction
    Assert-DevourPartialTupleOwnership
    return $Script:MsiTransaction
}

function Test-DevourInstallNeedsSafetyCleanup {
    # A saved baseline is read-only authority, not evidence that the working
    # tuple changed. Never issue competing cleanup over unfinished native work.
    if(Get-Variable DevourNativeOperationPending -Scope Script -ValueOnly -ErrorAction SilentlyContinue){return $false}
    if(Get-Variable LiveRuntimeMutationEntered -Scope Script -ValueOnly -ErrorAction SilentlyContinue){return $true}
    $transaction=Get-Variable LiveTransaction -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if($transaction -and $transaction.Files.Count -gt 0){return $true}
    return $false
}

function Assert-DevourMsiMutationMarker {
    param($Transaction)
    $path=Join-Path $Transaction.Directory 'private-mutation-started-v1'
    $bytes=[Text.Encoding]::ASCII.GetBytes($Transaction.Attempt+"`n")
    if(Test-Path -LiteralPath $path -PathType Leaf){
        $held=Hold-DevourPrivilegedFile $path
        $r11Final90011=$null;try {if([IO.File]::ReadAllText($path,[Text.Encoding]::ASCII) -cne ($Transaction.Attempt+"`n")){throw 'Foreign installer mutation marker'}
}catch {$r11Final90011=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$held.Dispose()} catch {Throw-DevourPrimaryFailure -Primary $r11Final90011 -Secondary $_ -Result 'FinalizerFailed'}}
    }else{Write-DevourPrivateBytes $path $bytes $false}
}

function Complete-DevourMsiTransaction {
    $transaction=Read-DevourMsiTransaction
    if(-not$transaction){throw 'MSI commit has no protected transaction'}
    if($transaction.Phase -ceq 'RolledBack'){throw 'MSI cannot commit a rolled-back transaction'}
    $candidate=Join-Path $transaction.Directory 'bridge\bin\devour-vpn-agent.exe'
    Set-DevourFailureCleanupCandidate -Executable $candidate -TransactionBridge -ExpectedSha256 $transaction.IncomingAgentSha256
    try {
    $current=Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop
    $gui=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Devour\bin\Devour.exe'
    $agent=Join-Path $InstallRoot 'DevourVpnAgent.exe'
    $held=Assert-DevourPrivilegedExecutable $agent $transaction.IncomingAgentSha256;$held.Dispose()
    if($current.AllowedClientSha256 -cnotmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $gui).Hash.ToLowerInvariant() -cne $current.AllowedClientSha256 -or
       [string](Get-Service -Name $ServiceName -ErrorAction Stop).Status -cne 'Running'){throw 'MSI commit refused an incompatible or non-running tuple'}
    $transaction.Phase='Committed';Save-DevourMsiTransaction $transaction
    Write-DevourOptionalEngineResults -AttemptId $InstallAttemptId
    Write-DevourOptionalOpenVpnResult -AttemptId $InstallAttemptId
    Write-DevourCommittedInstallSuccess -AttemptId $InstallAttemptId
    # Retain the latest verified backup even beyond commit. No later MSI
    # commit failure or interrupted completion may lose rollback authority.
    # A future successful transaction may reap older Committed backups.
    }catch{
$r11Caught90012=(Initialize-DevourPrimaryFailure -Failure $_)
try {$null=Invoke-DevourFailedInstallSafetyCleanup -Failure $_;throw
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90012 -Secondary $_ -Result 'HandlingFailed'}
}
}

function Undo-DevourMsiTransaction {
    Set-DevourInstallFailureStep -Step 'RollbackNativeAdmission'
    Wait-DevourPendingNativeCommands
    Set-DevourInstallFailureStep -Step 'RollbackReadTransaction'
    $transaction=Read-DevourMsiTransaction
    if(-not$transaction){return}
    try {
    if($transaction.Phase -ceq 'RolledBack'){Write-DevourMsiRollbackLog $transaction;return}
    $candidate=Join-Path $transaction.Directory 'bridge\bin\devour-vpn-agent.exe'
    Set-DevourInstallFailureStep -Step 'RollbackRecoveryCandidate'
    Set-DevourFailureCleanupCandidate -Executable $candidate -TransactionBridge -ExpectedSha256 $transaction.IncomingAgentSha256
    $failure=[IO.IOException]::new('Windows Installer rolled back the provisioning transaction')
    Set-DevourInstallFailureStep -Step 'RollbackStopAndGuardCleanup'
    $safety=Invoke-DevourFailedInstallSafetyCleanup -Failure $failure
    if(-not$safety.Stopped){throw 'MSI rollback could not stop owned runtime; protected backup retained. Restart Windows, then run this installer again.'}
    $Script:LiveTransaction=$null
    $restoreProblems=[Collections.Generic.List[object]]::new()
    Set-DevourInstallFailureStep -Step 'RollbackPrivateFiles'
    $r11Final90068=$null
    try {
    for($index=$transaction.Files.Count-1;$index -ge 0;$index--){
        $record=$transaction.Files[$index]
        try {
        if($record.Existed){
            Copy-DevourProtectedFile $record.Backup $record.Path
            $acl=Get-Acl -LiteralPath $record.Path;$acl.SetSecurityDescriptorSddlForm($record.Sddl);Set-Acl -LiteralPath $record.Path -AclObject $acl
        }elseif(Test-Path -LiteralPath $record.Path -PathType Leaf){Remove-Item -LiteralPath $record.Path -Force -ErrorAction Stop}
        }catch {
            $r11Caught90069=(Initialize-DevourPrimaryFailure -Failure $_)
            try {$restoreProblems.Add($r11Caught90069)}
            catch {Throw-DevourPrimaryFailure -Primary $r11Caught90069 -Secondary $_ -Result 'HandlingFailed'}
        }
    }
    # An independent WFP failure or a locked file cannot skip restoration of
    # the remaining private authority. The stop barrier still gates writes.
    Set-DevourInstallFailureStep -Step 'RollbackRegistry'
    try {Restore-RegistrySnapshot $transaction.Registry}
    catch {
        $r11Caught90070=(Initialize-DevourPrimaryFailure -Failure $_)
        try {$restoreProblems.Add($r11Caught90070)}
        catch {Throw-DevourPrimaryFailure -Primary $r11Caught90070 -Secondary $_ -Result 'HandlingFailed'}
    }
    Set-DevourInstallFailureStep -Step 'RollbackProtectionState'
    try {Restore-DevourProtectionSnapshot $transaction}
    catch {
        $r11Caught90071=(Initialize-DevourPrimaryFailure -Failure $_)
        try {$restoreProblems.Add($r11Caught90071)}
        catch {Throw-DevourPrimaryFailure -Primary $r11Caught90071 -Secondary $_ -Result 'HandlingFailed'}
    }
    if(-not$restoreProblems.Count -and $transaction.PSObject.Properties['ProtectionSnapshot'] -and $null -ne $transaction.ProtectionSnapshot -and
       $transaction.PreviousServices.PSObject.Properties['AgentExisted'] -and $transaction.PreviousServices.AgentExisted){
        # Restoring exact old bytes can also restore an interrupted protected
        # maintenance intent. Finish that authenticated intent with the pinned
        # incoming helper BEFORE asking whether the old service may restart.
        Set-DevourInstallFailureStep -Step 'RollbackRestoredBaselineMaintenance'
        try {Invoke-DevourRestoredBaselineMaintenance}
        catch {
            $r11Caught90072=(Initialize-DevourPrimaryFailure -Failure $_)
            try {$restoreProblems.Add($r11Caught90072)}
            catch {Throw-DevourPrimaryFailure -Primary $r11Caught90072 -Secondary $_ -Result 'HandlingFailed'}
        }
    }
    }catch {$r11Final90068=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try {
            # Use the pinned incoming bridge even after an unsuccessful restore.
            Set-DevourInstallFailureStep -Step 'RollbackOwnedGuardVerification'
            try {Invoke-OwnedWfpCleanup -LegacyNamespace -IncludeNrpt -PreparedExecutable $candidate -ExpectedSha256 $transaction.IncomingAgentSha256 -RecoverableProbe}
            catch {
                $r11Caught90073=(Initialize-DevourPrimaryFailure -Failure $_)
                try {$restoreProblems.Add($r11Caught90073)}
                catch {Throw-DevourPrimaryFailure -Primary $r11Caught90073 -Secondary $_ -Result 'HandlingFailed'}
            }
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final90068 -Secondary $_ -Result 'FinalizerFailed'}
    }
    if($restoreProblems.Count){throw (New-DevourInstallException -SourceFailure $restoreProblems[0] -RollbackResult 'Incomplete' -SecondaryResult 'RollbackFailed' -ContextMessage 'MSI rollback attempted every private file, registry and protection restore, and independently attempted Devour-owned guard removal. Protected backups are retained for repair.')}
    # Restore private authority even if MSI could not put back its public GUI.
    # A mismatched GUI may prevent restart, but must never strand NEW receipts,
    # intents or identity protection bytes over the OLD executable baseline.
    $gui=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Devour\bin\Devour.exe'
    Set-DevourInstallFailureStep -Step 'RollbackPreviousClient'
    if($transaction.BaselineClientSha256 -and ((Get-FileHash -LiteralPath $gui).Hash.ToLowerInvariant() -cne $transaction.BaselineClientSha256)){
        throw 'MSI rollback restored private authority, but the previous client is still unavailable; owned guards cleared and the service remains stopped for repair'
    }
    Set-DevourInstallFailureStep -Step 'RollbackServiceRestore'
    try {Restore-AgentServices -PreviousServices $transaction.PreviousServices}
    catch {
$r11Caught90014=(Initialize-DevourPrimaryFailure -Failure $_)
try {$null=Invoke-DevourFailedInstallSafetyCleanup -Failure $_;throw
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90014 -Secondary $_ -Result 'HandlingFailed'}
}
    $transaction.Phase='RolledBack';Save-DevourMsiTransaction $transaction
    Write-DevourMsiRollbackLog $transaction
    }catch{
$r11Caught90013=(Initialize-DevourPrimaryFailure -Failure $_)
try {
        $rollbackFailure=$_
        Write-DevourMsiRollbackLog $transaction -Result Incomplete -Failure $rollbackFailure
        # The rollback process has its own PowerShell scope. Reuse the first
        # protected terminal cause, and never let its default NotAttempted
        # overwrite the actual failed compensation recorded above.
        try {$rollbackFailure=Get-DevourFirstInstallFailure -ErrorRecord $rollbackFailure -AttemptId $InstallAttemptId -DefaultCode 'RB_INSTALL_FAILED'}catch{}
        throw (New-DevourInstallException -SourceFailure $rollbackFailure -RollbackResult 'Incomplete' -SecondaryResult 'RollbackFailed' -ContextMessage 'MSI rollback incomplete; the precise restore refusal is retained in the protected attempt log.')
    
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90013 -Secondary $_ -Result 'HandlingFailed'}
}
}

function Write-DevourMsiRollbackLog {
    param($Transaction,[ValidateSet('Restored','Incomplete')][string]$Result='Restored',$Failure)
    # Reporting follows confirmed compensation. It never changes the cleanup
    # outcome or replaces the immutable first terminal code/reason pair.
    try {
        $confirmed=Read-DevourMsiTransaction
        if(-not$confirmed -or ($Result -ceq 'Restored' -and ($confirmed.Phase -cne 'RolledBack' -or $Transaction.Phase -cne 'RolledBack')) -or
           $confirmed.Attempt -cne $Transaction.Attempt -or
           $Transaction.Attempt -cne ([Guid]$InstallAttemptId).ToString('D').ToLowerInvariant()){throw 'Rollback transaction was not confirmed'}
        $attempt=Read-DevourInstallAttempt -AttemptId $Transaction.Attempt
        if(-not$attempt){throw 'Rollback attempt record is missing'}
        Initialize-DevourInstallLogNative
        if($attempt.State -ceq 'PENDING'){
            $terminalRecord='{"magic":"RBINSTALLRESULT1","state":"TERMINAL","code":"RB_INSTALL_FAILED","bootstrap_reason":0}'
            [void][DevourInstallLogNative]::Freeze($Transaction.Attempt,$terminalRecord)
            $attempt=Read-DevourInstallAttempt -AttemptId $Transaction.Attempt
        }
        if(-not$attempt -or $attempt.State -cne 'TERMINAL'){throw 'Rollback terminal record was not confirmed'}
        if($Failure){
            $origin=Get-DevourPrimaryOrigin $Failure
            $details=[ordered]@{operation='RestorePreviousInstallation';exception_type=$origin.GetType().FullName;message=(Protect-DevourInstallFailureText -Text $origin.Message -Limit 384)}
            # This is the rollback invocation's concrete failure, not its
            # immutable earlier provisioning cause from another process.
            try{
                $observed=$origin.Data['DevourFailureDetailsV1']|ConvertFrom-Json -ErrorAction Stop
                foreach($field in @('step','source_file','function')){
                    if($observed.PSObject.Properties[$field] -and $observed.$field -is [string] -and $observed.$field -cmatch '^[A-Za-z0-9_.-]{1,80}$'){$details[$field]=$observed.$field}
                }
                if($observed.PSObject.Properties['source_line'] -and ($observed.source_line -is [int] -or $observed.source_line -is [long]) -and $observed.source_line -ge 0){$details.source_line=$observed.source_line}
            }catch{}
            $native=Get-DevourIoWin32 $Failure;if($native){$details['win32_error']=$native}
            $record=[ordered]@{magic='RBINSTALLAUX1';failure_cleanup_details=$details}|ConvertTo-Json -Compress -Depth 4
            [void][DevourInstallLogNative]::Append($Transaction.Attempt,$record)
        }
        [void][DevourInstallLogNative]::Append($Transaction.Attempt,('{"magic":"RBINSTALLAUX1","rollback_result":"'+$Result+'"}'))
    }catch{
$r11Caught90015=(Initialize-DevourPrimaryFailure -Failure $_)
try {
        # Logging must never turn a successful compensation into a new failure.
        try{[Console]::Error.WriteLine('MSI rollback completed; protected rollback-result reporting was unavailable.')}catch{}
    
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90015 -Secondary $_ -Result 'HandlingFailed'}
}
}

function Start-LiveTransaction {
    param([string] $Root)

    if($DeferTransactionCommit){
        if(-not(Get-Variable MsiTransaction -Scope Script -ValueOnly -ErrorAction SilentlyContinue)){$null=Start-DevourMsiTransaction}
        $script:LiveTransaction=$Script:MsiTransaction
        return $script:LiveTransaction
    }

    $backup = Join-Path $Root ('.provision-backup-' + [Guid]::NewGuid().ToString('N'))
    Assert-DevourPrivilegedPathChain -Path $backup -CreateDirectory
    try {
        $registry = Get-RegistrySnapshot
    }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught14=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue
        throw
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught14 -Secondary $_ -Result 'HandlingFailed'}
    }
    $script:LiveTransaction = [pscustomobject]@{
        Root = $Root
        BackupDirectory = $backup
        Files = [Collections.Generic.List[object]]::new()
        Registry = $registry
    }
    return $script:LiveTransaction
}

function Backup-LiveFile {
    param([string] $Path)

    $transaction = $script:LiveTransaction
    if (-not $transaction) {
        return
    }
    $fullPath = [IO.Path]::GetFullPath($Path)
    if($transaction.PSObject.Properties['Durable'] -and $transaction.Durable -and
       (-not$fullPath.StartsWith($InstallRoot.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or
        $fullPath -match '\\identity\\' -or $fullPath.StartsWith($transaction.Directory+'\',[StringComparison]::OrdinalIgnoreCase))){throw 'Invalid private transaction backup target'}
    foreach ($record in $transaction.Files) {
        if ([string]::Equals($record.Path, $fullPath,
                [StringComparison]::OrdinalIgnoreCase)) {
            return
        }
    }
    $existed = Test-Path -LiteralPath $fullPath -PathType Leaf
    $copy = $null
    $sddl = $null
    if ($existed) {
        $copy = Join-Path $transaction.BackupDirectory `
            ('{0:D4}-{1}' -f $transaction.Files.Count, [IO.Path]::GetFileName($fullPath))
        Copy-DevourProtectedFile $fullPath $copy
        $sddl = (Get-Acl -LiteralPath $fullPath).Sddl
    }
    $transaction.Files.Add([pscustomobject]@{
            Path = $fullPath; Existed = $existed; Backup = $copy; Sddl = $sddl;
            Sha256 = $(if($existed){(Get-FileHash -LiteralPath $copy).Hash.ToLowerInvariant()}else{''}) })
    if($transaction.PSObject.Properties['Durable'] -and $transaction.Durable){Save-DevourMsiTransaction $transaction}
}

function Get-DevourProtectionSnapshotFiles {
    param($Transaction)
    # This exception to identity exclusion is a fixed TWO-file compatibility
    # snapshot. Device keys, credentials, profiles, enrollment and all other
    # identity state remain outside installer rollback authority.
    foreach($leaf in @('protection-state-v2.dpapi','protection-floor-v2.dpapi')){
        [pscustomobject]@{Leaf=$leaf;Path=(Join-Path $InstallRoot ('identity\protection-v2\'+$leaf));
            Backup=(Join-Path $Transaction.BackupDirectory ('protection-'+$leaf))}
    }
}

function Assert-DevourProtectionSnapshot {
    param($Transaction)
    if(-not$Transaction.PSObject.Properties['ProtectionSnapshot'] -or $null -eq $Transaction.ProtectionSnapshot){return}
    $snapshot=$Transaction.ProtectionSnapshot
    if($snapshot.magic -cne 'RBPROTECTIONBACKUP1' -or @($snapshot.files).Count -ne 2){throw 'Invalid protection compatibility snapshot'}
    $specs=@(Get-DevourProtectionSnapshotFiles $Transaction)
    for($index=0;$index -lt $specs.Count;$index++){
        $record=$snapshot.files[$index];$spec=$specs[$index]
        if($record.Leaf -cne $spec.Leaf -or $record.Existed -isnot [bool] -or $record.Sddl -isnot [string]){throw 'Invalid protection compatibility snapshot leaf'}
        if($record.Existed){
            if($record.Sha256 -cnotmatch '^[a-f0-9]{64}$' -or -not$record.Sddl -or $record.Sddl.Length -gt 8192){throw 'Invalid protection compatibility snapshot pin or ACL'}
            $held=Assert-DevourPrivilegedExecutable $spec.Backup $record.Sha256
            $r11Final90016=$null;try {if((Get-Item -LiteralPath $spec.Backup -ErrorAction Stop).Length -gt 16384){throw 'Protection compatibility snapshot exceeds its bound'}
}catch {$r11Final90016=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$held.Dispose()} catch {Throw-DevourPrimaryFailure -Primary $r11Final90016 -Secondary $_ -Result 'FinalizerFailed'}}
        }elseif($record.Sha256 -cne '' -or $record.Sddl -cne ''){throw 'Absent protection compatibility leaf has unexpected authority'}
    }
}

function Backup-DevourProtectionSnapshot {
    param($Transaction=$Script:LiveTransaction)
    if(-not$Transaction){return}
    if($Transaction.PSObject.Properties['ProtectionSnapshot'] -and $null -ne $Transaction.ProtectionSnapshot){
        Assert-DevourProtectionSnapshot $Transaction
        return
    }
    $running=Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if($running -and [string]$running.Status -cne 'Stopped'){throw 'Protection compatibility snapshot requires the owned agent to be stopped'}
    $records=[Collections.Generic.List[object]]::new()
    foreach($spec in @(Get-DevourProtectionSnapshotFiles $Transaction)){
        $existed=Test-Path -LiteralPath $spec.Path -PathType Leaf
        $pin='';$sddl=''
        if($existed){
            $held=Hold-DevourPrivilegedFile $spec.Path
            $r11Final90017=$null;try {
                if((Get-Item -LiteralPath $spec.Path -ErrorAction Stop).Length -gt 16384){throw 'Protection compatibility leaf exceeds its bound'}
                $sddl=(Get-Acl -LiteralPath $spec.Path -ErrorAction Stop).Sddl
                Copy-DevourProtectedFile $spec.Path $spec.Backup
                $pin=(Get-FileHash -LiteralPath $spec.Backup -Algorithm SHA256).Hash.ToLowerInvariant()
            
}catch {$r11Final90017=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$held.Dispose()} catch {Throw-DevourPrimaryFailure -Primary $r11Final90017 -Secondary $_ -Result 'FinalizerFailed'}}
        }elseif(Test-Path -LiteralPath $spec.Path){throw 'Protection compatibility leaf is not a private regular file'}
        $records.Add([pscustomobject]@{Leaf=$spec.Leaf;Existed=[bool]$existed;Sha256=$pin;Sddl=$sddl})
    }
    $Transaction|Add-Member NoteProperty ProtectionSnapshot ([pscustomobject]@{magic='RBPROTECTIONBACKUP1';files=$records.ToArray()}) -Force
    Assert-DevourProtectionSnapshot $Transaction
    # Flush both original opaque blobs/pins before maintenance or the incoming
    # agent can migrate the machine-wide mode/schema. A resumed deferred pass
    # reuses this first snapshot rather than backing up already-new state.
    if($Transaction.PSObject.Properties['Durable'] -and $Transaction.Durable){Save-DevourMsiTransaction $Transaction}
}

function Restore-DevourProtectionSnapshot {
    param($Transaction)
    if(-not$Transaction -or -not$Transaction.PSObject.Properties['ProtectionSnapshot'] -or $null -eq $Transaction.ProtectionSnapshot){return}
    Assert-DevourProtectionSnapshot $Transaction
    $running=Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if($running -and [string]$running.Status -cne 'Stopped'){throw 'Protection compatibility restore requires the failed agent to be stopped'}
    $specs=@(Get-DevourProtectionSnapshotFiles $Transaction)
    for($index=0;$index -lt $specs.Count;$index++){
        $spec=$specs[$index];$record=$Transaction.ProtectionSnapshot.files[$index]
        if($record.Existed){
            Copy-DevourProtectedFile $spec.Backup $spec.Path
            $acl=Get-Acl -LiteralPath $spec.Path -ErrorAction Stop
            $acl.SetSecurityDescriptorSddlForm($record.Sddl)
            Set-Acl -LiteralPath $spec.Path -AclObject $acl -ErrorAction Stop
            $held=Assert-DevourPrivilegedExecutable $spec.Path $record.Sha256;$held.Dispose()
        }elseif(Test-Path -LiteralPath $spec.Path){
            # Only these known leaves created by this attempt may be removed.
            # Refuse reparse/foreign ACL targets before deleting anything.
            $held=Hold-DevourPrivilegedFile $spec.Path;$held.Dispose()
            Remove-Item -LiteralPath $spec.Path -Force -ErrorAction Stop
        }
    }
}

function Get-RegistrySnapshot {
    if (-not (Test-Path -LiteralPath $RegistryPath)) {
        return [pscustomobject]@{ Existed = $false; Values = [ordered]@{} }
    }
    $key = Get-Item -LiteralPath $RegistryPath
    $values = [ordered]@{}
    foreach ($name in $key.GetValueNames()) {
        $values[$name] = @{
            Kind = $key.GetValueKind($name).ToString()
            Value = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
        }
    }
    return [pscustomobject]@{ Existed = $true; Values = $values }
}

function Restore-RegistrySnapshot {
    param($Snapshot)

    # Adapter ownership records prove that an adapter was created; they follow
    # the adapters, not the configuration, and are never rolled back.
    $preserved = @('OpenVpnAdapterGuid', 'OpenVpnLanAdapterGuid')
    if (Test-Path -LiteralPath $RegistryPath) {
        $key = Get-Item -LiteralPath $RegistryPath
        foreach ($name in @($key.GetValueNames())) {
            if ($preserved -ccontains $name -or $Snapshot.Values.Contains($name)) {
                continue
            }
            Remove-ItemProperty -LiteralPath $RegistryPath -Name $name -ErrorAction Stop
        }
    }
    elseif ($Snapshot.Existed) {
        New-Item -Path $RegistryPath -Force | Out-Null
    }
    foreach ($entry in $Snapshot.Values.GetEnumerator()) {
        if ($preserved -ccontains $entry.Key) {
            continue
        }
        New-ItemProperty -LiteralPath $RegistryPath -Name $entry.Key `
            -PropertyType $entry.Value.Kind -Value $entry.Value.Value `
            -Force | Out-Null
    }
    if (-not $Snapshot.Existed -and (Test-Path -LiteralPath $RegistryPath) -and
        @((Get-Item -LiteralPath $RegistryPath).GetValueNames()).Count -eq 0) {
        Remove-Item -LiteralPath $RegistryPath -Force
    }
}

# Runs only after the commit point, outside the transaction and its undo:
# removing the backup is cleanup. A failure (for example a scanner holding a
# file) is reported and leaves the committed installation as it is.
function Complete-LiveTransaction {
    $transaction = $script:LiveTransaction
    $script:LiveTransaction = $null
    if($transaction -and $transaction.PSObject.Properties['Durable'] -and $transaction.Durable){
        $transaction.Phase='Provisioned';Save-DevourMsiTransaction $transaction
        return
    }
    if (-not $transaction -or
        -not (Test-Path -LiteralPath $transaction.BackupDirectory)) {
        return
    }
    try {
        Remove-Item -LiteralPath $transaction.BackupDirectory -Recurse -Force `
            -ErrorAction Stop
    }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught15=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        Write-Warning "Provisioning succeeded, but the backup of the previous files could not be removed: $($_.Exception.Message) Remove '$($transaction.BackupDirectory)' later." -WarningAction Continue
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught15 -Secondary $_ -Result 'HandlingFailed'}
    }
}

# Recovery restarts only the main agent. The AWG helper is never started
# directly: it is demand-started by the agent for a connect, its DPAPI session
# record is cleared when it stops, and a direct start without that record
# fails by design. Rollback success therefore never depends on the helper.
# Post-commit: the agent that no longer uses OpenVPN is Running. Destructive
# adapter removal happens only now, so a pre-commit rollback never meets an
# OpenVPN-enabled configuration whose owned adapters are already gone. Each
# ownership record is removed only after its adapter is gone; a failure is a
# warning with a pending cleanup, never an undo of the committed install.
function Remove-DisabledOpenVpnAdapters {
    try {
        Remove-OpenVpnAdapters
    }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught16=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        Write-Warning "OpenVPN is disabled and the new agent is running, but removing the Devour-owned OpenVPN adapters failed: $($_.Exception.Message) Their ownership records were kept; re-run provisioning or uninstall to finish the cleanup." -WarningAction Continue
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught16 -Secondary $_ -Result 'HandlingFailed'}
    }
}

# Cleanup of the opt-in downloaded WireGuardNT candidate in %TEMP%. Warning
# only: it must neither fail a committed install nor replace an earlier
# provisioning or rollback error.
function Remove-TemporaryWireGuardCandidate {
    param($Plan)

    if (-not $Plan -or -not $Plan.Temporary) {
        return
    }
    try {
        if (Test-Path -LiteralPath $Plan.Source -PathType Leaf) {
            Remove-Item -LiteralPath $Plan.Source -Force -ErrorAction Stop
        }
    }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught17=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        Write-Warning "The temporary WireGuardNT download '$($Plan.Source)' could not be removed: $($_.Exception.Message)" -WarningAction Continue
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught17 -Secondary $_ -Result 'HandlingFailed'}
    }
}

function Invoke-DevourScCommand {
    param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments)
    $result=Invoke-DevourBoundedCommand -Executable (Join-Path ([Environment]::SystemDirectory) 'sc.exe') -Arguments $Arguments
    $script:LASTEXITCODE=$result.ExitCode
    return $result.Output
}

function Set-DevourOwnedServiceRegistration {
    param([string]$AgentTarget)
    $service=Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    $action=if($service){'config'}else{'create'}
    $configuration=$null
    if($service -and $ServiceName -ceq 'DevourVpnAgent'){
        $registration=Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$ServiceName) -ErrorAction Stop
        $configuration=Get-DevourOwnedServiceConfiguration
        if($registration.ImagePath -ieq ('"'+$AgentTarget+'"') -and $registration.ObjectName -ceq 'LocalSystem' -and
           [string]$service.StartType -ceq 'Disabled' -and $configuration -and
           ($configuration.Dependencies -join '/') -ieq 'BFE/Nsi/Tcpip'){
            $action=''
        }
    }
    if($action){
        $null=Invoke-DevourScCommand $action $ServiceName 'binPath=' ('"'+$AgentTarget+'"') 'start=' 'disabled' 'obj=' 'LocalSystem' 'depend=' 'BFE/Nsi/Tcpip'
        if($LASTEXITCODE -ne 0){throw ('Owned service '+$action+' refused; Win32='+$LASTEXITCODE)}
    }
    if(-not $configuration -or $configuration.ResetPeriod -ne 3600 -or $configuration.RebootMessage -or $configuration.Command -or
       ($configuration.ActionTypes -join ',') -cne '1,1,1' -or ($configuration.ActionDelays -join ',') -cne '2000,5000,10000' -or
       -not $configuration.FailureOnNonCrash){
        Set-AgentServiceRecovery -Name $ServiceName
    }
}

function Get-DevourBaselineInspectionContext {
    param([string]$Output)
    # Diagnostics cannot grant restart authority. Only fixed enum identifiers
    # and bounded numeric fields are projected; never paths or record bodies.
    if(-not$Output -or $Output.Length -gt 32768){return ''}
    $objects=@('complete','network-primary','network-awg-reserve','network-hysteria','network-hysteria-reserve','network-xray','network-xray-reserve','network-openvpn','network-openvpn-lan','awg-primary','awg-reserve','hysteria-primary-adapter','hysteria-reserve-adapter','xray-primary-adapter','xray-reserve-adapter','awg-primary-adapter','awg-reserve-adapter','bootstrap-protection-release','inspection')
    $operations=@('complete','journal-snapshot','private-root-initialization','phase-lock-read','phase-record-read','phase-floor-read','phase-decode','adapter-absence','bootstrap-release-admission','inspection')
    $format={param($Record)
        if(-not$Record -or -not$Record.PSObject.Properties['object'] -or -not$Record.PSObject.Properties['operation'] -or
           $objects -cnotcontains $Record.object -or $operations -cnotcontains $Record.operation){return ''}
        foreach($field in @('store_error','stage','win32_error')){
            if(-not$Record.PSObject.Properties[$field] -or ($Record.$field -isnot [int] -and $Record.$field -isnot [long]) -or $Record.$field -lt 0 -or $Record.$field -gt [uint32]::MaxValue){return ''}
        }
        return ('object='+$Record.object+'; operation='+$Record.operation+'; store='+$Record.store_error+'; stage='+$Record.stage+'; win32='+$Record.win32_error)
    }
    $parts=[Collections.Generic.List[string]]::new()
    $lines=@($Output -split "`r?`n");if($lines.Count -gt 128){return ''}
    $details=@($lines|Where-Object {$_.StartsWith('RB_BOOT_DETAIL1 ',[StringComparison]::Ordinal)})
    if($details.Count -eq 1 -and $details[0].Length -le 1024){
        try{$detail=&$format ($details[0].Substring(16)|ConvertFrom-Json -ErrorAction Stop);if($detail){$parts.Add($detail)}}catch{}
    }
    $inspection=@($lines|Where-Object {$_.StartsWith('RB_RUNTIME_INSPECTION1 ',[StringComparison]::Ordinal)})
    if($inspection.Count -eq 1){
        try{
            $record=$inspection[0].Substring(23)|ConvertFrom-Json -ErrorAction Stop
            foreach($field in @('system','namespace_valid','scope_receipts_valid','safe_baseline_restart')){
                if($record.PSObject.Properties[$field] -and $record.$field -is [bool] -and -not$record.$field){$parts.Add($field+'=false')}
            }
            if($record.PSObject.Properties['protection_reason'] -and ($record.protection_reason -is [int] -or $record.protection_reason -is [long]) -and $record.protection_reason -ge 1 -and $record.protection_reason -le 15){$parts.Add('protection_reason='+$record.protection_reason)}
            if($record.PSObject.Properties['observations'] -and @($record.observations).Count -le 25){
                foreach($observation in @($record.observations)){
                    if(-not$observation -or -not$observation.PSObject.Properties['state'] -or ($observation.state -isnot [int] -and $observation.state -isnot [long]) -or $observation.state -notin @(1,2)){continue}
                    $summary=&$format $observation
                    if($summary -and -not$parts.Contains($summary)){$parts.Add($summary)}
                    if($parts.Count -ge 8){break}
                }
            }
        }catch{}
    }
    return Protect-DevourInstallFailureText -Text ($parts -join '; ') -Limit 300
}

function Get-DevourOwnedAdapterRetirementProof {
    param($Check)
    # Exit 12/24 alone is never recovery authority. The pinned incoming agent
    # must independently prove the complete authenticated namespace and a
    # clean NoBlocking baseline, with only its fixed userspace slot awaiting
    # PnP retirement. Never infer ownership from an alias or ERROR_BUSY alone.
    try {
        if(-not$Check -or $Check.ExitCode -notin @(0,12) -or $Check.Output -isnot [string] -or $Check.Output.Length -gt 32768){return $null}
        $lines=@($Check.Output -split "`r?`n")
        if($lines.Count -gt 128){return $null}
        $lines=@($lines|Where-Object {$_.StartsWith('RB_RUNTIME_INSPECTION1 ',[StringComparison]::Ordinal)})
        if($lines.Count -ne 1){return $null}
        $json=$lines[0].Substring(23)
        $proof=$json|ConvertFrom-Json -ErrorAction Stop
        foreach($field in @('read_only','system','namespace_valid','scope_receipts_valid')){
            if([regex]::Matches($json,('"'+$field+'"\s*:')).Count -ne 1 -or -not$proof.PSObject.Properties[$field] -or $proof.$field -isnot [bool] -or -not$proof.$field){return $null}
        }
        foreach($field in @('network_mutations','service_starts','protection_reason','protection_mode','protection_phase')){
            if([regex]::Matches($json,('"'+$field+'"\s*:')).Count -ne 1 -or -not$proof.PSObject.Properties[$field] -or
               ($proof.$field -isnot [int] -and $proof.$field -isnot [long]) -or $proof.$field -lt 0 -or $proof.$field -gt [uint32]::MaxValue){return $null}
        }
        if($proof.network_mutations -ne 0 -or $proof.service_starts -ne 0 -or $proof.protection_reason -ne 0 -or
           -not(($proof.protection_mode -eq 4 -and $proof.protection_phase -eq 1) -or ($proof.protection_mode -eq 0 -and $proof.protection_phase -eq 0))){return $null}
        $expected=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach($object in @('network-primary','network-awg-reserve','network-hysteria','network-hysteria-reserve','network-xray','network-xray-reserve','network-openvpn','network-openvpn-lan')){[void]$expected.Add($object+':journal-snapshot')}
        foreach($object in @('awg-primary','awg-reserve')){foreach($operation in @('private-root-initialization','phase-lock-read','phase-record-read','phase-floor-read','phase-decode')){[void]$expected.Add($object+':'+$operation)}}
        $userspace=@('hysteria-primary-adapter','hysteria-reserve-adapter','xray-primary-adapter','xray-reserve-adapter')
        foreach($object in ($userspace+@('awg-primary-adapter','awg-reserve-adapter'))){[void]$expected.Add($object+':adapter-absence')}
        [void]$expected.Add('bootstrap-protection-release:bootstrap-release-admission')
        if(-not$proof.PSObject.Properties['observations'] -or [regex]::Matches($json,'"observations"\s*:').Count -ne 1 -or @($proof.observations).Count -ne 25){return $null}
        $debt=@()
        foreach($observation in @($proof.observations)){
            if(-not$observation -or $observation.object -isnot [string] -or $observation.operation -isnot [string] -or
               -not$expected.Remove($observation.object+':'+$observation.operation)){return $null}
            foreach($field in @('state','store_error','stage','win32_error')){
                if(-not$observation.PSObject.Properties[$field] -or ($observation.$field -isnot [int] -and $observation.$field -isnot [long]) -or
                   $observation.$field -lt 0 -or $observation.$field -gt [uint32]::MaxValue){return $null}
            }
            if($observation.state -eq 0){continue}
            if($userspace -cnotcontains $observation.object -or $observation.operation -cne 'adapter-absence' -or
               $observation.state -ne 1 -or $observation.store_error -ne 4 -or $observation.stage -ne 27 -or $observation.win32_error -ne 170){return $null}
            $debt+= $observation
        }
        if($expected.Count -ne 0){return $null}
        if($debt.Count){
            foreach($field in @('owned_adapter_retirement_debt','owned_adapter_retirement_restart_safe')){
                if([regex]::Matches($json,('"'+$field+'"\s*:')).Count -ne 1 -or -not$proof.PSObject.Properties[$field] -or $proof.$field -isnot [bool] -or -not$proof.$field){return $null}
            }
        }elseif($Check.ExitCode -ne 0 -or -not$proof.PSObject.Properties['predicted_success'] -or $proof.predicted_success -isnot [bool] -or -not$proof.predicted_success -or
                -not$proof.PSObject.Properties['safe_baseline_restart'] -or $proof.safe_baseline_restart -isnot [bool] -or -not$proof.safe_baseline_restart){return $null}
        return [pscustomobject]@{Document=$proof;HasOwnedDebt=($debt.Count -gt 0);Objects=@($debt|ForEach-Object {$_.object})}
    }catch{return $null}
}

function Invoke-DevourBaselineInspection {
    param([Parameter(Mandatory)][string]$Executable)
    # Three bounded read-only samples allow the normal PnP completion race to
    # settle. A malformed/foreign refusal is never retried as owned debt.
    for($attempt=0;$attempt -lt 3;$attempt++){
        $check=Invoke-DevourBoundedCommand $Executable @('--inspect-runtime-recovery-readonly') 30
        $proof=Get-DevourOwnedAdapterRetirementProof $check
        if($check.ExitCode -eq 0 -and (-not$proof -or -not$proof.HasOwnedDebt)){return $check}
        if(-not$proof -or -not$proof.HasOwnedDebt -or $attempt -eq 2){return $check}
        Start-Sleep -Milliseconds (250*($attempt+1))
    }
}

function Write-DevourOwnedAdapterRetirementDebt {
    param([Parameter(Mandatory)]$Proof,[Parameter(Mandatory)][ValidateSet('IncomingMaintenance','RollbackBaseline')][string]$Stage)
    if(-not$Proof.HasOwnedDebt){return}
    $record=[ordered]@{magic='RBOWNEDADAPTERDEBT1';stage=$Stage;objects=@($Proof.Objects);operation='adapter-absence';store_error=4;native_stage=27;win32_error=170;records_retained=$true}
    $json=$record|ConvertTo-Json -Compress -Depth 3
    [Console]::Out.WriteLine('RB_OWNED_ADAPTER_DEBT1 '+$json)
    # Journal/ownership bytes are deliberately retained; this auxiliary record
    # merely explains why bounded owned retirement did not block the upgrade.
    $id=Get-Variable DevourAttemptId -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if($id){
        try {
            Initialize-DevourInstallLogNative
            if(-not[DevourInstallLogNative]::Append($id,('{"magic":"RBINSTALLAUX1","owned_adapter_retirement_debt":'+$json+'}'))){
                Write-Warning 'Owned adapter retirement debt is retained in its authenticated journal and MSI log; the auxiliary protected-log append was refused.' -WarningAction Continue
            }
        }catch {
            # The exact bounded record was already written to the MSI log.
            # An auxiliary diagnostic failure cannot turn safe owned debt into
            # another failed upgrade or skip restoration of the old service.
            try {Write-Warning 'Owned adapter retirement debt is retained in its authenticated journal and MSI log; the auxiliary protected-log append failed.' -WarningAction Continue}
            catch {}
        }
    }
}

function Invoke-DevourRestoredBaselineMaintenance {
    # This is privileged rollback compensation, never a read-only check or a
    # phase-number bypass. Native code revalidates old namespace/pins/journals,
    # finishes its existing authenticated intent, and leaves journals in place.
    # It does not start any tunnel. The final read-only proof remains required.
    $candidate=Get-Variable FailureCleanupCandidate -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if(-not$candidate){throw 'Restored baseline recovery has no admitted incoming executable'}
    $hold=Assert-DevourPrivilegedExecutable $candidate.Executable $candidate.Sha256
    $r11Final90074=$null;$guardsRemoved=$false
    try {
        $result=Invoke-DevourBoundedCommand $candidate.Executable @('--prepare-internal-replacement-state') 60
        if($result.ExitCode -eq 0){return}
        Invoke-OwnedWfpCleanup -LegacyNamespace -IncludeNrpt -PreparedExecutable $candidate.Executable -ExpectedSha256 $candidate.Sha256 -RecoverableProbe
        $guardsRemoved=$true
        if($result.ExitCode -eq 24){
            $inspection=Invoke-DevourBaselineInspection $candidate.Executable
            $retirement=Get-DevourOwnedAdapterRetirementProof $inspection
            if($retirement){Write-DevourOwnedAdapterRetirementDebt $retirement 'RollbackBaseline';return}
            $detail=Get-DevourBaselineInspectionContext $inspection.Output
            if($detail){throw ('Restored baseline maintenance refused (exit 24); '+$detail+'; owned guards released; journals retained')}
        }
        throw ('Restored baseline maintenance refused (exit '+$result.ExitCode+'); owned guards released; journals retained')
    }catch {$r11Final90074=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try {
            $r11Final90075=$null
            try {
                if(-not$guardsRemoved){Invoke-OwnedWfpCleanup -LegacyNamespace -IncludeNrpt -PreparedExecutable $candidate.Executable -ExpectedSha256 $candidate.Sha256 -RecoverableProbe}
            }catch {$r11Final90075=(Initialize-DevourPrimaryFailure -Failure $_);throw}
            finally {
                try {$hold.Dispose()}
                catch {Throw-DevourPrimaryFailure -Primary $r11Final90075 -Secondary $_ -Result 'FinalizerFailed'}
            }
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final90074 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Assert-DevourRestoredBaselineReady {
    param($PreviousServices)
    $Script:DevourBaselineRefusalReason=''
    $inspectionContext=''
    try {
        if(-not$PreviousServices -or -not$PreviousServices.PSObject.Properties['AgentSha256'] -or $PreviousServices.AgentSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'The previous agent has no authenticated captured file pin'}
        Assert-DevourPartialRegistryAcl (Get-DevourPartialRegistryAcl)
        $current=Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop
        $gui=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Devour\bin\Devour.exe'
        if($current.AllowedClientSha256 -cnotmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $gui).Hash.ToLowerInvariant() -cne $current.AllowedClientSha256){throw 'The restored client does not match the previous protected registry pin'}
        $oldImage=Join-Path $InstallRoot 'DevourVpnAgent.exe'
        $oldHold=Assert-DevourPrivilegedExecutable $oldImage $PreviousServices.AgentSha256
        $r11Final90076=$null
        try {$oldVersion=Get-InstalledAgentVersion -Executable $oldImage}
        catch {$r11Final90076=(Initialize-DevourPrimaryFailure -Failure $_);throw}
        finally {try {$oldHold.Dispose()}catch {Throw-DevourPrimaryFailure -Primary $r11Final90076 -Secondary $_ -Result 'FinalizerFailed'}}
        $candidate=Get-Variable FailureCleanupCandidate -Scope Script -ValueOnly -ErrorAction SilentlyContinue
        if(-not$candidate){throw 'The admitted incoming recovery executable is unavailable'}
        $hold=Assert-DevourPrivilegedExecutable $candidate.Executable $candidate.Sha256
        $r11Final90019=$null;try {$check=Invoke-DevourBaselineInspection $candidate.Executable
}catch {$r11Final90019=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$hold.Dispose()} catch {Throw-DevourPrimaryFailure -Primary $r11Final90019 -Secondary $_ -Result 'FinalizerFailed'}}
        $inspectionContext=Get-DevourBaselineInspectionContext -Output $check.Output
        $ownedRetirement=Get-DevourOwnedAdapterRetirementProof $check
        if($check.ExitCode -ne 0 -and -not$ownedRetirement){throw ('Fresh SYSTEM read-only baseline inspection refused; exit='+$check.ExitCode)}
        if($ownedRetirement -and $ownedRetirement.HasOwnedDebt -and $oldVersion -lt [version]'0.3.104'){
            # A new helper can prove an inert slot safe, but that does not
            # teach an older restored agent to quarantine it. Only supported
            # native physical retirement may make that older baseline clean.
            throw ('Restored agent '+$oldVersion+' cannot run with retained owned adapter retirement debt; object='+($ownedRetirement.Objects -join ',')+'; operation=adapter-absence; stage=27; Win32=170; supported owned adapter retirement must complete before restarting this older version')
        }
        $lines=@($check.Output -split "`r?`n"|Where-Object {$_.StartsWith('RB_RUNTIME_INSPECTION1 ',[StringComparison]::Ordinal)})
        if($lines.Count -ne 1){throw 'Fresh baseline inspection returned no unique bounded proof'}
        try{$proof=$lines[0].Substring(23)|ConvertFrom-Json -ErrorAction Stop}catch{
$r11Caught90020=(Initialize-DevourPrimaryFailure -Failure $_)
try {throw 'Fresh baseline inspection returned invalid JSON'
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90020 -Secondary $_ -Result 'HandlingFailed'}
}
        foreach($field in @('network_mutations','service_starts','protection_reason','protection_mode','protection_phase')){
            if($proof.$field -isnot [int] -and $proof.$field -isnot [long]){throw ('Baseline inspection has an invalid numeric field: '+$field)}
        }
        $requiredBooleans=@('read_only','system','namespace_valid','scope_receipts_valid')
        if(-not$ownedRetirement -or -not$ownedRetirement.HasOwnedDebt){$requiredBooleans+=@('predicted_success','safe_baseline_restart')}
        foreach($field in $requiredBooleans){
            if(-not$proof.PSObject.Properties[$field] -or $proof.$field -isnot [bool] -or -not$proof.$field){throw ('Fresh baseline safety proof refused: '+$field)}
        }
        if($proof.network_mutations -ne 0 -or $proof.service_starts -ne 0 -or $proof.protection_reason -ne 0){throw ('Baseline inspection is unsafe; protection_reason='+$proof.protection_reason)}
        if(-not(($proof.protection_mode -in @(1,2,3,4) -and $proof.protection_phase -eq 1) -or ($proof.protection_mode -eq 0 -and $proof.protection_phase -eq 0))){throw 'Baseline protection mode/phase is not a natively proved clean idle baseline'}
        if($ownedRetirement -and $ownedRetirement.HasOwnedDebt){Write-DevourOwnedAdapterRetirementDebt $ownedRetirement 'RollbackBaseline'}
        return $true
    }catch {
$r11Caught90018=(Initialize-DevourPrimaryFailure -Failure $_)
try {
        $reason=$_.Exception.Message
        if($inspectionContext){$reason+='; '+$inspectionContext}
        $Script:DevourBaselineRefusalReason=Protect-DevourInstallFailureText -Text $reason -Limit 384
        $native=Get-DevourIoWin32 $_
        if($native){$Script:DevourBaselineRefusalReason+='; Win32='+$native}
        return $false
    
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90018 -Secondary $_ -Result 'HandlingFailed'}
}
}

function Restore-AgentServices {
    param($PreviousServices,[switch]$KeepStopped)

    $Script:DevourRestoredWorkingService=$false
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($PreviousServices.AgentExisted) {
        if (-not $existing) {
            # Registered Disabled; the previous start type follows below.
            Set-DevourOwnedServiceRegistration -AgentTarget (Join-Path $InstallRoot 'DevourVpnAgent.exe')
        }
        # Always: the failed attempt may have re-created the registration and
        # failed before (or while) applying the recovery policy.
        if($PreviousServices.PSObject.Properties['AgentConfiguration']){
            $configuration=ConvertTo-DevourOwnedServiceSnapshot $PreviousServices.AgentConfiguration
            Initialize-DevourServiceStatusReadOnly
            $recoveryError=[DevourOwnedServiceConfiguration]::RestoreBestEffortRecovery($configuration.Dependencies,$configuration.ResetPeriod,$configuration.RebootMessage,$configuration.Command,$configuration.ActionTypes,$configuration.ActionDelays,$configuration.FailureOnNonCrash)
            if($recoveryError -ne 0){
                Write-Warning ('Не удалось восстановить автоматический перезапуск службы Devour (код Windows: '+$recoveryError+'). Восстановление остальных параметров службы продолжится.') -WarningAction Continue
            }
        }else{Set-AgentServiceRecovery -Name $ServiceName}
        if($PreviousServices.PSObject.Properties['AgentImagePath']){
            $null=Get-DevourNamespacePlan $InstallRoot $env:ProgramData ([string]$PreviousServices.AgentImagePath) ''
            $null=Invoke-DevourScCommand config $ServiceName 'binPath=' ([string]$PreviousServices.AgentImagePath) 'obj=' 'LocalSystem'
            if($LASTEXITCODE -ne 0){throw ('Previous owned SCM image restoration refused; Win32='+$LASTEXITCODE)}
        }
        # A rollback restores bytes and authority, not proof that old runtime
        # recovery can safely start on the current machine. Failed installs
        # retain an unproved registration Disabled. Native clean-idle proof
        # permits restoring its start type and its prior running state, including
        # Strict only after its durable authenticated maintenance cleanup.
        # A previously Stopped/Automatic registration may still have a queued
        # SCM recovery start. It needs the same proof before being re-armed.
        $recoverDisabled=$PreviousServices.PSObject.Properties['RecoverDisabledBaseline'] -and $PreviousServices.RecoverDisabledBaseline
        $baselineReady=-not$KeepStopped -and (Assert-DevourRestoredBaselineReady -PreviousServices $PreviousServices)
        $canRestart=($PreviousServices.AgentWasRunning -or $recoverDisabled) -and $baselineReady
        $restoreStartType=if(-not$baselineReady){'Disabled'}elseif($recoverDisabled){'Automatic'}elseif($canRestart -and $PreviousServices.AgentStartType -ceq 'Disabled'){'Manual'}else{$PreviousServices.AgentStartType}
        Set-Service -Name $ServiceName -StartupType $restoreStartType `
            -ErrorAction Stop
        if ($canRestart) {
            Start-DevourServiceAndWait -Name $ServiceName
            if(-not$recoverDisabled -and $PreviousServices.AgentStartType -ceq 'Disabled'){Set-Service -Name $ServiceName -StartupType Disabled -ErrorAction Stop}
            $Script:DevourRestoredWorkingService=$true
        }elseif(-not$KeepStopped -and -not$baselineReady -and ($PreviousServices.AgentWasRunning -or $recoverDisabled -or $PreviousServices.AgentStartType -cne 'Disabled')){
            $reason=Get-Variable DevourBaselineRefusalReason -Scope Script -ValueOnly -ErrorAction SilentlyContinue
            if(-not$reason){$reason='Fresh native safety proof was unavailable'}
            throw ('Previous installation could not be restored safely: '+$reason)
        }
    }
    elseif ($existing) {
        Invoke-DevourScCommand delete $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to delete the service $ServiceName created by the failed attempt (exit $LASTEXITCODE)."
        }
    }
}

function Undo-LiveTransaction {
    param($PreviousServices, $Failure, [switch]$KeepAgentStopped,
          [int]$ReleaseHoldsFromIndex=-1)
    [void](Initialize-DevourPrimaryFailure -Failure $Failure -Primary)
    Wait-DevourPendingNativeCommands

    $transaction = $script:LiveTransaction
    $script:LiveTransaction = $null
    $problems = @()
    if($transaction -and $transaction.PSObject.Properties['Durable'] -and $transaction.Durable){
        $transaction.Phase='RollbackPending';Save-DevourMsiTransaction $transaction
        $safety=Invoke-DevourFailedInstallSafetyCleanup -Failure $Failure
        $secondary=if($safety.Succeeded){'RollbackSucceeded'}else{'RollbackFailed'}
        throw (New-DevourInstallException -SourceFailure $Failure -RollbackResult 'Incomplete' -SecondaryResult $secondary -ContextMessage 'Private backup retained; Windows Installer rollback will restore the matching previous GUI and private tuple.')
    }
    if (-not $transaction) {
        $safety=Invoke-DevourFailedInstallSafetyCleanup -Failure $Failure
        if(-not $safety.Succeeded){
            throw (New-DevourInstallException -SourceFailure $Failure -RollbackResult 'BeforeTransactionIncomplete' -SecondaryResult 'RollbackFailed' -ContextMessage 'Provisioning failed before replacement. Devour-owned guard cleanup failed; the agent remains Disabled and ownership records are retained for protected recovery.')
        }
        if($KeepAgentStopped){
            throw (New-DevourInstallException -SourceFailure $Failure -RollbackResult 'BeforeTransactionRestored' -ContextMessage 'Legacy prepared upgrade failed before replacement. The authenticated pending tuple is retained; Devour stays stopped/Disabled for retry.')
        }
        if((Get-DevourPrimaryOrigin $Failure).Data['DevourReserveCleanupPending'] -eq $true){
            throw (New-DevourInstallException -SourceFailure $Failure -RollbackResult 'BeforeTransactionIncomplete' -SecondaryResult 'RollbackFailed' -ContextMessage "Reserve cleanup remains pending; installed bytes and ownership records retained.$(Get-AgentDisabledNote -PreviousServices $PreviousServices)")
        }
        # Restoring a previously working service requires matching old pins
        # and fresh SYSTEM proof that no blocking recovery will be re-armed.
        if ($PreviousServices) {
            try {
                Restore-AgentServices -PreviousServices $PreviousServices
            }
            catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught18=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
                $null=Invoke-DevourFailedInstallSafetyCleanup -Failure $Failure
                throw (New-DevourInstallException -SourceFailure $Failure -RollbackResult 'BeforeTransactionIncomplete' -SecondaryResult 'RollbackFailed')
            
        }catch {Throw-DevourPrimaryFailure -Primary $Failure -Secondary $_ -Result 'HandlingFailed'}
    }
        }
        $beforeContext=if($PreviousServices -and -not $PreviousServices.AgentExisted){'Provisioning failed before replacement; the service created by the attempt was removed and Devour-owned WFP guards were cleared.'}elseif($Script:DevourRestoredWorkingService){'Provisioning failed before replacement; Devour-owned WFP guards were cleared and the proven working service was restored.'}else{'Provisioning failed before replacement; Devour-owned WFP guards were cleared and the previous stopped service state was restored.'}
        throw (New-DevourInstallException -SourceFailure $Failure -RollbackResult 'BeforeTransactionRestored' -ContextMessage $beforeContext)
    }
    $stopped = $false
    $r11Final90022=$null;try {try {
        # Whatever the failed attempt started must be gone before old bytes
        # are written back.
        Stop-DevourServicesAndWait -Root $InstallRoot
        # A newly started agent can create reserve phase/runtime/network debt
        # before its final publication check fails. Clean it with the current
        # protected executable before restoring an older executable or tuple.
        if((Get-DevourPrimaryOrigin $Failure).Data['DevourReserveCleanupPending'] -eq $true -or
           (Get-Service -Name $AmneziaWireGuardReserveServiceName -ErrorAction SilentlyContinue) -or
           (Test-Path -LiteralPath (Join-Path $InstallRoot 'identity\awg-reserve'))){
            Invoke-InstalledStandbyCleanup -Root $InstallRoot
        }
    }
    catch {
$r11Caught90021=(Initialize-DevourPrimaryFailure -Failure $_)
try {
        # Maintenance can install a guard before refusing recovery. Its error
        # must not skip the independent own-policy removal below.
        $problems += "stopping or preparing the failed attempt failed: $($_.Exception.Message)"
    
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90021 -Secondary $_ -Result 'HandlingFailed'}
}
    
}catch {$r11Final90022=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {
        # Always after full maintenance, including its exit-24 refusal, and
        # before restoring ANY old executable, registry tuple or receipt.
        $safety=Invoke-DevourFailedInstallSafetyCleanup -Failure $Failure
        $stopped=$safety.Stopped
        if(-not $safety.Succeeded){$problems+='Devour-owned WFP guard cleanup failed; protected ownership records were retained'}
    } catch {Throw-DevourPrimaryFailure -Primary $r11Final90022 -Secondary $_ -Result 'FinalizerFailed'}}
    if($stopped){
        try {
        if($ReleaseHoldsFromIndex -ge 0){
            # New/Read prepared receipt retain installed runtime/file pins with
            # FILE_SHARE_READ. Drop only this final publication's additions,
            # after stop/cleanup, so the prior tuple can be atomically restored.
            if($ReleaseHoldsFromIndex -gt $Script:PrivilegedPathHandles.Count){throw 'Invalid final-publication hold boundary'}
            for($holdIndex=$Script:PrivilegedPathHandles.Count-1;$holdIndex -ge $ReleaseHoldsFromIndex;$holdIndex--){
                $Script:PrivilegedPathHandles[$holdIndex].Dispose()
                $Script:PrivilegedPathHandles.RemoveAt($holdIndex)
            }
        }
        }
        catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught19=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        $problems += "releasing final-publication file holds failed: $($_.Exception.Message)"
    
        }catch {Throw-DevourPrimaryFailure -Primary $Failure -Secondary $_ -Result 'HandlingFailed'}
        }
    }
    if ($stopped) {
        # Best effort per file: one failure must not leave the rest unrestored.
        for ($index = $transaction.Files.Count - 1; $index -ge 0; $index--) {
            $record = $transaction.Files[$index]
            try {
                if ($record.Existed) {
                    # A copy that failed before writing left the file as it was.
                    $unchanged = (Test-Path -LiteralPath $record.Path -PathType Leaf) -and
                        (Get-FileHash -LiteralPath $record.Path -Algorithm SHA256).Hash -ceq
                        (Get-FileHash -LiteralPath $record.Backup -Algorithm SHA256).Hash
                    if (-not $unchanged) {
                        Copy-DevourProtectedFile $record.Backup $record.Path
                    }
                    $acl = Get-Acl -LiteralPath $record.Path
                    if ($acl.Sddl -cne $record.Sddl) {
                        $acl.SetSecurityDescriptorSddlForm($record.Sddl)
                        Set-Acl -LiteralPath $record.Path -AclObject $acl
                    }
                }
                elseif (Test-Path -LiteralPath $record.Path -PathType Leaf) {
                    Remove-Item -LiteralPath $record.Path -Force
                }
            }
            catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught20=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
                $problems += "restoring '$($record.Path)' failed: $($_.Exception.Message)"
            
        }catch {Throw-DevourPrimaryFailure -Primary $Failure -Secondary $_ -Result 'HandlingFailed'}
    }
        }
        try {
            if ($transaction.Registry) {
                Restore-RegistrySnapshot -Snapshot $transaction.Registry
            }
            Restore-DevourProtectionSnapshot $transaction
            if(-not$problems.Count -and $transaction.PSObject.Properties['ProtectionSnapshot'] -and $null -ne $transaction.ProtectionSnapshot -and
               $PreviousServices -and $PreviousServices.PSObject.Properties['AgentExisted'] -and $PreviousServices.AgentExisted){
                Invoke-DevourRestoredBaselineMaintenance
            }
        }
        catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught21=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
            $problems += "restoring the agent registry key failed: $($_.Exception.Message)"
        
        }catch {Throw-DevourPrimaryFailure -Primary $Failure -Secondary $_ -Result 'HandlingFailed'}
    }
    }
    if ($problems.Count -eq 0 -and -not $KeepAgentStopped) {
        try {
            Restore-AgentServices -PreviousServices $PreviousServices
        }
        catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught22=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
            $problems += "restoring the previous agent service registration stopped/Disabled failed: $($_.Exception.Message)"
            # An incomplete rollback must not leave an automatic registration.
            try {Stop-DevourServicesAndWait -Root $InstallRoot}
            catch {
                $r11Caught1062=(Initialize-DevourPrimaryFailure -Failure $_)
                try {
                    $problems += "holding the failed previous agent stopped/Disabled also failed: $($_.Exception.Message)"
                }catch {Throw-DevourPrimaryFailure -Primary $Failure -Secondary $_ -Result 'HandlingFailed'}
            }
            # A proved old executable can still fail during its actual start;
            # clear only our guards again after that failed restart too.
            $null=Invoke-DevourFailedInstallSafetyCleanup -Failure $Failure
        
        }catch {Throw-DevourPrimaryFailure -Primary $Failure -Secondary $_ -Result 'HandlingFailed'}
    }
    }
    elseif ($stopped -and $problems.Count -ne 0) {
        # Starting the previous agent on partially restored files or
        # configuration could be worse than leaving it stopped.
        $problems += 'the previous agent was not restarted because its files or configuration were not fully restored'
    }
    if ($problems.Count -ne 0) {
        # Files, registry or service restoration failed: the backup stays.
        $restoreDetail=Protect-DevourInstallFailureText -Text ($problems -join '; ') -Limit 512
        throw (New-DevourInstallException -SourceFailure $Failure -RollbackResult 'Incomplete' -SecondaryResult 'RollbackFailed' -ContextMessage "Provisioning failed. Rollback incomplete. Restore detail: $restoreDetail Backup kept at '$($transaction.BackupDirectory)'.$(Get-AgentDisabledNote -PreviousServices $PreviousServices)")
    }
    # Everything was restored; only now is the backup redundant.
    $cleanupNote = ''
    if ($transaction.BackupDirectory -and
        (Test-Path -LiteralPath $transaction.BackupDirectory)) {
        try {
            Remove-Item -LiteralPath $transaction.BackupDirectory -Recurse -Force `
                -ErrorAction Stop
        }
        catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught23=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
            $cleanupNote = " The redundant backup at '$($transaction.BackupDirectory)' could not be removed ($($_.Exception.Message)); remove it later."
        
        }catch {Throw-DevourPrimaryFailure -Primary $Failure -Secondary $_ -Result 'HandlingFailed'}
    }
    }
    $rollback=if($cleanupNote){'RestoredBackupRetained'}else{'Restored'}
    if($KeepAgentStopped){
        throw (New-DevourInstallException -SourceFailure $Failure -RollbackResult $rollback -ContextMessage 'Legacy prepared files/registry/receipt restored. Shared OpenVPN runtime, if installed, is retained; Devour stays stopped/Disabled for a trusted retry.')
    }
    $restoredWorking=Get-Variable DevourRestoredWorkingService -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $restoredContext=if($PreviousServices -and -not $PreviousServices.AgentExisted){'Provisioning failed; previous private files/registry/receipt restored, the service created by the attempt removed, and Devour-owned WFP guards cleared.'}elseif($restoredWorking){'Provisioning failed; previous private files/registry/receipt restored, fresh safe Normal/default-state proof and matching client admitted, and the working service restored.'}else{'Provisioning failed; previous private files/registry/receipt restored and Devour-owned WFP guards cleared. The previous service was not restarted; working service recovery was not established.'}
    throw (New-DevourInstallException -SourceFailure $Failure -RollbackResult $rollback -ContextMessage $restoredContext)
}

function Get-CertificateSha256 {
    param(
        [Parameter(Mandatory = $true)]
        [Security.Cryptography.X509Certificates.X509Certificate2] $Certificate
    )

    $sha256 = [Security.Cryptography.SHA256]::Create()
    $r11Final24=$null
    try {
        $digest = $sha256.ComputeHash($Certificate.RawData)
        return ([BitConverter]::ToString($digest) -replace '-', '').
            ToLowerInvariant()
    
    }catch {$r11Final24=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {
        $sha256.Dispose()
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final24 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Assert-WireGuardDllIdentity {
    param([string] $Path, [string] $ExpectedDllSha256)

    $item = Get-Item -LiteralPath $Path
    $actual = (Get-FileHash -LiteralPath $Path `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($item.Length -ne $PinnedWireGuardNtDllBytes -or
        $actual -ne $ExpectedDllSha256.ToLowerInvariant()) {
        throw 'wireguard.dll failed the pinned WireGuardNT 1.1 AMD64 byte/SHA-256 gate.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status.ToString() -ne 'Valid' -or
        $signature.SignatureType.ToString() -ne 'Authenticode' -or
        $null -eq $signature.SignerCertificate -or
        $null -eq $signature.TimeStamperCertificate -or
        (Get-CertificateSha256 $signature.SignerCertificate) -ne
            $PinnedWireGuardNtSignerCertificateSha256) {
        throw 'wireguard.dll failed its embedded timestamped Authenticode identity gate.'
    }
    return $actual
}

# Preflight (read-only for the installation): returns a verified local
# wireguard.dll. The opt-in download lands in %TEMP%, never in the install root.
function Test-WireGuardDllCandidate {
    param(
        [string] $Url,
        [string] $ExpectedArchiveSha256,
        [string] $ExpectedDllSha256,
        [string] $LocalPath,
        [bool] $AllowDownload
    )
    if ($LocalPath) { Retain-DevourPrivilegedInput $LocalPath }

    $temporary = $false
    if ($LocalPath) {
        if (-not (Test-Path -LiteralPath $LocalPath -PathType Leaf)) {
            throw "Pinned WireGuardNT DLL not found: '$LocalPath'."
        }
        $candidate = (Resolve-Path -LiteralPath $LocalPath).Path
    }
    elseif ($AllowDownload) {
        throw 'Elevated provisioning requires an offline bundle from a held protected chain; TEMP download sources are refused.'
        if ($env:PROCESSOR_ARCHITECTURE -cne 'AMD64') {
            throw 'This package accepts only the pinned AMD64 WireGuardNT entry.'
        }
        Write-Host "Downloading pinned WireGuardNT local-bring-up archive from $Url"
        $archive = Join-Path $env:TEMP ('wireguard-nt-' + [Guid]::NewGuid().ToString('N') + '.zip')
        $candidate = Join-Path $env:TEMP ('wireguard-nt-' + [Guid]::NewGuid().ToString('N') + '.dll')
        $temporary = $true
        $r11Final25=$null
    try {
            Invoke-WebRequest -Uri $Url -OutFile $archive -UseBasicParsing
            $archiveItem = Get-Item -LiteralPath $archive
            $archiveHash = (Get-FileHash -LiteralPath $archive `
                -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($archiveItem.Length -ne $PinnedWireGuardNtArchiveBytes -or
                $archiveHash -ne $ExpectedArchiveSha256.ToLowerInvariant()) {
                throw 'Downloaded WireGuardNT archive failed its exact byte/SHA-256 gate.'
            }
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $zip = [IO.Compression.ZipFile]::OpenRead($archive)
            $r11Final26=$null
    try {
                $entries = @($zip.Entries | Where-Object {
                        $_.FullName.Replace('\', '/') -ceq
                            'wireguard-nt/bin/amd64/wireguard.dll'
                    })
                if ($entries.Count -ne 1 -or
                    $entries[0].Length -ne $PinnedWireGuardNtDllBytes) {
                    throw 'WireGuardNT archive lost its exact AMD64 DLL entry.'
                }
                $inputStream = $entries[0].Open()
                $outputStream = [IO.File]::Open(
                    $candidate,
                    [IO.FileMode]::CreateNew,
                    [IO.FileAccess]::Write,
                    [IO.FileShare]::None)
                $r11Final27=$null
    try {
                    $inputStream.CopyTo($outputStream)
                    $outputStream.Flush()
                
    }catch {$r11Final27=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {
                    $outputStream.Dispose()
                    $inputStream.Dispose()
                
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final27 -Secondary $_ -Result 'FinalizerFailed'}
    }
            
    }catch {$r11Final26=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {
                $zip.Dispose()
            
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final26 -Secondary $_ -Result 'FinalizerFailed'}
    }
        
    }catch {$r11Final25=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {
            if (Test-Path -LiteralPath $archive -PathType Leaf) {
                Remove-Item -LiteralPath $archive -Force
            }
        
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final25 -Secondary $_ -Result 'FinalizerFailed'}
    }
    }
    else {
        throw 'Pinned WireGuardNT DLL is unavailable. Use the packaged engines\wireguard\wireguard.dll or explicitly opt in to -AllowPinnedWireGuardDownload for local bring-up.'
    }
    $sha256 = Assert-WireGuardDllIdentity -Path $candidate `
        -ExpectedDllSha256 $ExpectedDllSha256
    return @{ Source = $candidate; Sha256 = $sha256; Temporary = $temporary }
}

function Install-WireGuardDll {
    param([string] $Root, [hashtable] $Plan, [string] $ExpectedDllSha256)

    $target = Join-Path $Root 'wireguard.dll'
    Copy-FileIfDifferent -Source $Plan.Source -Destination $target
    $actual = Assert-WireGuardDllIdentity -Path $target `
        -ExpectedDllSha256 $ExpectedDllSha256
    return @{ Path = $target; Sha256 = $actual }
}

function Read-DevourWindowsEngineReleaseReceipt {
    param([string] $Path, [string] $Contract)
    $pinnedSha256 = switch -CaseSensitive ($Contract) {
        'RAWG0007' { '4285e9efc1b570f4ca49bd7111bf2e5ddf1f435a1b10f3b5dbe277aa054b0f88' }
        'RHY20005' { '4d6c453766ce265279aa2038afc936618e460ea70d28b3c3e8382cf568246a05' }
        'RXRY0005' { 'af69d8e7b4468e42832310c6f95c13cb6d73e9de65c0e361ccf47c46837fe0b6' }
        default { throw "Unknown Windows engine release receipt '$Contract'." }
    }
    $receiptBytes = [IO.File]::ReadAllBytes($Path)
    $sha256 = [Security.Cryptography.SHA256]::Create()
    $r11Final91005 = $null
    try { $actualSha256 = [BitConverter]::ToString($sha256.ComputeHash($receiptBytes)).Replace('-', '').ToLowerInvariant() }
    catch {$r11Final91005=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try { $sha256.Dispose() }
        catch {Throw-DevourPrimaryFailure -Primary $r11Final91005 -Secondary $_ -Result 'FinalizerFailed'}
    }
    if ($actualSha256 -cne $pinnedSha256) { throw "$Contract Windows engine release receipt differs from the reviewed digest." }

    $receipt = [Text.UTF8Encoding]::new($false, $true).GetString($receiptBytes) | ConvertFrom-Json
    if ($receipt.contract -cne $Contract -or $receipt.platform -cne 'windows' -or
        $receipt.goVersion -cne 'go1.26.12' -or
        $receipt.goExecutableSha256 -cne 'a8fad7a4f4d426b19d6b2e6def4f2b244f1829aabfc68c80ea315e59f6210665' -or
        $receipt.goArchive -cne 'go1.26.12.windows-amd64.zip' -or $receipt.goArchiveBytes -ne 75203661 -or
        $receipt.goArchiveSha256 -cne '9c7ccefaccc9865cc5493fb02f6eddc053d45acbc6e86f30ab6c400613d7fcf4' -or
        $receipt.signature -cne 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD' -or
        $receipt.authenticode -cne 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD' -or
        $receipt.acceptance -cne 'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED' -or
        $receipt.goOpenPgpLinked -isnot [bool] -or $receipt.goOpenPgpLinked -or
        $receipt.reproducibilityVerified -isnot [bool] -or -not $receipt.reproducibilityVerified -or
        $receipt.buildCount -ne 2) {
        throw "$Contract Windows engine release requires its recorded reproducibility and symbol audit."
    }
    return $receipt
}

function Assert-DevourWindowsEngineReleaseFile {
    param([string] $Path, [long] $ExpectedBytes, [string] $ExpectedSha256)
    if ((Get-Item -LiteralPath $Path).Length -ne $ExpectedBytes -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSha256) {
        throw "Windows engine release file does not match the reviewed receipt: '$Path'."
    }
}

function Test-DevourAmneziaWireGuardBuildEvidence {
    param($Manifest,[switch]$AllowOwnerSingleEngineBuild)
    if($null -eq $Manifest){return $false}
    $expected=[ordered]@{
        contract='RAWG0006'
        sourceDirectory='third_party/amneziawg-windows'
        sourceTreeDigest='eec7feb45b19d0722f0aa24f0500921b292b8e2fc53655fd803679a77b730d3f'
        sourceTreeFiles='951'
        sourcePatchRecord='packaging/amneziawg-windows-v3-standby/physical-underlay-only.patch'
        sourcePatchRecordBytes='7687'
        sourcePatchRecordSha256='ec7908c8c10a87ed7447f9c95b65564d42f91a61e5b7c25ecc7f333927dd1e2a'
    }
    foreach($entry in $expected.GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or [string]$property.Value -cne $entry.Value){return $false}
    }
    $signature=$Manifest.PSObject.Properties['signature']
    $authenticode=$Manifest.PSObject.Properties['authenticode']
    $openPgp=$Manifest.PSObject.Properties['goOpenPgpLinked']
    if(-not $signature -or -not $authenticode -or -not $openPgp -or
       $signature.Value -isnot [string] -or $authenticode.Value -isnot [string]){return $false}
    if($signature.Value -ceq 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'){
        # No reproducible/audited receipt exists for this V2 source/output pin.
        return $false
    }
    if(-not $AllowOwnerSingleEngineBuild -or
       $signature.Value -cne 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD' -or
       $authenticode.Value -cne 'NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD' -or $null -ne $openPgp.Value){return $false}
    foreach($name in @('reproducibility','goOpenPgpAudit')){
        $property=$Manifest.PSObject.Properties[$name]
        if(-not $property -or $property.Value -isnot [string] -or $property.Value -cne 'NOT_EXECUTED_OWNER_CPU_LIMIT'){return $false}
    }
    foreach($entry in ([ordered]@{buildCount=1;buildParallelism=1;goArchiveBytes=74954710;llvmMingwTreeFiles=5171}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or ($property.Value -isnot [int] -and $property.Value -isnot [long]) -or $property.Value -ne $entry.Value){return $false}
    }
    foreach($entry in ([ordered]@{buildPriority='High';goBuildCache='REUSED_EXISTING_CACHE_NOT_CLEANED';goArchive='go1.26.6.windows-amd64.zip';
        goArchiveSha256='5b6c5b556525810463b5c897b50dc7a82d6a3dc0bfaf55d990a7e9f31d6b2318';
        llvmMingwTreeDigest='fd5a272f59af67f6c061b0da9e254202fcbde988cd7d770322fbacb0813aa1fb'}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or $property.Value -isnot [string] -or $property.Value -cne $entry.Value){return $false}
    }
    return $true
}

function Test-AmneziaWireGuardBundle {
    param(
        [string] $LocalPath,
        [string] $LocalWintunPath,
        [string] $LocalWintunLicensePath,
        [string] $ExpectedSha256,
        [switch] $AllowOwnerSingleEngineBuild
    )
    if ($LocalPath) { Retain-DevourPrivilegedInput $LocalPath }

    if (-not $LocalPath) {
        throw '-EnableAmneziaWireGuard requires -AmneziaWireGuardTunnelPath. Use the tunnel.dll emitted by scripts/build-windows-engines-from-source.ps1 or the packaged engines/amneziawg/tunnel.dll.'
    }
    if (-not (Test-Path -LiteralPath $LocalPath -PathType Leaf)) {
        throw "AmneziaWireGuard tunnel library not found: '$LocalPath'."
    }
    if ([IO.Path]::GetFileName($LocalPath) -cne 'tunnel.dll') {
        throw "AmneziaWireGuard engine must be named exactly tunnel.dll: '$LocalPath'."
    }
    if ($ExpectedSha256 -and $ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw 'AmneziaWireGuardTunnelSha256 must be exactly 64 hexadecimal characters.'
    }
    $bundleRoot = Split-Path -Parent (Resolve-Path -LiteralPath $LocalPath)
    if (-not $LocalWintunPath) {
        $siblingWintun = Join-Path $bundleRoot 'wintun.dll'
        $packagedWintun = Join-Path `
            (Split-Path -Parent (Split-Path -Parent $bundleRoot)) `
            'wintun.dll'
        $LocalWintunPath = if (Test-Path -LiteralPath $siblingWintun) {
            $siblingWintun
        } else {
            $packagedWintun
        }
    }
    if (-not $LocalWintunLicensePath) {
        $LocalWintunLicensePath = Join-Path $bundleRoot 'wintun-license.txt'
    }
    $manifestPath = Join-Path $bundleRoot 'tunnel.manifest.json'
    foreach($input in @($LocalWintunPath,$LocalWintunLicensePath,$manifestPath)){Retain-DevourPrivilegedInput $input}
    foreach ($bundleDependency in @(
            $LocalWintunPath,
            $LocalWintunLicensePath,
            $manifestPath)) {
        if (-not (Test-Path -LiteralPath $bundleDependency -PathType Leaf)) {
            throw "AmneziaWireGuard RAWG0006 bundle dependency not found: '$bundleDependency'."
        }
    }
    $actual = (Get-FileHash -LiteralPath $LocalPath `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    $actualBytes = (Get-Item -LiteralPath $LocalPath).Length
    if ($ExpectedSha256 -and $actual -ne $ExpectedSha256.ToLowerInvariant()) {
        throw "tunnel.dll SHA-256 is $actual, expected $ExpectedSha256. Refusing an unpinned privileged engine."
    }
    $wintunHash = (Get-FileHash -LiteralPath $LocalWintunPath `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($wintunHash -ne $PinnedAmneziaWireGuardWintunSha256) {
        throw "wintun.dll SHA-256 is $wintunHash, expected $PinnedAmneziaWireGuardWintunSha256."
    }
    $wintunLicenseHash = (Get-FileHash `
        -LiteralPath $LocalWintunLicensePath `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($wintunLicenseHash -ne $PinnedAmneziaWireGuardWintunLicenseSha256) {
        throw "Wintun license SHA-256 is $wintunLicenseHash, expected $PinnedAmneziaWireGuardWintunLicenseSha256."
    }
    $wintunSignature = Get-AuthenticodeSignature `
        -LiteralPath $LocalWintunPath
    if ($wintunSignature.Status -ne 'Valid' -or
        $wintunSignature.SignerCertificate.Thumbprint -ne
            $PinnedAmneziaWireGuardWintunSignerThumbprint) {
        throw 'wintun.dll has an invalid or unexpected Authenticode identity.'
    }
    try {
        $manifest = Get-Content -LiteralPath $manifestPath -Raw `
            -Encoding utf8 | ConvertFrom-Json
    }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught28=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        throw (New-DevourInstallException -SourceFailure $_ -ContextMessage "AmneziaWireGuard manifest is not valid JSON: $($_.Exception.Message)")
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught28 -Secondary $_ -Result 'HandlingFailed'}
    }
    $contract = $manifest.PSObject.Properties['contract']
    if ($contract -and $contract.Value -ceq 'RAWG0007') {
        $manifest = Read-DevourWindowsEngineReleaseReceipt -Path $manifestPath -Contract RAWG0007
        if ($actual -cne $manifest.sha256 -or $actualBytes -ne $manifest.bytes) {
            throw 'AmneziaWireGuard RAWG0007 tunnel does not match the reviewed receipt.'
        }
        foreach ($kind in @('GoMod', 'GoSum')) {
            $dependency = Join-Path $bundleRoot $manifest."dependency$kind"
            Retain-DevourPrivilegedInput $dependency
            Assert-DevourWindowsEngineReleaseFile -Path $dependency `
                -ExpectedBytes $manifest."dependency${kind}Bytes" -ExpectedSha256 $manifest."dependency${kind}Sha256"
        }
        return @{
            Tunnel = (Resolve-Path -LiteralPath $LocalPath).Path
            Wintun = $LocalWintunPath
            WintunLicense = $LocalWintunLicensePath
            Sha256 = $actual
            WintunSha256 = $wintunHash
        }
    }
    if ($actual -cne $PinnedAmneziaWireGuardTunnelSha256 -or $actualBytes -ne $PinnedAmneziaWireGuardTunnelBytes) {
        throw 'AmneziaWireGuard RAWG0006 tunnel failed the pinned byte/hash contract. Refusing an unpinned privileged engine.'
    }
    $expectedManifest = [ordered]@{
        contract = 'RAWG0006'
        managedCapability = 'agent_managed_firewall_v1'
        managedAbiSize = '40'
        managedAbiVersion = '2'
        managedCapabilityWord = '171798822913'
        managedNeutralUnderlay = 'AGENT_SELECTED_ROUTED_UNDERLAY_V2'
        managedFirewallMode = '1'
        managedEntryPoint = 'DevourAgentManagedAwgTunnelServiceV2'
        managedCapabilityEntryPoint = 'DevourAgentManagedAwgCapabilityV2'
        legacyEntryPoint = 'WireGuardTunnelService'
        sourceDirectory = 'third_party/amneziawg-windows'
        sourceTreeDigest = $PinnedAmneziaWireGuardSourceTreeDigest
        goExecutableSha256 = $PinnedEngineGoExecutableSha256
        library = 'tunnel.dll'
        bytes = [string]$PinnedAmneziaWireGuardTunnelBytes
        sha256 = $PinnedAmneziaWireGuardTunnelSha256
        wintunSha256 = $PinnedAmneziaWireGuardWintunSha256
        wintunLicenseSha256 = $PinnedAmneziaWireGuardWintunLicenseSha256
        acceptance = 'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
    }
    foreach ($entry in $expectedManifest.GetEnumerator()) {
        $property = $manifest.PSObject.Properties[$entry.Key]
        if (-not $property -or [string]$property.Value -cne $entry.Value) {
            throw "AmneziaWireGuard RAWG0006 manifest field '$($entry.Key)' is missing or does not match the compiled contract."
        }
    }
    if(-not (Test-DevourAmneziaWireGuardBuildEvidence -Manifest $manifest -AllowOwnerSingleEngineBuild:$AllowOwnerSingleEngineBuild)){
        throw 'AmneziaWireGuard RAWG0006 source/build evidence refused; a pinned single-owner build requires explicit -AllowOwnerSingleEngineBuild and its exact non-reproducible audit declarations.'
    }
    return @{
        Tunnel = (Resolve-Path -LiteralPath $LocalPath).Path
        Wintun = $LocalWintunPath
        WintunLicense = $LocalWintunLicensePath
        Sha256 = $actual
        WintunSha256 = $wintunHash
    }
}

function Install-AmneziaWireGuardTunnel {
    param([string] $Root, [hashtable] $Plan)

    $engineRoot = Join-Path $Root 'engines\amneziawg'
    Assert-DevourPrivilegedPathChain -Path $engineRoot -CreateDirectory
    $target = Join-Path $engineRoot 'tunnel.dll'
    Copy-FileIfDifferent -Source $Plan.Tunnel -Destination $target
    $wintunTarget = Join-Path $Root 'wintun.dll'
    Copy-FileIfDifferent -Source $Plan.Wintun -Destination $wintunTarget
    Copy-FileIfDifferent -Source $Plan.WintunLicense `
        -Destination (Join-Path $engineRoot 'wintun-license.txt')
    if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.
            ToLowerInvariant() -ne $Plan.Sha256 -or
        (Get-FileHash -LiteralPath $wintunTarget -Algorithm SHA256).Hash.
            ToLowerInvariant() -ne $Plan.WintunSha256) {
        throw 'Installed tunnel.dll or wintun.dll changed during copy.'
    }
    return @{
        Path = $target
        Sha256 = $Plan.Sha256
        WintunPath = $wintunTarget
        WintunSha256 = $Plan.WintunSha256
    }
}

function Test-DevourHysteria2BuildEvidence {
    param($Manifest,[switch]$AllowOwnerSingleEngineBuild)
    if($null -eq $Manifest){return $false}
    foreach($entry in ([ordered]@{contract='RHY20004';sourceDirectory='third_party/hysteria'}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or $property.Value -isnot [string] -or $property.Value -cne $entry.Value){return $false}
    }
    $signature=$Manifest.PSObject.Properties['signature']
    $authenticode=$Manifest.PSObject.Properties['authenticode']
    $openPgp=$Manifest.PSObject.Properties['goOpenPgpLinked']
    if(-not $signature -or -not $authenticode -or -not $openPgp -or
        $signature.Value -isnot [string] -or $authenticode.Value -isnot [string]){return $false}
    if($signature.Value -ceq 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'){
        if($authenticode.Value -cne 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD' -or
            $openPgp.Value -isnot [bool] -or $openPgp.Value -ne $false){return $false}
        # Frozen legacy audited fixture: do not replace these with the new
        # single-build Windows pins. Removing owner metadata cannot manufacture
        # reproducibility/OpenPGP audit evidence for a new artifact.
        $legacyReproducibleWindowsFixture=[ordered]@{
            sourceTreeDigest='084338daf984b2053f5708d72db63296f6f6e9b5e2053ac233d2685de2dcdc59'
            sourceTreeFiles='3284'
            executableSha256='edd6c64357ab641722053c6f31b80228197a3866c29045b14716593aee661bda'
            executableBytes='23782912'
        }
        foreach($entry in $legacyReproducibleWindowsFixture.GetEnumerator()){
            $property=$Manifest.PSObject.Properties[$entry.Key]
            if(-not $property -or $property.Value -is [Array] -or [string]$property.Value -cne $entry.Value){return $false}
        }
        foreach($name in @('ownerBuildCount','reproducibilityVerified','symbolAudit','ownerCpuLimitMax2','sourceTreeDigestScope','sourceTreeExcludedFiles')){
            if($Manifest.PSObject.Properties[$name]){return $false}
        }
        return $true
    }
    if(-not $AllowOwnerSingleEngineBuild -or
        $signature.Value -cne 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD' -or
        $authenticode.Value -cne 'NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD' -or $null -ne $openPgp.Value){return $false}
    foreach($entry in ([ordered]@{symbolAudit='NOT_RUN_OWNER_CPU_LIMIT';sourceTreeDigestScope='BUILD_INPUTS_EXCLUDING_SECRET_TEST_FIXTURES_V1'}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or $property.Value -isnot [string] -or $property.Value -cne $entry.Value){return $false}
    }
    foreach($entry in ([ordered]@{ownerBuildCount=1}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or ($property.Value -isnot [int] -and $property.Value -isnot [long]) -or $property.Value -ne $entry.Value){return $false}
    }
    # Evidence validates the declaration's type; the full bundle validator
    # compares the count with its canonical pinned source-tree file count.
    $sourceFiles=$Manifest.PSObject.Properties['sourceTreeFiles']
    if(-not $sourceFiles -or ($sourceFiles.Value -isnot [int] -and $sourceFiles.Value -isnot [long]) -or $sourceFiles.Value -le 0){return $false}
    foreach($entry in ([ordered]@{reproducibilityVerified=$false;ownerCpuLimitMax2=$true}).GetEnumerator()){
        $property=$Manifest.PSObject.Properties[$entry.Key]
        if(-not $property -or $property.Value -isnot [bool] -or $property.Value -ne $entry.Value){return $false}
    }
    $excluded=$Manifest.PSObject.Properties['sourceTreeExcludedFiles']
    $expected=@('core/internal/integration_tests/test.key','app/internal/http/test.key','vendor/github.com/subosito/gotenv/.env')
    if(-not $excluded -or $excluded.Value -isnot [Array] -or $excluded.Value.Count -ne $expected.Count){return $false}
    for($i=0;$i -lt $expected.Count;$i++){
        if($excluded.Value[$i] -isnot [string] -or $excluded.Value[$i] -cne $expected[$i]){return $false}
    }
    return $true
}

function Test-Hysteria2Bundle {
    param(
        [string] $LocalPath,
        [string] $LocalManifestPath
    )
    if ($LocalPath) { Retain-DevourPrivilegedInput $LocalPath }

    if (-not $LocalPath) {
        throw '-EnableHysteria2 requires the packaged engines/hysteria2/hysteria.exe or an explicit -Hysteria2ExecutablePath.'
    }
    if (-not (Test-Path -LiteralPath $LocalPath -PathType Leaf) -or
        [IO.Path]::GetFileName($LocalPath) -cne 'hysteria.exe') {
        throw "Hysteria2 engine must be an existing file named exactly hysteria.exe: '$LocalPath'."
    }
    $bundleRoot = Split-Path -Parent (Resolve-Path -LiteralPath $LocalPath)
    if (-not $LocalManifestPath) {
        $LocalManifestPath = Join-Path $bundleRoot 'hysteria.manifest.json'
    }
    $licensePath = Join-Path $bundleRoot 'hysteria-license.md'
    foreach($input in @($LocalManifestPath,$licensePath)){Retain-DevourPrivilegedInput $input}
    foreach ($bundleFile in @(
            $LocalManifestPath,
            $licensePath)) {
        if (-not (Test-Path -LiteralPath $bundleFile -PathType Leaf)) {
            throw "Hysteria2 RHY20004 bundle file not found: '$bundleFile'."
        }
    }

    $actualHash = (Get-FileHash -LiteralPath $LocalPath `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    $actualBytes = (Get-Item -LiteralPath $LocalPath).Length
    $licenseHash = (Get-FileHash -LiteralPath $licensePath `
        -Algorithm SHA256).Hash.ToLowerInvariant()
    $licenseBytes = (Get-Item -LiteralPath $licensePath).Length
    if ($licenseHash -ne $PinnedHysteria2LicenseSha256 -or
        $licenseBytes -ne $PinnedHysteria2LicenseBytes) {
        throw 'Hysteria2 license failed its exact byte/hash contract.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $LocalPath
    if ($signature.Status -ne 'NotSigned') {
        throw "Hysteria2 source-built signature state is '$($signature.Status)', expected NotSigned."
    }

    try {
        $manifest = Get-Content -LiteralPath $LocalManifestPath -Raw `
            -Encoding utf8 | ConvertFrom-Json
    }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught29=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        throw (New-DevourInstallException -SourceFailure $_ -ContextMessage "Hysteria2 manifest is not valid JSON: $($_.Exception.Message)")
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught29 -Secondary $_ -Result 'HandlingFailed'}
    }
    $contract = $manifest.PSObject.Properties['contract']
    if ($contract -and $contract.Value -ceq 'RHY20005') {
        $manifest = Read-DevourWindowsEngineReleaseReceipt -Path $LocalManifestPath -Contract RHY20005
        if ($actualHash -cne $manifest.executableSha256 -or $actualBytes -ne $manifest.executableBytes -or
            $licenseHash -cne $manifest.licenseSha256 -or $licenseBytes -ne $manifest.licenseBytes) {
            throw 'Hysteria2 RHY20005 executable or license does not match the reviewed receipt.'
        }
        return @{
            Executable = (Resolve-Path -LiteralPath $LocalPath).Path
            Manifest = $LocalManifestPath
            License = $licensePath
            Sha256 = $actualHash
        }
    }
    if ($actualHash -cne $PinnedHysteria2Sha256 -or $actualBytes -ne $PinnedHysteria2Bytes) {
        throw 'Hysteria2 executable failed the exact RHY20004 byte/hash contract.'
    }
    $expectedManifest = [ordered]@{
        contract = 'RHY20004'
        version = '2.12.1'
        tag = 'app/v2.12.1'
        sourceRepository = 'https://github.com/apernet/hysteria.git'
        sourceCommit = '14e9fff1d972ab0187ac7fcf75b9514dc8664065'
        sourceTree = '39ad00e06933ebcc3077e825cc0ac969875a03cd'
        sourceDirectory = 'third_party/hysteria'
        sourceTreeDigest = $PinnedHysteria2SourceTreeDigest
        sourceTreeFiles = [string]$PinnedHysteria2SourceTreeFiles
        dependencyCompressVersion = 'v1.18.7'
        dependencyCryptoVersion = 'v0.56.0'
        dependencyTextVersion = 'v0.41.0'
        dependencyOverlayRecordSha256 = $PinnedHysteria2OverlayRecordSha256
        goVersion = 'go1.26.6'
        goExecutableSha256 = $PinnedEngineGoExecutableSha256
        platform = 'windows'
        architecture = 'amd64'
        executable = 'hysteria.exe'
        executableBytes = [string]$PinnedHysteria2Bytes
        executableSha256 = $PinnedHysteria2Sha256
        license = 'MIT'
        licenseFile = 'hysteria-license.md'
        licenseBytes = [string]$PinnedHysteria2LicenseBytes
        licenseSha256 = $PinnedHysteria2LicenseSha256
        configTransport = 'LOCAL_SYSTEM_ONLY_NAMED_PIPE'
        processContainment = 'JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE'
        routingPolicy = 'UNDERLAY_BOUND_JOURNALED_IPHELPER_WFP'
        acceptance = 'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
    }
    foreach ($entry in $expectedManifest.GetEnumerator()) {
        $property = $manifest.PSObject.Properties[$entry.Key]
        if (-not $property -or [string]$property.Value -cne $entry.Value) {
            throw "Hysteria2 RHY20004 manifest field '$($entry.Key)' is missing or does not match the compiled contract."
        }
    }
    if (-not (Test-DevourHysteria2BuildEvidence -Manifest $manifest -AllowOwnerSingleEngineBuild:$AllowOwnerSingleEngineBuild)) {
        throw 'Hysteria2 owner build evidence requires explicit -AllowOwnerSingleEngineBuild and pinned audit metadata.'
    }
    return @{
        Executable = (Resolve-Path -LiteralPath $LocalPath).Path
        Manifest = $LocalManifestPath
        License = $licensePath
        Sha256 = $actualHash
    }
}

function Install-Hysteria2Engine {
    param([string] $Root, [hashtable] $Plan)

    $engineRoot = Join-Path $Root 'engines\hysteria2'
    Assert-DevourPrivilegedPathChain -Path $engineRoot -CreateDirectory
    $target = Join-Path $engineRoot 'hysteria.exe'
    Copy-FileIfDifferent -Source $Plan.Executable -Destination $target
    Copy-FileIfDifferent -Source $Plan.Manifest `
        -Destination (Join-Path $engineRoot 'hysteria.manifest.json')
    Copy-FileIfDifferent -Source $Plan.License `
        -Destination (Join-Path $engineRoot 'hysteria-license.md')
    if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.
            ToLowerInvariant() -ne $Plan.Sha256) {
        throw 'Installed Hysteria2 executable changed during copy.'
    }
    return @{ Path = $target; Sha256 = $Plan.Sha256 }
}

function Test-DevourXrayBuildEvidence {
    param($Manifest)
    if ($null -eq $Manifest) { return $false }
    $expected = [ordered]@{
        contract = 'RXRY0004'
        sourceDirectory = 'third_party/xray-core'
        sourceTreeDigest = 'bbc00a2a7e2158d3492cfd8abdd9e4a0b04dad81f264a75aa0b19471fbb314a3'
        dependencyAmneziawgGoVersion = 'v3.0.1'
        amneziawgGoSourceTreeDigest = '4a8a48648896df71c2200dbc8da1d29e08f543a5f7b3239071a7d7f911e7cded'
        signature = 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'
        authenticode = 'NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD'
        configTransport = 'INHERITED_LENGTH_FRAMED_STDIN_PIPE'
        processContainment = 'JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE'
        applicationRouting = 'XRAY_PROCESS_SPLIT_V1'
    }
    foreach ($entry in $expected.GetEnumerator()) {
        $property = $Manifest.PSObject.Properties[$entry.Key]
        if (-not $property -or $property.Value -isnot [string] -or $property.Value -cne $entry.Value) { return $false }
    }
    foreach ($entry in ([ordered]@{sourceTreeFiles=3815;amneziawgGoSourceTreeFiles=79}).GetEnumerator()) {
        $property = $Manifest.PSObject.Properties[$entry.Key]
        if (-not $property -or ($property.Value -isnot [int] -and $property.Value -isnot [long]) -or
            $property.Value -ne $entry.Value) { return $false }
    }
    foreach ($entry in ([ordered]@{goOpenPgpLinked=$false;reproducibilityVerified=$true}).GetEnumerator()) {
        $property = $Manifest.PSObject.Properties[$entry.Key]
        if (-not $property -or $property.Value -isnot [bool] -or $property.Value -ne $entry.Value) { return $false }
    }
    return $true
}

function Test-XrayRealityBundle {
    param(
        [string] $LocalPath,
        [string] $LocalManifestPath
    )
    if ($LocalPath) { Retain-DevourPrivilegedInput $LocalPath }

    if (-not $LocalPath) {
        throw '-EnableXrayReality requires the packaged engines/xray/xray.exe or an explicit -XrayExecutablePath.'
    }
    if (-not (Test-Path -LiteralPath $LocalPath -PathType Leaf) -or
        [IO.Path]::GetFileName($LocalPath) -cne 'xray.exe') {
        throw "Xray engine must be an existing file named exactly xray.exe: '$LocalPath'."
    }
    $bundleRoot = Split-Path -Parent (Resolve-Path -LiteralPath $LocalPath)
    if (-not $LocalManifestPath) {
        $LocalManifestPath = Join-Path $bundleRoot 'xray.manifest.json'
    }
    Retain-DevourPrivilegedInput $LocalManifestPath
    if (-not (Test-Path -LiteralPath $LocalManifestPath -PathType Leaf)) {
        throw "Xray manifest is missing: '$LocalManifestPath'."
    }
    try {
        $manifest = Get-Content -LiteralPath $LocalManifestPath -Raw `
            -Encoding utf8 | ConvertFrom-Json
    }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught30=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        throw (New-DevourInstallException -SourceFailure $_ -ContextMessage "Xray manifest is not valid JSON: $($_.Exception.Message)")
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught30 -Secondary $_ -Result 'HandlingFailed'}
    }
    $contract = $manifest.PSObject.Properties['contract']
    $releaseReceipt = $contract -and $contract.Value -ceq 'RXRY0005'
    $expectedBytes = $PinnedXrayBytes
    $expectedSha256 = $PinnedXraySha256
    $expectedGoMetadata = 'go1.26.6 windows/amd64'
    if ($releaseReceipt) {
        $manifest = Read-DevourWindowsEngineReleaseReceipt -Path $LocalManifestPath -Contract RXRY0005
        $expectedBytes = $manifest.executableBytes
        $expectedSha256 = $manifest.executableSha256
        $expectedGoMetadata = "$($manifest.goVersion) windows/amd64"
    }
    $bundle = [ordered]@{
        executable = @{ Path = (Resolve-Path -LiteralPath $LocalPath).Path; Bytes = $expectedBytes; Sha256 = $expectedSha256 }
        wintun = @{ Path = (Join-Path $bundleRoot 'wintun.dll'); Bytes = $PinnedXrayWintunBytes; Sha256 = $PinnedXrayWintunSha256 }
        license = @{ Path = (Join-Path $bundleRoot 'xray-license.txt'); Bytes = $PinnedXrayLicenseBytes; Sha256 = $PinnedXrayLicenseSha256 }
        wintunLicense = @{ Path = (Join-Path $bundleRoot 'wintun-license.txt'); Bytes = $PinnedXrayWintunLicenseBytes; Sha256 = $PinnedXrayWintunLicenseSha256 }
    }
    foreach($entry in $bundle.GetEnumerator()){Retain-DevourPrivilegedInput $entry.Value.Path}
    foreach ($entry in $bundle.GetEnumerator()) {
        $metadata = $entry.Value
        if (-not (Test-Path -LiteralPath $metadata.Path -PathType Leaf)) {
            throw "Xray RXRY0004 bundle file '$($entry.Key)' is missing: '$($metadata.Path)'."
        }
        $item = Get-Item -LiteralPath $metadata.Path
        $hash = (Get-FileHash -LiteralPath $metadata.Path `
            -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($item.Length -ne $metadata.Bytes -or
            $hash -ne $metadata.Sha256) {
            throw "Xray RXRY0004 bundle file '$($entry.Key)' failed its exact byte/hash contract."
        }
    }
    $xraySignature = Get-AuthenticodeSignature -LiteralPath $LocalPath
    if ($xraySignature.Status -ne 'NotSigned') {
        throw "Xray source-built signature state is '$($xraySignature.Status)', expected NotSigned with exact hash pinning."
    }
    $wintunSignature = Get-AuthenticodeSignature `
        -LiteralPath $bundle.wintun.Path
    if ($wintunSignature.Status -ne 'Valid' -or
        $wintunSignature.SignerCertificate.Thumbprint -ne
            $PinnedXrayWintunSignerThumbprint) {
        throw 'Xray side-by-side Wintun has an invalid or unexpected signer.'
    }
    $versionResult=Invoke-DevourBoundedCommand $LocalPath @('version') 15
    $versionText=$versionResult.Output
    if ($versionResult.ExitCode -ne 0 -or
        $versionText -notmatch [regex]::Escape('Xray 26.3.27') -or
        $versionText -notmatch [regex]::Escape('d2758a0') -or
        $versionText -notmatch [regex]::Escape($expectedGoMetadata)) {
        throw 'Xray embedded version, commit, or Go toolchain does not match the stable pin.'
    }
    if ($releaseReceipt) { return @{ Files = $bundle; Manifest = $LocalManifestPath } }
    $expectedManifest = [ordered]@{
        contract = 'RXRY0004'
        version = '26.3.27'
        tag = 'v26.3.27'
        sourceRepository = 'https://github.com/XTLS/Xray-core.git'
        sourceCommit = 'd2758a023cd7f4174a5a5fa4ff66e487d4342ba0'
        sourceTree = 'dbcb1d31713edfcf5860cf35feee0632e9117893'
        sourceDirectory = 'third_party/xray-core'
        sourceTreeDigest = $PinnedXraySourceTreeDigest
        sourceTreeFiles = [string]$PinnedXraySourceTreeFiles
        upstreamGoModSha256 =
            '59b6bcc54671552945b07780021177a137a1e85d4c32b374e9a49a68ae018749'
        upstreamGoSumSha256 =
            '73b6160af7e1cc8769d5a5911fb931e8f0659e967314e2748c83fe315c922d14'
        goVersion = 'go1.26.6'
        goExecutableSha256 = $PinnedEngineGoExecutableSha256
        goModBytes = [string]$PinnedXrayGoModBytes
        goModSha256 = $PinnedXrayGoModSha256
        goSumBytes = [string]$PinnedXrayGoSumBytes
        goSumSha256 = $PinnedXrayGoSumSha256
        dependencyGrpcVersion = 'v1.83.2'
        dependencyCryptoVersion = 'v0.56.0'
        dependencyNetVersion = 'v0.58.0'
        dependencyTextVersion = 'v0.41.0'
        platform = 'windows'
        architecture = 'amd64'
        executable = 'xray.exe'
        executableBytes = [string]$PinnedXrayBytes
        executableSha256 = $PinnedXraySha256
        wintunVersion = '0.14.1'
        wintun = 'wintun.dll'
        wintunBytes = [string]$PinnedXrayWintunBytes
        wintunSha256 = $PinnedXrayWintunSha256
        wintunSignerThumbprint = $PinnedXrayWintunSignerThumbprint
        license = 'MPL-2.0'
        licenseFile = 'xray-license.txt'
        licenseBytes = [string]$PinnedXrayLicenseBytes
        licenseSha256 = $PinnedXrayLicenseSha256
        wintunLicenseFile = 'wintun-license.txt'
        wintunLicenseBytes = [string]$PinnedXrayWintunLicenseBytes
        wintunLicenseSha256 = $PinnedXrayWintunLicenseSha256
        configTransport = 'INHERITED_LENGTH_FRAMED_STDIN_PIPE'
        processContainment = 'JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE'
        routingPolicy = 'UNDERLAY_BOUND_JOURNALED_IPHELPER_WFP'
        acceptance = 'ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
    }
    foreach ($entry in $expectedManifest.GetEnumerator()) {
        $property = $manifest.PSObject.Properties[$entry.Key]
        if (-not $property -or [string]$property.Value -cne $entry.Value) {
            throw "Xray RXRY0004 manifest field '$($entry.Key)' is missing or does not match the compiled contract."
        }
    }
    if(-not (Test-DevourXrayBuildEvidence -Manifest $manifest)){
        throw 'Xray RXRY0004 reproducibility or vendored AmneziaWG-Go evidence failed verification.'
    }
    return @{ Files = $bundle; Manifest = $LocalManifestPath }
}

function Install-XrayRealityEngine {
    param([string] $Root, [hashtable] $Plan)

    $engineRoot = Join-Path $Root 'engines\xray'
    Assert-DevourPrivilegedPathChain -Path $engineRoot -CreateDirectory
    foreach ($entry in $Plan.Files.GetEnumerator()) {
        Copy-FileIfDifferent -Source $entry.Value.Path `
            -Destination (Join-Path $engineRoot `
                ([IO.Path]::GetFileName($entry.Value.Path)))
    }
    Copy-FileIfDifferent -Source $Plan.Manifest `
        -Destination (Join-Path $engineRoot 'xray.manifest.json')
    $target = Join-Path $engineRoot 'xray.exe'
    $wintunTarget = Join-Path $engineRoot 'wintun.dll'
    if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.
            ToLowerInvariant() -ne $Plan.Files.executable.Sha256 -or
        (Get-FileHash -LiteralPath $wintunTarget -Algorithm SHA256).Hash.
            ToLowerInvariant() -ne $PinnedXrayWintunSha256) {
        throw 'Installed Xray executable or Wintun changed during copy.'
    }
    return @{
        Path = $target
        Sha256 = $Plan.Files.executable.Sha256
        WintunPath = $wintunTarget
        WintunSha256 = $PinnedXrayWintunSha256
    }
}

function Assert-PinnedOpenVpnFile {
    param(
        [string] $Path,
        [long] $ExpectedBytes,
        [string] $ExpectedSha256,
        [string] $ExpectedSignerThumbprint,
        [switch] $RetainForUse
    )

    $held=Hold-DevourPrivilegedFile $Path
    $retained=$false
    $r11Final31=$null
    try {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Pinned OpenVPN file not found: '$Path'."
    }
    $item = Get-Item -LiteralPath $Path
    $actualSha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.
        ToLowerInvariant()
    if ($item.Length -ne $ExpectedBytes -or
        $actualSha256 -ne $ExpectedSha256.ToLowerInvariant()) {
        throw "OpenVPN file '$($item.Name)' failed its exact byte/hash contract."
    }
    if ($ExpectedSignerThumbprint) {
        $signature = Get-AuthenticodeSignature -LiteralPath $Path
        $actualThumbprint = if ($signature.SignerCertificate) {
            $signature.SignerCertificate.Thumbprint
        } else {
            ''
        }
        if ($signature.Status -ne 'Valid' -or
            $actualThumbprint -cne $ExpectedSignerThumbprint) {
            throw "OpenVPN file '$($item.Name)' has an invalid or unexpected signer."
        }
    }
    if($RetainForUse){$Script:PrivilegedPathHandles.Add($held);$retained=$true}
    
    }catch {$r11Final31=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {if(-not $retained){$held.Dispose()}
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final31 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Invoke-OpenVpnTapctl {
    param([string] $TapctlPath, [string[]] $Arguments)

    Assert-PinnedOpenVpnFile -Path $TapctlPath -ExpectedBytes $PinnedOpenVpnTapctlBytes -ExpectedSha256 $PinnedOpenVpnTapctlSha256 -ExpectedSignerThumbprint $PinnedOpenVpnSignerThumbprint -RetainForUse
    $result=Invoke-DevourBoundedCommand $TapctlPath $Arguments 30
    $script:LASTEXITCODE=$result.ExitCode
    $output=@($result.Output -split "`r?`n")
    if ($LASTEXITCODE -ne 0) {
        throw "tapctl $($Arguments[0]) failed with exit code $LASTEXITCODE."
    }
    return $output
}

function ConvertTo-DevourAdapterGuid {
    param([object] $Value)
    # MSFT_NetAdapter exposes InterfaceGuid as a string. Keep compatibility
    # with Guid callers while refusing missing/malformed inventory identity.
    $guid = [Guid]::Empty
    if (($Value -isnot [string] -and $Value -isnot [Guid]) -or
        -not [Guid]::TryParse([string]$Value, [ref]$guid) -or $guid -eq [Guid]::Empty) {
        throw (New-DevourInstallException -Code 'RB_OPENVPN_ADAPTER_REFUSED' -ContextMessage 'Adapter InterfaceGuid is missing, empty or malformed; ownership cannot be proved.')
    }
    return $guid.ToString('B').ToUpperInvariant()
}

function Get-OpenVpnAdapterRecords {
    param([string] $TapctlPath)

    $output = @(Invoke-OpenVpnTapctl -TapctlPath $TapctlPath -Arguments @('list'))
    $records = @()
    foreach ($line in $output) {
        if ([string]::IsNullOrWhiteSpace([string]$line)) { continue }
        $columns = ([string]$line) -split "`t", 3
        $parsedGuid = [Guid]::Empty
        if ($columns.Count -ne 3 -or
            -not [Guid]::TryParseExact($columns[0], 'B', [ref]$parsedGuid) -or
            $parsedGuid -eq [Guid]::Empty -or -not $columns[1] -or -not $columns[2]) {
            throw 'tapctl returned an invalid adapter identity record.'
        }
        $records += [pscustomobject]@{
            Guid = $parsedGuid.ToString('B').ToUpperInvariant()
            Name = $columns[1]
            HardwareId = $columns[2].ToLowerInvariant()
        }
    }
    return @($records)
}

function Test-OpenVpnLegacyNsisInstallation {
    # Exact pinned MSI AppSearch NSIS_OPENVPN -> RegLocator nsis.reg.path:
    # HKLM, 64-bit view (Type=17), this key and UninstallString. Treat even a
    # stale nonempty marker as requiring operator review, without executing or
    # dereferencing the uninstaller command or modifying the shared product.
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64)
    $legacy = $null
    $r11Final32=$null
    try {
        $legacy = $machine.OpenSubKey(
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenVPN', $false)
        if ($null -eq $legacy) { return $false }
        $value = $legacy.GetValue('UninstallString', $null,
            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -eq $value) { return $false }
        if ($value -isnot [string]) { throw 'Invalid legacy OpenVPN installation marker; operator review required.' }
        return -not [string]::IsNullOrWhiteSpace($value)
    
    }catch {$r11Final32=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {
        if ($null -ne $legacy) { $legacy.Dispose() }
        $machine.Dispose()
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final32 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Assert-OpenVpnInstallCompatibility {
    if (Test-OpenVpnLegacyNsisInstallation) {
        throw 'Legacy NSIS OpenVPN detected. The pinned MSI refuses this installation. Arrange an operator-approved migration before provisioning; no automatic uninstall or VPN changes were performed.'
    }
}

function Get-OpenVpnOwnershipValueName {
    param([string] $InterfaceAlias)

    if ($InterfaceAlias -ceq $OpenVpnInterfaceAlias) { return 'OpenVpnAdapterGuid' }
    if ($InterfaceAlias -ceq $OpenVpnLanInterfaceAlias) { return 'OpenVpnLanAdapterGuid' }
    throw 'Unrecognized Devour OpenVPN adapter alias.'
}

function Get-OpenVpnAdapterDriverContract {
    param([string] $InterfaceAlias)

    if ($InterfaceAlias -ceq $OpenVpnInterfaceAlias) {
        # Compared with Get-NetAdapter's DriverVersionString, which Windows
        # always reports with four components: ovpn-dco 2.8.3 reads '2.8.3.0'.
        # The three-component form rejected every correct installation.
        return @{ CreateHardwareId = 'ovpn-dco'; HardwareIds = @('ovpn-dco')
            ComponentId = 'ovpn-dco'; DriverVersion = '2.8.3.0' }
    }
    if ($InterfaceAlias -ceq $OpenVpnLanInterfaceAlias) {
        # The upstream INF accepts root-enumerated and legacy hardware IDs;
        # neither is ownership evidence without the separately recorded GUID.
        return @{ CreateHardwareId = 'root\tap0901'; HardwareIds = @('root\tap0901', 'tap0901')
            ComponentId = 'tap0901'; DriverVersion = $PinnedOpenVpnTapDriverVersion }
    }
    throw 'Unrecognized Devour OpenVPN adapter alias.'
}

function Test-DevourOpenVpnAdapterComponent {
    param($Value,$Driver)
    if($Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value)){return $false}
    # MSFT_NetAdapter may report the root-enumerated hardware ID as its
    # ComponentID. Admit only this pinned driver's known IDs; neither spelling
    # nor case replaces the independent recorded GUID/alias/version proof.
    foreach($known in @($Driver.HardwareIds)+@($Driver.ComponentId)){
        if($known -is [string] -and [StringComparer]::OrdinalIgnoreCase.Equals($Value,$known)){return $true}
    }
    return $false
}

function Read-DevourUninstalledOpenVpnOwnership {
    # Cleanup debt contains exact GUIDs only. It is never a user allowlist,
    # executable/path pin, bootstrap tuple, or authority to start a service.
    $result=[ordered]@{}
    $path=Join-Path $InstallRoot '.openvpn-uninstalled-adapters-v1.json'
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){return ,$result}
    Assert-DevourProtectedNamespace -Root $InstallRoot
    $held=Hold-DevourPrivilegedFile $path
        $r11Final90077=$null
    try {
        if((Get-Item -LiteralPath $path).Length -gt 4096){throw 'Uninstalled adapter ownership exceeds bound'}
        $text=[IO.File]::ReadAllText($path,[Text.UTF8Encoding]::new($false,$true))
        $doc=$text|ConvertFrom-Json -ErrorAction Stop
        if(-not$doc -or @($doc.PSObject.Properties).Count -ne 3 -or
           -not$doc.PSObject.Properties['magic'] -or $doc.magic -cne 'RBOVDEBT1' -or
           -not$doc.PSObject.Properties['root'] -or $doc.root -cne $InstallRoot -or
           -not$doc.PSObject.Properties['adapters'] -or $doc.adapters -isnot [pscustomobject] -or
           @($doc.adapters.PSObject.Properties).Count -gt 2 -or
           ($doc|ConvertTo-Json -Depth 4 -Compress) -cne $text){throw 'Foreign or noncanonical uninstalled adapter ownership'}
        foreach($entry in $doc.adapters.PSObject.Properties){
            $guid=[Guid]::Empty
            if($entry.Name -cnotin @('OpenVpnAdapterGuid','OpenVpnLanAdapterGuid') -or $entry.Value -isnot [string] -or
               -not[Guid]::TryParseExact($entry.Value,'B',[ref]$guid) -or $guid -eq [Guid]::Empty -or
               $entry.Value -cne $guid.ToString('B').ToUpperInvariant()){throw 'Invalid uninstalled adapter GUID evidence'}
            $result[$entry.Name]=$entry.Value
        }
        }catch {$r11Final90077=(Initialize-DevourPrimaryFailure -Failure $_);throw}
        finally {try {$held.Dispose()}catch {Throw-DevourPrimaryFailure -Primary $r11Final90077 -Secondary $_ -Result 'FinalizerFailed'}}
    return ,$result
}

function Write-DevourUninstalledOpenVpnOwnership {
    param([Collections.IDictionary]$Ownership)
    $path=Join-Path $InstallRoot '.openvpn-uninstalled-adapters-v1.json'
    if(-not$Ownership.Count){
        if(Test-Path -LiteralPath $path -PathType Leaf){Remove-DevourCanonicalUninstallFile $path}
        return
    }
    $adapters=[ordered]@{}
    foreach($name in @('OpenVpnAdapterGuid','OpenVpnLanAdapterGuid')){
        if(-not$Ownership.Contains($name)){continue}
        $guid=[Guid]::Empty;$raw=[string]$Ownership[$name]
        if(-not[Guid]::TryParseExact($raw,'B',[ref]$guid) -or $guid -eq [Guid]::Empty -or $raw -cne $guid.ToString('B').ToUpperInvariant()){throw 'Invalid adapter cleanup ownership; principal retained until metadata can be protected'}
        $adapters[$name]=$raw
    }
    if($adapters.Count -ne $Ownership.Count){throw 'Unknown adapter cleanup ownership field'}
    $doc=[ordered]@{magic='RBOVDEBT1';root=$InstallRoot;adapters=$adapters}
    Assert-DevourProtectedNamespace -Root $InstallRoot
    Write-DevourPrivateBytes $path ([Text.UTF8Encoding]::new($false).GetBytes(($doc|ConvertTo-Json -Depth 4 -Compress)))
}

function Save-DevourUninstalledOpenVpnOwnership {
    $ownership=Read-DevourUninstalledOpenVpnOwnership
    foreach($alias in @($OpenVpnInterfaceAlias,$OpenVpnLanInterfaceAlias)){
        $guid=Get-OwnedOpenVpnAdapterGuid $alias
        if($guid){$ownership[(Get-OpenVpnOwnershipValueName $alias)]=$guid}
    }
    Write-DevourUninstalledOpenVpnOwnership $ownership
}

function Remove-DevourUninstalledOpenVpnOwnershipValue {
    param([string]$ValueName)
    if($ValueName -cnotin @('OpenVpnAdapterGuid','OpenVpnLanAdapterGuid')){throw 'Unknown adapter cleanup ownership field'}
    $ownership=Read-DevourUninstalledOpenVpnOwnership
    if($ownership.Contains($ValueName)){$ownership.Remove($ValueName);Write-DevourUninstalledOpenVpnOwnership $ownership}
}

function Get-OwnedOpenVpnAdapterGuid {
    param([string] $InterfaceAlias)

    $valueName = Get-OpenVpnOwnershipValueName -InterfaceAlias $InterfaceAlias
    $property=$null
    if(Test-Path -LiteralPath $RegistryPath){$item=Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop;$property=$item.PSObject.Properties[$valueName]}
    if(-not$property){
        $debt=Read-DevourUninstalledOpenVpnOwnership
        if($debt.Contains($valueName)){return [string]$debt[$valueName]}
        return $null
    }
    $parsedGuid = [Guid]::Empty
    if (-not [Guid]::TryParseExact([string]$property.Value, 'B', [ref]$parsedGuid) -or
        $parsedGuid -eq [Guid]::Empty) {
        throw (New-DevourInstallException -Code 'RB_OPENVPN_ADAPTER_REFUSED')
    }
    return $parsedGuid.ToString('B').ToUpperInvariant()
}

function Assert-OpenVpnAdapterIdentity {
    param([string] $InterfaceAlias, [string] $OwnedGuid, [object[]] $Records)

    $driver = Get-OpenVpnAdapterDriverContract -InterfaceAlias $InterfaceAlias
    $matching = @($Records | Where-Object { $_.Guid -ceq $OwnedGuid })
    $aliasRecords = @($Records | Where-Object { $_.Name -ieq $InterfaceAlias })
    if ($matching.Count -ne 1 -or $aliasRecords.Count -ne 1 -or
        $matching[0].Name -cne $InterfaceAlias -or
        $matching[0].HardwareId -cnotin $driver.HardwareIds -or
        $aliasRecords[0].Guid -cne $OwnedGuid) {
        throw "Stored '$InterfaceAlias' ownership does not match one exact $($driver.ComponentId) adapter."
    }

    $adapter = @(Get-NetAdapter -IncludeHidden -Name $InterfaceAlias -ErrorAction Stop)
    if ($adapter.Count -ne 1 -or $adapter[0].Name -cne $InterfaceAlias -or
        -not(Test-DevourOpenVpnAdapterComponent $adapter[0].ComponentID $driver) -or
        $adapter[0].DriverVersionString -cne $driver.DriverVersion -or
        (ConvertTo-DevourAdapterGuid $adapter[0].InterfaceGuid) -cne $OwnedGuid) {
        throw "The '$InterfaceAlias' adapter did not resolve to its owned GUID and pinned $($driver.ComponentId) $($driver.DriverVersion) driver."
    }
}

function Assert-OpenVpnLanDhcp {
    param([string] $InterfaceAlias, [string] $OwnedGuid, [switch] $AllowEnable)

    if ($InterfaceAlias -cne $OpenVpnLanInterfaceAlias) { return }
    if ((Get-OwnedOpenVpnAdapterGuid -InterfaceAlias $InterfaceAlias) -cne $OwnedGuid) {
        throw 'LAN DHCP setup requires the exact recorded owned adapter.'
    }
    $adapter = @(Get-NetAdapter -IncludeHidden -Name $InterfaceAlias -ErrorAction Stop)
    if ($adapter.Count -ne 1 -or $adapter[0].Name -cne $InterfaceAlias -or
        $adapter[0].ifIndex -le 0 -or
        (ConvertTo-DevourAdapterGuid $adapter[0].InterfaceGuid) -cne $OwnedGuid) {
        throw 'LAN DHCP setup could not bind the exact owned interface.'
    }
    $index = $adapter[0].ifIndex
    $ip = @(Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction Stop)
    if ($ip.Count -ne 1 -or $ip[0].InterfaceIndex -ne $index -or
        $ip[0].InterfaceAlias -cne $InterfaceAlias) {
        throw 'LAN DHCP setup could not identify its IPv4 interface.'
    }
    if ([string]$ip[0].Dhcp -cne 'Enabled') {
        if (-not $AllowEnable) {
            throw 'Existing owned LAN TAP adapter has DHCP disabled; operator review is required before provisioning.'
        }
        # Only a newly created, recorded adapter may be configured. Never
        # overwrite an existing owned static configuration during reinstall.
        Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Enabled -ErrorAction Stop
        $ip = @(Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction Stop)
    }
    $adapter = @(Get-NetAdapter -IncludeHidden -Name $InterfaceAlias -ErrorAction Stop)
    if ($ip.Count -ne 1 -or $ip[0].InterfaceIndex -ne $index -or
        $ip[0].InterfaceAlias -cne $InterfaceAlias -or [string]$ip[0].Dhcp -cne 'Enabled' -or
        $adapter.Count -ne 1 -or $adapter[0].ifIndex -ne $index -or
        (ConvertTo-DevourAdapterGuid $adapter[0].InterfaceGuid) -cne $OwnedGuid) {
        throw 'LAN TAP DHCP readback failed; ownership was retained for recovery.'
    }
}

function Ensure-OpenVpnAdapter {
    param([string] $TapctlPath, [string] $InterfaceAlias = $OpenVpnInterfaceAlias)

    $valueName = Get-OpenVpnOwnershipValueName -InterfaceAlias $InterfaceAlias
    $driver = Get-OpenVpnAdapterDriverContract -InterfaceAlias $InterfaceAlias
    $ownedGuid = Get-OwnedOpenVpnAdapterGuid -InterfaceAlias $InterfaceAlias
    $records = @(Get-OpenVpnAdapterRecords -TapctlPath $TapctlPath)
    if ($ownedGuid -and @($records | Where-Object { $_.Guid -ceq $ownedGuid }).Count -gt 0) {
        Assert-OpenVpnAdapterIdentity -InterfaceAlias $InterfaceAlias `
            -OwnedGuid $ownedGuid -Records $records
        Assert-OpenVpnLanDhcp -InterfaceAlias $InterfaceAlias -OwnedGuid $ownedGuid
        return
    }

    # Never adopt an alias alone, including legacy installs without ownership
    # records. A missing managed device may be recreated only if both inventories
    # agree that its old GUID and reserved alias are absent.
    $netAdapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
    if (@($records | Where-Object { $_.Name -ieq $InterfaceAlias }).Count -ne 0 -or
        @($netAdapters | Where-Object {
            $_.Name -ieq $InterfaceAlias -or ($ownedGuid -and
                (ConvertTo-DevourAdapterGuid $_.InterfaceGuid) -ceq $ownedGuid)
        }).Count -ne 0) {
        throw "Refusing to adopt an unrecorded or conflicting '$InterfaceAlias' adapter."
    }
    # Both inventories proved the old exact GUID absent; discard only that
    # stale cleanup observation before publishing a newly created device.
    Remove-DevourUninstalledOpenVpnOwnershipValue $valueName
    if (-not (Test-Path -LiteralPath $RegistryPath)) {
        New-DevourRestrictedRegistryKey -Path $RegistryPath
    }
    Set-RestrictedRegistryAcl -Path $RegistryPath

    Invoke-OpenVpnTapctl -TapctlPath $TapctlPath `
        -Arguments @('create', '--hwid', $driver.CreateHardwareId, '--name', $InterfaceAlias) | Out-Null
    $records = @(Get-OpenVpnAdapterRecords -TapctlPath $TapctlPath)
    $matching = @($records | Where-Object {
        $_.Name -ceq $InterfaceAlias -and $_.HardwareId -cin $driver.HardwareIds
    })
    if ($matching.Count -ne 1) {
        throw "Created '$InterfaceAlias' did not resolve to one adapter; no unproven ownership was recorded."
    }
    # Retain proven creation ownership even if subsequent driver validation or
    # provisioning of the other adapter fails. Uninstall can then retry exactly.
    New-ItemProperty -LiteralPath $RegistryPath -Name $valueName -PropertyType String `
        -Value $matching[0].Guid -Force | Out-Null
    Assert-OpenVpnAdapterIdentity -InterfaceAlias $InterfaceAlias `
        -OwnedGuid $matching[0].Guid -Records $records
    Assert-OpenVpnLanDhcp -InterfaceAlias $InterfaceAlias -OwnedGuid $matching[0].Guid -AllowEnable
}

function Remove-OpenVpnAdapter {
    param([string] $TapctlPath, [string] $InterfaceAlias = $OpenVpnInterfaceAlias)

    $ownedGuid = Get-OwnedOpenVpnAdapterGuid -InterfaceAlias $InterfaceAlias
    if (-not $ownedGuid) { return }
    if (-not (Test-Path -LiteralPath $TapctlPath -PathType Leaf)) {
        throw "Pinned tapctl is unavailable; '$InterfaceAlias' and its ownership record were left in place."
    }
    Assert-PinnedOpenVpnFile -Path $TapctlPath `
        -ExpectedBytes $PinnedOpenVpnTapctlBytes `
        -ExpectedSha256 $PinnedOpenVpnTapctlSha256 `
        -ExpectedSignerThumbprint $PinnedOpenVpnSignerThumbprint
    $records = @(Get-OpenVpnAdapterRecords -TapctlPath $TapctlPath)
    $matching = @($records | Where-Object { $_.Guid -ceq $ownedGuid })
    if ($matching.Count -gt 0) {
        Assert-OpenVpnAdapterIdentity -InterfaceAlias $InterfaceAlias `
            -OwnedGuid $ownedGuid -Records $records
        Invoke-OpenVpnTapctl -TapctlPath $TapctlPath -Arguments @('delete', $ownedGuid) | Out-Null
        $records = @(Get-OpenVpnAdapterRecords -TapctlPath $TapctlPath)
    }
    $remainingNetAdapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop |
        Where-Object { (ConvertTo-DevourAdapterGuid $_.InterfaceGuid) -ceq $ownedGuid })
    if (@($records | Where-Object { $_.Guid -ceq $ownedGuid }).Count -ne 0 -or
        $remainingNetAdapters.Count -ne 0) {
        throw "The owned '$InterfaceAlias' adapter is still present; retained ownership for retry."
    }
    $valueName = Get-OpenVpnOwnershipValueName -InterfaceAlias $InterfaceAlias
    if(Test-Path -LiteralPath $RegistryPath){
        $current=Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop
        if($current.PSObject.Properties[$valueName]){Remove-ItemProperty -LiteralPath $RegistryPath -Name $valueName -ErrorAction Stop}
    }
    Remove-DevourUninstalledOpenVpnOwnershipValue $valueName
    Write-Host "Removed or confirmed absent the Devour-owned $InterfaceAlias adapter."
}

function Remove-OpenVpnAdapters {
    # Use the same fixed machine-wide location as Install-OpenVpnEngine, also
    # during recovery after an interrupted install before EnableOpenVpn is set.
    $programFiles64 = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $tapctlPath = Join-Path $programFiles64 'OpenVPN\bin\tapctl.exe'
    foreach ($interfaceAlias in @($OpenVpnInterfaceAlias, $OpenVpnLanInterfaceAlias)) {
        Remove-OpenVpnAdapter -TapctlPath $tapctlPath -InterfaceAlias $interfaceAlias
    }
}

function Ensure-OpenVpnAdapters {
    param([string] $TapctlPath)

    $primaryGuid = Get-OwnedOpenVpnAdapterGuid -InterfaceAlias $OpenVpnInterfaceAlias
    $lanGuid = Get-OwnedOpenVpnAdapterGuid -InterfaceAlias $OpenVpnLanInterfaceAlias
    if ($primaryGuid -and $lanGuid -and $primaryGuid -ceq $lanGuid) {
        throw 'Primary and LAN OpenVPN adapters must have independent owned GUIDs.'
    }
    foreach ($interfaceAlias in @($OpenVpnInterfaceAlias, $OpenVpnLanInterfaceAlias)) {
        Ensure-OpenVpnAdapter -TapctlPath $TapctlPath -InterfaceAlias $interfaceAlias
    }
}

function Test-OpenVpnBundle {
    param(
        [string] $LocalInstallerPath,
        [string] $LocalManifestPath
    )
    if ($LocalInstallerPath) { Retain-DevourPrivilegedInput $LocalInstallerPath }

    if (-not [Environment]::Is64BitOperatingSystem) {
        throw 'The pinned OpenVPN candidate supports Windows amd64 only.'
    }
    if (-not $LocalInstallerPath -or
        -not (Test-Path -LiteralPath $LocalInstallerPath -PathType Leaf) -or
        [IO.Path]::GetFileName($LocalInstallerPath) -cne
            $PinnedOpenVpnInstallerName) {
        throw "-EnableOpenVpn requires the packaged engines/openvpn/$PinnedOpenVpnInstallerName candidate."
    }
    $bundleRoot = Split-Path -Parent `
        (Resolve-Path -LiteralPath $LocalInstallerPath)
    if (-not $LocalManifestPath) {
        $LocalManifestPath = Join-Path $bundleRoot 'openvpn.manifest.json'
    }
    $licensePath = Join-Path $bundleRoot 'openvpn-license.txt'
    foreach($input in @($LocalManifestPath,$licensePath)){Retain-DevourPrivilegedInput $input}
    foreach ($bundleFile in @($LocalManifestPath, $licensePath)) {
        if (-not (Test-Path -LiteralPath $bundleFile -PathType Leaf)) {
            throw "OpenVPN ROVPN001 bundle file not found: '$bundleFile'."
        }
    }
    Assert-PinnedOpenVpnFile -Path $LocalInstallerPath `
        -ExpectedBytes $PinnedOpenVpnInstallerBytes `
        -ExpectedSha256 $PinnedOpenVpnInstallerSha256 `
        -ExpectedSignerThumbprint $PinnedOpenVpnSignerThumbprint
    Assert-PinnedOpenVpnFile -Path $licensePath `
        -ExpectedBytes $PinnedOpenVpnLicenseBytes `
        -ExpectedSha256 $PinnedOpenVpnLicenseSha256 `
        -ExpectedSignerThumbprint ''

    try {
        $manifest = Get-Content -LiteralPath $LocalManifestPath -Raw `
            -Encoding utf8 | ConvertFrom-Json
    }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught33=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        throw (New-DevourInstallException -SourceFailure $_ -ContextMessage "OpenVPN manifest is not valid JSON: $($_.Exception.Message)")
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught33 -Secondary $_ -Result 'HandlingFailed'}
    }
    $expectedManifest = [ordered]@{
        contract = 'ROVPN001'
        version = '2.7.5'
        tag = 'v2.7.5'
        sourceRepository = 'https://github.com/OpenVPN/openvpn.git'
        sourceCommit = 'b25bb2a8bda814edab39b4246d4e296330a7a29e'
        sourceTree = '01e6f91ad64dda70f18b55f6d5a9b57e6ad012ad'
        platform = 'windows'
        architecture = 'amd64'
        installer = $PinnedOpenVpnInstallerName
        installerBytes = [string]$PinnedOpenVpnInstallerBytes
        installerSha256 = $PinnedOpenVpnInstallerSha256
        installerSignerThumbprint = $PinnedOpenVpnSignerThumbprint
        installFeatures = 'OpenVPN,Drivers.OvpnDco,Drivers.TAPWindows6'
        dcoVersion = '2.8.3'
        tapDriverVersion = $PinnedOpenVpnTapDriverVersion
        persistentAdapter = $OpenVpnInterfaceAlias
        licenseFile = 'openvpn-license.txt'
        licenseBytes = [string]$PinnedOpenVpnLicenseBytes
        licenseSha256 = $PinnedOpenVpnLicenseSha256
        configTransport = 'INHERITED_ANONYMOUS_STDIN_PIPE'
        processContainment = 'JOB_OBJECT_KILL_ON_CLOSE_GRACEFUL_SERVICE_EVENT'
        routingPolicy = 'NEGOTIATED_IPV4_ADOPTED_JOURNALED_IPHELPER_WFP'
        acceptance = 'ENGINE_INSTALLER_VERIFIED_NOT_LIVE_ACCEPTED'
    }
    foreach ($entry in $expectedManifest.GetEnumerator()) {
        $property = $manifest.PSObject.Properties[$entry.Key]
        if (-not $property -or [string]$property.Value -cne $entry.Value) {
            throw "OpenVPN ROVPN001 manifest field '$($entry.Key)' is missing or does not match the compiled contract."
        }
    }
    $expectedRuntime = [ordered]@{
        'openvpn.exe' = @($PinnedOpenVpnExecutableBytes, $PinnedOpenVpnExecutableSha256, $PinnedOpenVpnSignerThumbprint)
        'libcrypto-3-x64.dll' = @($PinnedOpenVpnLibCryptoBytes, $PinnedOpenVpnLibCryptoSha256, $PinnedOpenVpnSignerThumbprint)
        'libssl-3-x64.dll' = @($PinnedOpenVpnLibSslBytes, $PinnedOpenVpnLibSslSha256, $PinnedOpenVpnSignerThumbprint)
        'libpkcs11-helper-1.dll' = @($PinnedOpenVpnPkcs11Bytes, $PinnedOpenVpnPkcs11Sha256, $PinnedOpenVpnSignerThumbprint)
        'vcruntime140.dll' = @($PinnedOpenVpnVcRuntimeBytes, $PinnedOpenVpnVcRuntimeSha256, $PinnedOpenVpnVcRuntimeSignerThumbprint)
        'tapctl.exe' = @($PinnedOpenVpnTapctlBytes, $PinnedOpenVpnTapctlSha256, $PinnedOpenVpnSignerThumbprint)
    }
    foreach ($entry in $expectedRuntime.GetEnumerator()) {
        $property = $manifest.runtimePayload.PSObject.Properties[$entry.Key]
        $expected = $entry.Value
        if (-not $property -or
            [string]$property.Value.bytes -cne [string]$expected[0] -or
            [string]$property.Value.sha256 -cne [string]$expected[1] -or
            [string]$property.Value.signerThumbprint -cne
                [string]$expected[2]) {
            throw "OpenVPN ROVPN001 runtime payload '$($entry.Key)' does not match the compiled contract."
        }
    }

    return @{ ExpectedRuntime = $expectedRuntime; Installer = (Resolve-Path -LiteralPath $LocalInstallerPath).Path; Manifest = (Resolve-Path -LiteralPath $LocalManifestPath).Path }
}

function Get-DevourOpenVpnPreflightState {
    param([hashtable]$Plan)
    $Plan['ForceInstall']=$false
    # Candidate/manifest were checked by Test-OpenVpnBundle. Recheck the held
    # installer here too: no pending declaration substitutes for its digest.
    Retain-DevourPrivilegedInput $Plan.Installer
    Retain-DevourPrivilegedInput $Plan.Manifest
    Assert-PinnedOpenVpnFile $Plan.Installer $PinnedOpenVpnInstallerBytes $PinnedOpenVpnInstallerSha256 $PinnedOpenVpnSignerThumbprint
    $bin=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'OpenVPN\bin'
    if(Test-Path -LiteralPath $bin){Assert-DevourPrivilegedPathChain -Path $bin}
    $pinned=$true
    foreach($entry in $Plan.ExpectedRuntime.GetEnumerator()){
        $path=Join-Path $bin $entry.Key
        # An unsafe/reparse existing path is not an absent/older runtime.
        if(Test-Path -LiteralPath $path){$hold=Hold-DevourPrivilegedFile $path;$hold.Dispose()}
        try {Assert-PinnedOpenVpnFile $path $entry.Value[0] $entry.Value[1] $entry.Value[2]}catch{
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught34=(Initialize-DevourPrimaryFailure -Failure $_)
        try {$pinned=$false
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught34 -Secondary $_ -Result 'HandlingFailed'}
    }
    }
    if(-not$pinned -and $RequireExistingOpenVpnRuntime){throw (New-DevourInstallException -Code 'RB_OPENVPN_EXISTING_REQUIRED')}
    $adaptersReady=Test-DevourOpenVpnAdaptersPreflight
    if(-not$adaptersReady){
        # Setup.exe installs the shared pinned runtime before the Devour MSI.
        # Its two owned adapters are provisioned by Devour after the stop
        # barrier. Their absence must not cause a nested Windows Installer
        # transaction; the flushed pending document also covers this stage.
        $Plan['ForceInstall']=-not $RequireExistingOpenVpnRuntime
    }
    if($pinned -and $adaptersReady){return $null}
    return [ordered]@{installer=[IO.Path]::GetFullPath($Plan.Installer);installer_sha256=$PinnedOpenVpnInstallerSha256;installer_bytes=$PinnedOpenVpnInstallerBytes;manifest=[IO.Path]::GetFullPath($Plan.Manifest);manifest_sha256=(Get-FileHash -LiteralPath $Plan.Manifest).Hash.ToLowerInvariant()}
}

function Test-DevourOpenVpnAdaptersPreflight {
    param([hashtable]$RecordedGuids)
    # Microsoft inventory only: no tapctl, DLL entry point, adapter creation,
    # registry write or DHCP change. An alias alone is never ownership proof.
    $all=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
    $complete=$true;$seen=@()
    foreach($alias in @($OpenVpnInterfaceAlias,$OpenVpnLanInterfaceAlias)){
        if($RecordedGuids){
            if(-not$RecordedGuids.ContainsKey($alias)){throw (New-DevourInstallException -Code 'RB_OPENVPN_ADAPTER_REFUSED')}
            try {$guid=[Guid]$RecordedGuids[$alias]}catch{
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught35=(Initialize-DevourPrimaryFailure -Failure $_ -DefaultCode 'RB_OPENVPN_ADAPTER_REFUSED')
        try {throw (New-DevourInstallException -Code 'RB_OPENVPN_ADAPTER_REFUSED' -SourceFailure $r11Caught35)
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught35 -Secondary $_ -Result 'HandlingFailed'}
    }
            if($guid -eq [Guid]::Empty){throw (New-DevourInstallException -Code 'RB_OPENVPN_ADAPTER_REFUSED')}
            $owned=$guid.ToString('B').ToUpperInvariant()
        }else{$owned=Get-OwnedOpenVpnAdapterGuid $alias}
        if($owned -and $seen -ccontains $owned){throw (New-DevourInstallException -Code 'RB_OPENVPN_ADAPTER_REFUSED')}
        if($owned){$seen+=$owned}
        $named=@($all|Where-Object {$_.Name -ieq $alias})
        $byGuid=@($all|Where-Object {$owned -and (ConvertTo-DevourAdapterGuid $_.InterfaceGuid) -ceq $owned})
        if($named.Count -eq 0 -and $byGuid.Count -eq 0){$complete=$false;continue}
        $driver=Get-OpenVpnAdapterDriverContract $alias
        if(-not$owned -or $named.Count -ne 1 -or $byGuid.Count -ne 1 -or $named[0].Name -cne $alias -or
            $byGuid[0].Name -cne $alias -or -not(Test-DevourOpenVpnAdapterComponent $named[0].ComponentID $driver)){throw (New-DevourInstallException -Code 'RB_OPENVPN_ADAPTER_REFUSED')}
        if($named[0].DriverVersionString -cne $driver.DriverVersion){$complete=$false}
        if($alias -ceq $OpenVpnLanInterfaceAlias){Assert-OpenVpnLanDhcp $alias $owned}
    }
    return $complete
}

function Install-OpenVpnEngine {
    param([hashtable] $Plan)

    Invoke-DevourCutoverStage 'RB_OPENVPN_INSTALL_FAILED' {
    $openVpnFailureStage='RB_OPENVPN_INSTALL_FAILED'
    try {

    $expectedRuntime = $Plan.ExpectedRuntime
    $LocalInstallerPath = $Plan.Installer
    $programFiles64 = if ($env:ProgramW6432) {
        $env:ProgramW6432
    } else {
        $env:ProgramFiles
    }
    $binRoot = Join-Path $programFiles64 'OpenVPN\bin'
    if(Test-Path -LiteralPath $binRoot){Assert-DevourPrivilegedPathChain -Path $binRoot}
    # Unsafe existing runtime is NOT the ordinary 'not pinned yet' fallback.
    # Refuse its chain/ACL before any hash, MSI replacement, or execution.
    foreach($entry in $expectedRuntime.GetEnumerator()){
        $path=Join-Path $binRoot $entry.Key
        if(Test-Path -LiteralPath $path){$proof=Hold-DevourPrivilegedFile $path;$proof.Dispose()}
    }
    # The pinned runtime already in place (an earlier provisioning installed
    # it) is not reinstalled. This is what lets the Devour MSI, which cannot
    # run a nested Windows Installer transaction, keep the component on update.
    $alreadyPinned = $true
    foreach ($entry in $expectedRuntime.GetEnumerator()) {
        $expected = $entry.Value
        try {
            Assert-PinnedOpenVpnFile -Path (Join-Path $binRoot $entry.Key) `
                -ExpectedBytes $expected[0] -ExpectedSha256 $expected[1] `
                -ExpectedSignerThumbprint $expected[2]
        } catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught37=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
            # Expected on a machine without the pinned build (none, or an
            # older/different OpenVPN): the transcript records the caught
            # check, so say plainly that this is the install path, not a failure.
            Write-Host "The pinned OpenVPN 2.7.5 runtime is not in place ($($_.Exception.Message))."
            $alreadyPinned = $false
            break
        
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught37 -Secondary $_ -Result 'HandlingFailed'}
    }
    }
    if ($Plan.ContainsKey('ForceInstall') -and $Plan.ForceInstall){$alreadyPinned=$false}
    # Devour's MSI is already inside a Windows Installer transaction. Recheck
    # this invariant at the execution boundary, including resumed attempts and
    # a runtime changed after preflight. Only Setup.exe installs the prerequisite.
    if ($RequireExistingOpenVpnRuntime -and -not $alreadyPinned) {
        throw (New-DevourInstallException -Code 'RB_OPENVPN_EXISTING_REQUIRED')
    }
    if (-not $alreadyPinned) {
        $existingOpenVpn = Join-Path $binRoot 'openvpn.exe'
        if (Test-Path -LiteralPath $existingOpenVpn -PathType Leaf) {
            $existingVersion = (Get-Item -LiteralPath $existingOpenVpn).VersionInfo.FileVersion
            Write-Warning "OpenVPN $existingVersion is installed; it is replaced machine-wide by the pinned OpenVPN 2.7.5."
        }
        Write-Warning 'Installing OpenVPN 2.7.5 machine-wide may upgrade an existing shared OpenVPN installation.'
        $msiExec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
        Retain-DevourPrivilegedInput $LocalInstallerPath
        Assert-DevourProtectedNamespace -Root $InstallRoot
        $stageRoot=Join-Path $InstallRoot 'installers'
        Assert-DevourPrivilegedPathChain -Path $stageRoot -CreateDirectory
        $resolvedInstaller=Join-Path $stageRoot $PinnedOpenVpnInstallerName
        if(-not (Test-Path -LiteralPath $resolvedInstaller)){
            Copy-DevourProtectedFile $LocalInstallerPath $resolvedInstaller
        }
        Retain-DevourPrivilegedInput $resolvedInstaller
        # Held protected staged MSI, rechecked at the msiexec boundary.
        Assert-PinnedOpenVpnFile -Path $resolvedInstaller -ExpectedBytes $PinnedOpenVpnInstallerBytes -ExpectedSha256 $PinnedOpenVpnInstallerSha256 -ExpectedSignerThumbprint $PinnedOpenVpnSignerThumbprint
        $install=Invoke-DevourBoundedCommand $msiExec @('/i',$resolvedInstaller,'/qn','/norestart','ADDLOCAL=OpenVPN,Drivers.OvpnDco,Drivers.TAPWindows6') 120
        if ($install.ExitCode -notin @(0, 3010)) {
            if ($install.ExitCode -eq 1638) {
                # ERROR_PRODUCT_VERSION: another version of the product is installed.
                throw 'Pinned OpenVPN 2.7.5 MSI failed with exit code 1638: another version of OpenVPN is installed and blocks it. Remove that OpenVPN in Windows Settings > Apps, then install the component again.'
            }
            throw "Pinned OpenVPN MSI failed with exit code $($install.ExitCode)."
        }
    }
    $openVpnFailureStage='RB_OPENVPN_VERIFY_FAILED'
    $Script:DevourPrimaryStageDefault=$openVpnFailureStage
    foreach ($entry in $expectedRuntime.GetEnumerator()) {
        $expected = $entry.Value
        Assert-PinnedOpenVpnFile -Path (Join-Path $binRoot $entry.Key) `
            -ExpectedBytes $expected[0] -ExpectedSha256 $expected[1] `
            -ExpectedSignerThumbprint $expected[2] -RetainForUse
    }
    $openVpnPath = Join-Path $binRoot 'openvpn.exe'
    $versionProbe = Get-DevourOpenVpnVersionText $openVpnPath
    $versionText = $versionProbe.Text
    if ($versionProbe.ExitCode -ne 0 -or
        $versionText -notmatch
            'OpenVPN 2\.7\.5 \[git:v2\.7\.5/b25bb2a8bda814ed\].*\[DCO\]') {
        throw 'Installed OpenVPN version, commit, or DCO capability does not match the stable pin.'
    }
    $tapctlPath = Join-Path $binRoot 'tapctl.exe'
    Ensure-OpenVpnAdapters -TapctlPath $tapctlPath

    return @{
        Path = $openVpnPath
        Sha256 = $PinnedOpenVpnExecutableSha256
        LibCryptoSha256 = $PinnedOpenVpnLibCryptoSha256
        LibSslSha256 = $PinnedOpenVpnLibSslSha256
        Pkcs11Sha256 = $PinnedOpenVpnPkcs11Sha256
        VcRuntimeSha256 = $PinnedOpenVpnVcRuntimeSha256
        TapctlPath = $tapctlPath
    }
    }catch{
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught36=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        $failure=New-DevourInstallException -Code $openVpnFailureStage -SourceFailure $_
        $failure.Data['OpenVpnAfterStop']=$true
        throw $failure
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught36 -Secondary $_ -Result 'HandlingFailed'}
    }
    }
}

function Invoke-DevourOpenVpnPostStopStage {
    param([hashtable]$Plan)
    try {return Install-OpenVpnEngine -Plan $Plan}
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught38=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        # Shared Windows Installer changes cannot be undone by the Devour file
        # rollback. Do not restart the previous agent against an unknown runtime.
        $_.Exception.Data['OpenVpnAfterStop']=$true
        throw
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught38 -Secondary $_ -Result 'HandlingFailed'}
    }
}

function Get-DevourOpenVpnVersionText {
    param([string]$Path)
    # Caller has verified and retained the fixed installed executable.
    $result=Invoke-DevourBoundedCommand $Path @('--version') 15
    return [pscustomobject]@{Text=$result.Output;ExitCode=$result.ExitCode}
}
function Set-AgentServiceRecovery {
    param([Parameter(Mandatory = $true)][string] $Name)

    # SCM recovery improves availability, but is not installation authority.
    # Each optional operation is independent, including command timeouts.
    foreach($arguments in @(
        @('failure',$Name,'reset=','3600','actions=','restart/2000/restart/5000/restart/10000'),
        @('failureflag',$Name,'1'))){
        try {
            Invoke-DevourScCommand @arguments | Out-Null
            if($LASTEXITCODE -ne 0){throw ('SCM recovery configuration refused; Win32='+$LASTEXITCODE)}
        } catch {
            $r11Caught90078=(Initialize-DevourPrimaryFailure -Failure $_)
            try {Write-Warning 'Не удалось настроить автоматический перезапуск службы Devour. Установка продолжится. Если служба остановится, запустите Devour вручную.' -WarningAction Continue}
            catch {Throw-DevourPrimaryFailure -Primary $r11Caught90078 -Secondary $_ -Result 'HandlingFailed'}
        }
    }
    # Network policy providers may become ready after an ordinary error stop.
    # The final bounded delay repeats, preserving recovery after many failures.
}

function Resolve-InstalledAgentExecutable {
    param([Parameter(Mandatory = $true)][string] $Root)

    $candidate = Join-Path $Root 'DevourVpnAgent.exe'
    if ($candidate -notmatch '^[A-Za-z]:[\\/]' -or
        [IO.Path]::GetFileName($candidate) -cne 'DevourVpnAgent.exe') {
        throw 'Rollback-state preparation requires the installed DevourVpnAgent.exe path.'
    }
    $executable = [IO.Path]::GetFullPath($candidate)
    if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) {
        throw "Rollback-state agent is missing: $executable. Installed bytes and ownership records are retained for retry."
    }
    $item = Get-Item -LiteralPath $executable -Force -ErrorAction Stop
    while ($item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Rollback-state agent path must not contain reparse points.'
        }
        $parent = Split-Path -Parent $item.FullName
        if (-not $parent) { break }
        $item = Get-Item -LiteralPath $parent -Force -ErrorAction Stop
    }
    return $executable
}

function Get-InstalledAgentVersion {
    param([Parameter(Mandatory = $true)][string] $Executable)

    $versionText = [string](Get-Item -LiteralPath $Executable -Force -ErrorAction Stop).VersionInfo.ProductVersion
    if ($versionText -cnotmatch '^([0-9]+)\.([0-9]+)\.([0-9]+)(?:\.([0-9]+))?$') {
        throw "Installed Devour agent ProductVersion is missing or invalid: '$versionText'. Installed bytes and ownership records are retained for retry."
    }
    if ($Matches[4]) {
        return [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3], [int]$Matches[4])
    }
    return [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
}

function Test-DevourDeferredUpgradeMaintenance {
    param([string]$InstalledAgent,[string]$IncomingAgent)
    if(-not $IncomingAgent -or -not (Test-Path -LiteralPath $InstalledAgent -PathType Leaf)){return $false}
    # Both files are under held protected paths. The installed leaf needs a
    # scoped hold so this query cannot impede its later atomic replacement.
    $installed=Hold-DevourPrivilegedFile $InstalledAgent
    $r11Final91001=$null
    try {
        $oldVersion=Get-InstalledAgentVersion $InstalledAgent
        $newVersion=Get-InstalledAgentVersion $IncomingAgent
        return $oldVersion -ge [version]'0.6.11' -and $newVersion -ge [version]'0.6.12' -and $newVersion -gt $oldVersion
    }catch {$r11Final91001=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try {$installed.Dispose()}
        catch {Throw-DevourPrimaryFailure -Primary $r11Final91001 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Invoke-InstalledLegacyStandbyCleanupCommand {
    param([Parameter(Mandatory)][string]$Executable)
    $result=Invoke-DevourBoundedCommand $Executable @('--prepare-rollback-state') 60
    if ($result.ExitCode -ne 0) { throw "Legacy maintenance cleanup refused (exit $($result.ExitCode))" }
}

function Invoke-InstalledStandbyCleanupCommand {
    param([Parameter(Mandatory = $true)][string] $Executable)

    # An older installed agent refuses an unknown verb with exit 3 before
    # mutation. Let Invoke-InstalledStandbyCleanup use the already admitted
    # incoming package in that case; never retry its old external Stop verb.
    $result=Invoke-DevourBoundedCommand $Executable @('--prepare-internal-replacement-state') 60
    if ($result.ExitCode -ne 0) {
        throw "Devour rollback-state preparation failed (exit $($result.ExitCode)). Installed bytes and ownership records are retained for retry."
    }
}

function Invoke-DevourCaptureReplacementSession {
    # This must run from the admitted INCOMING package while the installed
    # service is still alive. Released .37 bytes cannot be taught a new verb,
    # and their orderly SCM Stop consumes automatic restart authority.
    $candidate=Get-Variable FailureCleanupCandidate -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if(-not$candidate){throw 'Incoming authenticated replacement-session capture is unavailable; installed service remains untouched.'}
    $held=Assert-DevourPrivilegedExecutable -Path $candidate.Executable -ExpectedSha256 $candidate.Sha256
    $r11Final90061=$null;try {
        $result=Invoke-DevourBoundedCommand $candidate.Executable @('--capture-internal-replacement-state') 60
        if($result.ExitCode -ne 0){throw ('Incoming replacement-session capture refused (exit '+$result.ExitCode+'); installed service remains untouched.')}
    }catch {$r11Final90061=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {try {$held.Dispose()}catch {Throw-DevourPrimaryFailure -Primary $r11Final90061 -Secondary $_ -Result 'FinalizerFailed'}}
}

function Invoke-InstalledStandbyCleanup {
    param([Parameter(Mandatory)][string]$Root,[switch]$ForUninstall)
    $incoming=Get-Variable FailureCleanupCandidate -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    # Even an old agent that understands the internal cleanup verb cannot
    # consume the incoming authenticated session capsule. Preparation and
    # handoff import must therefore run in the pinned INCOMING implementation.
    $preferIncomingInternal=$incoming -and -not$ForUninstall
    $savedAttempt=Get-Variable DevourAttemptId -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $Script:DevourAttemptId=''
    $r11Final90023=$null;try {
        try {if(-not$preferIncomingInternal){Invoke-PreferredInstalledStandbyCleanup -Root $Root -ForUninstall:$ForUninstall;return}}
        catch {
$r11Caught90024=(Initialize-DevourPrimaryFailure -Failure $_)
try {$preferredFailure=$_
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90024 -Secondary $_ -Result 'HandlingFailed'}
}
    
}catch {$r11Final90023=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$Script:DevourAttemptId=$savedAttempt} catch {Throw-DevourPrimaryFailure -Primary $r11Final90023 -Secondary $_ -Result 'FinalizerFailed'}}
    $candidate=Get-Variable FailureCleanupCandidate -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if(-not$candidate){throw $preferredFailure}
    $held=Assert-DevourPrivilegedExecutable $candidate.Executable $candidate.Sha256
    $r11Final90025=$null;try {
        $argument=if($ForUninstall){'--prepare-protection-uninstall'}else{'--prepare-internal-replacement-state'}
        $result=Invoke-DevourBoundedCommand $candidate.Executable @($argument) 60
        if($result.ExitCode -ne 0){
            try {Invoke-OwnedWfpCleanup -LegacyNamespace -PreparedExecutable $candidate.Executable -ExpectedSha256 $candidate.Sha256 -RecoverableProbe}
            catch {
$r11Caught90026=(Initialize-DevourPrimaryFailure -Failure $_)
try {throw ('Incoming recovery and owned guard removal refused: '+$_.Exception.Message)
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90026 -Secondary $_ -Result 'HandlingFailed'}
}

            # Full maintenance returns 24 for retained runtime cleanup debt.
            # It is not permission to ignore arbitrary failure. Once narrow
            # guard removal succeeded, a fresh incoming SYSTEM inspection may
            # certify only inert OWN userspace PnP retirement as non-blocking.
            # Uninstall keeps its stronger requirement: it must not discard
            # the only executable that can finish retained machine debt.
            if(-not$ForUninstall -and $result.ExitCode -eq 24){
                $inspection=Invoke-DevourBaselineInspection $candidate.Executable
                $retirement=Get-DevourOwnedAdapterRetirementProof $inspection
                if($retirement){
                    Write-DevourOwnedAdapterRetirementDebt $retirement 'IncomingMaintenance'
                    [Console]::Out.WriteLine('RB_INCOMING_RECOVERY_RETAINED: bounded authenticated owned cleanup debt; Internet guards released; journals retained')
                    return
                }
                $detail=Get-DevourBaselineInspectionContext $inspection.Output
                if($detail){throw ('Incoming recovery refused (exit 24); owned retirement proof refused: '+$detail+'; Internet guards released; authenticated journals retained')}
            }
            throw ('Incoming recovery refused (exit '+$result.ExitCode+'); Internet guards released, authenticated journals retained for retry')
        }
    
}catch {$r11Final90025=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$held.Dispose()} catch {Throw-DevourPrimaryFailure -Primary $r11Final90025 -Secondary $_ -Result 'FinalizerFailed'}}
}

function Invoke-PreferredInstalledStandbyCleanup {
    param([Parameter(Mandatory = $true)][string] $Root, [switch] $ForUninstall)

    $executable = Resolve-InstalledAgentExecutable -Root $Root
    Assert-DevourPrivilegedPathChain -Path $Root
    $installedPin = (Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash.ToLowerInvariant()
    $executableHandle = Assert-DevourPrivilegedExecutable -Path $executable -ExpectedSha256 $installedPin
    $reserveCleanupRequired=$true
    $r11Final39=$null
    try {
    try {
    $reserveCleanupRequired = [bool](Get-Service -Name $AmneziaWireGuardReserveServiceName -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath (Join-Path $Root 'identity\awg-reserve'))
    $version = Get-InstalledAgentVersion -Executable $executable
    # An older executable cannot account for .53 reserve phase/runtime debt.
    # Directory existence is deliberately conservative: never parse or erase
    # unknown debt here, and never mistake a missing SCM entry for clean state.
    if($version -lt [version]'0.3.53' -and $reserveCleanupRequired){
        throw 'Installed agent predates reserve maintenance cleanup. Reserve services, files and ownership records are retained; use the current protected recovery package.'
    }
    # Reserve network debt may remain solely in the shared WG journal after a
    # partial cleanup. A reserve-capable maintenance failure is therefore not
    # proof of absence even when its SCM entry and private directory are gone.
    $reserveCleanupRequired = $reserveCleanupRequired -or $version -ge [version]'0.3.53'
    if ($version -lt [version]'0.3.46') {
        Write-Host "Installed agent $version predates rollback-state cleanup; skipping extension cleanup."
        return
    }
    if ($ForUninstall -and $version -ge [version]'0.3.47') {
        Invoke-InstalledProtectionUninstallCommand -Executable $executable
    } elseif ($version -ge [version]'0.3.47') {
        Write-Verbose 'Internal version replacement cleans product runtime debt and retains prior client intent authority; scoped identities/floors and protection preference are retained.'
        Invoke-InstalledStandbyCleanupCommand -Executable $executable
    } else {
        Invoke-InstalledLegacyStandbyCleanupCommand -Executable $executable
    }
    
    }catch {
        $r11Caught153=(Initialize-DevourPrimaryFailure -Failure $_ -Primary:(-not $ForUninstall))
        try {
        if($reserveCleanupRequired){$_.Exception.Data['DevourReserveCleanupPending']=$true}
        throw
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught153 -Secondary $_ -Result 'HandlingFailed'}
    }
    }catch {$r11Final39=(Initialize-DevourPrimaryFailure -Failure $_ -Primary:(-not $ForUninstall));throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try { $executableHandle.Dispose() 
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final39 -Secondary $_ -Result 'FinalizerFailed'}
    }
}
function Invoke-InstalledProtectionUninstallCommand {
    param([Parameter(Mandatory = $true)][string] $Executable)
    $result=Invoke-DevourBoundedCommand $Executable @('--prepare-protection-uninstall') 60
    if ($result.ExitCode -ne 0) {
        throw "Devour protected uninstall preparation failed (exit $($result.ExitCode)). Protection, services and ownership records are retained for retry."
    }
}
function Invoke-WfpCleanupAgentCommand {
    param([Parameter(Mandatory = $true)][string] $Executable,[switch]$LegacyNamespace,[switch]$IncludeNrpt)
    $argument=if($IncludeNrpt){'--remove-owned-network-policy'}elseif($LegacyNamespace){'--remove-legacy-owned-wfp-policy'}else{'--remove-owned-wfp-policy'}
    $previousCommand=Get-Variable -Name DevourInstallNativeCommand -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    # Fixed maintenance verb only: never retain arbitrary argv or native output.
    # The bounded runner may freeze a timeout/census failure before returning.
    $Script:DevourInstallNativeCommand=$argument
    Set-DevourInstallFailureStep 'OwnedWfpCleanup.Command'
    $r102CommandFailure=$null
    try {
        $result=Invoke-DevourBoundedCommand $Executable @($argument) 30
        if ($result.ExitCode -ne 0) {
            $scope=if($IncludeNrpt){'network policy (WFP and NRPT)'}else{'WFP'}
            $failure=[IO.IOException]::new("Devour $scope cleanup failed (exit $($result.ExitCode)). Services and ownership records are retained for retry; use the corrected agent if the installed version lacks this command.")
            $failure.Data['DevourNativeCommand']=$argument
            $failure.Data['DevourNativeCommandExit']=[int]$result.ExitCode
            $failure.Data['DevourNativeIoPath']=$Executable
            $failure.Data['DevourNativeIoOperation']='AgentMaintenanceCommand'
            throw $failure
        }
    }catch {
        $r102CommandFailure=$_
        try {Initialize-DevourInstallFailureDetails $r102CommandFailure;throw}
        catch {Throw-DevourPrimaryFailure -Primary $r102CommandFailure -Secondary $_ -Result 'HandlingFailed'}
    }finally {
        try {$Script:DevourInstallNativeCommand=$previousCommand}
        catch {Throw-DevourPrimaryFailure -Primary $r102CommandFailure -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Invoke-OwnedWfpCleanup {
    param([switch]$LegacyNamespace,[string]$PreparedExecutable,[string]$ExpectedSha256,[switch]$RecoverableProbe,[switch]$IncludeNrpt)
    Set-DevourInstallFailureStep 'OwnedWfpCleanup.SelectAgent'
    $candidate = if($PreparedExecutable){$PreparedExecutable}else{$CleanupAgentExecutable}
    if (-not $candidate) {
        $packagedAgent = Join-Path $PSScriptRoot 'bin\devour-vpn-agent.exe'
        if (Test-Path -LiteralPath $packagedAgent -PathType Leaf) {
            $candidate = $packagedAgent
        } elseif (Test-Path -LiteralPath $InstallRoot) {
            Assert-DevourProtectedNamespace -Root $InstallRoot
            $candidate = Join-Path $InstallRoot 'DevourVpnAgent.exe'
        } else {
            throw 'Legacy recovery requires the corrected agent in a protected package; no executable from the legacy tree is accepted'
        }
    }
    if ($candidate -notmatch '^[A-Za-z]:[\\/]' -or
        [IO.Path]::GetFileName($candidate) -notin @(
            'devour-vpn-agent.exe', 'DevourVpnAgent.exe')) {
        throw 'WFP cleanup requires an absolute local Devour agent executable path.'
    }
    $executable = [IO.Path]::GetFullPath($candidate)
    Set-DevourInstallFailureStep 'OwnedWfpCleanup.ValidateAgentPath'
    if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) {
        throw "WFP cleanup agent is missing: $executable. Supply the agent from the corrected package with -CleanupAgentExecutable."
    }
    # Reject symlinks/junctions rather than following a substituted executable
    # or one of its parent directories with SYSTEM privileges.
    $item = Get-Item -LiteralPath $executable -Force -ErrorAction Stop
    while ($item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'WFP cleanup agent path must not contain reparse points.'
        }
        $parent = Split-Path -Parent $item.FullName
        if (-not $parent) { break }
        $item = Get-Item -LiteralPath $parent -Force -ErrorAction Stop
    }
    # This may be the installed agent that the same transaction replaces.
    # Keep only the command-scoped executable hold below, never a package hold.
    Set-DevourInstallFailureStep 'OwnedWfpCleanup.PinAgent'
    if(-not $ExpectedSha256){$ExpectedSha256=(Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash.ToLowerInvariant()}
    $executableHandle = Assert-DevourPrivilegedExecutable -Path $executable -ExpectedSha256 $ExpectedSha256
    $r11Final40=$null
    try { Invoke-WfpCleanupAgentCommand -Executable $executable -LegacyNamespace:$LegacyNamespace -IncludeNrpt:$IncludeNrpt
    }catch {$r11Final40=(Initialize-DevourPrimaryFailure -Failure $_ -Primary:(-not $RecoverableProbe));throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try { Set-DevourInstallFailureStep 'OwnedWfpCleanup.ReleaseAgent'; $executableHandle.Dispose() 
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final40 -Secondary $_ -Result 'FinalizerFailed'}
    }
    Set-DevourInstallFailureStep 'OwnedWfpCleanup.Verified'
    if($IncludeNrpt){Write-Host 'Verified removal of the Devour-owned WFP and NRPT policies.'}
    else{Write-Host 'Verified removal of the Devour-owned WFP policy.'}
    $Script:LastVerifiedOwnedCleanupAgent=[pscustomobject]@{Executable=$executable;Sha256=$ExpectedSha256}
}

function Invoke-DevourLegacyFirewallCleanup {
    # Call only after the stop barrier and owned blocking-policy removal.
    # The same pinned agent independently proves stopped services and the
    # exact OS-known-folder sing-tun rule. COM/MpsSvc is optional housekeeping.
    $firewallFailure=$null;$held=$null
    try {
        $candidate=Get-Variable LastVerifiedOwnedCleanupAgent -Scope Script -ValueOnly -ErrorAction SilentlyContinue
        if(-not$candidate){throw 'No verified owned-policy cleanup agent is available'}
        $held=Assert-DevourPrivilegedExecutable $candidate.Executable $candidate.Sha256
        $result=Invoke-DevourBoundedCommand $candidate.Executable @('--remove-legacy-userspace-firewall') 30
        if($result.ExitCode -ne 0){throw ('Exact legacy Devour firewall cleanup refused; exit='+$result.ExitCode)}
    }catch {
        $firewallFailure=(Initialize-DevourPrimaryFailure -Failure $_)
        try {Write-Warning 'Не удалось удалить старое разрешающее правило Devour в брандмауэре. Блокирующая защита Devour уже снята. Следующий доверенный установщик сможет повторить очистку.' -WarningAction Continue}
        catch {Throw-DevourPrimaryFailure -Primary $firewallFailure -Secondary $_ -Result 'HandlingFailed'}
    }finally {
        try {if($held){$held.Dispose()}}
        catch {Throw-DevourPrimaryFailure -Primary $firewallFailure -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Set-DevourFailureCleanupCandidate {
    param([Parameter(Mandatory)][string]$Executable,[switch]$TransactionBridge,[string]$ExpectedSha256)
    # Recovery must remain executable after old private bytes are restored.
    # The incoming protected package is the only authority here; never infer
    # a cleanup executable/hash from installed registry values or a receipt.
    $path=[IO.Path]::GetFullPath($Executable)
    $privateRoot=[IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
    if([string]::Equals($path,$privateRoot,[StringComparison]::OrdinalIgnoreCase) -or
       $path.StartsWith($privateRoot+'\',[StringComparison]::OrdinalIgnoreCase)){
        if(-not$TransactionBridge){throw 'Failed-install recovery requires the incoming package or its exact protected transaction bridge.'}
        $transaction=Read-DevourMsiTransaction
        $expectedPath=Join-Path (Get-DevourMsiTransactionPath) 'bridge\bin\devour-vpn-agent.exe'
        if(-not$transaction -or $path -cne $expectedPath -or $ExpectedSha256 -cnotmatch '^[a-f0-9]{64}$' -or
           $ExpectedSha256 -cne $transaction.IncomingAgentSha256){throw 'Unproved transaction bridge cleanup executable'}
        $manifestPath=Join-Path $transaction.Directory 'bridge-manifest-v1.txt'
        $manifestHold=Hold-DevourPrivilegedFile $manifestPath
        $r11Final90027=$null;try {
            if((Get-Item -LiteralPath $manifestPath).Length -gt 65536){throw 'Transaction bridge manifest exceeds bound'}
            $manifest=[IO.File]::ReadAllLines($manifestPath,[Text.Encoding]::ASCII)
            if($manifest.Count -lt 3 -or $manifest[0] -cne 'RBMSIBRIDGE1' -or $manifest[1] -cne $transaction.Attempt -or
               @($manifest|Where-Object {$_ -ceq ('bin/devour-vpn-agent.exe'+"`t"+$ExpectedSha256)}).Count -ne 1){throw 'Transaction cleanup pin missing or mismatched'}
        
}catch {$r11Final90027=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$manifestHold.Dispose()} catch {Throw-DevourPrimaryFailure -Primary $r11Final90027 -Secondary $_ -Result 'FinalizerFailed'}}
    }elseif($TransactionBridge){
        throw 'Transaction bridge candidate is outside its canonical protected transaction'
    }
    Retain-DevourPrivilegedInput $path
    $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if($TransactionBridge -and $hash -cne $ExpectedSha256){throw 'Transaction cleanup executable hash mismatch'}
    $held=Assert-DevourPrivilegedExecutable -Path $path -ExpectedSha256 $hash
    $Script:PrivilegedPathHandles.Add($held)
    $Script:FailureCleanupCandidate=[pscustomobject]@{Executable=$path;Sha256=$hash}
}

function Invoke-DevourFailedInstallSafetyCleanup {
    param([Parameter(Mandatory)]$Failure)
    # This deliberately does NOT run full maintenance/recovery. Full recovery
    # can install a temporary guard and then refuse on a damaged journal.
    # Narrow cleanup proves fixed Devour ownership in native code, ignores
    # foreign providers, and does not read/remove identities, floors or debt.
    $stopped=$false;$succeeded=$false;$cleanupFailure=$null
    try {Stop-DevourServicesAndWait -Root $InstallRoot;$stopped=$true}
    catch {
$r11Caught90028=(Initialize-DevourPrimaryFailure -Failure $_)
try {$cleanupFailure=$_
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90028 -Secondary $_ -Result 'HandlingFailed'}
}
    # Failure to enumerate/stop is never a gate on narrow owned-policy cleanup.
    # The native helper independently validates its own safety/ownership scope.
    try {
        $candidate=Get-Variable FailureCleanupCandidate -Scope Script -ValueOnly -ErrorAction SilentlyContinue
        if(-not $candidate -or $candidate.Sha256 -cnotmatch '^[a-f0-9]{64}$'){
            throw 'No admitted incoming package agent is available for failed-install Devour-owned WFP cleanup.'
        }
        Invoke-OwnedWfpCleanup -LegacyNamespace -IncludeNrpt -PreparedExecutable $candidate.Executable -ExpectedSha256 $candidate.Sha256 -RecoverableProbe
        $succeeded=$true
    } catch {
$r11Caught90029=(Initialize-DevourPrimaryFailure -Failure $_)
try {$cleanupFailure=$_
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90029 -Secondary $_ -Result 'HandlingFailed'}
}
    $result=if($succeeded){'OwnedWfpCleanupSucceeded'}else{'OwnedWfpCleanupFailed'}
    $exception=if($Failure -is [Exception]){$Failure}else{$Failure.Exception}
    $origin=Get-DevourPrimaryOrigin $Failure
    foreach($record in @($exception,$origin)|Where-Object {$_ -is [Exception]}){
        $record.Data['SecondaryResults']=@($record.Data['SecondaryResults'])+@($result)
        if($cleanupFailure){
            $problem=$cleanupFailure.Exception
            $details=[ordered]@{operation='RemoveDevourOwnedWfp';exception_type=$problem.GetType().FullName;message=(Protect-DevourInstallFailureText -Text $problem.Message -Limit 768)}
            $native=Get-DevourNativeIoFailureDetails $cleanupFailure
            if($native){foreach($key in $native.Keys){$details[$key]=$native[$key]}}
            for($depth=0;$problem -and $depth -lt 8;$depth++){
                if($problem -is [ComponentModel.Win32Exception]){$details['win32_error']=[int]$problem.NativeErrorCode;break}
                $problem=$problem.InnerException
            }
            $record.Data['DevourFailureCleanupDetailsV1']=$details|ConvertTo-Json -Compress -Depth 3
        }
    }
    return [pscustomobject]@{Stopped=$stopped;Succeeded=$succeeded;Failure=$cleanupFailure}
}

function Get-DevourWindowsUsersProvisioningPolicy {
    param([string]$LegacySid,[string[]]$MultiSids,[string]$PolicyText,
        [bool]$MultiPresent,[bool]$DocumentPresent)
    function Assert-SidSet([string[]]$Sids,[int]$Minimum,[int]$Maximum) {
        if($Sids.Count -lt $Minimum -or $Sids.Count -gt $Maximum){throw 'Invalid Windows user count'}
        $previous=$null
        foreach($sid in $Sids){
            if($sid -cnotmatch '^S-1-(5-21|12-1)-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})$'){throw 'Invalid canonical Windows user SID'}
            $nonzero=$false
            foreach($part in $sid.Split('-')[4..7]){[uint32]$number=0;if(-not [uint32]::TryParse($part,[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$number) -or ($number -eq 0 -and $sid.StartsWith('S-1-5-21-',[StringComparison]::Ordinal))){throw 'SID overflow/zero'};$nonzero=$nonzero -or $number -gt 0}
            if(-not $nonzero){throw 'Zero account SID'}
            if($previous -and [StringComparer]::Ordinal.Compare($previous,$sid) -ge 0){throw 'Unsorted or duplicate Windows user SID'}
            $previous=$sid
        }
    }
    if(-not $MultiPresent -and -not $DocumentPresent){
        Assert-SidSet @($LegacySid) 1 1
        $policy=[ordered]@{allowed=@($LegacySid);epoch=[uint64]1;known=@($LegacySid);legacy_sid=$LegacySid;magic='RBUSER1'}
    }else{
        if(-not $MultiPresent -or -not $DocumentPresent -or $PolicyText.Length -gt 32767){throw 'Interrupted Windows user policy; no legacy fallback'}
        $doc=$PolicyText|ConvertFrom-Json
        $keys=@($doc.PSObject.Properties.Name)
        if($keys.Count -ne 5 -or $doc.magic -cne 'RBUSER1' -or
            $keys -cnotcontains 'allowed' -or $keys -cnotcontains 'epoch' -or
            $keys -cnotcontains 'known' -or $keys -cnotcontains 'legacy_sid'){throw 'Unknown Windows user policy'}
        Assert-SidSet @($doc.allowed) 0 32
        Assert-SidSet @($doc.known) 1 256
        Assert-SidSet @($doc.legacy_sid) 1 1
        if([uint64]$doc.epoch -eq 0 -or @($doc.known) -cnotcontains $doc.legacy_sid){throw 'Invalid Windows user epoch/origin'}
        foreach($sid in @($doc.allowed)){if(@($doc.known) -cnotcontains $sid){throw 'Unknown allowed Windows user'}}
        if(@($MultiSids).Count -ne @($doc.allowed).Count -or [string]::Join('|',$MultiSids) -cne [string]::Join('|',@($doc.allowed))){throw 'Windows user policy/MULTI_SZ mismatch'}
        $policy=[ordered]@{allowed=@($doc.allowed);epoch=[uint64]$doc.epoch;known=@($doc.known);legacy_sid=[string]$doc.legacy_sid;magic='RBUSER1'}
    }
    $canonical=$policy|ConvertTo-Json -Compress -Depth 5
    if($DocumentPresent -and $canonical -cne $PolicyText){throw 'Noncanonical Windows user policy'}
    return [pscustomobject]@{AllowedSids=[string[]]$policy.allowed;LegacySid=$policy.legacy_sid;PolicyText=$canonical}
}


function Resolve-DevourProvisioningTargetSid {
    param([string]$RequestedSid,[string]$RetainedLegacySid)
    # Already elevated: only the pre-UAC wrapper/MSI initiating-user selector
    # may supply the desktop default explicitly, never this process identity.
    if($RetainedLegacySid){return $RetainedLegacySid}
    if(-not $RequestedSid){throw (New-DevourInstallException -Code 'RB_TARGET_USER_REQUIRED')}
    return $RequestedSid
}

function Invoke-DevourPreparedHistory {
    param([string]$AgentTarget)
    $result=Invoke-DevourBoundedCommand $AgentTarget @('--provision-update-install-history') 30
    $script:LASTEXITCODE=$result.ExitCode
    if($LASTEXITCODE -ne 0){throw 'Protected update history provisioning requires recovery; do not reset the retained floor.'}
}

function Remove-DevourStoppedLegacyHelper {
    # Retain the historical entry-point name, but migrate own registrations
    # in place. Open SCM observers must not turn an upgrade into error 1072.
    $newImage='"'+(Join-Path $InstallRoot 'DevourVpnAgent.exe')+'"'
    $oldImage='"'+(Join-Path $env:ProgramData 'Devour\VpnAgent\DevourVpnAgent.exe')+'"'
    $repairs=@()
    foreach($pair in @(@($AmneziaWireGuardServiceName,' --amneziawg-tunnel-helper'),@($AmneziaWireGuardReserveServiceName,' --amneziawg-tunnel-reserve-helper'))){
        $service=Get-Service -Name $pair[0] -ErrorAction SilentlyContinue
        if(-not$service){continue}
        $r11Final90030=$null;try {if([string]$service.Status -ne 'Stopped'){throw 'Owned AWG helper must stop before registration repair'}
}catch {$r11Final90030=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {if($service -is [IDisposable]){$service.Dispose()}} catch {Throw-DevourPrimaryFailure -Primary $r11Final90030 -Secondary $_ -Result 'FinalizerFailed'}}
        $value=Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$pair[0]) -ErrorAction Stop
        if($value.ObjectName -cne 'LocalSystem' -or $value.ImagePath -inotin @(($newImage+$pair[1]),($oldImage+$pair[1]))){throw 'Foreign AWG service registration; repair refused'}
        $start=$value.PSObject.Properties['Start']
        if($value.ImagePath -ine ($newImage+$pair[1]) -or -not $start -or $start.Value -ne 3){$repairs+=,$pair}
    }
    foreach($pair in $repairs){
        $null=Invoke-DevourScCommand config $pair[0] 'binPath=' ($newImage+$pair[1]) 'start=' 'demand' 'obj=' 'LocalSystem'
        if($LASTEXITCODE -ne 0){throw ('Owned AWG service repair refused; Win32='+$LASTEXITCODE)}
    }
}

# RBPREP1 is authority only in the protected, product-marked NEW namespace.
# No legacy file is read. Exact retained policy and typed configuration survive
# a process death between individual registry/history/SCM writes.
function Invoke-DevourOptionalEngineAction {
    param([ValidateSet('AmneziaWG','Hysteria2','VLESS')][string]$Component,
          [string]$Stage,[Parameter(Mandatory)][scriptblock]$Action)
    $savedAttempt=Get-Variable DevourAttemptId -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $Script:DevourAttemptId=''
    $r11Final90031=$null;try {
        try {return [pscustomobject]@{Succeeded=$true;Value=(& $Action)}}
        catch {
$r11Caught90032=(Initialize-DevourPrimaryFailure -Failure $_)
try {
            if(Get-Variable DevourNativeOperationPending -Scope Script -ValueOnly -ErrorAction SilentlyContinue){throw}
            switch($Component){
                'AmneziaWG' {$Script:EnableAmneziaWireGuard=[Management.Automation.SwitchParameter]::new($false)}
                'Hysteria2' {$Script:EnableHysteria2=[Management.Automation.SwitchParameter]::new($false)}
                'VLESS' {$Script:EnableXrayReality=[Management.Automation.SwitchParameter]::new($false)}
            }
            Set-DevourOptionalEngineFailure -Component $Component -Stage $Stage -Failure $_
            return [pscustomobject]@{Succeeded=$false;Value=$null}
        
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90032 -Secondary $_ -Result 'HandlingFailed'}
}
    
}catch {$r11Final90031=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$Script:DevourAttemptId=$savedAttempt} catch {Throw-DevourPrimaryFailure -Primary $r11Final90031 -Secondary $_ -Result 'FinalizerFailed'}}
}

function Get-DevourOptionalEnginePinComponent {
    param([string]$Path)
    # Only fixed product engine leaves are optional. Core/identity/foreign
    # paths never become optional because a receipt happens to mention them.
    $roots=@($InstallRoot)
    if([StringComparer]::OrdinalIgnoreCase.Equals($Path,(Join-Path $InstallRoot 'wintun.dll'))){return 'AmneziaWG'}
    if($AgentExecutable){$roots+=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($AgentExecutable))}
    foreach($root in $roots){
        foreach($spec in @(
            @('AmneziaWG','amneziawg',@('tunnel.dll','wintun.dll')),
            @('Hysteria2','hysteria2',@('hysteria.exe')),
            @('VLESS','xray',@('xray.exe','wintun.dll')))){
            foreach($leaf in $spec[2]){
                if([StringComparer]::OrdinalIgnoreCase.Equals($Path,(Join-Path $root ('engines\'+$spec[1]+'\'+$leaf)))){return $spec[0]}
            }
        }
    }
    return ''
}

function Get-DevourWithoutOptionalEngineValues {
    param($Values,[ValidateSet('AmneziaWG','Hysteria2','VLESS')][string]$Component)
    $prefix=switch($Component){'AmneziaWG' {'AmneziaWireGuard'};'Hysteria2' {'Hysteria2'};'VLESS' {'Xray'}}
    $flag=switch($Component){'AmneziaWG' {'EnableAmneziaWireGuard'};'Hysteria2' {'EnableHysteria2'};'VLESS' {'EnableXrayReality'}}
    $result=[ordered]@{}
    foreach($key in $Values.Keys){if(-not$key.StartsWith($prefix,[StringComparison]::Ordinal)){$result[$key]=$Values[$key]}}
    $result[$flag]=@{Type='DWord';Value=0}
    $reason=Get-DevourOptionalEngineUnavailableReason $Component
    $result[$prefix+'UnavailableReason']=@{Type='String';Value=$reason}
    return ,$result
}

function Get-DevourOptionalEngineUnavailableReason {
    param([ValidateSet('AmneziaWG','Hysteria2','VLESS')][string]$Component)
    $reasons=Get-Variable DevourOptionalEngineUnavailableReasons -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if($reasons -and $reasons.Contains($Component)){return [string]$reasons[$Component]}
    return ''
}

function ConvertTo-DevourWithoutOptionalEnginePrepared {
    param($Prepared,[string]$Component)
    $doc=$Prepared.Document|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json
    $values=if($Prepared.PSObject.Properties['Values']){$Prepared.Values}else{
        $entries=[ordered]@{};foreach($entry in $doc.values.PSObject.Properties){$entries[$entry.Name]=@{Type=$entry.Value.type;Value=$entry.Value.value}};$entries
    }
    $values=Get-DevourWithoutOptionalEngineValues $values $Component
    $entries=[ordered]@{}
    foreach($key in $values.Keys){$entries[$key]=[ordered]@{type=$values[$key].Type;value=$values[$key].Value}}
    $doc.values=[pscustomobject]$entries
    foreach($pin in @($doc.pins.PSObject.Properties.Name)){
        if((Get-DevourOptionalEnginePinComponent $pin) -ceq $Component){$doc.pins.PSObject.Properties.Remove($pin)}
    }
    $Prepared.Document=$doc;$Prepared|Add-Member NoteProperty Values $values -Force
    return $Prepared
}

function Invoke-DevourOptionalOpenVpnAction {
    param([Parameter(Mandatory)][scriptblock]$Action,[Parameter(Mandatory)][string]$Stage)
    # Component errors are buffered separately. Core failures outside this
    # boundary retain the ordinary immutable terminal-attempt semantics.
    $savedAttempt=Get-Variable DevourAttemptId -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $Script:DevourAttemptId=''
    $r11Final590=$null
    try {
        try {
            $value=& $Action
            return [pscustomobject]@{Succeeded=$true;Value=$value}
        }catch {
            $r11Caught590=(Initialize-DevourPrimaryFailure -Failure $_)
            try {
                if(Get-Variable DevourNativeOperationPending -Scope Script -ValueOnly -ErrorAction SilentlyContinue){throw}
                $Script:EnableOpenVpn=[Management.Automation.SwitchParameter]::new($false)
                Set-DevourOptionalOpenVpnFailure -Failure $r11Caught590 -Stage $Stage
                return [pscustomobject]@{Succeeded=$false;Value=$null}
            }catch {Throw-DevourPrimaryFailure -Primary $r11Caught590 -Secondary $_ -Result 'HandlingFailed'}
        }
    }catch {$r11Final590=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try {$Script:DevourAttemptId=$savedAttempt}
        catch {Throw-DevourPrimaryFailure -Primary $r11Final590 -Secondary $_ -Result 'FinalizerFailed'}
    }
}
function Test-DevourOpenVpnRuntimePinPath {
    param([string]$Path)
    $bin=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'OpenVPN\bin'
    foreach($name in (Get-DevourOpenVpnRuntimeNames)){
        if([StringComparer]::OrdinalIgnoreCase.Equals($Path,(Join-Path $bin $name))){return $true}
    }
    return $false
}
function Get-DevourCorePublicationValues {
    param($Values)
    $core=[ordered]@{}
    foreach($key in $Values.Keys){
        if($key -cnotmatch '^OpenVpn'){$core[$key]=$Values[$key]}
    }
    $core.EnableOpenVpn=@{Type='DWord';Value=0}
    $reason=Get-Variable OpenVpnUnavailableReason -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $core.OpenVpnUnavailableReason=@{Type='String';Value=[string]$reason}
    return ,$core
}
function ConvertTo-DevourCorePrepared {
    param($Prepared)
    $doc=$Prepared.Document|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json
    # Only fixed package OpenVPN sidecars may be removed with pending intent.
    # A metadata-controlled path can never remove an agent/core runtime pin.
    if($doc.PSObject.Properties['openvpn_pending'] -and $doc.openvpn_pending -and $doc.PSObject.Properties['source_agent']){
        $packageBin=[IO.Path]::GetDirectoryName([string]$doc.source_agent)
        foreach($entry in @(@('installer',$PinnedOpenVpnInstallerName),@('manifest','openvpn.manifest.json'))){
            $expected=Join-Path $packageBin ('engines\openvpn\'+$entry[1])
            $property=$doc.openvpn_pending.PSObject.Properties[$entry[0]]
            if($property -and [StringComparer]::OrdinalIgnoreCase.Equals([string]$property.Value,$expected)){$doc.pins.PSObject.Properties.Remove([string]$property.Value)}
        }
    }
    foreach($name in @($doc.values.PSObject.Properties.Name)){
        if($name -cmatch '^OpenVpn'){$doc.values.PSObject.Properties.Remove($name)}
    }
    $doc.values.EnableOpenVpn.value=0
    $reason=Get-Variable OpenVpnUnavailableReason -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $doc.values|Add-Member NoteProperty OpenVpnUnavailableReason ([pscustomobject]@{type='String';value=[string]$reason}) -Force
    foreach($pin in @($doc.pins.PSObject.Properties.Name)){
        if(Test-DevourOpenVpnRuntimePinPath $pin){$doc.pins.PSObject.Properties.Remove($pin)}
    }
    if($doc.PSObject.Properties['openvpn_pending']){$doc.openvpn_pending=$null}
    $Prepared.Document=$doc
    if($Prepared.PSObject.Properties['Values']){
        # Keep actual typed byte[]/MultiString values already admitted by the
        # reader; JSON arrays are only the inert bootstrap representation.
        $Prepared.Values=Get-DevourCorePublicationValues $Prepared.Values
    }
    return $Prepared
}
function Invoke-DevourPreparedOptionalOpenVpnSelfCheck {
    param($Prepared,[string]$DocumentPath=(Get-DevourPreparedPath))
    foreach($flag in @('EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality')){
        if($Prepared.Document.values.PSObject.Properties[$flag] -and $Prepared.Document.values.$flag.value -eq 1){
            return Invoke-DevourPreparedOptionalEngineSelfCheck $Prepared -DocumentPath $DocumentPath
        }
    }
    if($Prepared.Document.values.EnableOpenVpn.value -eq 1){
        $check=Invoke-DevourOptionalOpenVpnAction -Stage 'Bootstrap' -Action {Invoke-DevourPreparedSelfCheck $Prepared -DocumentPath $DocumentPath}
        if($check.Succeeded){return $Prepared}
        $Prepared=ConvertTo-DevourCorePrepared $Prepared
        $candidate=$Prepared.Document|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json
        $candidate.magic='RBPF1';$candidate.phase='Preflight'
        $candidate|Add-Member NoteProperty openvpn_pending $null -Force
        $path=Get-DevourPreflightPath
        Write-DevourPreparedReceipt $candidate -Path $path -PreflightOnly
        # Mandatory retry OUTSIDE the optional boundary proves every core
        # policy, pin, namespace, identity and protection requirement again.
        Invoke-DevourPreparedSelfCheck ([pscustomobject]@{Document=$candidate}) -DocumentPath $path
        if($Prepared.Document.magic -ceq 'RBPF1'){
            $Prepared.Document=$candidate
        }else{$Prepared|Add-Member NoteProperty CandidatePath $path -Force}
        return $Prepared
    }
    Invoke-DevourPreparedSelfCheck $Prepared -DocumentPath $DocumentPath
    return $Prepared
}

function Invoke-DevourPreparedOptionalEngineSelfCheck {
    param($Prepared,[string]$DocumentPath)
    $savedAttempt=Get-Variable DevourAttemptId -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $Script:DevourAttemptId=''
    $r11Final90033=$null;try {try {Invoke-DevourPreparedSelfCheck $Prepared -DocumentPath $DocumentPath;return $Prepared}catch {
$r11Caught90034=(Initialize-DevourPrimaryFailure -Failure $_)
try {$fullFailure=$_
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90034 -Secondary $_ -Result 'HandlingFailed'}
}
}catch {$r11Final90033=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$Script:DevourAttemptId=$savedAttempt} catch {Throw-DevourPrimaryFailure -Primary $r11Final90033 -Secondary $_ -Result 'FinalizerFailed'}}
    $original=$Prepared.Document|ConvertTo-Json -Depth 12 -Compress
    $specs=@(@('AmneziaWG','EnableAmneziaWireGuard'),@('Hysteria2','EnableHysteria2'),@('VLESS','EnableXrayReality'),@('OpenVPN','EnableOpenVpn'))
    $enabled=@($specs|Where-Object {$Prepared.Document.values.PSObject.Properties[$_[1]] -and $Prepared.Document.values.($_[1]).value -eq 1})
    function New-IsolatedOptionalCandidate([string[]]$Keep){
        $candidate=[pscustomobject]@{Document=($original|ConvertFrom-Json)}
        foreach($spec in $enabled){
            if($Keep -ccontains $spec[0]){continue}
            if($spec[0] -ceq 'OpenVPN'){$candidate=ConvertTo-DevourCorePrepared $candidate}
            else{$candidate=ConvertTo-DevourWithoutOptionalEnginePrepared $candidate $spec[0]}
        }
        $candidate.Document.magic='RBPF1';$candidate.Document.phase='Preflight'
        return $candidate
    }
    $path=Get-DevourPreflightPath
    $core=New-IsolatedOptionalCandidate @()
    Write-DevourPreparedReceipt $core.Document -Path $path -PreflightOnly
    # Core failures remain mandatory and retain their real origin. A full
    # bootstrap refusal alone is never evidence against an optional protocol.
    Invoke-DevourPreparedSelfCheck $core -DocumentPath $path
    $failed=[Collections.Generic.List[string]]::new()
    foreach($spec in $enabled){
        $candidate=New-IsolatedOptionalCandidate @($spec[0])
        Write-DevourPreparedReceipt $candidate.Document -Path $path -PreflightOnly
        $action={Invoke-DevourPreparedSelfCheck $candidate -DocumentPath $path}
        $check=if($spec[0] -ceq 'OpenVPN'){Invoke-DevourOptionalOpenVpnAction -Stage 'Bootstrap' -Action $action}
               else{Invoke-DevourOptionalEngineAction -Component $spec[0] -Stage 'Bootstrap' -Action $action}
        if(-not$check.Succeeded){$failed.Add($spec[0])}
    }
    if($failed.Count -eq 0){throw $fullFailure}
    foreach($component in $failed){
        if($component -ceq 'OpenVPN'){$Prepared=ConvertTo-DevourCorePrepared $Prepared}
        else{$Prepared=ConvertTo-DevourWithoutOptionalEnginePrepared $Prepared $component}
    }
    $final=$Prepared.Document|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json
    $final.magic='RBPF1';$final.phase='Preflight'
    Write-DevourPreparedReceipt $final -Path $path -PreflightOnly
    Invoke-DevourPreparedSelfCheck ([pscustomobject]@{Document=$final}) -DocumentPath $path
    if($Prepared.Document.magic -ceq 'RBPF1'){$Prepared.Document=$final}else{$Prepared|Add-Member NoteProperty CandidatePath $path -Force}
    return $Prepared
}
function Test-DevourAgentTrustImagePath {
    param([string]$Path)
    if([string]::IsNullOrEmpty($Path) -or $Path.Length -gt 1024 -or $Path -cnotmatch '^[A-Z]:\\' -or
       $Path -cmatch '[^\x20-\x7e]|["<>|?*/]' -or $Path.Substring(2).Contains(':')){return $false}
    foreach($component in $Path.Substring(3).Split('\')){
        if(-not $component -or $component -in @('.','..') -or $component.EndsWith('.') -or $component.EndsWith(' ') -or $component.StartsWith(' ')){return $false}
    }
    return $true
}
function New-DevourAgentCallerTrust {
    param([string]$RuntimeExecutable,[string]$RuntimeSha256,[uint64]$Epoch=0,
        [string]$ClientPath,[string]$ClientHash,[string]$AgentPath,[string]$AgentHash)
    if(-not $RuntimeExecutable -and -not $RuntimeSha256 -and $Epoch -eq 0){return ''}
    if(-not(Test-DevourAgentTrustImagePath $RuntimeExecutable) -or -not(Test-DevourAgentTrustImagePath $ClientPath) -or
       -not(Test-DevourAgentTrustImagePath $AgentPath) -or $RuntimeSha256 -cnotmatch '^[a-f0-9]{64}$' -or
       $ClientHash -cnotmatch '^[a-f0-9]{64}$' -or $AgentHash -cnotmatch '^[a-f0-9]{64}$' -or $Epoch -eq 0 -or
       $RuntimeExecutable -ieq $ClientPath -or $RuntimeSha256 -ceq $ClientHash -or
       $AgentPath -ieq $ClientPath -or $AgentPath -ieq $RuntimeExecutable -or $AgentHash -ceq $ClientHash -or $AgentHash -ceq $RuntimeSha256){throw 'Invalid optional agent caller trust tuple'}
    # Canonical JSON is shared with the C++ codec. ConvertTo-Json escapes some
    # printable ASCII punctuation differently on Windows PowerShell 5.1.
    $daemon=$RuntimeExecutable.Replace('\','\\');$gui=$ClientPath.Replace('\','\\');$service=$AgentPath.Replace('\','\\')
    $text='{"daemon_path":"'+$daemon+'","daemon_sha256":"'+$RuntimeSha256+'","epoch":'+$Epoch.ToString([Globalization.CultureInfo]::InvariantCulture)+',"gui_path":"'+$gui+'","gui_sha256":"'+$ClientHash+'","magic":"RBAGENTTRUST1","service_path":"'+$service+'","service_sha256":"'+$AgentHash+'"}'
    if($text.Length -gt 4096){throw 'Agent caller trust exceeds bound'}
    return $text
}
function ConvertFrom-DevourAgentCallerTrust {
    param([string]$Text)
    if(-not $Text -or $Text.Length -gt 4096 -or $Text -cmatch '[^\x20-\x7e]'){throw 'Invalid agent caller trust encoding'}
    $epochMatch=[regex]::Match($Text,',"epoch":([1-9][0-9]*),"gui_path":')
    $epoch=[uint64]0
    if(-not $epochMatch.Success -or -not[uint64]::TryParse($epochMatch.Groups[1].Value,[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$epoch)){throw 'Invalid agent caller trust epoch'}
    $document=$Text|ConvertFrom-Json
    if(@($document.PSObject.Properties).Count -ne 8 -or $document.magic -cne 'RBAGENTTRUST1'){throw 'Invalid agent caller trust fields'}
    foreach($field in @('daemon_path','daemon_sha256','gui_path','gui_sha256','magic','service_path','service_sha256')){
        if(-not $document.PSObject.Properties[$field] -or $document.$field -isnot [string]){throw 'Invalid agent caller trust field type'}
    }
    $canonical=New-DevourAgentCallerTrust $document.daemon_path $document.daemon_sha256 $epoch $document.gui_path $document.gui_sha256 $document.service_path $document.service_sha256
    if($canonical -cne $Text){throw 'Noncanonical agent caller trust document'}
    $document.epoch=$epoch
    return $document
}
function Assert-DevourAgentCallerTrustPins {
    param([string]$Trust,$Pins,[string]$ClientPath,[string]$ClientHash,[string]$AgentPath,[string]$AgentHash,[switch]$PreflightOnly)
    $document=ConvertFrom-DevourAgentCallerTrust $Trust
    if($document.gui_path -cne [IO.Path]::GetFullPath($ClientPath) -or $document.gui_sha256 -cne $ClientHash -or
       $document.service_sha256 -cne $AgentHash){throw 'Agent trust/authority binding mismatch'}
    if($PreflightOnly){
        if($document.service_path -cne (Join-Path $InstallRoot 'DevourVpnAgent.exe')){throw 'Agent trust/future service path mismatch'}
    }elseif($document.service_path -cne [IO.Path]::GetFullPath($AgentPath)){throw 'Agent trust/final service path mismatch'}
    $expected=[ordered]@{};$expected[$document.gui_path]=$document.gui_sha256;$expected[$document.daemon_path]=$document.daemon_sha256
    $expected[[IO.Path]::GetFullPath($AgentPath)]=$AgentHash
    foreach($path in $expected.Keys){
        $pin=if($Pins -is [Collections.IDictionary]){$Pins[$path]}elseif($Pins.PSObject.Properties[$path]){$Pins.PSObject.Properties[$path].Value}else{$null}
        if($pin -cne $expected[$path]){throw 'Agent trust receipt missing/mismatched final image pin'}
    }
    return $document
}
function Assert-DevourAgentCallerTrustEpoch {
    param([string]$Previous,[string]$Candidate)
    if(-not $Previous){if($Candidate -and (ConvertFrom-DevourAgentCallerTrust $Candidate).epoch -ne 1){throw 'First optional agent trust epoch must be one'};return}
    $old=ConvertFrom-DevourAgentCallerTrust $Previous
    if(-not $Candidate){throw 'Existing optional agent trust requires explicit paired runtime inputs'}
    $new=ConvertFrom-DevourAgentCallerTrust $Candidate
    if($Previous -ceq $Candidate){return}
    if($old.epoch -eq [uint64]::MaxValue -or $new.epoch -ne [uint64]([decimal]$old.epoch+[decimal]1)){throw 'Optional agent trust replacement requires exact next epoch'}
}

function Assert-DevourPreparedAgentCallerTrustCurrent {
    param([string]$Candidate,[string]$Current,[string]$CurrentKind)
    # A pending receipt can describe the committed tuple or its exact next
    # atomic publication. It never authorizes restoring over newer/different
    # live trust. Stopped-service transaction undo restores both old registry
    # and receipts independently; it does not enter this live resume lane.
    if($CurrentKind -and $CurrentKind -cne 'String'){throw 'Committed AgentCallerTrustV1 must be REG_SZ'}
    if($CurrentKind -and -not $Current){throw 'Committed agent trust is empty'}
    if($Current){$null=ConvertFrom-DevourAgentCallerTrust $Current}
    if($Candidate){$null=ConvertFrom-DevourAgentCallerTrust $Candidate}
    Assert-DevourAgentCallerTrustEpoch $Current $Candidate
}
function New-DevourPublicationValues {
    param($library,$amneziaLibrary,$hysteria2Engine,$xrayEngine,$openVpnEngine)
    $values = [ordered]@{
        PipeName                 = @{ Type = 'String'; Value = $PipeName }
        AllowedClientSid         = @{ Type = 'String'; Value = $clientUsersPolicy.LegacySid }
        AllowedClientSids        = @{ Type = 'MultiString'; Value = $clientUsersPolicy.AllowedSids }
        IndividualUserProofsV1   = @{ Type = 'String'; Value = $Script:IndividualUserProofsText }
        AllowedClientSha256      = @{ Type = 'String'; Value = $clientHash }
        IdentityDirectory        = @{ Type = 'String'; Value = $identityDirectory }
        EnableWireGuard          = @{ Type = 'DWord'; Value = 1 }
        EnableAmneziaWireGuard   = @{ Type = 'DWord'; Value = [int]($EnableAmneziaWireGuard.IsPresent) }
        EnableHysteria2          = @{ Type = 'DWord'; Value = [int]($EnableHysteria2.IsPresent) }
        EnableXrayReality        = @{ Type = 'DWord'; Value = [int]($EnableXrayReality.IsPresent) }
        EnableOpenVpn            = @{ Type = 'DWord'; Value = [int]($EnableOpenVpn.IsPresent) }
        OpenVpnUnavailableReason  = @{ Type = 'String'; Value = [string](Get-Variable OpenVpnUnavailableReason -Scope Script -ValueOnly -ErrorAction SilentlyContinue) }
        AmneziaWireGuardUnavailableReason = @{ Type = 'String'; Value = (Get-DevourOptionalEngineUnavailableReason 'AmneziaWG') }
        Hysteria2UnavailableReason = @{ Type = 'String'; Value = (Get-DevourOptionalEngineUnavailableReason 'Hysteria2') }
        XrayUnavailableReason = @{ Type = 'String'; Value = (Get-DevourOptionalEngineUnavailableReason 'VLESS') }
        WireGuardDllPath         = @{ Type = 'String'; Value = $library.Path }
        WireGuardDllSha256       = @{ Type = 'String'; Value = $library.Sha256 }
        WireGuardAdapterName     = @{ Type = 'String'; Value = $AdapterName }
        WireGuardTunnelType      = @{ Type = 'String'; Value = 'Devour' }
        WireGuardAdapterGuid     = @{ Type = 'Binary'; Value = $guidBytes }
        ProbePrimaryHost         = @{ Type = 'String'; Value = $PrimaryProbeHost }
        ProbePrimaryPath         = @{ Type = 'String'; Value = $PrimaryProbePath }
        ProbePrimaryFaultDomain  = @{ Type = 'String'; Value = 'primary' }
        ProbeSecondaryHost       = @{ Type = 'String'; Value = $SecondaryProbeHost }
        ProbeSecondaryPath       = @{ Type = 'String'; Value = $SecondaryProbePath }
        ProbeSecondaryFaultDomain = @{ Type = 'String'; Value = 'secondary' }
    }
    $callerTrust=[string](Get-Variable AgentCallerTrustText -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
    if($callerTrust){$values['AgentCallerTrustV1']=@{Type='String';Value=$callerTrust}}
    if ($EnableAmneziaWireGuard) {
        $values['AmneziaWireGuardDllPath'] = `
            @{ Type = 'String'; Value = $amneziaLibrary.Path }
        $values['AmneziaWireGuardDllSha256'] = `
            @{ Type = 'String'; Value = $amneziaLibrary.Sha256 }
        $values['AmneziaWireGuardWintunPath'] = `
            @{ Type = 'String'; Value = $amneziaLibrary.WintunPath }
        $values['AmneziaWireGuardWintunSha256'] = `
            @{ Type = 'String'; Value = $amneziaLibrary.WintunSha256 }
    }
    if ($EnableHysteria2) {
        $values['Hysteria2ExecutablePath'] = `
            @{ Type = 'String'; Value = $hysteria2Engine.Path }
        $values['Hysteria2ExecutableSha256'] = `
            @{ Type = 'String'; Value = $hysteria2Engine.Sha256 }
    }
    if ($EnableXrayReality) {
        $values['XrayExecutablePath'] = `
            @{ Type = 'String'; Value = $xrayEngine.Path }
        $values['XrayExecutableSha256'] = `
            @{ Type = 'String'; Value = $xrayEngine.Sha256 }
        $values['XrayWintunPath'] = `
            @{ Type = 'String'; Value = $xrayEngine.WintunPath }
        $values['XrayWintunSha256'] = `
            @{ Type = 'String'; Value = $xrayEngine.WintunSha256 }
    }
    if ($EnableOpenVpn) {
        $values['OpenVpnExecutablePath'] = `
            @{ Type = 'String'; Value = $openVpnEngine.Path }
        $values['OpenVpnExecutableSha256'] = `
            @{ Type = 'String'; Value = $openVpnEngine.Sha256 }
        $values['OpenVpnLibCryptoSha256'] = `
            @{ Type = 'String'; Value = $openVpnEngine.LibCryptoSha256 }
        $values['OpenVpnLibSslSha256'] = `
            @{ Type = 'String'; Value = $openVpnEngine.LibSslSha256 }
        $values['OpenVpnPkcs11HelperSha256'] = `
            @{ Type = 'String'; Value = $openVpnEngine.Pkcs11Sha256 }
        $values['OpenVpnVcRuntimeSha256'] = `
            @{ Type = 'String'; Value = $openVpnEngine.VcRuntimeSha256 }
        # The prepared view must carry the SAME ownership data that the real
        # registry reader consumes. Pending preflight may omit future adapters;
        # full bootstrap never substitutes an alias for these GUIDs.
        $ownership=Invoke-DevourOptionalOpenVpnAction -Stage 'PublicationValues' -Action {
            $ownedValues=[ordered]@{}
            foreach($alias in @($OpenVpnInterfaceAlias,$OpenVpnLanInterfaceAlias)){
                $owned=Get-OwnedOpenVpnAdapterGuid -InterfaceAlias $alias
                if($owned){$ownedValues[(Get-OpenVpnOwnershipValueName $alias)]=@{Type='String';Value=$owned}}
            }
            return ,$ownedValues
        }
        if(-not $ownership.Succeeded){return ,(Get-DevourCorePublicationValues $values)}
        foreach($name in $ownership.Value.Keys){$values[$name]=$ownership.Value[$name]}
    }
    return ,$values
}

function Get-DevourPreparedPath { Join-Path $InstallRoot '.prepared-relocation-v1.json' }

function Remove-DevourStaleRecoveryRecords {
    # Recovery documents are observations, never authority over a different
    # currently committed tuple. Retire only fixed, protected product records;
    # every normal install still proves the live registry, SCM and new package.
    if(-not(Test-Path -LiteralPath $InstallRoot)){return}
    Assert-DevourProtectedNamespace -Root $InstallRoot
    Assert-DevourPartialTupleOwnership
    $current=if(Test-Path -LiteralPath $RegistryPath){Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop}else{$null}
    foreach($spec in @(@('.prepared-relocation-v1.json','Receipt'),@('.openvpn-recovery-intent-v1.json','Intent'))){
        $path=Join-Path $InstallRoot $spec[0]
        if(-not(Test-Path -LiteralPath $path -PathType Leaf)){continue}
        $held=Hold-DevourPrivilegedFile $path
        $r11Final90035=$null;try {
            if((Get-Item -LiteralPath $path).Length -gt 131072){throw 'Recovery record exceeds bound'}
            $unreadable=$false
            try {
                $text=[IO.File]::ReadAllText($path,[Text.UTF8Encoding]::new($false,$true))
                $doc=$text|ConvertFrom-Json -ErrorAction Stop
                $unreadable=$null -eq $doc
            }catch {
                $r11Caught90079=(Initialize-DevourPrimaryFailure -Failure $_)
                try {
                    if($spec[1] -cne 'Receipt'){throw}
                    $unreadable=$true
                }catch {Throw-DevourPrimaryFailure -Primary $r11Caught90079 -Secondary $_ -Result 'HandlingFailed'}
            }
            if($unreadable){
                # A parse failure is not executable/restart authority. The
                # canonical protected root and held fixed leaf prove who may
                # have written it; independently refuse any foreign live tuple.
                Assert-DevourOwnedServiceRegistration
                if($current){
                    if(-not$current.PSObject.Properties['PipeName'] -or $current.PipeName -cne $PipeName -or
                       -not$current.PSObject.Properties['IdentityDirectory'] -or $current.IdentityDirectory -cne (Join-Path $InstallRoot 'identity') -or
                       -not$current.PSObject.Properties['AllowedClientSha256'] -or $current.AllowedClientSha256 -cnotmatch '^[a-f0-9]{64}$'){
                        throw 'Unreadable prepared receipt has no independently proved owned live tuple; retain it for protected recovery'
                    }
                }elseif(-not(Test-DevourUninstalledProtectionScope)){
                    throw 'Unreadable prepared receipt has conflicting remaining service authority; retain it for protected recovery'
                }
                $stale=$true
            }else{
            if($spec[1] -ceq 'Intent'){
                if($doc.magic -cne 'RBOVINT1' -or $doc.phase -cne 'Pending'){throw 'Foreign recovery intent'}
                $record=$doc.preflight
                if($record.magic -cne 'RBPF1' -or $record.phase -cne 'Preflight'){throw 'Foreign preflight intent'}
            }else{
                $record=$doc
                if($record.magic -cnotin @('RBPREP1','RBPREP2') -or $record.phase -cnotin @('Prepared','StartFailed','Completed')){throw 'Foreign prepared receipt'}
                if($record.agent -cne (Join-Path $InstallRoot 'DevourVpnAgent.exe')){throw 'Foreign prepared executable'}
            }
            if($record.root -cne $InstallRoot -or $record.values.PipeName.value -cne $PipeName -or
               $record.values.IdentityDirectory.value -cne (Join-Path $InstallRoot 'identity')){throw 'Foreign recovery namespace'}
            $stale=-not$current
            if($current){
                if(-not$current.PSObject.Properties['ClientUsersPolicyV1'] -or $current.ClientUsersPolicyV1 -cne $record.policy){$stale=$true}
                if($spec[1] -ceq 'Receipt'){
                    foreach($entry in $record.values.PSObject.Properties){
                        if(-not$current.PSObject.Properties[$entry.Name] -or
                           (ConvertTo-Json -InputObject $current.($entry.Name) -Compress) -cne
                           (ConvertTo-Json -InputObject $entry.Value.value -Compress)){$stale=$true;break}
                    }
                    $agent=Join-Path $InstallRoot 'DevourVpnAgent.exe'
                    if(-not(Test-Path -LiteralPath $agent -PathType Leaf)){$stale=$true}
                    else{
                        $actual=(Get-FileHash -LiteralPath $agent).Hash.ToLowerInvariant()
                        $old=$record.PSObject.Properties['previous_agent_sha256']
                        if($actual -cne $record.agent_sha256 -and (-not$old -or $actual -cne $old.Value)){$stale=$true}
                    }
                }
            }
            }
        
}catch {$r11Final90035=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$held.Dispose()} catch {Throw-DevourPrimaryFailure -Primary $r11Final90035 -Secondary $_ -Result 'FinalizerFailed'}}
        if($stale){
            # A durable MSI baseline already exists here. Direct invocation
            # keeps a protected observation backup until successful publication.
            if($unreadable -or -not(Get-Variable LiveTransaction -Scope Script -ValueOnly -ErrorAction SilentlyContinue)){
                $leaf=if($unreadable){'.retired-prepared-relocation-v1-'+[Guid]::NewGuid().ToString('N')+'.json'}else{'.retired-'+$spec[0].TrimStart('.')}
                $backup=Join-Path $InstallRoot $leaf
                Copy-DevourProtectedFile $path $backup
                if((Get-FileHash -LiteralPath $path).Hash -cne (Get-FileHash -LiteralPath $backup).Hash){throw 'Retired recovery observation backup did not verify; original retained'}
            }
            Backup-LiveFile -Path $path
            Remove-DevourCanonicalUninstallFile $path
            if($unreadable){Write-Warning 'Повреждённая защищённая запись установки Devour сохранена отдельно для диагностики. Текущая установка и новый пакет будут проверены заново.' -WarningAction Continue}
        }
    }
}

function Remove-DevourStalePrivateTemporaryFiles {
    # Only native WritePrivateAtomic scratch names for fixed installer leaves.
    # Other files/directories, identity data and active transaction bridges are
    # never traversed or inferred from metadata.
    foreach($relative in @('','engines\amneziawg','engines\hysteria2','engines\xray')){
        $directory=if($relative){Join-Path $InstallRoot $relative}else{$InstallRoot}
        if(-not(Test-Path -LiteralPath $directory -PathType Container)){continue}
        Assert-DevourPrivilegedPathChain -Path $directory
        foreach($file in @(Get-ChildItem -LiteralPath $directory -Filter '*.tmp' -File -ErrorAction Stop)){
            if($file.Name -cnotmatch '^(?:DevourVpnAgent\.exe|wireguard\.dll|wintun\.dll|tunnel\.dll|hysteria\.exe|xray\.exe|\.(?:prepared-relocation-v1|openvpn-recovery-intent-v1)\.json)\.[a-f0-9]{32}\.tmp$'){continue}
            if($file.LastWriteTimeUtc -gt [DateTime]::UtcNow.AddMinutes(-10)){continue}
            try {Remove-DevourCanonicalUninstallFile $file.FullName}
            catch {
$r11Caught90036=(Initialize-DevourPrimaryFailure -Failure $_)
try {Write-Warning 'An inactive private installer temporary file is still locked; retained without importing its contents.' -WarningAction Continue
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90036 -Secondary $_ -Result 'HandlingFailed'}
}
        }
    }
}

function Assert-DevourClientPublicationReady {
    param([string]$Path)
    $canonical=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Devour\bin\Devour.exe'
    if(-not$Path -or [IO.Path]::GetFullPath($Path) -ine [IO.Path]::GetFullPath($canonical)){return}
    $key='HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $pending=Get-ItemProperty -LiteralPath $key -ErrorAction Stop
    foreach($name in @('PendingFileRenameOperations','PendingFileRenameOperations2')){
        if(-not$pending.PSObject.Properties[$name]){continue}
        foreach($entry in @($pending.$name)){
            if($entry -isnot [string] -or -not$entry){continue}
            $target=$entry.TrimStart('!')
            if($target.StartsWith('\??\',[StringComparison]::Ordinal)){$target=$target.Substring(4)}
            if([StringComparer]::OrdinalIgnoreCase.Equals($target,$canonical)){
                throw (New-DevourInstallException -Code 'RB_CLIENT_REBOOT_REQUIRED')
            }
        }
    }
}

function Invoke-DevourCutoverStage {
    param([string]$Code,[scriptblock]$Action)
    $previous=Get-Variable -Name DevourPrimaryStageDefault -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $previousStep=Get-Variable -Name DevourInstallFailureStep -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $Script:DevourPrimaryStageDefault=$Code
    Set-DevourInstallFailureStep $Code
    $r11Final100=$null
    try {
        try { & $Action } catch {
            $r11Caught100=(Initialize-DevourPrimaryFailure -Failure $_ -DefaultCode $Code -Primary)
            try {throw (New-DevourInstallException -SourceFailure $r11Caught100)}
            catch {Throw-DevourPrimaryFailure -Primary $r11Caught100 -Secondary $_ -Result 'HandlingFailed'}
        }
    }catch {$r11Final100=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try {$Script:DevourPrimaryStageDefault=$previous;$Script:DevourInstallFailureStep=$previousStep}
        catch {Throw-DevourPrimaryFailure -Primary $r11Final100 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Write-DevourPrivateBytes {
    param([string]$Path,[byte[]]$Bytes,[bool]$Replace=$true)
    Initialize-DevourPrivilegedPathNative
    $parent=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Path))
    $canonical=[IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
    if([StringComparer]::OrdinalIgnoreCase.Equals($parent,$canonical) -or $parent.StartsWith($canonical+'\',[StringComparison]::OrdinalIgnoreCase)){
        # The whole product-owned chain has already been admitted by owner,
        # no-reparse and no-untrusted-writer checks. Read-only inherited grants
        # on our own maintenance/engine directories can be canonicalized too.
        Assert-DevourPrivilegedPathChain -Path $parent
        Invoke-DevourTransientIoRetry {[DevourPrivilegedPathNative]::HardenHeld($parent)}
    }
    Invoke-DevourTransientIoRetry {[DevourPrivilegedPathNative]::WritePrivateAtomic($Path,$Bytes,$Replace)}
}

function Get-DevourPreflightPath {
    if(Get-Variable PreflightAttemptPath -Scope Script -ErrorAction SilentlyContinue){return $Script:PreflightAttemptPath}
    return Join-Path $InstallRoot '.bootstrap-preflight-v1.json'
}

function Get-DevourOpenVpnIntentPath { Join-Path $InstallRoot '.openvpn-recovery-intent-v1.json' }

function New-DevourPreflightScratch {
    Initialize-DevourInstallLogNative
    if(-not $InstallAttemptId){$InstallAttemptId=[Guid]::NewGuid().ToString('D')}
    # This is the sole allowed refusal leftover. The same logger proves its
    # Program Files root/marker; no account, path or authority bytes are logged.
    Write-DevourPendingInstallAttempt $InstallAttemptId
    $directory=Join-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DevourInstallLogs') ('preflight-'+[Guid]::NewGuid().ToString('N'))
    if(Test-Path -LiteralPath $directory){throw (New-DevourInstallException -Code 'RB_PREFLIGHT_SCRATCH')}
    Assert-DevourPrivilegedPathChain -Path ([IO.Path]::GetDirectoryName($directory))
    return [pscustomobject]@{Path=$directory;Id=[DevourPrivilegedPathNative]::CreatePrivateScratchDirectory($directory)}
}

function Remove-DevourPreflightScratch {
    param($Scratch)
    Assert-DevourPrivilegedPathChain -Path ([IO.Path]::GetDirectoryName($Scratch.Path))
    $fileIdentity=if(Get-Variable PreflightScratchFileId -Scope Script -ErrorAction SilentlyContinue){$Script:PreflightScratchFileId}else{''}
    # Check the retained nonce directory BEFORE any child deletion. The file
    # ID was captured when this attempt wrote it, never inferred at cleanup.
    Invoke-DevourTransientIoRetry {[DevourPrivilegedPathNative]::RemovePrivateScratch($Scratch.Path,$Scratch.Id,$fileIdentity)}
}

function Get-DevourOpenVpnIntentIdentity {
    param([string]$Path)
    Initialize-DevourPrivilegedPathNative
    return [DevourPrivilegedPathNative]::ObjectIdentity($Path,$false)
}

function Assert-DevourOpenVpnIntentAuthority {
    param($Document)
    # Admission of a superseded intent is not permission to execute its old
    # package. It only proves a bounded product-owned record may be replaced
    # AFTER the current package has passed the native read-only preflight.
    $keys=@('magic','source_agent','previous_agent_sha256','bootstrap_reason','root','phase','policy','values','agent','agent_sha256','client','script','pins','openvpn_pending')
    if(@($Document.PSObject.Properties).Count -ne $keys.Count){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    foreach($key in $keys){if(-not $Document.PSObject.Properties[$key]){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}}
    $package=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Script:ProvisionerSourcePath))
    $agent=[IO.Path]::GetFullPath($AgentExecutable);$client=[IO.Path]::GetFullPath($ClientExecutable)
    if($Document.magic -cne 'RBPF1' -or $Document.phase -cne 'Preflight' -or $Document.root -cne $InstallRoot -or
       $Document.agent -cne $agent -or $Document.source_agent -cne $agent -or $Document.client -cne $client -or
       $Document.script -cne [IO.Path]::GetFullPath($Script:ProvisionerSourcePath) -or
       $Document.agent_sha256 -cnotmatch '^[a-f0-9]{64}$' -or $Document.previous_agent_sha256 -cne $Document.agent_sha256 -or
       $Document.bootstrap_reason -ne 0){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    $types=[ordered]@{}
    foreach($name in @('PipeName','AllowedClientSid','AllowedClientSha256','IdentityDirectory','WireGuardDllPath','WireGuardDllSha256','WireGuardAdapterName','WireGuardTunnelType','ProbePrimaryHost','ProbePrimaryPath','ProbePrimaryFaultDomain','ProbeSecondaryHost','ProbeSecondaryPath','ProbeSecondaryFaultDomain','AmneziaWireGuardDllPath','AmneziaWireGuardDllSha256','AmneziaWireGuardWintunPath','AmneziaWireGuardWintunSha256','Hysteria2ExecutablePath','Hysteria2ExecutableSha256','XrayExecutablePath','XrayExecutableSha256','XrayWintunPath','XrayWintunSha256','OpenVpnExecutablePath','OpenVpnExecutableSha256','OpenVpnLibCryptoSha256','OpenVpnLibSslSha256','OpenVpnPkcs11HelperSha256','OpenVpnVcRuntimeSha256','OpenVpnAdapterGuid','OpenVpnLanAdapterGuid','IndividualUserProofsV1','OpenVpnUnavailableReason')){$types[$name]='String'}
    foreach($name in @('EnableWireGuard','EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality','EnableOpenVpn')){$types[$name]='DWord'}
    $types['AllowedClientSids']='MultiString';$types['WireGuardAdapterGuid']='Binary'
    $types['AgentCallerTrustV1']='String'
    foreach($name in @('AmneziaWireGuardUnavailableReason','Hysteria2UnavailableReason','XrayUnavailableReason')){$types[$name]='String'}
    foreach($entry in $Document.values.PSObject.Properties){
        if(-not $types.Contains($entry.Name) -or @($entry.Value.PSObject.Properties).Count -ne 2 -or
           -not $entry.Value.PSObject.Properties['type'] -or -not $entry.Value.PSObject.Properties['value'] -or
           $entry.Value.type -cne $types[$entry.Name]){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        switch($entry.Value.type){
            'String' {if($entry.Value.value -isnot [string] -or $entry.Value.value.Length -gt 32767){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}}
            'DWord' {if(($entry.Value.value -isnot [int] -and $entry.Value.value -isnot [long]) -or $entry.Value.value -notin @(0,1)){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}}
            'MultiString' {foreach($sid in @($entry.Value.value)){if($sid -isnot [string]){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}}}
            'Binary' {if(@($entry.Value.value).Count -ne 16){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')};foreach($byte in $entry.Value.value){if(($byte -isnot [int] -and $byte -isnot [long]) -or $byte -lt 0 -or $byte -gt 255){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}}}
        }
    }
    foreach($name in @('AllowedClientSid','AllowedClientSids','AllowedClientSha256','IdentityDirectory','EnableWireGuard','EnableOpenVpn','WireGuardDllPath','WireGuardDllSha256')){if(-not $Document.values.PSObject.Properties[$name]){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}}
    if($Document.values.EnableOpenVpn.value -ne 1 -or $Document.values.EnableWireGuard.value -ne 1 -or
       $Document.values.IdentityDirectory.value -cne (Join-Path $InstallRoot 'identity')){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    $policy=Get-DevourWindowsUsersProvisioningPolicy $Document.values.AllowedClientSid.value $Document.values.AllowedClientSids.value $Document.policy $true $true
    if(-not(Test-Path -LiteralPath $RegistryPath)){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    $committed=Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop
    if(-not $committed.PSObject.Properties['ClientUsersPolicyV1'] -or $committed.ClientUsersPolicyV1 -cne $policy.PolicyText){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    if(@($Document.pins.PSObject.Properties).Count -lt 3 -or @($Document.pins.PSObject.Properties).Count -gt 32){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    foreach($path in @($Document.agent,$Document.client,$Document.script)){
        if(-not $Document.pins.PSObject.Properties[$path]){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    }
    if($Document.pins.PSObject.Properties[$Document.agent].Value -cne $Document.agent_sha256 -or
       $Document.pins.PSObject.Properties[$Document.client].Value -cne $Document.values.AllowedClientSha256.value){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    if($Document.values.PSObject.Properties['AgentCallerTrustV1']){
        $null=Assert-DevourAgentCallerTrustPins -Trust $Document.values.AgentCallerTrustV1.value -Pins $Document.pins -ClientPath $Document.client -ClientHash $Document.values.AllowedClientSha256.value -AgentPath $Document.agent -AgentHash $Document.agent_sha256 -PreflightOnly
    }
    if($null -ne $Document.openvpn_pending){
        $pending=$Document.openvpn_pending
        if(@($pending.PSObject.Properties).Count -ne 5){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        foreach($name in @('installer','installer_sha256','installer_bytes','manifest','manifest_sha256')){if(-not $pending.PSObject.Properties[$name]){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}}
        if(($pending.installer_bytes -isnot [int] -and $pending.installer_bytes -isnot [long]) -or $pending.installer_bytes -le 0){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        foreach($name in @('installer','manifest')){
            $hashName=$name+'_sha256';$path=$pending.$name
            if($path -isnot [string] -or -not $path.StartsWith(($package+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase) -or
               -not $Document.pins.PSObject.Properties[$path] -or $Document.pins.PSObject.Properties[$path].Value -cne $pending.$hashName){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        }
    }
    foreach($entry in $Document.values.PSObject.Properties){
        if($entry.Name -cmatch '(?:Dll|Executable|Wintun)Path$'){
            $hashName=$entry.Name.Substring(0,$entry.Name.Length-4)+'Sha256';$path=$entry.Value.value
            if(-not $Document.values.PSObject.Properties[$hashName] -or -not $Document.pins.PSObject.Properties[$path] -or
               $Document.pins.PSObject.Properties[$path].Value -cne $Document.values.$hashName.value){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        }
    }
    foreach($pin in $Document.pins.PSObject.Properties){
        if($pin.Value -isnot [string] -or $pin.Value -cnotmatch '^[a-f0-9]{64}$' -or
           [IO.Path]::GetFullPath($pin.Name) -cne $pin.Name){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        # Only the protected MSI package directory is superseded by an
        # upgrade. Installed/shared runtime authority remains exact.
        if($pin.Name.StartsWith(($package+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)){continue}
        $pinHold=Assert-DevourPrivilegedExecutable -Path $pin.Name -ExpectedSha256 $pin.Value
        $pinHold.Dispose()
    }
}

function Assert-DevourRetainedOpenVpnIntentUnchanged {
    param($Retained)
    $path=Get-DevourOpenVpnIntentPath
    if(-not $Retained -or $Retained.Path -cne $path -or -not(Test-Path -LiteralPath $path)){
        throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')
    }
    Assert-DevourProtectedNamespace -Root $InstallRoot
    $held=Hold-DevourPrivilegedFile $path;$r11Final590=$null
    try {
        if((Get-DevourOpenVpnIntentIdentity $path) -cne $Retained.FileId -or
           (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Retained.Sha256){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        Assert-DevourOpenVpnIntentAuthority $Retained.Document
    }catch {$r11Final590=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {try {$held.Dispose()}catch {Throw-DevourPrimaryFailure -Primary $r11Final590 -Secondary $_ -Result 'FinalizerFailed'}}
}

function Read-DevourOpenVpnRecoveryIntent {
    param([switch]$AllowPackageReplacement)
    $path=Get-DevourOpenVpnIntentPath
    if(-not(Test-Path -LiteralPath $path)){return $null}
    Assert-DevourProtectedNamespace -Root $InstallRoot
    $held=Hold-DevourPrivilegedFile $path
    $r11Final43=$null
    try {
        if((Get-Item -LiteralPath $path).Length -gt 131072){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        $text=[IO.File]::ReadAllText($path,[Text.Encoding]::UTF8);$doc=$text|ConvertFrom-Json
        if(($doc|ConvertTo-Json -Depth 12 -Compress) -cne $text -or @($doc.PSObject.Properties).Count -ne 3 -or
            $doc.magic -cne 'RBOVINT1' -or $doc.phase -cne 'Pending' -or $doc.preflight.magic -cne 'RBPF1' -or
            $doc.preflight.root -cne $InstallRoot -or $doc.preflight.values.EnableOpenVpn.value -ne 1){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        if($AllowPackageReplacement){
            Assert-DevourOpenVpnIntentAuthority $doc.preflight
            $changed=$false
            $package=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Script:ProvisionerSourcePath))+[IO.Path]::DirectorySeparatorChar
            foreach($pin in $doc.preflight.pins.PSObject.Properties){
                if($pin.Name.StartsWith($package,[StringComparison]::OrdinalIgnoreCase) -and
                   (-not(Test-Path -LiteralPath $pin.Name -PathType Leaf) -or
                    (Get-FileHash -LiteralPath $pin.Name -Algorithm SHA256).Hash.ToLowerInvariant() -cne $pin.Value)){$changed=$true}
            }
            if($changed){
                $Script:RetainedOpenVpnIntent=[pscustomobject]@{Path=$path;FileId=(Get-DevourOpenVpnIntentIdentity $path);Sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant();Document=$doc.preflight}
                return $null
            }
        }
        # Native explicit preflight mode verifies candidate/manifest/paths/policy
        # even when future runtime files are absent. Publication mode rejects it.
        Invoke-DevourPreparedSelfCheck ([pscustomobject]@{Document=$doc.preflight}) -DocumentPath $path
        return $doc.preflight
    
    }catch {$r11Final43=(Initialize-DevourPrimaryFailure -Failure $_ -Primary);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {$held.Dispose()
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final43 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Write-DevourOpenVpnRecoveryIntent {
    param($Preflight,[switch]$AllowPackageReplacement)
    if($Preflight.magic -cne 'RBPF1' -or $Preflight.values.EnableOpenVpn.value -ne 1){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    $retained=Get-Variable RetainedOpenVpnIntent -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if($retained -and $AllowPackageReplacement){Assert-DevourRetainedOpenVpnIntentUnchanged $retained}
    $old=Read-DevourOpenVpnRecoveryIntent -AllowPackageReplacement:$AllowPackageReplacement
    if($old){
        # A new invocation cannot silently widen selection or reset membership,
        # policy epoch, paths or the authenticated exact package tuple.
        $next=$Preflight|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json
        # Pending -> verified is an expected transition after a partial shared
        # install. Known adapter GUIDs stay immutable; only previously missing
        # GUIDs may be supplied by the actual owned-adapter verification.
        foreach($name in @('OpenVpnAdapterGuid','OpenVpnLanAdapterGuid')){
            if(-not$old.values.PSObject.Properties[$name]){$next.values.PSObject.Properties.Remove($name)}
        }
        $next.openvpn_pending=$old.openvpn_pending
        foreach($pin in $old.pins.PSObject.Properties){
            if(-not$next.pins.PSObject.Properties[$pin.Name]){$next.pins|Add-Member NoteProperty $pin.Name $pin.Value}
        }
        if(($old|ConvertTo-Json -Depth 12 -Compress) -cne ($next|ConvertTo-Json -Depth 12 -Compress)){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        return
    }
    Assert-DevourProtectedNamespace -Root $InstallRoot
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(([ordered]@{magic='RBOVINT1';phase='Pending';preflight=$Preflight}|ConvertTo-Json -Depth 12 -Compress))
    if($bytes.Length -gt 131072){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    $retained=Get-Variable RetainedOpenVpnIntent -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $replace=$AllowPackageReplacement -and [bool]$retained
    if($replace){
        # Fresh native proof, not an old intent, authorizes the new tuple.
        if(-not $Script:VerifiedPreflight -or
           ($Script:VerifiedPreflight|ConvertTo-Json -Depth 12 -Compress) -cne ($Preflight|ConvertTo-Json -Depth 12 -Compress) -or
           $Preflight.policy -cne $retained.Document.policy){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        Assert-DevourRetainedOpenVpnIntentUnchanged $retained
    }
    Backup-LiveFile -Path (Get-DevourOpenVpnIntentPath)
    Write-DevourPrivateBytes (Get-DevourOpenVpnIntentPath) $bytes $replace
    Remove-Variable RetainedOpenVpnIntent -Scope Script -ErrorAction SilentlyContinue
}

function Invoke-DevourPreflightAttempt {
    param([scriptblock]$Action)
    # A nested read-only preflight owns its scratch handles and nonce only.
    # Restore the parent context on every exit before its cleanup continues.
    $preflightContextNames=@('PreflightScratchHandles','PreflightScratchFileHandles','PreflightAttemptPath','PreflightCreatedNamespaceId','PreflightScratchFileId')
    $parentPreflightContext=@{}
    $r11Final90060=$null
    foreach($contextName in $preflightContextNames){
        $parent=Get-Variable -Name $contextName -Scope Script -ErrorAction SilentlyContinue
        if($parent){$parentPreflightContext[$contextName]=$parent.Value}
    }
    try {
    Set-DevourInstallFailureStep -Step 'PreflightScratch'
    $firstHold=$Script:PrivilegedPathHandles.Count
    $Script:PreflightScratchHandles=[Collections.Generic.List[IDisposable]]::new()
    $Script:PreflightScratchFileHandles=[Collections.Generic.List[IDisposable]]::new()
    $ok=$false;$scratch=$null;$primary=$null;$cleanupError=$null
    $r11Final44=$null
    try {try {
        $scratch=New-DevourPreflightScratch
        $Script:PreflightAttemptPath=Join-Path $scratch.Path '.bootstrap-preflight-v1.json'
        Set-DevourInstallFailureStep -Step 'PreflightAction'
        & $Action; $ok=$true
    }catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught44=(Initialize-DevourPrimaryFailure -Failure $_)
        try {$primary=$_;throw
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught44 -Secondary $_ -Result 'HandlingFailed'}
    }
    }catch {$r11Final44=(Initialize-DevourPrimaryFailure -Failure $_ -Primary);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {
        try {if($scratch -and -not(Get-Variable DevourNativeOperationPending -Scope Script -ValueOnly -ErrorAction SilentlyContinue)){
            # The completed native host no longer needs this attempt's nonce
            # file/directory handles. Release only these before deleting by ID;
            # keep package, executable, OS ancestor and other input authority.
            foreach($held in $Script:PreflightScratchHandles){$held.Dispose();[void]$Script:PrivilegedPathHandles.Remove($held)}
            $Script:PreflightScratchHandles.Clear()
            Invoke-DevourCutoverStage 'RB_PREFLIGHT_SCRATCH' {Remove-DevourPreflightScratch $scratch}
        }}catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught45=(Initialize-DevourPrimaryFailure -Failure $_)
        try {$cleanupError=$_
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught45 -Secondary $_ -Result 'HandlingFailed'}
    }
        try {
        if(-not$ok -and -not(Get-Variable DevourNativeOperationPending -Scope Script -ValueOnly -ErrorAction SilentlyContinue)){
            for($i=$Script:PrivilegedPathHandles.Count-1;$i -ge $firstHold;$i--){$Script:PrivilegedPathHandles[$i].Dispose();$Script:PrivilegedPathHandles.RemoveAt($i)}
            foreach($directory in @($InstallRoot|Where-Object {Get-Variable PreflightCreatedNamespaceId -Scope Script -ErrorAction SilentlyContinue})){
                if(-not(Test-Path -LiteralPath $directory)){continue}
                Assert-DevourPrivilegedPathChain -Path ([IO.Path]::GetDirectoryName($directory)) -ProgramDataAncestor
                if([DevourPrivilegedPathNative]::DirectoryIdentity($directory) -cne $Script:PreflightCreatedNamespaceId){throw (New-DevourInstallException -Code 'RB_PREFLIGHT_SCRATCH')}
                $children=@(Get-ChildItem -LiteralPath $directory -Force)
                if($directory -ceq $InstallRoot -and $children.Count -eq 1 -and $children[0].Name -ceq '.devour-agent-namespace-v1'){
                    $marker=$children[0].FullName;$held=Hold-DevourPrivilegedFile $marker
                    $r11Final47=$null
    try {if([IO.File]::ReadAllText($marker,[Text.Encoding]::ASCII) -cne "RBAGENTNS1:DevourAgent`n"){throw (New-DevourInstallException -Code 'RB_PREFLIGHT_SCRATCH')}
    }catch {$r11Final47=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {$held.Dispose()
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final47 -Secondary $_ -Result 'FinalizerFailed'}
    }
                    [DevourPrivilegedPathNative]::RemovePrivateObject($marker,$false,[DevourPrivilegedPathNative]::ObjectIdentity($marker,$false));$children=@(Get-ChildItem -LiteralPath $directory -Force)
                }
                # Only attempt-created EMPTY directories. Concurrent identity,
                # locks, floor/journal data or foreign files prevent deletion.
                if($children.Count -eq 0){
                    [DevourPrivilegedPathNative]::RemovePrivateObject($directory,$true,$Script:PreflightCreatedNamespaceId)
                }
            }
        }
        Remove-Variable PreflightAttemptPath -Scope Script -ErrorAction SilentlyContinue
        Remove-Variable PreflightCreatedNamespaceId -Scope Script -ErrorAction SilentlyContinue
        Remove-Variable PreflightScratchFileId -Scope Script -ErrorAction SilentlyContinue
        Remove-Variable PreflightScratchHandles -Scope Script -ErrorAction SilentlyContinue
        Remove-Variable PreflightScratchFileHandles -Scope Script -ErrorAction SilentlyContinue
        }catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught46=(Initialize-DevourPrimaryFailure -Failure $_)
        try {if(-not $cleanupError){$cleanupError=$_}
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught46 -Secondary $_ -Result 'HandlingFailed'}
    }
        if($cleanupError){Throw-DevourPrimaryFailure -Primary $primary -Secondary $cleanupError -Result 'ScratchCleanupRefused' -DefaultCode 'RB_PREFLIGHT_SCRATCH'}
        if($primary){throw (New-DevourInstallException -SourceFailure $primary -SecondaryResult 'ScratchCleanupSucceeded')}
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final44 -Secondary $_ -Result 'FinalizerFailed'}
    }
    }catch {$r11Final90060=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {try {
        foreach($contextName in $preflightContextNames){
            if($parentPreflightContext.ContainsKey($contextName)){
                Set-Variable -Name $contextName -Scope Script -Value $parentPreflightContext[$contextName]
            }else{Remove-Variable -Name $contextName -Scope Script -ErrorAction SilentlyContinue}
        }
    }catch {Throw-DevourPrimaryFailure -Primary $r11Final90060 -Secondary $_ -Result 'FinalizerFailed'}}
}

function Invoke-DevourBootstrapCommand {
    param([string]$Executable,[string]$DocumentPath,
          [ValidateSet('','--check-prepared-bootstrap','--check-prepared-bootstrap-uninstalled','--retire-uninstalled-protection-owner')][string]$Operation='')
    # Native printf is ASCII. Decode it independently of the host locale/output
    # setting. No shell or inherited localized error stream.
    if($DocumentPath.Contains('"')){throw (New-DevourInstallException -Code 'RB_PREFLIGHT_BOOTSTRAP')}
    $r11Final48=$null
    try {
        if(-not$Operation){$Operation=if(Test-DevourUninstalledProtectionScope){'--check-prepared-bootstrap-uninstalled'}else{'--check-prepared-bootstrap'}}
        # The retirement operation mutates private ownership. Use the same
        # bounded native runner as PnP maintenance: timeout retains its child
        # and leases until completion, and never kills a mutating process.
        $result=Invoke-DevourBoundedCommand $Executable @($Operation,$DocumentPath) 30
        if($result.Output.Length -gt 4096){throw (New-DevourInstallException -Code 'RB_PREFLIGHT_BOOTSTRAP')}
        $lines=@($result.Output.Trim().Split([char]10)|ForEach-Object {$_.TrimEnd([char]13)})
        # WixQuietExec captures this bounded metadata into the MSI verbose log.
        # Never forward arbitrary process output or private identity contents.
        $codes=@('RB_BOOT_OK','RB_BOOT_DOCUMENT','RB_BOOT_CONFIGURATION','RB_BOOT_POLICY','RB_BOOT_INDIVIDUAL_USER','RB_BOOT_NAMESPACE','RB_BOOT_PIN','RB_BOOT_IDENTITY','RB_BOOT_USER_SCOPES','RB_BOOT_PROTECTION_STATE','RB_BOOT_OWNER_SCOPE','RB_BOOT_RUNTIME_INITIALIZATION','RB_BOOT_RUNTIME_RECOVERY','RB_BOOT_PIPE','RB_BOOT_ENVIRONMENT','RB_BOOT_SCOPE_RECEIPT')
        $reason=if($result.ExitCode -ge 0 -and $result.ExitCode -le 15){[int]$result.ExitCode}else{11}
        $detail=Get-DevourBootstrapProtectionContext -Output $lines
        $aclDetail=Get-DevourBootstrapAclContext -Output $lines
        if($aclDetail){Write-Host ('RB_ACL_CHECK '+$aclDetail)}
        if(-not $detail){$detail='detail=NotAvailable'}
        Write-Host ('RB_BOOT_CHECK operation='+$Operation+'; exit='+$result.ExitCode+'; reason='+$reason+'; code='+$codes[$reason]+'; '+$detail)
        return [pscustomobject]@{ExitCode=$result.ExitCode;Output=$lines;AclDetail=$aclDetail}
    
    }catch {$r11Final48=(Initialize-DevourPrimaryFailure -Failure $_ -Primary);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final48 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Get-DevourBootstrapProtectionContext {
    param([object[]]$Output)
    # Optional metadata cannot select a reason or grant installation authority.
    # Accept only the bounded canonical native line with fixed product names.
    $details=@($Output|Where-Object {$_ -is [string] -and $_.StartsWith('RB_BOOT_DETAIL1 ')})
    if($details.Count -ne 1 -or $details[0].Length -gt 1024){return $null}
    $object='(?:identity|identity/protection-v2|identity/protection-v2/protection-state-v2\.dpapi|identity/protection-v2/protection-floor-v2\.dpapi)'
    $operation='(?:Load|Lock|Ancestors|ParentPath|PrivateMetadata|Open|Size|Read|Unprotect|PlaintextSize|FloorRead|RecordRead|FloorCodec|FloorIncomplete|RecordCodec|RecordDigest|GenerationFloor|OwnerScope|SnapshotException)'
    $pattern='^RB_BOOT_DETAIL1 \{"io_error":([0-6]),"object":"('+ $object +')","operation":"('+ $operation +')","store_error":([0-7]),"win32_error":([0-9]{1,10})\}$'
    $match=[regex]::Match($details[0],$pattern)
    [uint32]$nativeError=0
    if(-not $match.Success -or -not [uint32]::TryParse($match.Groups[5].Value,[ref]$nativeError)){return $null}
    return ('object='+$match.Groups[2].Value+'; operation='+$match.Groups[3].Value+'; io='+$match.Groups[1].Value+'; store='+$match.Groups[4].Value+'; win32='+$nativeError)
}

function Get-DevourBootstrapAclContext {
    param([object[]]$Output)
    $records=@($Output|Where-Object {$_ -is [string] -and $_.StartsWith('RB_ACL_DETAIL1 ')})
    if($records.Count -ne 1 -or [Text.Encoding]::UTF8.GetByteCount($records[0]) -gt 4096){return $null}
    try {
        $record=$records[0].Substring(15)|ConvertFrom-Json -ErrorAction Stop
        if(@($record.PSObject.Properties).Count -ne 1 -or -not$record.PSObject.Properties['detail'] -or $record.detail -isnot [string] -or $record.detail.Length -gt 1536){return $null}
        $match=[regex]::Match($record.detail,'^path=(.+); sid=(S-1-[0-9-]{1,184}); mask=(0x[A-Fa-f0-9]{8}); reason=([A-Za-z0-9_.-]{1,64})$')
        if(-not$match.Success){return $null}
        return ('sid='+$match.Groups[2].Value+'; mask='+$match.Groups[3].Value+'; reason='+$match.Groups[4].Value+'; path='+(Protect-DevourInstallFailureText $match.Groups[1].Value 224))
    }catch {return $null}
}

function Invoke-DevourPreparedSelfCheck {
    param($Prepared,[string]$DocumentPath=(Get-DevourPreparedPath))
    Invoke-DevourCutoverStage 'RB_PREFLIGHT_BOOTSTRAP' {
    $source=if($Prepared.Document.PSObject.Properties['source_agent']){$Prepared.Document.source_agent}else{$Prepared.Document.agent}
    $hash=$Prepared.Document.pins.PSObject.Properties[$source].Value
    $hold=Assert-DevourPrivilegedExecutable -Path $source -ExpectedSha256 $hash
    $r11Final49=$null
    try {
        $command=Invoke-DevourBootstrapCommand $source $DocumentPath
        $result=@($command.Output)
        $exit=$command.ExitCode
        if($exit -ne 0){
            $reason=if($exit -ge 1 -and $exit -le 15){[int]$exit}else{11}
            $context=$null
            if($reason -in @(9,10)){
                $detail=Get-DevourBootstrapProtectionContext -Output $result
                if(-not $detail){$detail='object=identity/protection-v2; operation=DiagnosticUnavailable'}
                $context='RB_PREFLIGHT_BOOTSTRAP: New agent bootstrap refused before service stop; '+$detail
            }
            $cutoverFailure=(New-DevourInstallException -Code 'RB_PREFLIGHT_BOOTSTRAP' -ContextMessage $context)
            $aclDetail=Get-DevourBootstrapAclContext -Output $result
            if($aclDetail){$cutoverFailure.Data['DevourAclDetail']=$aclDetail}
            $cutoverFailure.Data['BootstrapReason']=$reason;throw $cutoverFailure
        }
        if(@($result|Where-Object {$_ -ceq 'RB_BOOT_OK'}).Count -ne 1){throw (New-DevourInstallException -Code 'RB_PREFLIGHT_BOOTSTRAP')}
    
    }catch {$r11Final49=(Initialize-DevourPrimaryFailure -Failure $_ -Primary);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {$hold.Dispose()
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final49 -Secondary $_ -Result 'FinalizerFailed'}
    }
    }
}

function Initialize-DevourServiceStatusReadOnly {
    Initialize-DevourInstallerNative
}
function Get-DevourServiceBootstrapReason {Initialize-DevourServiceStatusReadOnly;return [DevourServiceStatusReadOnly]::Read()}

function Write-DevourPreparedReceipt {
    param($Receipt,[string]$Path=(Get-DevourPreparedPath),[switch]$PreflightOnly)
    if($PreflightOnly){
        if($Receipt.magic -cne 'RBPF1' -or $Receipt.phase -cne 'Preflight' -or
            [IO.Path]::GetFullPath($Path) -ine [IO.Path]::GetFullPath((Get-DevourPreflightPath))){throw (New-DevourInstallException -Code 'RB_CUTOVER_RECEIPT')}
    }elseif($Receipt.magic -cnotin @('RBPREP1','RBPREP2') -or $Receipt.phase -cnotin @('Prepared','StartFailed','Completed')){
        throw (New-DevourInstallException -Code 'RB_CUTOVER_RECEIPT')
    }
    Assert-DevourProtectedNamespace -Root $InstallRoot
    $path=$Path
    if(-not $PreflightOnly -and [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($path)) -ine $InstallRoot){throw ('Unsafe prepared output path: '+$path+'; expected parent: '+$InstallRoot)}
    if(Test-Path -LiteralPath $path){$held=Hold-DevourPrivilegedFile $path; $held.Dispose()}
    if(-not$PreflightOnly -and (Get-Variable LiveTransaction -Scope Script -ValueOnly -ErrorAction SilentlyContinue)){
        Backup-LiveFile -Path $path
    }
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Receipt|ConvertTo-Json -Depth 10 -Compress))
    if($bytes.Length -gt 131072){throw 'Prepared receipt exceeds bound'}
    Write-DevourPrivateBytes $path $bytes
    if($PreflightOnly -and (Get-Variable PreflightAttemptPath -Scope Script -ErrorAction SilentlyContinue)){
        Initialize-DevourPrivilegedPathNative
        $Script:PreflightScratchFileId=[DevourPrivilegedPathNative]::ObjectIdentity($path,$false)
    }
}

function Retire-DevourVerifiedOpenVpnIntent {
    param($Prepared)
    if($Prepared.Document.values.EnableOpenVpn.value -ne 1){return}
    $path=Get-DevourOpenVpnIntentPath
    if(-not(Test-Path -LiteralPath $path)){return}
    # The full, really-verified Prepared receipt has already been flushed and
    # self-checked. It supersedes pending authority even if start/Completed
    # fails later; retry can use that receipt without the old package intent.
    $intent=Read-DevourOpenVpnRecoveryIntent -AllowPackageReplacement
    if(-not $intent){
        $retained=Get-Variable RetainedOpenVpnIntent -Scope Script -ValueOnly -ErrorAction SilentlyContinue
        if(-not $retained -or -not $Script:VerifiedPreflight -or $Prepared.Document.magic -cne 'RBPREP2' -or
           $Prepared.Document.phase -cne 'Prepared' -or $Prepared.Document.root -cne $InstallRoot -or
           $Prepared.Document.policy -cne $retained.Document.policy -or
           $Prepared.Document.agent_sha256 -cne $Script:VerifiedPreflight.agent_sha256 -or
           $Prepared.Document.client -cne $Script:VerifiedPreflight.client -or
           $Prepared.Document.script -cne $Script:VerifiedPreflight.script){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
        Assert-DevourRetainedOpenVpnIntentUnchanged $retained
        Remove-DevourVerifiedIntentFile $path
        Remove-Variable RetainedOpenVpnIntent -Scope Script -ErrorAction SilentlyContinue
        return
    }
    if($Prepared.Document.magic -cne 'RBPREP2' -or $Prepared.Document.phase -cne 'Prepared' -or
       $intent.root -cne $Prepared.Document.root -or $intent.policy -cne $Prepared.Document.policy -or
       $Prepared.Document.agent -cne (Join-Path $InstallRoot 'DevourVpnAgent.exe') -or
       ($intent.agent -cne $Prepared.Document.agent -and $intent.agent -cne $intent.source_agent) -or
       $intent.client -cne $Prepared.Document.client -or $intent.script -cne $Prepared.Document.script -or
       $intent.agent_sha256 -cne $Prepared.Document.agent_sha256){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    foreach($name in @('EnableWireGuard','EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality','EnableOpenVpn','AllowedClientSha256')){
        if(($intent.values.$name|ConvertTo-Json -Compress) -cne ($Prepared.Document.values.$name|ConvertTo-Json -Compress)){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    }
    Remove-DevourVerifiedIntentFile $path
}

function Remove-DevourVerifiedIntentFile {
    param([string]$Path)
    if($Path -cne (Get-DevourOpenVpnIntentPath)){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
    Assert-DevourProtectedNamespace -Root $InstallRoot
    Backup-LiveFile -Path $Path
    [DevourPrivilegedPathNative]::RemovePrivateObject($Path,$false,[DevourPrivilegedPathNative]::ObjectIdentity($Path,$false))
}

function Get-DevourOpenVpnRuntimeNames {
    # The prepared writer and existing-only reader publish/check the same
    # shared runtime, including tapctl used to prove the owned TAP adapters.
    return @('openvpn.exe','libcrypto-3-x64.dll','libssl-3-x64.dll','libpkcs11-helper-1.dll','vcruntime140.dll','tapctl.exe')
}

function New-DevourPreparedReceipt {
    param($Values,$Policy,[string]$AgentTarget,[string]$AgentHash,[string]$ClientPath,[switch]$PreflightOnly,$PendingOpenVpn,[hashtable]$OpenVpnPlan)
    $AgentTarget=[IO.Path]::GetFullPath($AgentTarget);$ClientPath=[IO.Path]::GetFullPath($ClientPath)
    if($PendingOpenVpn -and (-not$PreflightOnly -or -not$OpenVpnPlan)){throw 'Pending OpenVPN is only a preflight document'}
    $entries=[ordered]@{}
    foreach($key in $Values.Keys){$entry=$Values[$key];$entries[$key]=[ordered]@{type=$entry.Type;value=$entry.Value}}
    $pins=[ordered]@{}
    $paths=@($AgentTarget,$ClientPath,$Script:ProvisionerSourcePath,$AgentExecutable)
    if($Values.Contains('AgentCallerTrustV1')){
        $callerTrust=ConvertFrom-DevourAgentCallerTrust $Values['AgentCallerTrustV1'].Value
        $paths+=$callerTrust.daemon_path
    }
    foreach($leaf in @('devour-install-diagnostics.ps1','devour-user-account.ps1','devour-installer-native.ps1','DevourInstallerNative.dll')){$paths+=Get-DevourInstallerDependencyPath $leaf}
    foreach($name in $Values.Keys){
        if($name -cmatch '(?:Dll|Executable|Wintun)Path$'){$paths+=[string]$Values[$name].Value}
    }
    foreach($runtimeFile in $runtimeFiles){
        # Preflight authenticates immutable package inputs. Holding an OLD
        # installed DLL here would prevent its later atomic replacement.
        $candidate=if($PreflightOnly){$runtimeFile.FullName}else{Join-Path $InstallRoot $runtimeFile.Name}
        if(Test-Path -LiteralPath $candidate){$paths+=$candidate}
    }
    # OpenVPN's shared runtime pins are part of the same publication tuple.
    if($Values.Contains('OpenVpnExecutablePath')){
        $bin=[IO.Path]::GetDirectoryName($Values['OpenVpnExecutablePath'].Value)
        foreach($name in (Get-DevourOpenVpnRuntimeNames)){$paths+=Join-Path $bin $name}
    }
    foreach($path in @($paths|Select-Object -Unique)){
        $optionalComponent=Get-DevourOptionalEnginePinComponent $path
        if($optionalComponent){
            $optionalPin=Invoke-DevourOptionalEngineAction -Component $optionalComponent -Stage PreparedPublication -Action {
                Retain-DevourPrivilegedInput $path
                return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            }
            if(-not$optionalPin.Succeeded){
                $remaining=Get-DevourWithoutOptionalEngineValues $Values $optionalComponent
                return New-DevourPreparedReceipt $remaining $Policy $AgentTarget $AgentHash $ClientPath -PreflightOnly:$PreflightOnly -PendingOpenVpn $PendingOpenVpn -OpenVpnPlan $OpenVpnPlan
            }
            $pins[[IO.Path]::GetFullPath($path)]=$optionalPin.Value
            continue
        }
        if($PendingOpenVpn){
            $bin=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'OpenVPN\bin'
            $name=[IO.Path]::GetFileName($path)
            if([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($path)) -ieq $bin -and $OpenVpnPlan.ExpectedRuntime.Contains($name)){
                $pins[[IO.Path]::GetFullPath($path)]=$OpenVpnPlan.ExpectedRuntime[$name][1];continue
            }
        }
        if(Test-DevourOpenVpnRuntimePinPath $path){
            $optionalPin=Invoke-DevourOptionalOpenVpnAction -Stage 'PreparedRuntime' -Action {
                Retain-DevourPrivilegedInput $path
                return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            }
            if(-not $optionalPin.Succeeded){
                $coreValues=Get-DevourCorePublicationValues $Values
                return New-DevourPreparedReceipt $coreValues $Policy $AgentTarget $AgentHash $ClientPath -PreflightOnly:$PreflightOnly
            }
            $pins[[IO.Path]::GetFullPath($path)]=$optionalPin.Value
        }else{
            Retain-DevourPrivilegedInput $path
            $pins[[IO.Path]::GetFullPath($path)]=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }
    if($pins[$AgentTarget] -cne $AgentHash -or $pins[[IO.Path]::GetFullPath($ClientPath)] -cne $Values['AllowedClientSha256'].Value){throw 'Prepared tuple pin mismatch'}
    if($Values.Contains('AgentCallerTrustV1')){
        $null=Assert-DevourAgentCallerTrustPins -Trust $Values['AgentCallerTrustV1'].Value -Pins $pins -ClientPath $ClientPath -ClientHash $Values['AllowedClientSha256'].Value -AgentPath $AgentTarget -AgentHash $AgentHash -PreflightOnly:$PreflightOnly
    }
    $doc=[ordered]@{magic='RBPREP2';source_agent=[IO.Path]::GetFullPath($AgentExecutable);previous_agent_sha256=$AgentHash;bootstrap_reason=0;root=$InstallRoot;phase='Prepared';policy=$Policy.PolicyText;values=$entries;agent=$AgentTarget;agent_sha256=$AgentHash;client=[IO.Path]::GetFullPath($ClientPath);script=[IO.Path]::GetFullPath($Script:ProvisionerSourcePath);pins=$pins}
    if($PreflightOnly){
        $doc.magic='RBPF1';$doc.phase='Preflight';$doc.openvpn_pending=$PendingOpenVpn
        if($PendingOpenVpn){
            foreach($entry in $OpenVpnPlan.ExpectedRuntime.GetEnumerator()){$doc.pins[(Join-Path $bin $entry.Key)]=$entry.Value[1]}
            $doc.pins[$PendingOpenVpn.installer]=$PendingOpenVpn.installer_sha256
            $doc.pins[$PendingOpenVpn.manifest]=$PendingOpenVpn.manifest_sha256
        }
    }
    return $doc
}

function Assert-DevourPreparedExistingOpenVpn {
    param($Document,$Values)
    if(-not $RequireExistingOpenVpnRuntime -or $Values.EnableOpenVpn.Value -ne 1){return}
    $bin=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'OpenVPN\bin'
    if($Values.OpenVpnExecutablePath.Value -cne (Join-Path $bin 'openvpn.exe')){throw (New-DevourInstallException -Code 'RB_CUTOVER_RECEIPT')}
    foreach($name in (Get-DevourOpenVpnRuntimeNames)){
        $path=Join-Path $bin $name
        $pin=$Document.pins.PSObject.Properties[$path]
        if(-not$pin -or $pin.Value -cnotmatch '^[a-f0-9]{64}$'){throw (New-DevourInstallException -Code 'RB_CUTOVER_RECEIPT')}
        $parent=$bin
        while(-not(Test-Path -LiteralPath $parent -PathType Container)){
            $next=Split-Path -Parent $parent;if(-not$next -or $next -ceq $parent){throw (New-DevourInstallException -Code 'RB_CUTOVER_RECEIPT')};$parent=$next
        }
        Assert-DevourPrivilegedPathChain -Path $parent
        if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw (New-DevourInstallException -Code 'RB_OPENVPN_EXISTING_REQUIRED')}
        $held=Hold-DevourPrivilegedFile $path
        $r11Final50=$null
    try {if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $pin.Value){throw (New-DevourInstallException -Code 'RB_OPENVPN_EXISTING_REQUIRED')}
    }catch {$r11Final50=(Initialize-DevourPrimaryFailure -Failure $_ -Primary);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {$held.Dispose()
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final50 -Secondary $_ -Result 'FinalizerFailed'}
    }
    }
    if(-not$Values.Contains('OpenVpnAdapterGuid') -or -not$Values.Contains('OpenVpnLanAdapterGuid')){
        throw (New-DevourInstallException -Code 'RB_OPENVPN_EXISTING_REQUIRED')
    }
    $recorded=@{};$recorded[$OpenVpnInterfaceAlias]=$Values.OpenVpnAdapterGuid.Value;$recorded[$OpenVpnLanInterfaceAlias]=$Values.OpenVpnLanAdapterGuid.Value
    if(-not(Test-DevourOpenVpnAdaptersPreflight -RecordedGuids $recorded)){
        throw (New-DevourInstallException -Code 'RB_OPENVPN_EXISTING_REQUIRED')
    }
}
function Test-DevourPreparedRequiresPackageUpgrade {
    param($Document,$Values,[bool]$Replacement)
    # This narrow, authenticated legacy state predates generic reserve ABI.
    # A newer agent must not be published with the old AWG DLL/compiled pin.
    if(-not $Replacement -or $Document.magic -cne 'RBPREP1' -or
       $Values.EnableAmneziaWireGuard.Value -ne 1 -or
       $Values.EnableHysteria2.Value -ne 0 -or $Values.EnableXrayReality.Value -ne 0 -or
       $Values.EnableOpenVpn.Value -ne 0 -or
       -not $Values.Contains('AmneziaWireGuardDllSha256') -or
       $Values.AmneziaWireGuardDllSha256.Value -ceq $PinnedAmneziaWireGuardTunnelSha256){return $false}
    $oldVersion=Get-InstalledAgentVersion -Executable $Document.agent
    return $oldVersion -ge [version]'0.3.47' -and $oldVersion -lt [version]'0.3.53'
}
function Test-DevourPreparedPackageUpgradeReceiptUnchanged {
    $upgrade=$Script:PreparedPackageUpgrade
    if(-not $upgrade){throw (New-DevourInstallException -Code 'RB_CUTOVER_RECEIPT')}
    $path=Get-DevourPreparedPath
    $hold=Hold-DevourPrivilegedFile $path
    $r11Final567=$null
    try {return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $upgrade.ReceiptSha256}
    catch {$r11Final567=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        try {$hold.Dispose()}
        catch {Throw-DevourPrimaryFailure -Primary $r11Final567 -Secondary $_ -Result 'FinalizerFailed'}
    }
}
function Assert-DevourPreparedPackageUpgradeReady {
    if(-not $Script:VerifiedPreflight -or -not(Test-DevourPreparedPackageUpgradeReceiptUnchanged)){
        throw (New-DevourInstallException -Code 'RB_CUTOVER_RECEIPT')
    }
    # Existence of our reserve is not damage. The stopped incoming runtime
    # must authenticate and recover its journal; no debt is discarded here.
    $current=Get-Item -LiteralPath $RegistryPath -ErrorAction Stop
    foreach($key in $Script:PreparedPackageUpgrade.Values.Keys){
        $entry=$Script:PreparedPackageUpgrade.Values[$key]
        if($current.GetValueNames() -cnotcontains $key -or
           $current.GetValueKind($key).ToString() -cne $entry.Type -or
           (ConvertTo-Json -InputObject $current.GetValue($key,$null,'DoNotExpandEnvironmentNames') -Compress) -cne (ConvertTo-Json -InputObject $entry.Value -Compress)){
            throw (New-DevourInstallException -Code 'RB_CUTOVER_RECEIPT')
        }
    }
}
function Invoke-DevourPreparedPackageUpgradeCleanup {
    param([string]$Executable,[string]$ExpectedSha256)
    Assert-DevourPreparedPackageUpgradeReady
    Invoke-InstalledStandbyCleanup -Root $InstallRoot
    # The caller completed the full package preflight and fixed stop barrier.
    # This command independently proves ONLY product-owned legacy WFP scopes;
    # it never loads the retained registry configuration or the old AWG DLL.
    Invoke-OwnedWfpCleanup -LegacyNamespace -PreparedExecutable $Executable -ExpectedSha256 $ExpectedSha256
    Remove-DevourStoppedLegacyHelper
}
function Test-DevourPreparedPackageReplacement {
    param([string]$IncomingHash,[string]$PreparedHash,[string]$IncomingAgent,[string]$InstalledAgent)
    if($IncomingHash -cnotmatch '^[a-f0-9]{64}$' -or $PreparedHash -cnotmatch '^[a-f0-9]{64}$'){throw 'Invalid prepared replacement hash'}
    # The exact authenticated package may repair its own failed attempt. MSI
    # rollback can restore GUI/script bytes independently of the private tuple.
    # Core pins and the complete retained registry/policy tuple are still proved
    # by the reader before a candidate is returned for native self-check.
    if($IncomingHash -ceq $PreparedHash){return $true}
    return (Get-InstalledAgentVersion -Executable $IncomingAgent) -gt (Get-InstalledAgentVersion -Executable $InstalledAgent)
}
function Read-DevourPreparedReceipt {
    param([switch]$AllowPackageReplacement,[switch]$AllowOptionalOpenVpnFallback)
    Set-DevourInstallFailureStep -Step 'PreparedReceiptAdmission'
    $path=Get-DevourPreparedPath
    if(-not (Test-Path -LiteralPath $path)){return $null}
    Assert-DevourProtectedNamespace -Root $InstallRoot
    $held=Hold-DevourPrivilegedFile $path
    $r11Final51=$null
    try {
        if((Get-Item -LiteralPath $path).Length -gt 131072){throw 'Prepared receipt exceeds bound'}
        $text=[IO.File]::ReadAllText($path,[Text.Encoding]::UTF8)
        $doc=$text|ConvertFrom-Json
        if(($doc|ConvertTo-Json -Depth 10 -Compress) -cne $text){throw 'Noncanonical prepared receipt'}
    
    }catch {$r11Final51=(Initialize-DevourPrimaryFailure -Failure $_ -Primary);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {$held.Dispose()
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final51 -Secondary $_ -Result 'FinalizerFailed'}
    }
    $keys=@('magic','root','phase','policy','values','agent','agent_sha256','client','script','pins')
    $v2=$doc.magic -ceq 'RBPREP2'
    if($v2){$keys+=@('source_agent','previous_agent_sha256','bootstrap_reason')}
    if(@($doc.PSObject.Properties).Count -ne $keys.Count){throw 'Invalid prepared receipt fields'}
    foreach($key in $keys){if(-not $doc.PSObject.Properties[$key]){throw 'Incomplete prepared receipt'}}
    if($doc.magic -cnotin @('RBPREP1','RBPREP2') -or $doc.root -cne $InstallRoot -or $doc.phase -cnotin @('Prepared','StartFailed','Completed') -or $doc.agent -cne (Join-Path $InstallRoot 'DevourVpnAgent.exe') -or $doc.agent_sha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Invalid prepared tuple'}
    # Completed receipts are not resumable authority; normal validation applies.
    if($doc.phase -ceq 'Completed'){return $null}
    if($doc.script -cne [IO.Path]::GetFullPath($Script:ProvisionerSourcePath) -or ($ClientExecutable -and $doc.client -cne [IO.Path]::GetFullPath($ClientExecutable))){throw 'Prepared receipt belongs to a different protected package; use its exact package for recovery'}
    $types=[ordered]@{}
    foreach($name in @('PipeName','AllowedClientSid','AllowedClientSha256','IdentityDirectory','WireGuardDllPath','WireGuardDllSha256','WireGuardAdapterName','WireGuardTunnelType','ProbePrimaryHost','ProbePrimaryPath','ProbePrimaryFaultDomain','ProbeSecondaryHost','ProbeSecondaryPath','ProbeSecondaryFaultDomain','AmneziaWireGuardDllPath','AmneziaWireGuardDllSha256','AmneziaWireGuardWintunPath','AmneziaWireGuardWintunSha256','Hysteria2ExecutablePath','Hysteria2ExecutableSha256','XrayExecutablePath','XrayExecutableSha256','XrayWintunPath','XrayWintunSha256','OpenVpnExecutablePath','OpenVpnExecutableSha256','OpenVpnLibCryptoSha256','OpenVpnLibSslSha256','OpenVpnPkcs11HelperSha256','OpenVpnVcRuntimeSha256','OpenVpnAdapterGuid','OpenVpnLanAdapterGuid')){$types[$name]='String'}
    foreach($name in @('EnableWireGuard','EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality','EnableOpenVpn')){$types[$name]='DWord'}
    $types['AllowedClientSids']='MultiString';$types['WireGuardAdapterGuid']='Binary';$types['IndividualUserProofsV1']='String';$types['OpenVpnUnavailableReason']='String'
    $types['AgentCallerTrustV1']='String'
    foreach($name in @('AmneziaWireGuardUnavailableReason','Hysteria2UnavailableReason','XrayUnavailableReason')){$types[$name]='String'}
    $values=[ordered]@{}
    foreach($property in $doc.values.PSObject.Properties){
        $key=$property.Name;$entry=$property.Value
        if(-not $types.Contains($key) -or @($entry.PSObject.Properties).Count -ne 2 -or $entry.type -cne $types[$key]){throw 'Unknown prepared registry entry'}
        $value=$entry.value
        switch($entry.type){
            'String' {if($value -isnot [string] -or $value.Length -gt 32767){throw 'Invalid prepared string'}}
            'DWord' {if(($value -isnot [int] -and $value -isnot [long]) -or $value -notin @(0,1)){throw 'Invalid prepared flag'};$value=[int]$value}
            'MultiString' {$value=[string[]]@($value)}
            'Binary' {if(@($value).Count -ne 16){throw 'Invalid prepared GUID'};foreach($byte in $value){if(($byte -isnot [int] -and $byte -isnot [long]) -or $byte -lt 0 -or $byte -gt 255){throw 'Invalid prepared binary'}};$value=[byte[]]$value}
        }
        $values[$key]=@{Type=$entry.type;Value=$value}
    }
    foreach($key in @('PipeName','AllowedClientSid','AllowedClientSids','AllowedClientSha256','IdentityDirectory','EnableWireGuard','EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality','EnableOpenVpn','WireGuardDllPath','WireGuardDllSha256','WireGuardAdapterName','WireGuardTunnelType','WireGuardAdapterGuid','ProbePrimaryHost','ProbePrimaryPath','ProbePrimaryFaultDomain','ProbeSecondaryHost','ProbeSecondaryPath','ProbeSecondaryFaultDomain')){if(-not $values.Contains($key)){throw 'Missing prepared registry value'}}
    if($values['PipeName'].Value -cne $PipeName -or $values['IdentityDirectory'].Value -cne (Join-Path $InstallRoot 'identity') -or $values['EnableWireGuard'].Value -ne 1 -or $values['WireGuardTunnelType'].Value -cne 'Devour'){throw 'Prepared configuration contract mismatch'}
    $policy=Get-DevourWindowsUsersProvisioningPolicy $values['AllowedClientSid'].Value $values['AllowedClientSids'].Value $doc.policy $true $true
    $preparedOpenVpnDisabled=$doc.values.EnableOpenVpn.value -eq 1 -and -not $EnableOpenVpn
    if($doc.values.EnableOpenVpn.value -eq 1 -and $EnableOpenVpn){
        # Receipt admission preserves its enabled runtime by default. Only the
        # resume coordinator may explicitly choose a separately verified core
        # projection; a direct reader must not silently relax retained pins.
        if($AllowOptionalOpenVpnFallback){
            $preparedRuntime=Invoke-DevourOptionalOpenVpnAction -Stage 'PreparedRuntime' -Action {Assert-DevourPreparedExistingOpenVpn $doc $values}
            if(-not $preparedRuntime.Succeeded){$preparedOpenVpnDisabled=$true}
        }else{Assert-DevourPreparedExistingOpenVpn $doc $values}
    }
    if(@($doc.pins.PSObject.Properties).Count -lt 3 -or @($doc.pins.PSObject.Properties).Count -gt 32){throw 'Prepared pin count invalid'}
    $replacement=$false
    if($AllowPackageReplacement -and $AgentExecutable -and $doc.phase -cne 'Completed'){
        Retain-DevourPrivilegedInput $AgentExecutable
        $newHash=(Get-FileHash -LiteralPath $AgentExecutable -Algorithm SHA256).Hash.ToLowerInvariant()
        $newHold=Assert-DevourPrivilegedExecutable -Path $AgentExecutable -ExpectedSha256 $newHash
        $Script:PrivilegedPathHandles.Add($newHold)
        # The identical protected package, or a strictly newer agent, may
        # supersede GUI/script pins restored by MSI rollback. Neither case
        # bypasses retained core pins, exact registry/policy or native preflight.
        $replacement=Test-DevourPreparedPackageReplacement -IncomingHash $newHash -PreparedHash $doc.agent_sha256 -IncomingAgent $AgentExecutable -InstalledAgent $doc.agent
    }
    if($v2){
        if($doc.previous_agent_sha256 -cnotmatch '^[a-f0-9]{64}$' -or ($doc.bootstrap_reason -isnot [int] -and $doc.bootstrap_reason -isnot [long]) -or $doc.bootstrap_reason -lt 0 -or $doc.bootstrap_reason -gt 15 -or -not $doc.pins.PSObject.Properties[$doc.source_agent]){throw 'Invalid prepared source/failure evidence'}
    }
    $preparedOptionalDisabled=[Collections.Generic.List[string]]::new()
    foreach($pin in $doc.pins.PSObject.Properties){
        if($pin.Value -isnot [string] -or $pin.Value -cnotmatch '^[a-f0-9]{64}$'){throw 'Prepared pin invalid'}
        if($replacement -and ($pin.Name -ceq $doc.client -or $pin.Name -ceq $doc.script -or ($v2 -and $pin.Name -ceq $doc.source_agent))){continue}
        $component=Get-DevourOptionalEnginePinComponent $pin.Name
        if($component){
            $optionalPin=Invoke-DevourOptionalEngineAction -Component $component -Stage PreparedRuntime -Action {
                return ,(Assert-DevourPrivilegedExecutable -Path $pin.Name -ExpectedSha256 $pin.Value)
            }
            if($optionalPin.Succeeded){$Script:PrivilegedPathHandles.Add($optionalPin.Value)}
            elseif(-not$preparedOptionalDisabled.Contains($component)){$preparedOptionalDisabled.Add($component)}
            continue
        }
        if($doc.values.EnableOpenVpn.value -eq 1 -and (Test-DevourOpenVpnRuntimePinPath $pin.Name)){
            if($preparedOpenVpnDisabled){continue}
            if($AllowOptionalOpenVpnFallback){
                $optionalPin=Invoke-DevourOptionalOpenVpnAction -Stage 'PreparedRuntime' -Action {
                    return ,(Assert-DevourPrivilegedExecutable -Path $pin.Name -ExpectedSha256 $pin.Value)
                }
                if($optionalPin.Succeeded){$Script:PrivilegedPathHandles.Add($optionalPin.Value)}
                else{$preparedOpenVpnDisabled=$true}
            }else{$Script:PrivilegedPathHandles.Add((Assert-DevourPrivilegedExecutable -Path $pin.Name -ExpectedSha256 $pin.Value))}
            continue
        }
        $expected=$pin.Value
        if($v2 -and $doc.phase -ceq 'Prepared' -and $pin.Name -ceq $doc.agent -and (Get-FileHash -LiteralPath $pin.Name -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $doc.previous_agent_sha256){$expected=$doc.previous_agent_sha256}
        $pinHandle=Assert-DevourPrivilegedExecutable -Path $pin.Name -ExpectedSha256 $expected
        if($pin.Name -ceq $doc.agent){$pinHandle.Dispose();Assert-DevourPrivilegedPathChain -Path $InstallRoot}else{$Script:PrivilegedPathHandles.Add($pinHandle)}
    }
    foreach($path in @($doc.agent,$doc.client,$doc.script)){if(-not $doc.pins.PSObject.Properties[$path]){throw 'Missing prepared authority pin'}}
    if($doc.pins.PSObject.Properties[$doc.agent].Value -cne $doc.agent_sha256 -or $doc.pins.PSObject.Properties[$doc.client].Value -cne $values['AllowedClientSha256'].Value){throw 'Prepared authority pin mismatch'}
    foreach($key in $values.Keys){
        if($preparedOpenVpnDisabled -and $key -cmatch '^OpenVpn'){continue}
        if($key -cmatch '(?:Dll|Executable|Wintun)Path$'){
            $path=$values[$key].Value;$hashKey=$key.Substring(0,$key.Length-4)+'Sha256'
            if(-not $doc.pins.PSObject.Properties[$path] -or -not $values.Contains($hashKey) -or $doc.pins.PSObject.Properties[$path].Value -cne $values[$hashKey].Value){throw 'Prepared runtime pin missing/mismatched'}
        }
    }
    if($values.Contains('AgentCallerTrustV1')){
        $null=Assert-DevourAgentCallerTrustPins -Trust $values['AgentCallerTrustV1'].Value -Pins $doc.pins -ClientPath $doc.client -ClientHash $values['AllowedClientSha256'].Value -AgentPath $doc.agent -AgentHash $doc.agent_sha256
    }
    $requestedRuntime=[string](Get-Variable RuntimeExecutable -ValueOnly -ErrorAction SilentlyContinue)
    $requestedRuntimeHash=[string](Get-Variable RuntimeSha256 -ValueOnly -ErrorAction SilentlyContinue)
    $requestedTrustEpoch=[uint64](Get-Variable AgentTrustEpoch -ValueOnly -ErrorAction SilentlyContinue)
    if(-not $replacement -and ($values.Contains('AgentCallerTrustV1') -or $requestedRuntime -or $requestedRuntimeHash -or $requestedTrustEpoch)){
        $requestedTrust=New-DevourAgentCallerTrust $requestedRuntime $requestedRuntimeHash $requestedTrustEpoch $doc.client $values['AllowedClientSha256'].Value $doc.agent $doc.agent_sha256
        if(-not $values.Contains('AgentCallerTrustV1') -or $requestedTrust -cne $values['AgentCallerTrustV1'].Value){throw 'Prepared optional agent trust requires its exact retained runtime inputs; finish recovery before changing trust'}
    }
    # Refuse a different committed epoch/catalogue; receipt never rolls back
    # legitimate subsequent policy. A torn write of OUR matching tuple resumes.
    if(Test-Path -LiteralPath $RegistryPath){
        $current=Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop
        if($current.PSObject.Properties['ClientUsersPolicyV1'] -and $current.ClientUsersPolicyV1 -cne $doc.policy){throw 'Different retained Windows policy; protected operator recovery required'}
        if($values.Contains('AgentCallerTrustV1') -or $current.PSObject.Properties['AgentCallerTrustV1']){
            Assert-DevourPartialRegistryAcl (Get-DevourPartialRegistryAcl)
            $trustKey=Get-Item -LiteralPath $RegistryPath -ErrorAction Stop
            $committedTrust='';$committedTrustKind=''
            if($current.PSObject.Properties['AgentCallerTrustV1']){
                $committedTrustKind=$trustKey.GetValueKind('AgentCallerTrustV1').ToString()
                $committedTrust=[string]$current.AgentCallerTrustV1
            }
            $pendingTrust=if($values.Contains('AgentCallerTrustV1')){[string]$values['AgentCallerTrustV1'].Value}else{''}
            Assert-DevourPreparedAgentCallerTrustCurrent $pendingTrust $committedTrust $committedTrustKind
        }
    }elseif($values.Contains('AgentCallerTrustV1')){
        Assert-DevourPreparedAgentCallerTrustCurrent $values['AgentCallerTrustV1'].Value '' ''
    }
    if($replacement){
        # Authenticate this exact intermediate state, not just policy: every
        # retained value must match the protected receipt, including type.
        if(-not (Test-Path -LiteralPath $RegistryPath)){throw (New-DevourInstallException -Code 'RB_CUTOVER_RECEIPT')}
        $current=Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop
        foreach($key in $values.Keys){
            if(-not $current.PSObject.Properties[$key] -or (ConvertTo-Json -InputObject $current.$key -Compress) -cne (ConvertTo-Json -InputObject $values[$key].Value -Compress)){throw (New-DevourInstallException -Code 'RB_CUTOVER_RECEIPT')}
        }
        if($preparedOptionalDisabled.Count -gt 0 -or (Test-DevourPreparedRequiresPackageUpgrade $doc $values $replacement)){
            # All old pins, policy and the exact registry tuple are proved.
            # Leave that durable authority byte-identical; normal provisioning
            # must preflight/install the COMPLETE current package first.
            return [pscustomobject]@{Document=$doc;Values=$values;Policy=$policy;CandidatePath='';NeedsPackageUpgrade=$true;ReceiptSha256=(Get-FileHash -LiteralPath (Get-DevourPreparedPath) -Algorithm SHA256).Hash.ToLowerInvariant()}
        }
        $newClientHash=(Get-FileHash -LiteralPath $doc.client -Algorithm SHA256).Hash.ToLowerInvariant()
        foreach($path in @($doc.client,$doc.script)){
            $h=Assert-DevourPrivilegedExecutable -Path $path -ExpectedSha256 ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant())
            $Script:PrivilegedPathHandles.Add($h)
        }
        $previous=(Get-FileHash -LiteralPath $doc.agent -Algorithm SHA256).Hash.ToLowerInvariant()
        $doc.magic='RBPREP2';$doc.phase='Prepared'
        if($v2){$oldSource=$doc.source_agent;$doc.pins.PSObject.Properties.Remove($oldSource)}
        $doc | Add-Member NoteProperty source_agent ([IO.Path]::GetFullPath($AgentExecutable)) -Force
        $doc | Add-Member NoteProperty previous_agent_sha256 $previous -Force
        $doc | Add-Member NoteProperty bootstrap_reason 0 -Force
        $doc.agent_sha256=$newHash;$doc.pins.PSObject.Properties[$doc.agent].Value=$newHash
        $doc.pins | Add-Member NoteProperty $doc.source_agent $newHash -Force
        $doc.pins.PSObject.Properties[$doc.client].Value=$newClientHash
        $doc.pins.PSObject.Properties[$doc.script].Value=(Get-FileHash -LiteralPath $doc.script -Algorithm SHA256).Hash.ToLowerInvariant()
        $doc.values.AllowedClientSha256.value=$newClientHash;$values['AllowedClientSha256'].Value=$newClientHash
        $oldCallerTrust=if($values.Contains('AgentCallerTrustV1')){[string]$values['AgentCallerTrustV1'].Value}else{''}
        if($oldCallerTrust -or $requestedRuntime -or $requestedRuntimeHash -or $requestedTrustEpoch){
        $newCallerTrust=New-DevourAgentCallerTrust $requestedRuntime $requestedRuntimeHash $requestedTrustEpoch $doc.client $newClientHash $doc.agent $newHash
        Assert-DevourAgentCallerTrustEpoch $oldCallerTrust $newCallerTrust
        if($newCallerTrust){
            $runtimePin=Assert-DevourPrivilegedExecutable -Path $requestedRuntime -ExpectedSha256 $requestedRuntimeHash
            $Script:PrivilegedPathHandles.Add($runtimePin)
            if($oldCallerTrust){$oldRuntime=(ConvertFrom-DevourAgentCallerTrust $oldCallerTrust).daemon_path;if($oldRuntime -cne $requestedRuntime){$doc.pins.PSObject.Properties.Remove($oldRuntime)}}
            $doc.pins|Add-Member NoteProperty $requestedRuntime $requestedRuntimeHash -Force
            $values['AgentCallerTrustV1']=@{Type='String';Value=$newCallerTrust}
            $doc.values|Add-Member NoteProperty AgentCallerTrustV1 ([ordered]@{type='String';value=$newCallerTrust}) -Force
            $null=Assert-DevourAgentCallerTrustPins -Trust $newCallerTrust -Pins $doc.pins -ClientPath $doc.client -ClientHash $newClientHash -AgentPath $doc.agent -AgentHash $newHash
        }
        }
        # Keep the original recovery authority byte-identical until the NEW
        # readonly check succeeds. The candidate is inert, never a resume root.
        $candidatePath=Get-DevourPreflightPath
        $observation=$doc|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json
        $observation.magic='RBPF1';$observation.phase='Preflight'
        $observation|Add-Member NoteProperty openvpn_pending $null
        Write-DevourPreparedReceipt $observation -Path $candidatePath -PreflightOnly
    }
    $preparedResult=[pscustomobject]@{Document=$doc;Values=$values;Policy=$policy;CandidatePath=if($replacement){$candidatePath}else{''}}
    foreach($component in $preparedOptionalDisabled){$preparedResult=ConvertTo-DevourWithoutOptionalEnginePrepared $preparedResult $component}
    if($preparedOpenVpnDisabled -or $preparedOptionalDisabled.Count -gt 0){
        # Core pins/schema/policy and exact replacement authority above remain
        # mandatory. Only the optional shared-runtime projection is removed.
        if($preparedOpenVpnDisabled){$preparedResult=ConvertTo-DevourCorePrepared $preparedResult}
        $observation=$preparedResult.Document|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json
        $observation.magic='RBPF1';$observation.phase='Preflight'
        $observation|Add-Member NoteProperty openvpn_pending $null -Force
        $candidatePath=Get-DevourPreflightPath
        Write-DevourPreparedReceipt $observation -Path $candidatePath -PreflightOnly
        # Read-only core verification is outside the optional runtime boundary.
        Invoke-DevourPreparedSelfCheck ([pscustomobject]@{Document=$observation}) -DocumentPath $candidatePath
        $preparedResult.CandidatePath=$candidatePath
    }
    return $preparedResult
}

function Assert-DevourPublicAgentImageAccess {
    param([string]$AgentTarget,[string]$AgentHash,[string[]]$AllowedSids)
    Invoke-DevourCutoverStage 'RB_AGENT_IMAGE_ACCESS' {
        if($AgentTarget -cne (Join-Path $InstallRoot 'DevourVpnAgent.exe')){throw (New-DevourInstallException -Code 'RB_AGENT_IMAGE_ACCESS')}
        $held=Assert-DevourPrivilegedExecutable -Path $AgentTarget -ExpectedSha256 $AgentHash
        $r11Final52=$null
    try {Initialize-DevourPrivilegedPathNative
            if(-not [DevourPrivilegedPathNative]::VerifyPublicImageAccess($AgentTarget,$AllowedSids)){throw (New-DevourInstallException -Code 'RB_AGENT_IMAGE_ACCESS')}
        
    }catch {$r11Final52=(Initialize-DevourPrimaryFailure -Failure $_ -Primary);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {$held.Dispose()
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final52 -Secondary $_ -Result 'FinalizerFailed'}
    }
    }
}
function Set-DevourPublicAgentImageAccess {
    param([string]$AgentTarget,[string]$AgentHash,[string[]]$AllowedSids)
    Invoke-DevourCutoverStage 'RB_AGENT_IMAGE_ACCESS' {
        if($AgentTarget -cne (Join-Path $InstallRoot 'DevourVpnAgent.exe')){throw (New-DevourInstallException -Code 'RB_AGENT_IMAGE_ACCESS')}
        $held=Assert-DevourPrivilegedExecutable -Path $AgentTarget -ExpectedSha256 $AgentHash
        $r11Final53=$null
    try {Initialize-DevourPrivilegedPathNative
            if(-not [DevourPrivilegedPathNative]::VerifyPublicImageAccess($AgentTarget,$AllowedSids)){
                [DevourPrivilegedPathNative]::RestorePublicImageAccess($AgentTarget,$AllowedSids)
            }
        
    }catch {$r11Final53=(Initialize-DevourPrimaryFailure -Failure $_ -Primary);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {$held.Dispose()
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final53 -Secondary $_ -Result 'FinalizerFailed'}
    }
        Assert-DevourPublicAgentImageAccess $AgentTarget $AgentHash $AllowedSids
    }
}
function Test-DevourRunningIdentityQueryAccess {
    param([string]$AgentTarget,[string[]]$ActiveSids)
    Initialize-DevourServiceStatusReadOnly;Initialize-DevourPrivilegedPathNative
    return [DevourPrivilegedPathNative]::VerifyRunningAdmission([DevourServiceStatusReadOnly]::ReadPid(),$AgentTarget,$ActiveSids)
}
function Assert-DevourPublishedAgentAdmission {
    param($Values,$Policy,[string]$AgentTarget,[string]$AgentHash)
    Assert-DevourPublicAgentImageAccess $AgentTarget $AgentHash $Policy.AllowedSids
    Invoke-DevourCutoverStage 'RB_AGENT_ADMISSION' {
        $sourceRoot=Split-Path -Parent $Script:ProvisionerSourcePath
        $helper=Join-Path $sourceRoot 'devour-user-account.ps1'
        if(-not (Test-Path -LiteralPath $helper -PathType Leaf)){$helper=Join-Path $sourceRoot 'windows\devour-user-account.ps1'}
        Retain-DevourPrivilegedInput $helper
        . $helper
        $proofs=ConvertFrom-DevourIndividualUserProof $Values.IndividualUserProofsV1.Value
        $active=[Collections.Generic.List[string]]::new()
        foreach($sid in $Policy.AllowedSids){if(Test-DevourIndividualUserEvidence (Get-DevourIndividualUserEvidence $sid $proofs)){[void]$active.Add($sid)}}
        if(-not(Test-DevourRunningIdentityQueryAccess $AgentTarget $active.ToArray())){
            throw (New-DevourInstallException -Code 'RB_AGENT_ADMISSION')
        }
    }
}
function Complete-DevourPreparedRelocation {
    param($Prepared,[switch]$RuntimeAlreadyStopped,[switch]$PreserveCurrentNamespace)
    # Refusal is BEFORE any stop/publication. Durable intent is inert authority,
    # and neither a failed check nor a retry changes active membership/floors.
    $checkPath=if($Prepared.PSObject.Properties['CandidatePath'] -and $Prepared.CandidatePath){$Prepared.CandidatePath}else{Get-DevourPreparedPath}
    $Prepared=Invoke-DevourPreparedOptionalOpenVpnSelfCheck $Prepared -DocumentPath $checkPath
    $checkPath=if($Prepared.PSObject.Properties['CandidatePath'] -and $Prepared.CandidatePath){$Prepared.CandidatePath}else{$checkPath}
    # Resume enters before the coordinator's replacement transaction. Give it
    # the same rollback boundary, including the original authenticated receipt,
    # before publishing a replacement candidate or touching the live tuple.
    $ownedTransaction=-not [bool](Get-Variable LiveTransaction -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
    $previousPreparedServices=$null
    if($ownedTransaction){
        $previousPreparedServices=Get-DevourServiceState
        $null=Start-LiveTransaction -Root $InstallRoot
    }
    try {
    if($ownedTransaction){
        Backup-LiveFile -Path (Get-DevourPreparedPath)
        Backup-LiveFile -Path $Prepared.Document.agent
    }
    if($checkPath -cne (Get-DevourPreparedPath)){
        Invoke-DevourCutoverStage 'RB_CUTOVER_RECEIPT' {Write-DevourPreparedReceipt $Prepared.Document}
    }
    if($Prepared.Document.values.EnableOpenVpn.value -eq 1){
        $retired=Invoke-DevourOptionalOpenVpnAction -Stage 'PreparedIntent' -Action {Retire-DevourVerifiedOpenVpnIntent $Prepared}
        if(-not $retired.Succeeded){
            $Prepared=ConvertTo-DevourCorePrepared $Prepared
            $observation=$Prepared.Document|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json
            $observation.magic='RBPF1';$observation.phase='Preflight'
            $observation|Add-Member NoteProperty openvpn_pending $null -Force
            $corePath=Get-DevourPreflightPath
            Write-DevourPreparedReceipt $observation -Path $corePath -PreflightOnly
            Invoke-DevourPreparedSelfCheck ([pscustomobject]@{Document=$observation}) -DocumentPath $corePath
            Write-DevourPreparedReceipt $Prepared.Document
        }
    }
    if(-not $RuntimeAlreadyStopped){
        if((Get-DevourServiceState).AgentExisted){Invoke-DevourCaptureReplacementSession}
        Invoke-DevourCutoverStage 'RB_CUTOVER_STOP' {Stop-DevourServicesAndWait -Root $InstallRoot}
    }
    Backup-DevourProtectionSnapshot
    if($Prepared.Document.PSObject.Properties['source_agent']){
        Invoke-DevourCutoverStage 'RB_CUTOVER_AGENT_COPY' {
            Copy-FileIfDifferent -Source $Prepared.Document.source_agent -Destination $Prepared.Document.agent
            $hold=Assert-DevourPrivilegedExecutable -Path $Prepared.Document.agent -ExpectedSha256 $Prepared.Document.agent_sha256
            $hold.Dispose()
        }
    }
    if(-not $PreserveCurrentNamespace){
        Invoke-DevourCutoverStage 'RB_CUTOVER_OWNED_CLEANUP' {Invoke-OwnedWfpCleanup -LegacyNamespace -PreparedExecutable $Prepared.Document.agent -ExpectedSha256 $Prepared.Document.agent_sha256}
    }
    Invoke-DevourCutoverStage 'RB_CUTOVER_HELPER_REMOVE' {Remove-DevourStoppedLegacyHelper}
    try {
        Publish-DevourPreparedTuple $Prepared.Values $Prepared.Policy $Prepared.Document.agent $Prepared.Document.agent_sha256
    }catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught54=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        # A cutover cannot restore unsafe legacy code. Retain the authenticated
        # forward tuple; the same/newer package retries without resetting state.
        $primary=Initialize-DevourPrimaryFailure -Failure $_ -Primary
        $result=''
        try {Stop-DevourServicesAndWait -Root $InstallRoot}
        catch {
            $r11Caught1060=(Initialize-DevourPrimaryFailure -Failure $_)
            try {
            # A failed stop leaves the registration Disabled from the barrier;
            # report the rollback failure without replacing the startup cause.
            $primary=New-DevourInstallException -SourceFailure $primary -RollbackResult 'Incomplete' -SecondaryResult 'RollbackFailed'
            }catch {Throw-DevourPrimaryFailure -Primary $r11Caught1060 -Secondary $_ -Result 'HandlingFailed'}
        }
        try {
            if($Prepared.Document.PSObject.Properties['bootstrap_reason']){
                $Prepared.Document.phase='StartFailed'
                $Prepared.Document.bootstrap_reason=(Get-DevourInstallFailure $primary).BootstrapReason
                Write-DevourPreparedReceipt $Prepared.Document
                $result='ReceiptWriteSucceeded'
            }
        }catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught55=(Initialize-DevourPrimaryFailure -Failure $_)
        try {$result='ReceiptWriteFailed'
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught55 -Secondary $_ -Result 'HandlingFailed'}
    }
        throw (New-DevourInstallException -SourceFailure $primary -SecondaryResult $result)
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught54 -Secondary $_ -Result 'HandlingFailed'}
    }
    $Prepared.Document.phase='Completed'
    Invoke-DevourCutoverStage 'RB_CUTOVER_RECEIPT' {Write-DevourPreparedReceipt $Prepared.Document}
    }catch {
        $r11Caught1061=(Initialize-DevourPrimaryFailure -Failure $_ -Primary)
        try {
        if($ownedTransaction){
            Undo-LiveTransaction -PreviousServices $previousPreparedServices -Failure $r11Caught1061
        }
        throw
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught1061 -Secondary $_ -Result 'HandlingFailed'}
    }
    if($ownedTransaction){Complete-LiveTransaction}
}

function Resume-DevourPreparedRelocation {
    param([switch]$AllowPackageReplacement)
    Set-DevourInstallFailureStep -Step 'PreparedResume'
    $Script:PreparedWasResumed=$false
    $Script:PreparedPackageUpgrade=$null
    $admissionHoldStart=$Script:PrivilegedPathHandles.Count
    Invoke-DevourPreflightAttempt {
        $prepared=Invoke-DevourCutoverStage 'RB_CUTOVER_RECEIPT' {Read-DevourPreparedReceipt -AllowPackageReplacement:$AllowPackageReplacement -AllowOptionalOpenVpnFallback}
        if($prepared){
            if($prepared.PSObject.Properties['NeedsPackageUpgrade'] -and $prepared.NeedsPackageUpgrade){
                $Script:PreparedPackageUpgrade=$prepared
                return
            }
            # Complete performs its own check before stop. Candidate cleanup is
            # bounded to this attempt even when replacement validation refuses.
            Complete-DevourPreparedRelocation $prepared
            $Script:PreparedWasResumed=$true
        }
    }
    if($Script:PreparedPackageUpgrade){
        # Declined admission never executes these old runtime pins. Release
        # only this admission's holds so normal post-stop replacement can write
        # them; preserve any outer preflight's already-held handles.
        for($i=$Script:PrivilegedPathHandles.Count-1;$i -ge $admissionHoldStart;$i--){
            $Script:PrivilegedPathHandles[$i].Dispose();$Script:PrivilegedPathHandles.RemoveAt($i)
        }
    }
    return $Script:PreparedWasResumed
}

function Start-DevourPreparedAgent {
    Set-DevourInstallFailureStep -Step 'AgentStart'
    $serviceStartUtc=[DateTime]::UtcNow
    try {
        Start-DevourServiceAndWait -Name $ServiceName
        $service=Get-Service -Name $ServiceName -ErrorAction Stop
        if($service.Status -ne 'Running'){throw 'Agent did not reach Running'}
    }catch {
$r11Caught101=(Initialize-DevourPrimaryFailure -Failure $_ -DefaultCode 'RB_AGENT_START_FAILED')
try {
        # The SCM read is supplemental context for this exact start failure.
        # Capture it before the details snapshot; it never sets BootstrapReason
        # or the immutable first code/reason pair.
        $startError=$r11Caught101
        $observed=$null;$readFailed=$false;$detail=$null
        try {$observed=Get-DevourServiceBootstrapReason}
        catch {
$r11Caught90038=(Initialize-DevourPrimaryFailure -Failure $_)
try {$readFailed=$true
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90038 -Secondary $_ -Result 'HandlingFailed'}
}
        if(($observed -is [int] -or $observed -is [long]) -and $observed -ge 0 -and $observed -le 15){
            (Get-DevourPrimaryOrigin $startError).Data['DevourObservedServiceBootstrapReason']=[int]$observed
        }
        try {
            $candidate=Get-Variable FailureCleanupCandidate -Scope Script -ValueOnly -ErrorAction SilentlyContinue
            if($candidate){
                $detail=Get-DevourServiceBootstrapDetail -IdentityDirectory (Join-Path $InstallRoot 'identity') -ExpectedAgentSha256 $candidate.Sha256 -StartedUtc $serviceStartUtc
                if($detail){(Get-DevourPrimaryOrigin $startError).Data['DevourServiceBootstrapDetail']=$detail}
            }
        }catch{ } # Supplemental metadata must never replace the start failure.
        # The handler guard has already captured the first origin and code.
        # Append only bounded later SCM observations to that same detail object;
        # never restamp its original message, native error, stage or source.
        try {
            $origin=Get-DevourPrimaryOrigin $startError
            foreach($record in @($startError.Exception,$origin)|Where-Object {$_ -is [Exception]}){
                $raw=$record.Data['DevourFailureDetailsV1']
                if($raw -isnot [string] -or [Text.Encoding]::UTF8.GetByteCount($raw) -gt 2048){continue}
                $details=$raw|ConvertFrom-Json -ErrorAction Stop
                $addedReason=$false;$addedDetail=$false
                if(($observed -is [int] -or $observed -is [long]) -and $observed -ge 0 -and $observed -le 15 -and -not$details.PSObject.Properties['service_bootstrap_reason']){
                    $details|Add-Member NoteProperty service_bootstrap_reason ([int]$observed);$addedReason=$true
                }
                if($detail -is [string] -and $detail.Length -le 256 -and
                   $detail -cmatch '^RB_BOOT_DETAIL1: object=[A-Za-z][A-Za-z0-9-]{0,31}; operation=[A-Za-z][A-Za-z0-9-]{0,31}; store_error=[0-9]{1,10}; stage=[0-9]{1,10}; Win32=[0-9]{1,10}$' -and
                   -not$details.PSObject.Properties['service_bootstrap_detail']){
                    $details|Add-Member NoteProperty service_bootstrap_detail $detail;$addedDetail=$true
                }
                if(-not$addedReason -and -not$addedDetail){continue}
                $updated=$details|ConvertTo-Json -Depth 3 -Compress
                if([Text.Encoding]::UTF8.GetByteCount($updated) -gt 2048 -and $addedDetail){
                    $details.PSObject.Properties.Remove('service_bootstrap_detail')
                    $updated=$details|ConvertTo-Json -Depth 3 -Compress
                }
                if([Text.Encoding]::UTF8.GetByteCount($updated) -le 2048){$record.Data['DevourFailureDetailsV1']=$updated}
            }
        }catch{ } # Unavailable supplemental metadata cannot replace the first error.
        $r11Caught101=(Initialize-DevourPrimaryFailure -Failure $startError -DefaultCode 'RB_AGENT_START_FAILED' -Primary)
        try {
            if($readFailed){throw (New-DevourInstallException -SourceFailure $r11Caught101 -SecondaryResult 'BootstrapReasonReadFailed')}
            # This is a later SCM observation, not the original primary pair.
            # Keep the exact numeric status as private diagnostic context.
            $startFailure=New-DevourInstallException -SourceFailure $r11Caught101 -SecondaryResult 'BootstrapReasonReadSucceeded' -ContextMessage ('Agent start failed; observed SCM service-specific status: '+[string]$observed+'.')
            throw $startFailure
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught101 -Secondary $_ -Result 'HandlingFailed'}
    
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught101 -Secondary $_ -Result 'HandlingFailed'}
}
}

function Test-DevourPublishedRegistryValue {
    param($Current,[string]$Type,$Value)
    return $Current -and $Current.Kind -ceq $Type -and
        (ConvertTo-Json -InputObject $Current.Value -Compress) -ceq (ConvertTo-Json -InputObject $Value -Compress)
}

function Publish-DevourPreparedTuple {
    param($values,$clientUsersPolicy,[string]$agentTarget,[string]$agentHash)
    Backup-DevourProtectionSnapshot
    # Also executes on same-hash forward retry: a previous replacement may
    # already have removed RX. No second MSI action is needed for admission.
    Set-DevourPublicAgentImageAccess $agentTarget $agentHash $clientUsersPolicy.AllowedSids
    Invoke-DevourCutoverStage 'RB_CUTOVER_REGISTRY' {
    $current=Get-RegistrySnapshot
    if(-not $current.Existed){New-DevourRestrictedRegistryKey -Path $RegistryPath}
    Set-RestrictedRegistryAcl -Path $RegistryPath
    foreach($name in @('AmneziaWireGuardDllPath','AmneziaWireGuardDllSha256','AmneziaWireGuardWintunPath','AmneziaWireGuardWintunSha256','Hysteria2ExecutablePath','Hysteria2ExecutableSha256','XrayExecutablePath','XrayExecutableSha256','XrayWintunPath','XrayWintunSha256','OpenVpnExecutablePath','OpenVpnExecutableSha256','OpenVpnLibCryptoSha256','OpenVpnLibSslSha256','OpenVpnPkcs11HelperSha256','OpenVpnVcRuntimeSha256')){
        if($current.Values.Contains($name) -and -not $values.Contains($name)){
            Remove-ItemProperty -Path $RegistryPath -Name $name -ErrorAction Stop
        }
    }
    foreach ($name in $values.Keys) {
        if($name -ceq 'AgentCallerTrustV1'){continue}
        $entry = $values[$name]
        if(-not (Test-DevourPublishedRegistryValue $current.Values[$name] $entry.Type $entry.Value)){
            New-ItemProperty -Path $RegistryPath -Name $name -PropertyType $entry.Type `
                -Value $entry.Value -Force | Out-Null
        }
    }
    # One optional REG_SZ publishes the entire role/path/hash/epoch tuple. A
    # failed value write leaves the prior epoch intact; protected transaction
    # rollback restores the stopped-service registry and receipts together.
    if($values.Contains('AgentCallerTrustV1') -and
       -not (Test-DevourPublishedRegistryValue $current.Values['AgentCallerTrustV1'] 'String' $values['AgentCallerTrustV1'].Value)){
        New-ItemProperty -LiteralPath $RegistryPath -Name 'AgentCallerTrustV1' -PropertyType String -Value $values['AgentCallerTrustV1'].Value -Force | Out-Null
    }
    # Commit the matching canonical document last. Never reset its epoch or
    # retained revoked-user catalogue during repair/upgrade.
    if(-not (Test-DevourPublishedRegistryValue $current.Values['ClientUsersPolicyV1'] 'String' $clientUsersPolicy.PolicyText)){
        New-ItemProperty -LiteralPath $RegistryPath -Name 'ClientUsersPolicyV1' -PropertyType String `
            -Value $clientUsersPolicy.PolicyText -Force | Out-Null
    }
    }

    # Fixed installed privileged binary only; no public keys, manifests, paths
    # or release sequence are supplied by this command. Retained machine floor
    # and install history are never removed by uninstall/reprovisioning.
    $executableHandle = Assert-DevourPrivilegedExecutable -Path $agentTarget -ExpectedSha256 $agentHash
    $r11Final56=$null
    try {
        Invoke-DevourCutoverStage 'RB_CUTOVER_HISTORY' {Invoke-DevourPreparedHistory -AgentTarget $agentTarget}
    
    }catch {$r11Final56=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try { $executableHandle.Dispose() 
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final56 -Secondary $_ -Result 'FinalizerFailed'}
    }

    Invoke-DevourCutoverStage 'RB_CUTOVER_SCM' {
        Set-DevourOwnedServiceRegistration -AgentTarget $agentTarget
        Set-Service -Name $ServiceName -StartupType Automatic -ErrorAction Stop
    }
    Start-DevourPreparedAgent

    Assert-DevourPublishedAgentAdmission $values $clientUsersPolicy $agentTarget $agentHash

    $service = Get-Service -Name $ServiceName
    Write-Host ""
    Write-Host "Service $ServiceName is $($service.Status)."
    if ($service.Status -ne 'Running') {
        throw "The agent did not reach Running. Check the System event log; a bad registry value makes it stop on purpose rather than run half configured."
    }
}

function Get-DevourUninstallDeletionPlan {
    param($Configuration)
    $files=@()
    Assert-DevourProtectedNamespace -Root $InstallRoot
    if($Configuration -and $Configuration.PSObject.Properties['IdentityDirectory'] -and $Configuration.IdentityDirectory){
        if([IO.Path]::GetFullPath($Configuration.IdentityDirectory).TrimEnd('\') -ine (Join-Path $InstallRoot 'identity')){throw 'Ambiguous identity path; retain all recovery records'}
    }
    # Retain identity, session and enrollment state in the protected namespace.
    $agentFile=Join-Path $InstallRoot 'DevourVpnAgent.exe'
    if(Test-Path -LiteralPath $agentFile){
        $held=Hold-DevourPrivilegedFile $agentFile
        $held.Dispose()
        $files+=$agentFile
    }
    $specs=@(
        @{Property='WireGuardDllPath';Directory='';Executable='wireguard.dll';Files=@('wireguard.dll','wintun.dll')},
        @{Property='AmneziaWireGuardDllPath';Directory='engines\amneziawg';Executable='tunnel.dll';Files=@('tunnel.dll','wintun-license.txt')},
        @{Property='Hysteria2ExecutablePath';Directory='engines\hysteria2';Executable='hysteria.exe';Files=@('hysteria.exe','hysteria.manifest.json','hysteria-license.md')+$LegacyHysteria2EngineFiles},
        @{Property='XrayExecutablePath';Directory='engines\xray';Executable='xray.exe';Files=@('xray.exe','wintun.dll','xray.manifest.json','xray-license.txt','wintun-license.txt')+$LegacyXrayEngineFiles}
    )
    foreach($spec in $specs){
        $directory=if($spec.Directory){Join-Path $InstallRoot $spec.Directory}else{$InstallRoot}
        $expected=if($spec.Executable){Join-Path $directory $spec.Executable}else{$directory}
        if($Configuration -and $Configuration.PSObject.Properties[$spec.Property] -and $Configuration.($spec.Property)){
            if([IO.Path]::GetFullPath($Configuration.($spec.Property)).TrimEnd('\') -ine [IO.Path]::GetFullPath($expected).TrimEnd('\')){throw 'Ambiguous uninstall configured path; retain recovery records and engine files'}
        }
        if(Test-Path -LiteralPath $directory){
            Assert-DevourPrivilegedPathChain -Path $directory
            foreach($name in @($spec.Files|Select-Object -Unique)){
                if([IO.Path]::GetFileName($name) -cne $name){throw 'Noncanonical fixed engine file'}
                $file=Join-Path $directory $name
                if(Test-Path -LiteralPath $file){$held=Hold-DevourPrivilegedFile $file;$held.Dispose();$files+=$file}
            }
        }
    }
    return ,$files
}

function Remove-DevourCanonicalUninstallFile {
    param([string]$Path)
    # The canonical protected parent stays held; users cannot swap the leaf.
    $held=Hold-DevourPrivilegedFile $Path
    $r11Final58=$null
    try { 
    }catch {$r11Final58=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {$held.Dispose()
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final58 -Secondary $_ -Result 'FinalizerFailed'}
    }
    Invoke-DevourTransientIoRetry {Remove-Item -LiteralPath $Path -Force -ErrorAction Stop}
}

function Test-DevourUninstalledProtectionScope {
    # This selects a stricter native proof command, never bypasses one. Native
    # code independently rechecks absent machine authority and every debt.
    if(Test-Path -LiteralPath $RegistryPath){return $false}
    foreach($name in @('DevourVpnAgent','DevourAmneziaWireGuardTunnel','DevourAmneziaWireGuardReserveTunnel')){
        if(Get-Service -Name $name -ErrorAction SilentlyContinue){return $false}
    }
    return $true
}

function Remove-DevourOwnedSignInValues {
    Initialize-DevourInstallerNative
    [DevourSignInCleanupNative]::CleanupAll()
}

function Remove-DevourUninstalledRecoveryRecords {
    Assert-DevourProtectedNamespace -Root $InstallRoot
    foreach($leaf in @('.prepared-relocation-v1.json','.openvpn-recovery-intent-v1.json',
                      '.retired-prepared-relocation-v1.json','.retired-openvpn-recovery-intent-v1.json')){
        $path=Join-Path $InstallRoot $leaf
        if(Test-Path -LiteralPath $path -PathType Leaf){Remove-DevourCanonicalUninstallFile $path}
    }
}

function Get-DevourUninstallServiceRegistration {
    param([string]$Name)
    Initialize-DevourServiceStatusReadOnly
    return [DevourServiceStatusReadOnly]::ReadRegistration($Name)
}

function Invoke-DevourCommittedUninstallCleanup {
    param([object[]]$Services,[string[]]$DeletionFiles,[switch]$DeletionRefused,[switch]$Legacy,
          [switch]$NetworkCleanupPending,[switch]$NrptCleanupPending)
    # No deletion occurs before this protected, flushed debt record. After it,
    # every independent step is forward cleanup: never ask MSI to recreate an
    # already deleted service/key. This document is diagnostic, not authority
    # to adopt files, services, adapters, identities or another user's records.
    $path=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DevourInstallLogs\NativeOperations\uninstall-cleanup-debt-v1.json'
    Assert-DevourPrivilegedPathChain -Path ([IO.Path]::GetDirectoryName($path)) -CreateDirectory
    $serviceNames=@($AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName,$ServiceName)
    $debt=[ordered]@{magic='RBUNINSTALLDEBT1';state='PENDING';attempt=([Guid]$InstallAttemptId).ToString('D');
        services_remaining=$serviceNames;registry_remaining=$true;
        files_pending=[bool]$DeletionRefused;recovery_pending=[bool]$DeletionRefused;
        network_pending=[bool]$NetworkCleanupPending;nrpt_pending=[bool]$NrptCleanupPending;
        sign_in_pending=[bool](Get-Variable DevourSignInCleanupPending -Scope Script -ValueOnly -ErrorAction SilentlyContinue);
        sign_in_detail=[string](Get-Variable DevourSignInCleanupDetail -Scope Script -ValueOnly -ErrorAction SilentlyContinue)}
    Write-DevourPrivateBytes $path ([Text.UTF8Encoding]::new($false).GetBytes(($debt|ConvertTo-Json -Depth 4 -Compress)))
    $deferredAgentFile=$null
    if(-not$DeletionRefused -and $DeletionFiles){
        $agentFile=if(-not$Legacy){Join-Path $InstallRoot 'DevourVpnAgent.exe'}
        foreach($file in $DeletionFiles){
            if($file -ieq $agentFile){$deferredAgentFile=$file;continue}
            try {Remove-DevourCanonicalUninstallFile $file}
            catch {
                $r11Caught90046=(Initialize-DevourPrimaryFailure -Failure $_)
                try {
                    $debt.files_pending=$true
                    Write-Warning 'Неактивный файл Devour пока занят. Он сохранён для повторной очистки доверенным установщиком; удаление остальных компонентов продолжается.' -WarningAction Continue
                }catch {Throw-DevourPrimaryFailure -Primary $r11Caught90046 -Secondary $_ -Result 'HandlingFailed'}
            }
        }
    }
    if(-not$Legacy -and -not$DeletionRefused){
        try {Remove-DevourUninstalledRecoveryRecords}
        catch {
            $r11Caught90047=(Initialize-DevourPrimaryFailure -Failure $_)
            try {
                $debt.recovery_pending=$true
                Write-Warning 'Защищённые записи восстановления Devour сохранены для повторной очистки. Удаление остальных компонентов продолжается.' -WarningAction Continue
            }catch {Throw-DevourPrimaryFailure -Primary $r11Caught90047 -Secondary $_ -Result 'HandlingFailed'}
        }
    }
    foreach($stoppedService in $Services){if($stoppedService){
        $name=$stoppedService.Name
        try {
            if($stoppedService -is [IDisposable]){$stoppedService.Dispose()}
            Invoke-DevourScCommand delete $name|Out-Null
            if($LASTEXITCODE -notin @(0,1060,1072)){throw [ComponentModel.Win32Exception]::new($LASTEXITCODE)}
        }catch {
            $r11Caught90048=(Initialize-DevourPrimaryFailure -Failure $_)
            try {Write-Warning "SCM delete request for $name failed. Checking its registration before retiring the service image." -WarningAction Continue
            }catch {Throw-DevourPrimaryFailure -Primary $r11Caught90048 -Secondary $_ -Result 'HandlingFailed'}
        }
    }}
    # Match the native cleanup lane: one 15-second monotonic wait for all
    # registrations. Only OpenService returning Win32 1060 proves absence.
    $remaining=[Collections.Generic.List[string]]::new()
    $wait=[Diagnostics.Stopwatch]::StartNew()
    foreach($name in $serviceNames){
        try {
            do {
                $status=Get-DevourUninstallServiceRegistration $name
                if($status -eq 1060){break}
                if($status -notin @(0,1072)){throw [ComponentModel.Win32Exception]::new($status)}
                $timeLeft=15000-$wait.ElapsedMilliseconds
                if($timeLeft -le 0){break}
                Start-Sleep -Milliseconds ([int][Math]::Min(100,$timeLeft))
            }while($true)
            if($status -eq 1060){Write-Host "Verified service absent: $name"}
            else{$remaining.Add($name)}
        }catch {
            $r11Caught90049=(Initialize-DevourPrimaryFailure -Failure $_)
            try {
                $remaining.Add($name)
                Write-Warning "Could not verify service absence: $name. Retaining the maintenance image." -WarningAction Continue
            }catch {Throw-DevourPrimaryFailure -Primary $r11Caught90049 -Secondary $_ -Result 'HandlingFailed'}
        }
    }
    $debt.services_remaining=$remaining.ToArray()
    if(-not$DeletionRefused){
        try {
            if(Test-Path -LiteralPath $RegistryPath -ErrorAction Stop){Remove-Item -LiteralPath $RegistryPath -Recurse -Force -ErrorAction Stop}
            $debt.registry_remaining=[bool](Test-Path -LiteralPath $RegistryPath -ErrorAction Stop)
        }catch {
            $r11Caught90050=(Initialize-DevourPrimaryFailure -Failure $_)
            try {
                $debt.registry_remaining=$true
                Write-Warning 'Ключ конфигурации Devour пока не удалён. Защищённая запись незавершённой очистки сохранена; повторите очистку доверенным установщиком.' -WarningAction Continue
            }catch {Throw-DevourPrimaryFailure -Primary $r11Caught90050 -Secondary $_ -Result 'HandlingFailed'}
        }
    }
    $complete=-not$debt.registry_remaining -and $remaining.Count -eq 0 -and -not$debt.files_pending -and -not$debt.recovery_pending -and
        -not$debt.sign_in_pending -and -not$debt.network_pending -and -not$debt.nrpt_pending
    if($deferredAgentFile){
        # Retain the installed maintenance tool until all earlier cleanup has
        # succeeded, including confirming the stopped services are absent.
        if($complete){
            try {Remove-DevourCanonicalUninstallFile $deferredAgentFile}
            catch {
                $r11Caught90051=(Initialize-DevourPrimaryFailure -Failure $_)
                try {$complete=$false
                }catch {Throw-DevourPrimaryFailure -Primary $r11Caught90051 -Secondary $_ -Result 'HandlingFailed'}
            }
        }
        if(-not$complete){$debt.files_pending=$true}
    }
    if($complete){$debt.state='COMPLETE'}
    try {Write-DevourPrivateBytes $path ([Text.UTF8Encoding]::new($false).GetBytes(($debt|ConvertTo-Json -Depth 4 -Compress)))}
    catch {
        $r11Caught90052=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
            $debt.state='PENDING'
            Write-Warning 'Не удалось обновить итог очистки Devour. Исходная защищённая запись незавершённой очистки сохранена; повторите очистку доверенным установщиком.' -WarningAction Continue
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught90052 -Secondary $_ -Result 'HandlingFailed'}
    }
    if($debt.state -ceq 'PENDING'){Write-Warning 'Удаление Devour завершено с незавершённой очисткой. Оставшиеся остановленные службы, ключи или неактивные файлы записаны для повторной очистки; удалённые компоненты не восстанавливаются.' -WarningAction Continue}
    else {Write-Host 'Службы и ключ конфигурации Devour удалены. Защищённая запись подтверждает завершение очистки.'}
}

function Invoke-Uninstall {
    Assert-Elevated
    $Script:DevourSignInCleanupPending=$false;$Script:DevourSignInCleanupDetail=''
    if($Script:NamespacePlan.LegacyPending){
        # No old files, old binary, old journals or allowlist parser are used.
        # The protected current package command independently proves live WFP
        # ownership, including Strict/DisabledOwned, before fixed SCM cleanup.
        $reserveCleanupRequired = [bool](Get-Service -Name $AmneziaWireGuardReserveServiceName -ErrorAction SilentlyContinue) -or
            (Test-Path -LiteralPath (Join-Path $InstallRoot 'identity\awg-reserve'))
        Stop-DevourServicesAndWait -Root $Script:NamespacePlan.LegacyRoot
        Invoke-OwnedWfpCleanup -LegacyNamespace -IncludeNrpt
        Invoke-DevourLegacyFirewallCleanup
        if($reserveCleanupRequired){throw 'Reserve maintenance cleanup remains pending. Owned guards removed; legacy services, files and ownership records retained for current protected recovery.'}
        $legacyServices=@($AmneziaWireGuardServiceName,$AmneziaWireGuardReserveServiceName,$ServiceName|ForEach-Object {Get-Service -Name $_ -ErrorAction SilentlyContinue})
        try {Remove-DevourOwnedSignInValues}catch {
            $r11Caught90053=(Initialize-DevourPrimaryFailure -Failure $_)
            try {
                $Script:DevourSignInCleanupPending=$true;$Script:DevourSignInCleanupDetail=Protect-DevourInstallFailureText $_.Exception.Message 768
                Write-Warning ('Очистка точного автозапуска Devour в профиле Windows не завершена: '+$Script:DevourSignInCleanupDetail) -WarningAction Continue
            }catch {Throw-DevourPrimaryFailure -Primary $r11Caught90053 -Secondary $_ -Result 'HandlingFailed'}
        }
        Invoke-DevourCommittedUninstallCleanup -Services $legacyServices -DeletionFiles @() -Legacy -NetworkCleanupPending
        Write-Host 'Legacy tree retained unchanged; re-enrollment required.'
        return
    }
    if(Test-Path -LiteralPath $InstallRoot){Assert-DevourProtectedNamespace -Root $InstallRoot}
    if (Test-Path -LiteralPath $InstallRoot) { Assert-DevourPrivilegedPathChain -Path $InstallRoot }
    $marker=Join-Path $InstallRoot '.devour-agent-namespace-v1'
    $deletionRefused=$false;$deletionFiles=@()
    $configuration=if(Test-Path -LiteralPath $RegistryPath){try {Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop}catch{
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught59=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
            $deletionRefused=$true
            Write-Warning 'Could not read the uninstall configuration. Retaining recovery records and files.'
            $null
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught59 -Secondary $_ -Result 'HandlingFailed'}
    }}else{$null}
    if(-not$deletionRefused){try {$deletionFiles=Get-DevourUninstallDeletionPlan $configuration}catch{
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught60=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        $deletionRefused=$true
        Write-Warning 'Uninstall file targets ambiguous/unprotected; retain records/files. Owned guards are still removed below.'
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught60 -Secondary $_ -Result 'HandlingFailed'}
    }}
    if((Test-Path -LiteralPath $InstallRoot) -and -not (Test-Path -LiteralPath $marker -PathType Leaf)){
        throw 'Namespace marker missing: interrupted or foreign creation. Do not adopt/reset its ACL; use trusted administrative inspection/recovery on a protected Windows root.'
    }
    $awgService = Get-Service -Name $AmneziaWireGuardServiceName -ErrorAction SilentlyContinue
    $awgReserveService = Get-Service -Name $AmneziaWireGuardReserveServiceName -ErrorAction SilentlyContinue
    $agentService = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    $reserveCleanupRequired = [bool]$awgReserveService -or
        (Test-Path -LiteralPath (Join-Path $InstallRoot 'identity\awg-reserve'))
    # Agent first (it can start either AWG helper), then both helpers, a process
    # exit barrier and a final empty enumeration: before WFP cleanup,
    # ownership records or engine files are touched.
    try {
        Stop-DevourServicesAndWait -Root $InstallRoot
    }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught61=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        try {Invoke-OwnedWfpCleanup -LegacyNamespace -IncludeNrpt -RecoverableProbe}
        catch {
$r11Caught90039=(Initialize-DevourPrimaryFailure -Failure $_)
try {Write-Warning ('Independent owned-guard cleanup refused after stop-barrier failure: '+$_.Exception.Message)
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90039 -Secondary $_ -Result 'HandlingFailed'}
}
        throw (New-DevourInstallException -SourceFailure $r11Caught61 -ContextMessage "Uninstall could not complete its stop barrier; independent Devour-owned guard cleanup was attempted, files and authority retained. Retry the uninstall: $($r11Caught61.Exception.Message)")
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught61 -Secondary $_ -Result 'HandlingFailed'}
    }
    # Persistent filters outlive the service process. Cleanup must succeed and
    # verify absence before deleting either service or forgetting ownership.
    $networkClean=Invoke-DevourUninstallProtectionCleanup {
        Invoke-InstalledStandbyCleanup -Root $InstallRoot -ForUninstall
        Invoke-OwnedWfpCleanup -IncludeNrpt -RecoverableProbe
    } { Invoke-OwnedWfpCleanup -LegacyNamespace -IncludeNrpt -RecoverableProbe } -RetainPendingCleanup:$reserveCleanupRequired
    Invoke-DevourLegacyFirewallCleanup
    # Persist only exact, protected adapter GUID debt before optional PnP work.
    # A remaining adapter must not retain the HKLM desktop-user principal.
    if((Test-Path -LiteralPath $RegistryPath) -or (Test-Path -LiteralPath (Join-Path $InstallRoot '.openvpn-uninstalled-adapters-v1.json') -PathType Leaf)){
        Save-DevourUninstalledOpenVpnOwnership
        try { Remove-OpenVpnAdapters } catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught62=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
            $networkClean=$false
            Write-Warning 'Не удалось полностью удалить сетевые адаптеры Devour. Их точные идентификаторы сохранены в защищённой записи для повторной очистки. Привязка удалённой установки к пользователю Windows будет удалена. Повторите очистку доверенным установщиком.' -WarningAction Continue
        
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught62 -Secondary $_ -Result 'HandlingFailed'}
    }
        Write-Host 'Left the shared machine-wide OpenVPN MSI installed on purpose.'
    }
    # Optional PnP may have exceeded its foreground deadline. Do not cross the
    # irreversible boundary while the retained native owner still works.
    Wait-DevourPendingNativeCommands
    try {Remove-DevourOwnedSignInValues}
    catch {
$r11Caught90040=(Initialize-DevourPrimaryFailure -Failure $_)
try {
    $Script:DevourSignInCleanupPending=$true;$Script:DevourSignInCleanupDetail=Protect-DevourInstallFailureText $_.Exception.Message 768
    Write-Warning ('Очистка точного автозапуска Devour в профиле Windows не завершена: '+$Script:DevourSignInCleanupDetail) -WarningAction Continue
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90040 -Secondary $_ -Result 'HandlingFailed'}
}
    Invoke-DevourCommittedUninstallCleanup -Services @($awgService,$awgReserveService,$agentService) -DeletionFiles $deletionFiles -DeletionRefused:$deletionRefused -NetworkCleanupPending:($networkClean -eq $false)
    Write-Host "Left the identity directory in place on purpose: deleting it"
    Write-Host "discards the agent key that staged credentials were sealed to."
}

function Invoke-DevourProvisioningCoordinator {
    param([string]$Operation)
$r11Final63=$null
    $r11Final90043=$null;try {try {
Assert-Elevated
Wait-DevourPendingNativeCommands
if($Operation -in @('CommitInstallerTransaction','RollbackInstallerTransaction')){
    $canonical=[IO.Path]::GetFullPath((Join-Path $env:ProgramData 'DevourAgent')).TrimEnd('\')
    if([IO.Path]::GetFullPath($InstallRoot).TrimEnd('\') -ine $canonical){throw 'Only the canonical installer transaction root is accepted'}
    $InstallRoot=$canonical
    Assert-DevourProtectedNamespace -Root $InstallRoot
    if($Operation -ceq 'CommitInstallerTransaction'){Complete-DevourMsiTransaction}else{Undo-DevourMsiTransaction}
    return
}
if($Operation -in @('Install','Uninstall','PrepareRollbackStateOnly')){
    # Requested root must still be canonical before looking for the receipt.
    $freshRoot=Join-Path $env:ProgramData 'DevourAgent'
    if([IO.Path]::GetFullPath($InstallRoot).TrimEnd('\') -ine [IO.Path]::GetFullPath($freshRoot).TrimEnd('\')){throw 'Only canonical protected DevourAgent namespace accepted'}
    $InstallRoot=[IO.Path]::GetFullPath($freshRoot).TrimEnd('\')
    if($Operation -eq 'Install'){
        # Prepared resume can start an agent before normal replacement input
        # checks. Admit and retain the NEW package recovery executable first.
        Set-DevourFailureCleanupCandidate -Executable $AgentExecutable
        Assert-DevourClientPublicationReady -Path $ClientExecutable
        if($DeferTransactionCommit){$null=Start-DevourMsiTransaction;$Script:LiveTransaction=$Script:MsiTransaction}
        Remove-DevourStaleRecoveryRecords
    }
    # An uninstall never needs to publish/start a pending agent. Its independent
    # owned cleanup below remains available even with a failed/corrupt receipt.
    $Script:OpenVpnRecoveryIntent=$null
    if($Operation -eq 'Install' -and $EnableOpenVpn){
        $intent=Invoke-DevourOptionalOpenVpnAction -Stage 'IntentAdmission' -Action {Read-DevourOpenVpnRecoveryIntent -AllowPackageReplacement}
        if($intent.Succeeded){$Script:OpenVpnRecoveryIntent=$intent.Value}
    }
    if($Script:OpenVpnRecoveryIntent -and -not$TryResumePreparedOnly){
        $intentCompatibility=Invoke-DevourOptionalOpenVpnAction -Stage 'IntentCompatibility' -Action {
            if($RequireExistingOpenVpnRuntime -and -not$EnableOpenVpn){throw (New-DevourInstallException -Code 'RB_OPENVPN_EXISTING_REQUIRED')}
            foreach($name in @('EnableOpenVpn','EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality')){
                $incoming=[bool](Get-Variable $name -ValueOnly)
                if([int]$incoming -ne $Script:OpenVpnRecoveryIntent.values.$name.value){throw (New-DevourInstallException -Code 'RB_OPENVPN_INTENT')}
            }
        }
        if(-not $intentCompatibility.Succeeded){$Script:OpenVpnRecoveryIntent=$null}
    }
    $resumed=if($Operation -eq 'Install'){Resume-DevourPreparedRelocation -AllowPackageReplacement}else{$false}
    if($resumed){Write-DevourOptionalOpenVpnResult -AttemptId $InstallAttemptId}
    if($TryResumePreparedOnly){[pscustomobject]@{PreparedResume=$resumed};return}
    if($resumed -and $Operation -eq 'Install'){return}
}
$serviceKey='HKLM:\SYSTEM\CurrentControlSet\Services\'+$ServiceName
$serviceRecord=if(Test-Path -LiteralPath $serviceKey){Get-ItemProperty -LiteralPath $serviceKey -ErrorAction Stop}else{$null}
$serviceImage=if($serviceRecord -and $serviceRecord.PSObject.Properties['ImagePath']){$serviceRecord.ImagePath}else{''}
$identityRecord=if(Test-Path -LiteralPath $RegistryPath){try {Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop}catch{
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught64=(Initialize-DevourPrimaryFailure -Failure $_)
        try {$null
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught64 -Secondary $_ -Result 'HandlingFailed'}
    }}else{$null}
$configuredIdentity=if($identityRecord -and $identityRecord.PSObject.Properties['IdentityDirectory']){$identityRecord.IdentityDirectory}else{''}
$Script:NamespacePlan=Get-DevourNamespacePlan $InstallRoot $env:ProgramData $serviceImage $configuredIdentity
$InstallRoot=$Script:NamespacePlan.Root
if($Operation -ceq 'Install' -and $RepairOwnedPartialTuple){Assert-DevourPartialTupleOwnership}
if ($Operation -eq 'PrepareRollbackStateOnly') {
    # The cached MSI action reaches this route only for REMOVE=ALL AND
    # UPGRADINGPRODUCTCODE. This is version replacement, not the separate
    # external maintenance agent verb. Its argv is a frozen cross-version
    # contract: MSI may run it against an older incoming script of the same
    # or lower version, so it must never gain a parameter.
    Assert-Elevated
    # Current files precede cached old-package removal. Retain the protected
    # package executable too, so an older installed agent's unknown-command
    # response can safely fall back without publishing its external Stop.
    $cachedReplacementAgent=Join-Path $PSScriptRoot 'bin\devour-vpn-agent.exe'
    $hasReplacementAgent=Test-Path -LiteralPath $cachedReplacementAgent -PathType Leaf
    if($hasReplacementAgent){
        Set-DevourFailureCleanupCandidate -Executable $cachedReplacementAgent
    }
    if($Script:NamespacePlan.LegacyPending){
        $reserveCleanupRequired = [bool](Get-Service -Name $AmneziaWireGuardReserveServiceName -ErrorAction SilentlyContinue) -or
            (Test-Path -LiteralPath (Join-Path $InstallRoot 'identity\awg-reserve'))
        Stop-DevourServicesAndWait -Root $Script:NamespacePlan.LegacyRoot
        Invoke-OwnedWfpCleanup -LegacyNamespace
        if($reserveCleanupRequired){throw 'Reserve maintenance cleanup remains pending. Owned guards removed; legacy services, files and ownership records retained for current protected recovery.'}
        return
    }
    Assert-DevourProtectedNamespace -Root $InstallRoot
    Assert-DevourPrivilegedPathChain -Path $InstallRoot
    Assert-DevourOwnedServiceRegistration -Root $InstallRoot
    if($hasReplacementAgent -and (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -and
       (Test-DevourDeferredUpgradeMaintenance (Join-Path $InstallRoot 'DevourVpnAgent.exe') $cachedReplacementAgent)){
        # A forward, current-namespace Windows Installer upgrade owns the
        # full preflight, rollback baseline, and will capture/stop once there.
        Write-Host 'Cached upgrade maintenance deferred to the incoming package transaction.'
        return
    }
    $before = Get-DevourServiceState
    try {
        if($before.AgentExisted){Invoke-DevourCaptureReplacementSession}
        Stop-DevourServicesAndWait -Root $InstallRoot
        Invoke-InstalledStandbyCleanup -Root $InstallRoot
    } catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught65=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        if((Get-DevourPrimaryOrigin $_).Data['DevourReserveCleanupPending'] -ne $true){
            Restore-AgentServices -PreviousServices $before
        }
        throw
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught65 -Secondary $_ -Result 'HandlingFailed'}
    }
    return
}

if ($Operation -eq 'Uninstall') {
    Invoke-Uninstall
    return
}

Assert-Elevated

if ($EnableOpenVpn) {
    $null=Invoke-DevourOptionalOpenVpnAction -Stage 'Compatibility' -Action {Assert-OpenVpnInstallCompatibility}
}

foreach ($binary in @($AgentExecutable, $ClientExecutable)) {
    Retain-DevourPrivilegedInput $binary
    if (-not (Test-Path -Path $binary -PathType Leaf)) {
        throw "Not found: $binary"
    }
}
foreach($inputPath in @($CleanupAgentExecutable,$WireGuardDllPath)){
    if($inputPath){Retain-DevourPrivilegedInput $inputPath}
}
foreach($spec in @(@('AmneziaWG',@($AmneziaWireGuardTunnelPath,$AmneziaWireGuardWintunPath,$AmneziaWireGuardWintunLicensePath)),@('Hysteria2',@($Hysteria2ExecutablePath,$Hysteria2ManifestPath)),@('VLESS',@($XrayExecutablePath,$XrayManifestPath)))){
    $null=Invoke-DevourOptionalEngineAction -Component $spec[0] -Stage Inputs -Action {foreach($inputPath in $spec[1]){if($inputPath){Retain-DevourPrivilegedInput $inputPath}}}
}
if($EnableOpenVpn){
    $null=Invoke-DevourOptionalOpenVpnAction -Stage 'Inputs' -Action {
        foreach($inputPath in @($OpenVpnInstallerPath,$OpenVpnManifestPath)){if($inputPath){Retain-DevourPrivilegedInput $inputPath}}
    }
}
if ($EnableHysteria2 -and -not $Hysteria2ExecutablePath) {
    $Hysteria2ExecutablePath = Join-Path `
        (Split-Path -Parent (Resolve-Path -LiteralPath $AgentExecutable)) `
        'engines\hysteria2\hysteria.exe'
}
if ($EnableXrayReality -and -not $XrayExecutablePath) {
    $XrayExecutablePath = Join-Path `
        (Split-Path -Parent (Resolve-Path -LiteralPath $AgentExecutable)) `
        'engines\xray\xray.exe'
}
if ($EnableOpenVpn -and -not $OpenVpnInstallerPath) {
    $OpenVpnInstallerPath = Join-Path `
        (Split-Path -Parent (Resolve-Path -LiteralPath $AgentExecutable)) `
        ('engines\openvpn\' + $PinnedOpenVpnInstallerName)
}
if ($AdapterName -match '(?i)wireguard') {
    throw 'Adapter name must not contain "WireGuard": upstream warns it clashes with official deployments.'
}
if (-not $AdapterGuid) {
    $AdapterGuid = [Guid]::NewGuid().ToString()
    Write-Host "Generated adapter GUID $AdapterGuid"
}
$guidBytes = Get-CanonicalGuidBytes -Value $AdapterGuid


# Read-only preflight: repair/upgrade preserves the committed policy exactly.
# Corrupt or half-written new authority never falls back to the legacy value.
$usersKey=if(Test-Path -LiteralPath $RegistryPath){Get-Item -LiteralPath $RegistryPath}else{$null}
$multiPresent=$usersKey -and ($usersKey.GetValueNames() -ccontains 'AllowedClientSids')
$docPresent=$usersKey -and ($usersKey.GetValueNames() -ccontains 'ClientUsersPolicyV1')
$retainedLegacySid=if($usersKey -and ($usersKey.GetValueNames() -ccontains 'AllowedClientSid')){$usersKey.GetValue('AllowedClientSid')}else{''}
$ClientSid=Resolve-DevourProvisioningTargetSid $ClientSid $retainedLegacySid
$legacySid=$ClientSid
if($multiPresent -and $usersKey.GetValueKind('AllowedClientSids') -ne [Microsoft.Win32.RegistryValueKind]::MultiString){throw 'AllowedClientSids must be REG_MULTI_SZ'}
if($docPresent -and $usersKey.GetValueKind('ClientUsersPolicyV1') -ne [Microsoft.Win32.RegistryValueKind]::String){throw 'ClientUsersPolicyV1 must be REG_SZ'}
$retainedMultiSids=[string[]]@()
if($multiPresent){$retainedMultiSids=[string[]]$usersKey.GetValue('AllowedClientSids')}
$clientUsersPolicy=Get-DevourWindowsUsersProvisioningPolicy -LegacySid $legacySid `
    -MultiSids $retainedMultiSids `
    -PolicyText $(if($docPresent){$usersKey.GetValue('ClientUsersPolicyV1')}else{''}) `
    -MultiPresent ([bool]$multiPresent) -DocumentPresent ([bool]$docPresent)
$ClientSid=$clientUsersPolicy.LegacySid
$userHelper=Join-Path $PSScriptRoot 'devour-user-account.ps1'
if(-not (Test-Path -LiteralPath $userHelper -PathType Leaf)){$userHelper=Join-Path $PSScriptRoot 'windows\devour-user-account.ps1'}
Assert-DevourNonLegacyInput $userHelper ([Environment]::GetFolderPath('CommonApplicationData'))
Retain-DevourPrivilegedInput $userHelper
. $userHelper
$retainedUserSids=Read-DevourRetainedIndividualUserSids $usersKey
$individualProofs=[Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
foreach($sid in $retainedUserSids){[void]$individualProofs.Add($sid)}
foreach($sid in $clientUsersPolicy.AllowedSids){
    $e=Get-DevourIndividualUserEvidence $sid $retainedUserSids
    if(-not (Test-DevourIndividualUserEvidence $e)){
        # Existing committed membership is retained without granting new user
        # authority; runtime projects validity per SID. No disabled/missing
        # account may invalidate the remaining users during machine maintenance.
        if($usersKey -and ($multiPresent -or $usersKey.GetValueNames() -ccontains 'AllowedClientSid')){
            Write-Host 'RB_ACCOUNT_SCOPE_INACTIVE: A retained account is currently inactive; other scopes and the committed policy are preserved.'
            continue
        }
        throw (New-DevourInstallException -Code 'RB_ACCOUNT_NOT_INDIVIDUAL')
    }
    if(-not $e.Local){[void]$individualProofs.Add($sid)}
}


$Script:IndividualUserProofsText=New-DevourIndividualUserProofText @($individualProofs) @()

if (-not $WireGuardDllPath) {
    $packagedWireGuardDll = Join-Path `
        (Split-Path -Parent (Resolve-Path -LiteralPath $AgentExecutable)) `
        'engines\wireguard\wireguard.dll'
    if (Test-Path -LiteralPath $packagedWireGuardDll -PathType Leaf) {
        $WireGuardDllPath = $packagedWireGuardDll
    }
}

# ---------------------------------------------------------------------------
# Preflight: read-only for the installation. Every selected engine bundle and
# every other package input is validated before any service is stopped or any
# live file, registry value or service registration is touched. A missing or
# mismatching input aborts here with the previous installation untouched.
# ---------------------------------------------------------------------------
$wireGuardPlan = Test-WireGuardDllCandidate -Url $WireGuardDllUrl `
    -ExpectedArchiveSha256 $WireGuardArchiveSha256 `
    -ExpectedDllSha256 $WireGuardDllSha256 -LocalPath $WireGuardDllPath `
    -AllowDownload $AllowPinnedWireGuardDownload.IsPresent
$amneziaPlan = $null
if ($EnableAmneziaWireGuard) {
    $optional=Invoke-DevourOptionalEngineAction -Component AmneziaWG -Stage Candidate -Action {
        Test-AmneziaWireGuardBundle `
        -LocalPath $AmneziaWireGuardTunnelPath `
        -LocalWintunPath $AmneziaWireGuardWintunPath `
        -LocalWintunLicensePath $AmneziaWireGuardWintunLicensePath `
        -ExpectedSha256 $AmneziaWireGuardTunnelSha256 `
        -AllowOwnerSingleEngineBuild:$AllowOwnerSingleEngineBuild
    }
    if($optional.Succeeded){$amneziaPlan=$optional.Value}
}
$hysteria2Plan = $null
if ($EnableHysteria2) {
    $optional=Invoke-DevourOptionalEngineAction -Component Hysteria2 -Stage Candidate -Action {
        Test-Hysteria2Bundle `
        -LocalPath $Hysteria2ExecutablePath `
        -LocalManifestPath $Hysteria2ManifestPath
    }
    if($optional.Succeeded){$hysteria2Plan=$optional.Value}
}
$xrayPlan = $null
if ($EnableXrayReality) {
    $optional=Invoke-DevourOptionalEngineAction -Component VLESS -Stage Candidate -Action {
        Test-XrayRealityBundle `
        -LocalPath $XrayExecutablePath `
        -LocalManifestPath $XrayManifestPath
    }
    if($optional.Succeeded){$xrayPlan=$optional.Value}
}
$openVpnPlan = $null
if ($EnableOpenVpn) {
    $candidateResult=Invoke-DevourOptionalOpenVpnAction -Stage 'Candidate' -Action {
        Invoke-DevourCutoverStage 'RB_OPENVPN_CANDIDATE' {Test-OpenVpnBundle `
            -LocalInstallerPath $OpenVpnInstallerPath `
            -LocalManifestPath $OpenVpnManifestPath}
    }
    if($candidateResult.Succeeded){$openVpnPlan=$candidateResult.Value}
}
# Everything sitting next to the agent comes with it. Release builds link
# OpenSSL and the Visual C++ runtime statically, so normally only engine DLLs
# (AmneziaWG's wintun.dll) remain here. A dynamically linked local build still
# needs its DLLs: a service whose imports cannot be resolved does not report a
# missing DLL, it fails to answer the start request with error 1053, which
# reads like a hang. Copying the whole directory means the packaging step
# decides what ships, and this step cannot silently omit it.
$agentSource = (Resolve-Path -LiteralPath $AgentExecutable).Path
$runtimeSource = Split-Path -Parent $agentSource
$runtimeFiles = @(Get-ChildItem -Path $runtimeSource -Filter *.dll -File -ErrorAction SilentlyContinue)
$clientHash = (Get-FileHash -Path $ClientExecutable -Algorithm SHA256).Hash.ToLowerInvariant()
# Printed after the commit; computed now so reporting cannot fail the install.
$agentHash = (Get-FileHash -LiteralPath $agentSource -Algorithm SHA256).Hash.ToLowerInvariant()
$sourceAgentHandle=Assert-DevourPrivilegedExecutable -Path $agentSource -ExpectedSha256 $agentHash
$Script:PrivilegedPathHandles.Add($sourceAgentHandle)
if((Get-InstalledAgentVersion -Executable $agentSource) -lt [version]'0.3.47'){
    throw 'This provisioner requires the corrected .47-or-newer package agent. For explicit .46 downgrade use the accepted .46 provisioner with the protected new InstallRoot after current maintenance cleanup.'
}
$sourceClientHandle=Assert-DevourPrivilegedExecutable -Path ([IO.Path]::GetFullPath($ClientExecutable)) -ExpectedSha256 $clientHash
$Script:PrivilegedPathHandles.Add($sourceClientHandle)
# Optional trust is verified before the first service Stop. GUI-only defaults
# create no value and keep the original publication tuple/argv unchanged.
$Script:AgentCallerTrustText=New-DevourAgentCallerTrust $RuntimeExecutable $RuntimeSha256 $AgentTrustEpoch ([IO.Path]::GetFullPath($ClientExecutable)) $clientHash (Join-Path $InstallRoot 'DevourVpnAgent.exe') $agentHash
$previousCallerTrust=''
if($identityRecord -and $identityRecord.PSObject.Properties['AgentCallerTrustV1']){
    Assert-DevourPartialRegistryAcl (Get-DevourPartialRegistryAcl)
    $trustKey=Get-Item -LiteralPath $RegistryPath -ErrorAction Stop
    if($trustKey.GetValueKind('AgentCallerTrustV1') -ne [Microsoft.Win32.RegistryValueKind]::String){throw 'AgentCallerTrustV1 must be REG_SZ'}
    $previousCallerTrust=[string]$identityRecord.AgentCallerTrustV1
}
Assert-DevourAgentCallerTrustEpoch $previousCallerTrust $Script:AgentCallerTrustText
if($Script:AgentCallerTrustText){
    $runtimeCallerHold=Assert-DevourPrivilegedExecutable -Path $RuntimeExecutable -ExpectedSha256 $RuntimeSha256
    $Script:PrivilegedPathHandles.Add($runtimeCallerHold)
}
foreach($dll in $runtimeFiles){
    Retain-DevourPrivilegedInput $dll.FullName
    $sourceDllHandle=Assert-DevourPrivilegedExecutable -Path $dll.FullName -ExpectedSha256 ((Get-FileHash -LiteralPath $dll.FullName -Algorithm SHA256).Hash.ToLowerInvariant())
    $Script:PrivilegedPathHandles.Add($sourceDllHandle)
}

$identityDirectory = Join-Path $InstallRoot 'identity'
Invoke-DevourPreflightAttempt {
Assert-DevourProtectedNamespace -Root $InstallRoot -Create
# The read-only native bootstrap validates protection parents. On a fresh
# namespace (including upgrades from the legacy .28 tree), admit/create this
# private EMPTY parent before that check. No identity key or journal is made;
# retries retain and revalidate this product-owned directory.
Assert-DevourPrivilegedPathChain -Path $identityDirectory -CreateDirectory
# NEW agent executes only its readonly bootstrap branch, before the first
# stop/cleanup/live replacement. Source pins are verified package inputs; all
# future private state paths use the protected namespace, never the old tree.
Invoke-DevourCutoverStage 'RB_CUTOVER_PREFLIGHT' {
    $candidateLibrary=@{Path=$wireGuardPlan.Source;Sha256=$WireGuardDllSha256}
    $candidateAwg=if($amneziaPlan){@{Path=$amneziaPlan.Tunnel;Sha256=$amneziaPlan.Sha256;WintunPath=$amneziaPlan.Wintun;WintunSha256=$amneziaPlan.WintunSha256}}else{$null}
    $candidateHy=if($hysteria2Plan){@{Path=$hysteria2Plan.Executable;Sha256=$hysteria2Plan.Sha256}}else{$null}
    $candidateXray=if($xrayPlan){@{Path=$xrayPlan.Files.executable.Path;Sha256=$xrayPlan.Files.executable.Sha256;WintunPath=$xrayPlan.Files.wintun.Path;WintunSha256=$PinnedXrayWintunSha256}}else{$null}
    $candidateOpenVpn=$null
    if($EnableOpenVpn){
        # The read-only self-check cannot install a driver/MSI. Refuse before
        # stopping an existing agent if the selected shared runtime is absent.
        $candidateOpenVpn=@{Path=(Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'OpenVPN\bin\openvpn.exe');Sha256=$PinnedOpenVpnExecutableSha256;LibCryptoSha256=$PinnedOpenVpnLibCryptoSha256;LibSslSha256=$PinnedOpenVpnLibSslSha256;Pkcs11Sha256=$PinnedOpenVpnPkcs11Sha256;VcRuntimeSha256=$PinnedOpenVpnVcRuntimeSha256}
    }
    $pendingOpenVpn=$null
    if($EnableOpenVpn){
        $runtimeState=Invoke-DevourOptionalOpenVpnAction -Stage 'PreflightRuntime' -Action {Get-DevourOpenVpnPreflightState $openVpnPlan}
        if($runtimeState.Succeeded){$pendingOpenVpn=$runtimeState.Value}
    }
    $candidateValues=New-DevourPublicationValues $candidateLibrary $candidateAwg $candidateHy $candidateXray $candidateOpenVpn
    if(-not $EnableOpenVpn){$pendingOpenVpn=$null}
    $candidate=New-DevourPreparedReceipt $candidateValues $clientUsersPolicy $agentSource $agentHash $ClientExecutable -PreflightOnly -PendingOpenVpn $pendingOpenVpn -OpenVpnPlan $openVpnPlan
    $preflightPath=Get-DevourPreflightPath
    Write-DevourPreparedReceipt $candidate -Path $preflightPath -PreflightOnly
    $verified=Invoke-DevourPreparedOptionalOpenVpnSelfCheck ([pscustomobject]@{Document=[pscustomobject]($candidate|ConvertTo-Json -Depth 10 -Compress|ConvertFrom-Json)}) -DocumentPath $preflightPath
    $Script:VerifiedPreflight=$verified.Document
    if(Test-DevourUninstalledProtectionScope){
        $source=$Script:VerifiedPreflight.source_agent
        $pin=$Script:VerifiedPreflight.pins.PSObject.Properties[$source].Value
        $held=Assert-DevourPrivilegedExecutable $source $pin
        $r11Final90044=$null;try {
            $retired=Invoke-DevourBootstrapCommand $source $preflightPath -Operation '--retire-uninstalled-protection-owner'
            if($retired.ExitCode -ne 0 -or @($retired.Output|Where-Object {$_ -ceq 'RB_BOOT_OK'}).Count -ne 1){
                $reason=if($retired.ExitCode -ge 1 -and $retired.ExitCode -le 15){[int]$retired.ExitCode}else{11}
                $context=Get-DevourBootstrapProtectionContext -Output $retired.Output
                $failure=New-DevourInstallException -Code 'RB_PREFLIGHT_BOOTSTRAP' -ContextMessage $context
                $failure.Data['BootstrapReason']=$reason;throw $failure
            }
        
}catch {$r11Final90044=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {$held.Dispose()} catch {Throw-DevourPrimaryFailure -Primary $r11Final90044 -Secondary $_ -Result 'FinalizerFailed'}}
    }
    Remove-DevourStalePrivateTemporaryFiles
}
}
if($EnableOpenVpn -and ($Script:VerifiedPreflight.openvpn_pending -or
    (Test-Path -LiteralPath (Get-DevourOpenVpnIntentPath)))){
    $intentPublication=Invoke-DevourOptionalOpenVpnAction -Stage 'IntentPublication' -Action {Write-DevourOpenVpnRecoveryIntent $Script:VerifiedPreflight -AllowPackageReplacement}
    if(-not $intentPublication.Succeeded){
        Invoke-DevourPreflightAttempt {
            $core=ConvertTo-DevourCorePrepared ([pscustomobject]@{Document=$Script:VerifiedPreflight})
            $corePath=Get-DevourPreflightPath
            Write-DevourPreparedReceipt $core.Document -Path $corePath -PreflightOnly
            Invoke-DevourPreparedSelfCheck $core -DocumentPath $corePath
            $Script:VerifiedPreflight=$core.Document
        }
    }
}

# RHY20003/RXRY0002 left source archives, a dependency patch, the upstream
# Xray-windows-64.zip (with its prebuilt xray.exe) and go.mod/go.sum beside the
# engines. None of them is a runtime input, so they go first, while every
# service and every live engine/agent byte is still untouched: a removal
# failure aborts here with the previous installation fully intact. RAWG0002
# installed exactly the files RAWG0005 installs, so AWG has nothing to remove.
try {Remove-LegacyEngineBundles -Root $InstallRoot}catch{
$r11Caught90045=(Initialize-DevourPrimaryFailure -Failure $_)
try {Write-Warning 'Unused legacy engine extras were retained; they are not loaded or used by the installation.' -WarningAction Continue
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught90045 -Secondary $_ -Result 'HandlingFailed'}
}

# Stopped before ANY file in the install root is replaced, not just the agent:
# the running agent keeps wireguard.dll loaded and the AWG helper keeps
# tunnel.dll/wintun.dll loaded; copying over them failed every in-place
# upgrade (MSI 1603) while a first install, with no service yet, went through.
# The barrier waits for process exit, not just SERVICE_STOPPED.
$agentTarget = Join-Path $InstallRoot 'DevourVpnAgent.exe'
$script:LiveTransaction = $null
$previousServices = if($DeferTransactionCommit){$Script:MsiTransaction.PreviousServices}else{Get-DevourServiceState}
if($DeferTransactionCommit){$null=Start-LiveTransaction -Root $InstallRoot}
$Script:SharedOpenVpnCutoverEntered=$false
$currentNamespaceUpgrade=-not $Script:NamespacePlan.LegacyPending -and -not $Script:PreparedPackageUpgrade -and
    $previousServices.AgentExisted -and (Test-DevourDeferredUpgradeMaintenance $agentTarget $agentSource)

# ---------------------------------------------------------------------------
# Replacement: every live file is backed up before it is written and the
# configuration key is snapshotted; any failure until the new agent is Running
# restores the previous files, registry values and service state.
# ---------------------------------------------------------------------------
$r11Final66=$null
    try {try {
    if($EnableOpenVpn){$Script:SharedOpenVpnCutoverEntered=$true}
    # The stop phase is under recovery control: a failure here restarts the
    # services this attempt stopped. The barrier completes before any copy.
    if(-not $Script:NamespacePlan.LegacyPending){
        if($Script:PreparedPackageUpgrade){Assert-DevourPreparedPackageUpgradeReady}
        if($previousServices.AgentExisted){Invoke-DevourCaptureReplacementSession}
        Stop-DevourServicesAndWait -Root $InstallRoot
        $null = Start-LiveTransaction -Root $InstallRoot
        Backup-DevourProtectionSnapshot
        if($Script:PreparedPackageUpgrade){
            Invoke-DevourPreparedPackageUpgradeCleanup -Executable $agentSource -ExpectedSha256 $agentHash
        }elseif ($previousServices.AgentExisted) {
            Invoke-InstalledStandbyCleanup -Root $InstallRoot
        }
    }elseif($EnableOpenVpn){
        # Shared OpenVPN installation is a post-stop operation even on the
        # unsafe-legacy relocation path. The checked preflight stage is already
        # flushed; it is never treated as a publication receipt.
        Invoke-DevourCutoverStage 'RB_CUTOVER_STOP' {Stop-DevourServicesAndWait -Root $Script:NamespacePlan.LegacyRoot}
    }
    # Legacy relocation stages ONLY package bytes, before any service stop.
    # No old tree file is backed up, migrated, opened as code, or deleted.
    $openVpnEngine = $null
    # The shared machine-wide OpenVPN product and its owned adapters are not
    # rolled back; they go first, before any Devour byte is replaced.
    if ($EnableOpenVpn) {
        $postStop=Invoke-DevourOptionalOpenVpnAction -Stage 'PostStopRuntime' -Action {Invoke-DevourOpenVpnPostStopStage -Plan $openVpnPlan}
        if($postStop.Succeeded){$openVpnEngine=$postStop.Value}
    }
    Wait-DevourPendingNativeCommands
    # Disabling OpenVPN removes the Devour-owned adapters only after the
    # commit point (post-commit cleanup below).

    $library = Install-WireGuardDll -Root $InstallRoot -Plan $wireGuardPlan `
        -ExpectedDllSha256 $WireGuardDllSha256
    $amneziaLibrary = $null
    if ($EnableAmneziaWireGuard) {
        $optional=Invoke-DevourOptionalEngineAction -Component AmneziaWG -Stage Publication -Action {
            Install-AmneziaWireGuardTunnel -Root $InstallRoot `
            -Plan $amneziaPlan
        }
        if($optional.Succeeded){$amneziaLibrary=$optional.Value}
    }
    $hysteria2Engine = $null
    if ($EnableHysteria2) {
        $optional=Invoke-DevourOptionalEngineAction -Component Hysteria2 -Stage Publication -Action {
            Install-Hysteria2Engine -Root $InstallRoot `
            -Plan $hysteria2Plan
        }
        if($optional.Succeeded){$hysteria2Engine=$optional.Value}
    }
    $xrayEngine = $null
    if ($EnableXrayReality) {
        $optional=Invoke-DevourOptionalEngineAction -Component VLESS -Stage Publication -Action {
            Install-XrayRealityEngine -Root $InstallRoot `
            -Plan $xrayPlan
        }
        if($optional.Succeeded){$xrayEngine=$optional.Value}
    }
    Copy-FileIfDifferent -Source $agentSource -Destination $agentTarget

    foreach ($dll in $runtimeFiles) {
        Copy-FileIfDifferent -Source $dll.FullName `
            -Destination (Join-Path $InstallRoot $dll.Name)
    }
    Install-DevourRecoveryBridge $InstallRoot $agentSource $agentHash $runtimeFiles $PSCommandPath
    if ($runtimeFiles.Count -eq 0) {
        Write-Warning "No DLLs next to $AgentExecutable were copied."
        Write-Warning "If the agent links anything dynamically, the service will fail to start with error 1053."
    } else {
        Write-Host "Copied $($runtimeFiles.Count) runtime library file(s) beside the agent."
    }

    $values=New-DevourPublicationValues $library $amneziaLibrary $hysteria2Engine $xrayEngine $openVpnEngine
    if([bool](Get-Variable AgentCallerTrustText -Scope Script -ValueOnly -ErrorAction SilentlyContinue) -or $Script:NamespacePlan.LegacyPending -or $EnableOpenVpn -or $Script:PreparedPackageUpgrade){
        $finalPublicationHoldStart=$Script:PrivilegedPathHandles.Count
        # Every transactional publication needs the ORIGINAL authority, not
        # only the package-upgrade case. A failed first receipt is removed by
        # the transaction; an existing receipt is restored byte-identically.
        Backup-LiveFile -Path (Get-DevourPreparedPath)
        $receipt=New-DevourPreparedReceipt $values $clientUsersPolicy $agentTarget $agentHash $ClientExecutable
        Write-DevourPreparedReceipt $receipt
        if($Script:PreparedPackageUpgrade){$Script:PreparedPackageUpgradePublished=$true}
        # Only actual verified runtime pins enter RBPREP2. The separate RBOVINT1
        # recovery intent was already flushed BEFORE the first stop/install.
        $prepared=Read-DevourPreparedReceipt
        Complete-DevourPreparedRelocation $prepared -RuntimeAlreadyStopped:(-not $Script:NamespacePlan.LegacyPending) -PreserveCurrentNamespace:$currentNamespaceUpgrade
    }else{
        Publish-DevourPreparedTuple $values $clientUsersPolicy $agentTarget $agentHash
    }
    # Commit point: the new tuple is installed and running. Nothing below
    # can undo it.
}
catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught66=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
    # Always throws: either "restored" or "rollback incomplete" with the
    # backup location.
    if($script:LiveTransaction -and ($DeferTransactionCommit -or (Get-DevourInstallFailure $r11Caught66).Code -ceq 'RB_AGENT_START_FAILED')){
        # Startup failure is a product rollback, including after shared OpenVPN
        # work or publication of a package-upgrade receipt. Shared runtime and
        # adapter ownership remain governed by the existing undo exceptions.
        $publicationBoundary=Get-Variable finalPublicationHoldStart -Scope Local -ValueOnly -ErrorAction SilentlyContinue
        $releaseIndex=if($null -ne $publicationBoundary){[int]$publicationBoundary}else{-1}
        Undo-LiveTransaction -PreviousServices $previousServices -Failure $r11Caught66 -ReleaseHoldsFromIndex $releaseIndex
    }
    if($Script:PreparedPackageUpgrade){
        # A published new receipt is forward authority even if a post-rename
        # readback/start fails. Never restore old DLLs underneath that receipt.
        if($Script:PreparedPackageUpgradePublished -or -not(Test-DevourPreparedPackageUpgradeReceiptUnchanged)){
            Write-Warning 'Current prepared tuple retained for forward recovery. Devour stays stopped/Disabled; retry this trusted package.'
            throw
        }
        Undo-LiveTransaction -PreviousServices $previousServices -Failure $_ -KeepAgentStopped
    }
    if($Script:SharedOpenVpnCutoverEntered -or $_.Exception.Data.Contains('OpenVpnAfterStop')){
        Write-Warning 'Devour is stopped/Disabled. The protected preflight stage and retained policy/floors remain. Retry this exact trusted package; use independent owned-guard recovery if internet is blocked.'
        throw
    }
    if($Script:NamespacePlan.LegacyPending){
        # The cutover's own protected forward recovery ran if stop was entered.
        # A staging error occurred before stop. Never restore legacy code/config.
        throw
    }
    Undo-LiveTransaction -PreviousServices $previousServices -Failure $_

        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught66 -Secondary $_ -Result 'HandlingFailed'}
    }
    }catch {$r11Final66=(Initialize-DevourPrimaryFailure -Failure $_ -Primary);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {
    Remove-TemporaryWireGuardCandidate -Plan $wireGuardPlan

        }catch {Throw-DevourPrimaryFailure -Primary $r11Final66 -Secondary $_ -Result 'FinalizerFailed'}
    }
# After the commit, outside the transaction: non-fatal cleanup only. None of
# these steps can turn the committed installation into a failure.
Complete-LiveTransaction
Write-DevourOptionalEngineResults -AttemptId $InstallAttemptId
Write-DevourOptionalOpenVpnResult -AttemptId $InstallAttemptId
if (-not $EnableOpenVpn -and -not $Script:OpenVpnUnavailableReason -and (Test-Path $RegistryPath)) {
    Remove-DisabledOpenVpnAdapters
}
Write-Host ""
Write-Host "Build the client with these, or it will not talk to this agent:"
Write-Host "  -DDEVOUR_ENABLE_WINDOWS_AGENT_IPC=ON"
Write-Host "  -DDEVOUR_ENABLE_CLIENT_LIFECYCLE=ON"
Write-Host "  -DDEVOUR_WINDOWS_AGENT_PIPE_NAME=$PipeName"
Write-Host "  -DDEVOUR_WINDOWS_AGENT_EXPECTED_SID=S-1-5-18"
Write-Host "  -DDEVOUR_WINDOWS_AGENT_EXPECTED_SHA256=$agentHash"
Write-Host "  -DDEVOUR_WINDOWS_AGENT_ADAPTER_GUID=$AdapterGuid"
Write-Host ""
Write-Host "The client binary this agent will accept is pinned by hash. Rebuild"
Write-Host "the client and you must re-run this script, or IPC stops."

    }catch {
        $r11Caught90044=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        $r11Final63=(Initialize-DevourPrimaryFailure -Failure $_ -Primary)
        # Final independent guard removal also covers forward-retry retention,
        # pre-transaction failures and failures after rollback. It runs while
        # the incoming package's immutable input holds are still retained.
        if($Operation -eq 'Install' -and (Test-DevourInstallNeedsSafetyCleanup) -and -not(Get-Variable DevourRestoredWorkingService -Scope Script -ValueOnly -ErrorAction SilentlyContinue) -and (Get-Variable FailureCleanupCandidate -Scope Script -ValueOnly -ErrorAction SilentlyContinue)){
            $safety=Invoke-DevourFailedInstallSafetyCleanup -Failure $r11Final63
            if(-not $safety.Succeeded){
                throw (New-DevourInstallException -SourceFailure $r11Final63 -RollbackResult 'Incomplete' -SecondaryResult 'RollbackFailed' -ContextMessage 'Provisioning failed and independent Devour-owned guard cleanup failed. Devour remains stopped/Disabled where the stop barrier succeeded; retain this protected attempt log for recovery.')
            }
        }
        throw
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught90044 -Secondary $_ -Result 'HandlingFailed'}
    }
    
}catch {$r11Final63=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try {
    if(-not(Get-Variable DevourNativeOperationPending -Scope Script -ValueOnly -ErrorAction SilentlyContinue)){Wait-DevourPendingNativeCommands}
    # Directory holds cover the whole privileged interval and rollback.
    if (Get-Variable PrivilegedPathHandles -Scope Script -ErrorAction SilentlyContinue) {
        foreach ($heldAncestor in $Script:PrivilegedPathHandles) { $heldAncestor.Dispose() }
        $Script:PrivilegedPathHandles.Clear()
    }

        }catch {Throw-DevourPrimaryFailure -Primary $r11Final63 -Secondary $_ -Result 'FinalizerFailed'}
    } catch {Throw-DevourPrimaryFailure -Primary $r11Final63 -Secondary $_ -Result 'FinalizerFailed'}}

}
Invoke-DevourProvisioningCoordinator -Operation $PSCmdlet.ParameterSetName
