<#
.SYNOPSIS
Installs or updates the packaged WireGuard + AmneziaWG + Hysteria2 + VLESS Windows canary for one user.
.DESCRIPTION
Run from a normal 64-bit Windows PowerShell session as the intended desktop
user, after installing the MSI payload into its final location. This wrapper
captures that user's SID before UAC and reuses provision-agent.ps1. It never
downloads a package or uninstalls an existing OpenVPN product.

On a machine with legacy NSIS OpenVPN, -PreserveLegacyOpenVpn explicitly stages
Devour's bundled WireGuard, AmneziaWG, Hysteria2 and VLESS engines without installing the pinned OpenVPN MSI, touching the
legacy product, or enabling Devour's OpenVPN LAN runtime. This is not the
legacy-to-MSI migration or dual-VPN acceptance step.

This is an explicitly acknowledged unsigned canary, not a signed production
installer. Public metadata and the agent hash
check package consistency, not authenticity. Provisioning installs the pinned
machine-wide OpenVPN MSI/drivers and a LocalSystem service. A provisioning
failure is handled by the provisioner's protected transaction. MSI retains the
original tuple until its commit/rollback boundary.
.EXAMPLE
.\install-devour.ps1 -AcknowledgeUnsignedCanary
.EXAMPLE
.\install-devour.ps1 -AcknowledgeUnsignedCanary -TargetUserSid S-1-5-21-100-200-300-1001
.EXAMPLE
.\install-devour.ps1 -AcknowledgeUnsignedCanary -PreserveLegacyOpenVpn
#>
[CmdletBinding()]
param(
    # Defaults to this script's directory (resolved in the body: Windows
    # PowerShell leaves $PSScriptRoot empty in param defaults under -File).
    [string] $PackageRoot,
    [string] $TargetUserSid,
    # Explicit A8 lab/owner opt-in. No shipped MSI path supplies these fields.
    [string] $RuntimeExecutable,
    [string] $RuntimeSha256,
    [uint64] $AgentTrustEpoch = 0,
    [switch] $AcknowledgeUnsignedCanary,
    [switch] $PreserveLegacyOpenVpn,
    # Provision the VPN service without Devour's OpenVPN LAN runtime and
    # without installing the OpenVPN MSI. Used by the Devour MSI itself, which
    # cannot run a nested Windows Installer transaction.
    [switch] $WireGuardOnly,
    # Setup.exe has installed the exact pinned OpenVPN prerequisite. Enable it
    # using existing bytes only; the Devour MSI must never start another MSI.
    [switch] $EnableExistingOpenVpn,
    # Display-only optional-component failure from Setup. Hex is the only data
    # admitted across the MSI/SYSTEM command boundary; it grants no authority.
    [ValidatePattern('^(?:[A-Fa-f0-9]{2}){0,600}$')]
    [string] $OpenVpnSetupFailureHex = '',
    # Transcript of this run; the MSI has no console to show it.
    [string] $LogPath,
    [string] $InstallAttemptId,
    # Internal MSI routing. Deferred stages finish provisioning but cannot
    # publish success before Windows Installer executes its commit script.
    [Parameter(DontShow=$true)][switch] $DeferInstallSuccess,
    [Parameter(DontShow=$true)][switch] $MsiCommitInstallSuccess,
    [Parameter(DontShow=$true)][switch] $SetupLaunchesApp
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
trap {
    $original=$_
    $message=[string]$original.Exception.Message;if($message.Length -gt 1024){$message=$message.Substring(0,1024)}
    $early='RB_INSTALL_EARLY_FAILURE1 host='+$PSHOME+'; LanguageMode='+$ExecutionContext.SessionState.LanguageMode+'; error='+$message
    try {[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);[Console]::Error.WriteLine($early)}
    catch {Write-Error -Message $early -ErrorAction Continue}
    exit 1
}
if([string]$ExecutionContext.SessionState.LanguageMode -cne 'FullLanguage'){throw ('Devour installer requires FullLanguage; actual LanguageMode='+$ExecutionContext.SessionState.LanguageMode)}
. (Join-Path $PSScriptRoot 'devour-install-diagnostics.ps1')
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$OutputEncoding=[Text.UTF8Encoding]::new($false)
$installPrefix=[Text.Encoding]::ASCII.GetBytes("RB_INSTALL_BEGIN`r`n")
[Console]::OpenStandardOutput().Write($installPrefix,0,$installPrefix.Length)
$commitAttemptWasExplicit=-not [string]::IsNullOrWhiteSpace($InstallAttemptId)
$InstallAttemptId=Start-DevourInstallAttempt $InstallAttemptId
Set-DevourInstallFailureStep -Step 'WrapperInvocation'
$Script:DevourChildAttemptStarted=$false

if ([string]::IsNullOrWhiteSpace($PackageRoot)) {
    $PackageRoot = $PSScriptRoot
}

function Get-DevourInstallerIdentity {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $r11Final0=$null
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        return [pscustomobject]@{
            Sid = $identity.User.Value
            Elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        }
    
    }catch {$r11Final0=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try { $identity.Dispose() 
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final0 -Secondary $_ -Result 'FinalizerFailed'}
    }
}

function Get-DevourPackageFileHash {
    param([Parameter(Mandatory)][string]$LiteralPath,[ValidateSet('SHA256')][string]$Algorithm='SHA256')
    # Do not depend on module autoload/Get-FileHash in a SYSTEM installer.
    for($attempt=0;$attempt -lt 4;$attempt++){
        $stream=$null;$hash=$null;$retry=$false;$r11Final92001=$null
        try {
            try {
                $stream=[IO.File]::Open($LiteralPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                $hash=[Security.Cryptography.SHA256]::Create()
                return [pscustomobject]@{Hash=([BitConverter]::ToString($hash.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}
            }catch {
                $r11Caught92000=(Initialize-DevourPrimaryFailure -Failure $_)
                try {
                    $r11Final92001=$r11Caught92000
                    $cause=$_.Exception
                    for($depth=0;$depth -lt 8 -and $null -ne $cause.InnerException;$depth++){$cause=$cause.InnerException}
                    $native=$cause.HResult -band 65535
                    if($attempt -ge 3 -or $native -notin @(5,32,33)){throw}
                    $retry=$true
                }catch {Throw-DevourPrimaryFailure -Primary $r11Caught92000 -Secondary $_ -Result 'HandlingFailed'}
            }
        }catch {$r11Final92001=(Initialize-DevourPrimaryFailure -Failure $_);throw}
        finally {
            try {
                if($null -ne $hash){$hash.Dispose()}
                if($null -ne $stream){$stream.Dispose()}
                # Delay still follows disposal; a delay/disposal fault retains
                # the original classified IO failure rather than replacing it.
                if($retry){Start-Sleep -Milliseconds (25 -shl $attempt)}
            }catch {Throw-DevourPrimaryFailure -Primary $r11Final92001 -Secondary $_ -Result 'FinalizerFailed'}
        }
    }
}

function Resolve-DevourTargetUserSid {
    param([string] $RequestedSid, [string] $CurrentSid, [bool] $Elevated)
    if ([string]::IsNullOrWhiteSpace($RequestedSid)) {
        if ($Elevated) {
            throw (New-DevourInstallException -Code 'RB_TARGET_USER_REQUIRED')
        }
        $RequestedSid = $CurrentSid
    }
    # Local/domain accounts and Azure AD accounts; never LocalSystem, service,
    # built-in group or the administrator chosen only for UAC credentials.
    if ($RequestedSid -cnotmatch '^S-1-(5-21|12-1)-[0-9]+-[0-9]+-[0-9]+-[0-9]+$') {
        throw (New-DevourInstallException -Code 'RB_TARGET_USER_INVALID')
    }
    $sid = [Security.Principal.SecurityIdentifier]::new($RequestedSid)
    if ($sid.Value -cne $RequestedSid) {
        throw 'TargetUserSid must use canonical Windows SID notation.'
    }
    return $RequestedSid
}

function Assert-DevourLocalPath {
    param([string] $Path, [bool] $Directory)
    if ($Path -notmatch '^[A-Za-z]:[\\/]' -or $Path.IndexOf(':', 2) -ge 0) {
        throw 'Use a local absolute package path, not a network path or alternate data stream.'
    }
    $fullPath = [IO.Path]::GetFullPath($Path)
    $item = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
    if ([bool]$item.PSIsContainer -ne $Directory) { throw 'A required package path has the wrong file type.' }
    # Inspect each ancestor as well: a normal-looking leaf under a junction is
    # not an acceptable privileged executable source.
    $cursor = $fullPath
    while (-not [string]::IsNullOrEmpty($cursor)) {
        $ancestor = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
        if (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Package paths must not contain symbolic links or junctions.'
        }
        $parent = [IO.Directory]::GetParent($cursor)
        if ($null -eq $parent) { break }
        $cursor = $parent.FullName
    }
    return $fullPath
}

function Get-DevourPackageFile {
    param([string] $Root, [string] $RelativePath)
    # Callers supply only fixed relative names, never a metadata-controlled path.
    return Assert-DevourLocalPath -Path (Join-Path $Root $RelativePath) -Directory $false
}

function Add-DevourRuntimeTrustArguments {
    param([Collections.IDictionary]$Arguments,[string]$RuntimeExecutable,[string]$RuntimeSha256,[uint64]$AgentTrustEpoch=0)
    if(-not $RuntimeExecutable -and -not $RuntimeSha256 -and $AgentTrustEpoch -eq 0){return}
    if(-not $RuntimeExecutable -or $RuntimeSha256 -cnotmatch '^[a-f0-9]{64}$' -or $AgentTrustEpoch -eq 0){throw 'Optional runtime trust requires exact runtime path, digest and epoch together'}
    $Arguments['RuntimeExecutable']=$RuntimeExecutable
    $Arguments['RuntimeSha256']=$RuntimeSha256
    $Arguments['AgentTrustEpoch']=$AgentTrustEpoch
}

function Read-DevourInstallPackage {
    param([string] $Root)
    $rootPath = Assert-DevourLocalPath -Path $Root -Directory $true
    $metadataPath = Get-DevourPackageFile $rootPath 'Devour.client-public-configuration.json'
    if ((Get-Item -LiteralPath $metadataPath -Force).Length -gt 65536) {
        throw 'Public package metadata exceeds the supported size.'
    }
    $metadata = Get-Content -LiteralPath $metadataPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $keyDiscoverySchema = $metadata.schema -ceq 'devour.client-public-configuration.v4'
    if (($metadata.schema -cne 'devour.client-public-configuration.v3' -and -not $keyDiscoverySchema) -or
        $metadata.platform -cne 'windows' -or $metadata.architecture -notin @('AMD64', 'x86_64') -or
        ($metadata.localAgentProtocol -isnot [int] -and $metadata.localAgentProtocol -isnot [long]) -or
        $metadata.localAgentProtocol -ne 6 -or
        $metadata.CLIENT_LIFECYCLE -isnot [bool] -or -not $metadata.CLIENT_LIFECYCLE -or
        $metadata.PRODUCTION_RUNTIME -isnot [bool] -or -not $metadata.PRODUCTION_RUNTIME -or
        $metadata.agentRelativePath -cne 'bin/devour-vpn-agent.exe' -or
        $metadata.agentExpectedSha256 -isnot [string] -or
        $metadata.agentExpectedSha256 -cnotmatch '^[0-9a-f]{64}$') {
        throw 'The package is not a supported Windows lifecycle-enabled canary.'
    }
    if ($keyDiscoverySchema) {
        $discovery = $metadata.PSObject.Properties['apiDiscovery']
        $origins = $metadata.PSObject.Properties['apiOrigins']
        if ($null -eq $discovery -or $discovery.Value -isnot [string] -or
            $discovery.Value -cne 'access-key-v2' -or
            $null -eq $origins -or $origins.Value -isnot [array] -or
            $origins.Value.Length -ne 0) {
            throw 'The schema-v4 package must discover API origins only from access-key-v2 and carry an empty apiOrigins array.'
        }
    }
    $binding = $metadata.windowsAgent
    $bindingFields = @($binding.PSObject.Properties.Name | Sort-Object)
    if (($bindingFields -join ',') -cne 'adapterGuid,expectedServiceSid,pipeName' -or
        $binding.expectedServiceSid -cne 'S-1-5-18' -or
        $binding.pipeName -cne '\\.\pipe\Devour.VpnAgent.v1' -or
        $binding.adapterGuid -isnot [string] -or
        $binding.adapterGuid -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' -or
        $binding.adapterGuid -in @('00000000-0000-0000-0000-000000000000',
                                  '01234567-89ab-cdef-0123-456789abcdef',
                                  '00112233-4455-6677-8899-aabbccddeeff')) {
        throw 'The public agent binding is missing, noncanonical, or unsupported.'
    }
    $agent = Get-DevourPackageFile $rootPath 'bin/devour-vpn-agent.exe'
    if ((Get-DevourPackageFileHash -LiteralPath $agent -Algorithm SHA256).Hash.ToLowerInvariant() -cne
        $metadata.agentExpectedSha256) {
        throw 'The agent bytes do not match the public client binding. Do not provision this package.'
    }
    # Resolve optional component locations without making their existence a
    # core-package gate. The privileged provisioner independently verifies every
    # requested bundle and records/disables only a failed optional component.
    $hysteria2Executable = Join-Path $rootPath 'bin/engines/hysteria2/hysteria.exe'
    $hysteria2Manifest = Join-Path $rootPath 'bin/engines/hysteria2/hysteria.manifest.json'
    $xrayExecutable = Join-Path $rootPath 'bin/engines/xray/xray.exe'
    $xrayManifest = Join-Path $rootPath 'bin/engines/xray/xray.manifest.json'
    return [pscustomobject]@{
        Root = $rootPath
        Provision = Get-DevourPackageFile $rootPath 'provision-agent.ps1'
        Arguments = @{
            AgentExecutable = $agent
            ClientExecutable = Get-DevourPackageFile $rootPath 'bin/Devour.exe'
            AdapterGuid = $binding.adapterGuid
            WireGuardDllPath = Get-DevourPackageFile $rootPath 'bin/engines/wireguard/wireguard.dll'
            # Optional OpenVPN validates its own fixed inputs in the provisioner.
            # A missing component sidecar must not reject the core package here.
            OpenVpnInstallerPath = Join-Path $rootPath 'bin/engines/openvpn/OpenVPN-2.7.5-I001-amd64.msi'
            OpenVpnManifestPath = Join-Path $rootPath 'bin/engines/openvpn/openvpn.manifest.json'
            EnableOpenVpn = $true
            # Requested by default; independently verified/disabled by the
            # provisioner's optional-component boundary, like Hy2 and VLESS.
            EnableAmneziaWireGuard = $true
            AmneziaWireGuardTunnelPath = Join-Path $rootPath 'bin/engines/amneziawg/tunnel.dll'
            EnableHysteria2 = $true
            Hysteria2ExecutablePath = $hysteria2Executable
            Hysteria2ManifestPath = $hysteria2Manifest
            EnableXrayReality = $true
            XrayExecutablePath = $xrayExecutable
            XrayManifestPath = $xrayManifest
        }
    }
}

function Test-DevourLegacyOpenVpn {
    # Repeat the provisioner's read-only NSIS gate before UAC. Never execute or
    # display the registry-supplied uninstall command. The provisioner checks
    # this again before its first mutation in the elevated process.
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $r11Final1=$null
    try {
        $key = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenVPN', $false)
        if ($null -ne $key) {
            $r11Final2=$null
    try {
                $uninstall = $key.GetValue('UninstallString', $null,
                    [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($null -ne $uninstall -and
                    ($uninstall -isnot [string] -or -not [string]::IsNullOrWhiteSpace($uninstall))) {
                    return $true
                }
            
    }catch {$r11Final2=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try { $key.Dispose() 
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final2 -Secondary $_ -Result 'FinalizerFailed'}
    }
        }
    
    }catch {$r11Final1=(Initialize-DevourPrimaryFailure -Failure $_);throw}
    finally {
        # R11 PRIMARY finalizer: cleanup still runs; its failure is separate.
        try { $base.Dispose() 
        }catch {Throw-DevourPrimaryFailure -Primary $r11Final1 -Secondary $_ -Result 'FinalizerFailed'}
    }
    return $false
}

function Get-DevourInstallMode {
    param($Package, [string] $Sid, [bool] $PreserveLegacyOpenVpn = $false,
          [bool] $WireGuardOnly = $false, [bool]$OpenVpnUnavailable = $false)
    $legacyOpenVpn = if($OpenVpnUnavailable){$false}else{Test-DevourLegacyOpenVpn}
    # WireGuard-only provisioning never touches any OpenVPN product.
    if ($legacyOpenVpn -and -not ($PreserveLegacyOpenVpn -or $WireGuardOnly)) {
        throw 'Legacy NSIS OpenVPN detected. Arrange an operator-approved migration before installing this canary. No automatic uninstall or VPN changes were performed.'
    }
    if (-not $legacyOpenVpn -and $PreserveLegacyOpenVpn) {
        throw '-PreserveLegacyOpenVpn requires a detected legacy NSIS OpenVPN installation.'
    }
    $existing = $null
    try { $existing = Get-Service -Name 'DevourVpnAgent' -ErrorAction Stop }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught3=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        if ($_.FullyQualifiedErrorId -notlike 'NoServiceFoundForGivenName,*') { throw }
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught3 -Secondary $_ -Result 'HandlingFailed'}
    }
    $configurationPath = 'HKLM:\SOFTWARE\Devour\VpnAgent'
    $hasConfiguration = Test-Path -LiteralPath $configurationPath -ErrorAction Stop
    if ($null -eq $existing -and -not $hasConfiguration) { return 'Install' }
    if ($null -eq $existing -or -not $hasConfiguration) {
        # Classification grants no ownership or mutation authority. The
        # provisioner proves the surviving canonical SCM/config/private root
        # before repairing the missing half; a foreign/tampered tuple is refused.
        return 'Repair'
    }

    # Only an installation with the exact service and client binding created
    # by our provisioner can be updated. Do not silently take over another
    # service or switch the desktop user authorized to reach the agent.
    $configuration = Get-ItemProperty -LiteralPath $configurationPath -ErrorAction Stop
    $service = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\DevourVpnAgent' -ErrorAction Stop
    $agentPath = Join-Path $env:ProgramData 'DevourAgent\DevourVpnAgent.exe'
    $identityPath = Join-Path $env:ProgramData 'DevourAgent\identity'
    $legacyAgentPath = Join-Path $env:ProgramData 'Devour\VpnAgent\DevourVpnAgent.exe'
    $legacyIdentityPath = Join-Path $env:ProgramData 'Devour\VpnAgent\identity'
    # Selection never authorizes executing/importing files from the old tree.
    $namespaceMatches = ($service.ImagePath -ieq ('"'+$agentPath+'"') -and $configuration.IdentityDirectory -ieq $identityPath) -or
        ($service.ImagePath -ieq ('"'+$legacyAgentPath+'"') -and $configuration.IdentityDirectory -ieq $legacyIdentityPath)
    $hex = $Package.Arguments.AdapterGuid.Replace('-', '')
    $expectedGuid = [byte[]]::new(16)
    for ($index = 0; $index -lt 16; $index++) {
        $expectedGuid[$index] = [Convert]::ToByte($hex.Substring($index * 2, 2), 16)
    }
    $installedGuid = $configuration.WireGuardAdapterGuid
    $optionalFlagsValid=$true
    foreach($name in @('EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality')){
        $property=$configuration.PSObject.Properties[$name]
        # An older canonical tuple predating an optional engine means disabled.
        if($null -eq $property){continue}
        if($property.Value -isnot [int] -or $property.Value -notin @(0,1)){$optionalFlagsValid=$false}
    }
    if ($existing.Name -cne 'DevourVpnAgent' -or
        $service.ImagePath -isnot [string] -or
        -not $namespaceMatches -or
        $service.ObjectName -cne 'LocalSystem' -or
        $configuration.PipeName -cne '\\.\pipe\Devour.VpnAgent.v1' -or
        # Upgrade/repair retains the committed desktop users. The elevated
        # installing administrator is not automatically enrolled as an app user.
        $configuration.AllowedClientSid -cnotmatch '^S-1-(5-21|12-1)-[0-9]+-[0-9]+-[0-9]+-[0-9]+$' -or
        $installedGuid -isnot [byte[]] -or
        $installedGuid.Length -ne 16 -or
        -not [Linq.Enumerable]::SequenceEqual([byte[]]$installedGuid, [byte[]]$expectedGuid) -or
        $configuration.EnableWireGuard -ne 1 -or
        $configuration.EnableOpenVpn -notin @(0, 1) -or
        ($PreserveLegacyOpenVpn -and $configuration.EnableOpenVpn -ne 0) -or
        # Engines this package itself turns on are a normal previous state,
        # not a foreign installation.
        -not $optionalFlagsValid) {
        throw 'Existing DevourVpnAgent service or binding differs from this package. Refusing to replace another or modified VPN installation.'
    }
    return 'Upgrade'
}

function New-DevourElevationCommand {
    param([string] $ScriptPath, [string] $Root, [string] $Sid,
          [bool] $PreserveLegacyOpenVpn = $false, [bool] $WireGuardOnly = $false,
          [bool] $EnableExistingOpenVpn = $false,
          [ValidatePattern('^(?:[A-Fa-f0-9]{2}){0,600}$')][string]$OpenVpnSetupFailureHex = '',
          [bool]$DeferInstallSuccess = $false,[bool]$SetupLaunchesApp = $false,
          [string]$RuntimeExecutable='', [string]$RuntimeSha256='', [uint64]$AgentTrustEpoch=0)
    # EncodedCommand avoids command-line quoting ambiguities for spaces,
    # apostrophes and metacharacters. Every variable is a single-quoted literal.
    $scriptLiteral = $ScriptPath.Replace("'", "''")
    $rootLiteral = $Root.Replace("'", "''")
    $sidLiteral = $Sid.Replace("'", "''")
    $preserveOption = if ($PreserveLegacyOpenVpn) { ' -PreserveLegacyOpenVpn' } else { '' }
    $wireGuardOption = if ($WireGuardOnly) { ' -WireGuardOnly' } else { '' }
    $existingOpenVpnOption = if ($EnableExistingOpenVpn) { ' -EnableExistingOpenVpn' } else { '' }
    $failureOption = if ($OpenVpnSetupFailureHex) { " -OpenVpnSetupFailureHex '$OpenVpnSetupFailureHex'" } else { '' }
    $deferOption=if($DeferInstallSuccess){' -DeferInstallSuccess'}else{''}
    $launchOption=if($SetupLaunchesApp){' -SetupLaunchesApp'}else{''}
    $runtimeOption=''
    if($RuntimeExecutable -or $RuntimeSha256 -or $AgentTrustEpoch){
        $trustArguments=@{};Add-DevourRuntimeTrustArguments $trustArguments $RuntimeExecutable $RuntimeSha256 $AgentTrustEpoch
        $runtimeLiteral=$RuntimeExecutable.Replace("'","''")
        $runtimeOption=" -RuntimeExecutable '$runtimeLiteral' -RuntimeSha256 '$RuntimeSha256' -AgentTrustEpoch $AgentTrustEpoch"
    }
    $attemptLiteral=$InstallAttemptId.Replace("'","''")
    $command = "& '$scriptLiteral' -PackageRoot '$rootLiteral' -TargetUserSid '$sidLiteral' -InstallAttemptId '$attemptLiteral' -AcknowledgeUnsignedCanary$preserveOption$wireGuardOption$existingOpenVpnOption$failureOption$deferOption$launchOption$runtimeOption"
    return [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
}

function Invoke-DevourElevation {
    param([string] $ScriptPath, [string] $Root, [string] $Sid,
          [bool] $PreserveLegacyOpenVpn = $false, [bool] $WireGuardOnly = $false,
          [bool] $EnableExistingOpenVpn = $false,
          [ValidatePattern('^(?:[A-Fa-f0-9]{2}){0,600}$')][string]$OpenVpnSetupFailureHex = '',
          [bool]$DeferInstallSuccess = $false,[bool]$SetupLaunchesApp = $false,
          [string]$RuntimeExecutable='', [string]$RuntimeSha256='', [uint64]$AgentTrustEpoch=0)
    $encoded = New-DevourElevationCommand $ScriptPath $Root $Sid $PreserveLegacyOpenVpn $WireGuardOnly $EnableExistingOpenVpn $OpenVpnSetupFailureHex $DeferInstallSuccess $SetupLaunchesApp $RuntimeExecutable $RuntimeSha256 $AgentTrustEpoch
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $child = Start-Process -FilePath $powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden `
        -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded)
    if($null -ne $child -and $child.ExitCode -ne 0){$Script:DevourChildAttemptStarted=$true}
    if ($null -eq $child -or $child.ExitCode -ne 0) {
        throw 'Elevated provisioning did not complete. No automatic rollback was attempted; inspect the provisioning result before retrying.'
    }
}

function Invoke-DevourProvision {
    param($Package, [string] $Sid)
    $arguments = $Package.Arguments.Clone()
    $arguments.ClientSid = $Sid
    $arguments.InstallAttemptId = $InstallAttemptId
    $Script:DevourChildAttemptStarted=$true
    & $Package.Provision @arguments
    if (-not $?) { throw 'Provisioning did not complete; operator recovery may be required.' }
    $Script:DevourChildAttemptStarted=$false
}

function Try-DevourPreparedPackageResume {
    param($Package,[string]$Sid)
    $arguments=@{};foreach($key in $Package.Arguments.Keys){$arguments[$key]=$Package.Arguments[$key]}
    $arguments.ClientSid=$Sid;$arguments.TryResumePreparedOnly=$true
    $arguments.InstallAttemptId=$InstallAttemptId
    $Script:DevourChildAttemptStarted=$true
    $result=& $Package.Provision @arguments
    if(-not $?){throw 'Protected prepared relocation recovery refused; use its exact retained package'}
    $Script:DevourChildAttemptStarted=$false
    return @($result|Where-Object {$_.PSObject.Properties['PreparedResume'] -and $_.PreparedResume}).Count -gt 0
}

function ConvertTo-DevourOptionalOpenVpnFailureHex {
    param([string]$Message)
    $text=Protect-DevourInstallFailureText $Message 600
    while([Text.Encoding]::UTF8.GetByteCount($text) -gt 600){$text=$text.Substring(0,$text.Length-1)}
    return ([BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($text))).Replace('-','').ToLowerInvariant()
}

function Invoke-DevourInstall {
    param([string] $Root, [string] $RequestedSid, [bool] $Acknowledged,
          [string] $ScriptPath, [bool] $PreserveLegacyOpenVpn = $false,
          [bool] $WireGuardOnly = $false, [bool] $EnableExistingOpenVpn = $false,
          [ValidatePattern('^(?:[A-Fa-f0-9]{2}){0,600}$')][string]$OpenVpnSetupFailureHex = '',
          [bool]$DeferInstallSuccess = $false,[bool]$SetupLaunchesApp = $false,
          [string]$RuntimeExecutable='', [string]$RuntimeSha256='', [uint64]$AgentTrustEpoch=0)
    if (-not $Acknowledged) {
        throw (New-DevourInstallException -Code 'RB_INSTALL_NOT_ACKNOWLEDGED')
    }
    if ($EnableExistingOpenVpn -and $PreserveLegacyOpenVpn -and -not $OpenVpnSetupFailureHex) {
        $OpenVpnSetupFailureHex=ConvertTo-DevourOptionalOpenVpnFailureHex 'OpenVPN wrapper stage=selection; existing-only enablement conflicts with legacy preservation; OpenVPN is disabled.'
    }
    if (-not [Environment]::Is64BitProcess -or [Environment]::OSVersion.Platform -ne 'Win32NT') {
        throw 'Use 64-bit Windows PowerShell on Windows for this AMD64 canary.'
    }
    Set-DevourInstallFailureStep -Step 'WrapperIdentity'
    $identity = Get-DevourInstallerIdentity
    $sid = Resolve-DevourTargetUserSid $RequestedSid $identity.Sid $identity.Elevated
    Set-DevourInstallFailureStep -Step 'PackageValidation'
    $package = Read-DevourInstallPackage $Root
    if($RuntimeExecutable -or $RuntimeSha256 -or $AgentTrustEpoch){
    Add-DevourRuntimeTrustArguments $package.Arguments $RuntimeExecutable $RuntimeSha256 $AgentTrustEpoch
    }
    # Legacy/unknown OpenVPN metadata is an optional component failure. Capture
    # it before the FIRST prepared resume and before an elevation round trip.
    if(-not $OpenVpnSetupFailureHex){
        try {
            if(Test-DevourLegacyOpenVpn){
                $OpenVpnSetupFailureHex=ConvertTo-DevourOptionalOpenVpnFailureHex 'OpenVPN wrapper stage=legacy-preflight; legacy NSIS OpenVPN is present; Devour will retain that product and disable its OpenVPN component.'
            }
        }catch {
            $r11Caught583=(Initialize-DevourPrimaryFailure -Failure $_)
            try {
                $OpenVpnSetupFailureHex=ConvertTo-DevourOptionalOpenVpnFailureHex ('OpenVPN wrapper stage=legacy-preflight; '+$_.Exception.Message)
            }catch {Throw-DevourPrimaryFailure -Primary $r11Caught583 -Secondary $_ -Result 'HandlingFailed'}
        }
    }
    if($OpenVpnSetupFailureHex){
        $package.Arguments.OpenVpnSetupFailureHex=$OpenVpnSetupFailureHex
        $package.Arguments.EnableOpenVpn=$false
        $package.Arguments.RequireExistingOpenVpnRuntime=$true
        $EnableExistingOpenVpn=$false;$PreserveLegacyOpenVpn=$false;$WireGuardOnly=$true
    }
    # The acknowledged unsigned-canary path explicitly permits the pinned
    # RAWG0006 owner build. Set this before the first protected resume as well
    # as normal provisioning; package metadata cannot grant the opt-in.
    if($Acknowledged){$package.Arguments.AllowOwnerSingleEngineBuild=$true}
    if($DeferInstallSuccess){$package.Arguments.DeferTransactionCommit=$true}
    if($SetupLaunchesApp){$package.Arguments.SetupLaunchesApp=$true}
    # Existing-only purpose precedes the FIRST Prepared resume. Retained
    # engine selection still comes from the receipt, never package defaults.
    if($WireGuardOnly -or $EnableExistingOpenVpn){$package.Arguments.RequireExistingOpenVpnRuntime=$true}
    if($identity.Elevated){
        Set-DevourInstallFailureStep -Step 'PreparedResume'
        if(Try-DevourPreparedPackageResume $package $sid){return}
    }
    if(-not $identity.Elevated){
        # Package/context and incompatible legacy OpenVPN remain pre-UAC
        # checks. Partial registry/SCM classification runs ONLY after the
        # elevated, authenticated prepared resume has had its chance.
        $legacy=if($OpenVpnSetupFailureHex){$false}else{Test-DevourLegacyOpenVpn}
        if($legacy -and $EnableExistingOpenVpn){throw 'Legacy NSIS OpenVPN is incompatible with the pinned OpenVPN prerequisite.'}
        if($legacy -and -not ($PreserveLegacyOpenVpn -or $WireGuardOnly)){throw 'Legacy NSIS OpenVPN detected. Arrange an operator-approved migration; no automatic uninstall or VPN changes.'}
        if(-not $legacy -and $PreserveLegacyOpenVpn){throw '-PreserveLegacyOpenVpn requires a detected legacy NSIS OpenVPN installation.'}
        if($PreserveLegacyOpenVpn){$package.Arguments.EnableOpenVpn=$false}
    }
    if (-not $identity.Elevated) {
        $script = Assert-DevourLocalPath -Path $ScriptPath -Directory $false
        Invoke-DevourElevation $script $package.Root $sid $PreserveLegacyOpenVpn $WireGuardOnly $EnableExistingOpenVpn $OpenVpnSetupFailureHex $DeferInstallSuccess $SetupLaunchesApp $RuntimeExecutable $RuntimeSha256 $AgentTrustEpoch
        return
    }
    Set-DevourInstallFailureStep -Step 'InstallMode'
    $mode = Get-DevourInstallMode $package $sid $PreserveLegacyOpenVpn $WireGuardOnly ([bool]$OpenVpnSetupFailureHex)
    if($mode -ceq 'Repair'){$package.Arguments.RepairOwnedPartialTuple=$true}
    if($EnableExistingOpenVpn -and (Test-DevourLegacyOpenVpn)){
        throw 'Legacy NSIS OpenVPN is incompatible with the pinned OpenVPN prerequisite.'
    }
    if($mode -ceq 'Upgrade'){
        $retained=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Devour\VpnAgent' -ErrorAction Stop
        $package.Arguments.EnableOpenVpn=[bool]($retained.EnableOpenVpn -eq 1)
        # All bundled engines (AmneziaWG, Hysteria2 and VLESS) are enabled by
        # this package, including upgrades from a WireGuard-only installation.
        # Only the external OpenVPN component retains its committed selection.
    }
    if ($PreserveLegacyOpenVpn) {
        $package.Arguments.EnableOpenVpn = $false
        Write-Warning 'Legacy OpenVPN preservation mode: provision the bundled Devour engines. The existing OpenVPN product, drivers, adapters and running tunnel are not migrated; OpenVPN LAN inside Devour remains unavailable.'
    }
    elseif ($EnableExistingOpenVpn) {
        # Explicit Setup.exe intent also enables a previously disabled runtime
        # on update. The provisioner verifies every installed runtime pin,
        # creates only owned adapters, then publishes the prepared tuple.
        $package.Arguments.EnableOpenVpn = $true
        $package.Arguments.RequireExistingOpenVpnRuntime = $true
    }
    elseif ($WireGuardOnly) {
        # The MSI never installs OpenVPN. A component the user already added
        # (EnableOpenVpn=1 from a full provisioning, no legacy NSIS OpenVPN)
        # stays enabled: an app update must not take it away. Its pinned
        # runtime is already in place, so no nested OpenVPN MSI runs.
        $keepOpenVpn = $false
        if (-not $OpenVpnSetupFailureHex -and $mode -ceq 'Upgrade' -and -not (Test-DevourLegacyOpenVpn)) {
            $current = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Devour\VpnAgent' -ErrorAction Stop
            $keepOpenVpn = $current.EnableOpenVpn -eq 1
        }
        $package.Arguments.EnableOpenVpn = $keepOpenVpn
        $package.Arguments.RequireExistingOpenVpnRuntime = $true
    }
    # Retained EnableOpenVpn=1 and the direct-MSI keep-selection branch above
    # cannot override an explicit component failure from this attempt.
    if($OpenVpnSetupFailureHex){
        $package.Arguments.EnableOpenVpn=$false
        $package.Arguments.OpenVpnSetupFailureHex=$OpenVpnSetupFailureHex
        $package.Arguments.RequireExistingOpenVpnRuntime=$true
    }
    Write-Warning 'Unsigned canary: metadata/hash checks are consistency checks, not package authenticity or live VPN acceptance.'
    if ($mode -ceq 'Upgrade') {
        Write-Warning 'Existing Devour installation detected. Provisioning will briefly stop the agent and interrupt active Devour tunnels; its identity directory is retained.'
    }
    Set-DevourInstallFailureStep -Step 'ProvisionInvocation'
    Invoke-DevourProvision $package $sid
    Write-Host "$mode completed. Optional component results are recorded in the protected attempt log. Start bin\Devour.exe as the intended normal user."
}

function Write-DevourInstallResult {
    # A one-line, machine-readable outcome beside the transcript, so the app
    # that started this run (elevated, without a console) can show why it
    # failed instead of only that it did. It inherits the ProgramData folder's
    # ACL (users may read it) and never holds secrets: only the error line.
    param([string] $Path, [bool] $Succeeded, [string] $Message)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    try {
        $resultPath = Join-Path ([IO.Path]::GetDirectoryName($Path)) 'install-result.json'
        $line = if ($Message) { ($Message -replace '[\r\n]+', ' ').Trim() } else { '' }
        if ($line.Length -gt 1000) { $line = $line.Substring(0, 1000) }
        $result = [ordered]@{
            schema = 'devour.install-result.v1'
            result = if ($Succeeded) { 'succeeded' } else { 'failed' }
            message = $line
            openVpn = -not $OpenVpnSetupFailureHex -and -not $WireGuardOnly.IsPresent -and -not $PreserveLegacyOpenVpn.IsPresent
            finishedUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ',
                [Globalization.CultureInfo]::InvariantCulture)
        }
        [IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Compress),
            [Text.UTF8Encoding]::new($false))
    } catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught4=(Initialize-DevourPrimaryFailure -Failure $_)
        try { 
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught4 -Secondary $_ -Result 'HandlingFailed'}
    }
}

function Invoke-DevourMsiInstallCommit {
    param([string]$Root,[string]$AttemptId,[bool]$Acknowledged,[bool]$ExplicitAttempt)
    Set-DevourInstallFailureStep -Step 'MsiCommitResult'
    $identity=Get-DevourInstallerIdentity
    $canonical=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Devour'
    if(-not $Acknowledged -or -not $ExplicitAttempt -or -not $identity.Elevated -or
       $identity.Sid -cne 'S-1-5-18' -or
       [IO.Path]::GetFullPath($Root).TrimEnd('\') -ine [IO.Path]::GetFullPath($canonical).TrimEnd('\')){
        throw 'MSI success publication requires the acknowledged canonical installed package, SYSTEM commit execution, and the original attempt id.'
    }
    # Compatibility with an older cached MSI command. Final tuple verification,
    # success publication and non-fatal backup retirement have one authority.
    $provision=Get-DevourPackageFile $canonical 'provision-agent.ps1'
    & $provision -CommitInstallerTransaction -InstallAttemptId $AttemptId
    if(-not $?){throw 'Protected MSI transaction commit did not complete.'}
}

# Elevated wrapper never opens caller-supplied logging paths. The provisioner
# establishes its protected root before privileged filesystem effects.
if ((Get-DevourInstallerIdentity).Elevated) { $LogPath = '' }
$transcribing = $false
if (-not [string]::IsNullOrWhiteSpace($LogPath)) {
    try {
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($LogPath)) | Out-Null
        Start-Transcript -LiteralPath $LogPath -Append -Force | Out-Null
        $transcribing = $true
    } catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught5=(Initialize-DevourPrimaryFailure -Failure $_)
        try { 
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught5 -Secondary $_ -Result 'HandlingFailed'}
    }
}
try {
    if($MsiCommitInstallSuccess){
        if($DeferInstallSuccess){throw 'Conflicting installation result phases.'}
        Invoke-DevourMsiInstallCommit -Root $PackageRoot -AttemptId $InstallAttemptId `
            -Acknowledged $AcknowledgeUnsignedCanary.IsPresent -ExplicitAttempt $commitAttemptWasExplicit
    }else{
    Invoke-DevourInstall -Root $PackageRoot -RequestedSid $TargetUserSid `
        -Acknowledged $AcknowledgeUnsignedCanary.IsPresent -ScriptPath $PSCommandPath `
        -PreserveLegacyOpenVpn $PreserveLegacyOpenVpn.IsPresent `
        -WireGuardOnly $WireGuardOnly.IsPresent `
        -EnableExistingOpenVpn $EnableExistingOpenVpn.IsPresent `
        -OpenVpnSetupFailureHex $OpenVpnSetupFailureHex `
        -DeferInstallSuccess $DeferInstallSuccess.IsPresent `
        -SetupLaunchesApp $SetupLaunchesApp.IsPresent `
        -RuntimeExecutable $RuntimeExecutable -RuntimeSha256 $RuntimeSha256 -AgentTrustEpoch $AgentTrustEpoch
    # ZIP/direct wrapper execution has no surrounding MSI transaction. Its
    # completed core is the commit boundary; MSI always defers to its CA.
    if(-not $DeferInstallSuccess){
        if((Get-DevourInstallerIdentity).Elevated){Write-DevourCommittedInstallSuccess -AttemptId $InstallAttemptId}
        else{
            # The elevated child already committed. A normal desktop token is
            # deliberately read-only on the protected attempt log.
            $committed=Read-DevourInstallAttempt $InstallAttemptId
            if(-not $committed -or $committed.State -cne 'TERMINAL' -or $committed.Code -cne 'RB_INSTALL_OK' -or $committed.Reason -ne 0){throw 'Elevated installation reported no verified terminal success.'}
        }
    }
    }
} catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught6=(Get-DevourFirstInstallFailure -ErrorRecord $_ -AttemptId $InstallAttemptId -DefaultCode 'RB_INSTALL_FAILED')
        try {
    $failure=$_
    $result=Get-DevourInstallFailure $failure
    Write-DevourInstallResult -Path $LogPath -Succeeded $false -Message ($result.Code+': '+$result.Message)
    if ($transcribing) { try { Stop-Transcript | Out-Null } catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught7=(Initialize-DevourPrimaryFailure -Failure $_)
        try { 
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught7 -Secondary $_ -Result 'HandlingFailed'}
    } }
    Write-DevourStableInstallFailure $failure $InstallAttemptId
    exit 1

        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught6 -Secondary $_ -Result 'HandlingFailed'}
    }
Write-DevourInstallResult -Path $LogPath -Succeeded $true -Message ''
if ($transcribing) { try { Stop-Transcript | Out-Null } catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught8=(Initialize-DevourPrimaryFailure -Failure $_)
        try { 
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught8 -Secondary $_ -Result 'HandlingFailed'}
    } }
