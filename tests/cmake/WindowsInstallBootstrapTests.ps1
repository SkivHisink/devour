[CmdletBinding()]
param([Parameter(Mandatory = $true)][string] $SourceDirectory)

. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$InstallAttemptId='354b077e-baa5-48d6-a2ca-1e1299301b55'
$sourcePath = Join-Path $SourceDirectory 'scripts/windows/install-devour.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $sourcePath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw 'Installer bootstrap has PowerShell parse errors.' }

# Load definitions only. Never run the bootstrap entry point, provisioner,
# registry API, service controller, UAC, engine or network operation in tests.
$definitions = @{}
foreach ($node in $ast.FindAll({ param($item)
    $item -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    $definitions[$node.Name] = $node.Extent.Text
    . ([scriptblock]::Create($node.Extent.Text))
}
function Assert-True {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw $Message }
}
function Assert-Rejected {
    param([scriptblock] $Action, [string] $Pattern)
    $caught = $false
    try { & $Action | Out-Null } catch {
        $caught = $true
        if($Pattern -cmatch '^RB_[A-Z0-9_]+$'){
            Assert-True ((Get-DevourInstallFailure $_).Code -ceq $Pattern) 'Wrong structured bootstrap refusal'
            return
        }
        if ($_.Exception.Message -notmatch $Pattern) { throw }
    }
    Assert-True $caught "Expected rejection: $Pattern"
}
function Reset-Fixture {
    if(Get-Variable fixturePackage -Scope Script -ErrorAction SilentlyContinue){
        $script:fixturePackage.Arguments.Remove('OpenVpnSetupFailureHex')
    }
    $script:metadata = [pscustomobject]@{
        schema = 'devour.client-public-configuration.v3'
        platform = 'windows'; architecture = 'AMD64'; localAgentProtocol = 6
        CLIENT_LIFECYCLE = $true; PRODUCTION_RUNTIME = $true
        agentExpectedSha256 = ('a' * 64); agentRelativePath = 'bin/devour-vpn-agent.exe'
        windowsAgent = [pscustomobject]@{
            adapterGuid = 'e436b30d-28e0-5c4e-8420-d0383a726bf1'
            expectedServiceSid = 'S-1-5-18'; pipeName = '\\.\pipe\Devour.VpnAgent.v1'
        }
    }
    $script:hash = 'a' * 64
    $script:metadataLength = 2048
    $script:operations = @()
    $script:identity = [pscustomobject]@{ Sid = 'S-1-5-21-100-200-300-1001'; Elevated = $false }
    $script:legacy = $false
    $script:existingService = $null
    $script:partialConfiguration = $false
    $script:installedConfiguration = $null
    $script:installedService = $null
    $script:serviceQueryFails = $false
    $script:childExit = 0
    $script:reparsePath = ''
}
Reset-Fixture

# Exact identity handling is independent of filesystem or native installation.
$sid = Resolve-DevourTargetUserSid '' $identity.Sid $false
Assert-True ($sid -ceq $identity.Sid) 'The intended unelevated user SID was not retained.'
Assert-Rejected { Resolve-DevourTargetUserSid '' $identity.Sid $true } 'RB_TARGET_USER_REQUIRED'
Assert-True ((Resolve-DevourTargetUserSid $identity.Sid 'S-1-5-21-1-2-3-500' $true) -ceq $identity.Sid) 'A different UAC administrator replaced the intended SID.'
Assert-True ((Resolve-DevourTargetUserSid 'S-1-12-1-100-200-300-400' '' $true) -ceq 'S-1-12-1-100-200-300-400') 'Canonical Azure AD user SID was rejected.'
foreach ($invalid in @('S-1-5-18', 'S-1-5-19', 'S-1-5-32-544', 'S-1-5-21-1-2-3', ' S-1-5-21-1-2-3-1001', 'S-1-5-21-01-2-3-1001')) {
    Assert-Rejected { Resolve-DevourTargetUserSid $invalid '' $true } 'user account|canonical'
}
Write-Host 'PASS intended SID survives UAC and elevated defaults fail closed'

# Exercise path restrictions with in-memory item records; no directory is read.
function Get-Item {
    param([string] $LiteralPath, [switch] $Force, [string] $ErrorAction)
    return [pscustomobject]@{
        PSIsContainer = -not $LiteralPath.EndsWith('.exe')
        Attributes = $(if ($LiteralPath -ceq $script:reparsePath) { [IO.FileAttributes]::ReparsePoint } else { [IO.FileAttributes]::Normal })
        Length = $script:metadataLength
    }
}
Assert-True ((Assert-DevourLocalPath 'C:\Package\bin\agent.exe' $false) -ceq 'C:\Package\bin\agent.exe') 'A canonical local file was rejected.'
foreach ($invalidPath in @('\\server\share\package', 'relative\package', 'C:\Package\agent.exe:stream')) {
    Assert-Rejected { Assert-DevourLocalPath $invalidPath $false } 'local absolute'
}
$script:reparsePath = 'C:\Package'
Assert-Rejected { Assert-DevourLocalPath 'C:\Package\bin\agent.exe' $false } 'symbolic links or junctions'
Write-Host 'PASS local package paths reject UNC, ADS and ancestor junctions'

function Assert-DevourLocalPath { param([string] $Path, [bool] $Directory); return $Path }
$script:missingPackageFile=''
function Get-DevourPackageFile { param([string] $Root, [string] $RelativePath); if($RelativePath -ceq $script:missingPackageFile){throw 'Synthetic missing package file'};return "$Root/$RelativePath" }
function Get-Content { param([string] $LiteralPath, [switch] $Raw, [string] $Encoding); return ($script:metadata | ConvertTo-Json -Depth 8) }
function Get-FileHash { param([string] $LiteralPath, [string] $Algorithm); return [pscustomobject]@{ Hash = $script:hash } }
function Get-DevourPackageFileHash {param([string]$LiteralPath,[string]$Algorithm);Get-FileHash @PSBoundParameters}
Reset-Fixture
$package = Read-DevourInstallPackage 'C:\Package'
Assert-True ($package.Arguments.AdapterGuid -ceq $metadata.windowsAgent.adapterGuid) 'The compiled adapter GUID was changed.'
Assert-True ($package.Arguments.EnableOpenVpn -eq $true) 'OpenVPN was not explicitly enabled.'
Assert-True ($package.Arguments.AgentExecutable -ceq 'C:\Package/bin/devour-vpn-agent.exe') 'Agent path was not fixed.'
Assert-True ([IO.Path]::GetFileName($package.Arguments.OpenVpnInstallerPath) -ceq 'OpenVPN-2.7.5-I001-amd64.msi') 'The expected packaged MSI basename changed.'
Assert-True ($package.Arguments.EnableAmneziaWireGuard -eq $true) 'AmneziaWG was not explicitly enabled.'
Assert-True ($package.Arguments.AmneziaWireGuardTunnelPath -ceq (Join-Path 'C:\Package' 'bin/engines/amneziawg/tunnel.dll')) 'The packaged AmneziaWG tunnel path changed.'
Assert-True ($package.Arguments.EnableHysteria2 -eq $true) 'Hysteria2 was not explicitly enabled.'
Assert-True ($package.Arguments.Hysteria2ExecutablePath -ceq (Join-Path 'C:\Package' 'bin/engines/hysteria2/hysteria.exe')) 'The packaged Hysteria2 executable path changed.'
Assert-True ($package.Arguments.Hysteria2ManifestPath -ceq (Join-Path 'C:\Package' 'bin/engines/hysteria2/hysteria.manifest.json')) 'The packaged Hysteria2 manifest path changed.'
Assert-True ($package.Arguments.EnableXrayReality -eq $true) 'VLESS was not explicitly enabled.'
Assert-True ($package.Arguments.XrayExecutablePath -ceq (Join-Path 'C:\Package' 'bin/engines/xray/xray.exe')) 'The packaged Xray executable path changed.'
Assert-True ($package.Arguments.XrayManifestPath -ceq (Join-Path 'C:\Package' 'bin/engines/xray/xray.manifest.json')) 'The packaged Xray manifest path changed.'
Assert-True ($package.Arguments.Count -eq 15) 'The wrapper unexpectedly exposes extra provisioning knobs.'
$script:missingPackageFile='bin/engines/amneziawg/tunnel.dll'
$withoutAwg=Read-DevourInstallPackage 'C:\Package'
Assert-True ($withoutAwg.Arguments.EnableAmneziaWireGuard -eq $true -and $withoutAwg.Arguments.WireGuardDllPath) 'A quarantined optional AWG file blocked the core package'
$script:missingPackageFile='bin/engines/wireguard/wireguard.dll'
Assert-Rejected {Read-DevourInstallPackage 'C:\Package'} 'Synthetic missing package file'
$script:missingPackageFile=''
Write-Host 'PASS schema-v3 metadata forwards compiled binding and packaged engine paths'

function Set-KeyDiscoveryFixture {
    $script:metadata.schema = 'devour.client-public-configuration.v4'
    $script:metadata | Add-Member -NotePropertyName apiDiscovery -NotePropertyValue 'access-key-v2'
    $script:metadata | Add-Member -NotePropertyName apiOrigins -NotePropertyValue @()
}
Reset-Fixture
Set-KeyDiscoveryFixture
$discoveryPackage = Read-DevourInstallPackage 'C:\Package'
Assert-True ($discoveryPackage.Arguments.Count -eq 15 -and
    $discoveryPackage.Arguments.AdapterGuid -ceq $metadata.windowsAgent.adapterGuid -and
    $discoveryPackage.Arguments.AgentExecutable -ceq 'C:\Package/bin/devour-vpn-agent.exe' -and
    $discoveryPackage.Arguments.EnableHysteria2 -eq $true -and
    $discoveryPackage.Arguments.EnableXrayReality -eq $true) 'Schema-v4 changed the fixed agent binding or packaged engine contract.'
foreach ($mutation in @(
    { $script:metadata.apiDiscovery = 'compiled-origins' },
    { $script:metadata.apiDiscovery = 'ACCESS-KEY-V2' },
    { $script:metadata.apiDiscovery = $null },
    { $script:metadata.apiDiscovery = @('access-key-v2') },
    { $script:metadata.PSObject.Properties.Remove('apiDiscovery') },
    { $script:metadata.apiOrigins = @('https://203.0.113.7:8443') },
    { $script:metadata.apiOrigins = '' },
    { $script:metadata.apiOrigins = $null },
    { $script:metadata.apiOrigins = [pscustomobject]@{} },
    { $script:metadata.PSObject.Properties.Remove('apiOrigins') },
    { $script:hash = 'b' * 64 },
    { $script:metadata.windowsAgent.expectedServiceSid = 'S-1-5-19' }
)) {
    Reset-Fixture
    Set-KeyDiscoveryFixture
    & $mutation
    Assert-Rejected { Read-DevourInstallPackage 'C:\Package' } 'package|binding|metadata|canary|apiOrigins'
}
Write-Host 'PASS schema-v4 accepts only access-key-v2 discovery with an empty origins array and preserves agent validation'

$mutations = @(
    { $script:metadata.schema = 'devour.client-public-configuration.v2' },
    { $script:metadata.platform = 'linux' },
    { $script:metadata.architecture = 'ARM64' },
    { $script:metadata.localAgentProtocol = '6' },
    { $script:metadata.localAgentProtocol = 7 },
    { $script:metadata.CLIENT_LIFECYCLE = 'true' },
    { $script:metadata.PRODUCTION_RUNTIME = $false },
    { $script:metadata.agentRelativePath = '../agent.exe' },
    { $script:metadata.agentExpectedSha256 = 'a' * 63 },
    { $script:metadata.windowsAgent.expectedServiceSid = 'S-1-5-19' },
    { $script:metadata.windowsAgent.pipeName = '\\.\pipe\OtherAgent' },
    { $script:metadata.windowsAgent.adapterGuid = '00000000-0000-0000-0000-000000000000' },
    { $script:metadata.windowsAgent.adapterGuid = '00112233-4455-6677-8899-aabbccddeeff' },
    { $script:metadata.windowsAgent.adapterGuid = '{e436b30d-28e0-5c4e-8420-d0383a726bf1}' },
    { $script:metadata.windowsAgent | Add-Member -NotePropertyName unknown -NotePropertyValue 'field' },
    { $script:hash = 'b' * 64 },
    { $script:metadataLength = 65537 }
)
foreach ($mutation in $mutations) {
    Reset-Fixture
    & $mutation
    Assert-Rejected { Read-DevourInstallPackage 'C:\Package' } 'package|binding|metadata|canary'
}
Write-Host 'PASS malformed metadata, wrong service binding and substituted agent are rejected'

# The encoded command must remain one invocation with literal arguments, even
# when a trusted local package directory contains shell metacharacters.
$tricky = 'C:\Devour''s canary; $(throw "injection")'
$encoded = New-DevourElevationCommand ($tricky + '\install-devour.ps1') $tricky 'S-1-5-21-100-200-300-1001'
$decoded = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
$commandErrors = $null
$commandAst = [System.Management.Automation.Language.Parser]::ParseInput($decoded, [ref]$null, [ref]$commandErrors)
Assert-True ($commandErrors.Count -eq 0) 'Elevation command does not parse.'
$commands = @($commandAst.FindAll({ param($item) $item -is [System.Management.Automation.Language.CommandAst] }, $true))
Assert-True ($commands.Count -eq 1) 'Package path injected an additional elevation command.'
Assert-True ($commands[0].CommandElements[0].Value -ceq ($tricky + '\install-devour.ps1')) 'Elevation script path changed during quoting.'
Assert-True ($commands[0].CommandElements[2].Value -ceq $tricky) 'Package root changed during quoting.'
Assert-True ($decoded.Contains("-InstallAttemptId '$InstallAttemptId'")) 'Install attempt correlation was lost across UAC.'
$preserved = New-DevourElevationCommand ($tricky + '\install-devour.ps1') $tricky 'S-1-5-21-100-200-300-1001' $true
$preservedCommand = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($preserved))
Assert-True ($preservedCommand.EndsWith(' -PreserveLegacyOpenVpn')) 'Legacy preservation was lost across UAC.'
Write-Host 'PASS UAC argument encoding preserves exact paths without shell injection'

function Start-Process {
    param([string] $FilePath, [string] $Verb, [switch] $Wait, [switch] $PassThru,
          [string] $WindowStyle, [string[]] $ArgumentList)
    Assert-True ($Verb -ceq 'RunAs' -and $Wait -and $PassThru -and $WindowStyle -ceq 'Hidden') 'UAC launch lost required lifetime or visibility flags.'
    Assert-True ($ArgumentList[-2] -ceq '-EncodedCommand') 'UAC launch no longer uses the encoded command.'
    $script:operations += 'uac-process'
    return [pscustomobject]@{ ExitCode = $script:childExit }
}
Reset-Fixture
Invoke-DevourElevation 'C:\Package\install-devour.ps1' 'C:\Package' $identity.Sid
$script:childExit = 1
Assert-Rejected { Invoke-DevourElevation 'C:\Package\install-devour.ps1' 'C:\Package' $identity.Sid } 'did not complete'
Write-Host 'PASS nonzero elevated child result cannot report success'

# Test fresh install and exact-match update classification without touching
# the registry or service controller.
function Test-DevourLegacyOpenVpn { return $script:legacy }
function Get-Service {
    param([string] $Name, [string] $ErrorAction)
    if ($script:serviceQueryFails) { throw 'fixture service query denied' }
    return $script:existingService
}
function Test-Path { param([string] $LiteralPath, [string] $ErrorAction); return $script:partialConfiguration }
function Get-ItemProperty {
    param([string] $LiteralPath, [string] $ErrorAction)
    if ($LiteralPath -ceq 'HKLM:\SOFTWARE\Devour\VpnAgent') { return $script:installedConfiguration }
    if ($LiteralPath -ceq 'HKLM:\SYSTEM\CurrentControlSet\Services\DevourVpnAgent') { return $script:installedService }
    throw 'Unexpected registry query.'
}
function Set-ExistingFixture {
    $script:existingService = [pscustomobject]@{ Name = 'DevourVpnAgent' }
    $script:partialConfiguration = $true
    $script:installedService = [pscustomobject]@{
        ImagePath = '"' + (Join-Path $env:ProgramData 'DevourAgent\DevourVpnAgent.exe') + '"'
        ObjectName = 'LocalSystem'
    }
    $script:installedConfiguration = [pscustomobject]@{
        PipeName = '\\.\pipe\Devour.VpnAgent.v1'
        AllowedClientSid = 'S-1-5-21-100-200-300-1001'
        IdentityDirectory = (Join-Path $env:ProgramData 'DevourAgent\identity')
        WireGuardAdapterGuid = [byte[]]@(0xf3,0x7d,0x16,0xdf,0x9a,0xaa,0x4a,0xeb,0xae,0xe1,0x05,0x9c,0x03,0x47,0xab,0x20)
        EnableWireGuard = 1; EnableOpenVpn = 1
        EnableAmneziaWireGuard = 0; EnableHysteria2 = 0; EnableXrayReality = 0
    }
}
Reset-Fixture
Assert-True ((Get-DevourInstallMode $package $identity.Sid) -ceq 'Install') 'Fresh installation was not recognized.'
$script:legacy = $true
Assert-Rejected { Get-DevourInstallMode $package $identity.Sid } 'Legacy NSIS.*No automatic uninstall'
Assert-True ((Get-DevourInstallMode $package $identity.Sid $true) -ceq 'Install') 'Explicit legacy-preserving first install was rejected.'
Reset-Fixture
Assert-Rejected { Get-DevourInstallMode $package $identity.Sid $true } 'requires a detected legacy NSIS'
Reset-Fixture
$script:existingService = [pscustomobject]@{ Name = 'DevourVpnAgent' }
Assert-True ((Get-DevourInstallMode $package $identity.Sid) -ceq 'Repair') 'Canonical service-only candidate cannot reach privileged ownership repair'
Reset-Fixture
$script:partialConfiguration = $true
Assert-True ((Get-DevourInstallMode $package $identity.Sid) -ceq 'Repair') 'Registry-only candidate cannot reach privileged ownership repair'
Reset-Fixture
$script:serviceQueryFails = $true
Assert-Rejected { Get-DevourInstallMode $package $identity.Sid } 'query denied'
Reset-Fixture
Set-ExistingFixture
Assert-True ((Get-DevourInstallMode $package $identity.Sid) -ceq 'Upgrade') 'An exact existing Devour installation was not recognized as upgrade.'
$layout=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'tests/fixtures/w1/legacy-parent-layout.json'))|ConvertFrom-Json
foreach($version in $layout.legacyVersions){
    Set-ExistingFixture
    $script:installedService.ImagePath='"'+(Join-Path $env:ProgramData 'Devour\VpnAgent\DevourVpnAgent.exe')+'"'
    $script:installedConfiguration.IdentityDirectory=Join-Path $env:ProgramData 'Devour\VpnAgent\identity'
    Assert-True ((Get-DevourInstallMode $package $identity.Sid) -ceq 'Upgrade') ('REAL-derived legacy layout did not reach relocation: '+$version)
    $script:installedConfiguration.IdentityDirectory=Join-Path $env:ProgramData 'DevourAgent\identity'
    Assert-Rejected {Get-DevourInstallMode $package $identity.Sid} 'differs from this package'
}
Set-ExistingFixture
$script:installedConfiguration.EnableOpenVpn = 0
Assert-True ((Get-DevourInstallMode $package $identity.Sid) -ceq 'Upgrade') 'An existing WireGuard-only Devour installation was not recognized as upgrade.'
foreach($name in @('EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality')){$script:installedConfiguration.PSObject.Properties.Remove($name)}
Assert-True ((Get-DevourInstallMode $package $identity.Sid) -ceq 'Upgrade') 'A canonical older tuple cannot omit optional engine flags that did not exist yet'
Set-ExistingFixture
$script:installedConfiguration.EnableOpenVpn=0
$script:legacy = $true
Assert-True ((Get-DevourInstallMode $package $identity.Sid $true) -ceq 'Upgrade') 'Explicit legacy-preserving WG-only update was rejected.'
$script:installedConfiguration.EnableOpenVpn = 1
Assert-Rejected { Get-DevourInstallMode $package $identity.Sid $true } 'differs from this package'
foreach ($mutation in @(
    { $script:installedService.ImagePath = '"C:\Other\agent.exe"' },
    { $script:installedService.ObjectName = 'LocalService' },
    { $script:installedConfiguration.AllowedClientSid = 'S-1-5-32-544' },
    { $script:installedConfiguration.WireGuardAdapterGuid[0] = 0 },
    { $script:installedConfiguration.EnableHysteria2 = 2 },
    { $script:installedConfiguration.EnableXrayReality = 2 },
    { $script:installedConfiguration.IdentityDirectory = 'C:\Other\identity' }
)) {
    Reset-Fixture
    Set-ExistingFixture
    & $mutation
    Assert-Rejected { Get-DevourInstallMode $package $identity.Sid } 'differs from this package'
}
Write-Host 'PASS exact existing Devour is upgradeable; NSIS, partial and mismatched installations fail closed'
Reset-Fixture;Set-ExistingFixture
$retainedSid=$script:installedConfiguration.AllowedClientSid
Assert-True ((Get-DevourInstallMode $package 'S-1-5-21-1-2-3-500') -ceq 'Upgrade' -and $script:installedConfiguration.AllowedClientSid -ceq $retainedSid) 'A different installing administrator changed or invalidated the retained app user.'

# Invoke only the coordinator with every external operation mocked. Package
# validation and compatibility checks must precede both UAC and provisioning.
function Get-DevourInstallerIdentity { $script:operations += 'identity'; return $script:identity }
function Read-DevourInstallPackage { param([string] $Root); $script:operations += 'package'; return $script:fixturePackage }
function Try-DevourPreparedPackageResume { param($Package,[string]$Sid) return $false }
function Invoke-DevourElevation {
    param([string] $ScriptPath, [string] $Root, [string] $Sid,
          [bool] $PreserveLegacyOpenVpn = $false, [bool]$WireGuardOnly=$false,
          [bool]$EnableExistingOpenVpn=$false, [string]$OpenVpnSetupFailureHex='')
    if($script:legacy){Assert-True ($OpenVpnSetupFailureHex -cmatch '^[a-f0-9]+$' -and -not $EnableExistingOpenVpn) 'Legacy optional failure did not survive UAC.'}
    $script:operations += ('elevate:' + $Sid + $(if ($PreserveLegacyOpenVpn) { ':preserve' } else { '' }))
}
function Invoke-DevourProvision {
    param($Package, [string] $Sid)
    Assert-True ($Package.Arguments.AdapterGuid -ceq 'e436b30d-28e0-5c4e-8420-d0383a726bf1') 'Provisioning did not receive the compiled GUID.'
    $script:operations += ('provision:' + $Sid)
}
$script:fixturePackage = $package
Reset-Fixture
Assert-Rejected { Invoke-DevourInstall 'C:\Package' '' $false 'C:\Package\install-devour.ps1' } 'RB_INSTALL_NOT_ACKNOWLEDGED'
Assert-True ($operations.Count -eq 0) 'An unacknowledged request performed preflight or mutation.'
Invoke-DevourInstall 'C:\Package' '' $true 'C:\Package\install-devour.ps1'
Assert-True (($operations -join ',') -ceq 'identity,package,elevate:S-1-5-21-100-200-300-1001') 'The unelevated flow did not capture the intended user before UAC.'
Reset-Fixture
$script:identity.Elevated = $true
Assert-Rejected { Invoke-DevourInstall 'C:\Package' '' $true 'C:\Package\install-devour.ps1' } 'RB_TARGET_USER_REQUIRED'
Assert-True (($operations -join ',') -ceq 'identity') 'An ambiguous elevated user reached provisioning.'
Reset-Fixture
$script:identity.Elevated = $true
$script:identity.Sid = 'S-1-5-21-1-2-3-500'
Invoke-DevourInstall 'C:\Package' 'S-1-5-21-100-200-300-1001' $true 'C:\Package\install-devour.ps1'
Assert-True (($operations -join ',') -ceq 'identity,package,provision:S-1-5-21-100-200-300-1001') 'Elevated provisioning substituted the UAC administrator.'
Reset-Fixture
Set-ExistingFixture
$script:identity.Elevated = $true
Invoke-DevourInstall 'C:\Package' $identity.Sid $true 'C:\Package\install-devour.ps1'
Assert-True (($operations -join ',') -ceq 'identity,package,provision:S-1-5-21-100-200-300-1001') 'A matching existing install did not reach upgrade provisioning.'
Assert-True ($script:fixturePackage.Arguments.EnableXrayReality -eq $true) 'An upgrade from disabled Xray did not enable VLESS.'
Assert-True ($script:fixturePackage.Arguments.EnableHysteria2 -eq $true) 'An upgrade from disabled Hysteria2 did not enable Hysteria2.'
Assert-True ($script:fixturePackage.Arguments.EnableAmneziaWireGuard -eq $true) 'An upgrade from disabled AmneziaWG did not enable the bundled engine.'
Reset-Fixture
Set-ExistingFixture
$script:identity.Elevated=$true
Invoke-DevourInstall 'C:\Package' $identity.Sid $true 'C:\Package\install-devour.ps1' -DeferInstallSuccess $true -SetupLaunchesApp $true
Assert-True ($script:fixturePackage.Arguments.DeferTransactionCommit -eq $true) 'MSI deferred provisioning can retire the old tuple before MSI commits'
Assert-True ($script:fixturePackage.Arguments.SetupLaunchesApp -eq $true) 'Prepared resume lost Setup launch ownership and can double-launch the app'
Reset-Fixture
$script:existingService=[pscustomobject]@{Name='DevourVpnAgent'}
$script:identity.Elevated=$true
Invoke-DevourInstall 'C:\Package' $identity.Sid $true 'C:\Package\install-devour.ps1'
Assert-True ($script:fixturePackage.Arguments.RepairOwnedPartialTuple -eq $true) 'Service-only repair did not reach the privileged ownership validator'
Reset-Fixture
$script:legacy = $true
Invoke-DevourInstall 'C:\Package' '' $true 'C:\Package\install-devour.ps1'
Assert-True (($operations -join ',') -ceq 'identity,package,elevate:S-1-5-21-100-200-300-1001') 'Legacy OpenVPN prevented core installation.'
Assert-True ($script:fixturePackage.Arguments.EnableOpenVpn -eq $false -and $script:fixturePackage.Arguments.OpenVpnSetupFailureHex) 'Legacy OpenVPN did not retain its component reason.'
Reset-Fixture
$script:legacy = $true
Invoke-DevourInstall 'C:\Package' '' $true 'C:\Package\install-devour.ps1' $true
Assert-True (($operations -join ',') -ceq 'identity,package,elevate:S-1-5-21-100-200-300-1001') 'Legacy optional stage did not survive the UAC handoff.'
Assert-True ($script:fixturePackage.Arguments.EnableOpenVpn -eq $false) 'Legacy-preserving stage would install the OpenVPN MSI.'
Reset-Fixture
$script:fixturePackage.Arguments.EnableOpenVpn = $true
$script:legacy = $true
$script:identity.Elevated = $true
Invoke-DevourInstall 'C:\Package' $identity.Sid $true 'C:\Package\install-devour.ps1' $true
Assert-True (($operations -join ',') -ceq 'identity,package,provision:S-1-5-21-100-200-300-1001') 'Elevated legacy-preserving stage did not provision the agent.'
Assert-True ($script:fixturePackage.Arguments.EnableOpenVpn -eq $false) 'Elevated legacy-preserving stage would install the OpenVPN MSI.'
# Execute the real WireGuardOnly coordinator branch against the same local-
# account full-install fixture, not just the authored command text.
Reset-Fixture
$script:identity.Elevated=$true
Invoke-DevourInstall 'C:\Package' $identity.Sid $true 'C:\Package\install-devour.ps1' $false $true
Assert-True ($fixturePackage.Arguments.EnableOpenVpn -eq $false -and $fixturePackage.Arguments.RequireExistingOpenVpnRuntime -eq $true) 'Clean MSI/WG-only unexpectedly installs OpenVPN.'
Reset-Fixture
Set-ExistingFixture
$script:identity.Elevated=$true
$script:installedConfiguration.EnableOpenVpn=1
Invoke-DevourInstall 'C:\Package' $identity.Sid $true 'C:\Package\install-devour.ps1' $false $true
Assert-True ($fixturePackage.Arguments.EnableOpenVpn -eq $true -and $fixturePackage.Arguments.RequireExistingOpenVpnRuntime -eq $true) 'Old full local-account MSI update lost retained OpenVPN or permits nested install.'
Assert-True ($fixturePackage.Arguments.EnableXrayReality -eq $true) 'The MSI upgrade lost enabled VLESS.'
Assert-True ($fixturePackage.Arguments.EnableHysteria2 -eq $true) 'The MSI upgrade lost enabled Hysteria2.'
Assert-True ($fixturePackage.Arguments.EnableAmneziaWireGuard -eq $true) 'The MSI upgrade retained the old disabled AmneziaWG flag.'
Reset-Fixture
$script:legacy=$true;$script:identity.Elevated=$true
Invoke-DevourInstall 'C:\Package' $identity.Sid $true 'C:\Package\install-devour.ps1' $false $true
Assert-True ($fixturePackage.Arguments.EnableOpenVpn -eq $false) 'NSIS WG-only touched the legacy OpenVPN product.'
# Actual legacy upgrade shape: old private namespace, bundled engines disabled,
# and a foreign OpenVPN retained through the optional-component boundary.
Reset-Fixture
Set-ExistingFixture
$script:legacy=$true;$script:identity.Elevated=$true
$script:installedConfiguration.EnableOpenVpn=0
$script:installedConfiguration.IdentityDirectory=Join-Path $env:ProgramData 'Devour\VpnAgent\identity'
$script:installedService.ImagePath='"'+(Join-Path $env:ProgramData 'Devour\VpnAgent\DevourVpnAgent.exe')+'"'
$fixturePackage.Arguments.EnableAmneziaWireGuard=$true
$fixturePackage.Arguments.EnableHysteria2=$true
$fixturePackage.Arguments.EnableXrayReality=$true
Invoke-DevourInstall 'C:\Package' $identity.Sid $true 'C:\Package\install-devour.ps1' $false $true
Assert-True ($fixturePackage.Arguments.EnableAmneziaWireGuard -eq $true -and
    $fixturePackage.Arguments.EnableHysteria2 -eq $true -and
    $fixturePackage.Arguments.EnableXrayReality -eq $true) 'A legacy WG-only upgrade did not enable every bundled engine.'
Assert-True ($fixturePackage.Arguments.EnableOpenVpn -eq $false -and
    $fixturePackage.Arguments.OpenVpnSetupFailureHex) 'A legacy upgrade lost the optional foreign OpenVPN refusal.'
Write-Host 'PASS coordinator preserves user identity, acknowledgement and pre-mutation gates'

$provisionBody = $definitions['Invoke-DevourProvision']
Assert-True ($provisionBody.Contains('$arguments.ClientSid = $Sid') -and $provisionBody.Contains('& $Package.Provision @arguments')) 'Wrapper no longer delegates explicit SID to the existing provisioner.'
$registryBody = $definitions['Test-DevourLegacyOpenVpn']
Assert-True ($registryBody.Contains('Registry64') -and $registryBody.Contains('DoNotExpandEnvironmentNames') -and
    $registryBody.Contains("OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenVPN', `$false)")) 'NSIS check changed from the exact read-only 64-bit uninstall key.'
Assert-True ($ast.Extent.Text -notmatch '(?im)^\s*(Remove-Item|New-Service|Set-Service|Stop-Service|Start-Service|Invoke-WebRequest|Invoke-RestMethod|msiexec)(\s|$)') 'Bootstrap duplicates a privileged installer operation.'
Write-Host 'PASS bootstrap contains no remote install, uninstall or duplicate privileged lifecycle'
Write-Host 'Windows install bootstrap tests passed (9 groups; no installation or native mutation executed).'
& {
    # Exercise the actual streaming bootstrap helper without a hash cmdlet or
    # module autoload. Only this test's fresh temporary file is written.
    . ([scriptblock]::Create($definitions['Get-DevourPackageFileHash']))
    function Get-FileHash {throw 'Hash module must not be needed by bootstrap'}
    $path=Join-Path ([IO.Path]::GetTempPath()) ('devour-wrapper-sha-'+[Guid]::NewGuid().ToString('N')+'.tmp')
    try {
        [IO.File]::WriteAllBytes($path,[Text.Encoding]::ASCII.GetBytes('abc'))
        $observed=Get-DevourPackageFileHash -LiteralPath $path -Algorithm SHA256
        Assert-True ($observed.Hash -ceq 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad') 'Bootstrap hash depends on module autoload or returned different bytes'
    }finally{[IO.File]::Delete($path)}
}
