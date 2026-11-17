[CmdletBinding()]
param([Parameter(Mandatory = $true)][string] $SourceDirectory)

. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$sourcePath = Join-Path $SourceDirectory 'scripts/provision-agent.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $sourcePath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw 'Provisioning script has PowerShell parse errors.' }

# Load only adapter functions. Never execute the top-level provisioning script,
# native utilities, registry operations, elevation checks or network cmdlets.
$functionNames = @('ConvertTo-DevourAdapterGuid', 'Test-DevourOpenVpnAdapterComponent', 'Get-OpenVpnAdapterRecords', 'Get-OpenVpnOwnershipValueName', 'Get-OpenVpnAdapterDriverContract',
    'Get-OwnedOpenVpnAdapterGuid', 'Assert-OpenVpnAdapterIdentity', 'Assert-OpenVpnLanDhcp',
    'Ensure-OpenVpnAdapter', 'Ensure-OpenVpnAdapters',
    'Remove-OpenVpnAdapter', 'Remove-OpenVpnAdapters', 'Invoke-Uninstall', 'Assert-OpenVpnInstallCompatibility',
    'Stop-DevourServicesAndWait', 'Stop-DevourServiceAndWait', 'Get-DevourServiceState',
    'Disable-AgentServiceStart', 'Invoke-DevourUninstallProtectionCleanup',
    'Save-DevourUninstalledOpenVpnOwnership','Remove-DevourUninstalledOpenVpnOwnershipValue')
foreach ($name in $functionNames) {
    $node = $ast.Find({ param($item)
        $item -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $item.Name -ceq $name
    }, $false)
    if ($null -eq $node) { throw "Missing provisioning function $name." }
    . ([scriptblock]::Create($node.Extent.Text))
}
$OpenVpnInterfaceAlias = 'DevourOpenVPN'
$OpenVpnLanInterfaceAlias = 'DevourOpenVPNLAN'
$RegistryPath = 'HKLM:\TEST-ONLY\Devour'
$ServiceName = 'TEST-ONLY-Devour'
$AmneziaWireGuardServiceName = 'TEST-ONLY-AWG'
$AmneziaWireGuardReserveServiceName = 'TEST-ONLY-AWG-RESERVE'
$InstallRoot = 'C:\TEST-ONLY\installed'
$PinnedOpenVpnTapctlBytes = 46512
$PinnedOpenVpnTapDriverVersion = '9.27.0.0'
$PinnedOpenVpnTapctlSha256 = 'adee02ce2a8f19d0f0efc55048b2e0670b4def8b49ca2b930ee30da314961713'
$PinnedOpenVpnSignerThumbprint = '32BF9F103192726DAA416FEF348066E5F2D831CF'
$testTapctlPath = 'C:\TEST-ONLY\tapctl.exe'
function Get-DevourUninstallDeletionPlan { param($Configuration) return ,@() }

function Reset-Fixture {
    $Script:NamespacePlan = [pscustomobject]@{ LegacyPending = $false; LegacyRoot = 'C:\TEST-ONLY\legacy' }
    $script:namespaceProofCalls = 0
    $script:ownership = @{}
    $script:uninstalledOwnership = [ordered]@{}
    $script:records = @()
    $script:netAdapters = @()
    $script:operations = @()
    $script:registryExists = $false
    $script:toolExists = $true
    $script:pinValid = $true
    $script:failedCommand = ''
    $script:deleteLeavesAdapter = $false
    $script:createDriver = ''
    $script:invalidList = $false
    $script:agentServicePresent = $false
    $script:legacyNsis = $false
    $script:legacyReadFails = $false
    $script:dhcpEnabled = $true
    $script:dhcpEnableWorks = $true
    $script:nextGuid = 1
}
function Assert-True {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw $Message }
}
function Assert-Rejected {
    param([scriptblock] $Action, [string] $Pattern)
    $caught = $false
    try { & $Action } catch {
        $caught = $true
        if ($_.Exception.Message -notmatch $Pattern) { throw }
    }
    Assert-True $caught "Expected rejection: $Pattern"
}
function Add-FixtureAdapter {
    param([string] $Name, [bool] $Owned = $false, [string] $HardwareId = '')
    if (-not $HardwareId) { $HardwareId = if ($Name -ceq 'DevourOpenVPNLAN') { 'root\tap0901' } else { 'ovpn-dco' } }
    $driverVersion = if ($script:createDriver) { $script:createDriver } elseif ($HardwareId -match 'tap0901$') { '9.27.0.0' } else { '2.8.3.0' }
    $guid = '{' + $script:nextGuid.ToString('x8') + '-1111-4111-8111-111111111111}'
    $script:nextGuid += 1
    $script:records += [pscustomobject]@{ Guid = $guid; Name = $Name; HardwareId = $HardwareId }
    $script:netAdapters += [pscustomobject]@{ Name = $Name; ComponentID = $HardwareId
        DriverVersionString = $driverVersion; InterfaceGuid = ([Guid]$guid).ToString('B').ToUpperInvariant(); ifIndex = $script:nextGuid }
    if ($Owned) {
        $script:registryExists = $true
        $valueName = Get-OpenVpnOwnershipValueName -InterfaceAlias $Name
        $script:ownership[$valueName] = $guid
    }
    return $guid
}
function Test-Path {
    param([Alias('Path')][string] $LiteralPath, [string] $PathType)
    if ($LiteralPath -ceq (Join-Path $InstallRoot 'identity\awg-reserve')) { return $false }
    if ($LiteralPath -ceq $InstallRoot) { return $true }
    if ($LiteralPath -ceq (Join-Path $InstallRoot '.devour-agent-namespace-v1')) { return $true }
    if ($LiteralPath -ceq (Join-Path $InstallRoot '.openvpn-uninstalled-adapters-v1.json')) { return $script:uninstalledOwnership.Count -gt 0 }
    if ($LiteralPath -ceq $RegistryPath) { return $script:registryExists }
    if ($LiteralPath.EndsWith('\tapctl.exe', [StringComparison]::OrdinalIgnoreCase)) {
        return $script:toolExists
    }
    throw 'Unexpected filesystem access in adapter test.'
}
function Get-ItemProperty {
    param([string] $LiteralPath, [string] $ErrorAction)
    Assert-True ($LiteralPath -ceq $RegistryPath) 'Unexpected registry read.'
    return [pscustomobject]$script:ownership
}
function New-Item {
    param([string] $Path, [switch] $Force)
    Assert-True ($Path -ceq $RegistryPath) 'Unexpected registry creation.'
    $script:registryExists = $true
}
function New-ItemProperty {
    param([string] $LiteralPath, [string] $Name, [string] $PropertyType,
        [string] $Value, [switch] $Force)
    Assert-True ($LiteralPath -ceq $RegistryPath) 'Unexpected registry write.'
    Assert-True ($PropertyType -ceq 'String') 'GUID ownership must be a string.'
    $script:operations += 'record:' + $Name
    $script:ownership[$Name] = $Value
}
function Remove-ItemProperty {
    param([string] $LiteralPath, [string] $Name, [string] $ErrorAction)
    Assert-True ($LiteralPath -ceq $RegistryPath) 'Unexpected registry deletion.'
    $script:operations += 'forget:' + $Name
    $script:ownership.Remove($Name)
}
function Assert-Elevated { }
function Assert-DevourPrivilegedPathChain { param([string]$Path,[switch]$CreateDirectory) }
function Assert-DevourProtectedNamespace {
    param([string]$Root)
    Assert-True ($Root -ceq $InstallRoot) 'Namespace proof escaped the fake install root.'
    $script:namespaceProofCalls += 1
}
function Assert-DevourPrivilegedExecutable { param([string]$Path,[string]$ExpectedSha256)
    if (-not (Get-Variable PrivilegedPathHandles -Scope Script -ErrorAction SilentlyContinue)) { $Script:PrivilegedPathHandles=@() }
    $Script:PrivilegedPathHandles+= [IO.MemoryStream]::new()
}
function Get-FileHash { param([string]$LiteralPath,[string]$Algorithm) return [pscustomobject]@{Hash=('a'*64)} }
function Invoke-InstalledLegacyStandbyCleanupCommand { param([string]$Executable) Invoke-InstalledStandbyCleanupCommand -Executable $Executable }

function Invoke-InstalledStandbyCleanup { param([string] $Root,[switch]$ForUninstall); Assert-True ($Root -ceq $InstallRoot -and $ForUninstall) 'Unexpected standby cleanup root/mode.'; $script:operations += 'standby-cleanup' }
function Invoke-OwnedWfpCleanup { param([switch]$LegacyNamespace); $script:operations += 'wfp-cleanup' }
function Test-OpenVpnLegacyNsisInstallation {
    if ($script:legacyReadFails) { throw 'Test-only legacy registry read failure.' }
    return $script:legacyNsis
}
function Get-Service {
    param([string] $Name, [string] $ErrorAction)
    Assert-True ($Name -in @($ServiceName, $AmneziaWireGuardServiceName, $AmneziaWireGuardReserveServiceName)) 'Unexpected service query.'
    if ($script:agentServicePresent -and $Name -ceq $ServiceName) {
        $service=[pscustomobject]@{ Status = 'Running'; StartType = 'Automatic' }
        $service|Add-Member ScriptMethod Stop {throw 'Test-only service stop failure.'}
        return $service
    }
    return $null
}
function Set-Service { param([string] $Name, [string] $StartupType, [string] $ErrorAction) }
function Stop-Service {
    param([string] $Name, [switch] $Force, [string] $ErrorAction)
    Assert-True ($Name -ceq $ServiceName -and $ErrorAction -ceq 'Stop') 'Service stop must fail closed.'
    throw 'Test-only service stop failure.'
}
function sc.exe { throw 'Native service operations are forbidden in these tests.' }
# The process-exit barrier is covered by WindowsWfpUninstallTests.ps1.
function Assert-DevourOwnedServiceRegistration {
    param([string]$Root)
    Assert-True ($Root -ceq $InstallRoot -and $ServiceName -ceq 'TEST-ONLY-Devour' -and
        $AmneziaWireGuardServiceName -ceq 'TEST-ONLY-AWG' -and
        $AmneziaWireGuardReserveServiceName -ceq 'TEST-ONLY-AWG-RESERVE') 'Service admission escaped the synthetic product root.'
}
function Read-DevourUninstalledOpenVpnOwnership {
    # Isolated persisted-debt boundary: production Save/Remove and ownership
    # selection remain real; no product filesystem/private records are opened.
    $copy=[ordered]@{}
    foreach($entry in $script:uninstalledOwnership.GetEnumerator()){$copy[$entry.Key]=$entry.Value}
    return ,$copy
}
function Write-DevourUninstalledOpenVpnOwnership {
    param([Collections.IDictionary]$Ownership)
    $copy=[ordered]@{}
    foreach($entry in $Ownership.GetEnumerator()){
        Assert-True ($entry.Key -cin @('OpenVpnAdapterGuid','OpenVpnLanAdapterGuid') -and $entry.Value -cmatch '^\{[A-F0-9-]{36}\}$') 'Fixture debt lost the exact bounded adapter GUID shape.'
        $copy[$entry.Key]=$entry.Value
    }
    $script:uninstalledOwnership=$copy
}
function New-DevourRestrictedRegistryKey {
    param([string]$Path)
    New-Item -Path $Path -Force | Out-Null
}
function Get-InstallRootProcesses { param([string] $Root, [string[]] $ServiceNames) return @() }
function Get-ServiceProcesses { param([string[]] $ServiceNames) return @() }
function Wait-InstallRootProcessesExit { param([object[]] $Processes, [int] $TimeoutSeconds) }
function Remove-Item {
    param([Alias('LiteralPath')][string] $Path, [switch] $Recurse, [switch] $Force)
    Assert-True ($Path -ceq $RegistryPath) 'Uninstall removal escaped the fixed fixture principal.'
    foreach($entry in $script:ownership.GetEnumerator()){
        Assert-True ($script:uninstalledOwnership.Contains($entry.Key) -and $script:uninstalledOwnership[$entry.Key] -ceq $entry.Value) 'Uninstall lost pending adapter ownership before principal removal.'
    }
    $script:ownership.Clear()
    $script:registryExists = $false
    $script:operations += 'remove-registry'
}
function Invoke-DevourLegacyFirewallCleanup { }
function Wait-DevourPendingNativeCommands { }
function Remove-DevourOwnedSignInValues { }
function Invoke-DevourCommittedUninstallCleanup {
    param([object[]]$Services,[string[]]$DeletionFiles,[switch]$DeletionRefused)
    Assert-True (@($Services|Where-Object {$_}).Count -eq 0 -and $DeletionFiles.Count -eq 0 -and -not$DeletionRefused) 'Adapter fixture crossed an unexpected service/file cleanup boundary.'
    # Full committed cleanup is separately exercised by Installer092. This
    # boundary preserves its product principal-revocation contract and proves
    # that any pending GUID already has independent protected retry metadata.
    if($script:registryExists){Remove-Item -Path $RegistryPath -Recurse -Force}
}
function Set-RestrictedRegistryAcl {
    param([string] $Path)
    Assert-True ($Path -ceq $RegistryPath) 'Unexpected ACL change.'
    $script:operations += 'acl'
}
function Get-NetAdapter {
    param([switch] $IncludeHidden, [string] $Name, [string] $ErrorAction)
    Assert-True $IncludeHidden 'Hidden adapters must be included.'
    if ($Name) { return @($script:netAdapters | Where-Object { $_.Name -ieq $Name }) }
    return $script:netAdapters
}
function Get-NetIPInterface {
    param([int] $InterfaceIndex, [string] $AddressFamily, [string] $ErrorAction)
    $matching = @($script:netAdapters | Where-Object { $_.ifIndex -eq $InterfaceIndex })
    Assert-True ($matching.Count -eq 1 -and $matching[0].Name -ceq 'DevourOpenVPNLAN' -and $AddressFamily -ceq 'IPv4') 'DHCP read escaped the exact LAN IPv4 interface.'
    return [pscustomobject]@{ InterfaceAlias = $matching[0].Name; InterfaceIndex = $InterfaceIndex
        Dhcp = $(if ($script:dhcpEnabled) { 'Enabled' } else { 'Disabled' }) }
}
function Set-NetIPInterface {
    param([int] $InterfaceIndex, [string] $AddressFamily, [string] $Dhcp, [string] $ErrorAction)
    $matching = @($script:netAdapters | Where-Object { $_.ifIndex -eq $InterfaceIndex })
    Assert-True ($matching.Count -eq 1 -and $matching[0].Name -ceq 'DevourOpenVPNLAN' -and
        $AddressFamily -ceq 'IPv4' -and $Dhcp -ceq 'Enabled' -and
        $script:ownership.OpenVpnLanAdapterGuid -ceq ([Guid]$matching[0].InterfaceGuid).ToString('B').ToUpperInvariant()) 'DHCP write escaped recorded LAN ownership.'
    $script:operations += 'enable-lan-dhcp'
    if ($script:dhcpEnableWorks) { $script:dhcpEnabled = $true }
}
function Assert-PinnedOpenVpnFile {
    param([string] $Path, [long] $ExpectedBytes, [string] $ExpectedSha256,
        [string] $ExpectedSignerThumbprint)
    Assert-True ($ExpectedBytes -eq $PinnedOpenVpnTapctlBytes -and
        $ExpectedSha256 -ceq $PinnedOpenVpnTapctlSha256 -and
        $ExpectedSignerThumbprint -ceq $PinnedOpenVpnSignerThumbprint) 'Lost tool pin.'
    if (-not $script:pinValid) { throw 'Test-only tool pin rejection.' }
    $script:operations += 'pin'
}
function Invoke-OpenVpnTapctl {
    param([string] $TapctlPath, [string[]] $Arguments)
    Assert-True ($TapctlPath.EndsWith('\tapctl.exe')) 'Unexpected native tool path.'
    if ($script:failedCommand -ceq $Arguments[0]) { throw 'Test-only native command failure.' }
    switch -CaseSensitive ($Arguments[0]) {
        'list' {
            if ($script:invalidList) { return 'not an adapter record' }
            return @($script:records | ForEach-Object { $_.Guid + "`t" + $_.Name + "`t" + $_.HardwareId })
        }
        'create' {
            $expectedHardware = if ($Arguments[4] -ceq 'DevourOpenVPNLAN') { 'root\tap0901' } else { 'ovpn-dco' }
            Assert-True (($Arguments[1..3] -join '|') -ceq "--hwid|$expectedHardware|--name") 'Unsafe create arguments.'
            $script:operations += 'create:' + $Arguments[4]
            Add-FixtureAdapter -Name $Arguments[4] -HardwareId $Arguments[2] | Out-Null
        }
        'delete' {
            Assert-True ($Arguments.Count -eq 2) 'Deletion must target exactly one GUID.'
            $script:operations += 'delete:' + $Arguments[1]
            if (-not $script:deleteLeavesAdapter) {
                $script:records = @($script:records | Where-Object { $_.Guid -cne $Arguments[1] })
                $script:netAdapters = @($script:netAdapters | Where-Object {
                    ([Guid]$_.InterfaceGuid).ToString('B').ToUpperInvariant() -cne $Arguments[1]
                })
            }
        }
        default { throw 'Unrecognized native operation.' }
    }
}

$cases = [ordered]@{
    'fresh install creates two independent owned adapters' = {
        Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath
        Assert-True ($script:records.Count -eq 2 -and $script:ownership.Count -eq 2) 'Missing paired creation.'
        Assert-True ($script:ownership.OpenVpnAdapterGuid -cne $script:ownership.OpenVpnLanAdapterGuid) 'Shared GUID.'
        Assert-True ($script:records[0].HardwareId -ceq 'ovpn-dco' -and
            $script:records[1].HardwareId -ceq 'root\tap0901' -and
            $script:netAdapters[1].DriverVersionString -ceq '9.27.0.0') 'Lost primary DCO / LAN TAP role separation.'
        Assert-True (($script:operations -join '|') -ceq
            'acl|create:DevourOpenVPN|record:OpenVpnAdapterGuid|acl|create:DevourOpenVPNLAN|record:OpenVpnLanAdapterGuid') 'Wrong ownership/ACL order.'
    }
    'reinstall reuses both exact owned identities' = {
        $primary = Add-FixtureAdapter DevourOpenVPN $true
        $lan = Add-FixtureAdapter DevourOpenVPNLAN $true
        Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath
        Assert-True ($script:operations.Count -eq 0 -and $script:ownership.OpenVpnAdapterGuid -ceq $primary -and
            $script:ownership.OpenVpnLanAdapterGuid -ceq $lan) 'Reinstall changed identities.'
    }
    'recreate missing LAN only' = {
        $primary = Add-FixtureAdapter DevourOpenVPN $true
        $oldLan = Add-FixtureAdapter DevourOpenVPNLAN $true
        $script:records = @($script:records[0]); $script:netAdapters = @($script:netAdapters[0])
        Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath
        Assert-True ($script:ownership.OpenVpnAdapterGuid -ceq $primary -and
            $script:ownership.OpenVpnLanAdapterGuid -cne $oldLan) 'Recreation affected the primary identity.'
    }
    'unrecorded primary cannot be adopted' = {
        Add-FixtureAdapter DevourOpenVPN | Out-Null
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'Refusing to adopt'
        Assert-True ($script:ownership.Count -eq 0 -and $script:operations.Count -eq 0) 'Adopted legacy alias.'
    }
    'case-insensitive alias collision cannot be adopted' = {
        Add-FixtureAdapter devouropenvpn | Out-Null
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'Refusing to adopt'
    }
    'non-DCO collision cannot be adopted' = {
        Add-FixtureAdapter DevourOpenVPN $false 'foreign-device' | Out-Null
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'Refusing to adopt'
    }
    'hidden native collision cannot be adopted' = {
        Add-FixtureAdapter DevourOpenVPN | Out-Null
        $script:records = @()
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'Refusing to adopt'
    }
    'renamed owned GUID cannot be replaced' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        $script:records[0].Name = 'Renamed'
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'ownership does not match'
        Assert-True ($script:operations.Count -eq 0) 'Mutated renamed adapter.'
    }
    'owned native-only GUID cannot be replaced' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        $script:records = @(); $script:netAdapters[0].Name = 'Renamed'
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'Refusing to adopt'
    }
    'owned DCO adapter with the Windows four-part driver version is accepted' = {
        # Get-NetAdapter reports ovpn-dco 2.8.3 as '2.8.3.0'; a three-part
        # contract rejected every correct installation (0.3.42 field report).
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        Assert-True ($script:netAdapters[0].DriverVersionString -ceq '2.8.3.0') 'Fixture lost the Windows driver version form.'
        Add-FixtureAdapter DevourOpenVPNLAN $true | Out-Null
        Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath
        Assert-True ($script:operations.Count -eq 0) 'Mutated correct owned adapters.'
        $script:netAdapters[0].DriverVersionString = '2.8.3'
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'pinned ovpn-dco 2.8.3.0'
    }
    'owned driver drift rejects reinstall' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        $script:netAdapters[0].DriverVersionString = '99.0'
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'pinned ovpn-dco'
    }
    'owned native GUID drift rejects reinstall' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        $script:netAdapters[0].InterfaceGuid = [Guid]::NewGuid().ToString('B').ToUpperInvariant()
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'pinned ovpn-dco'
    }
    'duplicate adapter inventory rejects reinstall' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        $script:records += $script:records[0]
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'ownership does not match'
    }
    'malformed ownership rejects without mutation' = {
        $script:registryExists = $true; $script:ownership.OpenVpnLanAdapterGuid = 'not-a-guid'
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'RB_OPENVPN_ADAPTER_REFUSED'
        Assert-True ($script:operations.Count -eq 0) 'Mutated before paired ownership validation.'
    }
    'zero ownership rejects' = {
        $script:registryExists = $true; $script:ownership.OpenVpnAdapterGuid = [Guid]::Empty.ToString('B')
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'RB_OPENVPN_ADAPTER_REFUSED'
    }
    'same owned GUID for both roles rejects' = {
        $guid = Add-FixtureAdapter DevourOpenVPN $true
        $script:ownership.OpenVpnLanAdapterGuid = $guid
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'independent owned GUIDs'
        Assert-True ($script:operations.Count -eq 0) 'Mutated conflicting ownership.'
    }
    'unrecognized alias rejects' = {
        Assert-Rejected { Ensure-OpenVpnAdapter -TapctlPath $testTapctlPath -InterfaceAlias 'Ethernet' } 'Unrecognized'
    }
    'malformed inventory rejects' = {
        $script:invalidList = $true
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'invalid adapter identity'
    }
    'partial install retains first ownership for exact cleanup' = {
        Add-FixtureAdapter DevourOpenVPNLAN | Out-Null
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'Refusing to adopt'
        Assert-True ($script:ownership.Count -eq 1) 'Lost successful partial creation.'
        Remove-OpenVpnAdapters
        Assert-True ($script:ownership.Count -eq 0 -and $script:records.Count -eq 1 -and
            $script:records[0].Name -ceq 'DevourOpenVPNLAN') 'Partial cleanup deleted an unowned adapter.'
    }
    'post-create driver failure retains proven ownership' = {
        $script:createDriver = '99.0'
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'pinned ovpn-dco'
        Assert-True ($script:ownership.Count -eq 1) 'Lost created identity on validation failure.'
    }
    'uninstall deletes only both recorded exact GUIDs' = {
        $primary = Add-FixtureAdapter DevourOpenVPN $true
        $lan = Add-FixtureAdapter DevourOpenVPNLAN $true
        Add-FixtureAdapter 'ForeignOpenVPN' | Out-Null
        Remove-OpenVpnAdapters
        Assert-True ($script:records.Count -eq 1 -and $script:records[0].Name -ceq 'ForeignOpenVPN' -and
            $script:ownership.Count -eq 0) 'Uninstall lost ownership boundaries.'
        Assert-True (($script:operations -join '|') -ceq
            "pin|delete:$primary|forget:OpenVpnAdapterGuid|pin|delete:$lan|forget:OpenVpnLanAdapterGuid") 'Uninstall deletion order/pinning mismatch.'
    }
    'uninstall leaves unrecorded reserved aliases alone' = {
        Add-FixtureAdapter DevourOpenVPN | Out-Null
        Add-FixtureAdapter DevourOpenVPNLAN | Out-Null
        Remove-OpenVpnAdapters
        Assert-True ($script:records.Count -eq 2 -and $script:operations.Count -eq 0) 'Deleted unowned aliases.'
    }
    'uninstall missing owned GUID leaves replacement alias alone' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        $script:records = @(); $script:netAdapters = @()
        Add-FixtureAdapter DevourOpenVPN | Out-Null
        Remove-OpenVpnAdapters
        Assert-True ($script:records.Count -eq 1 -and $script:ownership.Count -eq 0 -and
            @($script:operations | Where-Object { $_ -like 'delete:*' }).Count -eq 0) 'Deleted foreign replacement.'
    }
    'uninstall refuses renamed recorded GUID' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        $script:records[0].Name = 'Renamed'
        Assert-Rejected { Remove-OpenVpnAdapters } 'ownership does not match'
        Assert-True ($script:ownership.Count -eq 1) 'Lost ownership on rename failure.'
    }
    'uninstall refuses driver drift' = {
        Add-FixtureAdapter DevourOpenVPNLAN $true | Out-Null
        $script:netAdapters[0].DriverVersionString = '99.0'
        Assert-Rejected { Remove-OpenVpnAdapters } 'pinned tap0901'
        Assert-True ($script:ownership.Count -eq 1) 'Lost ownership on driver failure.'
    }
    'uninstall retains ownership without tapctl' = {
        Add-FixtureAdapter DevourOpenVPNLAN $true | Out-Null
        $script:toolExists = $false
        Assert-Rejected { Remove-OpenVpnAdapters } 'Pinned tapctl is unavailable'
        Assert-True ($script:ownership.Count -eq 1) 'Lost ownership without tool.'
    }
    'uninstall retains ownership on pin failure' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        $script:pinValid = $false
        Assert-Rejected { Remove-OpenVpnAdapters } 'tool pin rejection'
        Assert-True ($script:ownership.Count -eq 1) 'Lost ownership on pin failure.'
    }
    'uninstall retains ownership on native deletion failure' = {
        Add-FixtureAdapter DevourOpenVPNLAN $true | Out-Null
        $script:failedCommand = 'delete'
        Assert-Rejected { Remove-OpenVpnAdapters } 'native command failure'
        Assert-True ($script:ownership.Count -eq 1) 'Lost ownership on delete failure.'
    }
    'uninstall verifies deletion before forgetting ownership' = {
        Add-FixtureAdapter DevourOpenVPNLAN $true | Out-Null
        $script:deleteLeavesAdapter = $true
        Assert-Rejected { Remove-OpenVpnAdapters } 'still present'
        Assert-True ($script:ownership.Count -eq 1) 'Forgot an adapter still present.'
    }
    'uninstall can resume after first deletion succeeded' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        Add-FixtureAdapter DevourOpenVPNLAN $true | Out-Null
        $script:netAdapters[1].DriverVersionString = '99.0'
        Assert-Rejected { Remove-OpenVpnAdapters } 'pinned tap0901'
        Assert-True ($script:ownership.Count -eq 1 -and $script:ownership.ContainsKey('OpenVpnLanAdapterGuid')) 'Lost pending LAN cleanup.'
        $script:netAdapters[0].DriverVersionString = '9.27.0.0'
        Remove-OpenVpnAdapters
        Assert-True ($script:ownership.Count -eq 0 -and $script:records.Count -eq 0) 'Exact retry failed.'
    }
    'uninstall entry point recovers ownership-only partial installation' = {
        Add-FixtureAdapter DevourOpenVPNLAN $true | Out-Null
        Invoke-Uninstall
        Assert-True (-not $script:registryExists -and $script:records.Count -eq 0) 'Ownership-only install did not clean up.'
        Assert-True ($script:namespaceProofCalls -eq 1) 'Uninstall omitted the protected namespace proof.'
    }
    'uninstall entry point retires principal and retains exact adapter debt on failure' = {
        $pendingLan=Add-FixtureAdapter DevourOpenVPNLAN $true
        $script:failedCommand = 'delete'
        Invoke-Uninstall
        Assert-True (-not$script:registryExists -and $script:ownership.Count -eq 0 -and $script:uninstalledOwnership.Count -eq 1 -and
            $script:uninstalledOwnership.OpenVpnLanAdapterGuid -ceq $pendingLan -and $script:records.Count -eq 1) 'Uninstall retained a principal or discarded the exact failed-adapter retry identity.'
        Assert-True ($script:operations -contains 'wfp-cleanup' -and $script:operations -contains 'remove-registry') 'Pending adapter cleanup stranded the guard or retained the removed-install principal.'
        $script:failedCommand = ''
        Invoke-Uninstall
        Assert-True (-not $script:registryExists -and $script:ownership.Count -eq 0 -and $script:records.Count -eq 0 -and $script:uninstalledOwnership.Count -eq 0) 'Exact adapter debt cleanup retry failed after principal and guard removal.'
    }
    'uninstall refuses adapter deletion if service cannot stop' = {
        Add-FixtureAdapter DevourOpenVPNLAN $true | Out-Null
        $script:agentServicePresent = $true
        Assert-Rejected { Invoke-Uninstall } 'service stop failure'
        Assert-True ($script:registryExists -and $script:ownership.Count -eq 1 -and
            ($script:operations -join '|') -ceq 'wfp-cleanup') 'Touched owned adapters, lost retry authority or skipped independent own-guard cleanup while the agent could still be running.'
    }
    'LAN rejects a DCO adapter even with a recorded GUID' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        Add-FixtureAdapter DevourOpenVPNLAN $true 'ovpn-dco' | Out-Null
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'ownership does not match'
        Assert-True ($script:operations.Count -eq 0) 'Silently converted an incompatible recorded driver.'
    }
    'primary rejects TAP even with a recorded GUID' = {
        Add-FixtureAdapter DevourOpenVPN $true 'root\tap0901' | Out-Null
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'ownership does not match'
        Assert-True ($script:operations.Count -eq 0) 'Weakened the primary DCO role.'
    }
    'LAN refuses legacy user TAP without ownership' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        Add-FixtureAdapter DevourOpenVPNLAN $false 'tap0901' | Out-Null
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'Refusing to adopt'
        Assert-True ($script:operations.Count -eq 0 -and $script:ownership.Count -eq 1) 'Adopted an unowned legacy TAP.'
    }
    'LAN recognizes legacy hardware spelling only with owned GUID and exact driver' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        Add-FixtureAdapter DevourOpenVPNLAN $true 'tap0901' | Out-Null
        Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath
        Assert-True ($script:operations.Count -eq 0) 'Recreated a proven owned TAP identity.'
    }
    'LAN rejects previous unpinned TAP driver version' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        Add-FixtureAdapter DevourOpenVPNLAN $true | Out-Null
        $script:netAdapters[1].DriverVersionString = '9.24.2.601'
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'pinned tap0901 9.27.0.0'
        Assert-True ($script:operations.Count -eq 0) 'Accepted an old third-party TAP driver.'
    }
    'legacy NSIS preflight rejects without touching either owned adapter' = {
        $primary = Add-FixtureAdapter DevourOpenVPN $true
        $lan = Add-FixtureAdapter DevourOpenVPNLAN $true
        $script:legacyNsis = $true
        Assert-Rejected { Assert-OpenVpnInstallCompatibility } 'Legacy NSIS OpenVPN detected'
        Assert-True ($script:operations.Count -eq 0 -and $script:ownership.Count -eq 2 -and
            $script:ownership.OpenVpnAdapterGuid -ceq $primary -and $script:ownership.OpenVpnLanAdapterGuid -ceq $lan) 'Legacy refusal changed the existing target state.'
    }
    'no legacy NSIS marker allows preflight without mutations' = {
        Assert-OpenVpnInstallCompatibility
        Assert-True ($script:operations.Count -eq 0) 'Read-only compatibility preflight mutated state.'
    }
    'legacy registry read failure remains fail closed' = {
        $script:legacyReadFails = $true
        Assert-Rejected { Assert-OpenVpnInstallCompatibility } 'legacy registry read failure'
        Assert-True ($script:operations.Count -eq 0) 'Preflight failure mutated state.'
    }
    'new owned LAN TAP enables DHCP and verifies readback' = {
        $script:dhcpEnabled = $false
        Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath
        Assert-True ($script:dhcpEnabled -and $script:operations[-1] -ceq 'enable-lan-dhcp') 'Fresh LAN TAP DHCP setup was skipped.'
    }
    'existing owned static LAN is refused without overwriting configuration' = {
        Add-FixtureAdapter DevourOpenVPN $true | Out-Null
        Add-FixtureAdapter DevourOpenVPNLAN $true | Out-Null
        $script:dhcpEnabled = $false
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'Existing owned LAN TAP adapter has DHCP disabled'
        Assert-True (-not $script:dhcpEnabled -and $script:operations.Count -eq 0) 'Existing static LAN configuration was overwritten.'
    }
    'DHCP enable readback failure retains created ownership' = {
        $script:dhcpEnabled = $false; $script:dhcpEnableWorks = $false
        Assert-Rejected { Ensure-OpenVpnAdapters -TapctlPath $testTapctlPath } 'LAN TAP DHCP readback failed'
        Assert-True ($script:ownership.Count -eq 2 -and -not $script:dhcpEnabled) 'Lost ownership on DHCP setup failure.'
    }
}
$passed = 0
foreach ($case in $cases.GetEnumerator()) {
    Reset-Fixture
    try { & $case.Value } catch { throw "Case '$($case.Key)' failed: $($_.Exception.Message)" }
    $passed += 1
}

# Execute only the manifest's data comparison, before MSI/driver operations.
# All its pin variables are literal AST values; no top-level code is invoked.
$pinAssignments = $ast.FindAll({ param($item)
    $item -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $item.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
    $item.Left.VariablePath.UserPath -like 'PinnedOpenVpn*'
}, $true)
foreach ($assignment in $pinAssignments) {
    $literal = $assignment.Right.Find({ param($item)
        $item -is [System.Management.Automation.Language.ConstantExpressionAst]
    }, $true)
    if (-not $literal -or $assignment.Right.Extent.Text.Trim() -cne $literal.Extent.Text.Trim()) {
        throw 'Test fixture refuses a nonliteral OpenVPN pin assignment.'
    }
    Set-Variable -Name $assignment.Left.VariablePath.UserPath -Value $literal.Value
}
$resolver = $ast.Find({ param($item)
    $item -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $item.Name -ceq 'Test-OpenVpnBundle'
}, $false)
$manifestAssignment = $resolver.Find({ param($item)
    $item -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $item.Left.Extent.Text -ceq '$expectedManifest'
}, $true)
$manifestComparison = $resolver.Find({ param($item)
    $item -is [System.Management.Automation.Language.ForEachStatementAst] -and
    $item.Condition.Extent.Text -ceq '$expectedManifest.GetEnumerator()'
}, $true)
if (-not $manifestAssignment -or -not $manifestComparison) { throw 'Manifest validation boundary missing.' }
. ([scriptblock]::Create($manifestAssignment.Extent.Text))
$compareManifest = [scriptblock]::Create($manifestComparison.Extent.Text)
$manifestCases = @(
    @{ Name = 'current DCO/TAP metadata'; Change = {}; Accepted = $true }
    @{ Name = 'old manifest without TAP version'; Change = { $fixture.Remove('tapDriverVersion') }; Accepted = $false }
    @{ Name = 'old DCO-only features'; Change = { $fixture.installFeatures = 'OpenVPN,Drivers.OvpnDco' }; Accepted = $false }
    @{ Name = 'wrong TAP version'; Change = { $fixture.tapDriverVersion = '9.24.2.601' }; Accepted = $false }
)
foreach ($case in $manifestCases) {
    $fixture = [ordered]@{}
    foreach ($entry in $expectedManifest.GetEnumerator()) { $fixture[$entry.Key] = $entry.Value }
    & $case.Change
    $manifest = [pscustomobject]$fixture
    $accepted = $true
    try { & $compareManifest } catch {
        $accepted = $false
        if ($_.Exception.Message -notmatch 'OpenVPN ROVPN001 manifest field') { throw }
    }
    Assert-True ($accepted -eq $case.Accepted) "Manifest case failed: $($case.Name)"
}

# Integration guards do not execute either installer entry point.
$source = $ast.Extent.Text
$preflightPosition = $source.LastIndexOf('Assert-OpenVpnInstallCompatibility')
$firstInstallDirectory = $source.IndexOf('$identityDirectory = Join-Path $InstallRoot')
Assert-True ($preflightPosition -ge 0 -and $firstInstallDirectory -gt $preflightPosition) 'Legacy compatibility check must precede install state changes.'
$uninstall = $ast.Find({ param($item)
    $item -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $item.Name -ceq 'Invoke-Uninstall'
}, $false).Extent.Text
$saveDebtPosition=$uninstall.IndexOf('Save-DevourUninstalledOpenVpnOwnership')
$removeAdaptersPosition=$uninstall.IndexOf('Remove-OpenVpnAdapters')
$forwardCleanupPosition=$uninstall.LastIndexOf('Invoke-DevourCommittedUninstallCleanup')
Assert-True ($saveDebtPosition -ge 0 -and $removeAdaptersPosition -gt $saveDebtPosition -and
    $forwardCleanupPosition -gt $removeAdaptersPosition) 'Uninstall lost exact adapter debt before cleanup and forward principal retirement.'
$committedCleanup=$ast.Find({param($item)$item -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $item.Name -ceq 'Invoke-DevourCommittedUninstallCleanup'},$false).Extent.Text
$flushCleanupDebtPosition=$committedCleanup.IndexOf('Write-DevourPrivateBytes')
$removePrincipalPosition=$committedCleanup.IndexOf('Remove-Item -LiteralPath $RegistryPath')
Assert-True ($flushCleanupDebtPosition -ge 0 -and $removePrincipalPosition -gt $flushCleanupDebtPosition) 'Committed cleanup discarded principal authority before protected forward-cleanup debt flush.'
Assert-True ($source.Contains('Ensure-OpenVpnAdapters -TapctlPath $tapctlPath')) 'Engine resolver did not provision both adapters.'
Assert-True ($source.Contains('ADDLOCAL=OpenVPN,Drivers.OvpnDco,Drivers.TAPWindows6')) 'MSI invocation omitted the LAN TAP driver.'
Assert-True ($source.Contains('tapDriverVersion = $PinnedOpenVpnTapDriverVersion')) 'Manifest did not gate the TAP driver version.'
# Disabling OpenVPN removes the owned adapters only after the commit point.
Assert-True ($source.Contains("if (-not `$EnableOpenVpn -and -not `$Script:OpenVpnUnavailableReason -and (Test-Path `$RegistryPath)) {`n    Remove-DisabledOpenVpnAdapters") -or
    $source.Contains("if (-not `$EnableOpenVpn -and -not `$Script:OpenVpnUnavailableReason -and (Test-Path `$RegistryPath)) {`r`n    Remove-DisabledOpenVpnAdapters")) 'Disabling OpenVPN lost paired cleanup.'
$deferredRemoval = $ast.Find({ param($item)
    $item -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $item.Name -ceq 'Remove-DisabledOpenVpnAdapters'
}, $false).Extent.Text
Assert-True ($deferredRemoval.Contains('Remove-OpenVpnAdapters') -and $deferredRemoval.Contains('Write-Warning')) 'Deferred adapter removal must warn instead of failing the committed install.'
Write-Output "$passed/$($cases.Count) isolated OpenVPN provisioning cases and $($manifestCases.Count)/$($manifestCases.Count) manifest cases passed; integration guards passed. No live operations executed."
