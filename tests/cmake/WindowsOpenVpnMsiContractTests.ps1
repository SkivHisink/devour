[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $InstallerPath,
    [Parameter(Mandatory = $true)][string] $SourceDirectory
)

# Read-only MSI database inspection. This never installs, extracts, loads a
# custom-action DLL, creates an adapter or opens a driver/service handle.
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
function Get-TestFileSha256 {
    param([Parameter(Mandatory = $true)][string] $LiteralPath)
    $stream = [IO.File]::OpenRead($LiteralPath)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            return ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant()
        } finally { $sha.Dispose() }
    } finally { $stream.Dispose() }
}$path = (Resolve-Path -LiteralPath $InstallerPath).Path
if ([IO.Path]::GetFileName($path) -cne 'OpenVPN-2.7.5-I001-amd64.msi') {
    throw 'This read-only test accepts only the pinned OpenVPN MSI filename.'
}
$expectedHash = '20a9b2831cc3be26c250caf60891c230f3bf3e1e7bd6e17b4e182f166026377a'
if ((Get-Item -LiteralPath $path).Length -ne 5865472 -or
    (Get-TestFileSha256 -LiteralPath $path) -cne $expectedHash) {
    throw 'OpenVPN MSI does not match the unchanged engine artifact pin.'
}
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $null
$view = $null
try {
    $database = $installer.OpenDatabase($path, 0)
    $view = $database.OpenView('SELECT `Feature` FROM `Feature`')
    $view.Execute()
    $features = @()
    while ($record = $view.Fetch()) { $features += $record.StringData(1) }
    $view.Close()
    foreach ($required in @('OpenVPN', 'Drivers.OvpnDco', 'Drivers.TAPWindows6')) {
        if ($required -cnotin $features) { throw "Pinned MSI lost feature $required." }
    }
    $view = $database.OpenView('SELECT `Property`, `Value` FROM `Property`')
    $view.Execute()
    $properties = @{}
    while ($record = $view.Fetch()) { $properties[$record.StringData(1)] = $record.StringData(2) }
    $view.Close()
    if ($properties['tap0901_Version'] -cne '9.27.0' -or
        $properties['tap0901_InstallerHash'] -cne '45E855461F5D1BE28A2F88416603070BD1778055ABDD06834AE58E97B7DDF53C') {
        throw 'Pinned MSI embedded TAP-Windows6 package identity changed.'
    }
    $view = $database.OpenView('SELECT `Property`, `Signature_` FROM `AppSearch`')
    $view.Execute()
    $legacySearch = $false
    while ($record = $view.Fetch()) {
        if ($record.StringData(1) -ceq 'NSIS_OPENVPN' -and
            $record.StringData(2) -ceq 'nsis.reg.path') { $legacySearch = $true }
    }
    $view.Close()
    $view = $database.OpenView('SELECT `Signature_`, `Root`, `Key`, `Name`, `Type` FROM `RegLocator`')
    $view.Execute()
    $legacyLocator = $false
    while ($record = $view.Fetch()) {
        if ($record.StringData(1) -ceq 'nsis.reg.path' -and $record.IntegerData(2) -eq 2 -and
            $record.StringData(3) -ceq 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenVPN' -and
            $record.StringData(4) -ceq 'UninstallString' -and $record.IntegerData(5) -eq 17) {
            $legacyLocator = $true
        }
    }
    $view.Close()
    if (-not $legacySearch -or -not $legacyLocator) { throw 'MSI legacy NSIS preflight registry contract changed.' }
    $view = $database.OpenView('SELECT `Name`, `Data` FROM `Binary`')
    $view.Execute()
    $tapPackagePresent = $false
    while ($record = $view.Fetch()) {
        if ($record.StringData(1) -ceq 'installer.dll.8D9A59BA_33C1_4CA0_96AF_E7F728DEC8D7' -and
            $record.DataSize(2) -gt 0) { $tapPackagePresent = $true }
    }
    $view.Close()
    if (-not $tapPackagePresent) { throw 'Pinned MSI does not contain the TAP driver package.' }
} finally {
    foreach ($value in @($view, $database, $installer)) {
        if ($null -ne $value -and [Runtime.InteropServices.Marshal]::IsComObject($value)) {
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($value)
        }
    }
}
$provision = Get-Content -LiteralPath (Join-Path $SourceDirectory 'scripts/provision-agent.ps1') -Raw
$fetch = Get-Content -LiteralPath (Join-Path $SourceDirectory 'scripts/fetch-windows-openvpn-engine.ps1') -Raw
$verify = Get-Content -LiteralPath (Join-Path $SourceDirectory 'scripts/verify-windows-desktop.ps1') -Raw
$pins = Get-Content -LiteralPath (Join-Path $SourceDirectory 'cmake/ProtocolEnginePins.cmake') -Raw
foreach ($source in @($provision, $fetch, $verify)) {
    if (-not $source.Contains('OpenVPN,Drivers.OvpnDco,Drivers.TAPWindows6') -or
        -not $source.Contains('tapDriverVersion') -or -not $source.Contains('9.27.0.0')) {
        throw 'Provisioning, fetch and package metadata disagree about the TAP contract.'
    }
}
if (-not $pins.Contains('set(DEVOUR_OPENVPN_WINDOWS_TAP_DRIVER_VERSION "9.27.0.0")')) {
    throw 'Shared engine pins lost the driver version defined by upstream tap-windows6/9.27.0/version.m4.'
}
if (-not $provision.Contains('[Microsoft.Win32.RegistryView]::Registry64') -or
    -not $provision.Contains('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenVPN')) {
    throw 'Installer preflight does not match the MSI legacy NSIS registry view/key.'
}
Write-Output 'Pinned MSI SHA256, embedded TAP-Windows6 9.27.0 payload, driver 9.27.0.0 source contract, DCO/TAP feature selection and legacy NSIS preflight PASS. No installation/extraction/native driver operations executed.'
