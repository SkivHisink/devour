<#
.SYNOPSIS
Read-only gate for a locally supervised TrialStation OpenVPN migration.
.DESCRIPTION
Run from a physical Windows console after making an operator-controlled,
protected backup of the existing OpenVPN profiles and referenced credentials.
This script never opens those profiles, stops a VPN, invokes an installer, or
changes drivers. The old installer is recovery media, not an automatic rollback.
.EXAMPLE
.\check-trialstation-migration.ps1 -RecoveryInstallerPath 'C:\Recovery\openvpn-install-2.4.10-I601-Win10.exe' -BackupConfirmed -PhysicalConsoleConfirmed
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $RecoveryInstallerPath,
    [switch] $BackupConfirmed,
    [switch] $PhysicalConsoleConfirmed
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$expectedRecoveryHash = '83c987df1c2320001aef74fcd3d42de4b8ca7fda4f39b6f585357805a9d43a29'
$expectedRecoveryName = 'openvpn-install-2.4.10-I601-Win10.exe'

function Assert-TrialStationMigrationReadiness {
    param([string] $InstallerPath, [bool] $Backup, [bool] $Console)
    if (-not $Backup -or -not $Console) {
        throw 'A protected profile/credential backup and independent physical administrator console must be confirmed first.'
    }
    if (-not [Environment]::Is64BitProcess -or [Environment]::OSVersion.Platform -ne 'Win32NT') {
        throw 'Run from 64-bit Windows PowerShell at the local console.'
    }
    if ($InstallerPath -notmatch '^[A-Za-z]:[\\/]' -or $InstallerPath.IndexOf(':', 2) -ge 0) {
        throw 'Recovery media must be a local absolute file, not a network share or alternate data stream.'
    }
    $installer = [IO.Path]::GetFullPath($InstallerPath)
    if ([IO.Path]::GetFileName($installer) -cne $expectedRecoveryName) {
        throw 'The recovery installer filename does not match the TrialStation legacy release.'
    }
    $item = Get-Item -LiteralPath $installer -Force -ErrorAction Stop
    if ($item.PSIsContainer -or $item.Length -ne 5056752) {
        throw 'Recovery installer size differs from the verified official archive.'
    }
    $cursor = $installer
    while (-not [string]::IsNullOrEmpty($cursor)) {
        $ancestor = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
        if (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Recovery media path must not contain a junction or symbolic link.'
        }
        $parent = [IO.Directory]::GetParent($cursor)
        if ($null -eq $parent) { break }
        $cursor = $parent.FullName
    }
    if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedRecoveryHash) {
        throw 'Recovery installer SHA-256 differs from the verified official archive.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $installer
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.Subject -cnotmatch '(^|, )CN=OpenVPN Inc\.(,|$)') {
        throw 'Recovery installer does not have a valid OpenVPN Inc. Authenticode signature.'
    }

    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $legacy = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpenVPN', $false)
        if ($null -eq $legacy) { throw 'Expected TrialStation OpenVPN NSIS installation was not detected.' }
        try {
            $name = $legacy.GetValue('DisplayName', $null)
            $version = $legacy.GetValue('DisplayVersion', $null)
            $uninstall = $legacy.GetValue('UninstallString', $null,
                [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($name -cne 'OpenVPN 2.4.10-I601-Win10' -or
                ($null -ne $version -and $version -cne '2.4.10') -or
                $uninstall -isnot [string] -or [string]::IsNullOrWhiteSpace($uninstall)) {
                throw 'The installed legacy OpenVPN release differs from the expected TrialStation NSIS installation.'
            }
        } finally { $legacy.Dispose() }
    } finally { $base.Dispose() }

    if (@(Get-Process -Name openvpn -ErrorAction SilentlyContinue).Count -ne 0) {
        throw 'An OpenVPN tunnel is still running. Disconnect it locally before the NSIS-to-MSI transition.'
    }
    Write-Host 'Read-only migration gate passed. This has not tested backup restoration, removed NSIS, installed the new MSI, or proved dual-VPN connectivity.'
}

try {
    Assert-TrialStationMigrationReadiness -InstallerPath $RecoveryInstallerPath `
        -Backup $BackupConfirmed.IsPresent -Console $PhysicalConsoleConfirmed.IsPresent
} catch {
    Write-Error $_ -ErrorAction Continue
    exit 1
}
