[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SourceDirectory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Require([bool]$Value,[string]$Message) { if(-not $Value){ throw $Message } }
function Source([string]$Path) { Get-Content -LiteralPath (Join-Path $SourceDirectory $Path) -Raw }
$setup=Source 'packaging/windows/DevourSetup.cpp'
$minimum=Source 'packaging/windows/WindowsMinimumBuild.h'
$verifier=Source 'src/agent/windows/WindowsUpdateVerifier.cpp'
$guard=Source 'packaging/windows/DevourMsiGuard.cpp'
$main=$setup.Substring($setup.IndexOf('int WINAPI wWinMain(',[StringComparison]::Ordinal))
$gate=$main.IndexOf('windowsBuildSupported(os)',[StringComparison]::Ordinal)
$elevation=$main.IndexOf('ShellExecuteExW(&execute)',[StringComparison]::Ordinal)
$staging=$main.IndexOf('ProtectedStage staging;', [StringComparison]::Ordinal)
Require ($gate -ge 0 -and $gate -lt $elevation -and $gate -lt $staging) 'C18 Setup gate must precede elevation and staging/MSI/service effects.'
$entry=$verifier.Substring($verifier.IndexOf('int runWindowsUpdateVerifier(',[StringComparison]::Ordinal))
$updateGate=$entry.IndexOf('windowsBuildSupported(',[StringComparison]::Ordinal)
Require ($updateGate -ge 0 -and $updateGate -lt $entry.IndexOf('protectedIdentityDirectory()',[StringComparison]::Ordinal)) 'C18 updater must gate before privileged state or service-stop paths.'
Require ($guard.Contains('RB_WINDOWS_VERSION_UNSUPPORTED') -and $guard.Contains('windowsBuildSupported(')) 'C18 direct MSI native gate is missing.'
# Explicit OS floor table for statically linked imports. This does not mistake
# exports on the build host for proof of compatibility with old Windows.
$importMinimum=@{GetInterfaceDnsSettings=19041;SetInterfaceDnsSettings=19041;FreeInterfaceDnsSettings=19041}
$ip=Source 'src/agent/windows/WindowsWireGuardIpHelperApi.cpp'
$floor=[regex]::Match($minimum,'minimumWindowsBuild\s*=\s*(\d+)U').Groups[1].Value
Require ([int]$floor -eq 19041) 'C18 supported Windows floor drifted from binding decision 7.'
foreach($name in $importMinimum.Keys){Require ($ip.Contains($name) -and [int]$floor -ge $importMinimum[$name]) "Unsupported static import floor: $name"}
Require ($minimum.Contains('GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetNtVersionNumbers")')) 'Kernel version query must remain a literal real-export lookup recognized by WindowsNativeEntryPointsTests.'
Require ($main.Contains('isElevated && explicitSid.empty() ? interactiveRecipientSid()') -and
    $setup.Contains('GetShellWindow()') -and $setup.Contains('setupNeedsElevation(argc == 3, isElevated)')) 'C16 recipient must come from the interactive desktop for already elevated Setup; a failed handoff cannot runas recursively.'
Require ($setup.Contains('DevourSetup-last-error.json') -and $setup.Contains('writeSetupRecordFile(setupRecordPath(stage, programData)') -and
    $setup.Contains('dynamic_cast<const SetupNativeFailure*>') -and $main.Contains('error == ERROR_CANCELLED')) 'C36 fallback record and distinct native/UAC codes are required.'
Require ($setup.Contains('readOpenVpnReceipt()') -and $setup.Contains('openVpnReceiptAuthorizesUpgrade(') -and
    $setup.Contains('MsiGetComponentPathExW(') -and $setup.Contains('MSIINSTALLCONTEXT_MACHINE') -and
    $main.IndexOf('openVpnReceiptAuthorizesUpgrade(',[StringComparison]::Ordinal) -lt $main.IndexOf('launchMsi(openVpn,',[StringComparison]::Ordinal) -and
    $main.IndexOf('writeOpenVpnReceipt(vendorIdentity)',[StringComparison]::Ordinal) -gt $main.IndexOf('runtimeReady(installed, true)',[StringComparison]::Ordinal)) 'C37 ownership must precede vendor MSI effects and be recorded only after verified actual installation.'
Write-Host 'PASS CL1 C16 recipient; C18 Setup/MSI/updater pre-stop floor and static imports; C36 pre-stage diagnostics; C37 protected vendor ownership ordering (source-only, no UAC/MSI/service operations)'
