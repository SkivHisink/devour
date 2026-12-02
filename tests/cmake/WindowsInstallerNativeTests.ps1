param(
    [Parameter(Mandatory)][string]$SourceRoot,
    [Parameter(Mandatory)][string]$HelperDirectory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $SourceRoot 'tests/helpers/WindowsInstallerNativeFixture.ps1')
$assembly = Import-DevourInstallerNativeFixture $HelperDirectory
foreach ($type in @('DevourIndividualUserNative', 'DevourInstallLogNative', 'DevourInstallerProcess',
    'DevourOwnedServiceConfiguration', 'DevourPrivilegedPathNative', 'DevourServiceStatusReadOnly',
    'DevourSignInCleanupNative')) {
    [void]$assembly.GetType($type, $true)
}
$sid = 'S-1-5-21-101-202-303-1001'
if (-not [DevourPrivilegedPathNative]::VerifyKernelQueryDescriptor("D:(A;;0x1000;;;$sid)", [string[]]@($sid), 0x1000) -or
    [DevourPrivilegedPathNative]::VerifyKernelQueryDescriptor('D:(A;;FA;;;BA)', [string[]]@($sid), 0x1000)) {
    throw 'Pinned native helper did not distinguish individual process-query access from administrator-only access'
}
Write-Output 'Pinned native installer assembly, public helper types and pure descriptor checks PASS'
