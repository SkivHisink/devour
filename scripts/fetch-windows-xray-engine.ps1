[CmdletBinding()]
param(
    [string]$OutputDirectory =
        'out/.codex-tmp/xray-engine/windows-x64'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Compatibility entry point. RXRY0004 never downloads the upstream release
# archive (it carries upstream's prebuilt xray.exe): xray.exe is built offline
# from the vendored third_party/xray-core tree with the reviewed Windows
# dependency overlay and bundled only with the official signed Wintun.
# -FlatOutput keeps the historical layout: xray.exe, its manifest, licenses
# and wintun.dll land directly in $OutputDirectory.
& (Join-Path $PSScriptRoot 'build-windows-engines-from-source.ps1') `
    -Engine xray `
    -FlatOutput `
    -OutputDirectory $OutputDirectory
if ($LASTEXITCODE -ne 0) {
    throw 'RXRY0004 Xray Windows source build failed.'
}
