[CmdletBinding()]
param(
    [string] $OutputDirectory =
        'out/.codex-tmp/hysteria-candidate/windows-amd64'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Compatibility entry point retained for existing operator and CI commands.
# Hysteria2 is no longer accepted as an upstream prebuilt or a Docker build:
# RHY20005 is built offline from the staged Windows source prepared by
# prepare-windows-engine-security-deps.py. The
# canonical builder proves two byte-identical builds and audits openpgp symbol
# reachability. -FlatOutput keeps the historical layout: hysteria.exe, its
# manifest and license land directly in $OutputDirectory.
& (Join-Path $PSScriptRoot 'build-windows-engines-from-source.ps1') `
    -Engine hysteria `
    -FlatOutput `
    -OutputDirectory $OutputDirectory
if ($LASTEXITCODE -ne 0) {
    throw 'Canonical Windows Hysteria2 source build failed.'
}
