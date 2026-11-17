[CmdletBinding()]
param(
    [ValidateSet('amd64', 'arm64')]
    [string] $Architecture = 'amd64',

    [string] $OutputDirectory = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory =
        "out/.codex-tmp/hysteria-candidate/linux-$Architecture"
}

# Compatibility entry point retained for existing operator and CI commands.
# The canonical builder replaces the vulnerable upstream compress dependency,
# proves reproducibility, and audits openpgp symbol reachability.
& (Join-Path $PSScriptRoot 'build-hysteria-engine.ps1') `
    -Platform linux `
    -Architecture $Architecture `
    -OutputDirectory $OutputDirectory
if ($LASTEXITCODE -ne 0) {
    throw 'Canonical Linux Hysteria2 source build failed.'
}
