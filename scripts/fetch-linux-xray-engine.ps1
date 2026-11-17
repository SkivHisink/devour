[CmdletBinding()]
param(
    [ValidateSet('amd64', 'arm64')]
    [string]$Architecture = 'amd64',
    [string]$OutputDirectory = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = "out/.codex-tmp/xray-candidate/linux-$Architecture"
}

# RXRL0002: build the stable Xray source with the reviewed dependency overlay;
# the common builder verifies ELF identity and emits an exact provenance bundle.
& (Join-Path $PSScriptRoot 'build-xray-engine.ps1') `
    -Platform linux `
    -Architecture $Architecture `
    -OutputDirectory $OutputDirectory
if ($LASTEXITCODE -ne 0) {
    throw 'RXRL0002 Xray Linux build failed.'
}
