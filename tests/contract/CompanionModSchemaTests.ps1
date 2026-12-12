#requires -Version 7.4
# PowerShell 7.4+ validates the draft 2020-12 schema with Test-Json.
$ErrorActionPreference = 'Stop'
$schema = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../../contracts/devour-companion-mod.schema.json')

function Assert-CompanionAsset([string]$Platform, [hashtable]$Asset, [bool]$Expected) {
    foreach ($version in 3, 4) {
        $manifest = @{
            schema = $version
            name = 'External fixture'
            version = '1.0.0'
            companion = @{ $Platform = $Asset }
        } | ConvertTo-Json -Depth 6 -Compress
        $accepted = Test-Json -Json $manifest -Schema $schema -ErrorAction SilentlyContinue
        if ($accepted -ne $Expected) {
            throw "Expected validation result $Expected for $manifest"
        }
    }
}

foreach ($platform in 'windows-x64', 'windows-arm64', 'linux-x64', 'linux-arm64', 'macos-x64', 'macos-arm64') {
    $asset = @{ tag = 'v1.0.0'; asset = 'fixture.exe'; sha256 = 'a' * 64 }
    Assert-CompanionAsset $platform $asset $true
    foreach ($field in 'asset', 'tag', 'sha256') {
        $incomplete = $asset.Clone()
        $incomplete.Remove($field)
        Assert-CompanionAsset $platform $incomplete $false
    }
    Assert-CompanionAsset $platform @{ asset = 'fixture.exe' } $false
    $asset.asset = 'fixture.bin'
    Assert-CompanionAsset $platform $asset ($platform -notlike 'windows-*')
    $asset.asset = 'fixture.ExE'
    Assert-CompanionAsset $platform $asset $true
    $asset.sha256 = 'too-short'
    Assert-CompanionAsset $platform $asset $false
}
