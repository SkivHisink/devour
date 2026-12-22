[CmdletBinding()]
param([Parameter(Mandatory)][string]$SourceDirectory)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Expect([bool]$Condition, [string]$Message) {
    if (!$Condition) { throw $Message }
}

$builderPath = Join-Path $SourceDirectory 'scripts/build-windows-msi.ps1'
$builder = [Management.Automation.Language.Parser]::ParseFile($builderPath, [ref]$null, [ref]$null)
$verifier = $builder.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -ceq 'Assert-DevourMsiSelectiveFileTables'
}, $false)
Expect ($null -ne $verifier) 'The MSI selective file table verifier is missing.'
. ([scriptblock]::Create($verifier.Extent.Text))

function Get-MsiSingleField {
    param($Database, [string]$Query, [int]$FieldIndex, [switch]$Integer)
    if ($Query.Contains('InstallUISequence') -or $Query.Contains('InstallExecuteSequence')) {
        return $(if ($Query.Contains('CostInitialize')) { 800 } else { 449 })
    }
    if ($Query.Contains('CustomAction')) {
        return @(51, 'REINSTALLMODE', 'omus')[$FieldIndex - 1]
    }
    if ($Query.Contains('CM_FP_provision_agent.ps1') -and $Database.StaleScriptVersion) {
        return '0.7.0.0'
    }
    if ($Query.Contains('CM_FP_bin.devour_cli.exe') -and $Database.UnversionedCli) {
        return ''
    }
    return "$($Database.Version).0"
}
function Get-MsiRowCount { return 0 }

$scenario = @{Version = '0.7.0'; StaleScriptVersion = $false; UnversionedCli = $false}
$failed = @()
try {
    Assert-DevourMsiSelectiveFileTables $scenario $scenario.Version
    $scenario.Version = '0.7.1'
    Assert-DevourMsiSelectiveFileTables $scenario $scenario.Version
    $scenario.StaleScriptVersion = $true
    $refused = $false
    try { Assert-DevourMsiSelectiveFileTables $scenario $scenario.Version }
    catch { $refused = $_.Exception.Message -like '*provision_agent.ps1*' }
    Expect $refused 'The table verifier accepted a stale provisioning script on the second upgrade.'
    Write-Output 'PASS R3: both release versions accepted and stale script version refused.'
}
catch { $failed += "R3: $($_.Exception.Message)" }
try {
    $scenario.StaleScriptVersion = $false
    $scenario.UnversionedCli = $true
    $refused = $false
    try { Assert-DevourMsiSelectiveFileTables $scenario $scenario.Version }
    catch { $refused = $_.Exception.Message -like '*devour_cli.exe*' }
    Expect $refused 'The table verifier accepted an unversioned CLI.'
    Write-Output 'PASS C.4: unversioned CLI refused before publication.'
}
catch { $failed += "C.4: $($_.Exception.Message)" }
try {
    foreach ($name in @('Get-DevourOptionalMsiFileIds', 'Get-DevourMsiRepinPlan',
            'New-DevourOptionalMsiPatch', 'Assert-DevourMsiRepinTables')) {
        $definition = $builder.Find({
            param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
        }, $false)
        Expect ($null -ne $definition) "The MSI replacement policy '$name' is missing."
        . ([scriptblock]::Create($definition.Extent.Text))
    }
    $files = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
    $files.Add('bin/Devour.exe', @{sha256 = 'a' * 64})
    $files.Add('bin/engines/wireguard/wireguard.dll', @{sha256 = 'b' * 64})
    $files.Add('bin/engines/xray/xray.exe', @{sha256 = 'c' * 64})
    $files.Add('bin/engines/xray/geosite.dat', @{sha256 = 'd' * 64})
    $plan = Get-DevourMsiRepinPlan $SourceDirectory $files
    $wireGuard = $plan | Where-Object Relative -CEQ 'bin/engines/wireguard/wireguard.dll'
    Expect ($wireGuard.Sha256 -ceq ('b' * 64)) 'WireGuard replacement does not bind the exact payload digest.'
    $base = [IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/devour-desktop-shortcut-patch.xml'))
    [xml]$patch = New-DevourOptionalMsiPatch $base @($files.Keys) $plan
    $remove = @($patch.SelectNodes('/CPackWiXPatch/CPackWiXFragment/RemoveFile'))
    Expect ($remove.Count -eq 2) 'Replacement escaped the two present, explicitly pinned components.'
    $wgRemove = $remove | Where-Object Name -CEQ 'wireguard.dll'
    Expect ($wgRemove.ParentNode.Id -ceq 'CM_CP_bin.engines.wireguard.wireguard.dll' -and
        $wgRemove.On -ceq 'install' -and $wgRemove.Property -ceq 'DevourRepinWireGuardDirectory') `
        'WireGuard replacement lost its stable component, install-only condition, or private directory.'
    $binding = ($plan | ForEach-Object { "$($_.Name):$($_.Sha256)" }) -join ','
    $tables = @{pins = $binding; remove = $remove; late = $false; uninstall = $false}
    function Get-MsiProperty($Database, [string]$Property) {
        Expect ($Property -ceq 'DevourRepinPins') 'Unexpected MSI property lookup.'
        return $Database.pins
    }
    function Get-MsiSingleField($Database, [string]$Query, [int]$FieldIndex, [switch]$Integer) {
        if ($Query.Contains('InstallExecuteSequence')) {
            $action = [regex]::Match($Query, "'([A-Za-z]+)'").Groups[1].Value
            return @{DevourValidateCanonicalRoot = 450; CostInitialize = 800; InstallInitialize = 1500;
                RemoveFiles = $(if ($Database.late) { 4100 } else { 3500 }); InstallFiles = 4000}[$action]
        }
        $id = [regex]::Match($Query, "'([A-Za-z]+)'").Groups[1].Value
        $field = [regex]::Match($Query, '^SELECT .([A-Za-z_]+).').Groups[1].Value
        $row = $Database.remove | Where-Object Id -CEQ $id
        return @{
            FileName = $row.Name
            Component_ = $row.ParentNode.Id
            DirProperty = $row.Property
            InstallMode = $(if ($Database.uninstall) { 3 } else { 1 })
        }[$field]
    }
    Assert-DevourMsiRepinTables $tables $plan $binding
    foreach ($deviation in @('late','uninstall')) {
        $tables[$deviation] = $true
        $refused = $false
        try { Assert-DevourMsiRepinTables $tables $plan $binding }
        catch { $refused = $_.Exception.Message -like 'MSI *' }
        Expect $refused "Package verification accepted '$deviation' removal."
        $tables[$deviation] = $false
    }
    Write-Output 'PASS R4: precise, hash-bound install-only removal authored for pinned PE components.'
}
catch { $failed += "R4: $($_.Exception.Message)" }
try {
    # This package contains Xray, even on a fresh install, repair or upgrade
    # whose previous installation has no Xray leaf to replace.
    $xrayReplacement = $patch.SelectSingleNode('/CPackWiXPatch/CPackWiXFragment[@Id="CM_FP_bin.engines.xray.xray.exe"]')
    Expect ($null -ne $xrayReplacement -and $xrayReplacement.GetAttribute('Vital') -ceq 'no') `
        'An optional Xray copy error rolls back even when there was no old Xray engine to remove.'
    Write-Output 'PASS F6: a repin row does not make an optional copy failure fatal on every install.'
}
catch { $failed += "F6: $($_.Exception.Message)" }
if ($failed.Count -gt 0) { throw ($failed -join [Environment]::NewLine) }
