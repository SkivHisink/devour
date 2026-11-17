[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.IO.Compression.FileSystem
$sourceRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$tokens = $null
$parseErrors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $sourceRoot 'scripts\build-windows-msi.ps1'),
    [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw 'MSI builder syntax is invalid.' }
foreach ($name in @('Get-WixFailureDiagnostics', 'Assert-WixStagePathLengths')) {
    $function = $tree.Find({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -ceq $name
    }, $true)
    if ($null -eq $function) { throw 'Required MSI helper is unavailable.' }
    # Load only the reviewed helper declaration, never the MSI entry point.
    Invoke-Expression $function.Extent.Text
}

$scratchParent = Join-Path $sourceRoot 'out\.codex-tmp\msi-helper-tests'
[IO.Directory]::CreateDirectory($scratchParent) | Out-Null
$scratch = Join-Path $scratchParent ([Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
$passed = 0
try {
    $log = Join-Path $scratch 'wix.log'
    if ((Get-WixFailureDiagnostics $log) -cne 'WiX diagnostic log is unavailable.') {
        throw 'Missing-log behavior changed.'
    }
    $passed++
    [IO.File]::WriteAllText($log, "unrelated diagnostic`nwix.exe : error WIX0001: test failure.`n")
    if ((Get-WixFailureDiagnostics $log) -cne 'wix.exe : error WIX0001: test failure.') {
        throw 'Diagnostic filtering failed.'
    }
    $passed++
    [IO.File]::WriteAllText($log, "wix.exe : error WIX7015: license gate.`n")
    if ((Get-WixFailureDiagnostics $log) -notmatch 'WIX7015') {
        throw 'License error was hidden.'
    }
    $passed++
    [IO.File]::WriteAllText($log, [string]::new('x', 1048577))
    if ((Get-WixFailureDiagnostics $log) -cne 'WiX diagnostic log is not a bounded regular file.') {
        throw 'Oversized diagnostic log was accepted.'
    }
    $passed++
    $zipPath = Join-Path $scratch 'fixture.zip'
    $zip = [IO.Compression.ZipFile]::Open($zipPath, [IO.Compression.ZipArchiveMode]::Create)
    try { [void]$zip.CreateEntry('Devour/test.bin') } finally { $zip.Dispose() }
    Assert-WixStagePathLengths $zipPath 'D:\short'
    $passed++
    $rejected = $false
    try { Assert-WixStagePathLengths $zipPath ('D:\' + [string]::new('x', 230)) }
    catch {
        if ($_.Exception.Message -notlike 'WiX 4 staging path exceeds*') { throw }
        $rejected = $true
    }
    if (-not $rejected) { throw 'Overlong WiX stage was accepted.' }
    $passed++
    Write-Output "MSI helper tests: $passed/6 PASS"
}
finally {
    $resolved = [IO.Path]::GetFullPath($scratch)
    $allowedPrefix = [IO.Path]::GetFullPath($scratchParent).TrimEnd('\') + '\'
    if (-not $resolved.StartsWith($allowedPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Unsafe MSI helper test cleanup target.'
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
