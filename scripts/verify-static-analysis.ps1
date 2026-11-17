[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $BuildDirectory,

    [string] $SourceDirectory = (Split-Path -Parent $PSScriptRoot),

    [string] $ClangTidy,

    [string] $ExpectedVersion = '22.1.3',

    [ValidateRange(1, 10000)]
    [int] $MinimumTranslationUnits = 100,

    [string] $OutputLog
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-RequiredDirectory {
    param([string] $Path, [string] $Label)
    if ([string]::IsNullOrWhiteSpace($Path) -or
        -not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "$Label is unavailable: '$Path'."
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function Resolve-RequiredFile {
    param([string] $Path, [string] $Label)
    if ([string]::IsNullOrWhiteSpace($Path) -or
        -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label is unavailable: '$Path'."
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

$sourceRoot = Resolve-RequiredDirectory $SourceDirectory 'Source directory'
$buildRoot = Resolve-RequiredDirectory $BuildDirectory 'Build directory'
$compileDatabase = Resolve-RequiredFile `
    (Join-Path $buildRoot 'compile_commands.json') `
    'Release compile database'

if ([string]::IsNullOrWhiteSpace($ClangTidy)) {
    $ClangTidy = [Environment]::GetEnvironmentVariable(
        'DEVOUR_CI_CLANG_TIDY')
}
if ([string]::IsNullOrWhiteSpace($ClangTidy)) {
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $candidate = Join-Path $programFiles `
        'Microsoft Visual Studio\18\Enterprise\VC\Tools\Llvm\x64\bin\clang-tidy.exe'
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        $ClangTidy = $candidate
    }
}
$clangTidyPath = Resolve-RequiredFile $ClangTidy 'clang-tidy executable'
$versionText = (& $clangTidyPath --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or
    $versionText -notmatch
        ('(?m)^\s*LLVM version ' + [regex]::Escape($ExpectedVersion) + '\r?$')) {
    throw "clang-tidy must be exact LLVM $ExpectedVersion; observed:`n$versionText"
}

if ([string]::IsNullOrWhiteSpace($OutputLog)) {
    $OutputLog = Join-Path $sourceRoot `
        'out\verification\windows-x64-clang-analyzer.log'
}
$outputLogPath = [IO.Path]::GetFullPath($OutputLog)
$outputParent = Split-Path -Parent $outputLogPath
New-Item -ItemType Directory -Force -Path $outputParent | Out-Null

$temporaryBase = Join-Path $sourceRoot 'out\.codex-tmp\static-analysis'
New-Item -ItemType Directory -Force -Path $temporaryBase | Out-Null
$temporaryRoot = Join-Path $temporaryBase ([IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $temporaryRoot | Out-Null

try {
    $parsedDatabase = Get-Content -Raw -LiteralPath $compileDatabase |
        ConvertFrom-Json
    # Windows PowerShell 5.1 can return a JSON array as one non-enumerated
    # pipeline object. Re-enumerate the assigned value explicitly.
    $database = @($parsedDatabase)
    if ($database.Count -eq 0) {
        throw 'Release compile database is empty.'
    }

    $pathMapCount = 0
    foreach ($entry in $database) {
        if (-not $entry.PSObject.Properties['command']) {
            throw 'Release compile database must use command entries.'
        }
        $matches = [regex]::Matches(
            [string]$entry.command,
            '\s+/pathmap:[^\s]+')
        $pathMapCount += $matches.Count
        $entry.command = [regex]::Replace(
            [string]$entry.command,
            '\s+/pathmap:[^\s]+',
            '')
    }

    $sanitizedDatabase = Join-Path $temporaryRoot 'compile_commands.json'
    $database | ConvertTo-Json -Depth 8 -Compress |
        Set-Content -LiteralPath $sanitizedDatabase -Encoding utf8

    $sourcePrefix = $sourceRoot.TrimEnd('\') + '\'
    $translationUnits = @(
        $database |
            ForEach-Object { [IO.Path]::GetFullPath([string]$_.file) } |
            Where-Object {
                $_.StartsWith(
                    $sourcePrefix,
                    [StringComparison]::OrdinalIgnoreCase) -and
                -not $_.Contains('\out\') -and
                ($_.Contains('\src\') -or
                 $_.Contains('\agent\') -or
                 $_.Contains('\qml\')) -and
                ([IO.Path]::GetExtension($_) -in @('.c', '.cc', '.cpp', '.cxx'))
            } |
            Sort-Object -Unique)
    if ($translationUnits.Count -lt $MinimumTranslationUnits) {
        throw "Static-analysis scope has $($translationUnits.Count) translation units; expected at least $MinimumTranslationUnits."
    }

    $checks =
        '-*,clang-analyzer-*,-clang-analyzer-optin.core.EnumCastOutOfRange'
    $header = @(
        "tool=$clangTidyPath",
        "version=$ExpectedVersion",
        "compile_database=$compileDatabase",
        "translation_units=$($translationUnits.Count)",
        "removed_msvc_pathmap_arguments=$pathMapCount",
        "checks=$checks"
    )

    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $diagnostics = @(& $clangTidyPath @translationUnits `
            -p $temporaryRoot `
            "--checks=$checks" `
            '--warnings-as-errors=clang-analyzer-*' `
            --quiet 2>&1 | ForEach-Object { $_.ToString() })
        $analysisExitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    @($header + $diagnostics +
        "exit_code=$analysisExitCode") |
        Set-Content -LiteralPath $outputLogPath -Encoding utf8
    if ($analysisExitCode -ne 0) {
        throw "clang-tidy failed for $($translationUnits.Count) translation units; see '$outputLogPath'."
    }
    Write-Output `
        "Static analysis passed: $($translationUnits.Count) translation units, LLVM $ExpectedVersion, log '$outputLogPath'."
} finally {
    $resolvedTemporaryBase = [IO.Path]::GetFullPath($temporaryBase).TrimEnd('\') + '\'
    $resolvedTemporaryRoot = [IO.Path]::GetFullPath($temporaryRoot)
    if (-not $resolvedTemporaryRoot.StartsWith(
            $resolvedTemporaryBase,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Unsafe static-analysis temporary directory '$resolvedTemporaryRoot'."
    }
    if (Test-Path -LiteralPath $resolvedTemporaryRoot) {
        Remove-Item -LiteralPath $resolvedTemporaryRoot -Recurse -Force
    }
}
