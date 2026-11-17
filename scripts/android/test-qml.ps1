[CmdletBinding()]
param(
    [string]$HostBuild = '',
    [string]$OutputDirectory = '',
    [ValidateSet('Responsive','Ui','ConnectionLayout','All')][string]$Suite = 'Responsive',
    [string]$Translation = 'ru'
)
$ErrorActionPreference = 'Stop'
function Get-TaskSha256([string]$Path) {
    $taskHashAlgorithm = [Security.Cryptography.SHA256]::Create()
    $taskStream = [IO.File]::OpenRead($Path)
    try { return ([BitConverter]::ToString($taskHashAlgorithm.ComputeHash($taskStream))).Replace('-', '').ToLowerInvariant() }
    finally { $taskStream.Dispose(); $taskHashAlgorithm.Dispose() }
}
$taskRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..')).TrimEnd('\','/')
if (!$HostBuild) { $HostBuild = Join-Path $taskRoot 'out/build/desktop-windows-release' }
if (!$OutputDirectory) { $OutputDirectory = Join-Path $taskRoot 'out/diag/android-qml' }
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
if (!$OutputDirectory.StartsWith($taskRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'QML evidence output must remain inside the live checkout.' }
$taskTmp = Join-Path $taskRoot 'out/diag/tmp'
New-Item -ItemType Directory -Path $taskTmp -Force | Out-Null
$env:TEMP = $taskTmp; $env:TMP = $taskTmp
$taskRunner = Join-Path $HostBuild 'devour_qml_tests.exe'
if (!(Test-Path -LiteralPath $taskRunner)) { throw "Build the host devour_qml_tests target first: $taskRunner" }
$taskImports = Join-Path $OutputDirectory 'imports/Devour'
New-Item -ItemType Directory -Path $taskImports -Force | Out-Null
$taskQmldir = [Collections.Generic.List[string]]::new()
$taskQmldir.Add('module Devour')
$taskNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$taskSources = foreach ($taskSource in Get-ChildItem -LiteralPath (Join-Path $taskRoot 'qml') -Filter '*.qml' -Recurse | Sort-Object FullName) {
    if (!$taskNames.Add($taskSource.Name)) { throw "Duplicate production QML basename: $($taskSource.Name)" }
    $taskStaged = Join-Path $taskImports $taskSource.Name
    $taskText = [IO.File]::ReadAllText($taskSource.FullName)
    [IO.File]::WriteAllText($taskStaged, $taskText.Replace('Qt.platform.os', '"android"'), [Text.UTF8Encoding]::new($false))
    $taskSingleton = if ($taskText -match '(?m)^pragma Singleton') { 'singleton ' } else { '' }
    $taskQmldir.Add($taskSingleton + $taskSource.BaseName + ' 1.0 ' + $taskSource.Name)
    [ordered]@{ source = $taskSource.FullName.Substring($taskRoot.Length + 1).Replace('\','/'); sourceSha256 = (Get-TaskSha256 $taskSource.FullName); stagedSha256 = (Get-TaskSha256 $taskStaged) }
}
[IO.File]::WriteAllLines((Join-Path $taskImports 'qmldir'), $taskQmldir, [Text.UTF8Encoding]::new($false))
$taskSuites = if ($Suite -eq 'All') { @('Responsive','Ui','ConnectionLayout') } else { @($Suite) }
New-Item -ItemType Directory -Path (Join-Path $OutputDirectory 'tests') -Force | Out-Null
$taskInputManifest = foreach ($taskName in $taskSuites) {
    $taskInput = Join-Path $taskRoot "tests/qml/tst_Android$taskName.qml"
    $taskStagedInput = Join-Path $OutputDirectory "tests/tst_Android$taskName.qml"
    [IO.File]::WriteAllText($taskStagedInput, [IO.File]::ReadAllText($taskInput).Replace('Qt.platform.os', '"android"'), [Text.UTF8Encoding]::new($false))
    [ordered]@{ stagedSha256 = (Get-TaskSha256 $taskStagedInput); path = $taskInput.Substring($taskRoot.Length + 1).Replace('\','/'); sha256 = (Get-TaskSha256 $taskInput) }
}
$taskTranslation = Join-Path $taskRoot "app/i18n/devour_$Translation.qm"
[ordered]@{
    scope = 'Offline Android-branch QML host test with in-memory controller fixtures; no product or VPN/engine execution'
    platformSubstitution = 'Qt.platform.os -> literal android in staged production imports and test inputs only'
    sourceRoot = $taskRoot; runner = $taskRunner; runnerSha256 = (Get-TaskSha256 $taskRunner)
    files = @($taskSources); inputs = @($taskInputManifest)
    translation = $taskTranslation; translationSha256 = (Get-TaskSha256 $taskTranslation)
    qmldirSha256 = (Get-TaskSha256 (Join-Path $taskImports 'qmldir'))
    limitations = 'Host rasterizer and fonts; Android IME/system bars/native permission/share/device acceptance are not exercised'
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'source-manifest.json') -Encoding utf8
$env:QT_QPA_PLATFORM = 'offscreen'; $env:QT_QUICK_BACKEND = 'software'; $env:QML_DISABLE_DISK_CACHE = '1'
$env:QT_FORCE_STDERR_LOGGING = '1'; $env:QT_LOGGING_TO_CONSOLE = '1'; $env:QT_SCALE_FACTOR = '2.625'
$env:DEVOUR_HOME_SCREENSHOT_DIR = $OutputDirectory; $env:DEVOUR_HOME_TRANSLATION_FILE = $taskTranslation
$taskExit = 0
$taskResults = foreach ($taskName in $taskSuites) {
    $taskLog = Join-Path $OutputDirectory "qml-$($taskName.ToLowerInvariant()).log"
    $taskStarted = Get-Date
    # Capture native streams directly so Windows PowerShell does not turn
    # harmless fixture stderr into a terminating NativeCommandError.
    $taskProcessInfo = [Diagnostics.ProcessStartInfo]::new()
    $taskProcessInfo.FileName = $taskRunner
    $taskProcessInfo.Arguments = '-input "' + (Join-Path $OutputDirectory "tests/tst_Android$taskName.qml") + '" -import "' + (Join-Path $OutputDirectory 'imports') + '"'
    $taskProcessInfo.WorkingDirectory = $taskRoot
    $taskProcessInfo.UseShellExecute = $false
    $taskProcessInfo.CreateNoWindow = $true
    $taskProcessInfo.RedirectStandardOutput = $true
    $taskProcessInfo.RedirectStandardError = $true
    $taskProcess = [Diagnostics.Process]::new()
    $taskProcess.StartInfo = $taskProcessInfo
    if (!$taskProcess.Start()) { throw 'Unable to start the host QML test runner.' }
    $taskStdout = $taskProcess.StandardOutput.ReadToEndAsync()
    $taskStderr = $taskProcess.StandardError.ReadToEndAsync()
    $taskProcess.WaitForExit()
    $taskCode = $taskProcess.ExitCode
    $taskOutText = $taskStdout.GetAwaiter().GetResult()
    $taskErrText = $taskStderr.GetAwaiter().GetResult()
    [IO.File]::WriteAllText($taskLog, $taskOutText + $taskErrText, [Text.UTF8Encoding]::new($false))
    $taskProcess.Dispose()
    if ($taskCode -ne 0) { $taskExit = $taskCode }
    Get-Content -LiteralPath $taskLog -Tail 32 | ForEach-Object { Write-Host $_ }
    [ordered]@{ suite = $taskName; exitCode = $taskCode; elapsedSeconds = [Math]::Round(((Get-Date) - $taskStarted).TotalSeconds,3); log = $taskLog }
}
[ordered]@{ exitCode = $taskExit; results = @($taskResults) } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'result.json') -Encoding utf8
exit $taskExit
