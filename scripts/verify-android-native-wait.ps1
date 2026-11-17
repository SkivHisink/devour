<#
.SYNOPSIS
Tests the exact Go terminal-wait function bodies with synthetic channels only.
#>
[CmdletBinding()]
param([string] $GoExecutable)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($GoExecutable)) {
    $GoExecutable = Join-Path $repositoryRoot `
        'out\toolchains\go1.25.13-windows-amd64\runtime\go\bin\go.exe'
}
if (-not (Test-Path -LiteralPath $GoExecutable -PathType Leaf)) {
    throw "Go executable does not exist: '$GoExecutable'."
}
$GoExecutable = (Resolve-Path -LiteralPath $GoExecutable).Path
$work = Join-Path $repositoryRoot 'out\.codex-tmp\android-native-wait'
$template = Get-Content -LiteralPath (Join-Path $repositoryRoot `
        'tests\android\go\await_stopped_test.go.template') -Raw
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'
$env:GOTOOLCHAIN = 'local'
$env:GOWORK = 'off'
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
$env:GOCACHE = Join-Path $work 'cache'
$utf8 = [Text.UTF8Encoding]::new($false)
foreach ($entry in @(
        @{ Name = 'wireguard'; Folder = 'wireguard-go-fork/libwg-go'; Prefix = 'rbwg'; Registry = 'devourTunnelRegistry' },
        @{ Name = 'amneziawg'; Folder = 'amneziawg-go-fork/libawg-go'; Prefix = 'rbawg'; Registry = 'devourAmneziaTunnelRegistry' })) {
    $source = Get-Content -LiteralPath (Join-Path $repositoryRoot `
            "android/$($entry.Folder)/api-android.go") -Raw
    $signature = "func $($entry.Prefix)AwaitStopped(handle C.int32_t) C.int32_t {"
    $pattern = '(?ms)^' + [regex]::Escape($signature) + '.*?^}'
    $matches = [regex]::Matches($source, $pattern)
    if ($matches.Count -ne 1) {
        throw "Expected one terminal-wait function in $($entry.Name), found $($matches.Count)."
    }
    # Only the package and cgo integer aliases change; the executed body is exact.
    $function = $matches[0].Value.Replace("$($entry.Prefix)AwaitStopped", 'awaitStopped').Replace(
        'C.int32_t', 'int32').Replace($entry.Registry, 'testRegistry')
    $directory = Join-Path $work $entry.Name
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $directory 'await.go'), "package waitcontract`n`n$function`n", $utf8)
    [IO.File]::WriteAllText((Join-Path $directory 'await_test.go'), $template, $utf8)
    Push-Location $directory
    try {
        Write-Output "Testing $($entry.Name) exact terminal-wait body with synthetic channels; no engine or sockets"
        & $GoExecutable test -buildvcs=false -count=1 -v await.go await_test.go
        if ($LASTEXITCODE -ne 0) {
            throw "$($entry.Name) terminal-wait concurrency tests failed."
        }
    } finally {
        Pop-Location
    }
}
