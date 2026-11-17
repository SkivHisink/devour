<#
.SYNOPSIS
Tests the exact Go Android protector closure and shutdown functions with host stubs.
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
$work = Join-Path $repositoryRoot 'out\diag\android-protect-race\go-guard'
New-Item -ItemType Directory -Path $work -Force | Out-Null
$source = Get-Content -LiteralPath (Join-Path $repositoryRoot `
        'mobile\sing-box-fork\bridge\api.go') -Raw
$parts = @()
foreach ($name in @('rbseAndroidTurnOn', 'rbseAppleTurnOn', 'rbseTurnOff')) {
    $pattern = '(?ms)^func ' + [regex]::Escape($name) + '\(.*?^}'
    $matches = [regex]::Matches($source, $pattern)
    if ($matches.Count -ne 1) {
        throw "Expected one $name function, found $($matches.Count)."
    }
    $parts += $matches[0].Value
}
foreach ($pattern in @(
        '(?ms)^type devourUserspaceHandle struct \{.*?^}',
        '(?ms)^var devourUserspaceRegistry = struct \{.*?^}\{[^\r\n]+')) {
    $matches = [regex]::Matches($source, $pattern)
    if ($matches.Count -ne 1) {
        throw 'Expected one userspace handle/registry declaration.'
    }
    $parts += $matches[0].Value
}
# The production bodies are unchanged. Only cgo aliases/call and the engine
# type are replaced; startup, JNI, and Engine.Close are controlled host stubs.
$functions = ($parts -join "`n`n").Replace('C.rbse_call_protect', 'hostCallProtect').Replace(
    'C.rbse_protect_fn', 'hostProtectCallback').Replace('C.uintptr_t', 'uintptr').Replace('C.uint8_t', 'uint8').Replace(
    'C.uint16_t', 'uint16').Replace('C.int32_t', 'int32').Replace('C.size_t', 'uintptr').Replace(
    '*devourmobile.Engine', '*fakeEngine')
$preamble = @'
package protectcontract

import (
    "math"
    "sync"
    "sync/atomic"
)

'@
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $work 'protect.go'), $preamble + "`n" + $functions + "`n", $utf8)
$template = Get-Content -LiteralPath (Join-Path $repositoryRoot `
        'tests\android\go\protect_closed_test.go.template') -Raw
[IO.File]::WriteAllText((Join-Path $work 'protect_test.go'), $template, $utf8)
$environmentNames = @('GOOS', 'GOARCH', 'CGO_ENABLED', 'GOTOOLCHAIN', 'GOWORK',
    'GOPROXY', 'GOSUMDB', 'GOCACHE', 'GOFLAGS', 'GOMAXPROCS', 'TEMP', 'TMP')
$savedEnvironment = @{}
foreach ($name in $environmentNames) {
    $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
Push-Location $work
try {
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    $env:GOTOOLCHAIN = 'local'
    $env:GOWORK = 'off'
    $env:GOPROXY = 'off'
    $env:GOSUMDB = 'off'
    $env:GOCACHE = Join-Path $work 'cache'
    $env:GOFLAGS = '-p=1'
    $env:GOMAXPROCS = '1'
    $env:TEMP = $work
    $env:TMP = $work
    Write-Output 'Exact rbseAndroidTurnOn/rbseAppleTurnOn/rbseTurnOff bodies; stub startup/JNI/Engine.Close; no engine or sockets'
    Write-Output 'go test -p=1 -parallel=1 -buildvcs=false -count=1 -v protect.go protect_test.go'
    & $GoExecutable test -p=1 -parallel=1 -buildvcs=false -count=1 -v protect.go protect_test.go
    if ($LASTEXITCODE -ne 0) {
        throw 'Android Go protector closure tests failed.'
    }
} finally {
    Pop-Location
    foreach ($name in $environmentNames) {
        [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name], 'Process')
    }
}
