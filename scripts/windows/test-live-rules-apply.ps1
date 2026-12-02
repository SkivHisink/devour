#Requires -Version 7.0
<#
.SYNOPSIS
Applies routing rules through the authenticated Devour CLI on a connected lab VPN.
.DESCRIPTION
Run in a connected lab session without a concurrent GUI editor. Supply two
operator-owned HTTPS IP reflectors on distinct public destination addresses.
They must return a plain IP address through both expected egress paths.
Supply an IPv4 LAN address and a TCP service reachable from this lab machine.
RestorePolicy is "off", "on" for empty enabled rules, or an exported JSON file.
For Xray+WireGuard application capture, give the exact admitted application
mode and paths in order. The plain policy must send the reflector client via
the VPN. Enable LAN access for the session's protection mode.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $CliPath,
    [Parameter(Mandatory)][string] $EvidenceDirectory,
    [Parameter(Mandatory)][string] $RestorePolicy,
    [Parameter(Mandatory)][uri] $ChangedUri,
    [Parameter(Mandatory)][ipaddress] $ChangedDestination,
    [Parameter(Mandatory)][uri] $UnchangedUri,
    [Parameter(Mandatory)][ipaddress] $UnchangedDestination,
    [Parameter(Mandatory)][ipaddress] $VpnEgress,
    [Parameter(Mandatory)][ipaddress] $UnderlayEgress,
    [Parameter(Mandatory)][ipaddress] $LanAddress,
    [Parameter(Mandatory)][ValidateRange(1, 65535)][int] $LanPort,
    [ValidateSet('Include', 'Exclude')][string] $ApplicationMode,
    [string[]] $Applications = @(),
    [ValidateRange(1, 20)][int] $ApplySeconds = 8,
    [string] $CurlPath = "$env:SystemRoot\System32\curl.exe"
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$cli = (Get-Item -LiteralPath $CliPath).FullName
$curl = (Get-Item -LiteralPath $CurlPath).FullName
$restore = if ($RestorePolicy -cin @('on', 'off')) { $RestorePolicy }
    else { (Get-Item -LiteralPath $RestorePolicy).FullName }
foreach ($uri in @($ChangedUri, $UnchangedUri)) {
    if (!$uri.IsAbsoluteUri -or $uri.Scheme -cne 'https' -or $uri.UserInfo) {
        throw 'Specify absolute HTTPS reflector URIs without credentials.'
    }
}
if ($ChangedDestination.Equals($UnchangedDestination) -or $VpnEgress.Equals($UnderlayEgress)) {
    throw 'The reflector destinations and the two egress addresses must be distinct.'
}
if (@($ChangedDestination, $UnchangedDestination, $VpnEgress, $UnderlayEgress, $LanAddress) |
    Where-Object { $_.AddressFamily -ne 'InterNetwork' }) { throw 'Use IPv4 addresses for this fixture.' }
$evidence = (New-Item -ItemType Directory -Path $EvidenceDirectory).FullName
$selectorArgs = if ($ApplicationMode) {
    @('--keep-app-' + $ApplicationMode.ToLowerInvariant()) + $Applications
} else {
    if ($Applications.Count) { throw 'Supply ApplicationMode with Applications.' }
    @()
}

function Apply-Policy([string] $Policy) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $output = @(& $cli --apply-routing-rules $Policy @selectorArgs 2>&1)
    $elapsed = [math]::Round($timer.Elapsed.TotalMilliseconds)
    if ($LASTEXITCODE -ne 0) { throw "Policy apply failed ($Policy): $output" }
    $elapsed
}

function Write-Policy([string] $Name, [object[]] $Rules) {
    $path = Join-Path $evidence "$Name.rules.json"
    @{ routing = @{ rules = @($Rules) }; devour = @{ final = 'proxy' } } |
        ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $path -Encoding utf8NoBOM
    $path
}

function Probe([uri] $Target, [ipaddress] $Address, [ipaddress] $Expected) {
    $endpoint = '{0}:{1}:{2}' -f $Target.DnsSafeHost, $Target.Port, $Address
    $output = @(& $curl --disable --noproxy '*' --ipv4 --resolve $endpoint --connect-timeout 3 --max-time 5 `
        --fail --silent --show-error --write-out '\n%{http_code}' --url $Target.AbsoluteUri 2>&1)
    $exitCode = $LASTEXITCODE
    $lines = @($output | ForEach-Object { $_.ToString().Trim() } | Where-Object { $_ })
    [ipaddress] $observed = $null
    $pass = if ($Expected) {
        $exitCode -eq 0 -and $lines.Count -eq 2 -and $lines[1] -match '^2\d\d$' -and
            [ipaddress]::TryParse($lines[0], [ref] $observed) -and $Expected.Equals($observed)
    } else { $exitCode -ne 0 -and $lines.Count -gt 0 -and $lines[-1] -eq '000' }
    [pscustomobject]@{ target = $Target.AbsoluteUri; exitCode = $exitCode; output = $lines; passed = $pass }
}

function Test-Lan {
    $socket = [Net.Sockets.TcpClient]::new()
    try {
        $pending = $socket.ConnectAsync($LanAddress, $LanPort)
        $pending.Wait([timespan]::FromSeconds(3)) -and $socket.Connected
    } catch { $false }
    finally { $socket.Dispose() }
}

function Check-Step([string] $Name, [string] $Policy, [ipaddress] $Changed, [bool] $Lan) {
    $applyMilliseconds = Apply-Policy $Policy
    $changedProbe = Probe $ChangedUri $ChangedDestination $Changed
    $unchangedProbe = Probe $UnchangedUri $UnchangedDestination $VpnEgress
    $lanReachable = Test-Lan
    @{
        applyMilliseconds = $applyMilliseconds; changed = $changedProbe; unchanged = $unchangedProbe
        lanExpected = $Lan; lanReachable = $lanReachable
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence "$Name.result.json")
    if ($applyMilliseconds -gt ($ApplySeconds * 1000) -or
        !$changedProbe.passed -or !$unchangedProbe.passed -or $lanReachable -ne $Lan) {
        throw "Live routing assertion failed at $Name. See $evidence."
    }
}

$direct = @{ type = 'field'; ip = @("$ChangedDestination"); outboundTag = 'direct' }
$block = @{ type = 'field'; ip = @("$ChangedDestination"); outboundTag = 'block' }
$lanBlock = @{ type = 'field'; ip = @("$LanAddress"); network = 'tcp'; outboundTag = 'block' }
$added = Write-Policy '03-added' @($direct, $block, $lanBlock)
$reordered = Write-Policy '04-reordered' @($block, $direct, $lanBlock)
$deleted = Write-Policy '05-deleted' @($direct)

try {
    Check-Step '01-off' 'off' $VpnEgress $true
    Check-Step '02-on' 'on' $VpnEgress $true
    Check-Step '03-added' $added $UnderlayEgress $false
    Check-Step '04-reordered' $reordered $null $false
    Check-Step '05-deleted' $deleted $UnderlayEgress $true
    Check-Step '06-off' 'off' $VpnEgress $true
    Check-Step '07-on' 'on' $VpnEgress $true
} finally {
    [void](Apply-Policy $restore)
}
Write-Host "Live routing assertions passed. Evidence in $evidence"
