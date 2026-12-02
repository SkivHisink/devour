#Requires -Version 7.0
<#
.SYNOPSIS
Checks ordered Hysteria 2 rules on a supervised Windows lab.
.DESCRIPTION
The four HTTPS reflectors must be under the lab operator's control and return
the caller's IP as plain text. Each must work through the underlay. Use distinct
hostnames. The Block target also matches a later Proxy rule to test first match.
Run from a disconnected Windows lab account with application routing off.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $EvidenceDirectory,
    [Parameter(Mandatory)][uri] $DirectUri,
    [Parameter(Mandatory)][uri] $ProxyUri,
    [Parameter(Mandatory)][uri] $BlockUri,
    [Parameter(Mandatory)][uri] $FinalUri,
    [Parameter(Mandatory)][ipaddress] $UnderlayEgress,
    [Parameter(Mandatory)][ipaddress] $VpnEgress,
    [string] $CurlPath = "$env:SystemRoot\System32\curl.exe"
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($UnderlayEgress.Equals($VpnEgress) -or $UnderlayEgress.AddressFamily -ne $VpnEgress.AddressFamily) {
    throw 'Supply distinct expected egress addresses in the same family.'
}
$targets = @($DirectUri, $ProxyUri, $BlockUri, $FinalUri)
if (@($targets | Where-Object { !$_.IsAbsoluteUri -or $_.Scheme -cne 'https' -or $_.UserInfo }).Count -or
    @($targets.DnsSafeHost | Select-Object -Unique).Count -ne $targets.Count) {
    throw 'Use distinct absolute HTTPS reflector hostnames without credentials.'
}
$curl = Get-Item -LiteralPath $CurlPath
if ($curl.PSIsContainer -or $curl.Extension -ne '.exe') { throw 'Supply a trusted curl.exe.' }
$evidence = (New-Item -ItemType Directory -Path $EvidenceDirectory).FullName
$family = if ($UnderlayEgress.AddressFamily -eq 'InterNetwork') { '--ipv4' } else { '--ipv6' }

function Test-Reflector([uri] $Target, [ipaddress] $Expected) {
    $started = [DateTimeOffset]::UtcNow
    $lines = @(& $curl.FullName --disable --noproxy '*' $family --http1.1 --fail --silent --show-error `
        --connect-timeout 5 --max-time 10 --write-out '\n%{http_code}' --url $Target.AbsoluteUri 2>&1)
    $exitCode = $LASTEXITCODE
    $text = @($lines | ForEach-Object { $_.ToString().Trim() } | Where-Object { $_ })
    [ipaddress] $observed = $null
    $passed = if ($Expected) {
        $exitCode -eq 0 -and $text.Count -eq 2 -and $text[1] -match '^2\d\d$' -and
            [ipaddress]::TryParse($text[0], [ref] $observed) -and $Expected.Equals($observed)
    } else {
        $exitCode -ne 0 -and $text.Count -gt 0 -and $text[-1] -eq '000'
    }
    [pscustomobject]@{ target=$Target.AbsoluteUri; started=$started; finished=[DateTimeOffset]::UtcNow;
        exitCode=$exitCode; response=$text; expected=if ($Expected) { $Expected.ToString() } else { 'blocked' }; passed=$passed }
}

function Save-Checks([string] $File, [object[]] $Checks) {
    ConvertTo-Json -InputObject $Checks -Depth 4 | Set-Content -LiteralPath (Join-Path $evidence $File)
    if ($Checks | Where-Object { !$_.passed }) { throw "A routing assertion failed. See $evidence/$File." }
}

[void](Read-Host 'Confirm the VPN is disconnected and the underlay is open, then press Enter')
Save-Checks 'baseline.json' @($targets | ForEach-Object { Test-Reflector $_ $UnderlayEgress })
Write-Host "Set these rules in order with Application routing off:"
Write-Host "1. Block TCP for $($BlockUri.DnsSafeHost)"
Write-Host "2. Direct TCP for $($DirectUri.DnsSafeHost)"
Write-Host "3. Via VPN TCP for $($ProxyUri.DnsSafeHost) and $($BlockUri.DnsSafeHost)"
Write-Host "Set the final action to Direct. Leave $($FinalUri.DnsSafeHost) unlisted."
$confirmation = Read-Host 'Connect on Hysteria 2, confirm it is active and type ROUTES'
if ($confirmation -cne 'ROUTES') { throw 'The connection and rule order were not confirmed.' }
$routes = @(Get-NetRoute -PolicyStore ActiveStore | Where-Object {
    $_.Protocol -eq 'NetMgmt' -and $_.InterfaceAlias -match '^(DevourXray|DevourHy2)'
} | Select-Object InterfaceAlias, InterfaceIndex, AddressFamily, DestinationPrefix, NextHop, RouteMetric)
ConvertTo-Json -InputObject $routes | Set-Content -LiteralPath (Join-Path $evidence 'routes.json')
if (!($routes | Where-Object { $_.InterfaceAlias -match '^DevourXray(?:S1)?$' }) -or
    ($routes | Where-Object { $_.InterfaceAlias -match '^DevourHy2' })) {
    throw 'Hysteria 2 rules did not use the managed capture adapter.'
}
Save-Checks 'rules.json' @(
    Test-Reflector $DirectUri $UnderlayEgress
    Test-Reflector $ProxyUri $VpnEgress
    Test-Reflector $BlockUri $null
    Test-Reflector $FinalUri $UnderlayEgress
)
[void](Read-Host 'Disconnect Devour and restore the previous lab policy, then press Enter')
Write-Host "Hysteria 2 routing rules passed. Evidence in $evidence"
