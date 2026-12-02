#Requires -Version 7.0
<#
.SYNOPSIS
Checks Windows capture application routing against a controlled HTTPS IP reflector.
.DESCRIPTION
Run as the same Windows user who owns the Devour session, on an enrolled lab
machine with the chosen protocol. Start disconnected with internet blocking,
Routing rules and Application routing off. Select the protocol explicitly. The operator saves
each app policy, connects and confirms the protocol in Devour when prompted.
The reflector must return the caller's public IP as plain text, use a Windows-
trusted certificate and be reachable through both egresses. Supply distinct
expected underlay and VPN egress IPs for the reflector's address family.
Two copies of a trusted curl.exe use distinct executable paths. Only the
selected probe path belongs in the application list. Clear the test list when
finished before removing the evidence directory.
Supply ReserveVpnEgress to verify readiness and same-adapter promotion after
cutting the primary entry at the lab gateway.
.EXAMPLE
./test-xray-wireguard-application-split.ps1 -EvidenceDirectory .\wg-app-split `
    -TrafficUri https://reflector.example/ip -UnderlayEgress 198.51.100.10 `
    -VpnEgress 203.0.113.20
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $EvidenceDirectory,
    [Parameter(Mandatory)][uri] $TrafficUri,
    [Parameter(Mandatory)][ipaddress] $UnderlayEgress,
    [Parameter(Mandatory)][ipaddress] $VpnEgress,
    [ValidateSet('WireGuard', 'AmneziaWG', 'Hysteria 2')][string] $Protocol = 'WireGuard',
    [ipaddress] $ReserveVpnEgress,
    [string] $CurlPath = "$env:SystemRoot\System32\curl.exe",
    [ValidateRange(1, 20)][int] $Samples = 3
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (!$TrafficUri.IsAbsoluteUri -or $TrafficUri.Scheme -cne 'https' -or $TrafficUri.UserInfo) {
    throw 'Use a controlled HTTPS target without credentials in the URI.'
}
if ($UnderlayEgress.Equals($VpnEgress) -or $UnderlayEgress.AddressFamily -ne $VpnEgress.AddressFamily) {
    throw 'Supply distinct underlay and VPN egress addresses in the same address family.'
}
if ($ReserveVpnEgress -and ($UnderlayEgress.Equals($ReserveVpnEgress) -or
        $UnderlayEgress.AddressFamily -ne $ReserveVpnEgress.AddressFamily)) {
    throw 'Supply the reserve VPN egress in the same address family and distinct from the underlay.'
}
$curl = Get-Item -LiteralPath $CurlPath
if ($curl.PSIsContainer -or $curl.Extension -ne '.exe') { throw 'Supply a trusted curl.exe.' }
$evidence = (New-Item -ItemType Directory -Path $EvidenceDirectory).FullName
$selected = Join-Path $evidence 'devour-probe-selected.exe'
$control = Join-Path $evidence 'devour-probe-control.exe'
Copy-Item -LiteralPath $curl.FullName -Destination $selected
Copy-Item -LiteralPath $curl.FullName -Destination $control
$addressFamily = if ($UnderlayEgress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
    '--ipv4'
} else { '--ipv6' }

function Write-Evidence($Value, [string] $Name) {
    ConvertTo-Json -InputObject $Value -Depth 6 | Set-Content -LiteralPath (Join-Path $evidence $Name)
}

function Read-PayloadRoutes([string] $Label) {
    $routes = @(Get-NetRoute -PolicyStore ActiveStore | Where-Object {
        $_.Protocol -eq 'NetMgmt' -and $_.InterfaceAlias -match '^(DevourXray|DevourHy2|Devour Tunnel|DevourAmneziaWireGuard)'
    } | Select-Object InterfaceAlias, InterfaceIndex, AddressFamily, DestinationPrefix, NextHop, RouteMetric)
    Write-Evidence $routes "$Label.routes.json"
    return $routes
}

function Invoke-Probe([string] $Executable, [ipaddress] $Expected) {
    $started = [DateTimeOffset]::UtcNow
    $response = & $Executable --disable --noproxy '*' $addressFamily --fail --silent --show-error `
        --connect-timeout 5 --max-time 10 --header 'Cache-Control: no-cache' `
        --write-out '\n%{http_code}' --url $TrafficUri.AbsoluteUri 2>&1
    $code = $LASTEXITCODE
    $lines = @($response | ForEach-Object { $_.ToString().Trim() } | Where-Object { $_ })
    [ipaddress] $observed = $null
    $matched = $code -eq 0 -and $lines.Count -eq 2 -and $lines[1] -match '^2\d\d$' -and
        [ipaddress]::TryParse($lines[0], [ref] $observed) -and $Expected.Equals($observed)
    [pscustomobject]@{
        started = $started
        finished = [DateTimeOffset]::UtcNow
        executable = $Executable
        expected = $Expected.ToString()
        observed = if ($null -ne $observed) { $observed.ToString() } else { $null }
        response = $lines
        exitCode = $code
        passed = $matched
    }
}

function Assert-ProbePair([string] $Label, [ipaddress] $SelectedEgress, [ipaddress] $ControlEgress) {
    $results = @(for ($sample = 0; $sample -lt $Samples; ++$sample) {
        Invoke-Probe $selected $SelectedEgress
        Invoke-Probe $control $ControlEgress
    })
    Write-Evidence $results "$Label.probes.json"
    if ($results | Where-Object { !$_.passed }) { throw "Egress check failed for $Label. See $evidence." }
}

Write-Evidence ([ordered]@{
    protocol = $Protocol
    reflector = $TrafficUri.AbsoluteUri
    selectedProbe = $selected
    controlProbe = $control
    probeSha256 = (Get-FileHash -LiteralPath $selected -Algorithm SHA256).Hash
    samplesPerExecutable = $Samples
}) 'run.json'

Write-Host "Select only this executable in Devour for each mode: $selected"
Write-Host "Leave this executable unselected: $control"
[void](Read-Host 'Confirm Devour is disconnected and blocking, Routing rules and Application routing are off, then press Enter')
if (Read-PayloadRoutes 'before') { throw 'Devour still owns a payload route before the baseline.' }
Assert-ProbePair 'underlay-baseline' $UnderlayEgress $UnderlayEgress

foreach ($mode in @('Exclude', 'Include')) {
    $modeTitle = if ($mode -eq 'Exclude') { 'Listed apps bypass the VPN' } else { 'Only listed apps use the VPN' }
    $confirmation = Read-Host "While disconnected, choose '$modeTitle' with only the selected probe path, and turn on Application routing. Connect explicitly with $Protocol, verify it is active and type $mode"
    if ($confirmation -cne $mode) { throw 'Application policy and the active protocol were not confirmed.' }
    $routes = @(Read-PayloadRoutes "$mode.connected")
    if (!($routes | Where-Object { $_.InterfaceAlias -match '^DevourXray(?:S1)?$' }) -or
        ($routes | Where-Object { $_.InterfaceAlias -match '^(DevourHy2|Devour Tunnel|DevourAmneziaWireGuard)' })) {
        throw "No isolated Xray capture route was confirmed for $mode. See $evidence."
    }
    if ($mode -eq 'Exclude') {
        Assert-ProbePair $mode $UnderlayEgress $VpnEgress
    } else {
        Assert-ProbePair $mode $VpnEgress $UnderlayEgress
    }
    if ($ReserveVpnEgress) {
        $reserveAlias = Read-Host 'Confirm Reserve ready on a distinct entry and fault domain, then enter the reserve Xray adapter alias'
        if ($reserveAlias -cnotmatch '^DevourXray(?:S1)?$' -or
            ($routes | Where-Object InterfaceAlias -CEQ $reserveAlias) -or
            !(Get-NetAdapter -Name $reserveAlias -IncludeHidden -ErrorAction SilentlyContinue)) {
            throw 'The standing reserve must exist and have no managed payload routes.'
        }
        $reserveIndex = (Get-NetAdapter -Name $reserveAlias -IncludeHidden).ifIndex
        $reserveDns = @(Get-DnsClientServerAddress -InterfaceIndex $reserveIndex | ForEach-Object ServerAddresses)
        if ($reserveDns) { throw 'The standing reserve owns DNS.' }
        Write-Evidence @{alias=$reserveAlias;interfaceIndex=$reserveIndex;dns=$reserveDns} "$mode.standby.json"
        [void](Read-Host 'Cut only the primary entry at the lab gateway. After the reserve takes over, press Enter')
        $promoted = @(Read-PayloadRoutes "$mode.promoted")
        if (!($promoted | Where-Object { $_.InterfaceAlias -ceq $reserveAlias -and $_.InterfaceIndex -eq $reserveIndex })) {
            throw 'The same reserve adapter did not acquire payload routes.'
        }
        if ($mode -eq 'Exclude') { Assert-ProbePair "$mode.promoted" $UnderlayEgress $ReserveVpnEgress }
        else { Assert-ProbePair "$mode.promoted" $ReserveVpnEgress $UnderlayEgress }
        [void](Read-Host 'Restore the primary entry at the lab gateway, then press Enter')
    }
    [void](Read-Host 'Disconnect Devour, turn off Application routing, then press Enter')
    if (Read-PayloadRoutes "$mode.disconnected") { throw "Devour still owns a payload route after $mode." }
}

Write-Host "Both $Protocol application modes passed. Evidence in $evidence"
