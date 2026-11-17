<#
.SYNOPSIS
Collects evidence about whether the Devour tunnel actually contains traffic.

.DESCRIPTION
The unit tests prove the state machines behave. They cannot prove anything
about this machine's routing table, so this script gathers the facts a human
needs in order to say "no leaks" and mean it.

Run it three times:

    .\check-tunnel.ps1 -Stage Baseline    # before connecting
    .\check-tunnel.ps1 -Stage Connected   # while connected
    .\check-tunnel.ps1 -Stage KillSwitch  # destructive, see the warning

Each run appends a JSON record to the report file so the three can be compared
afterwards, and prints a verdict per check.

.NOTES
This script reports. It does not decide. A green line means "the thing it
looked at looked right", never "you are safe".

Specifically NOT covered: traffic that never touches the routing table
(anything already-connected over a socket bound before the tunnel came up),
LAN-local traffic, mDNS/LLMNR/NetBIOS, WebRTC inside browsers, IPv6 privacy
addressing, and anything a captive portal does. Those need a packet capture,
not a PowerShell script.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Baseline', 'Connected', 'KillSwitch')]
    [string] $Stage,

    [string] $AdapterName = 'Devour',

    [string] $ReportPath = "$env:TEMP\devour-tunnel-report.jsonl",

    # KillSwitch is destructive by design: it stops the agent while the tunnel
    # carries traffic, which is exactly the case where the leak guard must keep
    # blocking. If the guard is broken you leak; if cleanup is broken you lose
    # network until the agent is restarted.
    [switch] $Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ServiceName = 'DevourVpnAgent'
$results = [System.Collections.Generic.List[object]]::new()

function Add-Check {
    param(
        [string] $Name,
        [ValidateSet('ok', 'warn', 'fail', 'info')] [string] $Verdict,
        [string] $Detail,
        $Data = $null
    )
    $results.Add([pscustomobject]@{
            name    = $Name
            verdict = $Verdict
            detail  = $Detail
            data    = $Data
        })
    $colour = switch ($Verdict) {
        'ok' { 'Green' }
        'warn' { 'Yellow' }
        'fail' { 'Red' }
        default { 'Gray' }
    }
    Write-Host ("[{0,-4}] {1,-28} {2}" -f $Verdict.ToUpperInvariant(), $Name, $Detail) -ForegroundColor $colour
}

function Get-PublicAddress {
    param([string] $Uri, [int] $TimeoutSeconds = 8)
    try {
        return (Invoke-RestMethod -Uri $Uri -TimeoutSec $TimeoutSeconds -UseBasicParsing).Trim()
    }
    catch {
        return $null
    }
}

Write-Host ""
Write-Host "Devour tunnel evidence - stage: $Stage" -ForegroundColor Cyan
Write-Host ("Machine: {0}  Time: {1:u}" -f $env:COMPUTERNAME, (Get-Date))
Write-Host ""

# --- the agent itself -------------------------------------------------------

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -eq $service) {
    Add-Check 'agent service' 'fail' "$ServiceName is not installed"
}
else {
    Add-Check 'agent service' ($(if ($service.Status -eq 'Running') { 'ok' } else { 'fail' })) `
        "status $($service.Status)"
}

$pipe = Get-ChildItem -Path '\\.\pipe\' -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like 'Devour.VpnAgent*' }
Add-Check 'agent IPC pipe' ($(if ($pipe) { 'ok' } else { 'warn' })) `
    ($(if ($pipe) { $pipe.Name } else { 'no Devour pipe present' }))

# --- the tunnel adapter -----------------------------------------------------

$adapters = Get-NetAdapter -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "$AdapterName*" -or $_.InterfaceDescription -like "$AdapterName*" }
if ($adapters) {
    foreach ($adapter in $adapters) {
        Add-Check 'tunnel adapter' ($(if ($adapter.Status -eq 'Up') { 'ok' } else { 'warn' })) `
            ("{0} ({1}) status {2}" -f $adapter.Name, $adapter.InterfaceGuid, $adapter.Status) `
            @{ name = $adapter.Name; guid = $adapter.InterfaceGuid; luid = $adapter.InterfaceIndex }
    }
}
elseif ($Stage -eq 'Connected') {
    Add-Check 'tunnel adapter' 'fail' "no adapter named $AdapterName* while connected"
}
else {
    Add-Check 'tunnel adapter' 'info' 'no tunnel adapter, expected at this stage'
}

$tunnelIndexes = @()
if ($adapters) { $tunnelIndexes = @($adapters.ifIndex) }

# --- routing ----------------------------------------------------------------

$defaultV4 = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object -Property RouteMetric)
$defaultV6 = @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue |
        Sort-Object -Property RouteMetric)

$routeSummary = @{
    v4 = @($defaultV4 | ForEach-Object {
            @{ ifIndex = $_.ifIndex; nextHop = $_.NextHop; metric = $_.RouteMetric }
        })
    v6 = @($defaultV6 | ForEach-Object {
            @{ ifIndex = $_.ifIndex; nextHop = $_.NextHop; metric = $_.RouteMetric }
        })
}

if ($Stage -eq 'Connected') {
    $v4Through = @($defaultV4 | Where-Object { $tunnelIndexes -contains $_.ifIndex })
    if ($v4Through.Count -gt 0) {
        # A default route via the tunnel is necessary but not sufficient: a
        # lower-metric physical default beside it still wins.
        $bestMetric = ($defaultV4 | Select-Object -First 1).ifIndex
        Add-Check 'IPv4 default route' ($(if ($tunnelIndexes -contains $bestMetric) { 'ok' } else { 'fail' })) `
            ("lowest-metric default is ifIndex $bestMetric") $routeSummary.v4
    }
    else {
        Add-Check 'IPv4 default route' 'fail' 'no default route through the tunnel' $routeSummary.v4
    }

    # The classic leak: v4 tunnelled, v6 still going out the physical NIC.
    $v6Outside = @($defaultV6 | Where-Object { $tunnelIndexes -notcontains $_.ifIndex })
    if ($defaultV6.Count -eq 0) {
        Add-Check 'IPv6 default route' 'ok' 'no IPv6 default route at all' $routeSummary.v6
    }
    elseif ($v6Outside.Count -gt 0) {
        Add-Check 'IPv6 default route' 'fail' `
            "IPv6 still routes outside the tunnel via ifIndex $($v6Outside[0].ifIndex)" $routeSummary.v6
    }
    else {
        Add-Check 'IPv6 default route' 'ok' 'IPv6 default is on the tunnel' $routeSummary.v6
    }
}
else {
    Add-Check 'default routes' 'info' `
        ("IPv4 defaults: {0}, IPv6 defaults: {1}" -f $defaultV4.Count, $defaultV6.Count) $routeSummary
}

# --- DNS --------------------------------------------------------------------

$dns = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue |
        Where-Object { $_.ServerAddresses.Count -gt 0 } |
        ForEach-Object {
            @{
                ifIndex = $_.InterfaceIndex
                alias   = $_.InterfaceAlias
                family  = $_.AddressFamily
                servers = @($_.ServerAddresses)
                tunnel  = ($tunnelIndexes -contains $_.InterfaceIndex)
            }
        })
$dnsOutside = @($dns | Where-Object { -not $_.tunnel })
if ($Stage -eq 'Connected') {
    # Resolvers on other interfaces are not automatically a leak - Windows
    # picks by interface metric - but they are the thing that produces one, so
    # they are surfaced rather than judged.
    Add-Check 'DNS resolvers' ($(if ($dnsOutside.Count -eq 0) { 'ok' } else { 'warn' })) `
        ("{0} interface(s) still advertise resolvers off-tunnel" -f $dnsOutside.Count) $dns
}
else {
    Add-Check 'DNS resolvers' 'info' ("{0} interface(s) with resolvers" -f $dns.Count) $dns
}

# --- what the outside world sees -------------------------------------------

$publicV4 = Get-PublicAddress -Uri 'https://api.ipify.org'
$publicV4Alt = Get-PublicAddress -Uri 'https://ifconfig.me/ip'
$publicV6 = Get-PublicAddress -Uri 'https://api6.ipify.org'

Add-Check 'observed public IPv4' ($(if ($publicV4) { 'info' } else { 'warn' })) `
    ($(if ($publicV4) { $publicV4 } else { 'no answer' })) `
    @{ primary = $publicV4; secondary = $publicV4Alt }

if ($publicV4 -and $publicV4Alt -and $publicV4 -ne $publicV4Alt) {
    # Two echo services disagreeing means requests are leaving by more than one
    # path, which is a leak however the routing table looks.
    Add-Check 'egress consistency' 'fail' `
        "two echo services saw different addresses: $publicV4 and $publicV4Alt"
}
elseif ($publicV4 -and $publicV4Alt) {
    Add-Check 'egress consistency' 'ok' 'both echo services saw the same address'
}

if ($Stage -eq 'Connected' -and $publicV6) {
    Add-Check 'observed public IPv6' 'warn' `
        "IPv6 egress works while connected: $publicV6 - confirm it is the exit, not your ISP"
}
elseif ($publicV6) {
    Add-Check 'observed public IPv6' 'info' $publicV6
}
else {
    Add-Check 'observed public IPv6' 'info' 'no IPv6 egress'
}

# --- kill switch ------------------------------------------------------------

if ($Stage -eq 'KillSwitch') {
    if (-not $Force) {
        throw 'KillSwitch stops the agent mid-tunnel. Re-run with -Force once you accept losing network until it restarts.'
    }
    if (-not $publicV4) {
        Write-Warning 'No egress before the test, so "blocked afterwards" would prove nothing.'
    }

    Write-Host ""
    Write-Host "Stopping $ServiceName while the tunnel is up..." -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force
    Start-Sleep -Seconds 3

    $afterV4 = Get-PublicAddress -Uri 'https://api.ipify.org' -TimeoutSeconds 6
    if ($null -eq $afterV4) {
        Add-Check 'kill switch' 'ok' 'no egress after the agent stopped'
    }
    elseif ($afterV4 -eq $publicV4) {
        Add-Check 'kill switch' 'warn' `
            "same address as before ($afterV4): either the tunnel survived the agent, or it was never carrying this traffic"
    }
    else {
        Add-Check 'kill switch' 'fail' `
            "traffic fell back to $afterV4 after the agent stopped - this is a leak"
    }

    Write-Host "Restarting $ServiceName..." -ForegroundColor Yellow
    Start-Service -Name $ServiceName
    Start-Sleep -Seconds 3
    $recovered = Get-PublicAddress -Uri 'https://api.ipify.org' -TimeoutSeconds 10
    Add-Check 'recovery after restart' ($(if ($recovered) { 'ok' } else { 'fail' })) `
        ($(if ($recovered) { "egress restored as $recovered" } else { 'still no egress - filters may be orphaned; check WFP state' }))
}

# --- record -----------------------------------------------------------------

$record = [pscustomobject]@{
    stage     = $Stage
    timestamp = (Get-Date).ToUniversalTime().ToString('o')
    machine   = $env:COMPUTERNAME
    checks    = $results
}
$record | ConvertTo-Json -Depth 8 -Compress | Add-Content -Path $ReportPath -Encoding utf8

$failed = @($results | Where-Object { $_.verdict -eq 'fail' })
$warned = @($results | Where-Object { $_.verdict -eq 'warn' })

Write-Host ""
Write-Host ("{0} checks, {1} failed, {2} warned. Appended to {3}" -f `
        $results.Count, $failed.Count, $warned.Count, $ReportPath)
if ($failed.Count -gt 0) {
    if ($Stage -eq 'Baseline') {
        # A dirty baseline is a statement about the machine, not the build. If
        # egress is already split before connecting, the before/after
        # comparison every later stage relies on cannot mean anything here.
        Write-Host "This machine is not a clean place to measure from. Fix the" -ForegroundColor Red
        Write-Host "baseline first, or the Connected and KillSwitch runs prove nothing." -ForegroundColor Red
    }
    else {
        Write-Host "Do not hand this build to anyone until the failures are gone." -ForegroundColor Red
    }
    exit 1
}
if ($Stage -eq 'Connected' -and $warned.Count -eq 0) {
    Write-Host "Nothing here contradicts containment. That is not the same as proving it:" -ForegroundColor Yellow
    Write-Host "a packet capture across connect, sleep/resume and network change is still owed." -ForegroundColor Yellow
}
