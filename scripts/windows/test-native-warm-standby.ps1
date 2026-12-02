#Requires -Version 7.0
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Collects Windows route, DNS, WFP and packet-counter evidence for one native handover.
.DESCRIPTION
Start disconnected on an isolated, enrolled lab machine. Select the requested
protection mode in Devour. Use the default Strict run for protected handover and
repeat with -ProtectionMode NoBlocking and the expected -UnderlayEgress.
Use a controlled HTTPS endpoint that returns the caller's address as plain
text, outside the LAN, with a certificate trusted by Windows. The operator
identifies the interfaces and cuts the old entry at the
lab gateway while the script repeatedly makes application requests. Run once
for each ordered protocol pair and policy combination being accepted.
.EXAMPLE
./test-native-warm-standby.ps1 -EvidenceDirectory .\wg-to-awg-open `
    -TrafficUri https://reflector.example/ip -AllowedEgress 203.0.113.20,203.0.113.21 `
    -ProtectionMode NoBlocking -UnderlayEgress 198.51.100.10
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $EvidenceDirectory,
    [Parameter(Mandatory)][uri] $TrafficUri,
    [Parameter(Mandatory)][ipaddress[]] $AllowedEgress,
    [ValidateSet('NoBlocking', 'Normal', 'Strict')][string] $ProtectionMode = 'Strict',
    [ipaddress[]] $UnderlayEgress = @(),
    [ValidateRange(5, 120)][int] $StandbySeconds = 20,
    [ValidateRange(10, 180)][int] $PromotionSeconds = 45
)

$ErrorActionPreference = 'Stop'
if (!$TrafficUri.IsAbsoluteUri -or $TrafficUri.Scheme -cne 'https' -or $TrafficUri.UserInfo) {
    throw 'Use a controlled HTTPS target without credentials in the URI.'
}
if ($ProtectionMode -eq 'NoBlocking' -and !$UnderlayEgress.Count) {
    throw 'Supply the expected UnderlayEgress for a NoBlocking run.'
}
if ($UnderlayEgress | Where-Object { $_ -in $AllowedEgress }) {
    throw 'The known underlay and VPN egress addresses must be distinct.'
}
$evidence = (New-Item -ItemType Directory -Path $EvidenceDirectory).FullName

Add-Type @'
using System.Runtime.InteropServices;
public static class DevourStandbyEvidence {
    [DllImport("iphlpapi.dll")]
    public static extern uint ConvertInterfaceIndexToLuid(uint index, out ulong luid);
}
'@

function Write-Evidence($Value, [string] $Name) {
    ConvertTo-Json -InputObject $Value -Depth 7 | Set-Content -LiteralPath (Join-Path $evidence $Name)
}

function Read-Adapter([int] $Index) {
    Get-NetAdapter -IncludeHidden | Where-Object { $_.ifIndex -eq $Index }
}

function Save-Network([string] $Phase) {
    $state = [ordered]@{
        time = [DateTimeOffset]::UtcNow
        adapters = @(Get-NetAdapter -IncludeHidden | Select-Object InterfaceGuid, ifIndex, Name, Status)
        routes = @(Get-NetRoute -PolicyStore ActiveStore |
            Select-Object InterfaceIndex, AddressFamily, DestinationPrefix, NextHop, RouteMetric, Protocol)
        dns = @(Get-DnsClientServerAddress | Select-Object InterfaceIndex, AddressFamily, ServerAddresses)
        metrics = @(Get-NetIPInterface -PolicyStore ActiveStore |
            Select-Object InterfaceIndex, AddressFamily, InterfaceMetric, AutomaticMetric, ConnectionState)
    }
    Write-Evidence $state "$Phase.network.json"
    $path = Join-Path $evidence "$Phase.wfp.xml"
    & netsh.exe wfp show filters "file=$path" | Out-File -FilePath (Join-Path $evidence "$Phase.wfp.log")
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $path -PathType Leaf)) { throw 'WFP snapshot failed.' }
    return $state
}

function Assert-ReserveIsolation($Network, [string] $Phase) {
    $automatic = '^(224\.0\.0\.0/4|255\.255\.255\.255/32|ff00::/8|fe80::/64|fe80:[0-9a-f:]+/128)$'
    $unexpected = @($Network.routes | Where-Object {
        $_.InterfaceIndex -eq $reserveIndex -and ($_.Protocol -ne 'Local' -or $_.DestinationPrefix -notmatch $automatic)
    })
    if ($unexpected.Count) { throw "The reserve owns a payload route during $Phase." }
    if ($Network.dns | Where-Object { $_.InterfaceIndex -eq $reserveIndex -and $_.ServerAddresses }) {
        throw "The reserve has DNS servers during $Phase."
    }
    if (!($Network.metrics | Where-Object InterfaceIndex -eq $reserveIndex)) { throw 'Missing reserve metrics.' }
    [xml] $filters = Get-Content -LiteralPath (Join-Path $evidence "$Phase.wfp.xml") -Raw
    $payload = 'Devour .*tunnel permit|Devour .*tunnel DNS permit'
    $keys = $filters.SelectNodes("//*[local-name()='filterKey']")
    if ($keys.Count -eq 0) { throw 'No WFP filter identities were captured.' }
    foreach ($key in $keys) {
        $name = $key.ParentNode.SelectSingleNode("*[local-name()='displayData']/*[local-name()='name']")
        if ($name -and $key.InnerText.Trim('{}').StartsWith($reserveKey) -and $name.InnerText -match $payload) {
            throw "The reserve owns a payload permit during $Phase."
        }
    }
}

function Read-Packets($Adapter) {
    $stats = Get-NetAdapterStatistics -Name $Adapter.Name -IncludeHidden
    [ordered]@{ received = $stats.ReceivedUnicastPackets; sent = $stats.SentUnicastPackets }
}

function Invoke-Traffic([int] $Seconds, [switch] $CutEntry) {
    $http = [System.Net.Http.HttpClientHandler]::new()
    $http.UseProxy = $false
    $client = [System.Net.Http.HttpClient]::new($http)
    $client.Timeout = [TimeSpan]::FromSeconds(2)
    $client.DefaultRequestHeaders.ConnectionClose = $true
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $snapshotTaken = $false
    try {
        if ($CutEntry) { Write-Host 'Cut only the old entry at the lab gateway now. Keep the reserve and underlay up.' }
        while ($timer.Elapsed.TotalSeconds -lt $Seconds) {
            if ($CutEntry -and !$snapshotTaken -and $timer.Elapsed.TotalSeconds -ge 3) {
                [void](Save-Network 'during-promotion')
                $snapshotTaken = $true
            }
            $time = [DateTimeOffset]::UtcNow
            $status = $null
            $peer = $null
            try {
                $reply = $client.GetAsync($TrafficUri).GetAwaiter().GetResult()
                try {
                    $status = [int]$reply.StatusCode
                    if ($reply.IsSuccessStatusCode) { $peer = $reply.Content.ReadAsStringAsync().GetAwaiter().GetResult().Trim() }
                } finally { $reply.Dispose() }
            } catch { $status = 0 }
            [pscustomobject]@{ started = $time; finished = [DateTimeOffset]::UtcNow; status = $status; peer = $peer }
            Start-Sleep -Milliseconds 200
        }
    } finally { $client.Dispose() }
}

function Assert-Egress($Requests, [ipaddress[]] $Allowed) {
    foreach ($request in $Requests | Where-Object { $_.status -in 200..299 }) {
        [ipaddress] $address = $null
        if (![ipaddress]::TryParse($request.peer, [ref] $address) -or $address -notin $Allowed) {
            throw 'The controlled HTTPS server observed an unexpected egress address.'
        }
    }
}

$modeTitle = switch ($ProtectionMode) {
    'NoBlocking' { 'Do not block internet' }
    'Normal' { 'Block while the VPN is on' }
    'Strict' { 'Always block (strict mode)' }
}
$modeConfirmed = Read-Host "While disconnected, check that Devour shows '$modeTitle'. Type $ProtectionMode to confirm"
if ($modeConfirmed -cne $ProtectionMode) { throw 'Protection mode was not confirmed.' }
Write-Evidence ([ordered]@{
    protectionMode = $ProtectionMode
    vpnEgress = @($AllowedEgress | ForEach-Object { $_.ToString() })
    underlayEgress = @($UnderlayEgress | ForEach-Object { $_.ToString() })
}) 'run.json'
[void](Save-Network 'before')
if ($ProtectionMode -eq 'NoBlocking') {
    $baselineTraffic = @(Invoke-Traffic 5)
    Write-Evidence $baselineTraffic 'underlay-baseline.json'
    Assert-Egress $baselineTraffic $UnderlayEgress
    if (!($baselineTraffic | Where-Object { $_.status -in 200..299 })) {
        throw 'The disconnected baseline did not confirm the underlay egress.'
    }
}
[void](Read-Host 'Connect and wait for Devour to display a ready reserve, then press Enter')
Get-NetAdapter -IncludeHidden | Format-Table ifIndex, Name, InterfaceGuid, Status | Out-Host
[int] $activeIndex = Read-Host 'Active adapter interface index'
[int] $reserveIndex = Read-Host 'Ready reserve adapter interface index'
$active = Read-Adapter $activeIndex
$reserve = Read-Adapter $reserveIndex
if (!$active -or !$reserve -or $active.InterfaceGuid -eq $reserve.InterfaceGuid) { throw 'Use two distinct adapters.' }
[uint64] $reserveLuid = 0
if ([DevourStandbyEvidence]::ConvertInterfaceIndexToLuid($reserveIndex, [ref] $reserveLuid) -ne 0) { throw 'Cannot resolve reserve LUID.' }
$reserveKey = '{0:x8}-{1:x4}-{2:x4}-' -f ($reserveLuid -band [uint64]4294967295), (($reserveLuid -shr 32) -band 65535), ($reserveLuid -shr 48)

Assert-ReserveIsolation (Save-Network 'standby-start') 'standby-start'
$beforeTraffic = Read-Packets $reserve
$beforeActive = Read-Packets $active
$traffic = @(Invoke-Traffic $StandbySeconds)
$afterTraffic = Read-Packets $reserve
$afterActive = Read-Packets $active
Write-Evidence ([ordered]@{ activeBefore = $beforeActive; activeAfter = $afterActive;
    reserveBefore = $beforeTraffic; reserveAfter = $afterTraffic; requests = $traffic }) 'standby-traffic.json'
Assert-ReserveIsolation (Save-Network 'standby-end') 'standby-end'
Assert-Egress $traffic $AllowedEgress
if (!($traffic | Where-Object { $_.status -in 200..299 }) -or $afterActive.sent -le $beforeActive.sent) {
    throw 'The test did not observe successful application traffic and active adapter transmission.'
}
if ($beforeTraffic.received -ne $afterTraffic.received -or $beforeTraffic.sent -ne $afterTraffic.sent) {
    throw 'Unicast payload counters moved on the reserve before the cut.'
}

$transitionTraffic = @(Invoke-Traffic $PromotionSeconds -CutEntry)
Write-Evidence $transitionTraffic 'promotion-traffic.json'
$promotionEgress = $AllowedEgress
if ($ProtectionMode -eq 'NoBlocking') { $promotionEgress += $UnderlayEgress }
Assert-Egress $transitionTraffic $promotionEgress
$promoted = Save-Network 'promoted'
$promotedAdapter = Read-Adapter $reserveIndex
$postPromotionTraffic = @(Invoke-Traffic 5)
Write-Evidence $postPromotionTraffic 'promoted-traffic.json'
Assert-Egress $postPromotionTraffic $AllowedEgress
if (!$promotedAdapter -or $promotedAdapter.InterfaceGuid -ne $reserve.InterfaceGuid -or
    (Read-Packets $promotedAdapter).sent -le $afterTraffic.sent -or
    !($postPromotionTraffic | Where-Object { $_.status -in 200..299 }) -or
    !($promoted.routes | Where-Object { $_.InterfaceIndex -eq $reserveIndex -and $_.Protocol -eq 'NetMgmt' })) {
    throw 'The same reserve interface did not take over the application traffic.'
}
if ($promoted.routes | Where-Object { $_.InterfaceIndex -eq $activeIndex -and $_.Protocol -eq 'NetMgmt' }) {
    throw 'The old active still owns a manual payload route.'
}
[void](Read-Host 'Record whether Devour shows a new ready reserve. Disconnect, then press Enter')
[void](Save-Network 'after-disconnect')
Write-Host "$ProtectionMode warm standby interface and application-traffic checks passed. Evidence in $evidence"
