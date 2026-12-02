#Requires -Version 7.0
<#
.SYNOPSIS
Tests warm handover by interrupting one WireGuard device on its entry.
.DESCRIPTION
Use on an authorized Windows lab client already connected with a Ready reserve.
Supply the pre-fault adapter aliases. The SSH destination must be reachable
over an independent management path, with a trusted host key and root or
passwordless sudo. The entry must have
systemd-run and iptables. A transient server timer removes the uniquely tagged
rule even if the monitoring client closes or loses connectivity.

With ClientTunnelAddress, the FORWARD rule drops packets from the device's
assigned IPv4 tunnel address. WireGuard handshakes remain available during the
forwarding outage and changing the NAT source port cannot restore forwarding.
With ClientPublicAddress, ClientSourcePort and EntryUdpPort, the INPUT rule
matches the exact UDP tuple observed on the entry after NAT. OUTPUT is untouched.
Use JumpSsh for an independently reachable management host with a trusted host
key and SSH TCP forwarding to the entry. Configure the jump's host key and
noninteractive authentication in OpenSSH. Its route must survive the drop,
for example by using a Direct rule for the management host. The entry login
still uses EntrySsh.

The HTTPS URL must return 204 at the supplied IPv4 address. Traffic is sent
without a proxy and evaluated against the best route before and after each
request. The old route must give way to the exact reserve adapter while the
drop is in force. Supply an unused evidence file.
#>
[CmdletBinding(DefaultParameterSetName = 'ExactTuple')]
param(
    [Parameter(Mandatory)][ValidatePattern('^(?:[a-zA-Z0-9_.-]+@)?[a-zA-Z0-9][a-zA-Z0-9.-]*$')]
    [string] $EntrySsh,
    [ValidateRange(1, 65535)][int] $SshPort = 22,
    [Parameter(Mandatory, ParameterSetName = 'ExactTuple')][ipaddress] $ClientPublicAddress,
    [Parameter(Mandatory, ParameterSetName = 'ExactTuple')][ValidateRange(1, 65535)][int] $ClientSourcePort,
    [Parameter(Mandatory, ParameterSetName = 'ExactTuple')][ValidateRange(1, 65535)][int] $EntryUdpPort,
    [Parameter(Mandatory)][string] $ActiveAdapter,
    [Parameter(Mandatory)][string] $ReserveAdapter,
    [Parameter(Mandatory)][uri] $ProbeUri,
    [Parameter(Mandatory)][ipaddress] $ProbeAddress,
    [Parameter(Mandatory)][string] $EvidenceFile,
    [ValidateRange(20, 180)][int] $DropSeconds = 90,
    [ValidatePattern('^(?:[a-zA-Z0-9_.-]+@)?[a-zA-Z0-9][a-zA-Z0-9.-]*$')]
    [string] $JumpSsh,
    [ValidateRange(1, 65535)][int] $JumpSshPort = 22,
    [Parameter(Mandatory, ParameterSetName = 'TunnelSource')][ipaddress] $ClientTunnelAddress
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$faultMode = $PSCmdlet.ParameterSetName
$source = if ($faultMode -eq 'TunnelSource') { $ClientTunnelAddress } else { $ClientPublicAddress }
if ($source.AddressFamily -ne 'InterNetwork' -or $ProbeAddress.AddressFamily -ne 'InterNetwork' -or
    !$ProbeUri.IsAbsoluteUri -or $ProbeUri.Scheme -cne 'https' -or $ProbeUri.UserInfo -or
    $ProbeUri.HostNameType -ne 'Dns') {
    throw 'Supply IPv4 addresses and a trusted HTTPS probe hostname without credentials.'
}
$active = @(Get-NetAdapter | Where-Object Name -eq $ActiveAdapter)
$reserve = @(Get-NetAdapter | Where-Object Name -eq $ReserveAdapter)
if ($active.Count -ne 1 -or $reserve.Count -ne 1 -or $active[0].Status -ne 'Up' -or
    $reserve[0].Status -ne 'Up' -or $active[0].InterfaceGuid -eq $reserve[0].InterfaceGuid) {
    throw 'The two distinct pre-fault adapters must both be Up.'
}
if ($faultMode -eq 'TunnelSource') {
    $tunnelIp = $ClientTunnelAddress.ToString()
    if (-not (Get-NetIPAddress -InterfaceIndex $active[0].InterfaceIndex -AddressFamily IPv4 |
            Where-Object { $_.IPAddress -eq $tunnelIp -and $_.AddressState -eq 'Preferred' })) {
        throw 'ClientTunnelAddress must be a preferred IPv4 address on ActiveAdapter.'
    }
    $chain = 'FORWARD'
    $match = "-s $tunnelIp/32"
} else {
    $chain = 'INPUT'
    $match = "-p udp -s $ClientPublicAddress --sport $ClientSourcePort --dport $EntryUdpPort"
}
$null = New-Item -Path $EvidenceFile -ItemType File
$timer = [Diagnostics.Stopwatch]::StartNew()
$resolve = '{0}:{1}:{2}' -f $ProbeUri.IdnHost, $ProbeUri.Port, $ProbeAddress
$unit = 'devour-entry-drop-' + [guid]::NewGuid().ToString('N')
$ssh = Get-Command ssh.exe -CommandType Application
$curl = Get-Command curl.exe -CommandType Application

function Write-Observation([string] $Event, [hashtable] $Fields) {
    $row = @{ event = $Event; utc = [DateTimeOffset]::UtcNow; elapsed_ms = $timer.ElapsedMilliseconds } + $Fields
    Add-Content -LiteralPath $EvidenceFile -Value ($row | ConvertTo-Json -Compress) -Encoding utf8
}

function Read-ProbeRoute {
    $route = Find-NetRoute -RemoteIPAddress $ProbeAddress.ToString() -ErrorAction SilentlyContinue |
        Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' } | Select-Object -First 1
    if ($route) {
        $adapter = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex -ErrorAction SilentlyContinue
        if ($adapter) { return [guid]$adapter.InterfaceGuid }
    }
    return [guid]::Empty
}

function Measure-Probe {
    $start = $timer.ElapsedMilliseconds
    $before = Read-ProbeRoute
    $status = & $curl.Source --silent --noproxy '*' --resolve $resolve --connect-timeout 0.8 --max-time 1.2 `
        --output NUL --write-out '%{http_code}' -- $ProbeUri.AbsoluteUri
    $curlExit = $LASTEXITCODE
    $after = Read-ProbeRoute
    $sample = @{
        started_ms = $start; completed_ms = $timer.ElapsedMilliseconds
        before = $before.ToString(); after = $after.ToString()
        curl_exit = $curlExit; http_status = $status; reachable = ($curlExit -eq 0 -and $status -eq '204')
    }
    Write-Observation 'https' $sample
    return $sample
}

$baseline = Measure-Probe
$activeGuid = ([guid]$active[0].InterfaceGuid).ToString()
$reserveGuid = ([guid]$reserve[0].InterfaceGuid).ToString()
if (!$baseline.reachable -or $baseline.before -ne $activeGuid -or $baseline.after -ne $activeGuid) {
    throw 'The pre-fault HTTPS probe must pass through the active adapter.'
}

# Schedule removal before insertion. Each invocation owns only the rule tagged
# with its unique unit name. SSH loss after insertion leaves the timer armed.
$remote = @'
set -eu
iptables=$(command -v iptables)
set -- @MATCH@ -m comment --comment @UNIT@ -j DROP
systemd-run --quiet --unit=@UNIT@ --on-active=@SECONDS@s --timer-property=AccuracySec=1ms \
    "$iptables" -w -D @CHAIN@ "$@"
"$iptables" -w 5 -I @CHAIN@ 1 "$@"
"$iptables" -w 5 -C @CHAIN@ "$@"
printf '%s\n' DEVOUR_DROP_APPLIED
'@
$remote = $remote.Replace('@MATCH@', $match).Replace('@CHAIN@', $chain).
    Replace('@UNIT@', $unit).Replace('@SECONDS@', "$DropSeconds")
$startInfo = [Diagnostics.ProcessStartInfo]::new($ssh.Source)
$startInfo.RedirectStandardInput = $startInfo.RedirectStandardOutput = $true
$startInfo.RedirectStandardError = $true
$startInfo.UseShellExecute = $false
$entryCommand = 'if [ "$(id -u)" -eq 0 ]; then exec sh -s; else exec sudo -n sh -s; fi'
$sshArgs = @('-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5')
if ($JumpSsh) { $sshArgs += @('-J', ('{0}:{1}' -f $JumpSsh, $JumpSshPort)) }
$sshArgs += @('-p', "$SshPort", '--', $EntrySsh, $entryCommand)
foreach ($arg in $sshArgs) {
    $startInfo.ArgumentList.Add($arg)
}

$firstLoss = $null
$firstRecovery = $null
$promotion = $null
$dropAcknowledged = $null
$dropStarted = $timer.ElapsedMilliseconds
Write-Observation 'request_drop' @{ unit = $unit; fault_mode = $faultMode; chain = $chain; duration_seconds = $DropSeconds }
$process = [Diagnostics.Process]::Start($startInfo)
try {
    $ack = $process.StandardOutput.ReadToEndAsync()
    $errors = $process.StandardError.ReadToEndAsync()
    $process.StandardInput.Write(($remote -replace "`r`n", "`n") + "`n")
    $process.StandardInput.Close()
    $acknowledged = $false
    # Use the pre-SSH timestamp as a conservative cutoff. A probe completing
    # after this point cannot prove recovery while the timed drop was in force.
    $earliestRemoval = $dropStarted + $DropSeconds * 1000
    while ($timer.ElapsedMilliseconds -lt ($earliestRemoval + 12000)) {
        if (!$acknowledged -and $process.HasExited -and $ack.IsCompleted -and $errors.IsCompleted) {
            if ($process.ExitCode -ne 0 -or 'DEVOUR_DROP_APPLIED' -notin ($ack.Result -split '\r?\n')) {
                throw "Entry rule application failed for $unit. SSH exit $($process.ExitCode). $($errors.Result)"
            }
            $acknowledged = $true
            $dropAcknowledged = $timer.ElapsedMilliseconds
            Write-Observation 'drop_acknowledged' @{ unit = $unit; fault_latest_ms = $dropAcknowledged }
        }
        if (!$acknowledged -and $timer.ElapsedMilliseconds -gt ($dropStarted + 12000)) {
            throw "No server acknowledgement for $unit. The server timer owns cleanup if the drop was installed."
        }
        $sample = Measure-Probe
        if (!$sample.reachable -and $null -eq $firstLoss) { $firstLoss = $sample.completed_ms }
        if ($sample.reachable -and $null -ne $firstLoss -and $null -eq $firstRecovery) {
            $firstRecovery = $sample.completed_ms
        }
        if ($acknowledged -and $sample.reachable -and $sample.before -eq $reserveGuid -and
            $sample.after -eq $reserveGuid -and $sample.completed_ms -lt $earliestRemoval) {
            $promotion = $sample.completed_ms
            break
        }
        Start-Sleep -Milliseconds 200
    }
} finally {
    if (!$process.HasExited) { $process.Kill() }
    $process.Dispose()
}

# The actual insertion is between the local request and the server's ACK.
# Require the upper bound to meet the target, regardless of when polling
# first saw loss. Both timestamps use this client's monotonic clock.
$promotionLatency = if ($null -ne $promotion) { $promotion - $dropStarted } else { $null }
$promotionLatencyLowerBound = if ($null -ne $promotion) {
    [Math]::Max(0, $promotion - $dropAcknowledged)
} else { $null }
$lossDuration = if ($null -ne $firstRecovery) { $firstRecovery - $firstLoss } else { $null }
$passed = $null -ne $promotionLatency -and $promotionLatency -le 10000
Write-Observation 'result' @{
    unit = $unit; fault_mode = $faultMode; chain = $chain; passed = $passed; first_failed_probe_ms = $firstLoss
    first_https_recovery_ms = $firstRecovery; observed_loss_ms = $lossDuration
    reserve_traffic_ms = $promotion; time_to_reserve_https_upper_bound_ms = $promotionLatency
    time_to_reserve_https_lower_bound_ms = $promotionLatencyLowerBound
    promotion_latency_ms = $promotionLatency; target_ms = 10000
}
if (!$passed) { throw 'The exact reserve did not carry HTTPS within the 10-second target during the drop.' }
Write-Output "PASS: exact reserve carried HTTPS within $promotionLatency ms of the drop. The server timer removes $unit."
