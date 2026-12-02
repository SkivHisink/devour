#Requires -Version 7.0
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Records live evidence for the four unsupported Windows native application-policy combinations.
.DESCRIPTION
Run on a lab machine with an installed Devour build, an enrolled profile offering
WireGuard, AmneziaWG and Xray, and the English UI language. Start disconnected.
Set the application policy in Devour with an Xray protocol selected when prompted.
Use the same executable entry for both modes. The script issues explicit protocol
requests through devour-cli and records route and WFP snapshots. It requires the
application-policy rejection, so timeouts and unrelated errors fail the check.
#>
param(
    [Parameter(Mandatory)][string] $CliPath,
    [Parameter(Mandatory)][string] $EvidenceDirectory
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$cli = (Get-Item -LiteralPath $CliPath).FullName
$evidence = (New-Item -ItemType Directory -Path $EvidenceDirectory).FullName
$nativeNames = '^(Devour Tunnel|DevourAmneziaWireGuard)'
$tunnelPermits = 'Devour (tunnel permit IPv[46]|selected application tunnel permit|routing rule proxy tunnel permit)'
$refusal = 'The selected protocol cannot route by application.'

function Save-NativeState([string] $Label) {
    $routes = @(Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.InterfaceAlias -match $nativeNames } |
        Select-Object InterfaceAlias, InterfaceIndex, AddressFamily, DestinationPrefix, NextHop, RouteMetric)
    ConvertTo-Json -InputObject $routes | Set-Content -LiteralPath (Join-Path $evidence "$Label.routes.json")
    $filters = Join-Path $evidence "$Label.wfp.xml"
    & netsh.exe wfp show filters "file=$filters" | Out-Null
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $filters -PathType Leaf)) {
        throw "WFP snapshot failed for $Label."
    }
    return $routes.Count -eq 0 -and !(Select-String -LiteralPath $filters -Pattern $tunnelPermits -Quiet)
}

$results = foreach ($mode in @('Exclude', 'Include')) {
    $confirmation = Read-Host "While disconnected, save the $mode application policy in Devour. Type $mode to proceed"
    if ($confirmation -cne $mode) { throw 'Policy setup was not confirmed.' }
    foreach ($protocol in @('wireguard', 'amneziawg')) {
        $label = "$protocol-$mode"
        if (!(Save-NativeState "$label.before")) { throw "Start $label with Devour disconnected." }
        $lines = & $cli connect --protocol $protocol --timeout 30 --hold 1 2>&1
        $code = $LASTEXITCODE
        $transcript = $lines | Out-String
        $transcript | Set-Content -LiteralPath (Join-Path $evidence "$label.cli.txt")
        $clean = Save-NativeState "$label.after"
        [pscustomobject]@{
            protocol = $protocol
            mode = $mode
            exitCode = $code
            refused = $code -eq 1 -and $transcript.Contains($refusal) -and !$transcript.Contains('time to online ms:')
            noNativePayloadAfter = $clean
        }
        if (!$clean) { break }
    }
    if (!$clean) { break }
}
ConvertTo-Json -InputObject @($results) | Set-Content -LiteralPath (Join-Path $evidence 'results.json')
$results | Format-Table -AutoSize
if (@($results).Count -ne 4 -or ($results | Where-Object { !$_.refused -or !$_.noNativePayloadAfter })) {
    throw "Native application-policy refusal checks did not pass. See $evidence."
}
