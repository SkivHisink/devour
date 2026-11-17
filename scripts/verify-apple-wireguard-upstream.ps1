<#
.SYNOPSIS
Verifies the exact audited WireGuard Apple source used by RBWA0001.

.DESCRIPTION
Performs a read-only verification of a supplied official checkout. It checks
the exact tag, commit, tree, critical file sizes and SHA-256 values, plus the
WireGuardKit and Go bridge surfaces consumed by the packet-tunnel candidate.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $SourceDirectory,

    [string] $GitExecutable = 'git'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$expectedTag = '1.0.16-27'
$expectedCommit = '2fec12a6e1f6e3460b6ee483aa00ad29cddadab1'
$expectedTree = 'ebaa103174a51e5738124bbf7dd064c33f3ad313'
$expectedFiles = @(
    [pscustomobject]@{
        Path = 'Package.swift'; Bytes = 1082L
        Sha256 = 'c4c139ab51974baf54621d2df36f137cda21ac1cd0e9f84f890ec93228f02127'
    },
    [pscustomobject]@{
        Path = 'Sources/WireGuardKit/WireGuardAdapter.swift'; Bytes = 18111L
        Sha256 = 'a1703bd7c6482b7c5a29ea9cb60a18f6a011cdbbb79568be75f41221331f19fb'
    },
    [pscustomobject]@{
        Path = 'Sources/WireGuardKit/PacketTunnelSettingsGenerator.swift'; Bytes = 9142L
        Sha256 = '11e6736481fa0c6f1ae1235bb903219c853321bac18f5dc90288361bbb18b0c2'
    },
    [pscustomobject]@{
        Path = 'Sources/WireGuardKitGo/Makefile'; Bytes = 2391L
        Sha256 = '85482d7a62676bc17a13c143cebab6eb1731955cfe28640372ee26d6597b875c'
    },
    [pscustomobject]@{
        Path = 'Sources/WireGuardKitGo/api-apple.go'; Bytes = 4949L
        Sha256 = '5f6b21c5eac89b5561a512c4c9592b49bf840ba159f5956817b4322633781591'
    },
    [pscustomobject]@{
        Path = 'Sources/WireGuardKitGo/go.mod'; Bytes = 326L
        Sha256 = 'f44db8f2dd431463f20041a5d4c35cf0fd07b3ad7ba0222a19243df3406620d8'
    },
    [pscustomobject]@{
        Path = 'Sources/WireGuardNetworkExtension/PacketTunnelProvider.swift'; Bytes = 5041L
        Sha256 = '3afc5566a3633095d39a4f63b2712b5ce655f387e28a0645a1f776d245012135'
    },
    [pscustomobject]@{
        Path = 'COPYING'; Bytes = 1102L
        Sha256 = '74748557746a85e8cfead6ee35f50a9ef7e4dafa3180d906500c93b314244c68'
    }
)

if (-not (Test-Path -LiteralPath $SourceDirectory -PathType Container)) {
    throw "WireGuard Apple source directory does not exist: '$SourceDirectory'."
}
$sourceRoot = (Resolve-Path -LiteralPath $SourceDirectory).Path
$gitPath = (Get-Command -Name $GitExecutable -CommandType Application `
    -ErrorAction Stop | Select-Object -First 1).Source

function Invoke-CheckedGit {
    param([Parameter(Mandatory = $true)][string[]] $Arguments)
    $output = & $gitPath -C $sourceRoot @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "git $($Arguments -join ' ') failed: $(($output | Out-String).Trim())"
    }
    return ($output | Out-String).Trim()
}

$actualCommit = Invoke-CheckedGit -Arguments @('rev-parse', 'HEAD')
$actualTree = Invoke-CheckedGit -Arguments @('rev-parse', 'HEAD^{tree}')
if ($actualCommit -cne $expectedCommit -or $actualTree -cne $expectedTree) {
    throw "WireGuard Apple identity mismatch: commit='$actualCommit', tree='$actualTree'."
}
$tags = @((Invoke-CheckedGit -Arguments @('tag', '--points-at', 'HEAD')) `
    -split "`r?`n")
if ($expectedTag -cnotin $tags) {
    throw "WireGuard Apple tag '$expectedTag' does not point at HEAD."
}

foreach ($expected in $expectedFiles) {
    $path = Join-Path $sourceRoot ($expected.Path -replace '/', '\')
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Pinned upstream file is missing: '$($expected.Path)'."
    }
    $item = Get-Item -LiteralPath $path
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($item.Length -ne $expected.Bytes -or $hash -cne $expected.Sha256) {
        throw "Pinned upstream file mismatch: '$($expected.Path)'."
    }
}

$package = Get-Content -LiteralPath (Join-Path $sourceRoot 'Package.swift') -Raw
$adapter = Get-Content -LiteralPath `
    (Join-Path $sourceRoot 'Sources\WireGuardKit\WireGuardAdapter.swift') -Raw
$settingsGenerator = Get-Content -LiteralPath `
    (Join-Path $sourceRoot 'Sources\WireGuardKit\PacketTunnelSettingsGenerator.swift') -Raw
$makefile = Get-Content -LiteralPath `
    (Join-Path $sourceRoot 'Sources\WireGuardKitGo\Makefile') -Raw
$readme = Get-Content -LiteralPath (Join-Path $sourceRoot 'README.md') -Raw
$settingsIndex = $adapter.IndexOf(
    'try self.setNetworkSettings', [System.StringComparison]::Ordinal)
$backendIndex = $adapter.IndexOf(
    'try self.startWireGuardBackend', [System.StringComparison]::Ordinal)
if (-not $package.Contains('.library(name: "WireGuardKit"') -or
    -not $package.Contains('dependencies: ["WireGuardKitGo", "WireGuardKitC"]') -or
    $settingsIndex -lt 0 -or $backendIndex -le $settingsIndex -or
    -not $adapter.Contains('settingsGenerator.uapiConfiguration()') -or
    -not $adapter.Contains('wgTurnOn(wgConfig, tunnelFileDescriptor)') -or
    -not $settingsGenerator.Contains('private_key=\(tunnelConfiguration.interface.privateKey.hexKey)') -or
    -not $settingsGenerator.Contains('preshared_key=\(preSharedKey)') -or
    -not $makefile.Contains('GOOS_iphoneos := ios') -or
    -not $makefile.Contains('GOOS_macosx := darwin') -or
    -not $readme.Contains('go 1.19')) {
    throw 'Pinned WireGuard Apple integration surface changed.'
}

Write-Output 'WireGuard Apple upstream pin PASS'
Write-Output "tag=$expectedTag"
Write-Output "commit=$actualCommit"
Write-Output "tree=$actualTree"
Write-Output 'audited-order=setTunnelNetworkSettings,wgTurnOn'
Write-Output 'secret-bridge=TEXT-UAPI-REQUIRES-REPLACEMENT'
Write-Output 'integration=FAIL-CLOSED-RBWA0001'
