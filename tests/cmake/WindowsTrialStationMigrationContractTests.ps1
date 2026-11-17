[CmdletBinding()]
param([Parameter(Mandatory = $true)][string] $SourceDirectory)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$path = Join-Path $SourceDirectory 'scripts/windows/check-trialstation-migration.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'TrialStation migration gate has PowerShell parse errors.' }
$body = $ast.Extent.Text
foreach ($required in @(
    'BackupConfirmed', 'PhysicalConsoleConfirmed', 'Registry64',
    'OpenVPN 2.4.10-I601-Win10', 'Get-Process -Name openvpn',
    'Get-AuthenticodeSignature', 'Get-FileHash',
    '83c987df1c2320001aef74fcd3d42de4b8ca7fda4f39b6f585357805a9d43a29'
)) {
    if (-not $body.Contains($required)) { throw "Migration gate lost required check: $required" }
}
$forbidden = @('Remove-Item','Remove-ItemProperty','Set-ItemProperty','New-Item',
    'Stop-Process','Stop-Service','Start-Process','Invoke-WebRequest','Invoke-RestMethod',
    'msiexec','sc.exe','pnputil.exe','tapctl.exe')
$commands = @($ast.FindAll({ param($node)
    $node -is [Management.Automation.Language.CommandAst]
}, $true) | ForEach-Object { $_.GetCommandName() })
foreach ($command in $forbidden) {
    if ($commands -icontains $command) { throw "Migration gate gained a mutation command: $command" }
}
if ($body -match '(?i)\.ovpn|\.pem|\.key|\.pfx|config\\|secrets\\') {
    # Documentation may say "profiles"; the gate must never enumerate/read
    # credential-bearing file paths, not even to hash or back them up.
    throw 'Migration gate references credential-bearing file paths.'
}
$definition = $ast.Find({ param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -ceq 'Assert-TrialStationMigrationReadiness'
}, $false)
if ($null -eq $definition) { throw 'Read-only gate entry point is absent.' }
. ([scriptblock]::Create($definition.Extent.Text))
foreach ($case in @(
    @{ Backup = $false; Console = $false },
    @{ Backup = $true; Console = $false },
    @{ Backup = $false; Console = $true }
)) {
    $rejected = $false
    try {
        Assert-TrialStationMigrationReadiness -InstallerPath 'C:\Recovery\old.exe' `
            -Backup $case.Backup -Console $case.Console
    } catch {
        if ($_.Exception.Message -notmatch 'backup and independent physical') { throw }
        $rejected = $true
    }
    if (-not $rejected) { throw 'Missing operator confirmations reached disk or registry checks.' }
}
Write-Host 'TrialStation migration contract passed (read-only; no VPN, registry or credentials accessed).'
