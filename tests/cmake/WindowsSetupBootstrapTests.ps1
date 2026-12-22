[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $SourceDirectory,
    [string] $BootstrapExecutable
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'High'
$scriptPath = Join-Path $SourceDirectory 'scripts/build-windows-setup.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Setup packaging script has PowerShell parse errors.' }
# Load pure helpers only: never execute packaging, msiexec, UAC, registry,
# adapter inventory, service control, or either installer on this workstation.
foreach ($node in $ast.FindAll({ param($item) $item -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($node.Extent.Text))
}
function Assert-True { param([bool] $Condition, [string] $Message); if (-not $Condition) { throw $Message } }
function Assert-Rejected {
    param([scriptblock] $Action, [string] $Pattern)
    try { & $Action | Out-Null } catch { if ($_.Exception.Message -notmatch $Pattern) { throw }; return }
    throw "Expected Setup rejection: $Pattern"
}
$pins = Get-Content -LiteralPath (Join-Path $SourceDirectory 'cmake/ProtocolEnginePins.cmake') -Raw
$native = Get-Content -LiteralPath (Join-Path $SourceDirectory 'packaging/windows/DevourSetup.cpp') -Raw
$legacyAdmission = Get-Content -LiteralPath (Join-Path $SourceDirectory 'packaging/windows/OpenVpnLegacyAdmission.h') -Raw
foreach ($pin in @('DEVOUR_OPENVPN_WINDOWS_AMD64_MSI_BYTES', 'DEVOUR_OPENVPN_WINDOWS_AMD64_MSI_SHA256',
                    'DEVOUR_OPENVPN_WINDOWS_SIGNER_THUMBPRINT', 'DEVOUR_OPENVPN_WINDOWS_EXECUTABLE_SHA256',
                    'DEVOUR_OPENVPN_WINDOWS_LIBCRYPTO_SHA256', 'DEVOUR_OPENVPN_WINDOWS_LIBSSL_SHA256',
                    'DEVOUR_OPENVPN_WINDOWS_PKCS11_SHA256', 'DEVOUR_OPENVPN_WINDOWS_VCRUNTIME_SHA256',
                    'DEVOUR_OPENVPN_WINDOWS_VCRUNTIME_SIGNER_THUMBPRINT', 'DEVOUR_OPENVPN_WINDOWS_TAPCTL_SHA256')) {
    $value = Get-DevourSetupPin $pins $pin
    Assert-True ($native.Contains($value)) "Native Setup and ProtocolEnginePins.cmake differ: $pin"
}
Assert-Rejected { Get-DevourSetupPin 'set(X "one")' 'MISSING' } 'missing or ambiguous'
Assert-Rejected { Get-DevourSetupPin "set(X `"one`")`nset(X `"two`")" 'X' } 'missing or ambiguous'
Write-Host 'PASS native Setup uses the same exact OpenVPN installer, signer and six runtime hashes as the provisioner pins'

$metadata = @{
    BootstrapBytes = [UInt64]4096; OpenVpnBytes = [UInt64]5865472; DevourBytes = [UInt64]2048
    BootstrapSha256 = ('a' * 64); OpenVpnSha256 = '20a9b2831cc3be26c250caf60891c230f3bf3e1e7bd6e17b4e182f166026377a'
    DevourSha256 = ('b' * 64); Version = '0.4.5'
}
$footer = New-DevourSetupFooter @metadata
Assert-True ($footer.Length -eq 192) 'Native/footer packed size differs.'
$stream = [IO.MemoryStream]::new()
try {
    $total = [Int64]($metadata.BootstrapBytes + $metadata.OpenVpnBytes + $metadata.DevourBytes + 192)
    $stream.SetLength($total); $stream.Position = $total - 192; $stream.Write($footer, 0, $footer.Length)
    $parsed = Read-DevourSetupFooter $stream
    foreach ($name in $metadata.Keys) { Assert-True ($parsed[$name] -ceq $metadata[$name]) "Setup footer changed field $name" }
    $stream.SetLength($total + 1)
    Assert-Rejected { Read-DevourSetupFooter $stream } 'footer'
    $stream.SetLength($total); $stream.Position = $total - 1; $stream.WriteByte(1)
    Assert-Rejected { Read-DevourSetupFooter $stream } 'reserved metadata'
    $stream.Position = $total - 192; $stream.Write($footer, 0, $footer.Length)
    Assert-Rejected { Assert-DevourSetupPayload $stream } 'SHA-256 mismatch'
}
finally { $stream.Dispose() }
foreach ($bad in @(
    @{ BootstrapBytes = [UInt64]1 }, @{ BootstrapBytes = [UInt64]16777217 },
    @{ OpenVpnBytes = [UInt64]5865471 }, @{ DevourBytes = [UInt64]268435457 },
    @{ Version = '0.3.51' }, @{ OpenVpnSha256 = ('c' * 64) }, @{ DevourSha256 = ('B' * 64) })) {
    $fixtureMetadata = $metadata.Clone(); foreach ($key in $bad.Keys) { $fixtureMetadata[$key] = $bad[$key] }
    Assert-Rejected { New-DevourSetupFooter @fixtureMetadata } 'contract|canonical lowercase'
}
Write-Host 'PASS bounded footer round trip; truncation, trailing data, reserved data, wrong version, pins and hashes are rejected'

$buffer = [Text.Encoding]::ASCII.GetBytes('prefix-payload-suffix')
$hashStream = [IO.MemoryStream]::new($buffer)
$sha = [Security.Cryptography.SHA256]::Create()
try {
    $expected = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes('payload')))).Replace('-', '').ToLowerInvariant()
    $hashStream.Position = 3
    Assert-True ((Get-DevourSetupRegionSha256 $hashStream 7 7) -ceq $expected) 'Setup streamed range SHA-256 differs.'
    Assert-True ($hashStream.Position -eq 3) 'Setup hash helper changed caller position.'
    Assert-Rejected { Get-DevourSetupRegionSha256 $hashStream 100 1 } 'exceeds'
    Assert-Rejected { Get-DevourSetupRegionSha256 $hashStream 1 100 } 'exceeds'
}
finally { $hashStream.Dispose(); $sha.Dispose() }
Write-Host 'PASS streamed SHA-256 covers exactly the requested payload range and rejects overflow'

$proof = [pscustomobject]@{
    schema = 'devour.windows-msi-proof.v1'
    verdict = 'UNSIGNED_MSI_PAYLOAD_AND_METADATA_VERIFIED_NOT_INSTALLER_LIFECYCLE_ACCEPTED'
    outputMsi = 'Devour-0.4.5-Windows-AMD64.msi'; outputMsiSha256 = ('a' * 64); outputMsiBytes = 123456
    inputZip = 'Devour-0.4.5.zip'; inputZipSha256 = ('b' * 64)
    msi = [pscustomobject]@{ productVersion = '0.4.5'; architecture = 'x64'; installScope = 'perMachine'; upgradeCode = '{3293EA6A-A489-504C-B448-46C35EB18FB8}' }
    payload = [pscustomobject]@{ comparison = 'EXACT_RELATIVE_PATH_LENGTH_AND_SHA256_MATCH' }
}
$proofArguments = @($proof, $proof.outputMsi, $proof.outputMsiSha256, [Int64]123456, $proof.inputZip, $proof.inputZipSha256)
Assert-DevourSetupMsiProof @proofArguments
$proof.outputMsiSha256 = 'c' * 64
Assert-Rejected { Assert-DevourSetupMsiProof @proofArguments } 'exact verified'
$proof.outputMsiSha256 = 'a' * 64; $proof.msi.productVersion = '0.3.51'
Assert-Rejected { Assert-DevourSetupMsiProof @proofArguments } 'exact verified'
$proof.msi.productVersion = '0.4.5'; $proof.payload.comparison = 'unchecked'
Assert-Rejected { Assert-DevourSetupMsiProof @proofArguments } 'exact verified'
Write-Host 'PASS Setup accepts only the exact current Devour MSI proof and its audited input ZIP'

[xml]$wxs = Get-Content -LiteralPath (Join-Path $SourceDirectory 'packaging/windows/devour-desktop-shortcut.wxs') -Raw
$enableProperty = @($wxs.SelectNodes("//*[local-name()='Property' and @Id='DEVOUR_ENABLE_OPENVPN']"))
Assert-True ($enableProperty.Count -eq 1 -and $enableProperty[0].Value -ceq '0' -and $enableProperty[0].Secure -ceq 'yes') 'OpenVPN Setup property must be secure and default to zero.'
$propertyGuard = @($wxs.SelectNodes("//*[local-name()='Launch' and starts-with(@Message,'RB_OPENVPN_SETUP_PROPERTY:')]"))
Assert-True ($propertyGuard.Count -eq 1 -and $propertyGuard[0].Condition -ceq 'DEVOUR_ENABLE_OPENVPN = "0" OR DEVOUR_ENABLE_OPENVPN = "1"') 'MSI must reject malformed OpenVPN enable properties before the deferred actions.'
$failureProperty = @($wxs.SelectNodes("//*[local-name()='Property' and @Id='DEVOUR_OPENVPN_FAILURE_HEX']"))
Assert-True ($failureProperty.Count -eq 1 -and $failureProperty[0].Secure -ceq 'yes' -and $failureProperty[0].Hidden -ceq 'yes') 'Optional failure metadata must use secure hidden MSI transport.'
$defaultCommand = '"[System64Folder]WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "[INSTALL_ROOT]install-devour.ps1" -AcknowledgeUnsignedCanary -DeferInstallSuccess [DevourSetupLaunchOption] -WireGuardOnly -TargetUserSid [DevourTargetUserSid] -InstallAttemptId [DevourInstallAttempt] -OpenVpnSetupFailureHex "[DEVOUR_OPENVPN_FAILURE_HEX]"'
$enabledCommand = $defaultCommand.Replace('-WireGuardOnly -TargetUserSid', '-WireGuardOnly -EnableExistingOpenVpn -TargetUserSid')
foreach ($action in @('DevourStageRelocation', 'DevourProvisionService')) {
    $branches = @($wxs.SelectNodes("//*[local-name()='SetProperty' and @Id='$action']"))
    Assert-True ($branches.Count -eq 2) "Expected exactly two fixed command branches for $action"
    $baseCondition = if ($action -ceq 'DevourStageRelocation') { 'DevourLegacyUpgradeDetected AND NOT REMOVE~="ALL"' } else { 'NOT REMOVE~="ALL"' }
    $disabled = @($branches | Where-Object { $_.Condition -ceq ($baseCondition + ' AND DEVOUR_ENABLE_OPENVPN = "0"') })
    $enabled = @($branches | Where-Object { $_.Condition -ceq ($baseCondition + ' AND DEVOUR_ENABLE_OPENVPN = "1"') })
    Assert-True ($disabled.Count -eq 1 -and $disabled[0].Value -ceq $defaultCommand) "Default command changed for $action"
    Assert-True ($enabled.Count -eq 1 -and $enabled[0].Value -ceq $enabledCommand -and $enabled[0].Action -ceq ($action + 'OpenVpn')) "Setup-enabled command must use the constant EnableExistingOpenVpn switch for $action"
    foreach ($branch in $branches) {
        Assert-True ($branch.Before -ceq $action -and $branch.Sequence -ceq 'execute' -and -not $branch.Value.Contains('[DEVOUR_ENABLE_OPENVPN]')) "Unsafe OpenVPN property interpolation or command ordering for $action"
    }
    $deferred = @($wxs.SelectNodes("//*[local-name()='CustomAction' and @Id='$action']"))
    Assert-True ($deferred.Count -eq 1 -and $deferred[0].Execute -ceq 'deferred' -and $deferred[0].Impersonate -ceq 'no' -and $deferred[0].Return -ceq 'check') "The $action operation must remain a checked SYSTEM deferred action."
}
Write-Host 'PASS MSI secure zero-default OpenVPN property rejects malformed values and selects only fixed stage/final commands'

$guard = Get-Content -LiteralPath (Join-Path $SourceDirectory 'packaging/windows/DevourMsiGuard.cpp') -Raw
$launchProperty=@($wxs.SelectNodes("//*[local-name()='Property' and @Id='DEVOUR_SETUP_LAUNCHES_APP']"))
Assert-True ($launchProperty.Count -eq 1 -and $launchProperty[0].Value -ceq '0' -and
    $launchProperty[0].Secure -ceq 'yes' -and
    $guard.Contains('setupLaunchesApp!=L"0"&&setupLaunchesApp!=L"1"') -and
    $guard.Contains('if(setupLaunchesApp==L"1")MsiSetPropertyW(h,L"DevourSetupLaunchOption",L"-SetupLaunchesApp");')) 'Post-install launch ownership must be a secure zero-default boolean translated only into a fixed wrapper switch.'
Assert-True ($guard.Contains('property(h,L"DEVOUR_OPENVPN_FAILURE_HEX")') -and
    $guard.Contains('openVpnFailureHex.size()>1200||openVpnFailureHex.size()%2!=0') -and
    $guard.Contains('std::all_of(openVpnFailureHex.begin(),openVpnFailureHex.end()') -and
    $guard.Contains('if(!openVpnFailureHex.empty())MsiSetPropertyW(h,L"DEVOUR_ENABLE_OPENVPN",L"0");')) 'Native UI/execute guard must reject command text/odd/oversize metadata before SYSTEM command construction.'
$wrapperPath = Join-Path $SourceDirectory 'scripts/windows/install-devour.ps1'
$wrapperAst = [Management.Automation.Language.Parser]::ParseFile($wrapperPath, [ref]$null, [ref]$errors)
Assert-True ($errors.Count -eq 0) 'Wrapper parse failed.'
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
foreach ($functionName in @('ConvertTo-DevourOptionalOpenVpnFailureHex','New-DevourElevationCommand')) {
    $definition=$wrapperAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $functionName},$false)
    Assert-True ($null -ne $definition) 'Optional component boundary helper missing.'
    . ([scriptblock]::Create($definition.Extent.Text))
}
$InstallAttemptId='00000000-0000-4000-8000-000000000001'
$optionalHex=ConvertTo-DevourOptionalOpenVpnFailureHex ('OpenVPN stage=fixture; '+('x' * 1000))
Assert-True ($optionalHex -cmatch '^(?:[a-f0-9]{2}){1,600}$') 'Optional failure escaped bounded hex transport.'
$decoded=[Text.Encoding]::UTF8.GetString([byte[]]@((0..($optionalHex.Length/2-1))|ForEach-Object {[Convert]::ToByte($optionalHex.Substring($_*2,2),16)}))
Assert-True ($decoded.StartsWith('OpenVPN stage=fixture; ') -and [Text.Encoding]::UTF8.GetByteCount($decoded) -le 600) 'Optional failure encoding lost the precise bounded stage.'
$elevation=New-DevourElevationCommand 'C:\Program Files\Devour\install-devour.ps1' 'C:\Program Files\Devour' 'S-1-5-21-1-2-3-1001' $false $true $false $optionalHex
$elevationText=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($elevation))
Assert-True ($elevationText.Contains("-OpenVpnSetupFailureHex '$optionalHex'")) 'Optional failure was lost across elevation.'
Assert-Rejected {New-DevourElevationCommand 'C:\package\install.ps1' 'C:\package' 'S-1-5-21-1-2-3-1001' $false $true $false '00" -Uninstall'} '.'
$wrapperInstall=$wrapperAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-DevourInstall'},$false).Extent.Text
$firstResume=$wrapperInstall.IndexOf('if(Try-DevourPreparedPackageResume ',[StringComparison]::Ordinal)
$firstFailure=$wrapperInstall.IndexOf('$package.Arguments.OpenVpnSetupFailureHex=$OpenVpnSetupFailureHex',[StringComparison]::Ordinal)
$retainedMode=$wrapperInstall.IndexOf('$mode = Get-DevourInstallMode ',[StringComparison]::Ordinal)
$lastFailure=$wrapperInstall.LastIndexOf('$package.Arguments.EnableOpenVpn=$false',[StringComparison]::Ordinal)
Assert-True ($firstFailure -ge 0 -and $firstResume -gt $firstFailure -and $lastFailure -gt $retainedMode) 'Optional failure must reach first resume and override retained EnableOpenVpn afterwards.'
Write-Host 'PASS optional failure is bounded metadata, safe across MSI/elevation/first resume, and cannot be overridden by retained OpenVPN enablement'

# This projection checks the privilege boundary without creating a directory,
# changing any ACL, inspecting the installed runtime or invoking either MSI.
$mainAt = $native.IndexOf('int WINAPI wWinMain(', [StringComparison]::Ordinal)
Assert-True ($mainAt -ge 0) 'Native Setup entry point is missing.'
$main = $native.Substring($mainAt)
$stageAt = $main.IndexOf('ProtectedStage staging; staging.create();', [StringComparison]::Ordinal)
$extractAt = $main.IndexOf('extract(source.value, footer.stubBytes,', [StringComparison]::Ordinal)
$heldAt = $main.IndexOf('Handle openVpnHeld(', [StringComparison]::Ordinal)
$verifyVpnAt = $main.IndexOf('verifyStagedMsi(openVpnHeld.value,', [StringComparison]::Ordinal)
$verifyAppAt = $main.IndexOf('verifyStagedMsi(devourHeld.value,', [StringComparison]::Ordinal)
$signerAt = $main.IndexOf('verifySigner(openVpn.wstring(), openVpnSigner);', [StringComparison]::Ordinal)
$inventoryAt = $main.IndexOf('runtimeReady(existing, false)', [StringComparison]::Ordinal)
$legacyAt = $main.IndexOf('assertNoLegacyNsisOpenVpn();', [StringComparison]::Ordinal)
$launchAt = $main.IndexOf('launchMsi(openVpn,', [StringComparison]::Ordinal)
Assert-True ($stageAt -ge 0 -and $extractAt -gt $stageAt -and $heldAt -gt $extractAt -and
    $verifyVpnAt -gt $heldAt -and $verifyAppAt -gt $verifyVpnAt -and $signerAt -gt $verifyAppAt -and
    $inventoryAt -gt $signerAt -and $launchAt -gt $inventoryAt) 'Both protected, locked MSI copies must be rehashed before runtime inventory or Windows Installer.'
Assert-True ($legacyAt -gt $signerAt -and $legacyAt -lt $inventoryAt -and
    $legacyAdmission.Contains('KEY_WOW64_64KEY, KEY_WOW64_32KEY') -and
    $legacyAdmission.Contains('Uninstall\\OpenVPN') -and
    $native.Contains('devour::setup::inspectLegacyOpenVpnMarker()') -and
    $native.Contains('Existing foreign NSIS OpenVPN retained')) 'A foreign NSIS OpenVPN on another drive must be retained before any vendor MSI, using the same read-only probe for both registry views.'
$sourceAt = $main.IndexOf('Handle source(', [StringComparison]::Ordinal)
$footerAt = $main.IndexOf('const Footer footer =', [StringComparison]::Ordinal)
Assert-True ($sourceAt -ge 0 -and $footerAt -gt $sourceAt) 'Locked Setup source verification is missing.'
$sourceAdmission = $main.Substring($sourceAt, $footerAt - $sourceAt)
$sourceFunctionAt = $native.IndexOf('HANDLE openSetupSource(', [StringComparison]::Ordinal)
$sourceFunctionEnd = $native.IndexOf('// Ownership is explicit:', $sourceFunctionAt, [StringComparison]::Ordinal)
Assert-True ($sourceFunctionAt -ge 0 -and $sourceFunctionEnd -gt $sourceFunctionAt) 'Locked Setup source admission helper is missing.'
$sourceFunction = $native.Substring($sourceFunctionAt, $sourceFunctionEnd - $sourceFunctionAt)
Assert-True ($sourceAdmission.Contains('openSetupSource(std::filesystem::path(image))') -and
    $sourceFunction -notmatch 'assertSafeHandle|\.retain\(' -and
    $sourceFunction.Contains('GENERIC_READ, FILE_SHARE_READ') -and
    $sourceFunction.Contains('FILE_FLAG_OPEN_REPARSE_POINT') -and
    $sourceFunction.Contains('sameSetupSourceObject(before, after)') -and
    $sourceFunction.Contains('SetupSourceKind::Refused')) 'User-writable source folders must be admitted as locked input only; Cloud content must retain exact file identity without trusting source ACLs.'
$stageStart = $native.IndexOf('struct ProtectedStage {', [StringComparison]::Ordinal)
$stageEnd = $native.IndexOf('void verifySigner(', $stageStart, [StringComparison]::Ordinal)
Assert-True ($stageStart -ge 0 -and $stageEnd -gt $stageStart) 'Protected staging implementation is missing.'
$stageBody = $native.Substring($stageStart, $stageEnd - $stageStart)
Assert-True ($stageBody.Contains('parents.retain(programData, true);') -and
    $stageBody.Contains('CreateDirectoryW(path.c_str(), &attributes)') -and
    $stageBody.Contains('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)') -and
    $stageBody.Contains('FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING') -and
    $stageBody.Contains('assertSafeHandle(directory.value);') -and
    $stageBody -notmatch '\.retain\(path\)|\.retain\(stage\)') 'Staging must keep the checked shared parent and strict new protected child separate, with no replace/reparse gap.'
Assert-True ($main.Contains('plainSetupStep(step)') -and $main.Contains('setup-attempt.json') -and
    $native.Contains('jsonString(step)')) 'Setup failures must show a plain reason and retain their actual step in the protected attempt log.'
Assert-True ($main.Contains('catch (const std::exception& componentFailure)') -and
    $main.Contains('optionalOpenVpnFailureHex(step, openVpnMsiExit, componentFailure.what())') -and
    $main.Contains('DEVOUR_ENABLE_OPENVPN=0 DEVOUR_OPENVPN_FAILURE_HEX=') -and
    $main.Contains('if (outcome(openVpnMsiExit) == Outcome::RebootStarted) return 1641;')) 'OpenVPN component failure must continue the core MSI, except when Windows already started reboot.'
Write-Host 'PASS writable source admission, protected staging, retained no-write MSI handles, read-back hashes and pre-install ordering'

$launchHeader=Get-Content -LiteralPath (Join-Path $SourceDirectory 'packaging/windows/InteractiveUserLaunch.h') -Raw
Assert-True ($native -notmatch '\bINFINITE\b' -and $native.Contains('msiWaitMilliseconds') -and
    $native.Contains('elevationWaitMilliseconds') -and $main.Contains('catch (const InstallerStillRunning&)') -and
    $native.Contains('PENDING_INSTALLER') -and $native.Contains('no_next_msi_started') -and
    $native -notmatch 'TerminateProcess|TerminateJobObject') 'Installer timeouts must be finite, retain exact pending diagnostics and never kill Windows Installer or continue the optional-MSI chain.'
Assert-True ($native.Contains('constexpr DWORD msiWaitMilliseconds = 3U * 60U * 1000U;') -and
    $native.Contains('MsiInstallProductW(msi.c_str(), properties.c_str())') -and
    $native.Contains('MsiSetExternalUIW(installerUi, messages, &context)') -and
    $native.Contains('constexpr DWORD msiLongWaitMilliseconds = 15U * 60U * 1000U;') -and
    $native.Contains('msiTimingMark(context,') -and
    $native.Contains('MsiRunContext context{GetTickCount64()};') -and
    $native -notmatch 'return\s+IDCANCEL|cancellationRequested|timing.started\s*\+\s*msiWaitMilliseconds' -and
    $native.Contains('duration_ms') -and
    $main.Contains('MB_RETRYCANCEL') -and $native.Contains('sameProductRepair(MsiQueryProductStateW(product))') -and
    $native.Contains('REINSTALL=ALL REINSTALLMODE=amus')) 'MSI must own terminal rollback without deadline cancellation, log the three/fifteen-minute marks, start each MSI clock afresh and repair only the same ProductCode.'
Assert-True ($native.Contains('optionalInstallFileMessage(text, context.optionalRoot)') -and
    $native.Contains('(type & 0xfU) == MB_ABORTRETRYIGNORE') -and $native.Contains('return IDIGNORE;') -and
    $native.Contains('devour::installer::installRetryIsUseful(msiFailureReason, failureCode)')) 'Only an exact optional canonical file may be ignored; terminal refusals must not offer a blind retry.'
$messageStart=$native.IndexOf('int msiMessage(', [StringComparison]::Ordinal)
$callbackStart=$native.IndexOf('int CALLBACK installerUi(', $messageStart, [StringComparison]::Ordinal)
$callbackEnd=$native.IndexOf('std::wstring terminalMsiFailureReason(', $callbackStart, [StringComparison]::Ordinal)
Assert-True ($messageStart -ge 0 -and $callbackStart -gt $messageStart -and $callbackEnd -gt $callbackStart) 'MSI response decision and callback boundaries are missing.'
$messageBody=$native.Substring($messageStart,$callbackStart-$messageStart)
$callbackBody=$native.Substring($callbackStart,$callbackEnd-$callbackStart)
Assert-True ($native.Contains('constexpr unsigned msiCoreFileRetryLimit = 3U;') -and
    $native.Contains('constexpr DWORD msiCoreFileRetryPauseMilliseconds = 2000U;') -and
    $messageBody.Contains('buttons == MB_ABORTRETRYIGNORE || buttons == MB_RETRYCANCEL') -and
    $messageBody.Contains('context.coreFileRetries < msiCoreFileRetryLimit') -and
    $messageBody.Contains('coreInstallFileMessage(text, context.optionalRoot)') -and
    $messageBody.Contains('return buttons == MB_OK ? IDOK : 0;') -and
    $messageBody -notmatch 'Sleep\(|return\s+(IDCANCEL|IDABORT)' -and
    $callbackBody.Contains('if (response == IDRETRY) Sleep(msiCoreFileRetryPauseMilliseconds);') -and
    $callbackBody.Contains('catch (...) { return 0; }') -and
    $native.Contains('if (coreInstallFileMessage(text, root)) return false;') -and
    $native.Contains('if (failureReason) *failureReason = terminalMsiFailureReason(context);')) 'Mandatory file retry must be bounded, pause only in the live callback, obey both button contracts and leave terminal MSI ownership intact.'
Write-Host 'PASS bounded required-file retry decision, callback-only pause and valid MSI response contracts; native self-test exercises busy/foreign/optional paths without installation'
Assert-True ($stageBody.Contains('for (const auto& payload : payloads)') -and
    $stageBody.Contains('removeStagedPayload(payload)') -and
    $native.Contains('SetFileInformationByHandle(file.value, FileDispositionInfo') -and
    $native.Contains('cleanupCompletedStagePayloads(stage)') -and
    $native.Contains('if (++count > 64U) break;') -and
    $stageBody -notmatch 'remove_all|FindFirstFile|Remove-Item') 'Stage cleanup must delete only this attempt payload handles after MSI returns, never sweep another protected stage.'
$cleanup=@($wxs.SelectNodes("//*[local-name()='CustomAction' and @Id='DevourCleanupUninstallTransactions']"))
$cleanupSequence=@($wxs.SelectNodes("//*[local-name()='InstallExecuteSequence']/*[local-name()='Custom' and @Action='DevourCleanupUninstallTransactions']"))
Assert-True ($cleanup.Count -eq 1 -and $cleanup[0].Execute -ceq 'commit' -and $cleanup[0].Impersonate -ceq 'no' -and $cleanup[0].Return -ceq 'ignore' -and
    $cleanup[0].DllEntry -ceq 'DevourCleanupUninstallTransactions' -and $cleanupSequence.Count -eq 1 -and
    $cleanupSequence[0].Before -ceq 'InstallFinalize' -and $cleanupSequence[0].Condition -ceq 'REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE' -and
    $guard.Contains('terminalTransactionForCleanup') -and $guard.Contains('if(removed>=8)return;') -and
    $guard.Contains('obsoleteTransactionForCleanup') -and $guard.Contains('agedHandle(file,7U)') -and
    $guard.Contains('cleanupOldAttemptLogs(attempt)') -and $native.Contains('removeExpiredCompletedStage') -and
    $guard.Contains('UninstallFailureOwnedWfpCleanup')) 'Own cleanup must be bounded and age-gated, preserve unsuperseded pending authority and prove inactivity/ownership; script failure still tries narrow own WFP cleanup.'
Assert-True ($main.Contains('DEVOUR_SETUP_LAUNCHES_APP=1') -and
    $main.Contains('if (code == ERROR_SUCCESS)') -and
    $main.Contains('launchInstalledClientForInteractiveUser(sid, setupSession)') -and
    $launchHeader.Contains('AllowedClientSha256') -and $launchHeader.Contains('FOLDERID_ProgramFiles') -and
    $launchHeader.Contains('L"bin" / L"Devour.exe"') -and
    $launchHeader.Contains('fileHash(paths.held.back()) == installedPin()') -and
    $launchHeader.Contains('interactiveLaunchTokenAllowed(facts, sid, wantedSession)') -and
    $launchHeader.Contains('PROC_THREAD_ATTRIBUTE_PARENT_PROCESS') -and
    $launchHeader.Contains('PROCESS_CREATE_PROCESS') -and $launchHeader.Contains('CreateProcessW') -and
    $launchHeader.Contains('api.environment(token, FALSE)') -and
    $launchHeader.Contains('CreateEnvironmentBlock(&value, token, inherit)') -and
    $launchHeader.Contains('require(token && inherit == FALSE') -and
    $launchHeader.Contains('facts.integrityRid == SECURITY_MANDATORY_MEDIUM_RID &&') -and
    $launchHeader.Contains('facts.primary && !facts.elevated') -and
    $launchHeader -notmatch 'Handle highParent|SECURITY_MANDATORY_HIGH_RID' -and
    $launchHeader.Contains('RegOpenKeyExW(HKEY_USERS, sid.c_str(), 0U, KEY_READ, &key)') -and
    $launchHeader.Contains('GetUserProfileDirectoryW(token, profile.data(), &size)') -and
    $launchHeader.Contains('environmentMatchesProfile(environment.value, profile)') -and
    $launchHeader.Contains('sourceStatistics.AuthenticationId') -and
    $launchHeader.Contains('InteractiveObjectSecurity security(parameters.securitySid)') -and
    $launchHeader.Contains('&security.attributes, &security.attributes, parameters.inheritHandles') -and
    $launchHeader.Contains('sourceStatistics.TokenId') -and
    $launchHeader.Contains('DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION') -and
    $launchHeader.Contains('api.prepareChildSecurity(child, token, actualToken.value)') -and
    $launchHeader.Contains('api.verifyUserAccess(child, actualToken.value)') -and
    $launchHeader.Contains('InteractiveEffectiveTokenQueryDenied') -and
    $launchHeader -notmatch 'CreateRestrictedToken|CreateProcessAsUserW|CreateProcessWithTokenW|WTSQueryUserToken' -and
    $launchHeader.Contains('--after-install') -and $launchHeader.Contains('winsta0\\default')) 'Post-install GUI must use the exact pinned installed image, medium non-elevated primary Explorer token, loaded user profile and matching token-built environment and verified target-user process/thread/token object access before Resume; no installer job/token fallback is allowed.'
Write-Host 'PASS finite MSI/elevation waits, pending-MSI stop boundary and pinned Explorer-user no-autoconnect GUI launch'
# Domain Object Creator policy may give elevated callers an individual owner.
# All product stage writers must use the same explicit BA-owner creation path;
# existing files are admitted before truncation, never repaired to pass.
$openStart=$native.IndexOf('HANDLE openProtectedStageFile(',[StringComparison]::Ordinal)
$openEnd=$native.IndexOf('// Keep directory handles open',$openStart,[StringComparison]::Ordinal)
Assert-True ($openStart -ge 0 -and $openEnd -gt $openStart) 'Protected stage file admission helper missing.'
$openBody=$native.Substring($openStart,$openEnd-$openStart)
$recordStart=$native.IndexOf('void writeSetupRecordFile(',[StringComparison]::Ordinal)
$recordEnd=$native.IndexOf('std::uint64_t fileTimeTicks(', $recordStart,[StringComparison]::Ordinal)
Assert-True ($recordStart -ge 0 -and $recordEnd -gt $recordStart) 'Protected Setup record file writer is missing.'
$recordBody=$native.Substring($recordStart,$recordEnd-$recordStart)
Assert-True ($native.Contains('constexpr wchar_t protectedFileSddl[] = L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";') -and
    $openBody.Contains('ProtectedFileSecurity security(path);') -and
    $openBody.Contains('&security.attributes') -and $openBody.Contains('assertSafeHandle(file.value);') -and
    $openBody -notmatch 'CREATE_ALWAYS|SetSecurityInfo|SetFileSecurity' -and
    $recordBody.Contains('openProtectedStageFile(path, GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ, OPEN_ALWAYS)') -and
    $recordBody.IndexOf('assertSafeHandle(file.value);',[StringComparison]::Ordinal) -lt $recordBody.IndexOf('SetEndOfFile(file.value)',[StringComparison]::Ordinal) -and
    $native.Contains('openProtectedStageFile(timingPath, GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ, CREATE_NEW)') -and
    $native.Contains('Handle protectedMsiLog(openProtectedStageFile(log, READ_CONTROL | FILE_READ_ATTRIBUTES,') -and
    $native.Contains('Handle file(openProtectedStageFile(destination, GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ, CREATE_NEW))')) 'Every privileged stage file must have explicit BA owner and existing-byte preservation before admission.'
Assert-True ($guard.Contains('struct ProtectedFileSecurity {') -and
    $guard.Contains('L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"') -and
    ([regex]::Matches($guard,'&fileSecurity\.attributes,(?:OPEN_ALWAYS|CREATE_NEW)')).Count -eq 3 -and
    $guard -notmatch 'GENERIC_WRITE\|READ_CONTROL\|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,nullptr,(?:OPEN_ALWAYS|CREATE_NEW)') 'Guard attempt/log/native result files must carry explicit BA ownership rather than inheriting TokenOwner.'
Assert-True ($native.Contains('L"--self-test-protected-files"') -and
    $native.Contains('Existing foreign-owner stage file was admitted or refused for the wrong reason.') -and
    $native.Contains('Foreign-owner file was truncated before admission.') -and
    $native.Contains('Protected file inherited the elevated user''s default owner.')) 'Bounded elevated native regression must exercise actual BA-owned creation and foreign-owner preservation.'
Write-Host 'PASS explicit protected BA owner on all Setup/guard writers, metadata-only MSI-log retention and existing-file admission before truncate'


# Execute only actual pure packaging functions against an in-memory File table.
# No WiX build, MSI APIs, installer, service or real payload is invoked here.
$msiBuilderAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/build-windows-msi.ps1'),[ref]$null,[ref]$errors)
Assert-True ($errors.Count -eq 0) 'MSI builder parse failed.'
foreach($name in @('Get-DevourOptionalMsiFileIds','New-DevourOptionalMsiPatch','Assert-DevourMsiOptionalFileTables','Assert-DevourMsiUninstallCleanupTables')){
    $node=$msiBuilderAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Assert-True ($null -ne $node) "Optional MSI policy helper missing: $name"
    . ([scriptblock]::Create($node.Extent.Text))
}
$optionalFiles=Get-DevourOptionalMsiFileIds
Assert-True ($optionalFiles.Contains('bin/wintun.dll')) 'Shared userspace Wintun is optional; the WireGuard NT core must install without it.'
$basePatch=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/devour-desktop-shortcut-patch.xml'))
$paths=@('bin/Devour.exe','bin/devour-vpn-agent.exe','provision-agent.ps1','bin/engines/wireguard/wireguard.dll','bin/engines/foreign/other.exe')+@($optionalFiles.Keys)
[xml]$optionalPatch=New-DevourOptionalMsiPatch $basePatch $paths
$fragments=@($optionalPatch.SelectNodes('/CPackWiXPatch/CPackWiXFragment[@Vital]'))
Assert-True ($fragments.Count -eq $optionalFiles.Count -and @($fragments|Where-Object {$_.Vital -cne 'no' -or $_.Id -cnotin @($optionalFiles.Values)}).Count -eq 0) 'Vital=no escaped the explicit optional binary allowlist.'
Assert-True ($optionalPatch.SelectNodes('/CPackWiXPatch/CPackWiXFragment[@Id="#PRODUCTFEATURE"]').Count -eq 1) 'Optional patch lost the real shortcut feature.'
[xml]$noOptional=New-DevourOptionalMsiPatch $basePatch @('bin/Devour.exe')
Assert-True ($noOptional.SelectNodes('/CPackWiXPatch/CPackWiXFragment[@Vital]').Count -eq 0) 'Absent optional files must not create invalid CPack patch targets.'
$script:fixtureFileAttributes=@{}
$fixtureMsiFiles=[ordered]@{}
foreach($relative in $paths){
    $id=if($optionalFiles.Contains($relative)){$optionalFiles[$relative]}else{'Core_'+$fixtureMsiFiles.Count}
    $fixtureMsiFiles[$relative]=@{id=$id};$script:fixtureFileAttributes[$id]=if($optionalFiles.Contains($relative)){0}else{512}
}
function Get-MsiSingleField {param($Database,[string]$Query,[int]$Field,[switch]$Integer)
    $id=[regex]::Match($Query,"WHERE ``File``='([^']+)'").Groups[1].Value
    if(-not $script:fixtureFileAttributes.ContainsKey($id)){throw 'Unknown synthetic File identity'}
    return $script:fixtureFileAttributes[$id]
}
Assert-DevourMsiOptionalFileTables 'inert' $fixtureMsiFiles
$coreId=$fixtureMsiFiles['bin/devour-vpn-agent.exe'].id
$script:fixtureFileAttributes[$coreId]=0
Assert-Rejected {Assert-DevourMsiOptionalFileTables 'inert' $fixtureMsiFiles} 'Vital policy'
$script:fixtureFileAttributes[$coreId]=512
$optionalId=$optionalFiles['bin/engines/xray/xray.exe'];$script:fixtureFileAttributes[$optionalId]=512
Assert-Rejected {Assert-DevourMsiOptionalFileTables 'inert' $fixtureMsiFiles} 'Vital policy'
Write-Host 'PASS actual optional MSI patch/table policy: only named protocol binaries non-vital, mandatory core/guard and foreign binaries remain vital'
$script:cleanupTableMutation=''
function Get-MsiSingleField {param($Database,[string]$Query,[int]$Field,[switch]$Integer)
    $action=[regex]::Match($Query,"WHERE ``Action``='([^']+)'").Groups[1].Value
    $types=@{DevourRollbackUninstallTransaction=3329;DevourPrepareUninstallTransaction=3073;DevourRemoveService=3649;DevourCleanupUninstallTransactions=3649}
    $sequences=@{DevourRollbackUninstallTransaction=3300;DevourPrepareUninstallTransaction=3310;RemoveFiles=3500;DevourRemoveService=6580;DevourCleanupUninstallTransactions=6590;InstallFinalize=6600}
    if($Query.Contains('CustomAction')){
        if($action.StartsWith('Set')){
            if($Field -eq 1){return 51};if($Field -eq 2){return $action.Substring(3)}
            return $(if($script:cleanupTableMutation -ceq 'data' -and $action -ceq 'SetDevourRemoveService'){'[INSTALL_ROOT]'}else{'[DevourInstallAttempt]'})
        }
        if($Field -eq 1){
            if($script:cleanupTableMutation -ceq 'deferred' -and $action -ceq 'DevourRemoveService'){return 3073}
            if($script:cleanupTableMutation -ceq 'prepare-commit' -and $action -ceq 'DevourPrepareUninstallTransaction'){return 3585}
            return $types[$action]
        }
        if($Field -eq 2){return 'DevourMsiGuardBinary'}
        return $(if($action -ceq 'DevourRemoveService'){'DevourRemoveInstallerService'}else{$action})
    }
    if($Query.Contains('Condition')){return $(if($script:cleanupTableMutation -ceq 'scope'){'REMOVE~="ALL"'}else{'REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE'})}
    if($action.StartsWith('Set')){return $sequences[$action.Substring(3)]-1}
    if($script:cleanupTableMutation -ceq 'early' -and $action -ceq 'DevourRemoveService'){return 3400}
    if($script:cleanupTableMutation -ceq 'rollback-late' -and $action -ceq 'DevourRollbackUninstallTransaction'){return 3320}
    return $sequences[$action]
}
Assert-DevourMsiUninstallCleanupTables 'inert'
foreach($mutation in @('data','deferred','scope','early','prepare-commit','rollback-late')){
    $script:cleanupTableMutation=$mutation
    Assert-Rejected {Assert-DevourMsiUninstallCleanupTables 'inert'} 'cleanup'
}
Write-Host 'PASS actual uninstall table guard requires reversible preparation, prior rollback registration and commit-only deletion after RemoveFiles'
$boundedStart=$guard.IndexOf('DWORD runBounded(',[StringComparison]::Ordinal)
$boundedEnd=$guard.IndexOf('struct VerifiedBridge {',$boundedStart,[StringComparison]::Ordinal)
Assert-True ($boundedStart -ge 0 -and $boundedEnd -gt $boundedStart) 'Native privileged child ownership function missing.'
$bounded=$guard.Substring($boundedStart,$boundedEnd-$boundedStart)
$resumedAt=$bounded.IndexOf('const auto deadline=',[StringComparison]::Ordinal)
Assert-True ($resumedAt -gt $bounded.IndexOf('ResumeThread(thread.h)',[StringComparison]::Ordinal)) 'Terminal ownership starts before a successful resume boundary.'
$resumed=$bounded.Substring($resumedAt)
# The resumed caller retains ownership through the shared bounded tree wait.
# Inspect the actual decision helper as well as its required call site.
$treeWaitStart=$guard.IndexOf('bool waitNativeProcessTree(', [StringComparison]::Ordinal)
Assert-True ($treeWaitStart -ge 0 -and $treeWaitStart -lt $boundedStart) 'Native process-tree wait decision helper missing.'
$treeWait=$guard.Substring($treeWaitStart,$boundedStart-$treeWaitStart)
Assert-True ($bounded.Contains('limits.BasicLimitInformation.LimitFlags=0;') -and
    $bounded.IndexOf('ClearUnresumedJobKillPolicy',[StringComparison]::Ordinal) -lt $resumedAt -and
    $resumed -notmatch 'TerminateProcess|TerminateJobObject|JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE' -and
    $resumed.Contains('waitNativeProcessTree(child.h,job.h,deadline,waitError)') -and
    $treeWait.Contains('nativeWaitDisposition(') -and
    $treeWait.Contains('NativeWaitDisposition::Terminal') -and
    $treeWait.Contains('NativeWaitDisposition::RetainedPending') -and
    $resumed.Contains('RetainedNativeOperationPendingNoKillNoCompensation') -and
    $resumed -notmatch 'nativeFailure\(L"RB_MSI_PROCESS_TIMEOUT"') 'A resumed privileged PnP/provisioning tree must reach terminal, preserve a late successful exit and never be killed or rolled back just for crossing a deadline.'
Assert-True ($guard.Contains('rollbackOwnedWfpSafety(h,attempt,bridge)') -and
    $guard.Contains('RollbackFailureOwnedWfpCleanup') -and
    $guard.Contains('runBounded(attempt,agent,{L"--remove-owned-network-policy"}')) 'Install rollback must independently clear only pinned-agent-owned WFP and NRPT even if script compensation fails.'
Assert-True ($guard -match '(?s)void rollbackOwnedWfpSafety\(.*?runBounded\(attempt,agent,\{L"--remove-owned-network-policy"\}.*?IndependentPolicyCleanup' -and
    $bounded.Contains('if(!independent&&hasNativeOperationDebt(') -and $bounded.Contains('DevourInstallerNetworkCleanup-v1') -and
    $bounded.Contains('arguments.front()!=L"--remove-owned-network-policy"') -and
    $guard -match '(?s)if\(retainedNativeJobPending\(\)\|\|hasNativeOperationDebt\(attempt,true\)\)\{.{0,400}CompensationRefusedNativeOwnerAndProtectedDebtRetained' -and
    $guard -notmatch '(?s)allowSafety=false;.{0,180}CompensationRefusedNativeOwnerAndProtectedDebtRetained') 'Late preparation can defer compensation but cannot disable the independent WFP rollback sweep.'
Write-Host 'PASS privileged timeout preserves resumed child/descendant ownership; hard termination is restricted to an unresumed child'

if ($BootstrapExecutable) {
    # --self-test exits before payload loading/elevation/staging or any machine
    # inventory. The native test covers shared exit-code, SID and bounds code.
    # A WIN32 GUI executable is asynchronous under Windows PowerShell's '&'.
    # Wait for the pure asInvoker test explicitly and read its own exit code.
    $nativeTest = Start-Process -FilePath $BootstrapExecutable -ArgumentList '--self-test' -PassThru -WindowStyle Hidden
    if(-not $nativeTest.WaitForExit(15000)) { throw 'Native Setup pure self-test exceeded 15 seconds.' }
    if ($nativeTest.ExitCode -ne 0) { throw "Native Setup pure self-test failed: $($nativeTest.ExitCode)" }
    Write-Host 'PASS native pure self-test: bounded mandatory-file retries for both MSI button styles, optional-only Ignore, precise final advice, exit results, canonical SID, footer and protected path descriptors'
}
