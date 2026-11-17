param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check([bool]$ok,[string]$m){if(-not $ok){throw $m}}
foreach($code in @('RB_ACCOUNT_NOT_INDIVIDUAL','RB_TARGET_USER_REQUIRED','RB_TARGET_USER_INVALID','RB_ACCOUNT_PROOF_CORRUPT')){
 $e=[pscustomobject]@{Exception=(New-DevourInstallException -Code $code)}
 $r=Get-DevourInstallFailure $e
 Check ($r.Code -ceq $code -and $r.Message -cmatch '^[\x20-\x7E]+$' -and -not $r.Message.Contains('private payload')) 'Stable ASCII/sanitized reason'
}
$r=Get-DevourInstallFailure ([pscustomobject]@{Exception=[Exception]::new([string][char]0x041E)})
Check ($r.Code -ceq 'RB_INSTALL_FAILED' -and $r.Message -cmatch '^[\x20-\x7E]+$') 'Localized exception fallback'
# Fake log seam calls the actual source outcome function; never creates product logs.
function Initialize-DevourInstallLogNative {throw 'fake unavailable protected log'}
$e=[pscustomobject]@{Exception=(New-DevourInstallException -Code 'RB_TARGET_USER_INVALID')}
$writer=[IO.StringWriter]::new();$old=[Console]::Out
try{[Console]::SetOut($writer);Write-DevourStableInstallFailure $e 'synthetic-id'}finally{[Console]::SetOut($old)}
Check ($writer.ToString().Trim() -ceq 'RB_TARGET_USER_INVALID: The intended desktop user SID is invalid or identifies a non-user account.') 'Last stdout reason lost on logging failure'
foreach($code in @('RB_CUTOVER_PREFLIGHT','RB_PREFLIGHT_BOOTSTRAP','RB_CUTOVER_RECEIPT','RB_CUTOVER_STOP','RB_CUTOVER_OWNED_CLEANUP','RB_CUTOVER_HELPER_REMOVE','RB_CUTOVER_AGENT_COPY','RB_CUTOVER_REGISTRY','RB_CUTOVER_HISTORY','RB_CUTOVER_SCM','RB_AGENT_START_FAILED')){
 $e=(New-DevourInstallException -Code $code);$e.Data['BootstrapReason']=15
 $r=Get-DevourInstallFailure ([pscustomobject]@{Exception=$e})
 Check ($r.Code -ceq $code -and $r.BootstrapCode -ceq 'RB_BOOT_SCOPE_RECEIPT' -and $r.Message -cmatch '^[\x20-\x7E]+$') 'Cutover stage/bootstrap reason lost'
}
# Real PowerShell 5.1 process/redirected bytes on the current locale. Extract
# actual production output initialization, never run wrapper/provisioning body.
$scriptPath=Join-Path $SourceDirectory 'scripts/provision-agent.ps1';$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Production parse failure'
$prefix=@($ast.EndBlock.Statements|Where-Object {$_.Extent.Text -cmatch '^\[Console\]::OutputEncoding=|^\$OutputEncoding=|^\$installPrefix=|^\[Console\]::OpenStandardOutput\(\)\.Write'}|ForEach-Object {$_.Extent.Text}) -join "`r`n"
Check ($prefix.Contains('RB_INSTALL_BEGIN')) 'Production ASCII prefix missing'
$diagnostics=(Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1').Replace("'","''")
$child=Join-Path $env:TEMP ('readonly-diagnostic-output-'+[Guid]::NewGuid().ToString('N')+'.ps1')
$body=$prefix+"`r`n. '$diagnostics'`r`n"+@'
function Initialize-DevourInstallLogNative {throw 'fake protected log unavailable; NO OS log writes'}
$cutoverFailure=(New-DevourInstallException -Code 'RB_AGENT_START_FAILED')
$cutoverFailure.Data['BootstrapReason']=15
Write-DevourStableInstallFailure ([pscustomobject]@{Exception=$cutoverFailure}) 'synthetic-id'
exit 1
'@
[IO.File]::WriteAllText($child,$body,[Text.UTF8Encoding]::new($true))
$process=[Diagnostics.Process]::new()
try{
 $process.StartInfo=[Diagnostics.ProcessStartInfo]::new((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'),('-NoProfile -NonInteractive -File "'+$child+'"'))
 $process.StartInfo.UseShellExecute=$false;$process.StartInfo.CreateNoWindow=$true
 $process.StartInfo.RedirectStandardOutput=$true;$process.StartInfo.RedirectStandardError=$true
 [void]$process.Start();$memory=[IO.MemoryStream]::new();$copy=$process.StandardOutput.BaseStream.CopyToAsync($memory);$err=$process.StandardError.ReadToEndAsync()
 Check ($process.WaitForExit(10000)) 'Readonly output child timeout';[void]$copy.GetAwaiter().GetResult();$ignored=$err.GetAwaiter().GetResult()
 $bytes=$memory.ToArray();Check ($process.ExitCode -eq 1 -and @($bytes|Where-Object {$_ -gt 127}).Count -eq 0) 'Non-ASCII bytes / lost refusal exit'
 $text=[Text.Encoding]::ASCII.GetString($bytes);Check ($text.StartsWith("RB_INSTALL_BEGIN`r`n") -and $text.TrimEnd().EndsWith('[RB_BOOT_SCOPE_RECEIPT]')) 'First-byte Wix detection / last stdout subreason regression'
 Write-Output ('PowerShell 5.1 raw bytes PASS; last stdout: '+($text.TrimEnd() -split "`n")[-1])
}finally{$process.Dispose()}
Write-Output 'Stable ASCII/English/sanitized failure and logging-refusal fallback PASS'
& (Join-Path $SourceDirectory 'tests/cmake/WindowsRollbackDiagnosticsTests.ps1') -SourceDirectory $SourceDirectory
& (Join-Path $SourceDirectory 'tests/cmake/WindowsPrimaryFailureSweepTests.ps1') -SourceDirectory $SourceDirectory
# Separate process: the projected native logger type is fixed to its test root.
& powershell.exe -NoProfile -File (Join-Path $SourceDirectory 'tests/cmake/WindowsDoubleFaultDiagnosticsTests.ps1') -SourceDirectory $SourceDirectory
if($LASTEXITCODE -ne 0){throw 'Production double-fault regression failed'}
$propertyArgs=@{SourceDirectory=$SourceDirectory}
if($env:DEVOUR_PRIMARY_PROPERTY_EVIDENCE_R13){
 $evidence=[IO.Path]::GetFullPath($env:DEVOUR_PRIMARY_PROPERTY_EVIDENCE_R13)
 if(-not$evidence.StartsWith((Join-Path $SourceDirectory 'out/diag')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Property evidence must be under out/diag'}
 $propertyArgs.EvidencePath=$evidence
}
& powershell.exe -NoProfile -File (Join-Path $SourceDirectory 'tests/cmake/WindowsPrimaryFailurePropertyTests.ps1') @propertyArgs
if($LASTEXITCODE -ne 0){throw 'Production primary metamorphic property failed'}
