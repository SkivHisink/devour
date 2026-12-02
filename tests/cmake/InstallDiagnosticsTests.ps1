param([Parameter(Mandatory)][string]$SourceDirectory,[string]$BinaryDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not$BinaryDirectory){
    # CTest runs this gate from the binary directory of the active build.
    # Keep the historic direct-invocation default when called from the source tree.
    $workingDirectory=(Get-Location).ProviderPath
    if(Test-Path -LiteralPath (Join-Path $workingDirectory 'CTestTestfile.cmake') -PathType Leaf){
        $BinaryDirectory=$workingDirectory
    }else{
        $BinaryDirectory=Join-Path $SourceDirectory 'out/build/desktop-windows-release'
    }
}
Write-Output "Installer diagnostics build input $BinaryDirectory"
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
& (Join-Path $SourceDirectory 'tests/cmake/WindowsRollbackDiagnosticsTests.ps1') -SourceDirectory $SourceDirectory -BinaryDirectory $BinaryDirectory
& (Join-Path $SourceDirectory 'tests/cmake/WindowsPrimaryFailureSweepTests.ps1') -SourceDirectory $SourceDirectory
# Separate process: the projected native logger type is fixed to its test root.
& powershell.exe -NoProfile -File (Join-Path $SourceDirectory 'tests/cmake/WindowsDoubleFaultDiagnosticsTests.ps1') -SourceDirectory $SourceDirectory -BinaryDirectory $BinaryDirectory
if($LASTEXITCODE -ne 0){throw 'Production double-fault regression failed'}
$propertyArgs=@{SourceDirectory=$SourceDirectory;BinaryDirectory=$BinaryDirectory}
if($env:DEVOUR_PRIMARY_PROPERTY_EVIDENCE_R13){
 $evidence=[IO.Path]::GetFullPath($env:DEVOUR_PRIMARY_PROPERTY_EVIDENCE_R13)
 if(-not$evidence.StartsWith((Join-Path $SourceDirectory 'out/diag')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Property evidence must be under out/diag'}
 $propertyArgs.EvidencePath=$evidence
}
$propertyTest=Join-Path $SourceDirectory 'tests/cmake/WindowsPrimaryFailurePropertyTests.ps1'
$workerCount=1
if($env:DEVOUR_PRIMARY_PROPERTY_WORKERS){
    if(-not [int]::TryParse($env:DEVOUR_PRIMARY_PROPERTY_WORKERS,[ref]$workerCount) -or $workerCount -lt 1 -or $workerCount -gt 16){
        throw 'DEVOUR_PRIMARY_PROPERTY_WORKERS must be an integer from 1 through 16'
    }
}
# A single evidence export keeps the existing complete row/graph JSON schema.
if($workerCount -eq 1 -or $propertyArgs.ContainsKey('EvidencePath')){
    & powershell.exe -NoProfile -File $propertyTest @propertyArgs
    if($LASTEXITCODE -ne 0){throw 'Production primary metamorphic property failed'}
    return
}

# Divide the actual production graph into disjoint exact-origin selectors.
# Each worker independently verifies its selections against the live graph.
$propertyRun=Join-Path $env:TEMP ('primary-property-workers-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($propertyRun)
$graphPath=Join-Path $propertyRun 'origins.json'
& powershell.exe -NoProfile -File $propertyTest @propertyArgs -GraphOnly -EvidencePath $graphPath
if($LASTEXITCODE -ne 0){throw 'Production primary graph discovery failed'}
$origins=Get-Content -LiteralPath $graphPath -Raw | ConvertFrom-Json
$keys=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach($origin in $origins){
    Check ($keys.Add($origin.Class+'|'+$origin.Event.Key)) 'Duplicate production primary origin'
}
Check ($origins.Count -ge $workerCount) 'Insufficient production primary origins for the requested workers'

$desktopPowerShell=Join-Path $PSHOME 'powershell.exe'
$workers=@(for($worker=0;$worker -lt $workerCount;$worker++){
    $selectors=@(for($index=$worker;$index -lt $origins.Count;$index+=$workerCount){
        $origins[$index].Class+'|'+$origins[$index].Event.Key
    })
    $selectorPath=Join-Path $propertyRun "selectors-$worker.json"
    $stdout=Join-Path $propertyRun "worker-$worker.log"
    $stderr=Join-Path $propertyRun "worker-$worker.err.log"
    [IO.File]::WriteAllText($selectorPath,(ConvertTo-Json -InputObject $selectors),[Text.UTF8Encoding]::new($false))
    $arguments=@('-NoProfile','-NonInteractive','-File',('"'+$propertyTest+'"'),
        '-SourceDirectory',('"'+$SourceDirectory+'"'),'-BinaryDirectory',('"'+$BinaryDirectory+'"'),
        '-PropR13SubsetSelectors',('"'+$selectorPath+'"'))
    # Keep the lifecycle and negative-control checks in worker zero.
    if($worker -ne 0){$arguments+='-PropR13RowsOnly'}
    $process=Start-Process -FilePath $desktopPowerShell -ArgumentList $arguments -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    # Desktop PowerShell can lose ExitCode after a redirected child exits
    # unless the Process object acquires its handle while the child is alive.
    $null=$process.Handle
    [pscustomobject]@{Index=$worker;Origins=$selectors.Count;Process=$process;Stdout=$stdout;Stderr=$stderr}
})

$checkedOrigins=0
$propertyPassed=$true
foreach($worker in $workers){
    $worker.Process.WaitForExit()
    $log=Get-Content -LiteralPath $worker.Stdout
    $started=@($log|Where-Object {$_ -clike 'PROPERTY origin *'}).Count
    $totals=@($log|Where-Object {$_ -clike 'R13 PRODUCTION COORDINATOR PROPERTY *'})
    if($worker.Process.ExitCode -ne 0 -or $started -ne $worker.Origins -or $totals.Count -ne 1){
        $propertyPassed=$false
        Write-Output "Property worker $($worker.Index) failed (exit $($worker.Process.ExitCode), $started/$($worker.Origins) origins started)."
        Get-Content -LiteralPath $worker.Stderr -Tail 20
    }else{
        $checkedOrigins+=$started
        Write-Output "Property worker $($worker.Index) passed $started origins. $($totals[0])"
    }
    $worker.Process.Dispose()
}
Check ($propertyPassed -and $checkedOrigins -eq $origins.Count) "Production primary metamorphic property failed. Logs: $propertyRun"
Write-Output "Production primary metamorphic property PASS ($checkedOrigins origins, $workerCount workers). Logs: $propertyRun"
