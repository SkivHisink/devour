param([Parameter(Mandatory)][Alias('SourceDirectory')][string]$PropR13SourceDirectory,[Alias('EvidencePath')][string]$PropR13EvidencePath,[Alias('GraphOnly')][switch]$PropR13GraphOnly,[string]$PropR13ProductCopyRoot,[string]$PropR13SubsetSelectors,[switch]$PropR13RowsOnly,[Alias('BinaryDirectory')][string]$PropR13BinaryDirectory=(Join-Path $PropR13SourceDirectory 'out/build/desktop-windows-release'))
$ErrorActionPreference='Stop'
. (Join-Path $PropR13SourceDirectory 'tests/helpers/ProvisioningCoordinatorFixture.ps1') -SourceDirectory $PropR13SourceDirectory -R13FixtureProductionDirectory $PropR13ProductCopyRoot
. (Join-Path $PropR13SourceDirectory 'tests/helpers/InstallDiagnosticsTranscript.ps1')
# Match the production script execution contract, not permissive missing fields.
Set-StrictMode -Version Latest
$PropR13transition=$null
function Ensure-R13([bool]$PropR13ok,[string]$PropR13why){if(-not$PropR13ok){
 $PropR13active=Get-Variable -Name PropR13ActiveRow -Scope Script -ValueOnly -ErrorAction SilentlyContinue
 if($PropR13active -and $PropR13EvidencePath){
  $PropR13failurePath=$PropR13EvidencePath+'.failure.json'
  if(-not(Test-Path -LiteralPath $PropR13failurePath)){
   $PropR13failure=[ordered]@{Row=$PropR13active;Assertion=$PropR13why;Injections=@((Get-R13FixtureValue 'R13FixtureInjections').ToArray());Trace=@((Get-R13FixtureValue 'RowsTrace').ToArray()|Where-Object {$_.Sequence -ge (Get-R13FixtureValue 'R13FixturePrimarySequence')});CompletedRows=$PropR13rows.Count;CompletedTotals=$PropR13totals;ProductCopy=$PropR13ProductCopyRoot}
   [IO.File]::WriteAllText($PropR13failurePath,($PropR13failure|ConvertTo-Json -Depth 15),[Text.UTF8Encoding]::new($false))
  }
 }
 throw $PropR13why
}}
function Get-R13SecondaryEdges($PropR13Events){
 $PropR13result=@()
 foreach($PropR13event in $PropR13Events){
  if($PropR13event.Functions -ccontains 'Write-DevourPreparedReceipt' -and $PropR13event.Primitive -ceq 'WritePrivateAtomic'){$PropR13result+='receipt'}
  if($PropR13event.Functions -ccontains 'Remove-DevourPreflightScratch' -and $PropR13event.Primitive -ceq 'RemovePrivateScratch'){$PropR13result+='scratch'}
  if($PropR13event.Primitive -ceq 'BootstrapReason'){$PropR13result+='reader'}
  if($PropR13event.Functions -ccontains 'Undo-LiveTransaction' -and $PropR13event.Primitive -cin @('Set-Service','New-ItemProperty','WritePrivateAtomic')){$PropR13result+='rollback'}
 }
 return ,@($PropR13result|Sort-Object -Unique)
}
function Write-R13Evidence([Alias('Path')][string]$PropR13Path,[Alias('Transitions')]$PropR13Transitions,[Alias('Totals')]$PropR13Totals,[Alias('Origins')]$PropR13Origins,[Alias('Graph')]$PropR13Graph,[Alias('Rows')]$PropR13Rows,[Alias('OriginsOnly')][switch]$PropR13OriginsOnly){
 # Evidence only: retain the JSON schema/order without a whole-document string.
 Ensure-R13 (-not(Test-Path -LiteralPath $PropR13Path)) 'Evidence must be exclusive'
 $PropR13clock=[Diagnostics.Stopwatch]::StartNew()
 $PropR13utf8=[Text.UTF8Encoding]::new($false)
 $PropR13stats=[ordered]@{MaxItemBytes=0;RecordsWritten=0;FieldsJsonBytes=[ordered]@{}}
 $PropR13file=[IO.FileStream]::new($PropR13Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 $PropR13writer=$null
 try{
  $PropR13writer=[IO.StreamWriter]::new($PropR13file,$PropR13utf8,65536,$true)
  $PropR13writeArray={param($PropR13Name,$PropR13Values)
   $PropR13writer.Write('[');$PropR13comma=$false;$PropR13bytes=2L
   foreach($PropR13value in $PropR13Values){
    if($PropR13comma){$PropR13writer.Write(',');$PropR13bytes++};$PropR13comma=$true
    $PropR13json=ConvertTo-Json -InputObject $PropR13value -Depth 15 -Compress
    $PropR13size=$PropR13utf8.GetByteCount($PropR13json);$PropR13stats.MaxItemBytes=[math]::Max($PropR13stats.MaxItemBytes,$PropR13size)
    $PropR13stats.RecordsWritten++;$PropR13bytes+=$PropR13size;$PropR13writer.Write($PropR13json)
   }
   $PropR13writer.Write(']');$PropR13stats.FieldsJsonBytes[$PropR13Name]=$PropR13bytes
  }
  if($PropR13OriginsOnly){& $PropR13writeArray 'Origins' $PropR13Origins}else{
   $PropR13writer.Write('{');$PropR13comma=$false
   foreach($PropR13entry in ([ordered]@{Transitions=$PropR13Transitions;Totals=$PropR13Totals;Origins=$PropR13Origins;Graph=$PropR13Graph;Rows=$PropR13Rows}).GetEnumerator()){
    if($PropR13comma){$PropR13writer.Write(',')};$PropR13comma=$true;$PropR13writer.Write('"'+$PropR13entry.Key+'":')
    if($PropR13entry.Key -cin @('Origins','Graph','Rows')){& $PropR13writeArray $PropR13entry.Key $PropR13entry.Value}else{
     $PropR13json=if($null -eq $PropR13entry.Value){'null'}else{ConvertTo-Json -InputObject $PropR13entry.Value -Depth 15 -Compress}
     $PropR13size=$PropR13utf8.GetByteCount($PropR13json);$PropR13stats.MaxItemBytes=[math]::Max($PropR13stats.MaxItemBytes,$PropR13size)
     $PropR13stats.FieldsJsonBytes[$PropR13entry.Key]=$PropR13size;$PropR13writer.Write($PropR13json)
    }
   }
   $PropR13writer.Write('}')
  }
  $PropR13writer.Flush();$PropR13file.Flush($true)
 }finally{try{if($PropR13writer){$PropR13writer.Dispose()}}finally{$PropR13file.Dispose()}}
 $PropR13stats.FileBytes=([IO.FileInfo]::new($PropR13Path)).Length
 $PropR13stats.WriteSeconds=$PropR13clock.Elapsed.TotalSeconds
 $PropR13stats.PeakWorkingSetBytes=[Diagnostics.Process]::GetCurrentProcess().PeakWorkingSet64
 return [pscustomobject]$PropR13stats
}
# Writer-only regression, outside production-property row totals.
$PropR13writerProbe=Join-Path (Get-R13FixtureValue 'FixtureRoot') 'streaming-evidence-probe.json'
$PropR13writerValues=@([pscustomobject]@{text='quote" and slash\';empty=@();nested=@{reason=15}},[pscustomobject]@{text=('x'*1048576);empty=@();nested=@{reason=0}})
$PropR13writerStats=Write-R13Evidence $PropR13writerProbe $null @{Rows=2} $PropR13writerValues $PropR13writerValues $PropR13writerValues
$PropR13writerRead=[IO.File]::ReadAllText($PropR13writerProbe)|ConvertFrom-Json
Ensure-R13 ($null -eq $PropR13writerRead.Transitions -and ($PropR13writerRead.Rows|ConvertTo-Json -Depth 15 -Compress) -ceq ($PropR13writerValues|ConvertTo-Json -Depth 15 -Compress) -and $PropR13writerRead.Origins.Count -eq 2 -and $PropR13writerRead.Graph.Count -eq 2) 'Streaming evidence schema/value/null parity'
$PropR13writerBefore=[IO.File]::ReadAllBytes($PropR13writerProbe);$PropR13writerRefused=$false
try{[void](Write-R13Evidence $PropR13writerProbe $null $null @() @() @())}catch{$PropR13writerRefused=$true}
Ensure-R13 ($PropR13writerRefused -and [Convert]::ToBase64String([IO.File]::ReadAllBytes($PropR13writerProbe)) -ceq [Convert]::ToBase64String($PropR13writerBefore)) 'Streaming evidence must refuse existing file unchanged'
[IO.File]::Delete($PropR13writerProbe)
$PropR13decoder=Join-Path $PropR13BinaryDirectory 'devour_windows_msi_guard_boundary_tests.exe'
function Report-Primary($PropR13Failure){
 $PropR13mapped=Get-DevourInstallFailure $PropR13Failure
 $PropR13stdout=[IO.StringWriter]::new();$PropR13old=[Console]::Out
 try{[Console]::SetOut($PropR13stdout);Write-DevourStableInstallFailure $PropR13Failure (Get-R13FixtureValue 'InstallAttemptId') 'RB_PROVISION_FAILED'}finally{[Console]::SetOut($PropR13old)}
 $PropR13exception=if($PropR13Failure -is [Exception]){$PropR13Failure}else{$PropR13Failure.Exception}
 Ensure-R13 ([Object]::ReferenceEquals((Get-R13FixtureValue 'DevourAttemptPrimary'),$PropR13exception.Data['DevourPrimaryPairV1'])) 'Selected attempt tuple differs from final primary'
 $PropR13path=Join-Path (Get-R13FixtureValue 'FilesRoot') ('DevourInstallLogs/'+(Get-R13FixtureValue 'InstallAttemptId')+'.json')
 $PropR13record=Read-DevourInstallAttempt (Get-R13FixtureValue 'InstallAttemptId')
 Ensure-R13 ($PropR13record.State -ceq 'TERMINAL' -and $PropR13record.Code -ceq $PropR13mapped.Code -and $PropR13record.Reason -eq $PropR13mapped.BootstrapReason) 'Durable primary differs'
 $PropR13parent=Get-DevourFirstInstallFailure ([Exception]::new('synthetic child failure')) (Get-R13FixtureValue 'InstallAttemptId')
 $PropR13import=Get-DevourInstallFailure $PropR13parent
 $PropR13decode=(& $PropR13decoder --decode-attempt $PropR13path|Out-String).Trim()
 $PropR13line=$PropR13mapped.Code+': '+$PropR13mapped.Message+$(if($PropR13mapped.BootstrapReason){' ['+$PropR13mapped.BootstrapCode+']'}else{''})
 $PropR13primaryLine=Get-DevourTestPrimaryTranscriptLine $PropR13stdout.ToString() $PropR13line $PropR13mapped.Code $PropR13mapped.BootstrapReason $PropR13mapped.BootstrapCode $PropR13exception.Data['DevourFailureDetailsV1']
 Ensure-R13 ($PropR13import.Code -ceq $PropR13mapped.Code -and $PropR13import.BootstrapReason -eq $PropR13mapped.BootstrapReason) 'Parent sink differs'
 Ensure-R13 ($LASTEXITCODE -eq 0 -and $PropR13decode -ceq ($PropR13mapped.Code+$(if($PropR13mapped.BootstrapReason){'/'+$PropR13mapped.BootstrapCode}else{''}))) 'MSI sink differs'
 return [pscustomobject]@{Code=$PropR13mapped.Code;Reason=$PropR13mapped.BootstrapReason;Secondary=@($PropR13record.SecondaryResults);Stdout=$PropR13primaryLine;Decode=$PropR13decode;Attempt=(Get-R13FixtureValue 'InstallAttemptId');DurableCode=$PropR13record.Code;DurableReason=$PropR13record.Reason;ParentCode=$PropR13import.Code;ParentReason=$PropR13import.BootstrapReason}
}
# Row-only TEMP mutant runs skip helper-level evidence, not production rows.
if(-not $PropR13RowsOnly){
# Lifecycle, ONE id from production scratch/pending through first terminal freeze.
Reset-Coordinator 'ordinary';$PropR13scratch=New-DevourPreflightScratch
Ensure-R13 ((Read-DevourInstallAttempt (Get-R13FixtureValue 'InstallAttemptId')).State -ceq 'PENDING') 'Production begin must be typed pending'
Set-R13FixtureControl 'DevourChildAttemptStarted' ($true)
$PropR13pending=Get-DevourFirstInstallFailure ([Exception]::new('child supplied no result')) (Get-R13FixtureValue 'InstallAttemptId')
Ensure-R13 ((Get-DevourInstallFailure $PropR13pending).Code -ceq 'RB_INSTALL_SCRIPT_FAILED') 'Pending is not a precise failure'
Set-R13FixtureControl 'DevourChildAttemptStarted' ($false)
$PropR13failure=New-DevourInstallException -Code 'RB_AGENT_ADMISSION';$PropR13failure.Data['BootstrapReason']=15
[void](Initialize-DevourPrimaryFailure $PropR13failure -Primary)
$PropR13path=Join-Path (Get-R13FixtureValue 'FilesRoot') ('DevourInstallLogs/'+(Get-R13FixtureValue 'InstallAttemptId')+'.json');$PropR13before=[IO.File]::ReadAllBytes($PropR13path)
Ensure-R13 ((Read-DevourInstallAttempt (Get-R13FixtureValue 'InstallAttemptId')).Code -ceq 'RB_AGENT_ADMISSION') 'Terminal must be durable at first freeze, before final reporting'
[void][DevourInstallLogNative]::Freeze((Get-R13FixtureValue 'InstallAttemptId'),'{"magic":"RBINSTALLRESULT1","state":"TERMINAL","code":"RB_AGENT_ADMISSION","bootstrap_reason":15}')
Ensure-R13 ([Convert]::ToBase64String([IO.File]::ReadAllBytes($PropR13path)) -ceq [Convert]::ToBase64String($PropR13before)) 'Same terminal must be byte no-op'
$PropR13refused=$false;try{[void][DevourInstallLogNative]::Freeze((Get-R13FixtureValue 'InstallAttemptId'),'{"magic":"RBINSTALLRESULT1","state":"TERMINAL","code":"RB_AGENT_IMAGE_ACCESS","bootstrap_reason":1}')}catch{$PropR13refused=$true}
Ensure-R13 ($PropR13refused -and [Convert]::ToBase64String([IO.File]::ReadAllBytes($PropR13path)) -ceq [Convert]::ToBase64String($PropR13before)) 'Different terminal was not refused unchanged'
[void][DevourInstallLogNative]::Append((Get-R13FixtureValue 'InstallAttemptId'),'{"magic":"RBINSTALLAUX1","result":"TerminalPrimaryConflict"}')
$PropR13transition=Report-Primary $PropR13failure
Remove-DevourPreflightScratch $PropR13scratch
[IO.File]::AppendAllText($PropR13path,"`n{broken auxiliary",[Text.UTF8Encoding]::new($false))
$PropR13readRefused=$false
try{[void](Read-DevourInstallAttempt (Get-R13FixtureValue 'InstallAttemptId'))}catch{$PropR13readRefused=$true}
Ensure-R13 $PropR13readRefused 'Native protected logger accepted damaged auxiliary metadata'
# The native logger rejects the damaged record as a whole. This attempt
# already retained its first pair in process, which must survive read refusal.
$PropR13import=Get-DevourFirstInstallFailure ([Exception]::new('generic parent')) (Get-R13FixtureValue 'InstallAttemptId')
$PropR13retained=Get-DevourInstallFailure $PropR13import
Ensure-R13 ($PropR13retained.Code -ceq 'RB_AGENT_ADMISSION' -and $PropR13retained.BootstrapReason -eq 15) 'Damaged metadata replaced the in-process primary'
Ensure-R13 ($PropR13retained.SecondaryResults -ccontains 'ReportingFailed') 'Damaged metadata must be reported separately'
# A successful child pre-probe can leave pending; a later OWN parent failure
# must terminalize it. Failed child absent/pending/invalid means no-result.
Reset-Coordinator 'ordinary';$PropR13scratch=New-DevourPreflightScratch
Set-R13FixtureControl 'DevourChildAttemptStarted' ($false)
$PropR13own=Get-DevourFirstInstallFailure ([Exception]::new('own wrapper failure')) (Get-R13FixtureValue 'InstallAttemptId') 'RB_INSTALL_FAILED'
Ensure-R13 ((Read-DevourInstallAttempt (Get-R13FixtureValue 'InstallAttemptId')).Code -ceq 'RB_INSTALL_FAILED') 'Successful probe pending stole parent failure'
Remove-DevourPreflightScratch $PropR13scratch
foreach($PropR13shape in @('absent','pending','invalid')){
 Reset-Coordinator 'ordinary';Set-R13FixtureControl 'DevourChildAttemptStarted' ($true)
 if($PropR13shape -ceq 'pending'){Write-DevourPendingInstallAttempt (Get-R13FixtureValue 'InstallAttemptId')}
 if($PropR13shape -ceq 'invalid'){$PropR13p=Join-Path (Get-R13FixtureValue 'FilesRoot') ('DevourInstallLogs/'+(Get-R13FixtureValue 'InstallAttemptId')+'.json');Write-DevourPendingInstallAttempt (Get-R13FixtureValue 'InstallAttemptId');[IO.File]::WriteAllText($PropR13p,'{invalid')}
 $PropR13noResult=Get-DevourFirstInstallFailure ([Exception]::new('failed child')) (Get-R13FixtureValue 'InstallAttemptId')
 Ensure-R13 ((Get-DevourInstallFailure $PropR13noResult).Code -ceq 'RB_INSTALL_SCRIPT_FAILED') ('Missing child result '+$PropR13shape)
 $PropR13wrapped=New-DevourInstallException -SourceFailure $PropR13noResult -SecondaryResult 'ReportingFailed'
 Ensure-R13 ((Get-DevourInstallFailure $PropR13wrapped 'RB_PREFLIGHT_SCRATCH').Code -ceq 'RB_INSTALL_SCRIPT_FAILED') 'A secondary wrapper remapped no-result'
}
# Helper-level uninstall fallback: not counted as coordinator property rows.
foreach($PropR13refuseFallback in @($false,$true)){
 Reset-Coordinator 'ordinary';$PropR13scratch=New-DevourPreflightScratch
 (Get-R13FixtureValue 'RowsTrace').Clear();Set-R13FixtureControl 'Seen' (@{});Set-R13FixtureControl 'ReplayBoundaryIndex' (0)
 Invoke-DevourUninstallProtectionCleanup {Invoke-InstalledStandbyCleanup -Root (Get-R13FixtureValue 'InstallRoot') -ForUninstall;Invoke-OwnedWfpCleanup -RecoverableProbe} {Invoke-OwnedWfpCleanup -LegacyNamespace -RecoverableProbe}
 $PropR13key=@((Get-R13FixtureValue 'RowsTrace').ToArray()|Where-Object {$_.Primitive -ceq 'Executable:--prepare-protection-uninstall'})[0].Key
 (Get-R13FixtureValue 'RowsTrace').Clear();Set-R13FixtureControl 'Seen' (@{});Set-R13FixtureControl 'ReplayBoundaryIndex' (0);Set-R13FixtureRequest -PrimaryKind 'RB_AGENT_ADMISSION' -RequestedFaults @() -TargetKey $PropR13key;Set-R13FixtureControl 'RefuseOwnedFallback' ($PropR13refuseFallback)
 $PropR13failure=$null
 try {Invoke-DevourUninstallProtectionCleanup {Invoke-InstalledStandbyCleanup -Root (Get-R13FixtureValue 'InstallRoot') -ForUninstall;Invoke-OwnedWfpCleanup -RecoverableProbe} {Invoke-OwnedWfpCleanup -LegacyNamespace -RecoverableProbe}}catch{$PropR13failure=$_}
 Ensure-R13 (Get-R13FixtureValue 'PrimaryRaised') 'Real uninstall helper origin not injected'
 Ensure-R13 (-not(Get-R13FixtureValue 'DevourAttemptPrimary') -and (Read-DevourInstallAttempt (Get-R13FixtureValue 'InstallAttemptId')).State -ceq 'PENDING') 'Recoverable uninstall cleanup prematurely terminalized'
 if($PropR13refuseFallback){Ensure-R13 ([bool]$PropR13failure) 'Failed independent cleanup became success';$PropR13checked=Report-Primary $PropR13failure;Ensure-R13 ($PropR13checked.Code -ceq 'RB_AGENT_ADMISSION' -and $PropR13checked.Reason -eq 15) 'Failed fallback lost first pair'}else{Ensure-R13 (-not$PropR13failure) 'Successful independent cleanup became failure'}
 Set-R13FixtureControl 'FaultTarget' ('');Set-R13FixtureControl 'PrimaryRaised' ($false);Remove-DevourPreflightScratch $PropR13scratch
}
}
# Graph is built from AST source locations plus actual baseline coordinator calls.
$PropR13functions=@{};foreach($PropR13n in (Get-R13FixtureValue 'ProductionAst').EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]}){$PropR13functions[$PropR13n.Name]=$PropR13n}
$script:PropR13OriginDescriptions=@{}
# Cache source AST inventories once; no semantic assertion is removed.
$script:PropR13FunctionTries=@{};$script:PropR13FunctionStages=@{}
foreach($PropR13name in $PropR13functions.Keys){
 $PropR13f=$PropR13functions[$PropR13name]
 $PropR13FunctionTries[$PropR13name]=@($PropR13f.FindAll({param($PropR13n)$PropR13n -is [Management.Automation.Language.TryStatementAst]},$true))
 $PropR13FunctionStages[$PropR13name]=@($PropR13f.FindAll({param($PropR13n)$PropR13n -is [Management.Automation.Language.CommandAst] -and $PropR13n.GetCommandName() -ceq 'Invoke-DevourCutoverStage'},$true))
}

function Describe-Origin($PropR13Event){
 $PropR13cache=$PropR13Event.Primitive+'|'+(($PropR13Event.RawFrames|ForEach-Object {$_.Function+':'+$_.Line}) -join '>');if($PropR13OriginDescriptions.ContainsKey($PropR13cache)){return $PropR13OriginDescriptions[$PropR13cache]}
 $PropR13regions=[Collections.Generic.List[string]]::new();$PropR13probes=[Collections.Generic.List[string]]::new();$PropR13firstHandlerFound=$false;$PropR13stage='RB_PROVISION_FAILED';$PropR13stageFound=$false
 $PropR13resolved=[Collections.Generic.List[string]]::new()
 for($PropR13i=0;$PropR13i -lt $PropR13Event.RawFrames.Count;$PropR13i++){
  $PropR13raw=$PropR13Event.RawFrames[$PropR13i]
  if($PropR13functions.ContainsKey($PropR13raw.Function)){$PropR13resolved.Add($PropR13raw.Function+':'+$PropR13raw.Line);continue}
  if($PropR13raw.Function -cne '<ScriptBlock>'){continue}
  for($PropR13j=$PropR13i+1;$PropR13j -lt $PropR13Event.RawFrames.Count;$PropR13j++){
   $PropR13parent=$PropR13Event.RawFrames[$PropR13j].Function
   if($PropR13parent -cin @('Invoke-DevourCutoverStage','Invoke-DevourPreflightAttempt') -or -not$PropR13functions.ContainsKey($PropR13parent)){continue}
   $PropR13f=$PropR13functions[$PropR13parent];if($PropR13raw.Line -le $PropR13f.Extent.EndLineNumber-$PropR13f.Extent.StartLineNumber+1){$PropR13resolved.Add($PropR13parent+':'+$PropR13raw.Line);break}
  }
 }
 foreach($PropR13frame in $PropR13resolved){
  $PropR13parts=$PropR13frame -split ':';$PropR13fn=$PropR13functions[$PropR13parts[0]];$PropR13line=$PropR13fn.Extent.StartLineNumber+[int]$PropR13parts[1]-1
  foreach($PropR13t in ($PropR13FunctionTries[$PropR13fn.Name]|Where-Object {$_.Body.Extent.StartLineNumber -le $PropR13line -and $_.Body.Extent.EndLineNumber -ge $PropR13line})){
   if($PropR13t.CatchClauses.Count -or $PropR13t.Finally){$PropR13regions.Add($PropR13fn.Name+':'+$PropR13t.Extent.StartLineNumber+'-'+$PropR13t.Extent.EndLineNumber)}
  }
  if(-not$PropR13firstHandlerFound){
   $PropR13handlers=@($PropR13FunctionTries[$PropR13fn.Name]|Where-Object {$_.CatchClauses.Count -and $_.Body.Extent.StartLineNumber -le $PropR13line -and $_.Body.Extent.EndLineNumber -ge $PropR13line}|Sort-Object {$_.Body.Extent.EndOffset-$_.Body.Extent.StartOffset})
   if($PropR13handlers.Count){
    foreach($PropR13t in $PropR13handlers){
    # Pass through only the exact production capture + bare rethrow shape.
    $PropR13catch=$PropR13t.CatchClauses[0];$PropR13cs=@($PropR13catch.Body.Statements)
    $PropR13transparent=$PropR13t.CatchClauses.Count -eq 1 -and -not$PropR13catch.CatchTypes.Count -and $PropR13cs.Count -eq 2 -and $PropR13cs[0] -is [Management.Automation.Language.AssignmentStatementAst] -and $PropR13cs[1] -is [Management.Automation.Language.ThrowStatementAst] -and -not$PropR13cs[1].Pipeline
    if($PropR13transparent){
     $PropR13transparent=$PropR13cs[0].Extent.Text -cmatch '^\$r11Final[0-9]+=\(Initialize-DevourPrimaryFailure -Failure \$_(?: -DefaultCode (?:\$Code|''RB_[A-Z0-9_]+''))?\)$'
    }
    # A sanctioned guarded handle-close + bare rethrow is also transport:
    # either Dispose succeeds and the original rethrows, or the generated
    # inner handler explicitly forwards the same captured primary.
    if(-not$PropR13transparent -and $PropR13t.CatchClauses.Count -eq 1 -and -not$PropR13catch.CatchTypes.Count -and $PropR13cs.Count -eq 2 -and $PropR13cs[0].Extent.Text -cmatch '^\$r11Caught[0-9]+=\(Initialize-DevourPrimaryFailure -Failure \$_(?: -DefaultCode (?:\$Code|''RB_[A-Z0-9_]+''))?\)$' -and $PropR13cs[1] -is [Management.Automation.Language.TryStatementAst]){
     $PropR13captured=($PropR13cs[0].Extent.Text -split '=')[0];$PropR13guard=$PropR13cs[1];$PropR13gs=@($PropR13guard.Body.Statements)
     $PropR13delegates=@($PropR13guard.CatchClauses[0].Body.Statements)
     $PropR13transparent=$PropR13gs.Count -eq 2 -and $PropR13gs[0].Extent.Text -cmatch '^\$[A-Za-z][A-Za-z0-9]*\.Dispose\(\)$' -and $PropR13gs[1].Extent.Text -ceq 'throw' -and -not$PropR13guard.Finally -and $PropR13guard.CatchClauses.Count -eq 1 -and -not$PropR13guard.CatchClauses[0].CatchTypes.Count -and $PropR13delegates.Count -eq 1 -and $PropR13delegates[0].Extent.Text -ceq ("Throw-DevourPrimaryFailure -Primary "+$PropR13captured+" -Secondary `$_ -Result 'HandlingFailed'")
    }
    if($PropR13transparent){continue}
    $PropR13firstHandlerFound=$true
    if($PropR13t.CatchClauses.Count -eq 1 -and -not$PropR13t.CatchClauses[0].CatchTypes.Count){
     $PropR13c=$PropR13t.CatchClauses[0];$PropR13normal=@($PropR13c.Body.Statements|Where-Object {$_ -is [Management.Automation.Language.TryStatementAst]})
     $PropR13captures=@($PropR13c.Body.FindAll({param($PropR13n)$PropR13n -is [Management.Automation.Language.CommandAst] -and $PropR13n.GetCommandName() -ceq 'Initialize-DevourPrimaryFailure'},$true))
     $PropR13selects=@($PropR13captures|ForEach-Object {$_.CommandElements}|Where-Object {$_ -is [Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -ceq 'Primary'})
     if($PropR13normal.Count -eq 1 -and $PropR13captures.Count -eq 1 -and -not$PropR13selects.Count){
      $PropR13body=$PropR13normal[0].Body
      $PropR13throws=@($PropR13body.FindAll({param($PropR13n)$PropR13n -is [Management.Automation.Language.ThrowStatementAst]},$true))
      $PropR13methods=@($PropR13body.FindAll({param($PropR13n)$PropR13n -is [Management.Automation.Language.InvokeMemberExpressionAst] -or $PropR13n -is [Management.Automation.Language.ScriptBlockExpressionAst]},$true))
      $PropR13calls=@($PropR13body.FindAll({param($PropR13n)$PropR13n -is [Management.Automation.Language.CommandAst]},$true)|Where-Object {$_.GetCommandName() -cnotin @('Write-Host','Write-Warning')})
      $PropR13statements=@($PropR13body.Statements|Where-Object {$_ -isnot [Management.Automation.Language.AssignmentStatementAst] -and $_ -isnot [Management.Automation.Language.PipelineAst] -and $_ -isnot [Management.Automation.Language.BreakStatementAst]})
      $PropR13unsafeAssignments=@($PropR13body.Statements|Where-Object {$_ -is [Management.Automation.Language.AssignmentStatementAst] -and ($_.Operator -ne [Management.Automation.Language.TokenKind]::Equals -or $_.Left -isnot [Management.Automation.Language.VariableExpressionAst] -or $_.Left.VariablePath.UserPath -cmatch ':' -or $_.Right.Extent.Text -cnotmatch '^(\$false|\$true|\$null|[0-9]+)$')})
      if(-not$PropR13throws.Count -and -not$PropR13methods.Count -and -not$PropR13calls.Count -and -not$PropR13statements.Count -and -not$PropR13unsafeAssignments.Count){$PropR13probes.Add($PropR13fn.Name+':'+$PropR13c.Extent.StartLineNumber+'-'+$PropR13c.Extent.EndLineNumber)}
     }
    }
    break
    }
   }
  }
  if($PropR13parts[0] -ceq 'Complete-DevourPreparedRelocation'){$PropR13regions.Add($PropR13fn.Name+':callsite:'+ $PropR13line)}
  if(-not$PropR13stageFound -and $PropR13parts[0] -ceq 'Start-DevourPreparedAgent'){$PropR13stage='RB_AGENT_START_FAILED';$PropR13stageFound=$true}
  $PropR13calls=@($PropR13FunctionStages[$PropR13fn.Name]|Where-Object {$_.Extent.StartLineNumber -le $PropR13line -and $_.Extent.EndLineNumber -ge $PropR13line}|Sort-Object {$_.Extent.EndOffset-$_.Extent.StartOffset})
  if(-not$PropR13stageFound -and $PropR13calls.Count){$PropR13stage=$PropR13calls[0].CommandElements[1].Value;$PropR13stageFound=$true}
 }
 # OpenVPN changes its origin stage before post-install verification.
 if($PropR13Event.Functions -ccontains 'Install-OpenVpnEngine' -and $PropR13Event.Primitive -cne 'Start-Process'){
  # The stage invokes an anonymous body: the named frame is its outer call,
  # while the resolved source frame is the actual origin inside that body.
  $PropR13entry=@($PropR13resolved|Where-Object {$_ -clike 'Install-OpenVpnEngine:*'})[0];$PropR13relative=[int]($PropR13entry.Split(':')[1])
  $PropR13f=$PropR13functions['Install-OpenVpnEngine'];$PropR13a=$PropR13f.Find({param($PropR13n)$PropR13n -is [Management.Automation.Language.AssignmentStatementAst] -and $PropR13n.Left.Extent.Text -ceq '$openVpnFailureStage' -and $PropR13n.Right.Extent.Text -ceq "'RB_OPENVPN_VERIFY_FAILED'"},$true)
  if($PropR13f.Extent.StartLineNumber+$PropR13relative-1 -gt $PropR13a.Extent.StartLineNumber){$PropR13stage='RB_OPENVPN_VERIFY_FAILED'}
 }
 $PropR13description=[pscustomobject]@{Stage=$PropR13stage;Regions=@($PropR13regions);ProbeRegions=@($PropR13probes);GraphKey=($PropR13regions -join '>')+'|'+$PropR13stage};$PropR13OriginDescriptions[$PropR13cache]=$PropR13description;return $PropR13description
}
# This direct coordinator invocation has no cached MSI removal action. An
# existing legacy SCM image must not be accepted as the new root's authority.
# WindowsMsiHandoffContractTests exercises the supported MSI relocation route.
foreach($PropR13legacyClass in @('legacy','legacy-openvpn-cold')){
 Reset-Coordinator $PropR13legacyClass
 $PropR13oldImage=(Get-Service -Name 'DevourVpnAgent').ImagePath
 $PropR13oldImagePath=$PropR13oldImage.Trim('"')
 $PropR13oldImageHash=(Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $PropR13oldImagePath).Hash
 $PropR13oldIdentity=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Devour\VpnAgent').IdentityDirectory
 $PropR13refusal=$null
 try{Invoke-DevourProvisioningCoordinator Install 6>$null 3>$null|Out-Null}catch{$PropR13refusal=$_}
 Ensure-R13 ([bool]$PropR13refusal) ('A direct install adopted a registered legacy image '+$PropR13legacyClass)
 $PropR13legacyFailure=Get-DevourInstallFailure $PropR13refusal
 $PropR13legacyOrigin=Get-DevourPrimaryOrigin $PropR13refusal
 Ensure-R13 ($PropR13legacyFailure.Code -ceq 'RB_CUTOVER_STOP' -and $PropR13legacyOrigin.Message -ceq 'Foreign or conflicting service registration; no service was controlled') ('Legacy registration refusal lost the first error '+$PropR13legacyClass)
 Ensure-R13 ((Read-DevourInstallAttempt (Get-R13FixtureValue 'InstallAttemptId')).Code -ceq $PropR13legacyFailure.Code) ('Legacy registration refusal lost its durable primary '+$PropR13legacyClass)
 Ensure-R13 ((Get-Service -Name 'DevourVpnAgent').ImagePath -ceq $PropR13oldImage -and
    (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $PropR13oldImagePath).Hash -ceq $PropR13oldImageHash -and
    (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Devour\VpnAgent').IdentityDirectory -ceq $PropR13oldIdentity) ('Legacy refusal changed retained authority '+$PropR13legacyClass)
 Write-Output ('R13 direct retained legacy registration refusal PASS '+$PropR13legacyClass)
}
$PropR13classes=@('ordinary','prepared','prepared-replacement','ordinary-openvpn-cold','ordinary-openvpn-intent')
$script:PropR13ReplayTraces=@{}
$PropR13graph=[Collections.Generic.List[object]]::new();$PropR13origins=[Collections.Generic.List[object]]::new()
foreach($PropR13class in $PropR13classes){
 Write-Host ('GRAPH baseline '+$PropR13class)
 Reset-Coordinator $PropR13class;if($PropR13class.StartsWith('prepared')){Seed-PreparedCoordinator -Replacement:($PropR13class -ceq 'prepared-replacement')}
 (Get-R13FixtureValue 'RowsTrace').Clear();Set-R13FixtureControl 'Seen' (@{});Set-R13FixtureControl 'ReplayBoundaryIndex' (0)
 Invoke-DevourProvisioningCoordinator Install 6>$null 3>$null|Out-Null
 Ensure-R13 (-not (Get-R13FixtureValue 'DevourAttemptPrimary') -and (Read-DevourInstallAttempt (Get-R13FixtureValue 'InstallAttemptId')).State -ceq 'PENDING') 'Successful baseline unexpectedly terminalized a handled probe'
 $PropR13trace=@((Get-R13FixtureValue 'RowsTrace').ToArray());$script:PropR13ReplayTraces[$PropR13class]=@($PropR13trace|ForEach-Object {$_.Primitive});$PropR13groups=@{}
 foreach($PropR13event in $PropR13trace){
  $PropR13d=Describe-Origin $PropR13event;$PropR13graph.Add([pscustomobject]@{Class=$PropR13class;Event=$PropR13event;Ast=$PropR13d})
  # Lowest IO/SCM/process origins: one per DIFFERENT AST handler region + stage
  # and decision family, not a fixture-defined route.
  $PropR13family=if($PropR13event.Primitive -cin @('Hold','Security','IsImmutableVolumeRoot','CreateProtectedFresh','DirectoryIdentity','ObjectIdentity','WritePrivateAtomic','CreatePrivateScratchDirectory','RemovePrivateScratch','RemovePrivateObject','Get-Item','Get-FileHash','Get-Acl','Set-Acl','Directory.Create','RegistryProof')){'file-registry-proof'}else{$PropR13event.Primitive}
  $PropR13key=$PropR13d.GraphKey+'|'+$PropR13family
  if(-not$PropR13groups.ContainsKey($PropR13key)){$PropR13groups[$PropR13key]=[pscustomobject]@{Class=$PropR13class;Event=$PropR13event;Ast=$PropR13d}}

 }
 foreach($PropR13o in $PropR13groups.Values|Sort-Object {$_.Event.Key}){$PropR13origins.Add($PropR13o)}
}
Write-Host ('Production graph origins='+$PropR13origins.Count+'; observed primitives='+$PropR13graph.Count)
foreach($PropR13requiredStage in @('RB_OPENVPN_INSTALL_FAILED','RB_OPENVPN_VERIFY_FAILED','RB_AGENT_START_FAILED','RB_AGENT_ADMISSION')){
 Ensure-R13 (@($PropR13origins|Where-Object {$_.Class -ceq 'ordinary-openvpn-cold' -and $_.Ast.Stage -ceq $PropR13requiredStage}).Count -gt 0) ('Required production region missing ordinary-openvpn-cold/'+$PropR13requiredStage)
}
if($PropR13GraphOnly){[void](Write-R13Evidence -Path $PropR13EvidencePath -Origins $PropR13origins -OriginsOnly);return}
Set-R13FixtureControl 'CollectRawFrames' ($false) # baseline graph already contains all source/anonymous frames
if(-not $PropR13RowsOnly){
# Helper-level protocol regressions, NOT production property rows.
# A swallowed protocol error cannot be cleared by a later exact target.
Reset-Coordinator 'ordinary';(Get-R13FixtureValue 'RowsTrace').Clear();Set-R13FixtureControl 'Seen' (@{});Set-R13FixtureControl 'ReplayBoundaryIndex' (0)
Set-R13FixtureControl 'ReplayPrefix' (@('expected','probe'));Set-R13FixtureControl 'ReplayTargetPrimitive' ('probe');Set-R13FixtureControl 'ReplayTargetSequence' (1);Set-R13FixtureRequest -PrimaryKind 'raw' -RequestedFaults @() -TargetKey 'probe|@1'
try{Os-Boundary 'wrong'}catch{}
try{Os-Boundary 'probe'}catch{}
Ensure-R13 ((Get-R13FixtureValue 'ReplayProtocolFailure') -and (Get-R13FixtureValue 'ReplayProtocolFailure').Sequence -eq 0 -and (Get-R13FixtureValue 'ReplayTargetVerified')) 'Swallowed mismatch was cleared by later verified target'
# Real production recoverable runtime-pin handler also cannot erase the flag.
$PropR13probeOrigin=@($PropR13origins|Where-Object {$_.Class -ceq 'ordinary-openvpn-intent' -and $_.Event.Primitive -ceq 'Get-AuthenticodeSignature' -and $_.Ast.ProbeRegions.Count})[0]
Reset-Coordinator $PropR13probeOrigin.Class;(Get-R13FixtureValue 'RowsTrace').Clear();Set-R13FixtureControl 'Seen' (@{});Set-R13FixtureControl 'ReplayBoundaryIndex' (0)
$PropR13intentPath=Get-DevourOpenVpnIntentPath
$PropR13intentHash=(Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $PropR13intentPath).Hash
Set-R13FixtureControl 'ReplayPrefix' (@($script:PropR13ReplayTraces[$PropR13probeOrigin.Class]));(Get-R13FixtureValue 'ReplayPrefix')[$PropR13probeOrigin.Event.Sequence]='WRONG_PREFIX'
Set-R13FixtureControl 'ReplayTargetPrimitive' ('unreachable');Set-R13FixtureControl 'ReplayTargetSequence' (-1);Set-R13FixtureControl 'FaultTarget' ('unreachable');$PropR13caughtProtocol=$null
try{Invoke-DevourProvisioningCoordinator Install 6>$null 3>$null|Out-Null}catch{$PropR13caughtProtocol=$_}
Ensure-R13 ((Get-R13FixtureValue 'ReplayProtocolFailure') -and (Get-R13FixtureValue 'ReplayProtocolFailure').Sequence -eq $PropR13probeOrigin.Event.Sequence -and -not(Get-R13FixtureValue 'PrimaryRaised')) 'Production handler hid prefix failure'
$PropR13protocolCode=if($PropR13caughtProtocol){(Get-DevourInstallFailure $PropR13caughtProtocol).Code}else{'success'}
Ensure-R13 ($PropR13protocolCode -ceq 'success' -and -not(Get-R13FixtureValue 'DevourAttemptPrimary')) ('Recoverable optional probe terminalized the core attempt: '+$PropR13protocolCode)
Ensure-R13 ((Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Devour\VpnAgent').EnableOpenVpn -eq 0 -and
    (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $PropR13intentPath).Hash -ceq $PropR13intentHash) 'Optional probe did not preserve the intent while publishing the core tuple'
Write-Output 'R13 recoverable OpenVPN probe retained the replay protocol failure and kept the core attempt pending'
Reset-Coordinator 'ordinary'
}
if($PropR13SubsetSelectors){
 $PropR13selection=[string[]](Get-Content -LiteralPath $PropR13SubsetSelectors -Raw|ConvertFrom-Json)
 $PropR13selected=@($PropR13origins|Where-Object {$PropR13selection -ccontains ($_.Class+'|'+$_.Event.Key)})
 Ensure-R13 ($PropR13selected.Count -eq $PropR13selection.Count) 'Subset selectors must match exact production origins'
 $PropR13origins=$PropR13selected
}
$PropR13rows=[Collections.Generic.List[object]]::new();$PropR13totals=@{Rows=0;Constructible=0;Passed=0;BaselinePassed=0;SecondaryPassed=0;NonConstructible=0;HandledProbes=0}
$PropR13faultSets=@(@(),@('receipt'),@('scratch'),@('reader'),@('rollback'),@('receipt','scratch'),@('receipt','reader'),@('receipt','rollback'),@('scratch','reader'),@('scratch','rollback'),@('reader','rollback'))
foreach($PropR13origin in $PropR13origins){
 Write-Host ('PROPERTY origin '+$PropR13origin.Class+' '+$PropR13origin.Event.Primitive+' '+$PropR13origin.Ast.Stage)
 foreach($PropR13kind in @('RB_AGENT_IMAGE_ACCESS','RB_PROVISION_FAILED','RB_INSTALL_FAILED','raw')){
  $PropR13baseline=$null
  foreach($PropR13faults in $PropR13faultSets){
   $PropR13request=[Collections.ObjectModel.ReadOnlyCollection[string]]::new([string[]]@($PropR13faults))
   $PropR13id=$PropR13origin.Class+'/'+$PropR13origin.Event.Key+'/'+$PropR13kind+'/'+($PropR13request -join '+')
   $script:PropR13ActiveRow=[pscustomobject]@{Id=$PropR13id;Profile=$PropR13origin.Class;OriginKey=$PropR13origin.Event.Key;Kind=$PropR13kind;RequestedFaults=@($PropR13request);Graph=$PropR13origin.Ast;Baseline=$PropR13baseline;Phase='REQUEST'}
   if($PropR13faults.Count -and $PropR13baseline){
    $PropR13missingGraph=@($PropR13faults|Where-Object {$PropR13baseline.Edges -cnotcontains $_})
    if($PropR13missingGraph.Count){$PropR13totals.Rows++;$PropR13totals.NonConstructible++;$PropR13rows.Add([pscustomobject]@{Id=$PropR13id;RequestedFaults=@($PropR13request);PrimaryKind=$PropR13kind;Status='NOT_CONSTRUCTIBLE';MissingEdges=$PropR13missingGraph;Graph=$PropR13origin.Ast;Proof='Baseline primary trace has no enclosing production secondary edge';BaselineTrace=$PropR13baseline.Trace;PostPrimaryEdges=$PropR13baseline.Edges;Injections=@()});continue}
   }
   Reset-Coordinator $PropR13origin.Class;if($PropR13origin.Class.StartsWith('prepared')){Seed-PreparedCoordinator -Replacement:($PropR13origin.Class -ceq 'prepared-replacement')}
   (Get-R13FixtureValue 'RowsTrace').Clear();Set-R13FixtureControl 'Seen' (@{});Set-R13FixtureControl 'ReplayBoundaryIndex' (0);Set-R13FixtureRequest -PrimaryKind $PropR13kind -RequestedFaults $PropR13faults -TargetKey $PropR13origin.Event.Key
   Set-R13FixtureControl 'ReplayPrefix' ($script:PropR13ReplayTraces[$PropR13origin.Class]);Set-R13FixtureControl 'ReplayTargetPrimitive' ($PropR13origin.Event.Primitive);Set-R13FixtureControl 'ReplayTargetSequence' ($PropR13origin.Event.Sequence)
   $PropR13primaryFailure=$null;try{Invoke-DevourProvisioningCoordinator Install 6>$null 3>$null|Out-Null}catch{$PropR13primaryFailure=$_}
   $PropR13totals.Rows++
   Ensure-R13 ($PropR13id.EndsWith('/'+($PropR13request -join '+'),[StringComparison]::Ordinal) -and ($PropR13faults -join '+') -ceq ($PropR13request -join '+')) 'Evidence Id/request changed across reset'
   $script:PropR13ActiveRow.Phase='COORDINATOR_RETURNED'
   Ensure-R13 (-not(Get-R13FixtureValue 'ReplayProtocolFailure')) ('Replay protocol mismatch outside production handlers '+$PropR13id)
   Ensure-R13 ((Get-R13FixtureValue 'PrimaryRaised') -and (Get-R13FixtureValue 'ReplayTargetVerified')) ('Actual graph target/prefix not reached '+$PropR13id)
   if($PropR13primaryFailure){Ensure-R13 ([Object]::ReferenceEquals((Get-R13FixtureValue 'DevourAttemptPrimary'),$PropR13primaryFailure.Exception.Data['DevourPrimaryPairV1'])) 'Coordinator selected tuple differs before reporting'}
   $PropR13sameOrigin=$PropR13primaryFailure -and [Object]::ReferenceEquals((Get-DevourPrimaryOrigin $PropR13primaryFailure),(Get-R13FixtureValue 'InjectedOriginFailure'))
   if($PropR13request.Count){Ensure-R13 ([bool]$PropR13primaryFailure -and $PropR13sameOrigin) ('PRODUCT primary hidden or success after secondary '+$PropR13id)}
   if(-not$PropR13primaryFailure -or -not$PropR13sameOrigin){
    $PropR13observed=$null;$PropR13probeStatus='HANDLED_PROBE_NOT_PRIMARY'
    if(-not$PropR13primaryFailure){Ensure-R13 (-not (Get-R13FixtureValue 'DevourAttemptPrimary')) 'Handled probe was persisted as fatal'}else{
     # A recoverable origin may change a decision and cause a LATER independent
     # refusal (e.g. exact retained intent). That is not a secondary of the probe.
     Ensure-R13 (-not$PropR13faults.Count -and $PropR13origin.Ast.ProbeRegions.Count -gt 0) ('Fatal origin provenance lost without proven probe '+$PropR13id)
     $PropR13probePair=(Get-R13FixtureValue 'InjectedOriginFailure').Data['DevourPrimaryPairV1']
     $PropR13probeExpected=if($PropR13kind -ceq 'RB_AGENT_IMAGE_ACCESS' -or ($PropR13kind -cne 'raw' -and $PropR13origin.Ast.Stage -cin @('RB_INSTALL_FAILED','RB_PROVISION_FAILED'))){$PropR13kind}else{$PropR13origin.Ast.Stage}
     Ensure-R13 ($PropR13probePair -is [Tuple[string,int]] -and $PropR13probePair.Item1 -ceq $PropR13probeExpected -and $PropR13probePair.Item2 -eq $(if($PropR13kind -ceq 'raw'){0}else{15})) 'Handled probe pair was changed'
     Ensure-R13 (-not[Object]::ReferenceEquals($PropR13primaryFailure.Exception.Data['DevourPrimaryPairV1'],(Get-R13FixtureValue 'InjectedOriginFailure').Data['DevourPrimaryPairV1'])) 'Independent refusal reused probe pair'
     $PropR13observed=Report-Primary $PropR13primaryFailure;$PropR13probeStatus='HANDLED_PROBE_LATER_PRIMARY'
    }
    $PropR13totals.HandledProbes++;$PropR13rows.Add([pscustomobject]@{Id=$PropR13id;RequestedFaults=@($PropR13request);PrimaryKind=$PropR13kind;Status=$PropR13probeStatus;Graph=$PropR13origin.Ast;ObservedLaterPrimary=$PropR13observed;Proof='Injected exception provenance is not selected; source AST proves recoverable catch';Injections=@();ActualTrace=@((Get-R13FixtureValue 'RowsTrace').ToArray()|Where-Object {$_.Primitive -cin @('WritePrivateAtomic','RemovePrivateScratch','BootstrapReason','Set-Service')})})
    # A handled probe has NO primary; its requested later faults would be new
    # origins, not secondary faults. They have their own graph representatives.
    foreach($PropR13unused in $PropR13faultSets|Select-Object -Skip 1){$PropR13totals.Rows++;$PropR13totals.NonConstructible++;$PropR13rows.Add([pscustomobject]@{Id=$PropR13origin.Class+'/'+$PropR13origin.Event.Key+'/'+$PropR13kind+'/'+($PropR13unused -join '+');RequestedFaults=@($PropR13unused);PrimaryKind=$PropR13kind;Status='NOT_CONSTRUCTIBLE';Graph=$PropR13origin.Ast;Proof='Baseline origin is a handled probe, not a fatal primary';Injections=@()})}
    break
   }
   $PropR13actual=Report-Primary $PropR13primaryFailure
   $PropR13expected=if($PropR13kind -ceq 'RB_AGENT_IMAGE_ACCESS' -or ($PropR13kind -cne 'raw' -and $PropR13origin.Ast.Stage -cin @('RB_INSTALL_FAILED','RB_PROVISION_FAILED'))){$PropR13kind}else{$PropR13origin.Ast.Stage};$PropR13reason=if($PropR13kind -ceq 'raw'){0}else{15}
   if(-not$PropR13faults.Count){
    Ensure-R13 ($PropR13actual.Code -ceq $PropR13expected -and $PropR13actual.Reason -eq $PropR13reason) ('Independent origin oracle '+$PropR13id+' expected='+$PropR13expected+'/'+$PropR13reason+' actual='+$PropR13actual.Code+'/'+$PropR13actual.Reason)
    $PropR13edges=@();foreach($PropR13e in (Get-R13FixtureValue 'RowsTrace').ToArray()){if($PropR13e.Functions -ccontains 'Write-DevourPreparedReceipt' -and $PropR13e.Primitive -ceq 'WritePrivateAtomic'){$PropR13edges+='receipt'};if($PropR13e.Functions -ccontains 'Remove-DevourPreflightScratch' -and $PropR13e.Primitive -ceq 'RemovePrivateScratch'){$PropR13edges+='scratch'};if($PropR13e.Primitive -ceq 'BootstrapReason'){$PropR13edges+='reader'};if($PropR13e.Functions -ccontains 'Undo-LiveTransaction' -and $PropR13e.Primitive -cin @('Set-Service','New-ItemProperty','WritePrivateAtomic')){$PropR13edges+='rollback'}}
    # Pre-primary writers are NOT secondary edges. Filter using the unique origin position.
    $PropR13originIndex=0;for($PropR13i=0;$PropR13i -lt (Get-R13FixtureValue 'RowsTrace').Count;$PropR13i++){if((Get-R13FixtureValue 'RowsTrace')[$PropR13i].Key -ceq $PropR13origin.Event.Key){$PropR13originIndex=$PropR13i;break}}
    $PropR13tail=@((Get-R13FixtureValue 'RowsTrace').ToArray()|Select-Object -Skip ($PropR13originIndex+1));$PropR13edges=@();foreach($PropR13e in $PropR13tail){if($PropR13e.Functions -ccontains 'Write-DevourPreparedReceipt' -and $PropR13e.Primitive -ceq 'WritePrivateAtomic'){$PropR13edges+='receipt'};if($PropR13e.Functions -ccontains 'Remove-DevourPreflightScratch' -and $PropR13e.Primitive -ceq 'RemovePrivateScratch'){$PropR13edges+='scratch'};if($PropR13e.Primitive -ceq 'BootstrapReason'){$PropR13edges+='reader'};if($PropR13e.Functions -ccontains 'Undo-LiveTransaction' -and $PropR13e.Primitive -cin @('Set-Service','New-ItemProperty','WritePrivateAtomic')){$PropR13edges+='rollback'}}
    $PropR13baseline=$PropR13actual;$PropR13baseline|Add-Member NoteProperty Edges @($PropR13edges|Sort-Object -Unique);$PropR13baseline|Add-Member NoteProperty Trace @($PropR13tail|ForEach-Object {$_.Key})
   }else{
    Ensure-R13 ($PropR13baseline -and $PropR13actual.Code -ceq $PropR13baseline.Code -and $PropR13actual.Reason -eq $PropR13baseline.Reason -and $PropR13actual.Stdout -ceq $PropR13baseline.Stdout -and $PropR13actual.Decode -ceq $PropR13baseline.Decode -and $PropR13actual.DurableCode -ceq $PropR13baseline.DurableCode -and $PropR13actual.DurableReason -eq $PropR13baseline.DurableReason -and $PropR13actual.ParentCode -ceq $PropR13baseline.ParentCode -and $PropR13actual.ParentReason -eq $PropR13baseline.ParentReason) ('PRIMARY CHANGED '+$PropR13id)
   }
   $PropR13injections=@((Get-R13FixtureValue 'R13FixtureInjections').ToArray())
   foreach($PropR13injection in $PropR13injections){Ensure-R13 ($PropR13request -ccontains $PropR13injection.Fault -and $PropR13injection.Injected -and $PropR13injection.Fired -and $PropR13injection.Sequence -gt $PropR13injection.PrimarySequence -and $PropR13injection.Marker) ('Invalid injector ledger '+$PropR13id)}
   $PropR13firedNames=@($PropR13injections|ForEach-Object {$_.Fault})
   $PropR13missing=@($PropR13request|Where-Object {$PropR13firedNames -cnotcontains $_})
   $PropR13actualTail=@((Get-R13FixtureValue 'RowsTrace').ToArray()|Where-Object {$_.Sequence -gt (Get-R13FixtureValue 'R13FixturePrimarySequence')})
   $PropR13actualEdges=Get-R13SecondaryEdges $PropR13actualTail
   foreach($PropR13notFired in $PropR13missing){Ensure-R13 ($PropR13actualEdges -cnotcontains $PropR13notFired) ('HARNESS requested fault edge existed but did not FIRE '+$PropR13id+'/'+$PropR13notFired)}
   $PropR13status=if($PropR13missing.Count){'NOT_CONSTRUCTIBLE'}else{'PASS'}
   # The actual coordinator had no such secondary edge on this primary trace.
   # Every absence is backed by raw call trace + enclosing AST handlers.
   if($PropR13missing.Count){$PropR13totals.NonConstructible++}else{$PropR13totals.Constructible++;$PropR13totals.Passed++;if($PropR13request.Count){$PropR13totals.SecondaryPassed++}else{$PropR13totals.BaselinePassed++}}
   foreach($PropR13fault in (Get-R13FixtureValue 'SecondaryTriggered')){$PropR13fixed=@{receipt='ReceiptWriteFailed';scratch='ScratchCleanupRefused';reader='BootstrapReasonReadFailed';rollback='RollbackFailed'}[$PropR13fault];Ensure-R13 ($PropR13actual.Secondary -ccontains $PropR13fixed) ('Secondary result not recorded '+$PropR13id+'/'+$PropR13fixed)}
   $PropR13rows.Add([pscustomobject]@{Id=$PropR13id;RequestedFaults=@($PropR13request);PrimaryKind=$PropR13kind;Status=$PropR13status;MissingEdges=$PropR13missing;Injections=$PropR13injections;Primary=$PropR13actual;Graph=$PropR13origin.Ast;Proof=$(if($PropR13missing.Count){'Completed synchronous coordinator path: no matching post-primary primitive; actual tail + AST handler graph attached'}else{$null});PostPrimaryEdges=$PropR13actualEdges;PostPrimaryTrace=@($PropR13actualTail|ForEach-Object {$_.Key});ActualTrace=@((Get-R13FixtureValue 'RowsTrace').ToArray()|Where-Object {$_.Primitive -cin @('WritePrivateAtomic','RemovePrivateScratch','BootstrapReason','Set-Service')})})
  }
 }
}
foreach($PropR13savedRow in $PropR13rows){Ensure-R13 ($PropR13savedRow.Id.EndsWith('/'+($PropR13savedRow.RequestedFaults -join '+'),[StringComparison]::Ordinal)) 'Saved evidence suffix differs from immutable request'}
$script:PropR13ActiveRow=$null
Write-Output ('R13 PRODUCTION COORDINATOR PROPERTY '+($PropR13totals|ConvertTo-Json -Compress)+'; sources=actual coordinator/functions; OS primitives projected to TEMP; graph=source AST + real executed branches; no fixture-owned routing')
if($PropR13EvidencePath){$PropR13written=Write-R13Evidence $PropR13EvidencePath $PropR13transition $PropR13totals $PropR13origins $PropR13graph $PropR13rows;Write-Output ('R13 EVIDENCE COMPLETE '+($PropR13written|ConvertTo-Json -Depth 4 -Compress))}
