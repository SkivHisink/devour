param([Parameter(Mandatory)][string]$SourceDirectory,[string]$InventoryPath)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
function Ensure([bool]$ok,[string]$why){if(-not $ok){throw $why}}
function Ancestor($n,[type]$type){$p=$n.Parent;while($p -and $p -isnot $type){$p=$p.Parent};return $p}
function Capture-Name($statement){
 $text=$statement.Extent.Text
 if($text -cmatch '^\$r11(?:Caught|Final)[0-9]+=\(Initialize-DevourPrimaryFailure -Failure \$(?:_|failure)(?: -DefaultCode (?:\$Code|''RB_[A-Z0-9_]+''))?(?: -Primary(?::\(-not \$(?:ForUninstall|RecoverableProbe)\))?)?\)$' -or $text -ceq '$r11Caught6=(Get-DevourFirstInstallFailure -ErrorRecord $_ -AttemptId $InstallAttemptId -DefaultCode ''RB_INSTALL_FAILED'')'){return ($text -split '=')[0]}
 return $null
}
function Check-Block($b,$try,[string]$kind,[string]$fn){
 if($fn -cin @('Read-DevourInstallAttempt','Save-DevourAttemptPrimary','Get-DevourFirstInstallFailure','Write-DevourStableInstallFailure')){return 'ATTEMPT_LIFECYCLE_FIXED_METADATA_ONLY'}
 $statements=@($b.Statements)
 if($statements.Count -eq 0){return 'EMPTY_NO_SECONDARY_OPERATION'}
 # Generated outgoing-error capture has no fallible cleanup/IO operation.
 if($kind -ceq 'catch' -and $statements.Count -eq 2 -and
    (Capture-Name $statements[0]) -cmatch '^\$r11Final' -and $statements[1].Extent.Text -ceq 'throw'){
  return 'OUTGOING_PRIMARY_CAPTURE'
 }
 # Handler body: capture incoming error, then every original statement under
 # a try whose only catch delegates to the verified primary-wins primitive.
 if($kind -ceq 'catch' -and $statements.Count -eq 2 -and
    (Capture-Name $statements[0]) -cmatch '^\$r11Caught' -and
    $statements[1] -is [Management.Automation.Language.TryStatementAst]){
  $inner=$statements[1];Ensure ($inner.CatchClauses.Count -eq 1 -and $inner.CatchClauses[0].CatchTypes.Count -eq 0 -and -not $inner.Finally) 'Malformed handler guard'
  $name=($statements[0].Extent.Text -split '=')[0]
  $allowed=@($name)
  if($fn -ceq 'Undo-LiveTransaction'){$allowed+='$Failure'}
  if($fn -cin @('Write-DevourStableInstallFailure','Get-DevourFirstInstallFailure')){$allowed+='$ErrorRecord'}
  if($fn -ceq 'Start-DevourPreparedAgent'){$allowed+='$r11Caught101'}
  if($fn -ceq 'Invoke-DevourRelocationCutover'){$allowed+='$failure'}
  $call=$inner.CatchClauses[0].Body.Extent.Text
  Ensure (($allowed|Where-Object {$call.Contains('-Primary '+$_+' ')}) -and $call.Contains('-Secondary $_')) 'Handler guard lost captured primary'
  return 'PRIMARY_GUARDED_HANDLER'
 }
 if($kind -ceq 'finally' -and $statements.Count -eq 1 -and $statements[0] -is [Management.Automation.Language.TryStatementAst]){
  $inner=$statements[0];Ensure ($inner.CatchClauses.Count -eq 1 -and $inner.CatchClauses[0].CatchTypes.Count -eq 0 -and -not $inner.Finally) 'Malformed finalizer guard'
  Ensure ($try.CatchClauses.Count -eq 1) 'Finalizer has no outgoing-primary capture'
  $capture=$try.CatchClauses[0].Body.Statements
  Ensure ($capture.Count -eq 2 -and (Capture-Name $capture[0]) -cmatch '^\$r11Final' -and $capture[1].Extent.Text -ceq 'throw') 'Finalizer primary capture malformed'
  $name=($capture[0].Extent.Text -split '=')[0]
  Ensure ($inner.CatchClauses[0].Body.Extent.Text.Contains('-Primary '+$name+' ') -and $inner.CatchClauses[0].Body.Extent.Text.Contains('-Secondary $_')) 'Finalizer guard dropped outgoing primary'
  return 'PRIMARY_GUARDED_FINALIZER'
 }
 # The delegate has no fallible operation besides the verified terminal throw
 # primitive. Its primary variable is structurally checked by its parent guard.
 if($kind -ceq 'catch' -and $statements.Count -eq 1 -and
    $statements[0].Extent.Text -cmatch '^Throw-DevourPrimaryFailure -Primary \$(r11Caught[0-9]+|r11Final[0-9]+|Failure|ErrorRecord|failure) -Secondary \$_ -Result ''(HandlingFailed|FinalizerFailed)''$'){
  Ensure ($try.CatchClauses.Count -eq 1 -and $try.CatchClauses[0].CatchTypes.Count -eq 0) 'Typed generated delegate can miss secondary faults'
  $primary=([regex]::Match($statements[0].Extent.Text,'-Primary (\$[A-Za-z0-9]+) ')).Groups[1].Value
  $proved=$false;$parent=$try.Parent
  while($parent){
   if($parent -is [Management.Automation.Language.TryStatementAst]){
    foreach($c in $parent.CatchClauses){foreach($statement in @($c.Body.Statements)){if((Capture-Name $statement) -ceq $primary){$proved=$true}}}
   }
   if($parent -is [Management.Automation.Language.StatementBlockAst]){
    foreach($statement in @($parent.Statements)){if((Capture-Name $statement) -ceq $primary){$proved=$true}}
   }
   $parent=$parent.Parent
  }
  if($primary -cin @('$Failure','$failure','$ErrorRecord')){
   $proved=($fn -ceq 'Undo-LiveTransaction' -and $primary -ceq '$Failure') -or
           ($fn -ceq 'Invoke-DevourRelocationCutover' -and $primary -ceq '$failure') -or
           ($fn -cin @('Write-DevourStableInstallFailure','Get-DevourFirstInstallFailure') -and $primary -ceq '$ErrorRecord')
  }
  Ensure $proved ('Delegate has no enclosing primary capture or explicit failure parameter contract '+$fn+':'+$b.Extent.StartLineNumber+' '+$primary)
  return 'VERIFIED_PRIMARY_THROW_DELEGATE'
 }
 throw ('Unguarded catch/finally '+$fn+':'+$b.Extent.StartLineNumber+'; '+$kind)
}
$lifecycleShapes=@{
 'Read-DevourInstallAttempt'='6a8e30c55835b0fbbb1853e901318a390f53ade873572e211847c9e4e63f3fb5'
 'Save-DevourAttemptPrimary'='42e14dff7ca05a3722dd845d1956789ea8bde3ebd3b73b167fbe6b20ccd78777'
 'Get-DevourFirstInstallFailure'='dc6466c00e69b38625e50f861352503ae9658628a8c6234b1d209261432075ea'
 # Current function is byte-identical to the packaged .89 baseline. Its
 # bounded own-WFP cleanup detail append was missing from this old shape pin.
 'Write-DevourStableInstallFailure'='11eb8dca26a5e3b796d35bcd5bb09183ab88b99b7a1f1ced9884c63169937f83'
}
$rows=@();$logical=0
foreach($rel in @('scripts/provision-agent.ps1','scripts/windows/install-devour.ps1','scripts/windows/devour-install-diagnostics.ps1')){
 $errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory $rel),[ref]$null,[ref]$errors)
 Ensure ($errors.Count -eq 0) ('Source parse failed '+$rel)
 if($rel -ceq 'scripts/windows/devour-install-diagnostics.ps1'){
  foreach($name in $lifecycleShapes.Keys){
   $f=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
   $sha=[Security.Cryptography.SHA256]::Create()
   try{$digest=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($f.Extent.Text.Replace("`r`n","`n")))) -replace '-','').ToLowerInvariant()}finally{$sha.Dispose()}
   Ensure ($digest -ceq $lifecycleShapes[$name]) ('Reviewed lifecycle structure changed: '+$name)
  }
 }
 foreach($t in $ast.FindAll({param($n)$n -is [Management.Automation.Language.TryStatementAst]},$true)){
  $f=Ancestor $t ([Management.Automation.Language.FunctionDefinitionAst]);$fn=if($f){$f.Name}else{'<entry/trap>'}
  $blocks=@();foreach($c in $t.CatchClauses){$blocks+= [pscustomobject]@{Body=$c.Body;Kind='catch'}}
  if($t.Finally){$blocks+=[pscustomobject]@{Body=$t.Finally;Kind='finally'}}
  foreach($item in $blocks){
   $b=$item.Body;$kind=$item.Kind;$proof=Check-Block $b $t $kind $fn
   $operations=@($b.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst] -or $n -is [Management.Automation.Language.InvokeMemberExpressionAst] -or $n -is [Management.Automation.Language.MemberExpressionAst] -or $n -is [Management.Automation.Language.ConvertExpressionAst] -or $n -is [Management.Automation.Language.ThrowStatementAst]},$true)|ForEach-Object {$_.Extent.Text})
   $fallible=$operations.Count -gt 0 -and $proof -cnotin @('OUTGOING_PRIMARY_CAPTURE','VERIFIED_PRIMARY_THROW_DELEGATE')
   if($proof -cin @('PRIMARY_GUARDED_HANDLER','PRIMARY_GUARDED_FINALIZER')){$logical++}
   $rows+=[pscustomobject]@{Path=$rel;Function=$fn;Kind=$kind;Line=$b.Extent.StartLineNumber;Operations=$operations;Fallible=$fallible;PrimaryPreserved=$true;Proof=$proof;SecondaryResult=$(if($proof -ceq 'PRIMARY_GUARDED_FINALIZER'){'FinalizerFailed'}elseif($proof -ceq 'PRIMARY_GUARDED_HANDLER'){'HandlingFailed'}else{'propagated/no operation'})}
  }
 }
}
# Negative proof: the inventory checker MUST reject a new fallible unguarded
# handler and finalizer, even if the file still parses and tests otherwise pass.
foreach($text in @('try {} catch { Write-Output x }','try {} finally { [IO.File]::Delete("x") }','try {} catch { Throw-DevourPrimaryFailure -Primary $r11Caught999 -Secondary $_ -Result ''HandlingFailed'' }','try {} catch { $r11Caught999=(Initialize-DevourPrimaryFailure -Failure $_);try {} catch [IO.IOException] {Throw-DevourPrimaryFailure -Primary $r11Caught999 -Secondary $_ -Result ''HandlingFailed''} }')){
 $a=[Management.Automation.Language.Parser]::ParseInput($text,[ref]$null,[ref]$null)
 $t=$a.Find({param($n)$n -is [Management.Automation.Language.TryStatementAst]},$true)
 $b=if($t.Finally){$t.Finally}else{$t.CatchClauses[0].Body};$kind=if($t.Finally){'finally'}else{'catch'}
 $refused=$false;try{[void](Check-Block $b $t $kind 'negative-fixture')}catch{$refused=$true}
 Ensure $refused 'Mechanical sweep admitted unguarded new IO'
}
if($InventoryPath){
 Ensure (-not(Test-Path -LiteralPath $InventoryPath)) 'Inventory output must be exclusive'
 $rows|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $InventoryPath -Encoding UTF8
}
Write-Output ('PRIMARY sweep PASS: blocks='+$rows.Count+'; fallible='+@($rows|Where-Object {$_.Fallible}).Count+'; guarded logical blocks='+$logical+'; unguarded=0; lifecycle branches hash-pinned, not structurally inferred; PS AST structure/provenance only; stage/default and runtime semantics are the metamorphic property test, not this gate. Embedded C# is not enumerated.')
