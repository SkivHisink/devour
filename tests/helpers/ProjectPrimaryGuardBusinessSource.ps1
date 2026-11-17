# Test-only projection of mechanically verified transparent guard layers.
param([Parameter(Mandatory)][string]$SourceDirectory,[Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
& (Join-Path $SourceDirectory 'tests/cmake/WindowsPrimaryFailureSweepTests.ps1') -SourceDirectory $SourceDirectory|Out-Null
$p=Join-Path $SourceDirectory 'scripts/provision-agent.ps1';$source=[IO.File]::ReadAllText($p)
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$null,[ref]$errors);if($errors){throw 'Projection parse'}
$nodes=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.TryStatementAst]},$true))
function Capture-Name($statement){
 $text=$statement.Extent.Text
 if($text -cmatch '^\$r11(?:Caught|Final)[0-9]+=\(Initialize-DevourPrimaryFailure -Failure \$(?:_|failure)(?: -DefaultCode (?:\$Code|''RB_[A-Z0-9_]+''))?(?: -Primary(?::\(-not \$(?:ForUninstall|RecoverableProbe)\))?)?\)$' -or $text -ceq '$r11Caught6=(Get-DevourFirstInstallFailure -ErrorRecord $_ -AttemptId $InstallAttemptId -DefaultCode ''RB_INSTALL_FAILED'')'){return ($text -split '=')[0]}
 return $null
}
function Segment([int]$start,[int]$end){
 $within=@($nodes|Where-Object {$_.Extent.StartOffset -ge $start -and $_.Extent.EndOffset -le $end})
 $top=@($within|Where-Object {$n=$_;-not @($within|Where-Object {$_.Extent.StartOffset -lt $n.Extent.StartOffset -and $_.Extent.EndOffset -ge $n.Extent.EndOffset}).Count}|Sort-Object {$_.Extent.StartOffset})
 $out=[Text.StringBuilder]::new();$cursor=$start
 foreach($t in $top){[void]$out.Append($source.Substring($cursor,$t.Extent.StartOffset-$cursor));[void]$out.Append((Project $t));$cursor=$t.Extent.EndOffset}
 [void]$out.Append($source.Substring($cursor,$end-$cursor));return $out.ToString()
}
function Body($b){return Segment ($b.Extent.StartOffset+1) ($b.Extent.EndOffset-1)}
function Project($t){
 if($t.Finally -and $t.CatchClauses.Count -eq 1 -and $t.CatchClauses[0].Body.Extent.Text -cmatch '^\{\$r11Final[0-9]+=\(Initialize-DevourPrimaryFailure -Failure \$_(?: -Primary(?::\(-not \$(?:ForUninstall|RecoverableProbe)\))?)?\);throw\}$'){
  $core=Body $t.Body;$cleanup=[regex]::Replace((Body $t.Finally.Statements[0].Body),'\n        $','')
  # With original catches, core already includes original try/catch. Otherwise
  # core is the original try body, so restore its try keyword here.
  if($core.TrimStart().StartsWith('try {')){return $core+"`n    finally {"+$cleanup+'}'}
  return 'try {'+$core+"`n    }finally {"+$cleanup+'}'
 }
 $out='try {'+(Body $t.Body)+'}'
 $previousEnd=$t.Body.Extent.EndOffset
 foreach($c in $t.CatchClauses){
  $head=$source.Substring($c.Extent.StartOffset,$c.Body.Extent.StartOffset-$c.Extent.StartOffset)
  $statements=@($c.Body.Statements)
  $body=if($statements.Count -eq 2 -and (Capture-Name $statements[0]) -cmatch '^\$r11Caught' -and $statements[1] -is [Management.Automation.Language.TryStatementAst]){[regex]::Replace((Body $statements[1].Body),'\n        $','')}else{Body $c.Body}
  $gap=$source.Substring($previousEnd,$c.Extent.StartOffset-$previousEnd)
  $out+=$gap+$head+'{'+$body+'}';$previousEnd=$c.Extent.EndOffset
 }
 if($t.Finally){$out+=' finally {'+(Body $t.Finally)+'}'}
 return $out
}
$projected=Segment 0 $source.Length
$projected=[regex]::Replace($projected,'\$r11Final[0-9]+=\$null\r?\n    ','')
# Restore the entry-point finally layout used by the existing exact order
# anchors. This removes guard indentation only, not a business statement.
$projected=[regex]::Replace($projected,'\r?\n    finally \{\r?\n    Remove-TemporaryWireGuardCandidate -Plan \$wireGuardPlan\s*\}',"`nfinally {`n    Remove-TemporaryWireGuardCandidate -Plan `$wireGuardPlan`n}")
# Privileged IO statements are retained; verified diagnostic captures/delegates
# are lifted. Diagnostic semantics use unprojected source + metamorphic tests.
[IO.File]::WriteAllText($OutputPath,$projected,[Text.UTF8Encoding]::new($false))
