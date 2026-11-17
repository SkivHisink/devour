param([Parameter(Mandatory)][string]$SourceDirectory,[Parameter(Mandatory)][string]$NativeExecutable)
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
if($errors.Count){throw 'Production provisioner parse failure'}
$function=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-DevourPrivilegedPathAcl'},$false)
. ([scriptblock]::Create($function.Extent.Text))
$json=& $NativeExecutable --ancestor-parity
if($LASTEXITCODE -ne 0){throw 'Native pure descriptor corpus failed'}
$rows=$json|ConvertFrom-Json
foreach($r in $rows){
    $rule=[pscustomobject]@{Sid='S-1-15-2-111-222-333-444-555-666-777';Type='Allow';Rights=[uint32]$r.mask;InheritOnly=$false}
    $actual=Test-DevourPrivilegedPathAcl 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' @($rule) $r.strict $r.volume
    if($actual -ne $r.native){throw ('Ancestor parity mismatch mask='+$r.mask+' strict='+$r.strict+' volume='+$r.volume)}
}
if($rows.Count -ne 36){throw 'Incomplete parity corpus'}
Write-Output 'Actual provisioner/native ancestor parity: 36 cases PASS, including AppContainer read, Modify, DELETE, generic writes and strict directories'
