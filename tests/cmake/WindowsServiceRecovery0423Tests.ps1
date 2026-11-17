[CmdletBinding()]
param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop'; Set-StrictMode -Version Latest
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
if($errors.Count){throw 'Production provisioner parse failed'}
$function=$ast.Find({param($item) $item -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $item.Name -ceq 'Set-AgentServiceRecovery'},$false)
if(-not $function){throw 'Production SCM recovery function missing'}
Invoke-Expression $function.Extent.Text
$script:Commands=[Collections.Generic.List[string]]::new()
$script:FailOperation=''
function Invoke-DevourScCommand {
    param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments)
    $script:Commands.Add(($Arguments -join '|'))
    if($Arguments[0] -ceq $script:FailOperation){throw 'Synthetic SCM configuration refusal'}
    $global:LASTEXITCODE=0
}
function Initialize-DevourPrimaryFailure {param($Failure) return $Failure}
function Throw-DevourPrimaryFailure {param($Primary,$Secondary,$Result) throw 'Unexpected warning failure'}
foreach($failure in @('','failure','failureflag')){
    $script:Commands.Clear();$script:FailOperation=$failure
    Set-AgentServiceRecovery -Name 'TEST-ONLY-Devour0423' -WarningAction SilentlyContinue
    if($script:Commands.Count -ne 2 -or
        $script:Commands[0] -cne 'failure|TEST-ONLY-Devour0423|reset=|3600|actions=|restart/2000/restart/5000/restart/10000' -or
        $script:Commands[1] -cne 'failureflag|TEST-ONLY-Devour0423|1'){
        throw 'Production recovery commands lost bounded restart schedule or independent non-crash flag'
    }
    Write-Output ('PASS SCM recovery synthetic case '+ $(if($failure){$failure}else{'success'}))
}
$service=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'agent/windows/AgentServiceMain.cpp'))
$dispatch=$service.IndexOf('startupSessionRestoreThread = std::jthread(')
if($dispatch -lt 0 -or $service.LastIndexOf('startProtectionServer();',$dispatch) -lt 0 -or
    $service.LastIndexOf('startCancelServer();',$dispatch) -lt 0 -or
    $service.LastIndexOf('server.prepareListener();',$dispatch) -lt 0 -or
    -not $service.Contains('if (!controlServer->prepareListener()) { protectionServerFailure.store(true); return; }') -or
    -not $service.Contains('if (!cancelServer->prepareListener()) { cancelServerFailure.store(true); return; }') -or
    -not $service.Contains('!protectionServerFailure.load() && !cancelServerFailure.load() && server.prepareListener();') -or
    -not $service.Contains('!StopRequested.load() && startupRestoreIpcReady)') -or
    $service.IndexOf('expected = *startupSessionRestoreGeneration',$dispatch) -lt 0){
    throw 'Startup restore lost independent Stop/cancel IPC, listener readiness or expected-generation fence'
}
Write-Output 'PASS production startup restore dispatch follows ready Stop/cancel IPC and listener'
if(-not $service.Contains('ServiceStopControlReceived.store(true);') -or
    -not $service.Contains('ServiceStopControlReceived.load() && !protectionCoordinator->recordOrderlyServiceStop()') -or
    $service.IndexOf('recordOrderlyServiceStop()') -gt $service.IndexOf('stopForService(SystemShutdown.load())')){
    throw 'Orderly-service marker lost actual SCM-control boundary or durable-before-teardown order'
}
Write-Output 'PASS production expected service stop is distinct from internal failure and precedes teardown'
Write-Output 'SUMMARY total=5 passed=5 failed=0 (3 AST-extracted runtime cases + 2 source integration contracts; zero SCM writes)'
