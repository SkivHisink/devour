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
$coordinator=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'src/agent/windows/WindowsProtectionCoordinator.cpp'))
$dispatch=$service.IndexOf('startupSessionRestoreThread = std::jthread(')
$published=$service.IndexOf('if (!publishServiceStatus(SERVICE_RUNNING, NO_ERROR, 0U))')
if($dispatch -lt 0 -or $published -lt 0 -or $published -gt $dispatch -or
    $service.LastIndexOf('requirePipeListener(server, 0U);',$published) -lt 0 -or
    $service.LastIndexOf('startLanServer();',$published) -lt 0 -or
    $service.LastIndexOf('startProtectionServer();',$published) -lt 0 -or
    $service.LastIndexOf('startProtectionModeServer();',$published) -lt 0 -or
    $service.LastIndexOf('startCancelServer();',$published) -lt 0 -or
    $service.LastIndexOf('publishStartupRestoreIpcReady(server.prepareListener());',$dispatch) -lt 0 -or
    -not $service.Contains('requirePipeListener(*listener, laneNumber);') -or
    -not $service.Contains('!protectionServerFailure.load() && !cancelServerFailure.load(), std::memory_order_release);') -or
    $service.IndexOf('if (!startupRestoreIpcReady->load(std::memory_order_acquire))',$dispatch) -lt 0 -or
    $service.IndexOf('coordinator->retryStartupConnectionRestore()',$dispatch) -lt 0 -or
    $coordinator -cnotmatch 'const auto expected = staleStartupHistory\(record_\) \? record_\.generation : \*startupRestoreGeneration_;\s*auto result = restoreConnectionAfterRestartLocked\(expected\);' -or
    -not $coordinator.Contains('sameGeneration(record_.generation, expected)')){
    throw 'Startup restore lost independent Stop/cancel IPC, listener retry or authenticated startup generation fence'
}
Write-Output 'PASS production startup restore dispatch follows ready Stop/cancel IPC and listener'
if(-not $service.Contains('ServiceStopControlReceived.store(true);') -or
    -not $service.Contains('ServiceStopControlReceived.load() && !protectionCoordinator->recordOrderlyServiceStop(SystemShutdown.load())') -or
    $service.IndexOf('recordOrderlyServiceStop(SystemShutdown.load())') -gt $service.IndexOf('stopForService(SystemShutdown.load())')){
    throw 'Orderly-service marker lost actual SCM-control boundary or durable-before-teardown order'
}
Write-Output 'PASS production expected service stop is distinct from internal failure and precedes teardown'
$admission=[regex]::Match($service,'(?s)protectionConfig\.connectionAdmission\s*=\s*\[.*?\n\s*\};')
$retry=[regex]::Match($service,'(?s)const auto recoverStartupDebt\s*=\s*\[.*?\n\s*\};')
if($admission.Value -cnotmatch 'revalidateWindowsBootstrapConnectionAdmission\(\s*\*startupAuthorizationBlocked,\s*startupRecoveryPending->load\(\)\s*\|\|\s*!networkApi->startupBypassRouteRecoveryComplete\(\)' -or
    -not $retry.Value.Contains('networkApi->recoverJournaledBypassRoutes()') -or
    $service -cnotmatch 'protectionConfig\.startupRecovery\s*=\s*\[[^\]]+\]\s*\{\s*return recoverStartupDebt\(recoverStartupSession, protectionStore\);'){
    throw 'Production Connect must reject and retry unretired startup bypass routes'
}
Write-Output 'PASS production Connect admits only after startup bypass recovery'
$resumeRules = [regex]::Match($service, '(?s)\.prepareResumeRoutingRules\s*=\s*\[.*?\}\s*\}\);')
$connect = [IO.File]::ReadAllText((Join-Path $SourceDirectory 'src/agent/windows/WindowsNamedPipeAgent.cpp'))
if(-not $resumeRules.Success -or
    -not $resumeRules.Value.Contains('windowsConnectionRoutingRulesEngine(') -or
    -not $resumeRules.Value.Contains('enableHysteria2Capture') -or
    -not $connect.Contains('windowsConnectionRoutingRulesEngine(')){
    throw 'Service restore and interactive Connect must share routing engine and Hysteria2 capture admission'
}
Write-Output 'PASS service restore and interactive Connect use shared routing engine admission'
Write-Output 'SUMMARY total=7 passed=7 failed=0 (3 AST-extracted runtime cases + 4 source integration contracts; zero SCM writes)'
