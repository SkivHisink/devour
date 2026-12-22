param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check([bool]$Value,[string]$Message){if(-not $Value){throw $Message}}
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Check ($errors.Count -eq 0) 'Provisioner parse failed'
foreach($name in @('Get-DevourBootstrapProtectionContext','Get-DevourBootstrapAclContext','Invoke-DevourPreparedSelfCheck')){
    $f=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Check ($null -ne $f) ('Missing '+$name)
    . ([scriptblock]::Create($f.Extent.Text))
}
$detail='RB_BOOT_DETAIL1 {"io_error":3,"object":"identity/protection-v2","operation":"ParentPath","store_error":5,"win32_error":3}'
$context=Get-DevourBootstrapProtectionContext @('RB_BOOT_PROTECTION_STATE',$detail)
Check ($context -ceq 'object=identity/protection-v2; operation=ParentPath; io=3; store=5; win32=3') 'Precise object or stage lost'
foreach($bad in @(
    $detail.Replace('identity/protection-v2','C:/untrusted/path'),
    $detail.Replace('ParentPath','arbitrary-message'),
    $detail.Replace('"io_error":3','"io_error":9'),
    $detail.Replace('"win32_error":3','"win32_error":4294967296'),
    $detail.Replace('"win32_error":3','"win32_error":-1'),
    $detail.Replace('"store_error":5','"store_error":0.5'),
    ($detail+' untrusted suffix')
)) {Check ($null -eq (Get-DevourBootstrapProtectionContext @($bad))) 'Untrusted native text admitted'}
Check ($null -eq (Get-DevourBootstrapProtectionContext @($detail,$detail))) 'Duplicate native details admitted'
Check ($null -eq (Get-DevourBootstrapProtectionContext @('RB_BOOT_PROTECTION_STATE'))) 'Legacy output invented a detail'
# Exercise the real command selector. A ValidateSet applies to assignments too:
# the .95 default failed before the native process was ever started.
$native=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-DevourBootstrapCommand'},$false)
. ([scriptblock]::Create($native.Extent.Text))
$script:uninstalled=$false;$script:bootExit=0;$script:bootOutput='RB_BOOT_OK'
function Test-DevourUninstalledProtectionScope {return $script:uninstalled}
function Invoke-DevourBoundedCommand {
    param($Executable,$Arguments,$TimeoutSeconds)
    Check ($TimeoutSeconds -eq 30) 'Bootstrap command lost bounded wait'
    $script:bootOperation=$Arguments[0]
    return [pscustomobject]@{ExitCode=$script:bootExit;Output=$script:bootOutput}
}
$observed=@(Invoke-DevourBootstrapCommand 'C:\Fake\agent.exe' 'C:\Fake\preflight.json' 6>&1)
Check ($script:bootOperation -ceq '--check-prepared-bootstrap') 'Installed default operation never reached native runner'
Check (($observed|Out-String) -match 'reason=0; code=RB_BOOT_OK') 'Successful native code absent from MSI-bound output'
$script:uninstalled=$true
$null=Invoke-DevourBootstrapCommand 'C:\Fake\agent.exe' 'C:\Fake\preflight.json'
Check ($script:bootOperation -ceq '--check-prepared-bootstrap-uninstalled') 'Uninstalled default operation never reached native runner'
$null=Invoke-DevourBootstrapCommand 'C:\Fake\agent.exe' 'C:\Fake\preflight.json' -Operation '--retire-uninstalled-protection-owner'
Check ($script:bootOperation -ceq '--retire-uninstalled-protection-owner') 'Explicit retirement operation changed'
foreach($exitCode in @(1,7,9,15)){
    $script:bootExit=$exitCode;$script:bootOutput="RB_BOOT_PROTECTION_STATE`n$detail`naccess_key=NEVER-LOG-FIXTURE"
    $observed=@(Invoke-DevourBootstrapCommand 'C:\Fake\agent.exe' 'C:\Fake\preflight.json' 6>&1)
    $log=@($observed|Where-Object {$_ -is [Management.Automation.InformationRecord]}|ForEach-Object {[string]$_.MessageData}) -join "`n"
    Check ($log.Contains('reason='+$exitCode+'; code=RB_BOOT_') -and $log.Contains('object=identity/protection-v2; operation=ParentPath')) 'Native reason/detail absent from MSI-bound output'
    Check (-not $log.Contains('NEVER-LOG-FIXTURE')) 'Arbitrary native output reached MSI log'
}
$refused=$false
try{Invoke-DevourBootstrapCommand 'C:\Fake\agent.exe' 'C:\Fake\preflight.json' -Operation '--start-service'}catch{$refused=$true}
Check $refused 'Unknown mutating native operation admitted'
# Native, path, process, service and logging IO are all fake. Real diagnostics
# factory/first-origin capture is used, with no attempt id/protected file access.
function Invoke-DevourCutoverStage {param($Code,[scriptblock]$Action);&$Action}
function Assert-DevourPrivilegedExecutable {param($Path,$ExpectedSha256);return [IO.MemoryStream]::new()}
function Invoke-DevourBootstrapCommand {param($Executable,$DocumentPath);return [pscustomobject]@{ExitCode=9;Output=@('RB_BOOT_PROTECTION_STATE',$script:detail)}}
$prepared=[pscustomobject]@{Document=[pscustomobject]@{source_agent='C:\Fake\agent.exe';pins=[pscustomobject]@{'C:\Fake\agent.exe'=('a'*64)}}}
Set-DevourInstallFailureStep 'PreparedReceiptAdmission'
try{Invoke-DevourPreparedSelfCheck $prepared 'C:\Fake\prepared.json';throw 'Expected refusal'}catch{$failure=$_}
$mapped=Get-DevourInstallFailure $failure
Check ($mapped.Code -ceq 'RB_PREFLIGHT_BOOTSTRAP' -and $mapped.BootstrapReason -eq 9) 'Detail changed immutable bootstrap reason'
$record=$failure.Exception.Data['DevourFailureDetailsV1']|ConvertFrom-Json
Check ($record.message -like '*object=identity/protection-v2; operation=ParentPath*' -and $record.step -ceq 'PreparedReceiptAdmission') 'Protected first-origin details omitted object'
function Initialize-DevourInstallLogNative {throw 'Fixture: no protected log IO'}
$prior=[Console]::Out;$captured=[IO.StringWriter]::new()
try{[Console]::SetOut($captured);Write-DevourStableInstallFailure $failure ''}finally{[Console]::SetOut($prior)}
$msi=$captured.ToString();$captured.Dispose()
Check ($msi.Contains('RB_BOOT_FAILURE reason=9; code=RB_BOOT_PROTECTION_STATE') -and $msi.Contains('RB_INSTALL_DETAIL1') -and $msi.Contains('object=identity/protection-v2; operation=ParentPath')) 'MSI console lost native reason and bounded first-origin details'

# Read the native call sites without opening or modifying the Windows registry.
$nonVolatileWriters = @(foreach ($source in @('WindowsProfileDnsPolicy.cpp', 'WindowsInverseDnsNative.cpp')) {
    $writer = Get-Content -LiteralPath (Join-Path $SourceDirectory (Join-Path 'src/agent/windows' $source)) -Raw
    if ($writer -notmatch 'RegCreateKeyTransactedW\(HKEY_LOCAL_MACHINE,\s*LocalNrpt,\s*0U,\s*nullptr,\s*REG_OPTION_NON_VOLATILE' -or
        $writer -notmatch 'RegCreateKeyTransactedW\((?:nrptRoot\.value|root),\s*[^,]+,\s*0U,\s*nullptr,\s*REG_OPTION_VOLATILE') {
        $source
    }
})
Check ($nonVolatileWriters.Count -eq 0) ('Only owned local NRPT child keys should be volatile: ' + ($nonVolatileWriters -join ', '))
Write-Output 'Owned local NRPT rule lifetime: volatile child keys under a nonvolatile parent PASS. Source contract only.'
Write-Output 'Bootstrap protection details: fixed object/operation, bounded numbers, rejection of unknown/duplicate metadata, immutable reason and precise protected message PASS. Fake IO only.'
