param([Parameter(Mandatory)][string]$SourceDirectory,[string]$HelperDirectory='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Check-Commit([bool]$Ok,[string]$Why){if(-not $Ok){throw $Why}}
$diagnostics=Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1'
$wrapper=Join-Path $SourceDirectory 'scripts/windows/install-devour.ps1'
$errors=$null
$diagnosticAst=[Management.Automation.Language.Parser]::ParseFile($diagnostics,[ref]$null,[ref]$errors)
Check-Commit ($errors.Count -eq 0) 'Diagnostics parse failed'
$wrapperAst=[Management.Automation.Language.Parser]::ParseFile($wrapper,[ref]$null,[ref]$errors)
Check-Commit ($errors.Count -eq 0) 'Wrapper parse failed'
# Load the exact built assembly for its pure transition methods. Never invoke
# the product loader against a source directory or compile C# during this test.
if(-not $HelperDirectory){$HelperDirectory=Join-Path $SourceDirectory 'out/build/desktop-windows-release/installer-native'}
$dll=Join-Path $HelperDirectory 'DevourInstallerNative.dll'
$loader=Join-Path $HelperDirectory 'devour-installer-native.ps1'
$pin=[regex]::Match([IO.File]::ReadAllText($loader),"DevourInstallerNativeExpectedSha256='([a-f0-9]{64})'")
Check-Commit $pin.Success 'Built native loader has no immutable assembly pin'
$bytes=[IO.File]::ReadAllBytes($dll);$sha=[Security.Cryptography.SHA256]::Create()
try{$actual=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
Check-Commit ($actual -ceq $pin.Groups[1].Value) 'Built helper differs from its exact loader pin'
[void][Reflection.Assembly]::Load($bytes)
function Initialize-DevourInstallerNative {}
function Initialize-DevourInstallLogNative {}
# Pure PowerShell in-memory IO adapter; no Add-Type/compiler, protected writes,
# native helper methods or module autoload are used for log storage.
class DevourCommitLogFake {
    static [hashtable]$Records=@{}
    static [bool]$FailCommit=$false
    static [string] Read([string]$id){
        if(-not [DevourCommitLogFake]::Records.ContainsKey($id)){return $null}
        $native='DevourInstallLogNative' -as [type]
        return $native::ValidateRecord([DevourCommitLogFake]::Records[$id])
    }
    static [void] Seed([string]$id,[string]$value){[DevourCommitLogFake]::Records[$id]=$value}
    static [string] Raw([string]$id){return [DevourCommitLogFake]::Records[$id]}
    static [string] CommitSuccess([string]$id){
        if([DevourCommitLogFake]::FailCommit){throw [IO.IOException]::new('Synthetic protected commit IO refused')}
        $native='DevourInstallLogNative' -as [type]
        $result=$native::MergeResult([DevourCommitLogFake]::Raw($id),'{"magic":"RBINSTALLRESULT1","state":"TERMINAL","code":"RB_INSTALL_OK","bootstrap_reason":0}',$true)
        [DevourCommitLogFake]::Records[$id]=$result
        return $result
    }
    static [string] Append([string]$id,[string]$json){
        $native='DevourInstallLogNative' -as [type]
        $result=$native::MergeMetadata([DevourCommitLogFake]::Read($id),$json)
        [DevourCommitLogFake]::Records[$id]=$result
        return $result
    }
}
foreach($name in @('Read-DevourInstallAttempt','Write-DevourCommittedInstallSuccess','Write-DevourOptionalOpenVpnResult')){
    $node=$diagnosticAst.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$false)
    Check-Commit ($null -ne $node) ('Missing production result writer '+$name)
    . ([scriptblock]::Create($node.Extent.Text.Replace('[DevourInstallLogNative]::','[DevourCommitLogFake]::')))
}
function Initialize-DevourInstallLogNative {}
$pending='{"magic":"RBINSTALLRESULT1","state":"PENDING"}'
$success='{"magic":"RBINSTALLRESULT1","state":"TERMINAL","code":"RB_INSTALL_OK","bootstrap_reason":0}'
$failure='{"magic":"RBINSTALLRESULT1","state":"TERMINAL","code":"RB_AGENT_START_FAILED","bootstrap_reason":12}'
$id=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'))
$script:DevourOptionalOpenVpnRecord=$null
[DevourCommitLogFake]::Seed($id,$pending)
Write-DevourOptionalOpenVpnResult -AttemptId $id
Check-Commit ([DevourCommitLogFake]::Raw($id) -ceq $pending) 'No-warning install prematurely terminalized or mutated its pending result'
Write-DevourCommittedInstallSuccess -AttemptId $id
Check-Commit ([DevourCommitLogFake]::Raw($id) -ceq $success) 'Normal no-warning install remained PENDING after commit'
Write-DevourCommittedInstallSuccess -AttemptId $id
Check-Commit ([DevourCommitLogFake]::Raw($id) -ceq $success) 'Same commit retry was not idempotent'

$optional='{"magic":"RBINSTALLAUX1","optional_component_failure":{"component":"OpenVPN","component_code":"RB_OPENVPN_VERIFY_FAILED","step":"AdapterIdentity","message":"Exact synthetic driver mismatch"}}'
$id=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'))
[DevourCommitLogFake]::Seed($id,$pending);$script:DevourOptionalOpenVpnRecord=$optional
Write-DevourOptionalOpenVpnResult -AttemptId $id
$queued=[DevourCommitLogFake]::Raw($id)
Check-Commit ($queued -ceq ($pending+"`n"+$optional) -and (Read-DevourInstallAttempt $id).State -ceq 'PENDING') 'Optional failure published success before MSI commit or lost its precise reason'
Write-DevourCommittedInstallSuccess -AttemptId $id
Check-Commit ([DevourCommitLogFake]::Raw($id) -ceq ($success+"`n"+$optional)) 'Atomic success promotion lost pending optional details'
$failedWithOptional=[DevourInstallLogNative]::MergeResult($queued,$failure,$false)
Check-Commit ($failedWithOptional -ceq ($failure+"`n"+$optional)) 'Core failure discarded the queued component reason'
[DevourCommitLogFake]::Seed($id,$failedWithOptional)
$refused=$false;try {Write-DevourCommittedInstallSuccess -AttemptId $id}catch{$refused=$true}
Check-Commit ($refused -and [DevourCommitLogFake]::Raw($id) -ceq $failedWithOptional) 'Commit overwrote an immutable terminal failure'

foreach($tampered in @('', '{"magic":"FOREIGN","state":"PENDING"}', '{"magic":"RBINSTALLRESULT1","state":"PENDING","foreign":1}', ($pending+"`n"+'{"magic":"RBINSTALLAUX1","result":"foreign pending control"}'), ($pending+"`n"+$optional+"`n"+$optional))){
    $refused=$false;try {[void][DevourInstallLogNative]::MergeResult($tampered,$success,$true)}catch{$refused=$true}
    Check-Commit $refused 'Missing, foreign, or tampered state was admitted as committed success'
}
$id=Start-DevourInstallAttempt ([Guid]::NewGuid().ToString('D'))
[DevourCommitLogFake]::Seed($id,$pending);[DevourCommitLogFake]::FailCommit=$true
$refused=$false;try {Write-DevourCommittedInstallSuccess -AttemptId $id}catch{$refused=$true}
[DevourCommitLogFake]::FailCommit=$false
Check-Commit ($refused -and [DevourCommitLogFake]::Raw($id) -ceq $pending) 'Protected commit IO failure was swallowed as success'

[xml]$wix=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/devour-desktop-shortcut.wxs'))
$ns=[Xml.XmlNamespaceManager]::new($wix.NameTable);$ns.AddNamespace('w','http://wixtoolset.org/schemas/v4/wxs')
foreach($action in @('DevourStageRelocation','DevourProvisionService')){
    $setters=@($wix.SelectNodes("//w:SetProperty[@Id='$action']",$ns))
    Check-Commit ($setters.Count -eq 2) ('Missing existing/OpenVPN MSI command paths for '+$action)
    foreach($setter in $setters){Check-Commit ($setter.Value.Contains(' -DeferInstallSuccess ') -and -not $setter.Value.Contains('-MsiCommitInstallSuccess')) 'Deferred MSI stage may publish premature OK'}
    foreach($setter in $setters){Check-Commit ($setter.Value.Contains(' [DevourSetupLaunchOption] ') -and -not $setter.Value.Contains('[DEVOUR_SETUP_LAUNCHES_APP]')) 'Deferred MSI command bypasses validated private launch intent'}
}
$launch=$wix.SelectSingleNode('//w:Property[@Id="DEVOUR_SETUP_LAUNCHES_APP"]',$ns)
Check-Commit ($launch.Value -ceq '0' -and $launch.Secure -ceq 'yes') 'Setup launch intent lacks secure server propagation or safe standalone default'
foreach($action in @('DevourCommitInstallSuccess')){
    $node=$wix.SelectSingleNode("//w:CustomAction[@Id='$action']",$ns)
    Check-Commit ($node.Execute -ceq 'commit' -and $node.Impersonate -ceq 'no' -and $node.Return -ceq 'check') 'MSI success/guard must execute as checked SYSTEM commit actions'
    $setter=$wix.SelectSingleNode("//w:SetProperty[@Id='$action']",$ns)
    Check-Commit ($setter.Sequence -ceq 'execute' -and $setter.Before -ceq $action -and $setter.Condition -ceq 'NOT REMOVE~="ALL"') 'Commit CAData setter/order or uninstall condition changed'
}
$commit=$wix.SelectSingleNode('//w:SetProperty[@Id="DevourCommitInstallSuccess"]',$ns)
Check-Commit ($commit.Value -ceq '[DevourInstallAttempt]') 'Commit accepts a caller path or lost its original attempt'
$commitAction=$wix.SelectSingleNode('//w:CustomAction[@Id="DevourCommitInstallSuccess"]',$ns)
Check-Commit ($commitAction.BinaryRef -ceq 'DevourMsiGuardBinary' -and $commitAction.DllEntry -ceq 'DevourCommitInstallerTransaction') 'MSI commit depends on MSI-owned PowerShell bytes'
Check-Commit ($wix.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="DevourProvisionService"]',$ns).Before -ceq 'DevourCommitInstallSuccess') 'Commit precedes final provisioning'
$rollback=$wix.SelectSingleNode('//w:CustomAction[@Id="DevourRollbackInstallerTransaction"]',$ns)
Check-Commit ($rollback.Execute -ceq 'rollback' -and $rollback.Impersonate -ceq 'no' -and $rollback.Return -ceq 'check' -and $rollback.BinaryRef -ceq 'DevourMsiGuardBinary') 'Missing checked native SYSTEM rollback'
Check-Commit ($wix.SelectSingleNode('//w:SetProperty[@Id="DevourRollbackInstallerTransaction"]',$ns).Value -ceq '[DevourInstallAttempt]') 'Rollback accepts a caller-controlled path'
Check-Commit ($wix.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="DevourRollbackInstallerTransaction"]',$ns).Before -ceq 'InstallFiles') 'Private rollback registration must precede InstallFiles'
Check-Commit ($wix.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="DevourCommitInstallSuccess"]',$ns).Before -ceq 'InstallFinalize') 'MSI commit action is outside the install transaction'
$route=$wrapperAst.Find({param($node)$node -is [Management.Automation.Language.IfStatementAst] -and $node.Clauses[0].Item1.Extent.Text -ceq '$MsiCommitInstallSuccess'},$true)
Check-Commit ($null -ne $route -and $route.Clauses[0].Item2.Extent.Text.Contains('Invoke-DevourMsiInstallCommit') -and -not $route.Clauses[0].Item2.Extent.Text.Contains('Invoke-DevourInstall -')) 'Commit-only wrapper branch runs provisioning or lost explicit routing'
$install=$wrapperAst.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Invoke-DevourInstall'},$false).Extent.Text
Check-Commit ($install.IndexOf('$package.Arguments.DeferTransactionCommit=$true') -ge 0 -and $install.IndexOf('$package.Arguments.DeferTransactionCommit=$true') -lt $install.IndexOf('if(Try-DevourPreparedPackageResume')) 'First prepared-resume can retire baseline before MSI commit'
Check-Commit ($install.IndexOf('$package.Arguments.SetupLaunchesApp=$true') -ge 0 -and $install.IndexOf('$package.Arguments.SetupLaunchesApp=$true') -lt $install.IndexOf('if(Try-DevourPreparedPackageResume')) 'First prepared-resume lost Setup launch ownership'
$commitBody=$wrapperAst.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Invoke-DevourMsiInstallCommit'},$false).Extent.Text
Check-Commit ($commitBody.Contains('-CommitInstallerTransaction -InstallAttemptId $AttemptId') -and -not $commitBody.Contains('Write-DevourCommittedInstallSuccess')) 'Cached MSI wrapper grants success without final tuple verification'
$optionalWriter=$diagnosticAst.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Write-DevourOptionalOpenVpnResult'},$false)
Check-Commit (-not $optionalWriter.Extent.Text.Contains('RB_INSTALL_OK') -and -not $optionalWriter.Extent.Text.Contains(']::Write(')) 'Optional component writer can still grant core success'
Write-Output 'PASS atomic pending-to-success only at commit, no-warning success, optional reason retention, immutable failure/tamper refusal, surfaced IO failure, checked SYSTEM MSI routing; pure/in-memory IO only.'
