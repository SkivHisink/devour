[CmdletBinding()]
param([Parameter(Mandatory)][string]$SourceDirectory)
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
function Expect([bool]$ok,[string]$message){if(-not $ok){throw $message}}
$template=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/devour-wix-template.in'))
Expect ($template.Contains('Schedule="afterInstallExecute"')) 'Cached old cleanup runs before current payload'
Expect (-not $template.Contains('afterInstallFinalize')) 'Removal is outside rollback transaction'
Expect (-not $template.Contains('WIXUI_INSTALLDIR')) 'Public UI directory override survives'
[xml]$wxs=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/devour-desktop-shortcut.wxs'))
$ns=[Xml.XmlNamespaceManager]::new($wxs.NameTable);$ns.AddNamespace('w','http://wixtoolset.org/schemas/v4/wxs')
[xml]$guardWxs=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/devour-root-guard.wxs'))
$gns=[Xml.XmlNamespaceManager]::new($guardWxs.NameTable);$gns.AddNamespace('w','http://wixtoolset.org/schemas/v4/wxs')
Expect ($wxs.SelectNodes('//w:CustomActionRef[@Id="DevourValidateCanonicalRoot"]',$ns).Count -eq 1) 'Guard fragment may be dropped by linker'
foreach($sequence in @('InstallUISequence','InstallExecuteSequence')){
    $guard=$guardWxs.SelectSingleNode("//w:$sequence/w:Custom[@Action='DevourValidateCanonicalRoot']",$gns)
    Expect ($guard.Before -ceq 'LaunchConditions') 'Native guard missing from a sequence'
}
Expect ($guardWxs.SelectSingleNode('//w:Launch',$gns).Condition -ceq 'DevourRootGuardPassed') 'Authoritative admission missing'
# Actual second-sequence execution is separately proved by the inert MSI sessions.
foreach($sequence in @('InstallUISequence','InstallExecuteSequence')){
    $cost=$wxs.SelectSingleNode("//w:$sequence/w:CostInitialize",$ns)
    Expect ($cost.Sequence -ceq '800' -and -not $cost.HasAttribute('After')) 'Standard CostInitialize must use a valid fixed sequence; table guard proves refusal/pin precede it'
}
$mode=$wxs.SelectSingleNode('//w:SetProperty[@Id="REINSTALLMODE"]',$ns)
Expect ($null -ne $mode -and $mode.Value -ceq 'omus' -and $mode.Before -ceq 'DevourValidateCanonicalRoot' -and $mode.Sequence -ceq 'both') 'Upgrade must use file version/hash costing instead of rewriting the full payload'
[xml]$patch=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/devour-desktop-shortcut-patch.xml'))
$expected=@('CM_FP_install_devour.ps1','CM_FP_provision_agent.ps1','CM_FP_devour_user_account.ps1','CM_FP_devour_install_diagnostics.ps1','CM_FP_devour_installer_native.ps1')
$versioned=@($patch.SelectNodes('/CPackWiXPatch/CPackWiXFragment[@DefaultVersion]'))
Expect ($versioned.Count -eq $expected.Count) 'Only the checked privileged script leaves should use explicit version metadata'
foreach($id in $expected){
    $scriptFile=$patch.SelectSingleNode("/CPackWiXPatch/CPackWiXFragment[@Id='$id']")
    Expect ($null -ne $scriptFile -and $scriptFile.DefaultVersion -ceq '$(var.DevourPackageFileVersion)') "Current privileged script is not guaranteed at InstallFiles: $id"
}
$stage=$wxs.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="DevourStageRelocation"]',$ns)
$stageGuard=$wxs.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="DevourStageScriptGuard"]',$ns)
Expect ($stage.After -ceq 'DevourStageScriptGuard' -and $stage.Condition -ceq 'DevourLegacyUpgradeDetected AND NOT REMOVE~="ALL"' -and $stageGuard.After -ceq 'InstallFiles' -and $stageGuard.Condition -ceq 'WIX_UPGRADE_DETECTED AND NOT REMOVE~="ALL"') 'Every cached upgrade needs the current-script guard, but only legacy upgrades may run early provisioning'
$final=$wxs.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="DevourProvisionService"]',$ns)
Expect ($final.Before -ceq 'DevourCommitInstallSuccess' -and $wxs.SelectSingleNode('//w:InstallExecuteSequence/w:Custom[@Action="DevourCommitInstallSuccess"]',$ns).Before -ceq 'InstallFinalize') 'New service is not republished before native transaction commit'
$stageCommand=$wxs.SelectSingleNode('//w:SetProperty[@Id="DevourStageRelocation"]',$ns)
$finalCommand=$wxs.SelectSingleNode('//w:SetProperty[@Id="DevourProvisionService"]',$ns)
Expect ($stageCommand.Value -ceq $finalCommand.Value -and $stageCommand.Value.Contains('[INSTALL_ROOT]install-devour.ps1')) 'Cutover must use identical current protected payload'
Expect (-not $stageCommand.Value.Contains('[CommonAppDataFolder]Devour\')) 'MSI writes to unsafe legacy tree'
$legacy=ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path $SourceDirectory 'tests/fixtures/w1/legacy-msi-tables.json')))
$layout=ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path $SourceDirectory 'tests/fixtures/w1/legacy-parent-layout.json')))
Expect ($layout.parent.owner -notin @('S-1-5-18','S-1-5-32-544') -and -not $layout.parent.protected) 'REAL unsafe .45 parent fixture missing'
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$null)
. (Join-Path $SourceDirectory 'tests/helpers/LegacyRelocationModel.ps1')
foreach($name in @('Get-DevourNamespacePlan')){
    $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Expect ($null -ne $node) 'Actual provisioner definition missing';. ([scriptblock]::Create($node.Extent.Text))
}
foreach($release in $legacy){
    Expect ($release.version -in $layout.legacyVersions -and $release.readOnly -and -not $release.executed) 'Real release metadata fixture invalid'
    $prepare=@($release.customActions|Where-Object {$_[0] -ceq 'SetDevourPrepareRollbackState'})
    if($release.version -ceq '0.3.46'){
        Expect ($prepare.Count -eq 1 -and $prepare[0][3].Contains('[INSTALL_ROOT]provision-agent.ps1') -and $prepare[0][3].Contains('-PrepareRollbackStateOnly')) 'Accepted .46 cached action shape drift'
    }else{Expect ($prepare.Count -eq 0) 'Accepted .45 unexpectedly had cached preparation'}
    foreach($modified in @($false,$true)){foreach($fault in @('none','stage','cleanup','publish')){
        $trace=[Collections.Generic.List[string]]::new()
        # Source XML schedules actual current payload before old removal. All
        # operations here are fake callbacks; no MSI/services/WFP/files change.
        $trace.Add('current-files');$fresh=$false;$caught=$false
        try{
            if($fault -ceq 'stage'){throw 'stage refusal before stop'}
            $plan=Get-DevourNamespacePlan 'C:\ProgramData\DevourAgent' 'C:\ProgramData' '"C:\ProgramData\Devour\VpnAgent\DevourVpnAgent.exe"' 'C:\ProgramData\Devour\VpnAgent\identity'
            Expect $plan.LegacyPending 'REAL old layout skipped relocation'
            Invoke-TestOnlyLegacyRelocationModel {$trace.Add('stop')} {
                $trace.Add('live-owned-cleanup');if($fault -ceq 'cleanup'){throw 'fault'}
            } {$trace.Add('protected-publish');if($fault -ceq 'publish'){throw 'fault'}} {$trace.Add('protected-recover')}
            $fresh=$true
            if($prepare.Count){$trace.Add('cached-prepare-current-script');$trace.Add('fresh-all-scope-cleanup')}
            $trace.Add('old-msi-remove');$trace.Add('final-protected-publish')
        }catch{$caught=$true}
        Expect ($caught -eq ($fault -cne 'none')) 'Cutover fault disappeared'
        if($fault -ceq 'stage'){Expect (($trace -join ',') -ceq 'current-files') 'Staging refusal stopped old service'}
        elseif($fault -cne 'none'){Expect ($trace.Contains('protected-recover') -and -not $trace.Contains('old-msi-remove')) 'Failed cutover lacks safe recovery'}
        else{Expect ($fresh -and $trace.IndexOf('protected-publish') -lt $trace.IndexOf('old-msi-remove') -and $trace[$trace.Count-1] -ceq 'final-protected-publish') 'Cached cleanup precedes safe bridge or leaves service stopped'}
        Expect (-not $trace.Contains('legacy-code-execution')) 'Legacy tree executed'
    }}
}
Write-Output 'REAL .45/.46 cached MSI table/model checks + RETIRED CALLBACK MODEL PASS (not production coordinator) (no MSI/native execution)'
$builderAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/build-windows-msi.ps1'),[ref]$null,[ref]$null)
$guardNode=$builderAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Assert-DevourMsiCanonicalRootTables'},$false)
Expect ($null -ne $guardNode) 'Actual generated-table verifier missing';. ([scriptblock]::Create($guardNode.Extent.Text))
$script:mutation=''
function Get-MsiRowCount {param($Database,[string]$Query)
 if($Query.Contains('LaunchCondition')){return $(if($script:mutation -eq 'condition'){0}else{1})}
 return $(if($script:mutation -eq 'override'){1}else{0})
}
function Get-MsiSingleField {param($Database,[string]$Query,[int]$Field,[switch]$Integer)
 $action=[regex]::Match($Query,"Action``='([^']+)'").Groups[1].Value
 if($action -in @('DevourRemoveService','SetDevourRemoveService')){
  $setter=$action.StartsWith('Set')
  if($Query.Contains('CustomAction')){
   if($Field -eq 1){return $(if($setter){51}elseif($script:mutation -eq 'remove-phase'){3073}else{3649})}
   if($Field -eq 2){return $(if($setter){'DevourRemoveService'}else{'DevourMsiGuardBinary'})}
   return $(if($setter){'[DevourInstallAttempt]'}else{'DevourRemoveInstallerService'})
  }
  if($Query.Contains('Condition')){return 'same-condition'}
  return $(if($setter){1000}else{1002})
 }
 if($action -in @('DevourCommitInstallSuccess','SetDevourCommitInstallSuccess','DevourRollbackInstallerTransaction','SetDevourRollbackInstallerTransaction')){
  $setter=$action.StartsWith('Set');$rollback=$action.Contains('Rollback');$target=if($rollback){'DevourRollbackInstallerTransaction'}else{'DevourCommitInstallSuccess'}
  if($Query.Contains('CustomAction')){
   if($Field -eq 1){return $(if($setter){51}elseif($rollback){3329}else{3585})}
   if($Field -eq 2){return $(if($setter){$target}else{'DevourMsiGuardBinary'})}
   if($setter){return $(if($script:mutation -eq 'transaction-data'){'[INSTALL_ROOT]'}else{'[DevourInstallAttempt]'})}
   return $(if($rollback){'DevourRollbackInstallerTransaction'}else{'DevourCommitInstallerTransaction'})
  }
  if($Query.Contains('Condition')){return 'same-condition'}
  if($rollback){return $(if($setter){929}elseif($script:mutation -eq 'rollback-order'){1003}else{930})}
  return $(if($setter){1003}else{1004})
 }
 if($action -in @('SetDevourStageRelocation','DevourStageRelocationOpenVpn','SetDevourProvisionService','DevourProvisionServiceOpenVpn')){
  $id=if($action.Contains('StageRelocation')){'DevourStageRelocation'}else{'DevourProvisionService'}
  $node=if($action.StartsWith('Set')){$wxs.SelectSingleNode("//w:SetProperty[@Id='$id' and not(@Action)]",$ns)}else{$wxs.SelectSingleNode("//w:SetProperty[@Action='$action']",$ns)}
  return $node.Value
 }
 if($action -match '^(Set)?Devour(Stage|Final|Prepare|Remove)ScriptGuard$'){
  $setter=$action.StartsWith('Set');$guard=$action -replace '^Set',''
  if($Query.Contains('CustomAction')){
   if($Field -eq 1){return $(if($setter){51}else{3073})}
   if($Field -eq 2){return $(if($setter){$guard}else{'DevourMsiGuardBinary'})}
   if(-not $setter){return 'DevourVerifyScriptLeaves'}
   if($script:mutation -eq 'leaf-data'){return '[INSTALL_ROOT]'}
   if($guard -ceq 'DevourFinalScriptGuard' -and $script:mutation -eq 'repin-data'){return '[DevourCanonicalGuiRoot]'}
   return $wxs.SelectSingleNode("//w:SetProperty[@Id='$guard']",$ns).Value
  }
  if($Query.Contains('Condition')){
   if($script:mutation -eq 'leaf-condition'){return 'bypass'}
   return $wxs.SelectSingleNode("//w:InstallExecuteSequence/w:Custom[@Action='$guard']",$ns).Condition
  }
  return $(if($setter){if($script:mutation -eq 'leaf-prefiles'){800}else{1000}}else{if($script:mutation -eq 'leaf-order'){1003}elseif($script:mutation -eq 'leaf-prefiles'){900}else{1001}})
 }
 if($action -in @('DevourStageRelocation','DevourProvisionService','DevourPrepareRollbackState','DevourRemoveService')){
  if($Query.Contains('Condition')){return $wxs.SelectSingleNode("//w:InstallExecuteSequence/w:Custom[@Action='$action']",$ns).Condition}
  return 1002
 }
 if($Query.Contains('CompLocator')){if($Integer){return 1};return $(if($script:mutation -eq 'continuity'){'{00000000-0000-0000-0000-000000000000}'}else{'{BF36405B-D4EA-5D98-B199-AA1397335B27}'})}
 if($Query.Contains('CustomAction')){if($Field -eq 1){return 1};if($Field -eq 2){return 'DevourMsiGuardBinary'};return [regex]::Match($Query,"Action``='([^']+)'").Groups[1].Value}
 if($Query.Contains('Property')){
  if($Query.Contains('DevourGuardDirectory')){return $(if($script:mutation -eq 'target'){'UserWritable'}else{'Devour'})}
  if($Query.Contains('DevourGuardFile')){return 'provision-agent.ps1'}
  if($Query.Contains('DEVOUR_SETUP_LAUNCHES_APP')){return '0'}
  if($Query.Contains('SecureCustomProperties')){return 'INSTALL_ROOT;DEVOUR_TARGET_USER_SID;WIX_UPGRADE_DETECTED;WIX_DOWNGRADE_DETECTED;DEVOUR_SETUP_LAUNCHES_APP'}
 }
 if($Query.Contains("'DevourValidateCanonicalRoot'")){return $(if($script:mutation -eq 'ordering'){900}else{450})}
 if($Query.Contains("'DevourReportInstallFailure'")){return -3}
 if($Query.Contains("'LaunchConditions'")){return 500}
 if($Query.Contains("'CostInitialize'")){return 800}
 if($Query.Contains("'InstallFiles'")){return 950}
 if($Query.Contains("'RemoveExistingProducts'")){return $(if($script:mutation -eq 'repin-prefinal'){1002}else{980})}
 if($Query.Contains("'InstallInitialize'")){return 920}
 throw 'Unreviewed fake table query'
}
Assert-DevourMsiCanonicalRootTables $null
foreach($mutation in @('condition','override','continuity','target','ordering','leaf-data','repin-data','repin-prefinal','leaf-condition','leaf-order','leaf-prefiles','transaction-data','rollback-order','remove-phase')){
 $script:mutation=$mutation;$rejected=$false;try{Assert-DevourMsiCanonicalRootTables $null}catch{$rejected=$true};Expect $rejected ('Actual table guard admitted '+$mutation)
}
Write-Output 'Production MSI verifier mutations PASS; real inert MSI sessions are separate evidence, no real Devour MSI built/run'
