param([Parameter(Mandatory=$true)][string]$SourceDirectory)
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
# CTest can inherit PowerShell 7 module paths while invoking Windows PowerShell.
# Load its own inbox cmdlets before AST-loaded production functions/fake effects.
Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Utility/Microsoft.PowerShell.Utility.psd1')
Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Management/Microsoft.PowerShell.Management.psd1')
Add-Type -AssemblyName System.IO.Compression.FileSystem
$script=Join-Path $SourceDirectory 'scripts/build-windows-msi.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($script,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Builder parse failed'}
foreach($name in @('Get-MsiRowCount','Get-MsiSingleField','Get-DevourOfflineMsiFileMap','Resolve-RequiredLeaf','Get-Sha256','Expand-SafeZip','Resolve-SingleArchiveRoot','Get-RelativeFileMap')){
    $fn=$ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|Where-Object Name -CEQ $name
    if(@($fn).Count -ne 1){throw "Missing actual function $name"};Invoke-Expression $fn.Extent.Text
}
if($ast.Extent.Text -match 'msiexec[.]exe|Start-Process'){throw 'Builder must never execute MSI actions'}

# Use the released 0.6.11 database as a metadata fixture on machines where
# reading package payloads or invoking the WiX toolchain is prohibited.
if($env:DEVOUR_TEST_MSI_METADATA_ONLY -ceq '1'){
    $msi=Resolve-RequiredLeaf $env:DEVOUR_TEST_MSI_METADATA_PATH 'Released Windows 0.6.11 MSI metadata fixture'
    if((Get-Sha256 $msi) -cne '9f3bf44d6879f840967db662f87977014be9baeecbfc3932b49d2670959cf3c6'){
        throw 'Released Windows 0.6.11 MSI fixture SHA-256 changed'
    }
    $installer=New-Object -ComObject WindowsInstaller.Installer
    $database=$null
    try {
        $database=$installer.OpenDatabase($msi,0)
        $expectedRows=[ordered]@{File=68;MsiFileHash=62;Component=71;CustomAction=37}
        foreach($table in $expectedRows.Keys){
            if((Get-MsiRowCount $database ('SELECT * FROM `{0}`' -f $table)) -ne $expectedRows[$table]){
                throw "Released Windows 0.6.11 MSI table census changed at $table"
            }
        }
        $driverComponent=Get-MsiSingleField $database 'SELECT `Component_` FROM `File` WHERE `File`=''CM_FP_bin.engines.wireguard.wireguard.dll''' 1
        $driverKey=Get-MsiSingleField $database ("SELECT ``KeyPath`` FROM ``Component`` WHERE ``Component``='$driverComponent'") 1
        $prepareCondition=Get-MsiSingleField $database 'SELECT `Condition` FROM `InstallExecuteSequence` WHERE `Action`=''DevourPrepareRollbackState''' 1
        $prepareArgv=Get-MsiSingleField $database 'SELECT `Target` FROM `CustomAction` WHERE `Action`=''SetDevourPrepareRollbackState''' 1
        if($driverKey -cne 'CM_FP_bin.engines.wireguard.wireguard.dll' -or
            $prepareCondition -cne 'REMOVE~="ALL" AND UPGRADINGPRODUCTCODE' -or
            -not $prepareArgv.Contains('[INSTALL_ROOT]provision-agent.ps1" -PrepareRollbackStateOnly')){
            throw 'Released MSI component key or cached upgrade argv changed'
        }
    } finally {
        if($database){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database)}
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    }
    Write-Output 'Released 0.6.11 MSI read-only SQL fixture PASS (68 files, 62 hashes, 71 components, 37 custom actions)'
    return
}
# Worktrees can use the same pinned offline inputs as a normal checkout.
# An explicit directory is authoritative, so a bad override fails closed.
$wixInputs=$env:DEVOUR_TEST_WIX_INPUTS
if(-not $wixInputs){
    $wixInputs=Join-Path $SourceDirectory 'out/inputs'
    if(-not(Test-Path -LiteralPath (Join-Path $wixInputs 'wix-4.0.4/wix.exe') -PathType Leaf)){
        $wixInputs=Join-Path $SourceDirectory 'out/.codex-tmp'
    }
}
$wix=Resolve-RequiredLeaf (Join-Path $wixInputs 'wix-4.0.4/wix.exe') `
    'Pinned WiX executable (set DEVOUR_TEST_WIX_INPUTS to the offline inputs directory)'
if((Get-Sha256 $wix) -cne '1d8188b48ef69c5e5c2fd6c67ad42ae663bf8f71cc75509fd5d88f2fdc875523'){throw 'Unpinned WiX'}
$extensions=Join-Path $wixInputs 'wix-4.0.4-extensions/.wix/extensions'
$ui=Resolve-RequiredLeaf (Join-Path $extensions 'WixToolset.UI.wixext/4.0.4/wixext4/WixToolset.UI.wixext.dll') 'Pinned WixUI library'
$util=Resolve-RequiredLeaf (Join-Path $extensions 'WixToolset.Util.wixext/4.0.4/wixext4/WixToolset.Util.wixext.dll') 'Pinned WixUtil library'
if((Get-Sha256 $ui) -cne '8a6491809b698edd9644945e5c739e1bf9d3315192e3885981c7be754afcb2ff' -or (Get-Sha256 $util) -cne 'de8aaf38656fac0642cb33d2a0534c34b43ab4eedaf695071cd02878e91199ac'){throw 'Unpinned actual WixUI/Util libraries'}
$fixtureReleases=$env:DEVOUR_TEST_MSI_RELEASES
if(-not $fixtureReleases){$fixtureReleases=Join-Path $SourceDirectory 'out/releases'}
$temp=Join-Path $env:TEMP ('msi-offline-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp|Out-Null
$fragment=Join-Path $SourceDirectory 'packaging/windows/devour-desktop-shortcut.wxs'
& $wix build $fragment -o (Join-Path $temp 'production-fragment.wixlib') *> (Join-Path $temp 'schema-positive.log')
if($LASTEXITCODE -ne 0){throw 'Actual production WiX fragment fails schema compilation'}
$invalid=Join-Path $temp 'invalid-standard-sequence.wxs'
[IO.File]::WriteAllText($invalid,[IO.File]::ReadAllText($fragment).Replace('<CostInitialize Sequence="800"/>','<CostInitialize After="DevourPinGuiRoot"/>'))
& $wix build $invalid -o (Join-Path $temp 'invalid-fragment.wixlib') *> (Join-Path $temp 'schema-negative.log')
if($LASTEXITCODE -eq 0 -or -not ([IO.File]::ReadAllText((Join-Path $temp 'schema-negative.log')).Contains('WIX0004'))){throw 'Invalid standard action sequencing was not rejected by actual WiX'}
Write-Output 'Actual production WiX schema compilation + invalid standard-action rejection PASS (wixlib only; no MSI generated/executed)'
# Exercise the pinned WiX binder's actual action sequencer, not a projection.
# AppSearch is no longer authority. The native guard must run in BOTH sequences.
# Only compiled intermediates are inspected; this never creates or executes MSI.
$rootFragment=Join-Path $SourceDirectory 'packaging/windows/devour-root-guard.wxs'
$badAnchor=Join-Path $temp 'invalid-ui-search-anchor.wxs'
[IO.File]::WriteAllText($badAnchor,[IO.File]::ReadAllText($fragment).Replace('After="FindRelatedProducts"','After="AppSearch"'))
$badLibrary=Join-Path $temp 'invalid-ui-search-anchor.wixlib'
& $wix build $badAnchor -o $badLibrary *> (Join-Path $temp 'anchor-negative.log')
if($LASTEXITCODE -ne 0){throw 'UI anchor regression fixture failed compilation'}
$bootstrap=Join-Path $temp 'link-bootstrap.wxs'
[IO.File]::WriteAllText($bootstrap,@'
<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs" xmlns:ui="http://wixtoolset.org/schemas/v4/wxs/ui">
    <Package Name="SyntheticSequenceFixture" Manufacturer="Devour" Version="0.3.48" UpgradeCode="3293EA6A-A489-504C-B448-46C35EB18FB8" Scope="perMachine">
    <MajorUpgrade Schedule="afterInstallExecute" DowngradeErrorMessage="Synthetic downgrade refused."/>
    <Property Id="INSTALL_ROOT" Secure="yes"/>
    <StandardDirectory Id="ProgramFiles64Folder"><Directory Id="INSTALL_ROOT" Name="Devour"><Directory Id="CM_DP_bin" Name="bin"/></Directory></StandardDirectory>
    <Icon Id="ProductIcon.ico" SourceFile="unused-fixture.ico"/>
    <Feature Id="Fixture"><ComponentRef Id="DevourDesktopShortcutComponent"/><ComponentRef Id="DevourStartMenuShortcutComponent"/><ComponentRef Id="DevourCliPathComponent"/></Feature>
    <ui:WixUI Id="WixUI_Minimal"/>
    <UIRef Id="WixUI_ErrorProgressText"/>
  </Package>
</Wix>
'@)
$linked=Join-Path $temp 'production-ui.wixipl'
$binaryDirectory=(Get-Location).ProviderPath
if(-not (Test-Path -LiteralPath (Join-Path $binaryDirectory 'CTestTestfile.cmake') -PathType Leaf)){
    $binaryDirectory=Join-Path $SourceDirectory 'out/build/desktop-windows-release'
}
$guardDll=Resolve-RequiredLeaf (Join-Path $binaryDirectory 'devour_msi_guard.dll') 'Built MSI guard for the linked WiX checks'
$guardDefines=@('-d','DevourGuardDirectory=Devour','-d','DevourGuardFile=provision-agent.ps1','-d','DevourGuardComponentGuid=BF36405B-D4EA-5D98-B199-AA1397335B27','-d',('DevourMsiGuardDll='+$guardDll))
& $wix build $bootstrap $fragment $rootFragment @guardDefines -arch x64 -ext $ui -ext $util -o $linked *> (Join-Path $temp 'linked-positive.log')
if($LASTEXITCODE -ne 0){throw ('Actual WixUI post-link failed: '+[IO.File]::ReadAllText((Join-Path $temp 'linked-positive.log')))}
$badGuard=Join-Path $temp 'invalid-root-guard-order.wxs'
[IO.File]::WriteAllText($badGuard,[IO.File]::ReadAllText($rootFragment).Replace('Before="LaunchConditions"','Before="CostFinalize"'))
$badLinked=Join-Path $temp 'invalid-prepare-ui.wixipl'
& $wix build $bootstrap $fragment $badGuard @guardDefines -arch x64 -ext $ui -ext $util -o $badLinked *> (Join-Path $temp 'linked-negative.log')
if($LASTEXITCODE -ne 0){throw 'WixUI native-guard regression fixture failed linking'}
$binderTest=Join-Path $temp 'actual-sequencer.ps1'
[IO.File]::WriteAllText($binderTest,@'
param([string]$WixPath,[string]$Positive,[string]$Negative,[string]$Linked,[string]$BadLinked)
$ErrorActionPreference='Stop'
$tools=Join-Path ([IO.Path]::GetDirectoryName($WixPath)) '.store/wix/4.0.4/wix/4.0.4/tools/net6.0/any'
foreach($name in @('WixToolset.Data','WixToolset.Extensibility','WixToolset.Core','WixToolset.Core.WindowsInstaller')){[void][Reflection.Assembly]::LoadFrom((Join-Path $tools ($name+'.dll')))}
$core=[Reflection.Assembly]::LoadFrom((Join-Path $tools 'WixToolset.Core.dll'))
$asm=[Reflection.Assembly]::LoadFrom((Join-Path $tools 'WixToolset.Core.WindowsInstaller.dll'))
$type=$asm.GetType('WixToolset.Core.WindowsInstaller.Bind.SequenceActionsCommand',$true)
$ctor=$type.GetConstructors([Reflection.BindingFlags]'Instance,Public,NonPublic')[0]
foreach($case in @(@($Linked,$true),@($BadLinked,$false))){
    $lib=[WixToolset.Data.Intermediate]::Load($case[0],$false)
    $section=@($lib.Sections)[0]
    $messaging=[Activator]::CreateInstance($core.GetType('WixToolset.Core.ExtensibilityServices.Messaging',$true),$true)
    $command=$ctor.Invoke(@($messaging,$section));$command.Execute()
    $actions=@($section.Symbols|Where-Object {$_.Definition.Name -ceq 'WixAction'})
    $admitted=$true
    foreach($table in @('InstallUISequence','InstallExecuteSequence')){
        $order=@{};foreach($action in @('DevourValidateCanonicalRoot','LaunchConditions','CostInitialize')){
            $row=@($actions|Where-Object {$_.SequenceTable.ToString() -ceq $table -and $_.Action -ceq $action})
            if($row.Count -ne 1){throw 'Missing actual sequence row'};$order[$action]=$row[0].Sequence
        }
        $admitted=$admitted -and $order.DevourValidateCanonicalRoot -lt $order.LaunchConditions -and $order.LaunchConditions -lt $order.CostInitialize
    }
    if($admitted -ne $case[1]){throw 'Actual WiX native root guard sequencing regression'}
    if($case[1]){
        $order=@{};foreach($action in @('InstallFiles','DevourStageScriptGuard','DevourStageRelocation','InstallExecute','RemoveExistingProducts','DevourFinalScriptGuard','DevourProvisionService','InstallFinalize')){
            $row=@($actions|Where-Object {$_.SequenceTable.ToString() -ceq 'InstallExecuteSequence' -and $_.Action -ceq $action})
            if($row.Count -ne 1){throw 'Missing actual deferred sequence row'};$order[$action]=$row[0].Sequence
        }
        if(-not ($order.InstallFiles -lt $order.DevourStageScriptGuard -and $order.DevourStageScriptGuard -lt $order.DevourStageRelocation -and $order.DevourStageRelocation -lt $order.InstallExecute -and $order.InstallExecute -lt $order.RemoveExistingProducts -and $order.RemoveExistingProducts -lt $order.DevourFinalScriptGuard -and $order.DevourFinalScriptGuard -lt $order.DevourProvisionService -and $order.DevourProvisionService -lt $order.InstallFinalize)){throw 'Actual WiX deferred guard/relocation sequencing regression'}
    }
}
'Actual WiX binder plus pinned WixUI link: both native guards and deferred leaf ordering PASS; late guard mutation refused'
'@)
$pwsh=(Get-Command pwsh -ErrorAction Stop).Source
& $pwsh -NoProfile -File $binderTest -WixPath $wix -Positive (Join-Path $temp 'production-fragment.wixlib') -Negative $badLibrary -Linked $linked -BadLinked $badLinked *> (Join-Path $temp 'actual-sequencer.log')
if($LASTEXITCODE -ne 0){throw ('Actual binder regression failed: '+[IO.File]::ReadAllText((Join-Path $temp 'actual-sequencer.log')))}
Write-Output ([IO.File]::ReadAllText((Join-Path $temp 'actual-sequencer.log')))
$wordingTest=Join-Path $SourceDirectory 'tests/cmake/WindowsMsiWordingTablesTests.ps1'
& $pwsh -NoProfile -File $wordingTest -WixPath $wix -Linked $linked -Builder $script -Localization (Join-Path $SourceDirectory 'packaging/windows/devour-installer-en-us.wxl') *> (Join-Path $temp 'wording-tables.log')
if($LASTEXITCODE -ne 0){throw ('Actual wording table regression failed: '+[IO.File]::ReadAllText((Join-Path $temp 'wording-tables.log')))}
Write-Output ([IO.File]::ReadAllText((Join-Path $temp 'wording-tables.log')))
# SHA-256 pins come from the shipped release receipts in
# devour-tools/release-0.5.6/final-artifacts.json and release-0.5.7/final-artifacts.json.
$fixtures=@(
    @{ Version='0.5.7'; MsiSha256='b5f162fd8c5102cc02380f9eb612554ef7bbff5e3b064342f691a19f19bc7008'; ZipSha256='e8ed55ab9b8d0d81c680ec26696ef1b87bce2882bff50c1b88c82052c6cf9a8a'; AwaitingTestStation=$false },
    @{ Version='0.5.6'; MsiSha256='bed1d90abfea4e0278bded36d2460724d5b5949b21e53d90bacc68e8599f081d'; ZipSha256='c13ca1e34e5cc68090ba646fd0d1e0edd8f3b2d6bad540e63b68119874cc3da9'; AwaitingTestStation=$true }
)
foreach($fixture in $fixtures){
    $version=$fixture.Version
    $release=Join-Path $fixtureReleases "devour-$version-20261124"
    $stem="Devour-$version-Windows-AMD64"
    $msi=Join-Path $release "$stem.msi"
    $zip=Join-Path $release "$stem.zip"
    # The documented hold is only for an absent TestStation pair. A partial or
    # changed pair still fails. Placing both authentic files enables the test.
    if($fixture.AwaitingTestStation -and -not(Test-Path -LiteralPath $msi) -and -not(Test-Path -LiteralPath $zip)){
        Write-Output "HOLD $version offline MSI/ZIP parity: supply both authentic TestStation artifacts under $release and rerun. Native upgrade and cached uninstall also remain TestStation gates."
        continue
    }
    $msi=Resolve-RequiredLeaf $msi "Shipped $version MSI fixture at $msi (set DEVOUR_TEST_MSI_RELEASES to the retained releases directory)"
    $zip=Resolve-RequiredLeaf $zip "Shipped $version ZIP fixture at $zip (set DEVOUR_TEST_MSI_RELEASES to the retained releases directory)"
    if((Get-Sha256 $msi) -cne $fixture.MsiSha256){throw "Shipped $version MSI fixture SHA-256 changed"}
    if((Get-Sha256 $zip) -cne $fixture.ZipSha256){throw "Shipped $version ZIP fixture SHA-256 changed"}
    $map=Get-DevourOfflineMsiFileMap $msi (Join-Path $temp "$version-msi") $wix
    $zipExtract=Join-Path $temp "$version-zip"
    Expand-SafeZip $zip $zipExtract
    $expected=Get-RelativeFileMap (Resolve-SingleArchiveRoot $zipExtract)
    if($map.Count -ne $expected.Count){throw "Shipped $version payload count mismatch"}
    foreach($key in $expected.Keys){if(-not $map.ContainsKey($key) -or $map[$key].sha256 -cne $expected[$key].sha256 -or $map[$key].length -ne $expected[$key].length){throw "Shipped $version payload mismatch: $key"}}
    Write-Output "Actual offline $version MSI/ZIP comparison PASS ($($map.Count) files); no installer actions"
}
# Exercise the actual mapper with hostile decompiler output, without opening MSI.
function Invoke-FakeWix {
    $root=[string]$args[5];$export=[string]$args[7]
    New-Item -ItemType Directory -Path (Join-Path $export 'File') -Force|Out-Null
    Set-Content -LiteralPath $root -Value $script:FixtureXml -Encoding utf8
    Set-Content -LiteralPath (Join-Path $export 'File/fixture') -Value 'public fixture'
    $global:LASTEXITCODE=0
}
$base='<Wix><Package><Directory Id="INSTALL_ROOT" Name="Devour"><Directory Id="child" Name="bin"><Component><File Id="fixture" Name="sample.txt" /></Component></Directory></Directory></Package></Wix>'
$script:FixtureXml=$base
$positive=Get-DevourOfflineMsiFileMap 'fake.msi' (Join-Path $temp 'synthetic-positive') 'Invoke-FakeWix'
if($positive.Count -ne 1 -or -not $positive.ContainsKey('bin/sample.txt')){throw 'Synthetic positive mapper failed'}
foreach($xml in @($base.Replace('sample.txt','../escape'),$base.Replace('Name="bin"','Name=".."'),$base.Replace('Id="INSTALL_ROOT"','Id="foreign"'),$base.Replace('Id="fixture"','Id="../escape"'))){
    $script:FixtureXml=$xml;$refused=$false
    try{$null=Get-DevourOfflineMsiFileMap 'fake.msi' (Join-Path $temp ([guid]::NewGuid().ToString('N'))) 'Invoke-FakeWix'}catch{$refused=$true}
    if(-not $refused){throw 'Unsafe offline payload accepted'}
}
Write-Output 'Actual offline mapper negative fixtures PASS; no MSI/service/native engine execution'
