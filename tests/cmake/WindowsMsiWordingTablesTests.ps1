param([string]$WixPath,[string]$Linked,[string]$Builder,[string]$Localization)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
# Actual production verifier, with a read-only table projection from the actual
# pinned WixUI/production post-link. No MSI generation, installation or execution.
$tools=Join-Path ([IO.Path]::GetDirectoryName($WixPath)) '.store/wix/4.0.4/wix/4.0.4/tools/net6.0/any'
foreach($name in @('WixToolset.Data','WixToolset.Extensibility','WixToolset.Core','WixToolset.Core.WindowsInstaller')){[void][Reflection.Assembly]::LoadFrom((Join-Path $tools ($name+'.dll')))}
$core=[Reflection.Assembly]::LoadFrom((Join-Path $tools 'WixToolset.Core.dll'))
$asm=[Reflection.Assembly]::LoadFrom((Join-Path $tools 'WixToolset.Core.WindowsInstaller.dll'))
$lib=[WixToolset.Data.Intermediate]::Load($Linked,$false);$section=@($lib.Sections)[0]
$type=$asm.GetType('WixToolset.Core.WindowsInstaller.Bind.SequenceActionsCommand',$true)
$ctor=$type.GetConstructors([Reflection.BindingFlags]'Instance,Public,NonPublic')[0]
$messaging=[Activator]::CreateInstance($core.GetType('WixToolset.Core.ExtensibilityServices.Messaging',$true),$true)
$command=$ctor.Invoke(@($messaging,$section));$command.Execute()
$ast=[Management.Automation.Language.Parser]::ParseFile($Builder,[ref]$null,[ref]$null)
$fn=$ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|Where-Object Name -CEQ 'Assert-DevourMsiWordingTables'
if(@($fn).Count -ne 1){throw 'Actual wording verifier missing'};Invoke-Expression $fn.Extent.Text
[xml]$loc=[IO.File]::ReadAllText($Localization)
$strings=@{};foreach($s in $loc.SelectNodes('//*[local-name()="String"]')){$strings[$s.Id]=$s.Value}
function Symbol([string]$definition,[string]$id){
    $row=@($section.Symbols|Where-Object {$_.Definition.Name -ceq $definition -and $_.Id.Id -ceq $id})
    if($row.Count -ne 1){throw ('Missing linked symbol: '+$definition+'/'+$id)};return $row[0]
}
function Localized([string]$text){
    foreach($m in [regex]::Matches($text,'!\(loc\.([^)]+)\)')){if($strings.ContainsKey($m.Groups[1].Value)){$text=$text.Replace($m.Value,$strings[$m.Groups[1].Value])}}
    return $text
}
$script:mutation=''
function Get-MsiProperty {param($Database,[string]$Name);return (Symbol 'Property' $Name).Value}
function Get-MsiSingleField {param($Database,[string]$Query,[int]$FieldIndex)
    if($FieldIndex -ne 1){throw 'Unexpected table column'}
    if($Query -match 'FROM `Control` WHERE `Dialog_`=''([^'']+)'' AND `Control`=''([^'']+)'''){
        $id=$Matches[1]+'/'+$Matches[2]
        if($script:mutation -ceq 'missing-repair' -and $id -ceq 'MaintenanceTypeDlg/RepairButton'){throw 'Missing actual repair control fixture'}
        if($script:mutation -ceq 'missing-remove' -and $id -ceq 'MaintenanceTypeDlg/RemoveButton'){throw 'Missing actual remove control fixture'}
        return Localized (Symbol 'Control' $id).Text
    }
    if($Query -match 'FROM `Dialog` WHERE `Dialog`=''([^'']+)'''){return Localized (Symbol 'Dialog' $Matches[1]).Title}
    if($Query -match 'FROM `CustomAction` WHERE `Action`=''([^'']+)'''){
        if($script:mutation -ceq 'bad-update-target'){return '&Install'}
        return (Symbol 'CustomAction' $Matches[1]).Target
    }
    if($Query -match 'FROM `InstallUISequence` WHERE `Action`=''([^'']+)'''){
        $id=$Matches[1];$row=@($section.Symbols|Where-Object {$_.Definition.Name -ceq 'WixAction' -and $_.SequenceTable.ToString() -ceq 'InstallUISequence' -and $_.Action -ceq $id})
        if($row.Count -ne 1){throw 'Missing actual UI sequence row'}
        if($script:mutation -ceq 'bad-update-condition'){return '1'};return $row[0].Condition
    }
    throw ('Unexpected projection query: '+$Query)
}
function Get-MsiRowCount {param($Database,[string]$Query)
    $definition=$null;$id=$null
    if($Query -match 'FROM `CustomAction` WHERE `Action`=''([^'']+)'''){$definition='CustomAction';$id=$Matches[1];if($script:mutation -ceq 'stale-reinstall'){return 1}}
    elseif($Query -match 'FROM `RegLocator` WHERE `Signature_`=''([^'']+)'''){$definition='RegLocator';$id=$Matches[1];if($script:mutation -ceq 'stale-version-search'){return 1}}
    elseif($Query -match 'FROM `Property` WHERE `Property`=''([^'']+)'''){$definition='Property';$id=$Matches[1];if($script:mutation -ceq 'stale-version-property'){return 1}}
    else{throw ('Unexpected count query: '+$Query)}
    return @($section.Symbols|Where-Object {$_.Definition.Name -ceq $definition -and $_.Id.Id -ceq $id}).Count
}
Assert-DevourMsiWordingTables ([object]::new())
foreach($case in @('missing-repair','missing-remove','bad-update-target','bad-update-condition','stale-reinstall','stale-version-search','stale-version-property')){
    $script:mutation=$case;$rejected=$false;try{Assert-DevourMsiWordingTables ([object]::new())}catch{$rejected=$true}
    if(-not $rejected){throw ('Actual wording guard admitted regression: '+$case)}
}
Write-Output 'Actual production wording guard + actual linked WixUI/localization PASS; seven negative table mutations rejected; no MSI generated/executed'
