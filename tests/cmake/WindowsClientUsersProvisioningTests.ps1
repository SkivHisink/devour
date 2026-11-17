param([Parameter(Mandatory)][string]$SourceDirectory)
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'PowerShell source parse failure'}
# Load ONLY the pure bounded parser. Never run provisioning, registry, account
# enumeration, native utilities, UAC, services or adapter operations.
$node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-DevourWindowsUsersProvisioningPolicy'},$false)
if(-not $node){throw 'Missing pure policy parser'}
. ([scriptblock]::Create($node.Extent.Text))
$a='S-1-5-21-1-2-3-1001';$b='S-1-5-21-1-2-3-1002'
function Expect([bool]$ok,[string]$why){if(-not $ok){throw $why}}
function Reject([scriptblock]$f){$threw=$false;try{& $f | Out-Null}catch{$threw=$true};Expect $threw 'Invalid policy accepted'}
$targetNode=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Resolve-DevourProvisioningTargetSid'},$false)
Expect ($null -ne $targetNode) 'Actual direct-provision target selector missing'
Expect ($targetNode.Extent.EndOffset -lt $ast.Extent.Text.IndexOf('$ClientSid=Resolve-DevourProvisioningTargetSid')) 'Selector declaration follows its real entrypoint call'
. ([scriptblock]::Create($targetNode.Extent.Text))
Reject {Resolve-DevourProvisioningTargetSid '' ''}
Expect ((Resolve-DevourProvisioningTargetSid $a '') -ceq $a) 'Fresh explicit intended target changed'
Expect ((Resolve-DevourProvisioningTargetSid $b $a) -ceq $a) 'Installing administrator replaced retained app user'
Expect ((Resolve-DevourProvisioningTargetSid '' $a) -ceq $a) 'Retained policy required installing identity fallback'
$single=Get-DevourWindowsUsersProvisioningPolicy $a @() '' $false $false
Expect ($single.AllowedSids.Count -eq 1 -and $single.LegacySid -ceq $a) 'Legacy migration origin changed'
$doc=[ordered]@{allowed=@($a,$b);epoch=[uint64]9;known=@($a,$b);legacy_sid=$a;magic='RBUSER1'}|ConvertTo-Json -Depth 5 -Compress
function Invoke-ActualReadOnlyPreflightFixture {
    param([string]$RequestedSid,[hashtable]$Values)
    $ClientSid=$RequestedSid;$RegistryPath='HKLM:\TEST-ONLY-R6'
    $fixtureKey=[pscustomobject]@{Values=$Values}
    $fixtureKey|Add-Member ScriptMethod GetValueNames {return @($this.Values.Keys)}
    $fixtureKey|Add-Member ScriptMethod GetValue {param($name) return ,$this.Values[$name]}
    $fixtureKey|Add-Member ScriptMethod GetValueKind {param($name) if($name -ceq 'AllowedClientSids'){return [Microsoft.Win32.RegistryValueKind]::MultiString};return [Microsoft.Win32.RegistryValueKind]::String}
    function Test-Path {param([string]$LiteralPath) Expect ($LiteralPath -ceq $RegistryPath) 'Registry read escaped fake boundary';return $Values.Count -gt 0}
    function Get-Item {param([string]$LiteralPath) Expect ($LiteralPath -ceq $RegistryPath) 'Registry read escaped fake boundary';return $fixtureKey}
    $text=$ast.Extent.Text;$start=$text.IndexOf('# Read-only preflight: repair/upgrade');$end=$text.IndexOf('$userHelper=Join-Path',$start)
    Expect ($start -ge 0 -and $end -gt $start) 'Actual entrypoint preflight missing'
    . ([scriptblock]::Create($text.Substring($start,$end-$start)))
    return $clientUsersPolicy
}
Expect ((Invoke-ActualReadOnlyPreflightFixture $a @{}).LegacySid -ceq $a) 'Actual fresh explicit target preflight'
Reject {Invoke-ActualReadOnlyPreflightFixture '' @{}}
Expect ((Invoke-ActualReadOnlyPreflightFixture $b @{AllowedClientSid=$a}).LegacySid -ceq $a) 'Actual retained single-SID preflight changed user'
$actualN=Invoke-ActualReadOnlyPreflightFixture $b @{AllowedClientSid=$a;AllowedClientSids=[string[]]@($a,$b);ClientUsersPolicyV1=$doc}
Expect ($actualN.PolicyText -ceq $doc -and $actualN.AllowedSids.Count -eq 2 -and $actualN.LegacySid -ceq $a) 'Actual N-scope preflight changed authority'
$zeroDoc=[ordered]@{allowed=@();epoch=[uint64]10;known=@($a,$b);legacy_sid=$a;magic='RBUSER1'}|ConvertTo-Json -Depth 5 -Compress
$actualZero=Invoke-ActualReadOnlyPreflightFixture $b @{AllowedClientSid=$a;AllowedClientSids=[string[]]@();ClientUsersPolicyV1=$zeroDoc}
Expect ($actualZero.PolicyText -ceq $zeroDoc -and $actualZero.AllowedSids.Count -eq 0 -and $actualZero.LegacySid -ceq $a) 'Actual disabled 0-scope preflight added administrator or reset floors'
$repair=Get-DevourWindowsUsersProvisioningPolicy $b @($a,$b) $doc $true $true
Expect ($repair.PolicyText -ceq $doc -and $repair.LegacySid -ceq $a) 'Repair changed committed authority/epoch/origin'
Reject {Get-DevourWindowsUsersProvisioningPolicy $a @($a) '' $true $false}
Reject {Get-DevourWindowsUsersProvisioningPolicy $a @() $doc $false $true}
Reject {Get-DevourWindowsUsersProvisioningPolicy $a @($b,$a) $doc $true $true}
Reject {Get-DevourWindowsUsersProvisioningPolicy $a @($a) $doc $true $true}
Reject {Get-DevourWindowsUsersProvisioningPolicy 'S-1-5-32-544' @() '' $false $false}
Reject {Get-DevourWindowsUsersProvisioningPolicy 'S-1-5-21-01-2-3-1001' @() '' $false $false}
Reject {Get-DevourWindowsUsersProvisioningPolicy 'S-1-5-21-0-2-3-1001' @() '' $false $false}
Reject {Get-DevourWindowsUsersProvisioningPolicy 'S-1-5-21-1-2-3-0' @() '' $false $false}
Reject {Get-DevourWindowsUsersProvisioningPolicy 'S-1-5-21-4294967296-2-3-1001' @() '' $false $false}
Reject {Get-DevourWindowsUsersProvisioningPolicy $a @($a,$b) (' '+$doc) $true $true}
Reject {Get-DevourWindowsUsersProvisioningPolicy $a @($a,$b) ($doc.Replace('"epoch":9','"epoch":0')) $true $true}
Reject {Get-DevourWindowsUsersProvisioningPolicy $a @($a,$b) ($doc.Replace('"epoch":9','"epoch":9.5')) $true $true}
Reject {Get-DevourWindowsUsersProvisioningPolicy $a @($a,$b) ($doc.Replace('"epoch":9','"epoch":"9"')) $true $true}
Reject {Get-DevourWindowsUsersProvisioningPolicy $a @($a,$b) ($doc.Replace('"magic":"RBUSER1"','"extra":true,"magic":"RBUSER1"')) $true $true}
$revoked=[ordered]@{allowed=@($b);epoch=[uint64]10;known=@($a,$b);legacy_sid=$a;magic='RBUSER1'}|ConvertTo-Json -Depth 5 -Compress
$retained=Get-DevourWindowsUsersProvisioningPolicy $b @($b) $revoked $true $true
Expect ($retained.PolicyText -ceq $revoked -and $retained.LegacySid -ceq $a) 'Revoked origin/floor catalogue lost'
Write-Output 'Windows client-user provisioning parser: PASS (synthetic, no native effects)'

$aclNode=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-DevourPrivilegedPathAcl'},$false)
if(-not $aclNode){throw 'Missing privileged ACL decision'}
. ([scriptblock]::Create($aclNode.Extent.Text))
$admin='S-1-5-32-544';$user='S-1-5-32-545'
$base=[pscustomobject]@{Sid=$admin;Type='Allow';Rights=[uint32]0x1f01ff;InheritOnly=$false}
foreach($right in @(0x40,0x10000,0x40000,0x80000,2,4,16,256)){
    $bad=[pscustomobject]@{Sid=$user;Type='Allow';Rights=[uint32]$right;InheritOnly=$false}
    Expect (-not (Test-DevourPrivilegedPathAcl $admin @($base,$bad))) ('Unsafe parent accepted: '+$right)
}
Expect (-not (Test-DevourPrivilegedPathAcl $user @($base))) 'User-owned ancestor accepted'
Expect (-not (Test-DevourPrivilegedPathAcl $admin @())) 'Absent/null DACL accepted'
Expect (Test-DevourPrivilegedPathAcl $admin @($base)) 'Protected ancestor rejected'
$create=[pscustomobject]@{Sid=$user;Type='Allow';Rights=[uint32]6;InheritOnly=$false}
Expect (Test-DevourPrivilegedPathAcl $admin @($base,$create) $false) 'OS ancestor unrelated-child creation incorrectly rejected'
Expect (-not (Test-DevourPrivilegedPathAcl $admin @($base,$create) $true)) 'Product ancestor remained writable'
Write-Output 'Privileged ancestor ACL fixtures PASS (no native path/ACL effects)'

. (Join-Path $SourceDirectory 'tests/helpers/LegacyRelocationModel.ps1')
foreach($name in @('Get-DevourLegacyParentMigrationDecision','Invoke-DevourLegacyParentHardening')) {
    $n=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$false)
    Expect ($null -ne $n) ('Missing pure legacy migration '+$name)
    . ([scriptblock]::Create($n.Extent.Text))
}
# Rights/inheritance/protection reproduce passive actual .45 descriptors;
# private identity SIDs were replaced by a synthetic SID. .46's packaged
# script has the same root-only ACL algorithm, not an invented protected parent.
$legacy=Get-Content -Raw -LiteralPath (Join-Path $SourceDirectory 'tests/fixtures/w1/legacy-parent-layout.json') | ConvertFrom-Json
foreach($version in $legacy.legacyVersions) { foreach($operation in @('upgrade','repair','uninstall')) {
    $p=$legacy.parent;$calls=[Collections.Generic.List[string]]::new()
    $decision=Get-DevourLegacyParentMigrationDecision $p.owner @($p.rules) $p.reparse $p.protected $true
    Expect ($decision -ceq 'Refuse') ('Unsafe actual-layout parent accepted: '+$version+'/'+$operation)
    Reject {Invoke-DevourLegacyParentHardening $decision {$calls.Add('harden')} {$calls.Add('verify');return $true}}
    Expect ($calls.Count -eq 0) 'Unsafe namespace was changed before refusal'
} }
$safeRules=@($legacy.parent.rules | Where-Object {Test-DevourPrivilegedPathAcl $admin @($base,$_)})
Expect ((Get-DevourLegacyParentMigrationDecision $admin $safeRules $false $false $false) -ceq 'Refuse') 'Unproven product parent hardened'
Expect ((Get-DevourLegacyParentMigrationDecision $admin $safeRules $true $false $true) -ceq 'Refuse') 'Reparse legacy parent hardened'
$decision=Get-DevourLegacyParentMigrationDecision $admin $safeRules $false $false $true
Expect ($decision -ceq 'HardenLegacy') 'Safe proven legacy layout refused'
$calls=[Collections.Generic.List[string]]::new()
Invoke-DevourLegacyParentHardening $decision {$calls.Add('held-harden')} {$calls.Add('held-readback');return $true}
Expect (($calls -join ',') -ceq 'held-harden,held-readback') 'Harden/readback ordering changed'
Reject {Invoke-DevourLegacyParentHardening $decision {throw 'write failure'} {throw 'must not read'}}
Reject {Invoke-DevourLegacyParentHardening $decision {} {return $false}}
Expect ((Get-DevourLegacyParentMigrationDecision $legacy.installRoot.owner @($legacy.installRoot.rules) $false $legacy.installRoot.protected $false) -ceq 'Protected') 'Actual protected install root rejected'
Write-Output 'REAL .45-derived / .46 root-only layout, upgrade/repair/uninstall migration fixtures PASS (no native effects)'

foreach($name in @('Get-DevourNamespacePlan','Test-DevourNamespaceDescriptor','Invoke-DevourUninstallProtectionCleanup','Assert-DevourNonLegacyInput')){
    $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Expect ($null -ne $node) ('Missing relocation function '+$name)
    . ([scriptblock]::Create($node.Extent.Text))
}
$volume=$legacy.osAncestors|Where-Object {$_.role -ceq 'volume-root'}
$programData=$legacy.osAncestors|Where-Object {$_.role -ceq 'ProgramData'}
Expect (-not (Test-DevourPrivilegedPathAcl $volume.owner @($volume.rules) $false $true)) 'REAL volume root DELETE_CHILD boundary weakened'
foreach($right in @(0x10000,0x1301bf)){
    $deleteOnly=[pscustomobject]@{Sid=$user;Type='Allow';Rights=[uint32]$right;InheritOnly=$false}
    Expect (Test-DevourPrivilegedPathAcl $volume.owner @($base,$deleteOnly) $false $true) 'Proven immutable root DELETE-only refusal'
    Expect (-not (Test-DevourPrivilegedPathAcl $volume.owner @($base,$deleteOnly) $false $false)) 'Root exception applied to replaceable ancestor'
}
Expect (-not (Test-DevourPrivilegedPathAcl $volume.owner @($volume.rules) $false $false)) 'Volume DELETE exception applied without immutable-root proof'
Expect (Test-DevourPrivilegedPathAcl $programData.owner @($programData.rules) $false $false) 'REAL ProgramData ancestor refused'
Expect (-not (Test-DevourPrivilegedPathAcl $programData.owner @($programData.rules) $true $false)) 'Sibling-create rights entered product boundary'
foreach($right in @(0x40,0x40000,0x80000,0x10000000,0x40000000)){
    $bad=[pscustomobject]@{Sid=$user;Type='Allow';Rights=[uint32]$right;InheritOnly=$false}
    Expect (-not (Test-DevourPrivilegedPathAcl $volume.owner (@($volume.rules)+@($bad)) $false $true)) ('Mutable volume-root authority accepted: '+$right)
}
foreach($scenario in @('missing-config','corrupt-config','corrupt-allowlist','interrupted-write','child-debt','native-fault')){
    $events=[Collections.Generic.List[string]]::new()
    $validated={$events.Add('validated');throw $scenario}
    $independent={$events.Add('exact-live-removal');if($scenario -ceq 'native-fault'){throw 'ownership proof unavailable'}}
    if($scenario -ceq 'native-fault'){Reject {Invoke-DevourUninstallProtectionCleanup $validated $independent}}else{Invoke-DevourUninstallProtectionCleanup $validated $independent -WarningAction SilentlyContinue}
    Expect (($events -join ',') -ceq 'validated,exact-live-removal') 'Uninstall lost independent removal or erased state'
}
$data='C:\ProgramData';$fresh=Join-Path $data 'DevourAgent';$old=Join-Path $data 'Devour\VpnAgent'
foreach($file in @('DevourVpnAgent.exe','engines\wireguard\wireguard.dll','identity\agent-encryption-identity.dpapi','identity\wireguard-network-v1.bin')){
    Reject {Assert-DevourNonLegacyInput (Join-Path $old $file) $data}
}
Assert-DevourNonLegacyInput 'C:\Program Files\Devour\bin\devour-vpn-agent.exe' $data
foreach($version in $legacy.legacyVersions){foreach($op in @('upgrade','repair','uninstall','downgrade')){
    # Exact unsafe parent from real .45 cannot become authority. Its layout
    # selects relocation without executing/hardening/importing any old file.
    Expect ((Get-DevourLegacyParentMigrationDecision $legacy.parent.owner @($legacy.parent.rules) $false $false $true) -ceq 'Refuse') 'REAL unsafe state unexpectedly trusted'
    $plan=Get-DevourNamespacePlan $old $data ('"'+(Join-Path $old 'DevourVpnAgent.exe')+'"') (Join-Path $old 'identity')
    Expect ($plan.Root -ceq $fresh -and $plan.LegacyPending) ('REAL-derived relocation selection '+$version+'/'+$op)
}}
Expect (-not (Get-DevourNamespacePlan $fresh $data ('"'+(Join-Path $fresh 'DevourVpnAgent.exe')+'"') (Join-Path $fresh 'identity')).LegacyPending) 'Protected repair routed into old namespace'
Expect (-not (Get-DevourNamespacePlan $fresh $data '' '').LegacyPending) 'Fresh install classified legacy'
Expect (Get-DevourNamespacePlan $fresh $data '' (Join-Path $old 'identity')).LegacyPending 'Interrupted legacy SCM state lost'
Reject {Get-DevourNamespacePlan 'C:\Users\Public\DevourAgent' $data '' ''}
Reject {Get-DevourNamespacePlan $fresh $data '"C:\Users\Public\DevourVpnAgent.exe"' ''}
Reject {Get-DevourNamespacePlan $fresh $data '' 'C:\Users\Public\identity'}
$newRules=@('S-1-5-18','S-1-5-32-544')|ForEach-Object {[pscustomobject]@{Sid=$_;Type='Allow';Rights=[uint32]0x1f01ff;Inherited=$false;InheritOnly=$false;Inheritance=3}}
Expect (Test-DevourNamespaceDescriptor $admin $newRules $true $false $true) 'Protected owned namespace rejected'
foreach($variant in @('foreign-owner','inherited','junction','markerless','user-write','duplicate','creator-owner')){
    $owner=$admin;$protected=$true;$reparse=$false;$marker=$true;$rules=@($newRules)
    switch($variant){
        'foreign-owner'{$owner=$legacy.parent.owner}
        'inherited'{$protected=$false}
        'junction'{$reparse=$true}
        'markerless'{$marker=$false}
        'user-write'{$rules+= [pscustomobject]@{Sid=$user;Type='Allow';Rights=2;Inherited=$false;InheritOnly=$false;Inheritance=0}}
        'duplicate'{$rules=@($newRules[0],$newRules[0])}
        'creator-owner'{$rules+= [pscustomobject]@{Sid='S-1-3-0';Type='Allow';Rights=0x10000000;Inherited=$false;InheritOnly=$true;Inheritance=3}}
    }
    Expect (-not (Test-DevourNamespaceDescriptor $owner $rules $protected $reparse $marker)) ('Attacker namespace accepted: '+$variant)
}
foreach($fault in @('none','stop','cleanup','publish','recovery')){
    $events=[Collections.Generic.List[string]]::new()
    $stop={$events.Add('stop');if($fault -ceq 'stop'){throw 'stop fault'}}
    $cleanup={$events.Add('live-owned-cleanup');if($fault -ceq 'cleanup'){throw 'cleanup fault'}}
    $publish={$events.Add('protected-publish');if($fault -in @('publish','recovery')){throw 'publication fault'}}
    $recover={$events.Add('protected-recovery');if($fault -ceq 'recovery'){throw 'recovery remains pending'}}
    if($fault -ceq 'none'){Invoke-TestOnlyLegacyRelocationModel $stop $cleanup $publish $recover}else{Reject {Invoke-TestOnlyLegacyRelocationModel $stop $cleanup $publish $recover}}
    Expect ($events[0] -ceq 'stop') 'Cutover order changed'
    if($fault -ceq 'none'){Expect (($events -join ',') -ceq 'stop,live-owned-cleanup,protected-publish') 'Cleanup did not precede publication'}
    else{Expect ($events[$events.Count-1] -ceq 'protected-recovery') 'Failure did not enter protected recovery'}
}
Write-Output 'Relocation REAL-derived lifecycle/attacker namespace fixtures + RETIRED CALLBACK MODEL PASS (not production coordinator) (no native effects)'

# Exercise the production bridge with fake file operations only. No native
# methods, installed paths, registry or services are reachable by this driver.
$node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Install-DevourRecoveryBridge'},$false)
Expect ($null -ne $node) 'Missing retained recovery bridge'
. ([scriptblock]::Create($node.Extent.Text))
function Assert-DevourPrivilegedPathChain {param($Path,[switch]$CreateDirectory) $events.Add('hold-directory');if($fault -ceq 'parent'){throw 'unsafe parent'}}
function Assert-DevourPrivilegedExecutable {param($Path,$ExpectedSha256) $events.Add('hold-file');if($fault -ceq 'source'){throw 'source ACL refused'};return [IO.MemoryStream]::new()}
function Get-FileHash {param($LiteralPath,$Algorithm) return [pscustomobject]@{Hash=('a'*64)}}
# Package dependency lookup is an inert filesystem boundary in this bridge
# driver. Only the four production helper leaves may enter the fake copy list.
function Get-DevourInstallerDependencyPath {
    param([string]$Leaf)
    Expect ($Leaf -cin @('devour-install-diagnostics.ps1','devour-user-account.ps1','devour-installer-native.ps1','DevourInstallerNative.dll')) 'Bridge requested an unexpected package helper'
    return Join-Path 'C:\SyntheticPackage' $Leaf
}
function Copy-FileIfDifferent {param($Source,$Destination) $events.Add('copy:'+([IO.Path]::GetFileName($Destination)));if($fault -ceq 'copy'){throw 'copy interrupted'}}
foreach($fault in @('none','parent','source','copy')){
    $events=[Collections.Generic.List[string]]::new();$Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
    $runtime=@([pscustomobject]@{FullName='C:\SyntheticPackage\bin\runtime.dll';Name='runtime.dll'})
    $call={Install-DevourRecoveryBridge 'C:\SyntheticData\DevourAgent' 'C:\SyntheticPackage\bin\devour-vpn-agent.exe' ('a'*64) $runtime 'C:\SyntheticPackage\provision-agent.ps1'}
    if($fault -ceq 'none'){
        & $call
        Expect (($events -join ',') -ceq 'hold-directory,hold-directory,hold-file,copy:provision-agent.ps1,copy:devour-vpn-agent.exe,copy:devour-install-diagnostics.ps1,copy:devour-user-account.ps1,copy:devour-installer-native.ps1,copy:DevourInstallerNative.dll,copy:runtime.dll,hold-file') 'Bridge guard/copy proof order changed'
    }else{
        Reject $call
        if($fault -in @('parent','source')){Expect (@($events|Where-Object {$_.StartsWith('copy:')}).Count -eq 0) 'Bridge copied before boundary proof'}
    }
    foreach($handle in $Script:PrivilegedPathHandles){$handle.Dispose()}
}
Write-Output 'Retained protected bridge fault fixtures PASS (all filesystem/handle operations fake)'
