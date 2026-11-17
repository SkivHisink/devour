[CmdletBinding()]
param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Management -ErrorAction Stop
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
function Expect([bool]$Value,[string]$Message){if(-not $Value){throw $Message}}
function Reject([scriptblock]$Action,[string]$Pattern){
    try {& $Action}catch {
        Expect ($_.Exception.Message -match $Pattern) ('Unexpected refusal: '+$_.Exception.Message)
        return
    }
    throw ('Expected refusal: '+$Pattern)
}
function Read-TestAst([string]$Relative){
    $errors=$null
    $result=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory $Relative),[ref]$null,[ref]$errors)
    Expect ($errors.Count -eq 0) ('Parse errors: '+$Relative)
    return $result
}
function Get-TestFunction($Ast,[string]$Name){
    $node=$Ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Name},$false)
    Expect ($null -ne $node) ('Missing production function '+$Name)
    return $node
}
$builderAst=Read-TestAst 'scripts/build-windows-engines-from-source.ps1'
. ([scriptblock]::Create((Get-TestFunction $builderAst 'Get-SourceTreeDigest').Extent.Text))
$digestRoot=[IO.Path]::Combine([IO.Path]::GetTempPath(),('devour-source-exclusions-'+[Guid]::NewGuid().ToString('N')))
[void][IO.Directory]::CreateDirectory($digestRoot)
$publicFixture=[IO.Path]::Combine($digestRoot,'fixture.txt')
try {
    [IO.File]::WriteAllText($publicFixture,'public fixture',[Text.UTF8Encoding]::new($false))
    $excludedNames=@('core/internal/integration_tests/test.key','app/internal/http/test.key','vendor/github.com/subosito/gotenv/.env')
    $withMarkers=Get-SourceTreeDigest -Root $digestRoot -ExcludedTestFixtures $excludedNames
    $withoutMarkers=Get-SourceTreeDigest -Root $digestRoot
    Expect ($withMarkers.Files -eq 4 -and $withoutMarkers.Files -eq 1 -and $withMarkers.Digest -cne $withoutMarkers.Digest) 'Absent excluded names lost their pinned digest markers'
    [IO.File]::WriteAllText($publicFixture,'changed public fixture',[Text.UTF8Encoding]::new($false))
    $changedInput=Get-SourceTreeDigest -Root $digestRoot -ExcludedTestFixtures $excludedNames
    Expect ($changedInput.Files -eq 4 -and $changedInput.Digest -cne $withMarkers.Digest) 'Excluded-name markers masked a changed build input'
    Expect ([IO.Directory]::GetFiles($digestRoot).Length -eq 1 -and [IO.Directory]::GetDirectories($digestRoot).Length -eq 0) 'Digest recreated an excluded fixture'
    Write-Host 'PASS source exclusions remain name-only when absent; build-input mutation still changes digest'
} finally {
    [IO.File]::Delete($publicFixture)
    [IO.Directory]::Delete($digestRoot,$false)
}
$provisionAst=Read-TestAst 'scripts/provision-agent.ps1'
$verifyAst=Read-TestAst 'scripts/verify-windows-desktop.ps1'
$installAst=Read-TestAst 'scripts/windows/install-devour.ps1'
$evidence=Get-TestFunction $provisionAst 'Test-DevourAmneziaWireGuardBuildEvidence'
$verifyEvidence=Get-TestFunction $verifyAst 'Test-DevourAmneziaWireGuardBuildEvidence'
Expect ($evidence.Extent.Text -ceq $verifyEvidence.Extent.Text) 'Standalone provisioner/verifier evidence predicates drifted'
. ([scriptblock]::Create($evidence.Extent.Text))
. ([scriptblock]::Create((Get-TestFunction $provisionAst 'Test-AmneziaWireGuardBundle').Extent.Text))
foreach($ast in @($provisionAst,$verifyAst)){
    $parameter=@($ast.ParamBlock.Parameters|Where-Object {$_.Name.VariablePath.UserPath -ceq 'AllowOwnerSingleEngineBuild'})
    Expect ($parameter.Count -eq 1 -and $null -eq $parameter[0].DefaultValue -and $parameter[0].StaticType -eq [switch]) 'Owner acceptance is not an explicit default-off switch'
}
foreach($assignment in $provisionAst.FindAll({param($n)$n -is [Management.Automation.Language.AssignmentStatementAst] -and
    $n.Left.Extent.Text -cmatch '^\$(?:PinnedAmneziaWireGuard|PinnedEngineGoExecutableSha256|PinnedEngineBuildSignature)'},$false)){
    . ([scriptblock]::Create($assignment.Extent.Text))
}
Expect ($PinnedEngineBuildSignature -ceq 'VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD') 'Shared other-engine signature pin weakened'
$verifyBlock=$verifyAst.Find({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and
    $n.Extent.Text.StartsWith('if ($AmneziaWireGuardTunnelLibrary)') -and
    $n.Extent.Text.Contains('Packaged AmneziaWG DLL failed the exact RAWG0006')},$true)
Expect ($null -ne $verifyBlock) 'Cannot extract actual packaged AWG validation block'
$runVerifyBlock=[scriptblock]::Create($verifyBlock.Extent.Text)
$fixtureRoot='C:\TEST-ONLY\owner-awg'
$tunnelPath=Join-Path $fixtureRoot 'tunnel.dll'
$wintunPath=Join-Path $fixtureRoot 'wintun.dll'
$licensePath=Join-Path $fixtureRoot 'wintun-license.txt'
$manifestPath=Join-Path $fixtureRoot 'tunnel.manifest.json'
$modPath=Join-Path $fixtureRoot 'security.mod'
$sumPath=Join-Path $fixtureRoot 'security.sum'
$fakePaths=@($tunnelPath,$wintunPath,$licensePath,$manifestPath,$modPath,$sumPath)
$smokeRoot='C:\TEST-ONLY\zip'
$AmneziaWireGuardTunnelLibrary=$tunnelPath
$modHash='d333001f2f6fce3fddcbcfe8f1fdd7746ff8da818bc848bbfc8ac2c806b53284'
$sumHash='4058419c3f5c8a71eb7ffa796aaccf45f80f70feaf9998a67b7642560bb3abc9'
function New-Manifest([bool]$Owner=$false){
    $document=[ordered]@{
        contract='RAWG0006';managedCapability='agent_managed_firewall_v1';managedAbiSize=40;managedAbiVersion=2;managedFirewallMode=1
        managedCapabilityWord=171798822913;managedNeutralUnderlay='AGENT_SELECTED_ROUTED_UNDERLAY_V2'
        managedEntryPoint='DevourAgentManagedAwgTunnelServiceV2';managedCapabilityEntryPoint='DevourAgentManagedAwgCapabilityV2';legacyEntryPoint='WireGuardTunnelService'
        sourceDirectory='third_party/amneziawg-windows';sourceTreeDigest='8889658ea7def8f4e7b5992277568d7fc57573e6fed10193c96e61b1e6df7392';sourceTreeFiles=951
        sourcePatchRecord='packaging/amneziawg-windows-v3-standby/physical-underlay-only.patch';sourcePatchRecordBytes=7687
        sourcePatchRecordSha256='d55417be98f10ff90dd4e8553f7f8baf3673c9b6ab252e820a30afdea83dad2e'
        goVersion='go1.26.6';goExecutableSha256=$PinnedEngineGoExecutableSha256;goOpenPgpLinked=$false
        signature='VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD';authenticode='NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD'
        library='tunnel.dll';bytes=$PinnedAmneziaWireGuardTunnelBytes;sha256=$PinnedAmneziaWireGuardTunnelSha256
        wintunSha256=$PinnedAmneziaWireGuardWintunSha256;wintunLicenseSha256=$PinnedAmneziaWireGuardWintunLicenseSha256
        dependencyCryptoVersion='v0.56.0';dependencyGoModBytes=327;dependencyGoSumBytes=1720;dependencyGoModSha256=$modHash;dependencyGoSumSha256=$sumHash
        acceptance='ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED'
    }
    if($Owner){
        $document.signature='VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD'
        $document.authenticode='NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD'
        $document.goOpenPgpLinked=$null
        $document.reproducibility='NOT_EXECUTED_OWNER_CPU_LIMIT'
        $document.goOpenPgpAudit='NOT_EXECUTED_OWNER_CPU_LIMIT'
        $document.buildCount=1;$document.buildPriority='High';$document.buildParallelism=1
        $document.goBuildCache='REUSED_EXISTING_CACHE_NOT_CLEANED'
        $document.goArchive='go1.26.6.windows-amd64.zip';$document.goArchiveBytes=74954710
        $document.goArchiveSha256='5b6c5b556525810463b5c897b50dc7a82d6a3dc0bfaf55d990a7e9f31d6b2318'
        $document.llvmMingwTreeDigest='fd5a272f59af67f6c061b0da9e254202fcbde988cd7d770322fbacb0813aa1fb'
        $document.llvmMingwTreeFiles=5171
    }
    return [pscustomobject]$document
}
# All boundary names below are fakes. No production entry point, process,
# native executable, registry, service, network or real artifact is executed.
function Retain-DevourPrivilegedInput {param($Path) Expect ($Path -cin $fakePaths) 'Privileged input escaped fake bundle'}
function Test-Path {param($LiteralPath,$PathType) Expect ($LiteralPath -cin $fakePaths) 'File probe escaped fake bundle';return $true}
function Resolve-Path {param($LiteralPath) Expect ($LiteralPath -cin $fakePaths) 'Path resolution escaped fake bundle';return [pscustomobject]@{Path=$LiteralPath}}
function Split-Path {param([switch]$Parent,$Path) Expect ($Parent -and $Path.Path -ceq $tunnelPath) 'Bundle root resolution escaped';return $fixtureRoot}
function Get-FileHash {param($LiteralPath,$Algorithm)
    Expect ($Algorithm -ceq 'SHA256') 'Hash algorithm changed'
    $hash=switch -CaseSensitive ($LiteralPath){
        $tunnelPath {$script:dllHash;break}
        $wintunPath {$PinnedAmneziaWireGuardWintunSha256;break}
        $licensePath {$PinnedAmneziaWireGuardWintunLicenseSha256;break}
        $modPath {$modHash;break}
        $sumPath {$sumHash;break}
        default {throw 'Hash escaped fake bundle'}
    }
    return [pscustomobject]@{Hash=$hash}
}
function Get-Item {param($LiteralPath) Expect ($LiteralPath -ceq $tunnelPath) 'Length read escaped fake bundle';return [pscustomobject]@{Length=$script:dllBytes}}
function Get-Content {param($LiteralPath,[switch]$Raw,$Encoding) Expect ($LiteralPath -ceq $manifestPath -and $Raw -and $Encoding -ceq 'utf8') 'Manifest read escaped fake bundle';return ($script:manifest|ConvertTo-Json -Depth 8 -Compress)}
function Get-AuthenticodeSignature {param($LiteralPath)
    Expect ($LiteralPath -ceq $wintunPath) 'Signature read escaped Wintun'
    return [pscustomobject]@{Status='Valid';SignerCertificate=[pscustomobject]@{Thumbprint=$PinnedAmneziaWireGuardWintunSignerThumbprint}}
}
function Get-ChildItem {param($LiteralPath,$Filter,[switch]$File,[switch]$Recurse)
    Expect ($LiteralPath -ceq $smokeRoot -and $Filter -ceq 'tunnel.dll' -and $File -and $Recurse) 'Verifier enumeration escaped fake ZIP'
    return [pscustomobject]@{FullName=$tunnelPath;Length=$script:dllBytes;DirectoryName=$fixtureRoot}
}
function Resolve-RequiredFile {param($Path,$Description) Expect ($Path -cin @($manifestPath,$modPath,$sumPath)) 'Verifier sidecar escaped fake bundle';return $Path}
function Invoke-FakeBundle([bool]$OwnerOptIn=$false){
    Test-AmneziaWireGuardBundle -LocalPath $tunnelPath -LocalWintunPath $wintunPath -LocalWintunLicensePath $licensePath `
        -ExpectedSha256 $PinnedAmneziaWireGuardTunnelSha256 -AllowOwnerSingleEngineBuild:$OwnerOptIn|Out-Null
}
function Invoke-FakeVerifier([bool]$OwnerOptIn=$false){
    $AllowOwnerSingleEngineBuild=[switch]$OwnerOptIn
    & $runVerifyBlock
}
$script:dllHash=$PinnedAmneziaWireGuardTunnelSha256
$script:dllBytes=$PinnedAmneziaWireGuardTunnelBytes
$script:manifest=New-Manifest
Reject {Invoke-FakeBundle} 'source/build evidence refused'
Reject {Invoke-FakeVerifier} 'security-reviewed runtime bundle'
Write-Host 'PASS V2 owner artifact cannot be relabelled as reproducible/audited without new build evidence'
$script:manifest=New-Manifest $true
Reject {Invoke-FakeBundle} 'explicit -AllowOwnerSingleEngineBuild'
Reject {Invoke-FakeVerifier} 'security-reviewed runtime bundle'
Invoke-FakeBundle $true
Invoke-FakeVerifier $true
Write-Host 'PASS exact owner evidence requires explicit opt-in in both actual validation paths'
foreach($change in @(
    { $script:manifest.PSObject.Properties.Remove('goOpenPgpLinked') },
    { $script:manifest.goOpenPgpLinked=$false },
    { $script:manifest.goOpenPgpLinked=$true },
    { $script:manifest.goOpenPgpLinked='null' },
    { $script:manifest.signature=@('VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD') },
    { $script:manifest.authenticode='NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD' },
    { $script:manifest.reproducibility='VERIFIED' },
    { $script:manifest.PSObject.Properties.Remove('goOpenPgpAudit') },
    { $script:manifest.buildCount=2 },
    { $script:manifest.buildCount='1' },
    { $script:manifest.buildParallelism=2 },
    { $script:manifest.goArchiveSha256='0'*64 },
    { $script:manifest.llvmMingwTreeFiles=1 }
)){
    $script:manifest=New-Manifest $true
    & $change
    Reject {Invoke-FakeBundle $true} 'source/build evidence refused'
    Reject {Invoke-FakeVerifier $true} 'security-reviewed runtime bundle'
}
Write-Host 'PASS explicit JSON null, exact signatures and honest unexecuted proof declarations required'
foreach($field in @('sourcePatchRecord','sourcePatchRecordBytes','sourcePatchRecordSha256','sourceTreeDigest','sourceTreeFiles','managedCapabilityWord','managedNeutralUnderlay','managedAbiSize','managedAbiVersion','managedEntryPoint','managedCapabilityEntryPoint')){
    $script:manifest=New-Manifest $true
    $script:manifest.PSObject.Properties[$field].Value='substituted'
    Reject {Invoke-FakeBundle $true} 'RAWG0006'
    Reject {Invoke-FakeVerifier $true} 'security-reviewed runtime bundle'
}
$script:manifest=New-Manifest $true
$script:dllHash='0'*64
Reject {Invoke-FakeBundle $true} 'Refusing an unpinned privileged engine'
Reject {Invoke-FakeVerifier $true} 'exact RAWG0006 byte/hash gate'
$script:dllHash=$PinnedAmneziaWireGuardTunnelSha256
$script:dllBytes--
Reject {Invoke-FakeBundle $true} 'Refusing an unpinned privileged engine'
Reject {Invoke-FakeVerifier $true} 'exact RAWG0006 byte/hash gate'
$script:dllBytes=$PinnedAmneziaWireGuardTunnelBytes
Write-Host 'PASS owner opt-in cannot bypass source/patch/DLL pins'
$script:manifest=New-Manifest
$script:manifest.goOpenPgpLinked=$null
Reject {Invoke-FakeBundle} 'source/build evidence refused'
Reject {Invoke-FakeVerifier} 'security-reviewed runtime bundle'
$script:manifest=New-Manifest
$script:manifest.goOpenPgpLinked='False'
Reject {Invoke-FakeBundle} 'source/build evidence refused'
Reject {Invoke-FakeVerifier} 'security-reviewed runtime bundle'
$xrayEvidence=Get-TestFunction $provisionAst 'Test-DevourXrayBuildEvidence'
Expect ($xrayEvidence.Extent.Text -ceq (Get-TestFunction $verifyAst 'Test-DevourXrayBuildEvidence').Extent.Text) 'Xray provisioner/verifier receipt validators drifted'
. ([scriptblock]::Create($xrayEvidence.Extent.Text))
$xrayReceipt=[pscustomobject][ordered]@{
    contract='RXRY0004';sourceDirectory='third_party/xray-core';sourceTreeDigest='11891e0194846a33fada50f2ff24a0b34d8c76172d7ff96d3401872e221f0b9c';sourceTreeFiles=3730
    signature='VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD';authenticode='NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD'
    goOpenPgpLinked=$null;ownerBuildCount=1;reproducibilityVerified=$false;symbolAudit='NOT_RUN_OWNER_CPU_LIMIT';ownerCpuLimitMax2=$true
    buildPriority='Idle';buildParallelism=1;goBuildCache='REUSED_EXISTING_CACHE_NOT_CLEANED'
    goArchive='go1.26.6.windows-amd64.zip';goArchiveBytes=74954710;goArchiveSha256='5b6c5b556525810463b5c897b50dc7a82d6a3dc0bfaf55d990a7e9f31d6b2318'
    configTransport='INHERITED_LENGTH_FRAMED_STDIN_PIPE';processContainment='JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE';applicationRouting='XRAY_PROCESS_SPLIT_V1'
}
Expect (-not (Test-DevourXrayBuildEvidence $xrayReceipt)) 'Xray owner receipt accepted without explicit opt-in'
Expect (Test-DevourXrayBuildEvidence $xrayReceipt -AllowOwnerSingleEngineBuild) 'Exact Xray owner receipt refused'
foreach($entry in ([ordered]@{contract='RXRY0003';ownerBuildCount='1';goOpenPgpLinked=$false;reproducibilityVerified=$true;symbolAudit='VERIFIED';ownerCpuLimitMax2='True';buildPriority='High';applicationRouting='DRAFT';buildParallelism=2;goArchiveSha256=('0'*64);configTransport='INHERITED_ANONYMOUS_STDIN_PIPE';processContainment='JOB_OBJECT_KILL_ON_CLOSE'}).GetEnumerator()){
    $fixture=$xrayReceipt.PSObject.Copy();$fixture.PSObject.Properties[$entry.Key].Value=$entry.Value
    Expect (-not (Test-DevourXrayBuildEvidence $fixture -AllowOwnerSingleEngineBuild)) ('Xray receipt mutation accepted: '+$entry.Key)
}
$fixture=$xrayReceipt.PSObject.Copy();$fixture.signature='VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD';$fixture.authenticode='NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD';$fixture.goOpenPgpLinked=$false
Expect (-not (Test-DevourXrayBuildEvidence $fixture -AllowOwnerSingleEngineBuild)) 'New Xray source borrowed an old reproducibility/symbol audit'
$xrayBundle=(Get-TestFunction $provisionAst 'Test-XrayRealityBundle').Extent.Text
Expect ($xrayBundle.Contains('Test-DevourXrayBuildEvidence -Manifest $manifest -AllowOwnerSingleEngineBuild:$AllowOwnerSingleEngineBuild') -and $xrayBundle.Contains('executableSha256 = $PinnedXraySha256') -and $xrayBundle.Contains("configTransport = 'INHERITED_LENGTH_FRAMED_STDIN_PIPE'")) 'Xray full bundle path lost receipt/output/control-transport gates'
Write-Host 'PASS Xray RXRY0004 exact typed owner receipt, explicit opt-in, framed stdin and EOF-close contract reject stale or inflated evidence'

. ([scriptblock]::Create((Get-TestFunction $installAst 'Invoke-DevourInstall').Extent.Text))
$script:packageReads=0
$script:resumeCalls=0
$script:provisionCalls=0
$script:resumeSuccess=$true
function Get-DevourInstallerIdentity {return [pscustomobject]@{Sid='S-1-5-21-1-2-3-1001';Elevated=$true}}
function Test-DevourLegacyOpenVpn {return $false}
function Resolve-DevourTargetUserSid {param($RequestedSid,$CurrentSid,$Elevated) return $CurrentSid}
function Read-DevourInstallPackage {param($Root)
    $script:packageReads++
    return [pscustomobject]@{Root=$fixtureRoot;Arguments=@{EnableOpenVpn=$false;EnableAmneziaWireGuard=$true};Provision='FAKE-NOT-EXECUTED'}
}
function Try-DevourPreparedPackageResume {param($Package,$Sid)
    Expect ($Package.Arguments.ContainsKey('AllowOwnerSingleEngineBuild') -and $Package.Arguments.AllowOwnerSingleEngineBuild -eq $true) 'Acknowledged prepared resume lost explicit owner opt-in'
    $script:resumeCalls++
    return $script:resumeSuccess
}
function Get-DevourInstallMode {param($Package,$Sid,$PreserveLegacyOpenVpn,$WireGuardOnly) return 'Install'}
function Invoke-DevourProvision {param($Package,$Sid)
    Expect ($Package.Arguments.ContainsKey('AllowOwnerSingleEngineBuild') -and $Package.Arguments.AllowOwnerSingleEngineBuild -eq $true) 'Acknowledged provisioning lost explicit owner opt-in'
    $script:provisionCalls++
}
function Get-Service {throw 'Real service access forbidden'}
function Get-ItemProperty {throw 'Real registry access forbidden'}
function Start-Process {throw 'Real executable access forbidden'}
function sc.exe {throw 'Real SCM access forbidden'}
Reject {Invoke-DevourInstall -Root $fixtureRoot -Acknowledged $false -ScriptPath 'FAKE'} 'RB_INSTALL_NOT_ACKNOWLEDGED'
Expect ($script:packageReads -eq 0 -and $script:resumeCalls -eq 0 -and $script:provisionCalls -eq 0) 'Missing acknowledgment reached a privileged path'
Invoke-DevourInstall -Root $fixtureRoot -Acknowledged $true -ScriptPath 'FAKE'
$script:resumeSuccess=$false
Invoke-DevourInstall -Root $fixtureRoot -Acknowledged $true -ScriptPath 'FAKE'
Expect ($script:resumeCalls -eq 2 -and $script:provisionCalls -eq 1) 'Wrapper opt-in not tested through resume and fresh provisioning'
Expect ($installAst.Extent.Text.Contains('-Acknowledged $AcknowledgeUnsignedCanary.IsPresent')) 'Wrapper no longer binds opt-in to actual acknowledgment switch'
Write-Host 'PASS only acknowledged wrapper invocations pass owner opt-in before resume and normal provisioning'
Write-Host 'Windows AWG/Xray owner build contracts: focused groups PASS (fake boundaries only)'
