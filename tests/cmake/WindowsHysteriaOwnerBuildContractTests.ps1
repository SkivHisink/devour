[CmdletBinding()]
param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
# PS5 can auto-import Get-FileHash while ConvertTo-Json first loads Utility.
# Load it before defining boundary fakes so import cannot overwrite them.
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
function Expect([bool]$Condition,[string]$Reason){if(-not $Condition){throw $Reason}}
function Reject([scriptblock]$Action){try{& $Action}catch{return};throw 'An invalid Hysteria owner bundle passed the production verifier'}
$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/verify-windows-desktop.ps1'),[ref]$null,[ref]$parseErrors)
Expect ($parseErrors.Count -eq 0) 'Verifier syntax errors'
$predicate=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-DevourHysteria2BuildEvidence'},$false)
Expect ($null -ne $predicate) 'Production Hy2 owner-evidence predicate is missing'
. ([scriptblock]::Create($predicate.Extent.Text))
$provisionErrors=$null
$provisionAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$provisionErrors)
Expect ($provisionErrors.Count -eq 0) 'Provisioner syntax errors'
$provisionEvidence=$provisionAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-DevourHysteria2BuildEvidence'},$false)
Expect ($null -ne $provisionEvidence -and $predicate.Extent.Text -ceq $provisionEvidence.Extent.Text) 'Provisioner/verifier Hy2 evidence predicates drifted'
$bundle=$provisionAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-Hysteria2Bundle'},$false)
Expect ($null -ne $bundle) 'Actual provisioner Hy2 bundle function missing'
. ([scriptblock]::Create($bundle.Extent.Text))
foreach($assignment in $provisionAst.FindAll({param($n)$n -is [Management.Automation.Language.AssignmentStatementAst] -and
    $n.Left.Extent.Text -cmatch '^\$(?:PinnedHysteria2[A-Za-z0-9]*|PinnedEngineGoExecutableSha256)$'},$false)){
    . ([scriptblock]::Create($assignment.Extent.Text))
}
$switch=@($provisionAst.ParamBlock.Parameters|Where-Object {$_.Name.VariablePath.UserPath -ceq 'AllowOwnerSingleEngineBuild'})
Expect ($switch.Count -eq 1 -and $null -eq $switch[0].DefaultValue -and $switch[0].StaticType -eq [switch]) 'Provisioner owner opt-in must stay explicitly default-off'
$block=$ast.Find({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and
    $n.Extent.Text.StartsWith('if ($Hysteria2Executable)') -and $n.Extent.Text.Contains('Packaged Hysteria2 executable failed the exact RHY20004')},$true)
Expect ($null -ne $block) 'Actual packaged Hy2 verifier block missing'
$runVerifier=[scriptblock]::Create($block.Extent.Text)
function Read-Pin([string]$Pattern){$match=[regex]::Match($block.Extent.Text,$Pattern);Expect $match.Success 'Canonical Hy2 packaged pin missing';return $match.Groups[1].Value}
$exePin=Read-Pin '\$hysteriaHash\s+-ne\s*''([a-f0-9]{64})'''
$bytesPin=[long](Read-Pin '\$packagedHysteria\[0\]\.Length\s+-ne\s*([0-9]+)')
$sourcePin=Read-Pin '\$manifestContract\.sourceTreeDigest\s+-cne\s*''([a-f0-9]{64})'''
$filesPin=[long](Read-Pin '\$manifestContract\.sourceTreeFiles\s+-ne\s*([0-9]+)')
$cmakePins=[IO.File]::ReadAllText((Join-Path $SourceDirectory 'cmake/ProtocolEnginePins.cmake'))
$canonicalFilesMatch=[regex]::Match($cmakePins,'set\(DEVOUR_HYSTERIA_WINDOWS_SOURCE_TREE_FILES\s+"([0-9]+)"\)')
Expect $canonicalFilesMatch.Success 'Canonical CMake Windows Hy2 source count is missing'
$canonicalFilesPin=[long]$canonicalFilesMatch.Groups[1].Value
Expect ($canonicalFilesPin -gt 0 -and $filesPin -eq $canonicalFilesPin -and $PinnedHysteria2SourceTreeFiles -eq $canonicalFilesPin) 'CMake, provisioner and verifier Windows Hy2 source-count pins drifted'
$fixtureRoot='C:\TEST-ONLY\hy2-owner';$exePath=Join-Path $fixtureRoot 'hysteria.exe'
$licensePath=Join-Path $fixtureRoot 'hysteria-license.md';$manifestPath=Join-Path $fixtureRoot 'hysteria.manifest.json'
$smokeRoot='C:\TEST-ONLY\zip';$Hysteria2Executable=$exePath
$agentPath=Join-Path $smokeRoot 'devour-vpn-agent.exe'
$packagedAgents=@([pscustomobject]@{FullName=$agentPath})
$licensePin='b279cfdac4db4b077f0660b5d8156d50a8bc7bd410036dc356499af43c4e84f5'
function New-OwnerManifest {
    return [pscustomobject][ordered]@{
        contract='RHY20004';acceptance='ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED';sourceDirectory='third_party/hysteria'
        version='2.12.1';tag='app/v2.12.1';sourceRepository='https://github.com/apernet/hysteria.git'
        sourceCommit='14e9fff1d972ab0187ac7fcf75b9514dc8664065';sourceTree='39ad00e06933ebcc3077e825cc0ac969875a03cd'
        platform='windows';architecture='amd64';executable='hysteria.exe';license='MIT';licenseFile='hysteria-license.md';licenseBytes=1052
        configTransport='LOCAL_SYSTEM_ONLY_NAMED_PIPE';processContainment='JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE';routingPolicy='UNDERLAY_BOUND_JOURNALED_IPHELPER_WFP'
        sourceTreeDigest=$sourcePin;sourceTreeFiles=$filesPin;executableBytes=$bytesPin;executableSha256=$exePin;licenseSha256=$licensePin
        dependencyCompressVersion='v1.18.7';dependencyCryptoVersion='v0.56.0';dependencyTextVersion='v0.41.0'
        dependencyOverlayRecordSha256='fac18dc1ef7dfc6b51577125761b1e5626178541be3e1414c1f14ed0c8dfb767'
        goVersion='go1.26.6';goExecutableSha256='5abae0d3856b884d6db69855d3ec10d0016ea7b848e5945dfba735107db06103'
        signature='VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD';authenticode='NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD'
        goOpenPgpLinked=$null;ownerBuildCount=1;reproducibilityVerified=$false;symbolAudit='NOT_RUN_OWNER_CPU_LIMIT';ownerCpuLimitMax2=$true
        sourceTreeDigestScope='BUILD_INPUTS_EXCLUDING_SECRET_TEST_FIXTURES_V1'
        sourceTreeExcludedFiles=@('core/internal/integration_tests/test.key','app/internal/http/test.key','vendor/github.com/subosito/gotenv/.env')
    }
}
# Only fake enumeration/metadata/hash boundaries. No process, actual bundle,
# source fixture, filesystem mutation, network, service or privileged IO.
function Get-ChildItem {param($LiteralPath,$Filter,[switch]$File,[switch]$Recurse)
    Expect ($LiteralPath -ceq $smokeRoot -and $Filter -ceq 'hysteria.exe' -and $File -and $Recurse) 'Enumeration escaped fake Hy2 bundle'
    return [pscustomobject]@{FullName=$exePath;DirectoryName=$fixtureRoot;Length=$script:artifactBytes}
}
function Resolve-RequiredFile {param($Path,$Description)
    Expect ($Path -cin @($licensePath,$manifestPath)) 'Sidecar resolution escaped fake Hy2 bundle';return $Path
}
function Get-FileHash {param($LiteralPath,$Algorithm)
    Expect ($Algorithm -ceq 'SHA256') 'Hash algorithm changed'
    if($LiteralPath -ceq $exePath){return [pscustomobject]@{Hash=$script:artifactHash}}
    Expect ($LiteralPath -ceq $licensePath) 'Verifier read an unapproved file, possibly a forbidden fixture'
    return [pscustomobject]@{Hash=$licensePin}
}
function Get-AsciiTokenCount {param($Path,$Token)
    Expect ($Path -ceq $agentPath -and $Token -ceq $script:artifactHash) 'Verifier inspected the wrong fake agent or engine digest'
    return 1
}
function Get-Content {param($LiteralPath,[switch]$Raw,$Encoding)
    Expect ($LiteralPath -ceq $manifestPath -and $Raw -and $Encoding -ceq 'utf8') 'Manifest read escaped fake Hy2 bundle'
    return ($script:manifest|ConvertTo-Json -Depth 8 -Compress)
}
function Retain-DevourPrivilegedInput {param($Path) Expect ($Path -cin @($exePath,$licensePath,$manifestPath)) 'Retained input escaped fake Hy2 bundle'}
function Test-Path {param($LiteralPath,$PathType) Expect ($LiteralPath -cin @($exePath,$licensePath,$manifestPath) -and $PathType -ceq 'Leaf') 'File probe escaped fake Hy2 bundle';return $true}
function Resolve-Path {param($LiteralPath) Expect ($LiteralPath -ceq $exePath) 'Path resolution escaped fake Hy2 bundle';return [pscustomobject]@{Path=$LiteralPath}}
function Split-Path {param([switch]$Parent,$Path) Expect ($Parent -and $Path.Path -ceq $exePath) 'Bundle root resolution escaped fake Hy2 bundle';return $fixtureRoot}
function Get-Item {param($LiteralPath)
    if($LiteralPath -ceq $exePath){return [pscustomobject]@{Length=$script:artifactBytes}}
    Expect ($LiteralPath -ceq $licensePath) 'Length query escaped fake Hy2 bundle';return [pscustomobject]@{Length=$PinnedHysteria2LicenseBytes}
}
function Get-AuthenticodeSignature {param($LiteralPath) Expect ($LiteralPath -ceq $exePath) 'Signature query escaped fake Hy2 bundle';return [pscustomobject]@{Status='NotSigned'}}
function Invoke-FakeVerifier([bool]$OptIn=$true){
    $ProductionRuntime=$true
    $AllowOwnerSingleEngineBuild=[switch]$OptIn
    & $runVerifier
}
function Invoke-FakeBundle([bool]$OptIn=$true){$AllowOwnerSingleEngineBuild=[switch]$OptIn;Test-Hysteria2Bundle -LocalPath $exePath -LocalManifestPath $manifestPath|Out-Null}
$script:artifactHash=$exePin;$script:artifactBytes=$bytesPin;$script:manifest=New-OwnerManifest
Reject {Invoke-FakeVerifier $false}
Reject {Invoke-FakeBundle $false}
Invoke-FakeVerifier
Invoke-FakeBundle
# The evidence declaration accepts a positive integer independently of artifact
# revisions. Exact stale-count rejection belongs to both actual full validators.
$script:manifest.sourceTreeFiles=3286
Expect (Test-DevourHysteria2BuildEvidence -Manifest $script:manifest -AllowOwnerSingleEngineBuild) 'Evidence predicate duplicated a revision-specific source-count pin'
Reject {Invoke-FakeVerifier}
Reject {Invoke-FakeBundle}
foreach($invalidCount in @(
    {$script:manifest.sourceTreeFiles=0},
    {$script:manifest.sourceTreeFiles=-1},
    {$script:manifest.sourceTreeFiles=[string]$filesPin},
    {$script:manifest.sourceTreeFiles=[double]$filesPin},
    {$script:manifest.sourceTreeFiles=@($filesPin)}
)){
    $script:manifest=New-OwnerManifest;& $invalidCount
    Expect (-not (Test-DevourHysteria2BuildEvidence -Manifest $script:manifest -AllowOwnerSingleEngineBuild)) 'Owner evidence accepted a missing, non-positive or non-integer source count'
}
foreach($mutation in @(
    {$script:manifest.goOpenPgpLinked=$false},
    {$script:manifest.ownerBuildCount=2},
    {$script:manifest.ownerBuildCount='1'},
    {$script:manifest.sourceTreeFiles=0},
    {$script:manifest.sourceTreeFiles=-1},
    {$script:manifest.sourceTreeFiles=[string]$filesPin},
    {$script:manifest.sourceTreeFiles=@($filesPin)},
    {$script:manifest.reproducibilityVerified=$true},
    {$script:manifest.reproducibilityVerified='false'},
    {$script:manifest.symbolAudit='VERIFIED'},
    {$script:manifest.ownerCpuLimitMax2=$false},
    {$script:manifest.sourceTreeDigestScope='FULL_SOURCE_CONTENT'},
    {$script:manifest.sourceTreeExcludedFiles=@('app/internal/http/test.key','core/internal/integration_tests/test.key','vendor/github.com/subosito/gotenv/.env')},
    {$script:manifest.sourceTreeExcludedFiles+='another.key'},
    {$script:manifest.sourceTreeDigest='0'*64},
    {$script:manifest.executableSha256='0'*64},
    {$script:manifest.goExecutableSha256='0'*64},
    {$script:manifest.dependencyCryptoVersion='v0.1.0'},
    {$script:manifest.licenseSha256='0'*64},
    {$script:manifest.processContainment='JOB_OBJECT_KILL_ON_CLOSE'}
)){$script:manifest=New-OwnerManifest;& $mutation;Reject {Invoke-FakeVerifier};Reject {Invoke-FakeBundle}}
$script:manifest=New-OwnerManifest;$script:manifest.PSObject.Properties.Remove('goOpenPgpLinked');Reject {Invoke-FakeVerifier};Reject {Invoke-FakeBundle}
$script:manifest=New-OwnerManifest;$script:manifest.PSObject.Properties.Remove('sourceTreeFiles');Reject {Invoke-FakeVerifier};Reject {Invoke-FakeBundle}
$script:manifest=New-OwnerManifest;$script:artifactHash='0'*64;Reject {Invoke-FakeVerifier};Reject {Invoke-FakeBundle};$script:artifactHash=$exePin
$script:artifactBytes=$bytesPin+1;Reject {Invoke-FakeVerifier};Reject {Invoke-FakeBundle};$script:artifactBytes=$bytesPin
$script:manifest=New-OwnerManifest
$script:manifest.signature='VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD'
$script:manifest.authenticode='NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD';$script:manifest.goOpenPgpLinked=$false
foreach($name in @('ownerBuildCount','reproducibilityVerified','symbolAudit','ownerCpuLimitMax2','sourceTreeDigestScope','sourceTreeExcludedFiles')){$script:manifest.PSObject.Properties.Remove($name)}
Reject {Invoke-FakeVerifier}
Reject {Invoke-FakeBundle}
Write-Output 'PASS: exact single-owner Hy2 evidence, truthful exclusions, unchanged artifact/crypto/toolchain/license pins; no privileged IO'
