[CmdletBinding()]
param([Parameter(Mandatory)][string]$SourceDirectory,[string]$HelperDirectory='')
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility
Import-Module Microsoft.PowerShell.Management
function Expect($v,[string]$why){if(-not$v){throw $why}}
$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$null,[ref]$errors)
Expect ($errors.Count -eq 0) 'Production parser failure'
foreach($name in @('Initialize-DevourPrivilegedPathNative','Invoke-DevourCutoverStage','Set-DevourPublicAgentImageAccess','Assert-DevourPublicAgentImageAccess','Assert-DevourPublishedAgentAdmission')){
 $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
 Expect ($null -ne $node) ('Missing actual '+$name);. ([scriptblock]::Create($node.Extent.Text))
}
# Native file-identity observations use the exact built helper, pinned by its
# generated package loader. Do not invoke that loader against the source tree.
if(-not $HelperDirectory){$HelperDirectory=Join-Path $SourceDirectory 'out/build/desktop-windows-release/installer-native'}
$dll=Join-Path $HelperDirectory 'DevourInstallerNative.dll'
$loader=Join-Path $HelperDirectory 'devour-installer-native.ps1'
$pin=[regex]::Match([IO.File]::ReadAllText($loader),"DevourInstallerNativeExpectedSha256='([a-f0-9]{64})'")
Expect $pin.Success 'Built native loader has no immutable assembly pin'
$bytes=[IO.File]::ReadAllBytes($dll);$sha=[Security.Cryptography.SHA256]::Create()
try{$actual=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
Expect ($actual -ceq $pin.Groups[1].Value) 'Built helper differs from its exact loader pin'
[void][Reflection.Assembly]::Load($bytes)
function Initialize-DevourInstallerNative {}
Initialize-DevourPrivilegedPathNative
Expect ([DevourPrivilegedPathNative]::VerifyKernelQueryDescriptor('D:(A;;0x1000;;;S-1-5-21-101-202-303-1001)',[string[]]@('S-1-5-21-101-202-303-1001'),0x1000)) 'Direct process query proof rejected'
Expect (-not [DevourPrivilegedPathNative]::VerifyKernelQueryDescriptor('D:(A;;FA;;;BA)',[string[]]@('S-1-5-21-101-202-303-1001'),0x1000)) 'Administrator-only access mistaken for ordinary user access'
Expect (-not [DevourPrivilegedPathNative]::VerifyKernelQueryDescriptor('D:(D;;0x1000;;;WD)(A;;0x1000;;;S-1-5-21-101-202-303-1001)',[string[]]@('S-1-5-21-101-202-303-1001'),0x1000)) 'Deny query access accepted'
$temporary=[IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
$required=[IO.Path]::GetFullPath((Join-Path $SourceDirectory 'out\diag\tmp')).TrimEnd('\')
Expect ($temporary -ieq $required) 'Native fixture must stay in checkout-local TMP'
$InstallRoot=Join-Path $temporary ('r9-public-image-'+[Guid]::NewGuid().ToString('N'))
Expect ([DevourPrivilegedPathNative]::CreateProtectedFresh($InstallRoot)) 'Fixture directory collision'
$parent=[DevourPrivilegedPathNative]::Hold($InstallRoot,$true)
$path=Join-Path $InstallRoot 'DevourVpnAgent.exe'
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$other='S-1-5-21-101-202-303-1001'
$old=[Text.Encoding]::ASCII.GetBytes('SYNTHETIC PUBLIC IMAGE A - NEVER EXECUTE')
$new=[Text.Encoding]::ASCII.GetBytes('SYNTHETIC PUBLIC IMAGE B - NEVER EXECUTE')
$hash=''
$Script:ProvisionerSourcePath=Join-Path $InstallRoot 'provision-agent.ps1'
$accountHelper=Join-Path $InstallRoot 'devour-user-account.ps1'
function Retain-DevourPrivilegedInput {param([string]$Path) Expect ($Path -ceq $script:accountHelper) 'Post-start helper escaped fixture'}
function Test-DevourRunningIdentityQueryAccess {param($AgentTarget,$ActiveSids) $script:checkedActive=[string[]]$ActiveSids;return $script:kernelReady}
$kernelReady=$true;$checkedActive=@()
[IO.File]::WriteAllText($accountHelper,@'
function ConvertFrom-DevourIndividualUserProof {param($Raw) return ,([string[]]@(ConvertFrom-Json $Raw).sids)}
function Get-DevourIndividualUserEvidence {param($Sid,$Proofs) return [pscustomobject]@{Active=(-not $Sid.EndsWith('-1001'))}}
function Test-DevourIndividualUserEvidence {param($Evidence) return $Evidence.Active}
'@)
function Assert-DevourPrivilegedExecutable {param([string]$Path,[string]$ExpectedSha256)
 Expect ($Path -ceq $script:path) 'Public-image caller escaped fixture'
 $actual=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
 Expect ($actual -ceq $ExpectedSha256) 'Image bytes changed'
 return ,[DevourPrivilegedPathNative]::Hold($Path,$false)
}
try{
 [DevourPrivilegedPathNative]::WritePrivateAtomic($path,$old,$false)
 $beforeId=[DevourPrivilegedPathNative]::ObjectIdentity($path,$false)
 [DevourPrivilegedPathNative]::RestorePublicImageAccess($path,[string[]]@($sid))
 Expect ([DevourPrivilegedPathNative]::VerifyPublicImageAccess($path,[string[]]@($sid))) 'Initial user RX missing'
 # ACTUAL production atomic replacement, not WriteAllBytes into the old inode.
 [DevourPrivilegedPathNative]::WritePrivateAtomic($path,$new,$true)
 Expect ([DevourPrivilegedPathNative]::ObjectIdentity($path,$false) -cne $beforeId) 'Replacement did not replace file identity'
 Expect (-not [DevourPrivilegedPathNative]::VerifyPublicImageAccess($path,[string[]]@($sid))) 'Fixture did not reproduce dropped RX'
 $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
 $policy=[ordered]@{epoch=7;allowed=[string[]]@($sid);retained='synthetic immutable catalogue'}
 $policyBefore=$policy|ConvertTo-Json -Compress
 Set-DevourPublicAgentImageAccess $path $hash $policy.allowed
 Assert-DevourPublicAgentImageAccess $path $hash $policy.allowed
 Expect (($policy|ConvertTo-Json -Compress) -ceq $policyBefore) 'File grant changed policy/epoch'
 # Same-hash retry: private publication already succeeded, RX was lost.
 [DevourPrivilegedPathNative]::RestorePublicImageAccess($path,[string[]]@())
 Expect ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $hash) 'Lost-RX setup changed bytes'
 Set-DevourPublicAgentImageAccess $path $hash $policy.allowed
 foreach($sids in @(@(),@($sid),@($sid,$other))){
  Set-DevourPublicAgentImageAccess $path $hash ([string[]]$sids)
  Assert-DevourPublicAgentImageAccess $path $hash ([string[]]$sids)
  $h=[DevourPrivilegedPathNative]::Hold($path,$false)
  try{$sd=[Security.AccessControl.RawSecurityDescriptor]::new([DevourPrivilegedPathNative]::Security($h),0)
   Expect ($sd.DiscretionaryAcl.Count -eq (2+@($sids).Count)) 'Unexpected public image ACL'
  }finally{$h.Dispose()}
 }
 [DevourPrivilegedPathNative]::RestorePublicImageAccess($path,[string[]]@())
 $caught=$false;try{Assert-DevourPublicAgentImageAccess $path $hash ([string[]]@($sid))}catch{$caught=$_.Exception.Message.StartsWith('RB_AGENT_IMAGE_ACCESS:')}
 Expect $caught 'Post-start read-only failure was not a specific refusal'
 Set-DevourPublicAgentImageAccess $path $hash ([string[]]@($sid))
 $values=[ordered]@{IndividualUserProofsV1=@{Value=([ordered]@{magic='RBUACCT1';sids=@($sid)}|ConvertTo-Json -Compress)}}
 $policy=[pscustomobject]@{AllowedSids=[string[]]@($sid,$other);PolicyText='immutable epoch7'}
 Set-DevourPublicAgentImageAccess $path $hash $policy.AllowedSids
 Assert-DevourPublishedAgentAdmission $values $policy $path $hash
 Expect ($checkedActive.Count -eq 1 -and $checkedActive[0] -ceq $sid) 'Inactive scope invalidated other-user admission or received query proof'
 $kernelReady=$false;$caught=$false
 try{Assert-DevourPublishedAgentAdmission $values $policy $path $hash}catch{$caught=$_.Exception.Message.StartsWith('RB_AGENT_ADMISSION:')}
 Expect ($caught -and $policy.PolicyText -ceq 'immutable epoch7') 'Post-start query refusal lost code or changed policy'
 Write-Host 'ACTUAL private atomic replacement/file-ID + retained RX readback, same-hash retry, 0/1/N, unchanged policy/epoch PASS (scratch only; no executable run/SCM)'
}finally{
 if([IO.File]::Exists($accountHelper)){[IO.File]::Delete($accountHelper)}
 if([IO.File]::Exists($path)){
  [DevourPrivilegedPathNative]::RestorePublicImageAccess($path,[string[]]@())
  $id=[DevourPrivilegedPathNative]::ObjectIdentity($path,$false)
  [DevourPrivilegedPathNative]::RemovePrivateObject($path,$false,$id)
 }
 $directoryId=[DevourPrivilegedPathNative]::DirectoryIdentity($InstallRoot)
 $parent.Dispose()
 Expect (@(Get-ChildItem -LiteralPath $InstallRoot -Force).Count -eq 0) 'Fixture retained children'
 [DevourPrivilegedPathNative]::RemovePrivateObject($InstallRoot,$true,$directoryId)
 Expect (-not [IO.Directory]::Exists($InstallRoot)) 'Fixture directory retained'
}
