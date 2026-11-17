param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
function Check([bool]$ok,[string]$message){if(-not$ok){throw $message}}
# Execute the actual early-loader gate against real filesystem ACLs. Loading
# the package/native assembly and all installer actions remain unexecuted.
$source=Join-Path $SourceDirectory 'packaging/windows/installer-native/devour-installer-native.ps1.in'
$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$parseErrors)
Check ($parseErrors.Count -eq 0) 'Production early loader parses'
$function=$ast.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -ceq 'Test-DevourInstallerNativeDescriptor'},$false)
Check ($null -ne $function) 'Production early-loader admission gate exists'
. ([scriptblock]::Create($function.Extent.Text))
$parent=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
Check ($parent -match '^[A-Za-z]:\\' -and $parent -notmatch '^[Ww]:\\') 'Scratch is local and outside read-only W drive'
$scratch=Join-Path $parent ('DevourAclLoaderFixture-'+[Guid]::NewGuid().ToString('N'))
Check (-not [IO.Directory]::Exists($scratch)) 'Scratch is new'
$descriptor=[Security.AccessControl.DirectorySecurity]::new()
$descriptor.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
[void][IO.Directory]::CreateDirectory($scratch,$descriptor)
try{
    # Compile-time C++ proof and this pure loader gate use the same synthetic
    # joined domain. No domain join, registry, service, or OS ACL is changed.
    $verifiedSyntheticDomainSidProvider={return 'S-1-5-21-111-222-333-512'}
    $domainAdministrators=& $verifiedSyntheticDomainSidProvider
    function Apply([string]$sid,[string]$mask='FA',[string]$flags='OICI'){
        $value=[Security.AccessControl.DirectorySecurity]::new()
        $value.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;'+$flags+';'+$mask+';;;'+$sid+')')
        [IO.Directory]::SetAccessControl($scratch,$value)
        return [IO.Directory]::GetAccessControl($scratch)
    }
    $actual=Apply $domainAdministrators
    Check (Test-DevourInstallerNativeDescriptor $actual $true $false $domainAdministrators) 'Actual domain512 OICI-FA ancestor admits verified provider'
    Check (-not(Test-DevourInstallerNativeDescriptor $actual $true $false)) 'Unproved domain512 cannot admit'
    Check (-not(Test-DevourInstallerNativeDescriptor $actual $true $false $domainAdministrators $true)) 'Own helper directory stays strict'
    foreach($sid in @('S-1-5-21-444-555-666-512','S-1-5-21-111-222-333-1001','S-1-5-32-545','S-1-5-11','S-1-1-0','S-1-5-4')){
        foreach($mask in @('0x40000','0x80000','0x40','FA')){
            $actual=Apply $sid $mask
            Check (-not(Test-DevourInstallerNativeDescriptor $actual $true $false $domainAdministrators)) 'Every untrusted dangerous SID refuses in early loader'
            Check (-not(Test-DevourInstallerNativeDescriptor $actual $true $true $domainAdministrators)) 'Volume-root exception never permits DAC/owner/delete-child'
        }
    }
    $actual=Apply 'S-1-3-0' 'FA' 'OICIIO'
    Check (Test-DevourInstallerNativeDescriptor $actual $true $false $domainAdministrators) 'CREATOR OWNER inherit-only has no current ancestor access'
    $actual=Apply 'S-1-5-32-545' '0x116'
    Check (Test-DevourInstallerNativeDescriptor $actual $true $false $domainAdministrators) 'Standard ProgramData child creation still passes'
    Check (-not(Test-DevourInstallerNativeDescriptor $actual $true $false $domainAdministrators $true)) 'Standard shared ancestor is never own helper directory'
    Write-Output 'Early loader real scratch ACL: verified domain512, arbitrary SID denial, own strict, CREATOR OWNER IO, ProgramData PASS'
}finally{
    # Exact fresh empty fixture only; no recursive cleanup is performed.
    if([IO.Directory]::Exists($scratch)){[IO.Directory]::Delete($scratch,$false)}
}
