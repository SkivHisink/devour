param([Parameter(Mandatory)][string]$SourceDirectory,[string]$ProvisionSource)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility
Import-Module Microsoft.PowerShell.Management
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
if(-not$ProvisionSource){$ProvisionSource=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'}
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($ProvisionSource,[ref]$null,[ref]$errors)
if($errors.Count){throw 'Provisioner parse failed'}
foreach($name in @('Get-DevourIoWin32','Invoke-DevourTransientIoRetry','Get-DevourOptionalEnginePinComponent','Copy-DevourProtectedFile','Copy-FileIfDifferent','Backup-LiveFile','New-DevourPreparedReceipt','Initialize-DevourPrivilegedPathNative')){
    $node=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    if(-not$node){throw ('Missing production function '+$name)}
    . ([scriptblock]::Create($node.Extent.Text))
}
function Check([bool]$Condition,[string]$Message){if(-not$Condition){throw $Message}}

# Only ordinary synthetic data files below out/diag are created. The production
# coordinator, native filesystem methods, ACLs, registry and services never run.
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
public sealed class DevourCopySourceLease : IDisposable {
 static readonly Dictionary<string,int> Counts=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
 readonly string Path; bool Disposed;
 public DevourCopySourceLease(string path){Path=path;int count;Counts.TryGetValue(path,out count);Counts[path]=count+1;}
 public static int Count(string path){int count;return Counts.TryGetValue(path,out count)?count:0;}
 public void Dispose(){if(!Disposed){Disposed=true;Counts[Path]=Counts[Path]-1;}}
}
'@
$diagRoot=[IO.Path]::GetFullPath((Join-Path $SourceDirectory 'out/diag'))
$scratch=[IO.Path]::GetFullPath((Join-Path $diagRoot ('private-publication-unit-'+[Guid]::NewGuid().ToString('N'))))
Check ($scratch.StartsWith($diagRoot+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) 'Scratch escaped checkout diagnostics'
$script:ScratchRoot=$scratch
$script:ScratchPrefix=$scratch+[IO.Path]::DirectorySeparatorChar
$script:DevourAttemptId=''
$script:PrivilegedPathHandles=[Collections.Generic.List[object]]::new()
$script:FailPrivatePublication=$false
$script:PrivatePublicationCount=0
function Assert-SyntheticPath([string]$Path){
    $full=[IO.Path]::GetFullPath($Path)
    Check ($full.Equals($script:ScratchRoot,[StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($script:ScratchPrefix,[StringComparison]::OrdinalIgnoreCase)) 'Production function escaped synthetic data files'
}
function Hold-DevourPrivilegedFile {
    param([string]$Path)
    Assert-SyntheticPath $Path
    return ,([DevourCopySourceLease]::new([IO.Path]::GetFullPath($Path)))
}
function Retain-DevourPrivilegedInput {
    param([string]$Path)
    # Historical Copy-DevourProtectedFile retained a backup source in this global
    # list. The fake writer below reproduces its Windows sharing violation.
    $script:PrivilegedPathHandles.Add((Hold-DevourPrivilegedFile $Path))
}
function Assert-DevourPrivilegedPathChain {param([string]$Path);Assert-SyntheticPath $Path}
function Get-Acl {param([string]$LiteralPath);Assert-SyntheticPath $LiteralPath;return [pscustomobject]@{Sddl='synthetic-sddl-never-applied'}}
function Test-DevourOpenVpnRuntimePinPath {param([string]$Path);Assert-SyntheticPath $Path;return $false}
function Write-DevourPrivateBytes {
    param([string]$Path,[byte[]]$Bytes,[bool]$Replace=$true)
    Assert-SyntheticPath $Path
    $full=[IO.Path]::GetFullPath($Path)
    $script:PrivatePublicationCount++
    if([DevourCopySourceLease]::Count($full) -ne 0){throw [IO.IOException]::new('synthetic win32=32: retained backup source prevents atomic replacement')}
    if($script:FailPrivatePublication){throw [IO.IOException]::new('synthetic private publication failure')}
    [IO.File]::WriteAllBytes($full,$Bytes)
}
function Get-DevourInstallerDependencyPath {param($Leaf)
    Check ($Leaf -cin @('devour-install-diagnostics.ps1','devour-user-account.ps1','devour-installer-native.ps1','DevourInstallerNative.dll')) 'Receipt dependency escaped the fixed synthetic package inputs'
    $path=Join-Path $script:ScratchRoot $Leaf;Assert-SyntheticPath $path
    if(-not[IO.File]::Exists($path)){[IO.File]::WriteAllText($path,'Synthetic inert receipt dependency; never executed.')}
    return $path
}
function Initialize-DevourInstallerNative {
    # The helper moved from inline C# into a source file. Compile that same
    # source for pure exception reflection; never invoke a native IO method.
    if(-not('DevourPrivilegedPathNative' -as [type])){Add-Type -Path (Join-Path $SourceDirectory 'packaging/windows/installer-native/PrivilegedPathNative.cs')}
}
$primary=$null
try {
    [void][IO.Directory]::CreateDirectory($scratch)
    $backup=Join-Path $scratch 'backup';[void][IO.Directory]::CreateDirectory($backup)
    $source=Join-Path $scratch 'candidate.bin';$target=Join-Path $scratch 'installed.bin';$coreInput=Join-Path $scratch 'core-package.bin'
    [IO.File]::WriteAllBytes($source,[byte[]]@(4,5,6))
    [IO.File]::WriteAllBytes($target,[byte[]]@(1,2,3))
    [IO.File]::WriteAllBytes($coreInput,[byte[]]@(7,8,9))
    $coreLease=Hold-DevourPrivilegedFile $coreInput
    $script:PrivilegedPathHandles.Add($coreLease)
    $script:LiveTransaction=[pscustomobject]@{BackupDirectory=$backup;Files=[Collections.Generic.List[object]]::new()}

    Copy-FileIfDifferent -Source $source -Destination $target
    Check ($script:LiveTransaction.Files.Count -eq 1) 'Live replacement did not record exactly one backup'
    $record=$script:LiveTransaction.Files[0]
    Check ($record.Existed -and [IO.File]::ReadAllBytes($record.Backup)[0] -eq 1) 'Backup did not preserve the previous file'
    Check ([IO.File]::ReadAllBytes($target)[0] -eq 4) 'Live replacement did not publish the candidate'
    Check ([DevourCopySourceLease]::Count($target) -eq 0 -and [DevourCopySourceLease]::Count($source) -eq 0) 'A copied source was retained after publication'
    Check ($script:PrivilegedPathHandles.Count -eq 1 -and [DevourCopySourceLease]::Count($coreInput) -eq 1) 'Local copy cleanup discarded a retained core package input'

    $failedTarget=Join-Path $scratch 'failed.bin';$script:FailPrivatePublication=$true;$failure=$null
    try{Copy-DevourProtectedFile $source $failedTarget}catch{$failure=$_}
    Check ($null -ne $failure) 'Synthetic publication refusal was swallowed'
    Check ([DevourCopySourceLease]::Count($source) -eq 0) 'Publication failure leaked its local source lease'
    Check ($script:PrivilegedPathHandles.Count -eq 1 -and [DevourCopySourceLease]::Count($coreInput) -eq 1) 'Failure cleanup released an unrelated core input'

    # Preflight must retain incoming runtime DLLs. Holding a previous installed
    # DLL in the global package-input scope would poison its later replacement.
    # Publication after copying must still authenticate the installed DLL.
    $incoming=Join-Path $scratch 'incoming-runtime';[void][IO.Directory]::CreateDirectory($incoming)
    $InstallRoot=Join-Path $scratch 'installed-runtime';[void][IO.Directory]::CreateDirectory($InstallRoot)
    $incomingRuntime=Join-Path $incoming 'msvcp140.dll';$installedRuntime=Join-Path $InstallRoot 'msvcp140.dll'
    [IO.File]::WriteAllBytes($incomingRuntime,[byte[]]@(10,11,12))
    [IO.File]::WriteAllBytes($installedRuntime,[byte[]]@(20,21,22))
    $runtimeFiles=@(Get-Item -LiteralPath $incomingRuntime)
    $script:ProvisionerSourcePath=Join-Path $scratch 'synthetic-provisioner.ps1'
    [IO.File]::WriteAllText($script:ProvisionerSourcePath,'# Synthetic receipt input; never executed.')
    $AgentExecutable=$source
    $agentHash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
    $values=[ordered]@{AllowedClientSha256=@{Type='String';Value=(Get-FileHash -LiteralPath $coreInput -Algorithm SHA256).Hash.ToLowerInvariant()}}
    $policy=[pscustomobject]@{PolicyText='synthetic-policy-never-published'}
    $retainedBeforeReceipt=$script:PrivilegedPathHandles.Count
    $preflight=New-DevourPreparedReceipt -Values $values -Policy $policy -AgentTarget $source -AgentHash $agentHash -ClientPath $coreInput -PreflightOnly
    Check ($preflight.pins.Contains($incomingRuntime) -and -not $preflight.pins.Contains($installedRuntime)) 'Preflight pinned an old installed runtime instead of the incoming package DLL'
    Check ([DevourCopySourceLease]::Count($incomingRuntime) -eq 1 -and [DevourCopySourceLease]::Count($installedRuntime) -eq 0) 'Preflight retained an old installed runtime and would block replacement'
    for($index=$script:PrivilegedPathHandles.Count-1;$index -ge $retainedBeforeReceipt;$index--){
        $script:PrivilegedPathHandles[$index].Dispose();$script:PrivilegedPathHandles.RemoveAt($index)
    }
    Check ([DevourCopySourceLease]::Count($coreInput) -eq 1) 'Receipt-local cleanup released an unrelated retained core package input'
    $published=New-DevourPreparedReceipt -Values $values -Policy $policy -AgentTarget $source -AgentHash $agentHash -ClientPath $coreInput
    Check ($published.pins.Contains($installedRuntime) -and -not $published.pins.Contains($incomingRuntime)) 'Installed publication did not pin the installed runtime DLL'
    Check ([DevourCopySourceLease]::Count($installedRuntime) -eq 1 -and [DevourCopySourceLease]::Count($incomingRuntime) -eq 0) 'Installed publication retained the incoming DLL instead of the installed file'

    # Compile the actual native helper, then invoke pure exception factories
    # through reflection. No Hold/WritePrivateAtomic/ACL native operation runs.
    Initialize-DevourPrivilegedPathNative
    $flags=[Reflection.BindingFlags]::NonPublic -bor [Reflection.BindingFlags]::Static
    $factory=[DevourPrivilegedPathNative].GetMethod('IoFailure',$flags)
    $managedFactory=[DevourPrivilegedPathNative].GetMethod('ManagedIoFailure',$flags)
    Check ($null -ne $factory -and $null -ne $managedFactory) 'Native IO error factories are missing'
    $nativeFailure=$factory.Invoke($null,[object[]]@('MoveFileEx(PrivatePublication)','C:\SYNTHETIC-NOT-OPENED\intent.json',[int]183))
    Check ($nativeFailure -is [IO.IOException] -and $nativeFailure.Message.Contains('win32=183') -and $nativeFailure.Message.Contains('C:\SYNTHETIC-NOT-OPENED\intent.json')) 'Native publication refusal lost its Win32 code or path'
    Check ($nativeFailure.InnerException -is [ComponentModel.Win32Exception] -and $nativeFailure.InnerException.NativeErrorCode -eq 183) 'Native publication refusal lost the machine-readable Win32 error'
    $wrapped=$managedFactory.Invoke($null,[object[]]@('WriteFile(PrivateTemporary)','C:\SYNTHETIC-NOT-OPENED\intent.tmp',[ComponentModel.Win32Exception]::new(32)))
    Check ($wrapped.Data['DevourNativeIoWin32'] -eq 32 -and $wrapped.Data['DevourNativeIoPath'] -ceq 'C:\SYNTHETIC-NOT-OPENED\intent.tmp') 'Managed native refusal lost its path or error code'
    $unchanged=$managedFactory.Invoke($null,[object[]]@('other','C:\SYNTHETIC-NOT-OPENED\other',$nativeFailure))
    Check ([object]::ReferenceEquals($unchanged,$nativeFailure)) 'Already precise native error was replaced by a wrapper'
}catch{$primary=$_;throw}
finally {
    foreach($handle in $script:PrivilegedPathHandles){$handle.Dispose()}
    if([IO.Directory]::Exists($scratch)){
        # This literal path was independently bounded before creating anything.
        # Cleanup touches synthetic data only; it never changes an ACL.
        Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop
    }
}
Write-Output 'PASS private publication retry: backup releases its source before replacement; failures dispose local leases; retained core input survives; preflight retains incoming runtime and publication retains installed runtime; native error factory preserves Win32 code/path. Synthetic data and pure exception reflection only.'
