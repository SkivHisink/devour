[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SourceDirectory,[string]$HelperDirectory='')
. (Join-Path $SourceDirectory 'scripts/windows/devour-install-diagnostics.ps1')
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# Windows PowerShell 5.1 must load Utility before installing fake seams; its
# later ConvertTo-Json autoload otherwise replaces the fake Get-FileHash.
Import-Module Microsoft.PowerShell.Utility
Import-Module Microsoft.PowerShell.Management
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $SourceDirectory 'scripts/provision-agent.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Source parse failed'}
function Expect($v,[string]$why){if(-not$v){throw $why}}
function Reject([scriptblock]$f,[string]$code=''){try{&$f;throw 'TEST accepted'}catch{if($_.Exception.Message -ceq 'TEST accepted'){throw};if($code){Expect ($_.Exception.Message.StartsWith($code+':')) ('Wrong stable rejection code; expected '+$code+'; actual '+$_.Exception.Message)};return $_}}
foreach($name in @('Assert-DevourOpenVpnIntentAuthority','Get-DevourWindowsUsersProvisioningPolicy','Backup-LiveFile','Get-DevourInstallerDependencyPath','Get-DevourOptionalEnginePinComponent','ConvertTo-DevourAdapterGuid','Test-DevourOpenVpnAdapterComponent','Get-DevourOpenVpnRuntimeNames','Test-DevourOpenVpnRuntimePinPath','Invoke-DevourOptionalOpenVpnAction','Get-DevourCorePublicationValues','Get-DevourOpenVpnPreflightState','New-DevourPreparedReceipt','Write-DevourPreparedReceipt','Install-OpenVpnEngine','Invoke-DevourOpenVpnPostStopStage','Invoke-DevourCutoverStage','Get-DevourPreflightPath','Invoke-DevourPreflightAttempt','New-DevourPreflightScratch','Remove-DevourPreflightScratch','Retire-DevourVerifiedOpenVpnIntent','Remove-DevourVerifiedIntentFile','Get-DevourOpenVpnIntentPath','Read-DevourOpenVpnRecoveryIntent','Initialize-DevourPrivilegedPathNative','Get-DevourOpenVpnIntentPath','Read-DevourOpenVpnRecoveryIntent','Write-DevourOpenVpnRecoveryIntent')){
    $n=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false)
    Expect ($null -ne $n) ('Missing actual function '+$name);. ([scriptblock]::Create($n.Extent.Text))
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
$root=[IO.Path]::GetFullPath((Join-Path $env:TEMP ('openvpn-preflight-'+[Guid]::NewGuid().ToString('N'))))
[void][IO.Directory]::CreateDirectory($root)
$InstallRoot=$root;$Script:ProvisionerSourcePath=Join-Path $root 'provision-agent.ps1'
$AgentExecutable=Join-Path $root 'agent.exe';$client=Join-Path $root 'client.exe';$ClientExecutable=$client
$PinnedOpenVpnInstallerName='OpenVPN-2.7.5-I001-amd64.msi';$PinnedOpenVpnInstallerBytes=1234;$PinnedOpenVpnInstallerSha256='a'*64;$PinnedOpenVpnSignerThumbprint='synthetic'
$PinnedOpenVpnExecutableSha256='b'*64;$PinnedOpenVpnLibCryptoSha256='b'*64;$PinnedOpenVpnLibSslSha256='b'*64;$PinnedOpenVpnPkcs11Sha256='b'*64;$PinnedOpenVpnVcRuntimeSha256='b'*64
$runtimeFiles=@();$RequireExistingOpenVpnRuntime=$false;$Script:LiveTransaction=$null
$Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
$bin=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'OpenVPN\bin'
$plan=@{Installer=(Join-Path $root $PinnedOpenVpnInstallerName);Manifest=(Join-Path $root 'openvpn.manifest.json');ExpectedRuntime=[ordered]@{}}
foreach($name in @('openvpn.exe','libcrypto-3-x64.dll','libssl-3-x64.dll','libpkcs11-helper-1.dll','vcruntime140.dll','tapctl.exe')){$plan.ExpectedRuntime[$name]=@(7,('b'*64),'synthetic')}
$state=@{};$trace=@();$installExit=0;$verifyFails=$false;$unsafe='';$held=@();$stopped=$false
function Retain-DevourPrivilegedInput([string]$Path){if($Path -ceq $script:unsafe){throw 'unsafe input'};$script:held+=$Path}
function Hold-DevourPrivilegedFile([string]$Path){Retain-DevourPrivilegedInput $Path;return ,[IO.MemoryStream]::new()}
function Assert-DevourPrivilegedPathChain {param([string]$Path,[switch]$CreateDirectory) Retain-DevourPrivilegedInput $Path}
function Assert-DevourProtectedNamespace {param([string]$Root,[switch]$Create)}
$script:scratchBase=Join-Path $env:TEMP ('private-preflight-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($script:scratchBase)
$script:FixtureEvents=[Collections.Generic.List[string]]::new()
function FixtureEvent([string]$what){$script:FixtureEvents.Add(([DateTime]::UtcNow.Ticks.ToString()+'|'+$what))}
function FixtureWriteText([string]$p,[string]$text){
 FixtureEvent ('open/write:'+ $p)
 $f=[IO.FileStream]::new($p,[IO.FileMode]::Create,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 try{$b=[Text.Encoding]::UTF8.GetBytes($text);$f.Write($b,0,$b.Length);FixtureEvent ('write-complete:'+ $p)}finally{$f.Dispose();FixtureEvent ('close:'+ $p)}
}
function New-DevourPreflightScratch {
 $p=Join-Path $script:scratchBase ('preflight-'+[Guid]::NewGuid().ToString('N'));[void][IO.Directory]::CreateDirectory($p);FixtureEvent ('mkdir:'+ $p)
 return [pscustomobject]@{Path=$p;Id='synthetic owned directory'}
}
function Remove-DevourPreflightScratch {param($Scratch)
 Expect ($Scratch.Path.StartsWith($script:scratchBase+'\')) 'Scratch escaped fake boundary'
 $file=Join-Path $Scratch.Path '.bootstrap-preflight-v1.json';if([IO.File]::Exists($file)){[IO.File]::Delete($file);FixtureEvent ('delete:'+ $file)}
 if(@(Get-ChildItem -LiteralPath $Scratch.Path -Force).Count -eq 0){[IO.Directory]::Delete($Scratch.Path);FixtureEvent ('rmdir:'+ $Scratch.Path)}
}
function Remove-DevourVerifiedIntentFile {param([string]$Path) Expect ($Path -ceq (Get-DevourOpenVpnIntentPath)) 'Intent path escaped';[IO.File]::Delete($Path)}
function Write-DevourPrivateBytes {param([string]$Path,[byte[]]$Bytes,[bool]$Replace=$true)
    Expect (($Path.StartsWith($script:root+'\') -or $Path.StartsWith($script:scratchBase+'\'))) 'Private write escaped fixture namespace'
    FixtureEvent ('bytes-open/write:'+ $Path);[IO.File]::WriteAllBytes($Path,$Bytes);FixtureEvent ('bytes-close:'+ $Path)
}
function Test-DevourOpenVpnAdaptersPreflight {return ($script:shape -ceq 'pinned')}
function Invoke-DevourPreparedSelfCheck {param($Prepared,[string]$DocumentPath)
    Expect ([IO.File]::Exists($DocumentPath)) 'Checker must consume a flushed document'
    $script:trace+='readonly-check'
}
function Test-Path {param([Alias('Path')][string]$LiteralPath,[string]$PathType) if($LiteralPath -ceq $script:RegistryPath){return $true};if($LiteralPath.StartsWith($script:bin)){return $script:state.ContainsKey($LiteralPath)};return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath}
function Get-FileHash {param([string]$LiteralPath,[string]$Algorithm) return [pscustomobject]@{Hash=$(if($LiteralPath.StartsWith($script:bin)){if(-not$state.ContainsKey($LiteralPath)){throw 'Pending runtime hashed too early'};$state[$LiteralPath]}else{'a'*64})}}
function Assert-PinnedOpenVpnFile {param([string]$Path,[long]$ExpectedBytes,[string]$ExpectedSha256,[string]$ExpectedSignerThumbprint,[switch]$RetainForUse)
    $script:trace+=('pin:'+ $Path);Retain-DevourPrivilegedInput $Path
    if($Path -ceq $script:plan.Installer -or $Path -like ('*\installers\'+$PinnedOpenVpnInstallerName)){
        if($script:candidate -cne 'pinned'){throw 'candidate missing/wrong digest'};return
    }
    if(-not$script:state.ContainsKey($Path) -or $script:state[$Path] -cne $ExpectedSha256 -or ($script:verifyFails -and $RetainForUse)){throw 'runtime not pinned'}
}
function Get-Item {param([string]$LiteralPath)
    if($LiteralPath.StartsWith($script:bin)){return [pscustomobject]@{VersionInfo=[pscustomobject]@{FileVersion='2.7.4'}}}
    return Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath
}
function Copy-Item {param([string]$LiteralPath,[string]$Destination,[string]$ErrorAction) $script:trace+='stage-msi'}
function Copy-DevourProtectedFile {param([string]$Source,[string]$Destination) $script:trace+='stage-msi'}
function Start-Process {throw 'OpenVPN fixture forbids direct process execution'}
function Invoke-DevourBoundedCommand {param([string]$Executable,[string[]]$Arguments,[int]$TimeoutSeconds)
    Expect ($Executable -ceq (Join-Path $env:SystemRoot 'System32\msiexec.exe')) 'Unexpected native executable'
    Expect (($Arguments -join '|') -ceq ('/i|'+(Join-Path $InstallRoot ('installers\'+$PinnedOpenVpnInstallerName))+'|/qn|/norestart|ADDLOCAL=OpenVPN,Drivers.OvpnDco,Drivers.TAPWindows6')) 'Unexpected bounded MSI arguments'
    Expect ($TimeoutSeconds -eq 120) 'Unexpected bounded MSI timeout'
    Expect $script:stopped 'MSI invoked before stop';$script:trace+='install-msi'
    if($script:installExit -eq 0){foreach($entry in $script:plan.ExpectedRuntime.GetEnumerator()){$script:state[(Join-Path $script:bin $entry.Key)]=$entry.Value[1]}}
    return [pscustomobject]@{ExitCode=$script:installExit}
}
function Get-DevourOpenVpnVersionText {param($Path) return [pscustomobject]@{Text='OpenVPN 2.7.5 [git:v2.7.5/b25bb2a8bda814ed] [DCO]';ExitCode=0}}
function Ensure-OpenVpnAdapters {param($TapctlPath) Expect $script:stopped 'Adapter stage before stop';$script:trace+='verified-adapters'}
function Get-DevourPreparedPath {return Join-Path $InstallRoot '.prepared-relocation-v1.json'}
foreach($p in (@($AgentExecutable,$client,$Script:ProvisionerSourcePath,$plan.Installer,$plan.Manifest)+@('devour-install-diagnostics.ps1','devour-user-account.ps1','devour-installer-native.ps1','DevourInstallerNative.dll'|ForEach-Object {Join-Path $root $_}))){[IO.File]::WriteAllText($p,'synthetic; never executable')}
$fixtureSid='S-1-5-21-101-202-303-1002'
$policy=[pscustomobject]@{PolicyText=([ordered]@{allowed=@($fixtureSid);epoch=[uint64]7;known=@($fixtureSid);legacy_sid=$fixtureSid;magic='RBUSER1'}|ConvertTo-Json -Depth 5 -Compress)}
$RegistryPath='HKLM:\SYNTHETIC-OPENVPN-PREFLIGHT'
function Get-ItemProperty {param([string]$LiteralPath,[string]$ErrorAction) Expect ($LiteralPath -ceq $script:RegistryPath) 'Registry read escaped fixture';return [pscustomobject]@{ClientUsersPolicyV1=$script:policy.PolicyText}}
function Assert-DevourPrivilegedExecutable {param([string]$Path,[string]$ExpectedSha256)
    Expect ($Path.StartsWith($script:bin+'\')) 'Intent pin proof escaped fake shared runtime'
    Assert-PinnedOpenVpnFile -Path $Path -ExpectedSha256 $ExpectedSha256 -RetainForUse
    return ,[IO.MemoryStream]::new()
}
$values=[ordered]@{AllowedClientSha256=@{Type='String';Value=('a'*64)};OpenVpnExecutablePath=@{Type='String';Value=(Join-Path $bin 'openvpn.exe')};EnableOpenVpn=@{Type='DWord';Value=1}}
# A complete retained core tuple is required by the real intent authority check.
$values.AllowedClientSid=@{Type='String';Value=$fixtureSid}
$values.AllowedClientSids=@{Type='MultiString';Value=[string[]]@($fixtureSid)}
$values.IdentityDirectory=@{Type='String';Value=(Join-Path $root 'identity')}
$values.EnableWireGuard=@{Type='DWord';Value=1}
$values.WireGuardDllPath=@{Type='String';Value=(Join-Path $root 'wireguard.dll')}
$values.WireGuardDllSha256=@{Type='String';Value=('a'*64)}
$values.OpenVpnExecutableSha256=@{Type='String';Value=('b'*64)}
[IO.File]::WriteAllText($values.WireGuardDllPath.Value,'synthetic; never executable')
$savedFiles=$env:ProgramW6432;$env:ProgramW6432=[Environment]::GetFolderPath('ProgramFiles')
try{
    foreach($shape in @('cold','older','pinned')){
        $script:state=@{};$script:trace=@();$script:candidate='pinned';$script:stopped=$false
        if($shape -ne 'cold'){foreach($entry in $plan.ExpectedRuntime.GetEnumerator()){$state[(Join-Path $bin $entry.Key)]=$(if($shape -eq 'pinned'){$entry.Value[1]}else{'c'*64})}}
        $pending=Get-DevourOpenVpnPreflightState $plan
        Expect (($null -eq $pending) -eq ($shape -eq 'pinned')) ('Wrong state '+$shape)
        $doc=New-DevourPreparedReceipt $values $policy $AgentExecutable ('a'*64) $client -PreflightOnly -PendingOpenVpn $pending -OpenVpnPlan $plan
        Expect ($doc.magic -ceq 'RBPF1' -and $doc.phase -ceq 'Preflight') 'Not isolated preflight purpose'
        [void](Reject {Write-DevourPreparedReceipt $doc} 'RB_CUTOVER_RECEIPT')
        $path=Join-Path $root '.bootstrap-preflight-v1.json';Write-DevourPreparedReceipt $doc -Path $path -PreflightOnly
        $before=[IO.File]::ReadAllBytes($path);$script:stopped=$true
        $runtime=Invoke-DevourOpenVpnPostStopStage $plan
        Expect ($runtime.Sha256 -ceq ('b'*64) -and $trace -contains 'verified-adapters') 'Actual install/postverify did not complete'
        Expect (($trace -contains 'install-msi') -eq ($shape -ne 'pinned')) 'Pinned shared runtime reinstalled'
        $real=New-DevourPreparedReceipt ([ordered]@{AllowedClientSha256=@{Type='String';Value=('a'*64)}}) $policy $AgentExecutable ('a'*64) $client
        Expect ($real.magic -ceq 'RBPREP2' -and -not $real.Contains('openvpn_pending')) 'Pending leaked to publication'
    }
    foreach($candidate in @('missing','wrong')){
        $script:candidate=$candidate;$script:stopped=$false;$script:trace=@()
        [void](Reject {Get-DevourOpenVpnPreflightState $plan})
        Expect (-not$stopped -and $trace -notcontains 'install-msi') 'Bad candidate crossed stop'
    }
    $script:candidate='pinned';$script:state=@{};$RequireExistingOpenVpnRuntime=$true
    [void](Reject {Get-DevourOpenVpnPreflightState $plan} 'RB_OPENVPN_EXISTING_REQUIRED')
    [void](Reject {Invoke-DevourCutoverStage 'RB_CUTOVER_PREFLIGHT' {Get-DevourOpenVpnPreflightState $plan}} 'RB_OPENVPN_EXISTING_REQUIRED')
    Expect (-not$script:stopped -and $trace -notcontains 'install-msi') 'Specific-code refusal crossed mutation boundary'
    $RequireExistingOpenVpnRuntime=$false
    $script:state=@{};$pending=Get-DevourOpenVpnPreflightState $plan
    $stage=New-DevourPreparedReceipt $values $policy $AgentExecutable ('a'*64) $client -PreflightOnly -PendingOpenVpn $pending -OpenVpnPlan $plan
    Write-DevourPreparedReceipt $stage -Path $path -PreflightOnly;$before=[IO.File]::ReadAllBytes($path)
    Write-DevourOpenVpnRecoveryIntent $stage
    $intentBefore=[IO.File]::ReadAllBytes((Get-DevourOpenVpnIntentPath))
    foreach($failure in @('install','verify')){
        $script:state=@{};$script:trace=@();$script:installExit=0;$script:verifyFails=$false;$script:stopped=$true
        if($failure -eq 'install'){$script:installExit=1603}else{$script:verifyFails=$true}
        $e=Reject {Invoke-DevourOpenVpnPostStopStage $plan} $(if($failure -eq 'install'){'RB_OPENVPN_INSTALL_FAILED'}else{'RB_OPENVPN_VERIFY_FAILED'})
        Expect ($e.Exception.Data['OpenVpnAfterStop'] -eq $true) 'Rollback/restart suppression missing'
        Expect ([Linq.Enumerable]::SequenceEqual([byte[]]$before,[byte[]][IO.File]::ReadAllBytes($path))) 'Retained preflight tuple changed on install failure'
        $script:state=@{};$resumed=Read-DevourOpenVpnRecoveryIntent
        Expect ($resumed.magic -ceq 'RBPF1' -and $resumed.openvpn_pending) 'New invocation could not read intent with runtime still absent'
        Expect ([Linq.Enumerable]::SequenceEqual([byte[]]$intentBefore,[byte[]][IO.File]::ReadAllBytes((Get-DevourOpenVpnIntentPath)))) 'Recovery intent changed after failure'
        $script:installExit=0;$script:verifyFails=$false;$script:state=@{};[void](Invoke-DevourOpenVpnPostStopStage $plan)
        Expect ($trace -contains 'verified-adapters') 'Exact-package retry failed'
    }
    # Pending -> verified retirement uses real function, not a Completed latch.
    # The durable complete real receipt replaces intent before Start, so a new
    # invocation after a failure can recover from its own actually-verified pins.
    foreach($name in @('EnableAmneziaWireGuard','EnableHysteria2','EnableXrayReality')){$values[$name]=@{Type='DWord';Value=0}}
    $stage=New-DevourPreparedReceipt $values $policy $AgentExecutable ('a'*64) $client -PreflightOnly -PendingOpenVpn $pending -OpenVpnPlan $plan
    [IO.File]::Delete((Get-DevourOpenVpnIntentPath));Write-DevourOpenVpnRecoveryIntent $stage
    $installedTarget=Join-Path $InstallRoot 'DevourVpnAgent.exe'
    [IO.File]::WriteAllText($installedTarget,'synthetic installed agent; NEVER executable')
    $verified=New-DevourPreparedReceipt $values $policy $installedTarget ('a'*64) $client
    Expect ($stage.agent -cne $verified.agent -and $stage.agent -ceq $stage.source_agent) 'Fixture hid package-source vs installed-target transition'
    Write-DevourPreparedReceipt $verified
    $bad=$verified|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json
    $bad.agent=Join-Path $InstallRoot 'foreign-target.exe'
    [void](Reject {Retire-DevourVerifiedOpenVpnIntent ([pscustomobject]@{Document=$bad})} 'RB_OPENVPN_INTENT')
    Expect ([IO.File]::Exists((Get-DevourOpenVpnIntentPath))) 'Rejected target retired recovery authority'
    Retire-DevourVerifiedOpenVpnIntent ([pscustomobject]@{Document=($verified|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json)})
    Expect (-not [IO.File]::Exists((Get-DevourOpenVpnIntentPath))) 'Verified publication left stale pending package authority'
    # Compare original public receipt and synthetic identity metadata/bytes,
    # not merely the absence of a service-stop trace.
    $identity=Join-Path $root 'identity';[void][IO.Directory]::CreateDirectory($identity);FixtureEvent ('mkdir:'+ $identity)
    $identityFile=Join-Path $identity 'opaque.dpapi';FixtureWriteText $identityFile 'synthetic ciphertext epoch=7 floor=19'
    $original=Join-Path $root '.prepared-relocation-v1.json';FixtureWriteText $original 'original .48 authenticated receipt'
    function Metadata([string]$p){$i=Microsoft.PowerShell.Management\Get-Item -LiteralPath $p;return @($i.CreationTimeUtc.Ticks,$i.LastWriteTimeUtc.Ticks,[int]$i.Attributes,$i.Length,([Convert]::ToBase64String([IO.File]::ReadAllBytes($p)))) -join '|'}
    $identityBefore=Metadata $identityFile;$originalBefore=Metadata $original;$candidateBefore=Metadata $path
    Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;using System.Text;using Microsoft.Win32.SafeHandles;
public static class RefusalSnapshotNative {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]static extern SafeFileHandle CreateFileW(string p,uint a,uint s,IntPtr sa,uint c,uint f,IntPtr t);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder b,uint n,uint f);
 public static string Final(string p){using(var h=CreateFileW(p,0x80,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){var b=new StringBuilder(32768);uint n=GetFinalPathNameByHandleW(h,b,32768,0);if(h.IsInvalid||n==0||n>=32768)throw new Exception("snapshot final path unavailable");return b.ToString();}}
}
'@
    function DirectoryStamp([string]$p){
        FixtureEvent ('snapshot-begin:'+ $p)
        Initialize-DevourPrivilegedPathNative;$i=Microsoft.PowerShell.Management\Get-Item -LiteralPath $p
        $children=@(Get-ChildItem -LiteralPath $p -Force|Sort-Object Name|ForEach-Object {
            $final=[RefusalSnapshotNative]::Final($_.FullName);$id=[DevourPrivilegedPathNative]::ObjectIdentity($_.FullName,$_.PSIsContainer)
            # Get-ChildItem caches enumeration metadata. Sample current metadata
            # after our observation handles close, rather than mixing that old
            # enumeration with new handle observations. No tolerance/field skip.
            $_.Refresh()
            [pscustomobject]@{Name=$_.Name;FullPath=$_.FullName;FinalPath=$final;Id=$id;Created=$_.CreationTimeUtc.Ticks;Write=$_.LastWriteTimeUtc.Ticks;Access=$_.LastAccessTimeUtc.Ticks;Attributes=[int]$_.Attributes;Owner=(Get-Acl -LiteralPath $_.FullName).Owner;Dacl=(Get-Acl -LiteralPath $_.FullName).Sddl}
        })
        $i.Refresh();FixtureEvent ('snapshot-observation-handles-closed:'+ $p)
        # WinPS 5.1 JSON Date serialization rounds to milliseconds. Preserve the
        # exact 100ns timestamps too, so a mismatch remains diagnosable.
        return [pscustomobject]@{Id=[DevourPrivilegedPathNative]::DirectoryIdentity($p);FinalPath=[RefusalSnapshotNative]::Final($p);Write=$i.LastWriteTimeUtc;WriteTicks=$i.LastWriteTimeUtc.Ticks;Created=$i.CreationTimeUtc;CreatedTicks=$i.CreationTimeUtc.Ticks;Access=$i.LastAccessTimeUtc;AccessTicks=$i.LastAccessTimeUtc.Ticks;Owner=(Get-Acl -LiteralPath $p).Owner;Dacl=(Get-Acl -LiteralPath $p).Sddl;Children=(@($children|ForEach-Object {$_.Name+'|'+$_.Write}) -join '|');FullChildren=$children}
    }
    $rootStamp=DirectoryStamp $root;$identityStamp=DirectoryStamp $identity
    [void](Reject {Invoke-DevourPreflightAttempt {
        $scratch=Get-DevourPreflightPath
        Write-DevourPreparedReceipt $stage -Path $scratch -PreflightOnly
        throw (New-DevourInstallException -Code 'RB_PREFLIGHT_BOOTSTRAP')
    }} 'RB_PREFLIGHT_BOOTSTRAP')
    Expect ((Metadata $identityFile) -ceq $identityBefore -and (Metadata $original) -ceq $originalBefore -and (Metadata $path) -ceq $candidateBefore) 'Refusal mutated original file/metadata identity'
    $afterRoot=DirectoryStamp $root;$afterIdentity=DirectoryStamp $identity
    $checks=@(
        [pscustomobject]@{Name='root identity';Pass=($afterRoot.Id -ceq $rootStamp.Id)},
        [pscustomobject]@{Name='root children';Pass=($afterRoot.Children -ceq $rootStamp.Children)},
        [pscustomobject]@{Name='root write timestamp';Pass=($afterRoot.Write -eq $rootStamp.Write)},
        [pscustomobject]@{Name='identity identity';Pass=($afterIdentity.Id -ceq $identityStamp.Id)},
        [pscustomobject]@{Name='identity children';Pass=($afterIdentity.Children -ceq $identityStamp.Children)},
        [pscustomobject]@{Name='identity write timestamp';Pass=($afterIdentity.Write -eq $identityStamp.Write)})
    foreach($check in $checks){Write-Output ('REFUSAL_COMPARISON '+$check.Name+' '+$check.Pass)}
    if(@($checks|Where-Object {-not $_.Pass}).Count){
        $snapshot=[ordered]@{BeforeRoot=$rootStamp;AfterRoot=$afterRoot;BeforeIdentity=$identityStamp;AfterIdentity=$afterIdentity;Comparisons=$checks;FixtureWritesAndCloses=$script:FixtureEvents.ToArray()}
        $evidence=Join-Path $env:TEMP ('refusal-metadata-mismatch-'+[Guid]::NewGuid().ToString('N')+'.json')
        [IO.File]::WriteAllText($evidence,($snapshot|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
        Write-Output ('REFUSAL_MISMATCH_EVIDENCE '+$evidence)
        Write-Output ($snapshot|ConvertTo-Json -Depth 12 -Compress)
    }
    foreach($check in $checks){Expect $check.Pass ('Refusal changed original directory identity/metadata: '+$check.Name)}
    Expect (@(Get-ChildItem -LiteralPath $root -Filter '.bootstrap-preflight-v1.*.json').Count -eq 0) 'Refusal left attempt scratch'
    Expect (@(Get-ChildItem -LiteralPath $script:scratchBase -Force).Count -eq 0) 'Attempt scratch directory retained'
    [void](Reject {Invoke-DevourPreflightAttempt {
        Write-DevourPreparedReceipt $stage -Path (Get-DevourPreflightPath) -PreflightOnly
        FixtureWriteText $identityFile 'concurrent synthetic service-owned ciphertext epoch=8 floor=20'
        throw (New-DevourInstallException -Code 'RB_PREFLIGHT_BOOTSTRAP')
    }} 'RB_PREFLIGHT_BOOTSTRAP')
    Expect ([IO.File]::ReadAllText($identityFile) -ceq 'concurrent synthetic service-owned ciphertext epoch=8 floor=20') 'Refusal undid concurrent service data'
    Expect ((Metadata $original) -ceq $originalBefore -and (Metadata $path) -ceq $candidateBefore) 'Concurrent refusal changed authority'
    # Now exercise the REAL adapter preflight with injected Microsoft inventory;
    # the earlier stub isolated installation faults, it is not adapter evidence.
    $OpenVpnInterfaceAlias='DevourOpenVPN';$OpenVpnLanInterfaceAlias='DevourOpenVPNLAN'
    $adapterRows=@();$ownedGuids=@{};$dhcp=$true
    function Get-NetAdapter {param([switch]$IncludeHidden,[string]$ErrorAction) return $script:adapterRows}
    function Get-OwnedOpenVpnAdapterGuid {param([string]$InterfaceAlias) return $script:ownedGuids[$InterfaceAlias]}
    function Get-OpenVpnAdapterDriverContract {param([string]$InterfaceAlias) return @{ComponentId=$(if($InterfaceAlias -ceq 'DevourOpenVPN'){'ovpn-dco'}else{'tap0901'});HardwareIds=$(if($InterfaceAlias -ceq 'DevourOpenVPN'){@('ovpn-dco')}else{@('root\tap0901','tap0901')});DriverVersion='2.8.3.0'}}
    function Assert-OpenVpnLanDhcp {param($InterfaceAlias,$OwnedGuid) if(-not$script:dhcp){throw (New-DevourInstallException -Code 'RB_OPENVPN_ADAPTER_REFUSED')}}
    $definition=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-DevourOpenVpnAdaptersPreflight'},$false)
    . ([scriptblock]::Create($definition.Extent.Text))
    Expect (-not(Test-DevourOpenVpnAdaptersPreflight)) 'Cold adapters falsely ready'
    $guid1=[Guid]'00112233-4455-6677-8899-aabbccddeeff';$guid2=[Guid]'10213243-5465-7687-98a9-bacbdcedfe0f'
    $ownedGuids=@{DevourOpenVPN=$guid1.ToString('B').ToUpperInvariant();DevourOpenVPNLAN=$guid2.ToString('B').ToUpperInvariant()}
    $adapterRows=@([pscustomobject]@{Name='DevourOpenVPN';InterfaceGuid=$guid1.ToString('B').ToUpperInvariant();ComponentID='ovpn-dco';DriverVersionString='2.8.3.0'},[pscustomobject]@{Name='DevourOpenVPNLAN';InterfaceGuid=$guid2.ToString('B').ToUpperInvariant();ComponentID='root\tap0901';DriverVersionString='2.8.3.0'})
    Expect (Test-DevourOpenVpnAdaptersPreflight) 'Exact owned pinned adapters refused'
    $adapterRows[0].DriverVersionString='2.7.0.0';Expect (-not(Test-DevourOpenVpnAdaptersPreflight)) 'Older owned driver falsely ready'
    $adapterRows[0].DriverVersionString='2.8.3.0'
    foreach($bad in @('foreign','duplicate','wrong-hardware','dhcp')){
        $prior=[hashtable]$ownedGuids.Clone();$component=$adapterRows[0].ComponentID
        if($bad -ceq 'foreign'){$ownedGuids.Remove('DevourOpenVPN')}
        if($bad -ceq 'duplicate'){$ownedGuids.DevourOpenVPNLAN=$ownedGuids.DevourOpenVPN}
        if($bad -ceq 'wrong-hardware'){$adapterRows[0].ComponentID='foreign-driver'}
        if($bad -ceq 'dhcp'){$dhcp=$false}
        [void](Reject {Invoke-DevourCutoverStage 'RB_CUTOVER_PREFLIGHT' {Test-DevourOpenVpnAdaptersPreflight}} 'RB_OPENVPN_ADAPTER_REFUSED')
        $ownedGuids=$prior;$adapterRows[0].ComponentID=$component;$dhcp=$true
    }
    Write-Host 'OpenVPN cold/older/pinned, candidate refusals, post-stop failure/retry, publication-purpose isolation PASS (actual functions; fake OS only).'
}finally{$env:ProgramW6432=$savedFiles}
