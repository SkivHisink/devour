[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SourceDirectory,
    [Parameter(Mandatory=$true)][string]$BaselineDirectory,
    [ValidateSet('all','default-equivalence','dual-role')][string]$Selector='all'
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop

function Expect([bool]$Condition,[string]$Message){if(-not $Condition){throw $Message}}
function Get-FunctionSource([string]$Path,[string]$Name){
    $tokens=$null;$errors=$null
    $tree=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
    Expect ($errors.Count -eq 0) ('Parse failure: '+$Path)
    $node=$tree.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Name},$false)
    Expect ($null -ne $node) ('Missing real production function '+$Name)
    return $node.Extent.Text
}
function Canonical-Value($Value){
    if($null -eq $Value){return 'null'}
    if($Value -is [Collections.IDictionary]){
        $items=@();foreach($key in @($Value.Keys|Sort-Object)){$items+=((ConvertTo-Json -InputObject ([string]$key) -Compress)+':'+(Canonical-Value $Value[$key]))}
        return '{'+($items -join ',')+'}'
    }
    if($Value -is [pscustomobject]){
        $items=@();foreach($key in @($Value.PSObject.Properties.Name|Sort-Object)){$items+=((ConvertTo-Json -InputObject ([string]$key) -Compress)+':'+(Canonical-Value $Value.$key))}
        return '{'+($items -join ',')+'}'
    }
    if($Value -is [Collections.IEnumerable] -and $Value -isnot [string]){
        $items=@();foreach($entry in $Value){$items+=Canonical-Value $entry};return '['+($items -join ',')+']'
    }
    return ConvertTo-Json -InputObject $Value -Compress
}
function Test-PublicationFixture([string]$Definition,[int]$Mask){
    & {
        param($Definition,$Mask)
        . ([scriptblock]::Create($Definition))
        $PipeName='\\.\pipe\TEST-ONLY'
        $clientUsersPolicy=[pscustomobject]@{LegacySid='S-1-5-21-1-2-3-1001';AllowedSids=[string[]]@('S-1-5-21-1-2-3-1001')}
        $script:IndividualUserProofsText='{"magic":"RBUACCT1","sids":[]}'
        $clientHash='a'*64;$identityDirectory='C:\Synthetic Fixture\agent\identity'
        $AdapterName='Devour';$guidBytes=[byte[]](0..15)
        $PrimaryProbeHost='primary.invalid';$PrimaryProbePath='/primary';$SecondaryProbeHost='secondary.invalid';$SecondaryProbePath='/secondary'
        $EnableAmneziaWireGuard=[Management.Automation.SwitchParameter]::new([bool]($Mask-band 1))
        $EnableHysteria2=[Management.Automation.SwitchParameter]::new([bool]($Mask-band 2))
        $EnableXrayReality=[Management.Automation.SwitchParameter]::new([bool]($Mask-band 4))
        $EnableOpenVpn=[Management.Automation.SwitchParameter]::new([bool]($Mask-band 8))
        $OpenVpnInterfaceAlias='DevourOpenVPN';$OpenVpnLanInterfaceAlias='DevourOpenVPNLAN'
        function Get-DevourOptionalEngineUnavailableReason([string]$Component){return ''}
        function Invoke-DevourOptionalOpenVpnAction {param($Stage,$Action) return [pscustomobject]@{Succeeded=$true;Value=(& $Action)}}
        function Get-OwnedOpenVpnAdapterGuid([string]$InterfaceAlias){if($InterfaceAlias -ceq 'DevourOpenVPN'){return '11111111-1111-4111-8111-111111111111'};return '22222222-2222-4222-8222-222222222222'}
        function Get-OpenVpnOwnershipValueName([string]$InterfaceAlias){return $InterfaceAlias+'Guid'}
        $library=@{Path='C:\Synthetic Fixture\wireguard.dll';Sha256='b'*64}
        $awg=@{Path='C:\Synthetic Fixture\tunnel.dll';Sha256='c'*64;WintunPath='C:\Synthetic Fixture\wintun.dll';WintunSha256='d'*64}
        $hy=@{Path='C:\Synthetic Fixture\hysteria.exe';Sha256='e'*64}
        $xr=@{Path='C:\Synthetic Fixture\xray.exe';Sha256='f'*64;WintunPath='C:\Synthetic Fixture\xray-wintun.dll';WintunSha256='1'*64}
        $ov=@{Path='C:\Synthetic Fixture\openvpn.exe';Sha256='2'*64;LibCryptoSha256='3'*64;LibSslSha256='4'*64;Pkcs11Sha256='5'*64;VcRuntimeSha256='6'*64}
        $values=New-DevourPublicationValues $library $awg $hy $xr $ov
        Expect (-not $values.Contains('AgentCallerTrustV1')) 'Default GUI-only publication emitted optional trust.'
        return Canonical-Value $values
    } $Definition $Mask
}
function Test-PackageFixture([string]$Definition){
    & {
        param($Definition)
        . ([scriptblock]::Create($Definition))
        function Assert-DevourLocalPath {param($Path,$Directory) return $Path}
        function Get-DevourPackageFile {param($Root,$RelativePath) return Join-Path $Root $RelativePath}
        function Get-Item {param($LiteralPath,[switch]$Force) return [pscustomobject]@{Length=1024}}
        function Get-DevourPackageFileHash {param($LiteralPath,$Algorithm) return [pscustomobject]@{Hash=('a'*64)}}
        function Get-Content {param($LiteralPath,[switch]$Raw,$Encoding)
            return '{"schema":"devour.client-public-configuration.v4","platform":"windows","architecture":"AMD64","localAgentProtocol":6,"CLIENT_LIFECYCLE":true,"PRODUCTION_RUNTIME":true,"agentRelativePath":"bin/devour-vpn-agent.exe","agentExpectedSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","apiDiscovery":"access-key-v2","apiOrigins":[],"windowsAgent":{"adapterGuid":"11111111-1111-4111-8111-111111111111","expectedServiceSid":"S-1-5-18","pipeName":"\\\\.\\pipe\\Devour.VpnAgent.v1"}}'
        }
        $result=Read-DevourInstallPackage 'C:\Synthetic Fixture\Package'
        Expect (-not $result.Arguments.ContainsKey('RuntimeExecutable')) 'Default package opted into daemon trust.'
        return Canonical-Value $result
    } $Definition
}
function Test-ElevationFixture([string]$Definition,[int]$Mask){
    & {
        param($Definition,$Mask)
        . ([scriptblock]::Create($Definition))
        $InstallAttemptId='fixture-attempt'
        return New-DevourElevationCommand "C:\Synthetic Fixture\O'Neil\install-devour.ps1" 'C:\Synthetic Fixture\Package' 'S-1-5-21-1-2-3-1001' ([bool]($Mask-band 1)) ([bool]($Mask-band 2)) ([bool]($Mask-band 4)) '' ([bool]($Mask-band 8)) ([bool]($Mask-band 16))
    } $Definition $Mask
}
function Test-ForwardFixture([string]$Definition,[bool]$Resume){
    & {
        param($Definition,$Resume)
        . ([scriptblock]::Create($Definition))
        $InstallAttemptId='fixture-attempt'
        $package=[pscustomobject]@{Arguments=@{AgentExecutable='C:\Synthetic Fixture\agent.exe';ClientExecutable='C:\Synthetic Fixture\gui.exe'};Provision={
            param([string]$AgentExecutable,[string]$ClientExecutable,[string]$ClientSid,[string]$InstallAttemptId,[switch]$TryResumePreparedOnly)
            $script:ForwardedFixtureArguments=@{};foreach($key in $PSBoundParameters.Keys){$script:ForwardedFixtureArguments[$key]=$PSBoundParameters[$key]}
            [pscustomobject]@{PreparedResume=$true}
        }}
        if($Resume){$null=Try-DevourPreparedPackageResume $package 'S-1-5-21-1-2-3-1001'}
        else{$null=Invoke-DevourProvision $package 'S-1-5-21-1-2-3-1001'}
        return Canonical-Value $script:ForwardedFixtureArguments
    } $Definition $Resume
}
function Text-Sha256([string]$Text){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))-replace '-','').ToLowerInvariant()}
    finally{$sha.Dispose()}
}
function Test-ActualTrustReceipt([string]$Provision){
    & {
        param($Provision)
        . ([scriptblock]::Create((Get-FunctionSource $Provision 'New-DevourPreparedReceipt')))
        $parent=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
        $fixture=Join-Path $parent ('devour-a8-trust-'+[Guid]::NewGuid().ToString('N'))
        Expect ($fixture.StartsWith($parent,[StringComparison]::OrdinalIgnoreCase)) 'Fixture root escaped task TEMP.'
        [void][IO.Directory]::CreateDirectory($fixture)
        $InstallRoot=Join-Path $fixture 'agent';[void][IO.Directory]::CreateDirectory($InstallRoot)
        $AgentExecutable=Join-Path $InstallRoot 'DevourVpnAgent.exe';$ClientExecutable=Join-Path $fixture 'Devour.exe';$daemon=Join-Path $fixture 'devour-clientd.exe'
        $Script:ProvisionerSourcePath=Join-Path $fixture 'provision-agent.ps1';$runtimeFiles=@()
        $script:TestTrustHeld=[Collections.Generic.List[IDisposable]]::new();$script:TestTrustObserved=[Collections.Generic.List[string]]::new()
        function Fixture-Path([string]$Path){$full=[IO.Path]::GetFullPath($Path);Expect ($full.StartsWith($fixture+'\',[StringComparison]::OrdinalIgnoreCase)) 'Receipt observation escaped synthetic root.';return $full}
        function Get-FileHash {param([Alias('Path')][string]$LiteralPath,[string]$Algorithm='SHA256')
            $stream=[IO.File]::OpenRead((Fixture-Path $LiteralPath));$sha=[Security.Cryptography.SHA256]::Create()
            try{return [pscustomobject]@{Hash=([BitConverter]::ToString($sha.ComputeHash($stream))-replace '-','')}}finally{$sha.Dispose();$stream.Dispose()}
        }
        function Retain-DevourPrivilegedInput {param([string]$Path)
            $full=Fixture-Path $Path;$script:TestTrustObserved.Add($full)
            $script:TestTrustHeld.Add([IO.FileStream]::new($full,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
        }
        function Get-DevourInstallerDependencyPath([string]$Leaf){return Join-Path $fixture $Leaf}
        function Get-DevourOptionalEnginePinComponent([string]$Path){return ''}
        function Test-DevourOpenVpnRuntimePinPath([string]$Path){return $false}
        try{
            foreach($path in @($AgentExecutable,$ClientExecutable,$daemon,$Script:ProvisionerSourcePath)){
                [IO.File]::WriteAllText($path,'synthetic bytes; never executed '+[IO.Path]::GetFileName($path))
            }
            foreach($leaf in @('devour-install-diagnostics.ps1','devour-user-account.ps1','devour-installer-native.ps1','DevourInstallerNative.dll')){[IO.File]::WriteAllText((Join-Path $fixture $leaf),'synthetic dependency; never loaded '+$leaf)}
            $clientHash=(Get-FileHash $ClientExecutable).Hash.ToLowerInvariant();$agentHash=(Get-FileHash $AgentExecutable).Hash.ToLowerInvariant();$daemonHash=(Get-FileHash $daemon).Hash.ToLowerInvariant()
            $trust=New-DevourAgentCallerTrust $daemon $daemonHash 1 $ClientExecutable $clientHash $AgentExecutable $agentHash
            $values=[ordered]@{AllowedClientSha256=@{Type='String';Value=$clientHash};AgentCallerTrustV1=@{Type='String';Value=$trust}}
            $policy=[pscustomobject]@{PolicyText='synthetic policy'}
            $receipt=New-DevourPreparedReceipt $values $policy $AgentExecutable $agentHash $ClientExecutable
            Expect ($receipt.values.AgentCallerTrustV1.value -ceq $trust -and $receipt.pins[$daemon] -ceq $daemonHash) 'Actual prepared writer did not retain exact daemon final bytes.'
            Expect ($script:TestTrustObserved.Contains($daemon)) 'Actual prepared writer did not hold daemon input.'
            foreach($held in $script:TestTrustHeld){$held.Dispose()};$script:TestTrustHeld.Clear()
            [IO.File]::WriteAllText($daemon,'changed daemon bytes')
            $refused=$false;try{$null=New-DevourPreparedReceipt $values $policy $AgentExecutable $agentHash $ClientExecutable}catch{$refused=$true};Expect $refused 'Actual prepared writer accepted changed daemon bytes.'
            foreach($held in $script:TestTrustHeld){$held.Dispose()};$script:TestTrustHeld.Clear()
            [IO.File]::WriteAllText($daemon,'synthetic bytes; never executed '+[IO.Path]::GetFileName($daemon))
            $sourceAgent=Join-Path $fixture 'source-agent.exe';[IO.File]::WriteAllText($sourceAgent,'candidate final bytes; never executed')
            $AgentExecutable=$sourceAgent;$candidateHash=(Get-FileHash $sourceAgent).Hash.ToLowerInvariant()
            $future=Join-Path $InstallRoot 'DevourVpnAgent.exe';[IO.File]::Delete($future)
            $values.AgentCallerTrustV1.Value=New-DevourAgentCallerTrust $daemon $daemonHash 1 $ClientExecutable $clientHash $future $candidateHash
            $preflight=New-DevourPreparedReceipt $values $policy $sourceAgent $candidateHash $ClientExecutable -PreflightOnly
            Expect ($preflight.magic -ceq 'RBPF1' -and $preflight.pins[$sourceAgent] -ceq $candidateHash -and -not [IO.File]::Exists($future)) 'Preflight required/mutated future service instead of authenticating exact candidate source bytes.'
            return [ordered]@{case='actual-prepared-writer-final-byte-and-preflight';created=1;changedDaemonRefused=1;futureServiceSourceBinding=1;result='PASS'}
        }finally{
            foreach($held in $script:TestTrustHeld){$held.Dispose()};$script:TestTrustHeld.Clear()
            Expect ($fixture.StartsWith($parent,[StringComparison]::OrdinalIgnoreCase) -and [IO.Path]::GetFileName($fixture).StartsWith('devour-a8-trust-')) 'Cleanup target escaped task fixture.'
            [IO.Directory]::Delete($fixture,$true)
        }
    } $Provision
}
function Test-ActualTrustPublication([string]$Provision,[string]$OldTrust,[string]$NewTrust){
    & {
        param($Provision,$OldTrust,$NewTrust)
        foreach($name in @('Publish-DevourPreparedTuple','Test-DevourPublishedRegistryValue','Restore-RegistrySnapshot','Undo-LiveTransaction')){. ([scriptblock]::Create((Get-FunctionSource $Provision $name)))}
        $coordinator=Get-FunctionSource $Provision 'Invoke-DevourProvisioningCoordinator'
        $tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseInput($coordinator,[ref]$tokens,[ref]$errors)
        $catch=$tree.Find({param($n)$n -is [Management.Automation.Language.CatchClauseAst] -and $n.Extent.Text.Contains('$r11Caught66=(Initialize-DevourPrimaryFailure -Failure $_)')},$true)
        Expect ($null -ne $catch) 'Actual provisioning coordinator rollback catch missing.'
        $body=$catch.Body.Extent.Text;$rollback=[scriptblock]::Create($body.Substring(1,$body.Length-2))
        $RegistryPath='INERT:\a8-test-only';$ServiceName='TEST-ONLY-NOT-A-SERVICE';$AmneziaWireGuardReserveServiceName='TEST-ONLY-NO-RESERVE'
        $InstallRoot='C:\Synthetic Fixture';$script:FakeFiles=@{};$script:FakeEvents=[Collections.Generic.List[string]]::new()
        $script:FakeRollbackMode=$false;$script:FakeCleanupDone=$false;$script:FakeServiceRestores=0
        $DeferTransactionCommit=$false;$Script:PreparedPackageUpgrade=$null;$Script:PreparedPackageUpgradePublished=$false;$Script:SharedOpenVpnCutoverEntered=$false;$Script:NamespacePlan=[pscustomobject]@{LegacyPending=$false}
        $Script:PrivilegedPathHandles=[Collections.Generic.List[IDisposable]]::new()
        $script:FakeRegistry=@{};$script:FakeTrustWrites=0;$script:FakeFailTrustWrite=$false;$script:FakeStopped=$true;$script:FakeStartCalls=0
        function Backup-DevourProtectionSnapshot {}
        function Set-DevourPublicAgentImageAccess {param($AgentTarget,$AgentHash,$AllowedSids)}
        function Invoke-DevourCutoverStage {param($Stage,$Action) & $Action}
        function Test-Path {param([Alias('Path')][string]$LiteralPath,$PathType)
            if($LiteralPath -ceq $RegistryPath){return $true};Expect ($LiteralPath.StartsWith($InstallRoot+'\')) 'Observation escaped fake files/registry.';return $script:FakeFiles.ContainsKey($LiteralPath)
        }
        function Set-Acl {param($LiteralPath,$AclObject)
            Expect ($LiteralPath -ceq $RegistryPath -or $script:FakeFiles.ContainsKey($LiteralPath)) 'ACL command escaped fake files/registry.'
        }
        function Remove-ItemProperty {param([Alias('Path')][string]$LiteralPath,$Name,$ErrorAction) Expect ($LiteralPath -ceq $RegistryPath) 'Removal escaped fake registry.';$script:FakeRegistry.Remove($Name)}
        function New-ItemProperty {param([Alias('Path')][string]$LiteralPath,[string]$Name,[string]$PropertyType,$Value,[switch]$Force)
            Expect ($LiteralPath -ceq $RegistryPath) 'Publication escaped fake registry.'
            if($script:FakeRollbackMode){Expect ($script:FakeStopped -and $script:FakeCleanupDone) 'Registry rollback preceded stop/independent cleanup.';$script:FakeEvents.Add('restore-registry:'+ $Name)}
            if($Name -ceq 'AgentCallerTrustV1'){
                $script:FakeTrustWrites++
                $null=ConvertFrom-DevourAgentCallerTrust ([string]$Value)
                if($script:FakeFailTrustWrite -and -not $script:FakeRollbackMode){$script:FakeEvents.Add('failed-trust-write');throw 'fixture atomic trust write refused before publication'}
            }
            $script:FakeRegistry[$Name]=$Value
        }
        function Set-RestrictedRegistryAcl {param($Path)}
        function Get-RegistrySnapshot {
            $values=[ordered]@{}
            foreach($name in $script:FakeRegistry.Keys){$values[$name]=@{Kind='String';Value=$script:FakeRegistry[$name]}}
            return [pscustomobject]@{Existed=$true;Values=$values}
        }
        function Assert-DevourPrivilegedExecutable {param($Path,$ExpectedSha256)
            if($script:FakeFiles.ContainsKey($Path)){Expect ((Text-Sha256 $script:FakeFiles[$Path]) -ceq $ExpectedSha256) 'Synthetic final service bytes mismatch.'}
            return ,[IO.MemoryStream]::new()
        }
        function Invoke-DevourPreparedHistory {param($AgentTarget)}
        function Set-DevourOwnedServiceRegistration {param($AgentTarget)}
        function Set-Service {param($Name,$StartupType,$ErrorAction) Expect ($Name -ceq $ServiceName) 'SCM call escaped fake boundary.'}
        function Start-DevourPreparedAgent {$script:FakeStartCalls++;$script:FakeStopped=$false;$script:FakeEvents.Add('candidate-start')}
        function Assert-DevourPublishedAgentAdmission {param($Values,$Policy,$AgentTarget,$AgentHash)}
        function Get-Service {param($Name,$ErrorAction) if($Name -ceq $AmneziaWireGuardReserveServiceName){return $null};Expect ($Name -ceq $ServiceName) 'SCM query escaped fake boundary.';return [pscustomobject]@{Status='Running'}}
        function Get-Item {param($LiteralPath)
            Expect ($LiteralPath -ceq $RegistryPath) 'Snapshot escaped fake registry.'
            $key=[pscustomobject]@{};$key|Add-Member ScriptMethod GetValueNames {return @($script:FakeRegistry.Keys)};return $key
        }
        function Get-FileHash {param($LiteralPath,$Algorithm) Expect ($script:FakeFiles.ContainsKey($LiteralPath)) 'Rollback hash escaped fake files.';return [pscustomobject]@{Hash=(Text-Sha256 $script:FakeFiles[$LiteralPath])}}
        function Get-Acl {param($LiteralPath) Expect ($script:FakeFiles.ContainsKey($LiteralPath)) 'Rollback ACL escaped fake files.';return [pscustomobject]@{Sddl='synthetic-same-acl'}}
        function Copy-DevourProtectedFile {param($Source,$Destination)
            Expect ($script:FakeStopped -and $script:FakeCleanupDone) 'Old file/receipt restoration preceded stop/independent cleanup.'
            Expect ($script:FakeFiles.ContainsKey($Source) -and $script:FakeFiles.ContainsKey($Destination)) 'Rollback copy escaped fake files.'
            $script:FakeFiles[$Destination]=$script:FakeFiles[$Source];$script:FakeEvents.Add('restore-file:'+ $Destination)
        }
        function Wait-DevourPendingNativeCommands {$script:FakeEvents.Add('wait-native')}
        function Stop-DevourServicesAndWait {param($Root) Expect ($Root -ceq $InstallRoot) 'Rollback Stop escaped synthetic service.';$script:FakeEvents.Add('stop');$script:FakeStopped=$true;$script:FakeRollbackMode=$true}
        function Invoke-DevourFailedInstallSafetyCleanup {param($Failure)
            Expect $script:FakeStopped 'Actual undo omitted Stop before independent cleanup.';$script:FakeEvents.Add('independent-cleanup');$script:FakeCleanupDone=$true
            return [pscustomobject]@{Stopped=$script:FakeStopped;Succeeded=$true}
        }
        function Restore-DevourProtectionSnapshot {param($Transaction)}
        function Initialize-DevourPrimaryFailure {param($Failure,[switch]$Primary) return $Failure}
        function Get-DevourInstallFailure {param($Failure) return [pscustomobject]@{Code='RB_PROVISION_FAILED'}}
        function Get-DevourPrimaryOrigin {param($Failure) if($Failure -is [Exception]){return $Failure};return $Failure.Exception}
        function New-DevourInstallException {param($SourceFailure,$RollbackResult,$SecondaryResult,$ContextMessage) $error=[IO.IOException]::new($ContextMessage);$error.Data['RollbackResult']=$RollbackResult;return $error}
        function Throw-DevourPrimaryFailure {param($Primary,$Secondary,$Result) if($Secondary){throw $Secondary};throw $Primary}
        function Restore-AgentServices {param($PreviousServices)
            Expect ($script:FakeStopped -and $script:FakeCleanupDone) 'Previous service restore preceded Stop/cleanup.'
            foreach($record in $script:FakeOldFileBytes.GetEnumerator()){Expect ($script:FakeFiles[$record.Key] -ceq $record.Value) 'Previous service restore preceded exact GUI/service/receipt bytes.'}
            Expect ((Canonical-Value $script:FakeRegistry) -ceq $script:FakeOldRegistryBytes) 'Previous service restore preceded exact old registry tuple.'
            $script:FakeEvents.Add('previous-service-restore');$script:FakeServiceRestores++
        }
        $policy=[pscustomobject]@{AllowedSids=@('S-1-5-21-1-2-3-1001');PolicyText='synthetic'}
        $values=[ordered]@{AllowedClientSha256=@{Type='String';Value=('a'*64)};AgentCallerTrustV1=@{Type='String';Value=$NewTrust}}
        $script:FakeRegistry['AgentCallerTrustV1']=$OldTrust;$script:FakeFailTrustWrite=$true
        $refused=$false;try{Publish-DevourPreparedTuple $values $policy 'C:\Synthetic Fixture\agent.exe' ('b'*64)}catch{$refused=$true}
        Expect ($refused -and $script:FakeRegistry.AgentCallerTrustV1 -ceq $OldTrust -and $script:FakeStartCalls -eq 0 -and $script:FakeTrustWrites -eq 1) 'Failed actual trust write changed prior epoch or started service.'
        $script:FakeFailTrustWrite=$false;$script:FakeTrustWrites=0
        Publish-DevourPreparedTuple $values $policy 'C:\Synthetic Fixture\agent.exe' ('b'*64)
        Expect ($script:FakeRegistry.AgentCallerTrustV1 -ceq $NewTrust -and $script:FakeTrustWrites -eq 1) 'Actual publication did not replace complete trust in one value write.'
        $agent=Join-Path $InstallRoot 'DevourVpnAgent.exe';$gui=Join-Path $InstallRoot 'Devour.exe';$receipt=Join-Path $InstallRoot '.prepared-relocation-v1.json'
        $script:FakeOldFileBytes=@{};$script:FakeOldFileBytes[$agent]='OLD exact synthetic service bytes';$script:FakeOldFileBytes[$gui]='OLD exact synthetic GUI bytes';$script:FakeOldFileBytes[$receipt]='OLD retained protected prepared receipt bytes'
        $daemon=Join-Path $InstallRoot 'devour-clientd.exe'
        $OldTrust=New-DevourAgentCallerTrust $daemon (Text-Sha256 'OLD synthetic daemon bytes') 1 $gui (Text-Sha256 $script:FakeOldFileBytes[$gui]) $agent (Text-Sha256 $script:FakeOldFileBytes[$agent])
        $NewTrust=New-DevourAgentCallerTrust $daemon (Text-Sha256 'NEW synthetic daemon bytes') 2 $gui (Text-Sha256 ('NEW candidate '+$gui)) $agent (Text-Sha256 ('NEW candidate '+$agent))
        $values.AllowedClientSha256.Value=Text-Sha256 ('NEW candidate '+$gui);$values.AgentCallerTrustV1.Value=$NewTrust
        $oldTuple=@{AllowedClientSha256=(Text-Sha256 $script:FakeOldFileBytes[$gui]);AgentCallerTrustV1=$OldTrust;ClientUsersPolicyV1='synthetic';IdentityDirectory=(Join-Path $InstallRoot 'identity')}
        $script:FakeOldRegistryBytes=Canonical-Value $oldTuple
        $snapshotValues=[ordered]@{};foreach($key in $oldTuple.Keys){$snapshotValues[$key]=@{Kind='String';Value=$oldTuple[$key]}}
        $snapshot=[pscustomobject]@{Existed=$true;Values=$snapshotValues}
        foreach($afterPublication in @($false,$true)){
            $script:FakeEvents.Clear();$script:FakeCleanupDone=$false;$script:FakeRollbackMode=$false;$script:FakeStopped=$false;$script:FakeFailTrustWrite=-not $afterPublication;$script:FakeStartCalls=0;$script:FakeServiceRestores=0
            $script:FakeRegistry=@{};foreach($key in $oldTuple.Keys){$script:FakeRegistry[$key]=$oldTuple[$key]}
            $files=[Collections.Generic.List[object]]::new()
            # All files here are synthetic transaction-owned members. The real
            # public ProgramFiles GUI is restored by Windows Installer, whose
            # lifecycle/ordering acceptance remains a separate lab-only gate.
            foreach($path in $script:FakeOldFileBytes.Keys){$backup=$path+'.old';$script:FakeFiles[$backup]=$script:FakeOldFileBytes[$path];$script:FakeFiles[$path]='NEW candidate '+$path;$files.Add([pscustomobject]@{Path=$path;Backup=$backup;Existed=$true;Sddl='synthetic-same-acl'})}
            $script:LiveTransaction=[pscustomobject]@{Files=$files;Registry=$snapshot;BackupDirectory=''}
            $previousServices=[pscustomobject]@{AgentExisted=$true;AgentWasRunning=$true;AgentStartType='Automatic'}
            $failure=$null
            try{
                try{Publish-DevourPreparedTuple $values $policy $agent (Text-Sha256 ('NEW candidate '+$agent));throw 'synthetic post-publication validation failure'}catch{. $rollback}
            }catch{$failure=$_}
            Expect ($null -ne $failure -and $script:FakeServiceRestores -eq 1) 'Actual coordinator did not invoke complete transaction undo.'
            foreach($path in $script:FakeOldFileBytes.Keys){Expect ($script:FakeFiles[$path] -ceq $script:FakeOldFileBytes[$path]) 'Actual undo lost old GUI/service/retained receipt bytes.'}
            Expect ((Canonical-Value $script:FakeRegistry) -ceq $script:FakeOldRegistryBytes) 'Actual undo lost complete old registry tuple.'
            $stop=$script:FakeEvents.IndexOf('stop');$cleanup=$script:FakeEvents.IndexOf('independent-cleanup');$restoredService=$script:FakeEvents.IndexOf('previous-service-restore')
            Expect ($stop -ge 0 -and $cleanup -gt $stop -and $restoredService -gt $cleanup) 'Actual undo reordered Stop/cleanup/restoration.'
            foreach($event in $script:FakeEvents){if($event.StartsWith('restore-')){Expect ($script:FakeEvents.IndexOf($event) -gt $cleanup -and $script:FakeEvents.IndexOf($event) -lt $restoredService) 'Old authority restored outside Stop/cleanup/service barrier.'}}
        }
        return [ordered]@{case='actual-publication-and-coordinator-transaction-undo';failedWriteKeepsEpoch=1;atomicValueWrites=1;automaticUndoCases=2;syntheticFilesAndReceiptExact=1;stopBeforeCleanupBeforeRestore=1;publicGuiMsiRestore='LAB_ONLY_NOT_EXECUTED';result='PASS'}
    } $Provision $OldTrust $NewTrust
}
function Test-ActualPreparedLiveTrust([string]$Provision,[string]$OldTrust,[string]$NewTrust){
    & {
        param($Provision,$OldTrust,$NewTrust)
        $source=Get-FunctionSource $Provision 'Read-DevourPreparedReceipt'
        $tokens=$null;$errors=$null;$tree=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
        $branch=$tree.Find({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text.StartsWith('if(Test-Path -LiteralPath $RegistryPath){') -and $n.Extent.Text.Contains('Different retained Windows policy')},$true)
        Expect ($null -ne $branch) 'Actual prepared live registry admission is missing.'
        $admission=[scriptblock]::Create($branch.Extent.Text)
        $RegistryPath='INERT:\prepared-live-trust';$doc=[pscustomobject]@{policy='synthetic policy'}
        $script:LiveTrustCurrent=$null;$script:LiveTrustKind='String';$script:LiveTrustAclChecks=0
        function Test-Path {param($LiteralPath) Expect ($LiteralPath -ceq $RegistryPath) 'Live admission escaped fake registry.';return $true}
        function Get-ItemProperty {param($LiteralPath,$ErrorAction) Expect ($LiteralPath -ceq $RegistryPath) 'Live admission escaped fake registry.';return $script:LiveTrustCurrent}
        function Get-Item {param($LiteralPath,$ErrorAction)
            Expect ($LiteralPath -ceq $RegistryPath) 'Live kind check escaped fake registry.'
            $key=[pscustomobject]@{};$key|Add-Member ScriptMethod GetValueKind {param($Name) if($Name -cne 'AgentCallerTrustV1'){throw 'Unexpected registry kind lookup'};return [Microsoft.Win32.RegistryValueKind]([Enum]::Parse([Microsoft.Win32.RegistryValueKind],$script:LiveTrustKind))};return $key
        }
        function Get-DevourPartialRegistryAcl {return 'synthetic trusted ACL'}
        function Assert-DevourPartialRegistryAcl {param($Security) Expect ($Security -ceq 'synthetic trusted ACL') 'Missing protected registry authority.';$script:LiveTrustAclChecks++}
        $different=$OldTrust.Replace('"daemon_sha256":"'+('d'*64)+'"','"daemon_sha256":"'+('f'*64)+'"')
        $cases=@(
            @{Candidate=$OldTrust;Current=$OldTrust;Kind='String';Accept=$true},
            @{Candidate=$NewTrust;Current=$OldTrust;Kind='String';Accept=$true},
            @{Candidate=$OldTrust;Current=$NewTrust;Kind='String';Accept=$false},
            @{Candidate=$OldTrust;Current=$different;Kind='String';Accept=$false},
            @{Candidate=$OldTrust;Current=$OldTrust;Kind='ExpandString';Accept=$false},
            @{Candidate=$OldTrust;Current=(' '+$OldTrust);Kind='String';Accept=$false},
            @{Candidate='';Current=$OldTrust;Kind='String';Accept=$false},
            @{Candidate=$OldTrust;Current='';Kind='String';Accept=$true},
            @{Candidate=$NewTrust;Current='';Kind='String';Accept=$false}
        )
        foreach($case in $cases){
            $script:LiveTrustCurrent=[pscustomobject]@{ClientUsersPolicyV1=$doc.policy}
            if($case.Current){$script:LiveTrustCurrent|Add-Member NoteProperty AgentCallerTrustV1 $case.Current}
            $script:LiveTrustKind=$case.Kind;$values=[ordered]@{}
            if($case.Candidate){$values.AgentCallerTrustV1=@{Type='String';Value=$case.Candidate}}
            $accepted=$true;try{. $admission}catch{$accepted=$false}
            Expect ($accepted -eq $case.Accept) ('Actual prepared live trust admission mismatch: expected '+$case.Accept)
        }
        Expect ($script:LiveTrustAclChecks -eq $cases.Count) 'Optional live trust escaped protected registry ACL checks.'
        return [ordered]@{case='actual-read-prepared-live-epoch-and-registry-kind';cases=$cases.Count;staleReceiptOverNewEpochRefused=1;realEffects=0;result='PASS'}
    } $Provision $OldTrust $NewTrust
}

$rows=[Collections.Generic.List[object]]::new()
if($Selector -in @('all','default-equivalence')){
    $oldProvision=Join-Path $BaselineDirectory 'scripts/provision-agent.ps1';$newProvision=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'
    $oldWrapper=Join-Path $BaselineDirectory 'scripts/windows/install-devour.ps1';$newWrapper=Join-Path $SourceDirectory 'scripts/windows/install-devour.ps1'
    $oldOutputs=[Collections.Generic.List[string]]::new();$newOutputs=[Collections.Generic.List[string]]::new()
    $old=Get-FunctionSource $oldProvision 'New-DevourPublicationValues';$new=Get-FunctionSource $newProvision 'New-DevourPublicationValues'
    foreach($mask in 0..15){$a=Test-PublicationFixture $old $mask;$b=Test-PublicationFixture $new $mask;Expect ($a -ceq $b) ('Default registry tuple byte drift, optional mask '+$mask);$oldOutputs.Add($a);$newOutputs.Add($b)}
    $old=Get-FunctionSource $oldWrapper 'Read-DevourInstallPackage';$new=Get-FunctionSource $newWrapper 'Read-DevourInstallPackage'
    $a=Test-PackageFixture $old;$b=Test-PackageFixture $new;Expect ($a -ceq $b) 'Default package/provision argv byte drift.';$oldOutputs.Add($a);$newOutputs.Add($b)
    $old=Get-FunctionSource $oldWrapper 'New-DevourElevationCommand';$new=Get-FunctionSource $newWrapper 'New-DevourElevationCommand'
    foreach($mask in 0..31){$a=Test-ElevationFixture $old $mask;$b=Test-ElevationFixture $new $mask;Expect ($a -ceq $b) ('Default UAC command byte drift, options '+$mask);$oldOutputs.Add($a);$newOutputs.Add($b)}
    foreach($resume in @($false,$true)){
        $name=if($resume){'Try-DevourPreparedPackageResume'}else{'Invoke-DevourProvision'}
        $old=Get-FunctionSource $oldWrapper $name;$new=Get-FunctionSource $newWrapper $name
        $a=Test-ForwardFixture $old $resume;$b=Test-ForwardFixture $new $resume;Expect ($a -ceq $b) ('Default actual provision/resume argv drift: '+$name);$oldOutputs.Add($a);$newOutputs.Add($b)
    }
    $rows.Add([ordered]@{case='captured-before-versus-current-default';registryCases=16;packageCases=1;elevationCases=32;forwardCases=2;beforeOutputSha256=(Text-Sha256 ($oldOutputs -join "`n"));afterOutputSha256=(Text-Sha256 ($newOutputs -join "`n"));result='PASS'})
}
if($Selector -in @('all','dual-role')){
    $provision=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'
    foreach($name in @('Test-DevourAgentTrustImagePath','New-DevourAgentCallerTrust','ConvertFrom-DevourAgentCallerTrust','Assert-DevourAgentCallerTrustPins','Assert-DevourAgentCallerTrustEpoch','Assert-DevourPreparedAgentCallerTrustCurrent')){
        . ([scriptblock]::Create((Get-FunctionSource $provision $name)))
    }
    $arguments=@{RuntimeExecutable='C:\ProgramData\DevourA8Lab\runtime\devour-clientd.exe';RuntimeSha256=('d'*64);Epoch=[uint64]1;ClientPath='C:\Program Files\Devour\bin\Devour.exe';ClientHash=('a'*64);AgentPath='C:\ProgramData\DevourAgent\DevourVpnAgent.exe';AgentHash=('b'*64)}
    $trust=New-DevourAgentCallerTrust @arguments
    $expected='{"daemon_path":"C:\\ProgramData\\DevourA8Lab\\runtime\\devour-clientd.exe","daemon_sha256":"'+('d'*64)+'","epoch":1,"gui_path":"C:\\Program Files\\Devour\\bin\\Devour.exe","gui_sha256":"'+('a'*64)+'","magic":"RBAGENTTRUST1","service_path":"C:\\ProgramData\\DevourAgent\\DevourVpnAgent.exe","service_sha256":"'+('b'*64)+'"}'
    Expect ($trust -ceq $expected) 'Trust constructor is not exact canonical epoch/GUI/daemon/service document.'
    $decoded=ConvertFrom-DevourAgentCallerTrust $trust
    Expect ($decoded.epoch -eq 1 -and $decoded.gui_sha256 -ceq $arguments.ClientHash -and $decoded.daemon_sha256 -ceq $arguments.RuntimeSha256) 'Trust decode lost exact role pins.'
    $noRuntime=$arguments.Clone();$noRuntime.RuntimeExecutable='';$noRuntime.RuntimeSha256='';$noRuntime.Epoch=[uint64]0
    Expect ([string]::IsNullOrEmpty((New-DevourAgentCallerTrust @noRuntime))) 'Default GUI-only trust constructor emitted bytes.'
    $badConstructors=@(
        @{RuntimeExecutable='';RuntimeSha256=('d'*64);Epoch=[uint64]1},
        @{RuntimeExecutable=$arguments.RuntimeExecutable;RuntimeSha256='';Epoch=[uint64]1},
        @{RuntimeExecutable=$arguments.RuntimeExecutable;RuntimeSha256=('d'*64);Epoch=[uint64]0},
        @{RuntimeExecutable=$arguments.ClientPath;RuntimeSha256=('d'*64);Epoch=[uint64]1},
        @{RuntimeExecutable=$arguments.RuntimeExecutable;RuntimeSha256=('a'*64);Epoch=[uint64]1},
        @{RuntimeExecutable='C:/unsafe/devour-clientd.exe';RuntimeSha256=('d'*64);Epoch=[uint64]1},
        @{RuntimeExecutable='C:\unsafe\..\devour-clientd.exe';RuntimeSha256=('d'*64);Epoch=[uint64]1},
        @{RuntimeExecutable='C:\unsafe.\devour-clientd.exe';RuntimeSha256=('d'*64);Epoch=[uint64]1},
        @{RuntimeExecutable='C:\unsafe\devour-clientd.exe';RuntimeSha256=('D'*64);Epoch=[uint64]1},
        @{AgentPath=$arguments.ClientPath},@{AgentPath=$arguments.RuntimeExecutable},
        @{AgentHash=$arguments.ClientHash},@{AgentHash=$arguments.RuntimeSha256}
    )
    foreach($bad in $badConstructors){$copy=$arguments.Clone();foreach($key in $bad.Keys){$copy[$key]=$bad[$key]};$refused=$false;try{$null=New-DevourAgentCallerTrust @copy}catch{$refused=$true};Expect $refused 'Invalid/incomplete dual trust input accepted.'}
    foreach($bad in @(' '+$trust,$trust+' ',$trust.Replace('"epoch":1','"epoch":"1"'),$trust.Replace('"epoch":1','"epoch":0'),$trust.Replace('"magic":"RBAGENTTRUST1"','"magic":"RBAGENTTRUST1","extra":0'))){
        $refused=$false;try{$null=ConvertFrom-DevourAgentCallerTrust $bad}catch{$refused=$true};Expect $refused 'Noncanonical trust document accepted.'
    }
    $pins=[ordered]@{};$pins[$arguments.ClientPath]=$arguments.ClientHash;$pins[$arguments.AgentPath]=$arguments.AgentHash;$pins[$arguments.RuntimeExecutable]=$arguments.RuntimeSha256
    $null=Assert-DevourAgentCallerTrustPins -Trust $trust -Pins $pins -ClientPath $arguments.ClientPath -ClientHash $arguments.ClientHash -AgentPath $arguments.AgentPath -AgentHash $arguments.AgentHash
    foreach($path in @($arguments.ClientPath,$arguments.AgentPath,$arguments.RuntimeExecutable)){
        $copy=[ordered]@{};foreach($key in $pins.Keys){$copy[$key]=$pins[$key]};$copy[$path]='f'*64
        $refused=$false;try{$null=Assert-DevourAgentCallerTrustPins -Trust $trust -Pins $copy -ClientPath $arguments.ClientPath -ClientHash $arguments.ClientHash -AgentPath $arguments.AgentPath -AgentHash $arguments.AgentHash}catch{$refused=$true};Expect $refused 'Trust receipt accepted wrong final image bytes.'
    }
    $wrapper=Join-Path $SourceDirectory 'scripts/windows/install-devour.ps1'
    . ([scriptblock]::Create((Get-FunctionSource $wrapper 'Add-DevourRuntimeTrustArguments')))
    $default=@{ClientExecutable=$arguments.ClientPath};Add-DevourRuntimeTrustArguments $default
    Expect ($default.Count -eq 1) 'Default wrapper added daemon provision argv.'
    $dual=@{ClientExecutable=$arguments.ClientPath};Add-DevourRuntimeTrustArguments $dual $arguments.RuntimeExecutable $arguments.RuntimeSha256 ([uint64]1)
    Expect ($dual.RuntimeExecutable -ceq $arguments.RuntimeExecutable -and $dual.RuntimeSha256 -ceq $arguments.RuntimeSha256 -and $dual.AgentTrustEpoch -eq 1) 'Wrapper did not forward exact optional trust inputs.'
    . ([scriptblock]::Create((Get-FunctionSource $wrapper 'New-DevourElevationCommand')))
    $InstallAttemptId='fixture-attempt'
    $encoded=New-DevourElevationCommand -ScriptPath 'C:\Synthetic Fixture\install-devour.ps1' -Root 'C:\Synthetic Fixture\Package' -Sid 'S-1-5-21-1-2-3-1001' -RuntimeExecutable "C:\ProgramData\O'Neil\devour-clientd.exe" -RuntimeSha256 ('d'*64) -AgentTrustEpoch 1
    $command=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
    Expect ($command.EndsWith(" -RuntimeExecutable 'C:\ProgramData\O''Neil\devour-clientd.exe' -RuntimeSha256 '"+('d'*64)+"' -AgentTrustEpoch 1")) 'UAC command did not preserve exact optional runtime arguments and literal quote boundary.'
    $next=$arguments.Clone();$next.Epoch=[uint64]2;$next.RuntimeSha256='e'*64;$nextTrust=New-DevourAgentCallerTrust @next
    Assert-DevourAgentCallerTrustEpoch '' $trust;Assert-DevourAgentCallerTrustEpoch $trust $trust;Assert-DevourAgentCallerTrustEpoch $trust $nextTrust
    foreach($pair in @(@('',$nextTrust),@($nextTrust,$trust),@($trust,''))){$refused=$false;try{Assert-DevourAgentCallerTrustEpoch $pair[0] $pair[1]}catch{$refused=$true};Expect $refused 'Live trust epoch fence accepted stale/missing/skipped authority.'}
    $last=$arguments.Clone();$last.Epoch=[uint64]::MaxValue;$lastTrust=New-DevourAgentCallerTrust @last
    $penultimate=$arguments.Clone();$penultimate.Epoch=[uint64]([decimal]([uint64]::MaxValue)-[decimal]1);$penultimateTrust=New-DevourAgentCallerTrust @penultimate
    Assert-DevourAgentCallerTrustEpoch $penultimateTrust $lastTrust
    $refused=$false;try{Assert-DevourAgentCallerTrustEpoch $lastTrust $trust}catch{$refused=$true};Expect $refused 'Exhausted trust epoch wrapped.'
    $rows.Add([ordered]@{case='dual-role-canonical-epoch-and-final-pins';negativeConstructors=$badConstructors.Count;wrongFinalByteCases=3;result='PASS'})
    $rows.Add((Test-ActualTrustReceipt $provision))
    $rows.Add((Test-ActualTrustPublication $provision $trust $nextTrust))
    $rows.Add((Test-ActualPreparedLiveTrust $provision $trust $nextTrust))
}
[ordered]@{schema='devour.cli-a8.provisioning-inert.v1';selector=$Selector;rows=@($rows);realRegistryWrites=0;realServiceCalls=0;nativeExecutions=0}|ConvertTo-Json -Depth 8 -Compress
