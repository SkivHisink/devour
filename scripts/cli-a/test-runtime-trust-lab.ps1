<#
.SYNOPSIS
Fail-closed A8b VM preparation and native evidence collection. No host-PC mode.
.DESCRIPTION
Without -ExecuteLab, every selector reports NOT_EXECUTED and exits 125 before
reading a manifest, OS, registry, service or invoking a native executable.
Native stages prepare the actual installer/provisioner experiment. They never
promote a lab gate to GREEN: adoption/timing/foreign-token acceptance also needs
the native observations listed in LAB-RUNBOOK.md. A8a has no such observations.
#>
[CmdletBinding()]
param(
    [ValidateSet('cli-a8.trust-upgrade-restore','cli-a8.trust-rollback','cli-a8.old-new-client-binding','all')]
    [string]$Selector = 'all',
    [ValidateSet('Preflight','InstallOld','Capture','ProvisionCandidate','RepairCandidate','PrepareCachedUpgrade','RollbackCandidate','CommitCandidate','InspectRecovery','UninstallOld')]
    [string]$Stage = 'Preflight',
    [string]$Manifest,
    [string]$ManifestSha256,
    [string]$LabRoot = 'C:\DevourA8Lab',
    [string]$Checkpoint = 'operator',
    [switch]$ExecuteLab
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$gates = @('cli-a8.trust-upgrade-restore','cli-a8.trust-rollback','cli-a8.old-new-client-binding')
if ($Selector -cne 'all') { $gates = @($Selector) }
if (-not $ExecuteLab) {
    [ordered]@{schema=1;classification='lab-only';status='NOT_EXECUTED';reason='ExecuteLab and disposable VM evidence required';gates=$gates;stage=$Stage} | ConvertTo-Json -Compress
    exit 125
}

function Require([bool]$Condition,[string]$Message) { if (-not $Condition) { throw $Message } }
function HashFile([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function WriteJson([string]$Path,$Value) {
    $text = $Value | ConvertTo-Json -Depth 14
    Require ($text.Length -lt 1048576) 'Lab metadata exceeds 1 MiB'
    [IO.File]::WriteAllText($Path,$text,[Text.UTF8Encoding]::new($false))
}
function FullPath([string]$Path) {
    Require (-not [string]::IsNullOrWhiteSpace($Path)) 'Empty path'
    Require ([IO.Path]::IsPathRooted($Path)) ('Absolute path required: '+$Path)
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    Require ($full -notmatch '^(?i:W:|\\\\)') 'W: and UNC paths are forbidden'
    return $full
}
function AssertNoReparse([string]$Path) {
    $current = FullPath $Path
    while ($current) {
        if (Test-Path -LiteralPath $current) {
            Require (-not ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) ('Reparse path refused: '+$current)
        }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ($parent -ceq $current) { break }; $current = $parent
    }
}
function AssertProtected([string]$Path) {
    AssertNoReparse $Path
    $current = if (Test-Path -LiteralPath $Path -PathType Leaf) { [IO.Path]::GetDirectoryName($Path) } else { $Path }
    while ($current -and $current -cne [IO.Path]::GetPathRoot($current)) {
        $acl = Get-Acl -LiteralPath $current
        $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        Require ($ownerSid -in @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')) ('Untrusted input ancestor owner: '+$current)
        foreach ($rule in $acl.Access) {
            if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
            if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            $writes = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
            if (($rule.FileSystemRights -band $writes) -and $sid -notin @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')) {
                throw ('Non-administrator writable lab input ancestor: '+$current+'; '+$sid)
            }
        }
        $current = [IO.Path]::GetDirectoryName($current)
    }
}
function QuoteArg([string]$Value) {
    Require ($Value -notmatch '[\r\n\x00]') 'Control character in native argument'
    # Windows CommandLineToArgvW/CRT quoting, including trailing backslashes.
    return '"' + [regex]::Replace([regex]::Replace($Value,'(\\*)"','$1$1\"'),'(\\+)$','$1$1') + '"'
}
function InvokeRecorded([string]$Executable,[string[]]$Arguments,[int[]]$Accepted = @(0),[int]$TimeoutSeconds = 900) {
    $script:sequence++
    $prefix = Join-Path $script:runRoot ('{0:d2}-native' -f $script:sequence)
    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $Executable
    $psi.Arguments = ($Arguments | ForEach-Object { QuoteArg $_ }) -join ' '
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.WorkingDirectory = $script:runRoot
    $p = [Diagnostics.Process]::new(); $p.StartInfo = $psi
    $start = [DateTime]::UtcNow.ToString('o')
    Require ($p.Start()) ('Cannot start '+$Executable)
    $outFile = [IO.File]::Create($prefix+'.stdout.log')
    $errFile = [IO.File]::Create($prefix+'.stderr.log')
    $stdout = $p.StandardOutput.BaseStream.CopyToAsync($outFile); $stderr = $p.StandardError.BaseStream.CopyToAsync($errFile)
    $pidValue = $p.Id; $creation = $p.StartTime.ToUniversalTime().ToString('o')
    $finished = $p.WaitForExit($TimeoutSeconds * 1000)
    if (-not $finished) {
        WriteJson ($prefix+'.json') ([ordered]@{executable=$Executable;arguments=$Arguments;pid=$pidValue;processStartUtc=$creation;startedUtc=$start;status='TIMEOUT_PROCESS_RETAINED';timeoutSeconds=$TimeoutSeconds})
        # The process is retained for a lab operator to inspect; do not convert
        # a timeout into an unauthorized MSI/service kill.
        throw ('Native operation timed out; do not kill MSI/service. Preserve VM and inspect exact PID '+$pidValue)
    }
    $stdout.GetAwaiter().GetResult(); $stderr.GetAwaiter().GetResult()
    $outFile.Flush(); $errFile.Flush(); $outFile.Dispose(); $errFile.Dispose()
    $code = $p.ExitCode
    WriteJson ($prefix+'.json') ([ordered]@{executable=$Executable;arguments=$Arguments;pid=$pidValue;processStartUtc=$creation;startedUtc=$start;endedUtc=[DateTime]::UtcNow.ToString('o');exitCode=$code;stdoutSha256=(HashFile ($prefix+'.stdout.log'));stderrSha256=(HashFile ($prefix+'.stderr.log'))})
    $p.Dispose()
    Require ($code -in $Accepted) ('Native operation failed; exit '+$code+'; first raw output retained at '+$prefix)
    return $code
}
function Capture([string]$Name) {
    Require ($Name -cmatch '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$') 'Invalid checkpoint name'
    $registry = [ordered]@{}
    $key = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
    try {
        $agentKey = $key.OpenSubKey('SOFTWARE\Devour\VpnAgent',$false)
        if ($agentKey) {
            try {
                # Public binding only. Never dump arbitrary values or identity data.
                foreach ($valueName in @('AllowedClientSid','AllowedClientSha256','AgentCallerTrustV1','PipeName','IdentityDirectory')) {
                    if ($agentKey.GetValueNames() -ccontains $valueName) {
                        $registry[$valueName] = [ordered]@{kind=$agentKey.GetValueKind($valueName).ToString();value=$agentKey.GetValue($valueName,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}
                    }
                }
            } finally { $agentKey.Dispose() }
        }
    } finally { $key.Dispose() }
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='DevourVpnAgent'"
    $observed = if ($service) { [ordered]@{name=$service.Name;path=$service.PathName;startName=$service.StartName;state=$service.State;startMode=$service.StartMode;processId=$service.ProcessId} } else { $null }
    $images = @()
    foreach ($path in @($script:guiPath,$script:servicePath,$script:m.candidateDaemon.path)) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { $images += [ordered]@{path=$path;bytes=(Get-Item -LiteralPath $path).Length;sha256=(HashFile $path)} }
    }
    $capture = [ordered]@{schema=1;checkpoint=$Name;utc=[DateTime]::UtcNow.ToString('o');vmId=$script:m.vmId;osBuild=$script:actualBuild;registry=$registry;service=$observed;images=$images;manifestSha256=$ManifestSha256;nativeAcceptance='NOT_EXECUTED'}
    WriteJson (Join-Path $script:runRoot ($Name+'.json')) $capture
    return $capture
}
function AssertDualTrust($Capture) {
    Require ($Capture.registry.Contains('AgentCallerTrustV1')) 'AgentCallerTrustV1 absent'
    Require ($Capture.registry.AgentCallerTrustV1.kind -ceq 'String') 'Trust value is not REG_SZ'
    $value = [string]$Capture.registry.AgentCallerTrustV1.value
    Require ($value.Length -le 4096 -and $value -notmatch '[^\x20-\x7e]') 'Trust must be bounded ASCII'
    $expected = [ordered]@{daemon_path=[string]$script:m.candidateDaemon.path;daemon_sha256=[string]$script:m.candidateDaemon.sha256;epoch=[uint64]$script:m.trustEpoch;gui_path=$script:guiPath;gui_sha256=[string]$script:m.candidateGui.sha256;magic='RBAGENTTRUST1';service_path=$script:servicePath;service_sha256=[string]$script:m.candidateAgent.sha256} | ConvertTo-Json -Compress
    Require ($value -ceq $expected) 'Atomic trust value differs from exact canonical final-byte tuple'
    Require ($Capture.registry.AllowedClientSha256.value -ceq $script:m.candidateGui.sha256) 'Legacy GUI pin changed unexpectedly'
    Require ($Capture.service.path -ieq ('"'+$script:servicePath+'"') -and $Capture.service.startName -ceq 'LocalSystem' -and $Capture.service.state -ceq 'Running') 'Candidate service tuple differs'
}
function AssertClientBinding($Configuration,$Receipt) {
    Require ($Configuration.schema -ceq 'devour.client-public-configuration.v4' -and $Configuration.platform -ceq 'windows') 'Candidate public configuration schema/platform mismatch'
    Require ($Configuration.agentExpectedSha256 -ceq $script:m.candidateAgent.sha256) 'Candidate clients still pin a different agent image; rebuild them agent-first'
    Require ($Configuration.agentRelativePath -ceq 'bin/devour-vpn-agent.exe' -and $Configuration.windowsAgent.expectedServiceSid -ceq 'S-1-5-18' -and $Configuration.windowsAgent.pipeName -ceq '\\.\pipe\Devour.VpnAgent.v1' -and $Configuration.windowsAgent.adapterGuid -ceq $script:m.adapterGuid) 'Candidate public agent binding mismatch'
    # Public configuration describes compile settings; it does not attest that
    # either final PE was actually rebuilt. Require the independent build record
    # tied to both final images, the generated header and retained native logs.
    Require ($Receipt.magic -ceq 'RB-A8-CLIENT-BINDING1' -and $Receipt.status -ceq 'BUILD_BOUND_NOT_NATIVE_ACCEPTED') 'Actual bound GUI+daemon build receipt absent; NOT_BUILT/NOT_READY cannot authorize service Stop'
    foreach ($pair in @(@('agentSha256','candidateAgent'),@('guiSha256','candidateGui'),@('daemonSha256','candidateDaemon'),@('publicConfigurationSha256','publicConfiguration'))) {
        Require ($Receipt.($pair[0]) -ceq $script:m.($pair[1]).sha256) ('Final client binding receipt mismatch: '+$pair[0])
    }
    Require ($Receipt.compiledExpectedAgentSha256 -ceq $script:m.candidateAgent.sha256 -and $Receipt.agentBeforeBuildSha256 -ceq $script:m.candidateAgent.sha256 -and $Receipt.agentAfterBuildSha256 -ceq $script:m.candidateAgent.sha256) 'Agent changed across client build or compiled pin is stale'
    foreach ($name in @('generatedBootstrapHeaderSha256','configureLogSha256','guiBuildLogSha256','daemonBuildLogSha256')) {
        Require ($Receipt.$name -cmatch '^[a-f0-9]{64}$') ('Build binding provenance missing: '+$name)
    }
}

$held = [Collections.Generic.List[IDisposable]]::new()
$exitCode = 1
try {
    Require ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT -and [Environment]::Is64BitProcess) '64-bit Windows PowerShell required'
    Require ($PSVersionTable.PSEdition -ceq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5) 'Windows PowerShell 5.1 required'
    $root = FullPath $LabRoot
    Require ($root -ceq 'C:\DevourA8Lab') 'Only fixed disposable C:\DevourA8Lab root accepted'
    AssertNoReparse $root
    Require (Test-Path -LiteralPath $root -PathType Container) 'Create the lab marker only inside the disposable VM'
    $markerPath = Join-Path $root '.devour-a8-disposable-vm.json'
    Require (Test-Path -LiteralPath $markerPath -PathType Leaf) 'Disposable VM marker absent'
    Require ((Get-Item -LiteralPath $markerPath).Length -le 4096) 'Oversized marker'
    $marker = [IO.File]::ReadAllText($markerPath) | ConvertFrom-Json
    Require ($marker.magic -ceq 'RB-A8-DISPOSABLE-VM1' -and $marker.computerName -ceq $env:COMPUTERNAME) 'VM marker mismatch'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { Require (([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'Elevated lab administrator required' } finally { $identity.Dispose() }
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    Require ($computer.HypervisorPresent -and ($computer.Model -match 'Virtual Machine|VMware|VirtualBox|KVM|QEMU')) 'Recognized VM guest required; host workstation refused'
    Require ($computer.TotalPhysicalMemory -ge 7GB -and $computer.NumberOfLogicalProcessors -ge 2) 'VM needs 8 GB configured RAM and at least 2 vCPUs'
    $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='C:'"
    Require ($disk.Size -ge 79GB -and $disk.FreeSpace -ge 25GB) 'VM needs 80 GB system disk and 25 GB free'
    $os = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $actualBuild = '10.0.'+[string]$os.CurrentBuild+'.'+[string]$os.UBR
    Require ($os.EditionID -ceq 'Enterprise' -and $os.DisplayVersion -ceq '24H2' -and $actualBuild -ceq '10.0.26100.7701') 'Exact Windows 11 Enterprise 24H2 10.0.26100.7701 required'
    Require ($ManifestSha256 -cmatch '^[a-f0-9]{64}$') 'Supply independently recorded lowercase manifest SHA256'
    $manifestPath = FullPath $Manifest
    Require ([IO.Path]::GetExtension($manifestPath) -ceq '.json') 'Manifest must be a JSON file'
    AssertProtected $manifestPath
    Require ((Get-Item -LiteralPath $manifestPath).Length -le 65536 -and (HashFile $manifestPath) -ceq $ManifestSha256) 'Pinned manifest mismatch'
    $m = [IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json
    Require ($m.magic -ceq 'RB-A8-LAB-INPUT1' -and $m.vmId -ceq $marker.vmId -and $m.osBuild -ceq $actualBuild) 'Manifest lab identity mismatch'
    Require ($m.targetUserSid -cmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$') 'Canonical disposable desktop user SID required'
    $attemptGuid = [Guid]::Empty
    Require ([Guid]::TryParseExact([string]$m.installAttemptId,'D',[ref]$attemptGuid) -and $attemptGuid -ne [Guid]::Empty -and $m.installAttemptId -ceq $attemptGuid.ToString('D')) 'A fixed lowercase nonzero installAttemptId GUID is required across prepare/repair/rollback/commit'
    [uint64]$epochValue = 0
    Require ([string]$m.trustEpoch -cmatch '^[1-9][0-9]{0,19}$' -and [uint64]::TryParse([string]$m.trustEpoch,[ref]$epochValue)) 'Positive uint64 trust epoch required'
    Require ($m.oldMsi.sha256 -ceq '2be6c374fe7c5dd6cd28d5fd905b8065476df558165c72ec24bb9ceb73d4dbc1' -and [long]$m.oldMsi.bytes -eq 65867322) 'Only owner-pinned .42 MSI accepted'
    Require (@($m.networkAllowlist).Count -eq 0) 'A8a preparation runner accepts disconnected NICs only; native endpoint admission is a separate A8b prerequisite'
    Require (@(Get-NetAdapter | Where-Object Status -eq 'Up').Count -eq 0) 'Disconnect ALL VM NICs before installer/provisioning preparation'
    $guiPath = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Devour\bin\Devour.exe'
    $servicePath = Join-Path $env:ProgramData 'DevourAgent\DevourVpnAgent.exe'
    Require ((FullPath $m.candidateDaemon.path).StartsWith((Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DevourA8Lab\'),[StringComparison]::OrdinalIgnoreCase)) 'Daemon must stay in protected off-package Program Files\DevourA8Lab'
    foreach ($artifactName in @('oldMsi','candidateAgent','candidateGui','candidateDaemon','provisioner','installerWrapper','diagnostics','userAccount','installerNativeLoader','installerNativeDll','wireGuardDll','publicConfiguration','clientBindingReceipt')) {
        $artifact = $m.$artifactName; $path = FullPath $artifact.path
        $expectedExtension = if ($artifactName -ceq 'oldMsi') { '.msi' } elseif ($artifactName -in @('provisioner','installerWrapper','diagnostics','userAccount','installerNativeLoader')) { '.ps1' } elseif ($artifactName -in @('wireGuardDll','installerNativeDll')) { '.dll' } elseif ($artifactName -in @('publicConfiguration','clientBindingReceipt')) { '.json' } else { '.exe' }
        Require ([IO.Path]::GetExtension($path) -ceq $expectedExtension) ('Unexpected artifact type: '+$artifactName)
        AssertProtected $path
        Require ($artifact.sha256 -cmatch '^[a-f0-9]{64}$' -and [long]$artifact.bytes -gt 0) ('Missing final-byte pin: '+$artifactName)
        $stream = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $held.Add($stream)
        Require ($stream.Length -eq [long]$artifact.bytes -and (HashFile $path) -ceq $artifact.sha256) ('Final-byte artifact mismatch: '+$artifactName)
    }
    Require ([IO.Path]::GetDirectoryName($m.provisioner.path) -ceq [IO.Path]::GetDirectoryName($m.diagnostics.path)) 'Stage diagnostics beside provisioner'
    Require ([IO.Path]::GetFileName($m.diagnostics.path) -ceq 'devour-install-diagnostics.ps1') 'Exact diagnostics leaf required'
    foreach ($dependency in @(@('userAccount','devour-user-account.ps1'),@('installerNativeLoader','devour-installer-native.ps1'),@('installerNativeDll','DevourInstallerNative.dll'))) {
        $dependencyPath = [string]$m.($dependency[0]).path
        Require ([IO.Path]::GetDirectoryName($dependencyPath) -ceq [IO.Path]::GetDirectoryName($m.provisioner.path) -and [IO.Path]::GetFileName($dependencyPath) -ceq $dependency[1]) ('Stage exact dependency beside provisioner: '+$dependency[1])
    }
    # The provisioner copies every adjacent agent DLL; no unpinned sidecar may
    # silently enter its native recovery bridge or candidate service directory.
    $allowedAdjacent = @($m.installerNativeDll.path,$m.wireGuardDll.path)
    foreach ($dll in @(Get-ChildItem -LiteralPath ([IO.Path]::GetDirectoryName($m.candidateAgent.path)) -Filter '*.dll' -File)) {
        Require ($dll.FullName -cin $allowedAdjacent) ('Unpinned adjacent agent DLL; pin and admit its actual import set before lab run: '+$dll.FullName)
    }
    Require ([long]$m.publicConfiguration.bytes -le 65536 -and [long]$m.clientBindingReceipt.bytes -le 65536) 'Client binding metadata exceeds 64 KiB'
    $candidateConfiguration = [IO.File]::ReadAllText($m.publicConfiguration.path) | ConvertFrom-Json
    $candidateBinding = [IO.File]::ReadAllText($m.clientBindingReceipt.path) | ConvertFrom-Json
    AssertClientBinding $candidateConfiguration $candidateBinding
    Require ($Checkpoint -cmatch '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$') 'Invalid checkpoint'
    $runId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffffZ')+'-'+$Stage
    $runRoot = Join-Path $root ('evidence\'+$runId)
    $null = New-Item -ItemType Directory -Path $runRoot
    $env:TEMP = Join-Path $root 'tmp'; $env:TMP = $env:TEMP
    $null = New-Item -ItemType Directory -Path $env:TEMP -Force
    $sequence = 0
    WriteJson (Join-Path $runRoot 'admission.json') ([ordered]@{manifestSha256=$ManifestSha256;installAttemptId=$m.installAttemptId;stage=$Stage;selector=$Selector;vmId=$m.vmId;computerName=$env:COMPUTERNAME;osBuild=$actualBuild;network='all adapters disconnected';heldFinalByteArtifacts=13;clientBinding='BUILD_BOUND_NOT_NATIVE_ACCEPTED';nativeAcceptance='NOT_EXECUTED'})
    $before = Capture 'before'
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    switch ($Stage) {
        'Preflight' { }
        'InstallOld' {
            Require ($null -eq $before.service -and $before.registry.Count -eq 0) 'InstallOld requires clean snapshot, with no existing Devour service/config'
            $null = InvokeRecorded $msiexec @('/i',$m.oldMsi.path,'/qn','/norestart','REBOOT=ReallySuppress','DEVOUR_SETUP_LAUNCHES_APP=0','DEVOUR_ENABLE_OPENVPN=0',('DEVOUR_TARGET_USER_SID='+$m.targetUserSid),'/L*v',(Join-Path $runRoot 'old42-msi.log')) @(0)
        }
        'Capture' { $null = Capture $Checkpoint }
        {$_ -in @('ProvisionCandidate','RepairCandidate')} {
            Require ($null -ne $before.service) 'First install .42 and record its actual installed tuple'
            Require (Test-Path -LiteralPath $guiPath -PathType Leaf) 'Installed GUI absent'
            Require ((HashFile $guiPath) -ceq $m.candidateGui.sha256) 'Publish final candidate GUI bytes at canonical installed path after exact old-GUI exit; runner never overwrites a running GUI'
            $provisionArgs = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$m.provisioner.path,'-AgentExecutable',$m.candidateAgent.path,'-ClientExecutable',$guiPath,'-ClientSid',$m.targetUserSid,'-WireGuardDllPath',$m.wireGuardDll.path,'-AdapterGuid',$m.adapterGuid,'-RuntimeExecutable',$m.candidateDaemon.path,'-RuntimeSha256',$m.candidateDaemon.sha256,'-AgentTrustEpoch',[string]$m.trustEpoch,'-InstallAttemptId',$m.installAttemptId,'-DeferTransactionCommit')
            if ($Stage -ceq 'RepairCandidate') { $provisionArgs += '-TryResumePreparedOnly' }
            $null = InvokeRecorded $powershell $provisionArgs
            AssertDualTrust (Capture 'dual-trust-readback')
        }
        'PrepareCachedUpgrade' {
            # Frozen current-files argv reached by cached .42 MSI major removal.
            # Direct invocation proves this command path only, not MSI scheduling.
            $null = InvokeRecorded $powershell @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$m.provisioner.path,'-PrepareRollbackStateOnly','-InstallAttemptId',$m.installAttemptId)
        }
        'RollbackCandidate' {
            Require (Test-Path -LiteralPath (Join-Path $env:ProgramData ('DevourAgent\maintenance\msi-transactions\'+$m.installAttemptId+'\transaction-v1.json')) -PathType Leaf) 'Exact retained transaction absent; refuse a no-op rollback'
            $null = InvokeRecorded $powershell @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$m.provisioner.path,'-RollbackInstallerTransaction','-InstallAttemptId',$m.installAttemptId,'-InstallRoot',(Join-Path $env:ProgramData 'DevourAgent'))
        }
        'CommitCandidate' {
            Require (Test-Path -LiteralPath (Join-Path $env:ProgramData ('DevourAgent\maintenance\msi-transactions\'+$m.installAttemptId+'\transaction-v1.json')) -PathType Leaf) 'Exact retained transaction absent'
            $null = InvokeRecorded $powershell @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$m.provisioner.path,'-CommitInstallerTransaction','-InstallAttemptId',$m.installAttemptId,'-InstallRoot',(Join-Path $env:ProgramData 'DevourAgent'))
        }
        'InspectRecovery' {
            Require (Test-Path -LiteralPath $servicePath -PathType Leaf) 'Installed agent absent'
            Require ((HashFile $servicePath) -ceq $m.candidateAgent.sha256) 'Only final pinned candidate may run inspection'
            $null = InvokeRecorded $servicePath @('--inspect-runtime-recovery-readonly')
        }
        'UninstallOld' {
            # Use only on a reverted old-only snapshot. Candidate experiments
            # end by reverting/destroying the VM, preserving failed receipts.
            Require (-not $before.registry.Contains('AgentCallerTrustV1')) 'Revert to old-only snapshot before uninstall cleanup'
            $null = InvokeRecorded $msiexec @('/x',$m.oldMsi.path,'/qn','/norestart','REBOOT=ReallySuppress','/L*v',(Join-Path $runRoot 'old42-uninstall.log')) @(0)
        }
    }
    $after = Capture 'after'
    WriteJson (Join-Path $runRoot 'result.json') ([ordered]@{schema=1;stage=$Stage;stageResult='EXECUTED';gates=$gates;gateResult='NOT_EXECUTED';reason='Installer preparation/readback alone does not prove native adoption, Stop timing, foreign-token denial or actual cached MSI scheduling';evidenceRoot=$runRoot})
    Write-Output ('A8 LAB STAGE EXECUTED; GATES NOT_EXECUTED; '+$runRoot)
    $exitCode = 0
} catch {
    [Console]::Error.WriteLine('A8_LAB_REFUSED_OR_FAILED: '+$_.Exception.Message)
    if (Get-Variable runRoot -Scope Script -ErrorAction SilentlyContinue) {
        try { WriteJson (Join-Path $runRoot 'failure.json') ([ordered]@{status='FAILED';stage=$Stage;utc=[DateTime]::UtcNow.ToString('o');message=$_.Exception.Message;gates=$gates;gateResult='NOT_EXECUTED'}) } catch { [Console]::Error.WriteLine('Cannot persist lab failure metadata') }
    }
} finally {
    foreach ($handle in $held) { $handle.Dispose() }
}
exit $exitCode
