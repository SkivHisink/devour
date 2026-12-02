# Native IO is loaded lazily from a pinned build artifact, never compiled here.
function Initialize-DevourInstallerNative {
    . (Join-Path $PSScriptRoot 'devour-installer-native.ps1')
    Initialize-DevourInstallerNative
}
function Get-DevourFileSha256 {
    param([Parameter(Mandatory)][Alias('LiteralPath')][string]$Path)
    for($attempt=0;$attempt -lt 4;$attempt++){
        $stream=$null;$sha=$null
        $r11Final91002=$null;try {try{$stream=[IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            $sha=[Security.Cryptography.SHA256]::Create()
            return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
        }catch{
$r11Caught91001=(Initialize-DevourPrimaryFailure -Failure $_)
try {
            $origin=$_.Exception
            while($origin.InnerException){$origin=$origin.InnerException}
            $native=$origin.HResult -band 0xffff
            if($attempt -ge 3 -or ($origin -isnot [IO.IOException] -and $origin -isnot [UnauthorizedAccessException]) -or $native -notin @(5,32,33,170)){throw}
            [Threading.Thread]::Sleep(@(25,50,100)[$attempt])
        
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught91001 -Secondary $_ -Result 'HandlingFailed'}
}
}catch {$r11Final91002=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {if($sha){$sha.Dispose()};if($stream){$stream.Dispose()}} catch {Throw-DevourPrimaryFailure -Primary $r11Final91002 -Secondary $_ -Result 'FinalizerFailed'}}
    }
}

function Set-DevourInstallFailureStep {
    param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z][A-Za-z0-9_.-]{0,79}$')][string]$Step)
    $Script:DevourInstallFailureStep=$Step
}
function Protect-DevourInstallFailureText {
    param([AllowNull()][string]$Text,[int]$Limit=384)
    if(-not $Text){return ''}
    # Work on a bounded input before regex processing. Do not persist arguments,
    # command lines, script source, credentials or unbounded native error output.
    if($Text.Length -gt 2048){$Text=$Text.Substring(0,2048)}
    $Text=[regex]::Replace($Text,'[\x00-\x1F\x7F]',' ')
    $Text=[regex]::Replace($Text,'(?i)-----BEGIN [^-]*(?:PRIVATE KEY|CERTIFICATE)-----.*','[redacted key material]')
    $Text=[regex]::Replace($Text,'(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9+/=_\-.]+','[redacted authorization]')
    $Text=[regex]::Replace($Text,'(?i)(\b(?:password|passwd|pwd|token|secret|credential|authorization|private[_-]?key|preshared[_-]?key|access[_-]?key|auth)\b["'']?\s*[:=]\s*)(?:"[^"]*"|''[^'']*''|[^\s,;\}\]]+)','$1[redacted]')
    $Text=[regex]::Replace($Text,'(?i)\b(https?|socks5?)://[^\s/@:]+:[^\s/@]+@','$1://[redacted]@')
    $Text=[regex]::Replace($Text,'\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b','[redacted token]')
    if($Text.Length -gt $Limit){$Text=$Text.Substring(0,$Limit)}
    return $Text
}
function Get-DevourNativeIoFailureDetails {
    param($Failure)
    $exception=if($Failure -is [Exception]){$Failure}elseif($Failure){$Failure.Exception}else{$null}
    $details=[ordered]@{}
    if(-not $exception){return $details}
    $origin=$exception.Data['DevourPrimaryOrigin']
    if($origin -is [Exception]){$exception=$origin}
    # Native publication helpers annotate both the IOException and its inner
    # Win32Exception. Read only diagnostic metadata from the fixed first origin;
    # a wrapper or later cleanup failure must never replace its object or code.
    for($depth=0;$depth -lt 9 -and $exception;$depth++){
        if($exception -is [ComponentModel.Win32Exception]){$details.native_error=$exception.NativeErrorCode}
        elseif(([long]$exception.HResult -band 0xffff0000L) -eq 0x80070000L){$details.native_error=($exception.HResult -band 0xffff)}
        $nativeError=$exception.Data['DevourNativeIoWin32']
        if(($nativeError -is [int] -or $nativeError -is [long] -or $nativeError -is [uint32]) -and $nativeError -ge 0 -and $nativeError -le [uint32]::MaxValue){$details.native_error=[long]$nativeError}
        $nativeCommand=$exception.Data['DevourNativeCommand']
        if($nativeCommand -is [string] -and $nativeCommand -cin @('--remove-owned-wfp-policy','--remove-legacy-owned-wfp-policy','--remove-owned-network-policy')){$details.native_command=$nativeCommand}
        $nativeExit=$exception.Data['DevourNativeCommandExit']
        if(($nativeExit -is [int] -or $nativeExit -is [long]) -and $nativeExit -ge [int]::MinValue -and $nativeExit -le [int]::MaxValue){$details.native_exit_code=[int]$nativeExit}
        $aclDetail=$exception.Data['DevourAclDetail']
        if($aclDetail -is [string]){$details.native_acl_detail=Protect-DevourInstallFailureText $aclDetail 512}
        $hostPath=$exception.Data['DevourPowerShellHost']
        if($hostPath -is [string]){$details.powershell_host=Protect-DevourInstallFailureText $hostPath 160}
        $hostMode=$exception.Data['DevourPowerShellLanguageMode']
        if($hostMode -is [string]){$details.powershell_language_mode=Protect-DevourInstallFailureText $hostMode 64}
        $hostExit=$exception.Data['DevourRetentionHostExit']
        if($hostExit -is [int]){$details.retention_host_exit=$hostExit}
        $hostStderr=$exception.Data['DevourRetentionStderr']
        if($hostStderr -is [string]){
            # Noninteractive Windows PowerShell emits errors as CLIXML. Keep
            # the actual Error text instead of its envelope or earlier spam.
            $rows=[regex]::Matches($hostStderr,'(?s)<S S="Error">(.*?)</S>')
            $projection=if($rows.Count){(@($rows|ForEach-Object {[Net.WebUtility]::HtmlDecode($_.Groups[1].Value) -replace '_x[0-9A-Fa-f]{4}_',' '}) -join ' ')}else{$hostStderr}
            if($projection.Length -gt 2048){$projection=$projection.Substring($projection.Length-2048)}
            $details.retention_stderr=Protect-DevourInstallFailureText $projection 384
            $details.retention_stderr_truncated=($exception.Data['DevourRetentionStderrTruncated'] -eq $true -or $hostStderr.Length -gt 384)
        }
        $path=$exception.Data['DevourNativeIoPath']
        if($path -is [string] -and $path.Length -gt 0){
            $details.native_path=Protect-DevourInstallFailureText -Text $path -Limit 320
        }
        $operation=$exception.Data['DevourNativeIoOperation']
        if($operation -is [string] -and $operation.Length -gt 0){
            $details.native_operation=[regex]::Replace((Protect-DevourInstallFailureText -Text $operation -Limit 64),'[^A-Za-z0-9_.:-]','_')
        }
        $cleanupPath=$exception.Data['DevourNativeIoCleanupPath']
        if($cleanupPath -is [string] -and $cleanupPath.Length -gt 0){
            $details.native_cleanup_path=Protect-DevourInstallFailureText -Text $cleanupPath -Limit 160
        }
        $cleanupOperation=$exception.Data['DevourNativeIoCleanupOperation']
        if($cleanupOperation -is [string] -and $cleanupOperation.Length -gt 0){
            $details.native_cleanup_operation=[regex]::Replace((Protect-DevourInstallFailureText -Text $cleanupOperation -Limit 64),'[^A-Za-z0-9_.:-]','_')
        }
        $cleanupError=$exception.Data['DevourNativeIoCleanupWin32']
        if(($cleanupError -is [int] -or $cleanupError -is [long] -or $cleanupError -is [uint32]) -and $cleanupError -ge [int]::MinValue -and $cleanupError -le [uint32]::MaxValue){$details.native_cleanup_error=[long]$cleanupError}
        $exception=$exception.InnerException
    }
    return $details
}
function ConvertFrom-DevourServiceBootstrapDetail {
    param([string]$Json,[string]$ExpectedAgentSha256,[datetime]$StartedUtc,[datetime]$NowUtc=[datetime]::UtcNow)
    try {
        if(-not $Json -or [Text.Encoding]::UTF8.GetByteCount($Json) -gt 1024 -or $ExpectedAgentSha256 -cnotmatch '^[A-Fa-f0-9]{64}$'){return $null}
        $ExpectedAgentSha256=$ExpectedAgentSha256.ToLowerInvariant()
        $detail=$Json|ConvertFrom-Json
        $keys=@('magic','image_sha256','timestamp_filetime','process_id','object','operation','store_error','failure_stage','win32')
        if(@($detail.PSObject.Properties).Count -ne $keys.Count){return $null}
        foreach($key in $keys){if(-not $detail.PSObject.Properties[$key] -or [regex]::Matches($Json,('"'+$key+'"\s*:')).Count -ne 1){return $null}}
        foreach($key in @('magic','image_sha256','object','operation')){if($detail.$key -isnot [string]){return $null}}
        # Native image hashing historically returns uppercase hex whereas the
        # installer pins lowercase. Hex casing is presentation, not identity;
        # require exactly 64 hex digits before the ordinal canonical comparison.
        if($detail.magic -cne 'RB_BOOT_DETAIL1' -or $detail.image_sha256 -cnotmatch '^[A-Fa-f0-9]{64}$' -or
           $detail.image_sha256.ToLowerInvariant() -cne $ExpectedAgentSha256){return $null}
        $objects=@('complete','network-primary','network-awg-reserve','network-hysteria','network-hysteria-reserve','network-xray','network-xray-reserve','network-openvpn','network-openvpn-lan','awg-primary','awg-reserve','hysteria-primary-adapter','hysteria-reserve-adapter','xray-primary-adapter','xray-reserve-adapter','awg-primary-adapter','awg-reserve-adapter','bootstrap-protection-release','inspection','UserspaceRecovery','AwgRecovery','WireGuardRecovery','RuntimeRecovery')
        $operations=@('complete','journal-snapshot','private-root-initialization','phase-record-read','phase-floor-read','phase-lock-read','phase-decode','adapter-absence','bootstrap-release-admission','inspection','Recover')
        if($objects -cnotcontains $detail.object -or $operations -cnotcontains $detail.operation){return $null}
        foreach($key in @('store_error','failure_stage','win32','process_id')){
            if(($detail.$key -isnot [int] -and $detail.$key -isnot [long]) -or $detail.$key -lt 0 -or $detail.$key -gt [uint32]::MaxValue){return $null}
        }
        if($detail.process_id -eq 0 -or ($detail.timestamp_filetime -isnot [long] -and $detail.timestamp_filetime -isnot [int]) -or
           $detail.timestamp_filetime -lt $StartedUtc.ToFileTimeUtc() -or $detail.timestamp_filetime -gt $NowUtc.AddSeconds(1).ToFileTimeUtc()){return $null}
        return ('RB_BOOT_DETAIL1: object={0}; operation={1}; store_error={2}; stage={3}; Win32={4}' -f $detail.object,$detail.operation,$detail.store_error,$detail.failure_stage,$detail.win32)
    }catch {
$r11Caught91003=(Initialize-DevourPrimaryFailure -Failure $_)
try {return $null
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught91003 -Secondary $_ -Result 'HandlingFailed'}
}
}
function Get-DevourServiceBootstrapDetail {
    param([string]$IdentityDirectory,[string]$ExpectedAgentSha256,[datetime]$StartedUtc)
    $held=$null;$stream=$null
    $r11Final91005=$null;try {try {
        # This fixed public diagnostic metadata file is never a state journal,
        # identity or cleanup authority. Reads retain the production path/ACL
        # admission lease and the very same leaf handle used for the bytes.
        if(-not [IO.Path]::IsPathRooted($IdentityDirectory)){return $null}
        $path=Join-Path ([IO.Path]::GetFullPath($IdentityDirectory)) 'bootstrap-detail-current.json'
        $held=Hold-DevourPrivilegedFile -Path $path
        $acl=[Security.AccessControl.RawSecurityDescriptor]::new([DevourPrivilegedPathNative]::Security($held),0)
        if($acl.Owner.Value -cnotin @('S-1-5-18','S-1-5-32-544') -or
           ($acl.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0 -or
           -not $acl.DiscretionaryAcl -or $acl.DiscretionaryAcl.Count -ne 2){return $null}
        $seen=@{}
        foreach($ace in $acl.DiscretionaryAcl){
            if($ace -isnot [Security.AccessControl.CommonAce] -or $ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed -or
               $ace.AceFlags -ne [Security.AccessControl.AceFlags]::None -or $ace.AccessMask -ne 0x1f01ff -or
               $ace.SecurityIdentifier.Value -cnotin @('S-1-5-18','S-1-5-32-544') -or $seen.ContainsKey($ace.SecurityIdentifier.Value)){return $null}
            $seen[$ace.SecurityIdentifier.Value]=$true
        }
        $stream=[IO.FileStream]::new($held,[IO.FileAccess]::Read)
        if($stream.Length -le 0 -or $stream.Length -gt 1024){return $null}
        $bytes=New-Object byte[] ([int]$stream.Length)
        $count=0;while($count -lt $bytes.Length){$n=$stream.Read($bytes,$count,$bytes.Length-$count);if($n -le 0){return $null};$count+=$n}
        $json=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)
        return ConvertFrom-DevourServiceBootstrapDetail -Json $json -ExpectedAgentSha256 $ExpectedAgentSha256 -StartedUtc $StartedUtc
    }catch {
$r11Caught91004=(Initialize-DevourPrimaryFailure -Failure $_)
try {return $null
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught91004 -Secondary $_ -Result 'HandlingFailed'}
}
    
}catch {$r11Final91005=(Initialize-DevourPrimaryFailure -Failure $_);throw}
finally {try {try {if($stream){$stream.Dispose()}elseif($held){$held.Dispose()}}catch {}} catch {Throw-DevourPrimaryFailure -Primary $r11Final91005 -Secondary $_ -Result 'FinalizerFailed'}}
}
function Initialize-DevourInstallFailureDetails {
    param($Failure)
    $exception=if($Failure -is [Exception]){$Failure}elseif($Failure){$Failure.Exception}else{$null}
    if(-not $exception -or $exception.Data['DevourFailureDetailsV1'] -is [string]){return}
    $origin=$exception.Data['DevourPrimaryOrigin']
    if($origin -is [Exception] -and $origin.Data['DevourFailureDetailsV1'] -is [string]){
        $exception.Data['DevourFailureDetailsV1']=$origin.Data['DevourFailureDetailsV1'];return
    }
    $source=if($origin -is [Exception]){$origin}else{$exception}
    # PowerShell's MethodInvocationException frequently hides the useful native
    # exception. Retain its innermost concrete error, never the final wrapper.
    for($depth=0;$depth -lt 8 -and $source.InnerException;$depth++){$source=$source.InnerException}
    $step=Get-Variable -Name DevourInstallFailureStep -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $file='';$line=0;$command='';$errorId=''
    if($Failure -is [Management.Automation.ErrorRecord]){
        $info=$Failure.InvocationInfo
        if($info){
            if($info.ScriptName){$file=[IO.Path]::GetFileName($info.ScriptName)}
            $line=[Math]::Max(0,$info.ScriptLineNumber)
            if($info.MyCommand){$command=$info.MyCommand.Name}
        }
        $errorId=$Failure.FullyQualifiedErrorId
    }
    if(-not $step){$step=if($command){$command}else{'Unspecified'}}
    # ASCII identifiers and a basename only: never an invocation or user path.
    $step=[regex]::Replace([string]$step,'[^A-Za-z0-9_.-]','_')
    $file=[regex]::Replace([string]$file,'[^A-Za-z0-9_.-]','_')
    $command=[regex]::Replace([string]$command,'[^A-Za-z0-9_.-]','_')
    $errorId=Protect-DevourInstallFailureText $errorId 160
    $details=[ordered]@{
        step=$(if($step.Length -gt 80){$step.Substring(0,80)}else{$step})
        exception_type=$source.GetType().FullName
        message=(Protect-DevourInstallFailureText $source.Message)
        hresult=$source.HResult
        source_file=$(if($file.Length -gt 80){$file.Substring(0,80)}else{$file})
        source_line=$line
        function=$(if($command.Length -gt 80){$command.Substring(0,80)}else{$command})
        error_id=$errorId
    }
    $nativeDetails=Get-DevourNativeIoFailureDetails $exception
    foreach($key in $nativeDetails.Keys){$details[$key]=$nativeDetails[$key]}
    # A timeout or pending-debt census can be frozen inside the bounded runner,
    # before the maintenance caller gets control back. Capture its fixed verb
    # on that first snapshot, without later modifying immutable first details.
    $nativeCommand=Get-Variable -Name DevourInstallNativeCommand -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if(-not$details.Contains('native_command') -and $nativeCommand -is [string] -and
       $nativeCommand -cin @('--remove-owned-wfp-policy','--remove-legacy-owned-wfp-policy','--remove-owned-network-policy')){$details.native_command=$nativeCommand}
    # SCM is observed after the failed start, before this immutable snapshot.
    # It supplements the original failure; it must not replace the first pair.
    $serviceOrigin=if($origin -is [Exception]){$origin}else{$exception}
    $serviceReason=$serviceOrigin.Data['DevourObservedServiceBootstrapReason']
    if($serviceReason -is [int] -and $serviceReason -ge 0 -and $serviceReason -le 15){
        $details.service_bootstrap_reason=$serviceReason
    }
    $bootDetail=$serviceOrigin.Data['DevourServiceBootstrapDetail']
    if($bootDetail -is [string] -and $bootDetail.Length -le 256 -and
       $bootDetail -cmatch '^RB_BOOT_DETAIL1: object=[A-Za-z][A-Za-z0-9-]{0,31}; operation=[A-Za-z][A-Za-z0-9-]{0,31}; store_error=[0-9]{1,10}; stage=[0-9]{1,10}; Win32=[0-9]{1,10}$'){
        $details.service_bootstrap_detail=$bootDetail
    }
    $json=$details|ConvertTo-Json -Compress -Depth 3
    # Reserve room for all fixed-result metadata within the native 4096 bytes.
    if([Text.Encoding]::UTF8.GetByteCount($json) -gt 2048){$details.message='[message omitted: diagnostic byte bound]';$details.error_id='';$json=$details|ConvertTo-Json -Compress -Depth 3}
    if([Text.Encoding]::UTF8.GetByteCount($json) -gt 2048){
        if($details.Contains('native_path')){$details.native_path=Protect-DevourInstallFailureText -Text $details.native_path -Limit 224}
        if($details.Contains('native_cleanup_path')){$details.native_cleanup_path=Protect-DevourInstallFailureText -Text $details.native_cleanup_path -Limit 128}
        $json=$details|ConvertTo-Json -Compress -Depth 3
    }
    foreach($field in @('retention_stderr','native_acl_detail','native_path','native_cleanup_path','powershell_host')){
        if([Text.Encoding]::UTF8.GetByteCount($json) -le 2048){break}
        if($details.Contains($field)){$details[$field]=Protect-DevourInstallFailureText $details[$field] 128;$json=$details|ConvertTo-Json -Compress -Depth 3}
    }
    $exception.Data['DevourFailureDetailsV1']=$json
}
function Get-DevourInstallFailureMessages {
    return @{
        RB_INSTALL_OK='Devour core installation completed. Optional component details are recorded separately.'
        RB_INSTALL_FAILED='Installation failed. Review the protected install log and retry after recovery.'
        RB_PROVISION_FAILED='Agent provisioning failed. Existing recovery records are retained.'
        RB_ACCOUNT_NOT_INDIVIDUAL='The intended account is not a proved enabled individual Windows user. Sign in as that user and retry.'
        RB_ACCOUNT_PROOF_CORRUPT='Protected individual-user evidence is invalid. Trusted account recovery is required.'
        RB_TARGET_USER_REQUIRED='An explicit intended desktop user SID is required when installing as SYSTEM or another administrator.'
        RB_TARGET_USER_INVALID='The intended desktop user SID is invalid or identifies a non-user account.'
        RB_INSTALL_NOT_ACKNOWLEDGED='The unsigned installation requires explicit acknowledgement.'
        RB_INSTALL_LOG_UNSAFE='The protected install log namespace cannot be verified. No unsafe log path is used.'
        RB_CUTOVER_PREFLIGHT='New package preflight failed before service stop. The active installation was not changed.'
        RB_PREFLIGHT_BOOTSTRAP='New agent bootstrap validation refused before service stop. The active installation was not changed.'
        RB_CUTOVER_RECEIPT='Protected forward-recovery receipt refused. Keep the receipt and use a trusted package.'
        RB_CLIENT_REBOOT_REQUIRED='Windows has a pending Devour application replacement. Restart Windows, then run this installer again.'
        RB_CUTOVER_STOP='Devour is still stopping. Wait for the operation to finish, then retry the installer. Keep the protected recovery records.'
        RB_CUTOVER_OWNED_CLEANUP='Product-owned guard cleanup failed. Recovery records are retained.'
        RB_CUTOVER_HELPER_REMOVE='Stopped legacy helper removal failed. Main-service publication was refused.'
        RB_CUTOVER_AGENT_COPY='New agent publication failed. The protected prepared tuple is retained for forward recovery.'
        RB_CUTOVER_REGISTRY='Protected registry tuple publication failed. The prepared tuple is retained for forward recovery.'
        RB_CUTOVER_HISTORY='Protected install history publication failed. The prepared tuple is retained for forward recovery.'
        RB_CUTOVER_SCM='Fixed service registration failed. The prepared tuple is retained for forward recovery.'
        RB_AGENT_START_FAILED='Published agent failed to start. Read rollback_result and protected failure_details before retrying the same or a newer trusted package.'
        RB_AGENT_IMAGE_ACCESS='Published agent image access for retained users could not be verified. Keep the forward-recovery package; service Running alone is not success.'
        RB_AGENT_ADMISSION='Running agent identity-query admission rights could not be verified. Keep the forward-recovery package and use trusted recovery.'
        RB_OPENVPN_CANDIDATE='Pinned OpenVPN installer or manifest verification refused before service stop. The active installation was not changed.'
        RB_OPENVPN_EXISTING_REQUIRED='The pinned OpenVPN runtime is missing or differs. Use the matching Devour Setup.exe to install its prerequisite; this MSI cannot install or repair OpenVPN.'
        RB_OPENVPN_INSTALL_FAILED='OpenVPN installation failed after service stop. Devour stays stopped; keep the protected stage and retry the same trusted package.'
        RB_OPENVPN_VERIFY_FAILED='Installed OpenVPN runtime or owned adapters failed verification. Devour stays stopped; retry the same trusted package or use independent owned-guard recovery.'
        RB_OPENVPN_ADAPTER_REFUSED='A reserved OpenVPN adapter is foreign or conflicting. No service stop is permitted.'
        RB_OPENVPN_INTENT='The protected OpenVPN recovery intent is inconsistent. Use the exact original full package or protected operator recovery.'
        RB_PREFLIGHT_SCRATCH='Preflight scratch cleanup could not be proved. Original recovery and identity are retained.'
    }
}
# The pair is immutable within an invocation; no Add-Type is needed to freeze it.
# This is diagnostic provenance, never persisted authority or public input.
function Initialize-DevourPrimaryFailure {
    param($Failure,[string]$DefaultCode='',[switch]$Primary)
    $exception=if($Failure -is [Exception]){$Failure}elseif($Failure){$Failure.Exception}else{$null}
    if(-not $exception){return $Failure}
    # PowerShell wraps terminating .NET and script-method failures. Keep the
    # ErrorRecord for its call site and the underlying exception for provenance.
    $origin=Get-DevourPrimaryOrigin $exception
    if([Object]::ReferenceEquals($origin,$exception) -and $exception -is [Management.Automation.MethodInvocationException]){
        for($depth=0;$depth -lt 8 -and $origin.InnerException;$depth++){
            if($origin -isnot [Management.Automation.MethodInvocationException] -and $origin.GetType() -ne [Management.Automation.RuntimeException]){break}
            $origin=$origin.InnerException
        }
        $origin=Get-DevourPrimaryOrigin $origin
        if(-not[Object]::ReferenceEquals($origin,$exception)){$exception.Data['DevourPrimaryOrigin']=$origin}
    }
    Initialize-DevourInstallFailureDetails $Failure
    $messages=Get-DevourInstallFailureMessages
    $existing=$exception.Data['DevourPrimaryPairV1']
    if($null -eq $existing){$existing=$origin.Data['DevourPrimaryPairV1']}
    if($existing -is [Tuple[string,int]] -and $messages.Keys -ccontains $existing.Item1 -and $existing.Item2 -ge 0 -and $existing.Item2 -le 15){
        $exception.Data['DevourPrimaryPairV1']=$existing
        if($Primary){Save-DevourAttemptPrimary $Failure}
        return $Failure
    }
    if(-not $DefaultCode){
        $stage=Get-Variable -Name DevourPrimaryStageDefault -Scope Script -ValueOnly -ErrorAction SilentlyContinue
        $DefaultCode=if($stage){$stage}else{'RB_PROVISION_FAILED'}
    }
    if($messages.Keys -cnotcontains $DefaultCode){$DefaultCode='RB_INSTALL_FAILED'}
    $code=$DefaultCode;$reason=0;$candidate=$origin.Data['DevourFailureCode']
    if($candidate -is [string] -and $messages.Keys -ccontains $candidate -and
       ($candidate -cnotin @('RB_INSTALL_FAILED','RB_PROVISION_FAILED') -or $DefaultCode -cin @('RB_INSTALL_FAILED','RB_PROVISION_FAILED'))){$code=$candidate}
    $candidate=$origin.Data['BootstrapReason']
    if($candidate -is [int] -and $candidate -ge 1 -and $candidate -le 15){$reason=$candidate}
    $pair=[Tuple[string,int]]::new($code,$reason)
    $origin.Data['DevourPrimaryPairV1']=$pair
    $exception.Data['DevourPrimaryPairV1']=$pair
    if($Primary){Save-DevourAttemptPrimary $Failure}
    return $Failure
}
function Get-DevourSecondaryResults {
    param($Values)
    $allowed=@('ReceiptWriteSucceeded','ReceiptWriteFailed','ScratchCleanupSucceeded','ScratchCleanupRefused','HandlingFailed','FinalizerFailed','ReportingFailed','BootstrapReasonReadFailed','BootstrapReasonReadSucceeded','RollbackFailed','TerminalPrimaryConflict','OwnedWfpCleanupSucceeded','OwnedWfpCleanupFailed')
    $result=@();foreach($value in @($Values)){if($value -is [string] -and $allowed -ccontains $value -and $result -cnotcontains $value){$result+=$value}}
    return ,$result
}
function Get-DevourInstallFailure {
    param($ErrorRecord,[string]$DefaultCode='RB_INSTALL_FAILED')
    $messages=Get-DevourInstallFailureMessages
    if($messages.Keys -cnotcontains $DefaultCode){$DefaultCode='RB_INSTALL_FAILED'}
    $code=$DefaultCode;$bootstrap=0;$rollback='NotAttempted';$secondary=@()
    $exception=if($ErrorRecord -is [Exception]){$ErrorRecord}elseif($ErrorRecord){$ErrorRecord.Exception}else{$null}
    if($exception){
        [void](Initialize-DevourPrimaryFailure -Failure $ErrorRecord -DefaultCode $DefaultCode)
        $pair=$exception.Data['DevourPrimaryPairV1']
        # Read an existing pair; the caller default and mutable raw Data no longer apply.
        $code=$pair.Item1;$bootstrap=$pair.Item2
        $value=$exception.Data['RollbackResult']
        if($value -is [string] -and $value -cin @('NotAttempted','BeforeTransactionRestored','BeforeTransactionIncomplete','Restored','Incomplete','RestoredBackupRetained','ForwardRecovered','ForwardRecoveryIncomplete')){$rollback=$value}
        $secondary=Get-DevourSecondaryResults $exception.Data['SecondaryResults']
    }
    if($exception -and $exception.Data['DevourNoTerminalResult'] -eq $true){$code='RB_INSTALL_SCRIPT_FAILED';$bootstrap=0;$messages[$code]='The installation attempt reported no terminal result. Keep the attempt id and contact support.'}
    $reasons=@('RB_BOOT_OK','RB_BOOT_DOCUMENT','RB_BOOT_CONFIGURATION','RB_BOOT_POLICY','RB_BOOT_INDIVIDUAL_USER','RB_BOOT_NAMESPACE','RB_BOOT_PIN','RB_BOOT_IDENTITY','RB_BOOT_USER_SCOPES','RB_BOOT_PROTECTION_STATE','RB_BOOT_OWNER_SCOPE','RB_BOOT_RUNTIME_INITIALIZATION','RB_BOOT_RUNTIME_RECOVERY','RB_BOOT_PIPE','RB_BOOT_ENVIRONMENT','RB_BOOT_SCOPE_RECEIPT')
    return [pscustomobject]@{Code=$code;Message=$messages[$code];BootstrapReason=$bootstrap;BootstrapCode=$reasons[$bootstrap];RollbackResult=$rollback;SecondaryResults=@($secondary)}
}
function New-DevourInstallException {
    param([string]$Code='RB_PROVISION_FAILED',$SourceFailure,[string]$RollbackResult='',[string]$ContextMessage='',[string]$SecondaryResult='')
    $messages=Get-DevourInstallFailureMessages
    if($messages.Keys -cnotcontains $Code){$Code='RB_PROVISION_FAILED'}
    $failure=if($SourceFailure){Get-DevourInstallFailure $SourceFailure $Code}else{
        # A newly raised exception is not yet caught. Its origin stage freezes it.
        [pscustomobject]@{Code=$Code;Message=$messages[$Code];BootstrapReason=0;RollbackResult='NotAttempted';SecondaryResults=@()}
    }
    # Context is retained for existing internal callers, never admitted by mapper.
    $exception=[Exception]::new($(if($ContextMessage){$ContextMessage}else{$failure.Code+': '+$failure.Message}))
    $exception.Data['DevourFailureCode']=$failure.Code
    $exception.Data['BootstrapReason']=$failure.BootstrapReason
    $exception.Data['RollbackResult']=$failure.RollbackResult
    $exception.Data['SecondaryResults']=@($failure.SecondaryResults)+@($SecondaryResult|Where-Object {$_})
    $exception.Data['SecondaryResults']=Get-DevourSecondaryResults $exception.Data['SecondaryResults']
    $source=if($SourceFailure -is [Exception]){$SourceFailure}elseif($SourceFailure){$SourceFailure.Exception}else{$null}
    if($source){
        $exception.Data['DevourPrimaryPairV1']=$source.Data['DevourPrimaryPairV1']
        $exception.Data['DevourFailureDetailsV1']=$source.Data['DevourFailureDetailsV1']
        if($source.Data['DevourNoTerminalResult'] -eq $true){$exception.Data['DevourNoTerminalResult']=$true}
        $origin=$source.Data['DevourPrimaryOrigin']
        $exception.Data['DevourPrimaryOrigin']=if($origin -is [Exception]){$origin}else{$source}
    }
    if($source -and $source.Data['OpenVpnAfterStop'] -is [bool] -and $source.Data['OpenVpnAfterStop']){
        # Fixed control-flow marker, not diagnostic text. Shared-runtime changes
        # must still select forward recovery rather than ordinary file rollback.
        $exception.Data['OpenVpnAfterStop']=$true
    }
    if($RollbackResult){
        if($RollbackResult -cin @('NotAttempted','BeforeTransactionRestored','BeforeTransactionIncomplete','Restored','Incomplete','RestoredBackupRetained','ForwardRecovered','ForwardRecoveryIncomplete')){$exception.Data['RollbackResult']=$RollbackResult}
    }
    return $exception
}
function Get-DevourPrimaryOrigin {
    param($ErrorRecord)
    $exception=if($ErrorRecord -is [Exception]){$ErrorRecord}elseif($ErrorRecord){$ErrorRecord.Exception}else{$null}
    if(-not $exception){return $null}
    $origin=$exception.Data['DevourPrimaryOrigin']
    return $(if($origin -is [Exception]){$origin}else{$exception})
}
function Throw-DevourPrimaryFailure {
    param($Primary,$Secondary,[string]$Result='HandlingFailed',[string]$DefaultCode='RB_PROVISION_FAILED')
    if(-not $Primary){throw (New-DevourInstallException -Code $DefaultCode -SourceFailure $Secondary -SecondaryResult $Result)}
    # A deliberate bare rethrow or factory wrapper of this SAME primary is not
    # a second fault. Keep its already verified stage/rollback/secondary fields.
    $first=Get-DevourPrimaryOrigin $Primary;$next=Get-DevourPrimaryOrigin $Secondary
    if($next -and [Object]::ReferenceEquals($first,$next)){throw $Secondary}
    [void](Initialize-DevourPrimaryFailure -Failure $Primary)
    $verified=Get-DevourInstallFailure $Primary
    $context=if($Primary -is [Exception]){$Primary.Message}else{$Primary.Exception.Message}
    # Internal context remains the FIRST error, never the secondary exception.
    # The fixed diagnostics mapper does not read this text.
    throw (New-DevourInstallException -Code $verified.Code -SourceFailure $Primary -SecondaryResult $Result -ContextMessage $context)
}
function Initialize-DevourInstallLogNative {
    Initialize-DevourInstallerNative
}

function Read-DevourInstallAttempt {
    param([string]$AttemptId)
    Initialize-DevourInstallLogNative
    $raw=[DevourInstallLogNative]::Read($AttemptId)
    if(-not $raw){return $null}
    $lines=$raw -split "`n";$doc=$lines[0]|ConvertFrom-Json
    if($doc.magic -cne 'RBINSTALLRESULT1'){throw 'Unknown attempt record'}
    $pending=($doc.PSObject.Properties['state'] -and $doc.state -ceq 'PENDING') -or
        (-not $doc.PSObject.Properties['state'] -and $doc.code -ceq 'RB_INSTALL_BEGIN')
    if($pending){return [pscustomobject]@{State='PENDING'}}
    $messages=Get-DevourInstallFailureMessages
    if(($doc.PSObject.Properties['state'] -and $doc.state -cne 'TERMINAL') -or
       $messages.Keys -cnotcontains $doc.code -or ($doc.bootstrap_reason -isnot [int] -and $doc.bootstrap_reason -isnot [long]) -or $doc.bootstrap_reason -lt 0 -or $doc.bootstrap_reason -gt 15){throw 'Invalid terminal'}
    if($doc.PSObject.Properties['state'] -and $lines[0] -cne (([ordered]@{magic='RBINSTALLRESULT1';state='TERMINAL';code=$doc.code;bootstrap_reason=$doc.bootstrap_reason})|ConvertTo-Json -Compress)){throw 'Noncanonical terminal'}
    $results=@();$rollback='NotAttempted';$details=$null
    if($doc.PSObject.Properties['secondary_results']){$results=Get-DevourSecondaryResults $doc.secondary_results}
    if($doc.PSObject.Properties['rollback_result']){$rollback=$doc.rollback_result}
    foreach($line in $lines|Select-Object -Skip 1){
        try {
        $note=$line|ConvertFrom-Json
        if($note.magic -cne 'RBINSTALLAUX1'){throw 'Invalid metadata'}
        if($note.PSObject.Properties['result']){$results=Get-DevourSecondaryResults (@($results)+@($note.result))}
        if($note.PSObject.Properties['rollback_result']){$rollback=$note.rollback_result}
        if(-not $details -and $note.PSObject.Properties['failure_details']){$details=$note.failure_details}
        }catch {$results=Get-DevourSecondaryResults (@($results)+@('ReportingFailed'))}
    }
    return [pscustomobject]@{State='TERMINAL';Code=$doc.code;Reason=$doc.bootstrap_reason;SecondaryResults=$results;RollbackResult=$rollback;FailureDetails=$details}
}
function Start-DevourInstallAttempt {
    param([string]$AttemptId)
    if(-not $AttemptId){$AttemptId=[Guid]::NewGuid().ToString('D')}
    $Script:DevourAttemptId=$AttemptId;$Script:DevourAttemptPrimary=$null;$Script:DevourChildAttemptStarted=$false
    $Script:DevourAttemptFailureDetails=$null;$Script:DevourInstallFailureStep=''
    return $AttemptId
}
function Write-DevourPendingInstallAttempt {
    param([string]$AttemptId)
    Initialize-DevourInstallLogNative
    $record='{"magic":"RBINSTALLRESULT1","state":"PENDING"}'
    [void][DevourInstallLogNative]::Write($AttemptId,$record)
}
function Write-DevourCommittedInstallSuccess {
    param([Parameter(Mandatory)][string]$AttemptId)
    # Strict native commit keeps the protected handle/ACL checks and performs
    # the PENDING -> terminal transition atomically; missing/foreign/failure
    # records never become a successful installation.
    Initialize-DevourInstallLogNative
    $written=[DevourInstallLogNative]::CommitSuccess($AttemptId)
    if(-not $written){throw 'Protected installation commit did not publish a terminal result.'}
    $confirmed=Read-DevourInstallAttempt $AttemptId
    if(-not $confirmed -or $confirmed.State -cne 'TERMINAL' -or $confirmed.Code -cne 'RB_INSTALL_OK' -or $confirmed.Reason -ne 0){
        throw 'Protected installation commit result did not verify as terminal success.'
    }
    Write-DevourOptionalOpenVpnResult -AttemptId $AttemptId
}
function Save-DevourAttemptPrimary {
    param($Failure)
    $exception=if($Failure -is [Exception]){$Failure}else{$Failure.Exception}
    $id=Get-Variable DevourAttemptId -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if(-not $id -or $exception.Data['DevourNoTerminalResult'] -eq $true){return}
    if($Script:DevourAttemptPrimary){
        $candidate=$exception.Data['DevourPrimaryPairV1']
        if($candidate.Item1 -cne $Script:DevourAttemptPrimary.Item1 -or $candidate.Item2 -ne $Script:DevourAttemptPrimary.Item2){$exception.Data['SecondaryResults']=Get-DevourSecondaryResults (@($exception.Data['SecondaryResults'])+@('TerminalPrimaryConflict'))}
        $exception.Data['DevourPrimaryPairV1']=$Script:DevourAttemptPrimary
        if($Script:DevourAttemptFailureDetails){$exception.Data['DevourFailureDetailsV1']=$Script:DevourAttemptFailureDetails}
        return
    }
    $Script:DevourAttemptPrimary=$exception.Data['DevourPrimaryPairV1']
    $Script:DevourAttemptFailureDetails=$exception.Data['DevourFailureDetailsV1']
    try {
        $pair=$Script:DevourAttemptPrimary
        $record=[ordered]@{magic='RBINSTALLRESULT1';state='TERMINAL';code=$pair.Item1;bootstrap_reason=$pair.Item2}
        Initialize-DevourInstallLogNative
        # Native Read never creates the root. Before it exists, memory only.
        [void][DevourInstallLogNative]::Freeze($id,($record|ConvertTo-Json -Compress))
        if($Script:DevourAttemptFailureDetails){[void][DevourInstallLogNative]::Append($id,('{"magic":"RBINSTALLAUX1","failure_details":'+$Script:DevourAttemptFailureDetails+'}'))}
    }catch{
        # A reused attempt id may already hold a terminal. It remains authoritative.
        try {$retained=Read-DevourInstallAttempt $id;if($retained -and $retained.State -ceq 'TERMINAL'){$Script:DevourAttemptPrimary=[Tuple[string,int]]::new($retained.Code,$retained.Reason);$exception.Data['DevourPrimaryPairV1']=$Script:DevourAttemptPrimary;if($retained.FailureDetails){$Script:DevourAttemptFailureDetails=$retained.FailureDetails|ConvertTo-Json -Compress -Depth 3;$exception.Data['DevourFailureDetailsV1']=$Script:DevourAttemptFailureDetails};$exception.Data['SecondaryResults']=Get-DevourSecondaryResults (@($exception.Data['SecondaryResults'])+@('TerminalPrimaryConflict'))}}catch{ }
        $exception.Data['SecondaryResults']=Get-DevourSecondaryResults (@($exception.Data['SecondaryResults'])+@('ReportingFailed'))
    }
}
function Get-DevourFirstInstallFailure {
    param($ErrorRecord,[string]$AttemptId,[string]$DefaultCode='RB_INSTALL_FAILED')
    $exception=if($ErrorRecord -is [Exception]){$ErrorRecord}else{$ErrorRecord.Exception}
    try {
        $record=Read-DevourInstallAttempt $AttemptId
        if($record -and $record.State -ceq 'TERMINAL'){
            $exception.Data['DevourPrimaryPairV1']=[Tuple[string,int]]::new($record.Code,$record.Reason)
            $exception.Data['SecondaryResults']=Get-DevourSecondaryResults (@($exception.Data['SecondaryResults'])+@($record.SecondaryResults))
            $exception.Data['RollbackResult']=$record.RollbackResult
            if($record.FailureDetails){$exception.Data['DevourFailureDetailsV1']=$record.FailureDetails|ConvertTo-Json -Compress -Depth 3}
            return $ErrorRecord
        }
    }catch {
        $exception.Data['SecondaryResults']=Get-DevourSecondaryResults (@($exception.Data['SecondaryResults'])+@('ReportingFailed'))
    }
    if((Get-Variable DevourChildAttemptStarted -Scope Script -ValueOnly -ErrorAction SilentlyContinue) -and $exception.Data['DevourPrimaryPairV1'] -isnot [Tuple[string,int]]){$exception.Data['DevourNoTerminalResult']=$true}
    return (Initialize-DevourPrimaryFailure $ErrorRecord $DefaultCode -Primary)
}
function Write-DevourStableInstallFailure {
    param($ErrorRecord,[string]$AttemptId,[string]$DefaultCode='RB_INSTALL_FAILED')
    $exception=if($ErrorRecord -is [Exception]){$ErrorRecord}else{$ErrorRecord.Exception}
    [void](Initialize-DevourPrimaryFailure $ErrorRecord $DefaultCode -Primary)
    $failure=Get-DevourInstallFailure $ErrorRecord $DefaultCode
    try {
        Initialize-DevourInstallLogNative
        if($exception.Data['DevourFailureDetailsV1']){[void][DevourInstallLogNative]::Append($AttemptId,('{"magic":"RBINSTALLAUX1","failure_details":'+$exception.Data['DevourFailureDetailsV1']+'}'))}
        $cleanupDetails=Get-DevourFailureCleanupDetails $ErrorRecord
        if($cleanupDetails){[void][DevourInstallLogNative]::Append($AttemptId,('{"magic":"RBINSTALLAUX1","failure_cleanup_details":'+$cleanupDetails+'}'))}
        foreach($result in $failure.SecondaryResults){[void][DevourInstallLogNative]::Append($AttemptId,('{"magic":"RBINSTALLAUX1","result":"'+$result+'"}'))}
        [void][DevourInstallLogNative]::Append($AttemptId,('{"magic":"RBINSTALLAUX1","rollback_result":"'+$failure.RollbackResult+'"}'))
    }catch {
        $exception.Data['SecondaryResults']=Get-DevourSecondaryResults (@($exception.Data['SecondaryResults'])+@('ReportingFailed'))
    }
    $sub=if($failure.BootstrapReason){' ['+$failure.BootstrapCode+']'}else{''}
    [Console]::Out.WriteLine($failure.Code+': '+$failure.Message+$sub)
    # stderr remains useful when the protected writer itself was refused.
    # JSON escapes keep the reason readable even in a legacy ANSI MSI sink.
    try {
        $fallback=[ordered]@{code=$failure.Code;message=(Protect-DevourInstallFailureText $exception.Message 384);powershell_host=$PSHOME;powershell_language_mode=[string]$ExecutionContext.SessionState.LanguageMode}
        $nativeFallback=Get-DevourNativeIoFailureDetails $exception
        foreach($field in @('native_error','native_path','native_acl_detail','powershell_host','powershell_language_mode','retention_host_exit','retention_stderr','retention_stderr_truncated')){
            if($nativeFallback.Contains($field)){$fallback[$field]=if($nativeFallback[$field] -is [string]){Protect-DevourInstallFailureText $nativeFallback[$field] 384}else{$nativeFallback[$field]}}
        }
        $text=$fallback|ConvertTo-Json -Compress
        $text=[regex]::Replace($text,'[^\u0000-\u007f]',{param($m)'\u'+([int][char]$m.Value).ToString('x4')})
        [Console]::Error.WriteLine('RB_INSTALL_FALLBACK1 '+$text)
    }catch { }
    if($failure.Code -cin @('RB_PREFLIGHT_BOOTSTRAP','RB_CUTOVER_OWNED_CLEANUP')){
        # The protected attempt remains authoritative, but MSI verbose logs
        # must also distinguish a native refusal from a pre-process exception.
        if($failure.Code -ceq 'RB_PREFLIGHT_BOOTSTRAP'){[Console]::Out.WriteLine('RB_BOOT_FAILURE reason='+$failure.BootstrapReason+'; code='+$failure.BootstrapCode)}
        try {
            $raw=$exception.Data['DevourFailureDetailsV1']
            if($raw -is [string] -and [Text.Encoding]::UTF8.GetByteCount($raw) -le 2048){
                $record=$raw|ConvertFrom-Json -ErrorAction Stop
                $safe=[ordered]@{}
                foreach($field in @('step','exception_type','message','source_file','native_operation','native_command')){
                    if($record.PSObject.Properties[$field]){$safe[$field]=Protect-DevourInstallFailureText -Text ([string]$record.$field) -Limit 384}
                }
                foreach($field in @('hresult','source_line','native_error','native_exit_code')){
                    if($record.PSObject.Properties[$field] -and $record.$field -is [ValueType]){$safe[$field]=[long]$record.$field}
                }
                [Console]::Out.WriteLine('RB_INSTALL_DETAIL1 '+($safe|ConvertTo-Json -Depth 2 -Compress))
            }
        }catch { } # A diagnostic projection must not replace the first failure.
    }
}
function Get-DevourFailureCleanupDetails {
    param($Failure)
    $exception=if($Failure -is [Exception]){$Failure}elseif($Failure){$Failure.Exception}else{$null}
    if(-not$exception){return ''}
    $origin=$exception.Data['DevourPrimaryOrigin'];if($origin -is [Exception]){$exception=$origin}
    $raw=$exception.Data['DevourFailureCleanupDetailsV1']
    if($raw -isnot [string] -or [Text.Encoding]::UTF8.GetByteCount($raw) -gt 1600){return ''}
    try {
        $value=$raw|ConvertFrom-Json -ErrorAction Stop
        if($value.operation -cne 'RemoveDevourOwnedWfp'){return ''}
        $result=[ordered]@{operation='RemoveDevourOwnedWfp'}
        foreach($field in @('exception_type','message','native_path','native_operation')){
            if($value.PSObject.Properties[$field]){$result[$field]=Protect-DevourInstallFailureText -Text ([string]$value.$field) -Limit 240}
        }
        foreach($field in @('win32_error','native_error')){
            if($value.PSObject.Properties[$field] -and ($value.$field -is [int] -or $value.$field -is [long]) -and $value.$field -ge 0 -and $value.$field -le [uint32]::MaxValue){$result[$field]=[long]$value.$field}
        }
        return ($result|ConvertTo-Json -Compress -Depth 3)
    }catch{
$r11Caught91006=(Initialize-DevourPrimaryFailure -Failure $_)
try {return ''
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught91006 -Secondary $_ -Result 'HandlingFailed'}
}
}

# Optional component diagnostics never choose or replace the core terminal pair.
function Get-DevourOptionalComponentReasonCode {
    param([string]$Text,[string]$Code='',[int]$NativeError=0)
    $known=@('component_missing','access_denied','integrity_rejected','driver_unavailable','component_unavailable')
    if($Text -and $known -contains $Text){return $Text.ToLowerInvariant()}
    if($NativeError -eq 0 -and $Text -and $Text -match '(?i)\bwin32\s*(?:=\s*|\s+)([0-9]{1,10})(?=[;})\s]|$)'){
        [int]$parsed=0
        if([int]::TryParse($Matches[1],[ref]$parsed)){$NativeError=$parsed}
    }
    if($NativeError -eq 5){return 'access_denied'}
    if($NativeError -in @(2,3)){return 'component_missing'}
    switch($Code.ToUpperInvariant()){
        'RB_BOOT_PIN' {return 'integrity_rejected'}
        'RB_OPENVPN_CANDIDATE' {return 'integrity_rejected'}
        'RB_OPENVPN_EXISTING_REQUIRED' {return 'component_missing'}
        'RB_OPENVPN_ADAPTER_REFUSED' {return 'driver_unavailable'}
    }
    # Never feed localized text through the native ASCII registry reader.
    # The protected optional record below retains the complete bounded reason.
    return 'component_unavailable'
}

function Get-DevourOpenVpnSetupFailureReason {
    param([string]$Hex)
    if(-not $Hex){return ''}
    if($Hex.Length -gt 1200 -or ($Hex.Length % 2) -ne 0 -or $Hex -cnotmatch '^[0-9a-fA-F]+$'){
        return 'RB_OPENVPN_SETUP: Invalid optional prerequisite diagnostic; OpenVPN is disabled.'
    }
    $bytes=[byte[]]::new($Hex.Length/2)
    for($i=0;$i -lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($Hex.Substring($i*2,2),16)}
    try {return Protect-DevourInstallFailureText -Text ([Text.UTF8Encoding]::new($false,$true).GetString($bytes)) -Limit 600}
    catch {
        $r11Caught580=(Initialize-DevourPrimaryFailure -Failure $_)
        try {return 'RB_OPENVPN_SETUP: Invalid UTF-8 prerequisite diagnostic; OpenVPN is disabled.'}
        catch {Throw-DevourPrimaryFailure -Primary $r11Caught580 -Secondary $_ -Result 'HandlingFailed'}
    }
}

function Set-DevourOptionalOpenVpnFailure {
    param($Failure,[string]$Stage)
    # Bound and sanitize in memory. The optional stage temporarily suppresses
    # its attempt id; no component exception can terminalize the core attempt.
    $exception=if($Failure -is [Exception]){$Failure}elseif($Failure){$Failure.Exception}else{$null}
    if(-not $exception){$exception=[Exception]::new('OpenVPN optional component verification failed.')}
    $retained=Get-Variable DevourOptionalOpenVpnRecord -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if($retained -is [string] -and $retained.Length -gt 0){return}
    $mapped=Get-DevourInstallFailure $exception 'RB_OPENVPN_VERIFY_FAILED'
    $origin=Get-DevourPrimaryOrigin $exception
    if($origin -is [Exception]){$exception=$origin}
    $stageText=if($Stage -cmatch '^[A-Za-z][A-Za-z0-9]{0,47}$'){$Stage}else{'OptionalComponent'}
    $message=Protect-DevourInstallFailureText -Text $exception.Message -Limit 384
    $details=[ordered]@{component='OpenVPN';component_code=$mapped.Code;step=$stageText;
        exception_type=$exception.GetType().FullName;message=$message;source_file='';source_line=0}
    $nativeDetails=Get-DevourNativeIoFailureDetails $exception
    foreach($key in $nativeDetails.Keys){$details[$key]=$nativeDetails[$key]}
    $stored=$exception.Data['DevourFailureDetailsV1']
    if($stored -is [string] -and $stored.Length -le 4096){
        try {
            $origin=$stored|ConvertFrom-Json
            $details.exception_type=Protect-DevourInstallFailureText -Text ([string]$origin.exception_type) -Limit 100
            if($origin.PSObject.Properties['message'] -and $origin.message -is [string]){$details.message=Protect-DevourInstallFailureText -Text $origin.message -Limit 384}
            $details.source_file=Protect-DevourInstallFailureText -Text ([string]$origin.source_file) -Limit 64
            $details.source_line=[Math]::Max(0,[Math]::Min(1000000,[long]$origin.source_line))
            # A parent process can have only the protected first-origin JSON,
            # without the original native exception object. Preserve that same
            # bounded metadata in the optional record instead of dropping it.
            if($origin.PSObject.Properties['native_error'] -and ($origin.native_error -is [int] -or $origin.native_error -is [long]) -and $origin.native_error -ge 0 -and $origin.native_error -le [int]::MaxValue){$details.native_error=[int]$origin.native_error}
            if($origin.PSObject.Properties['native_path'] -and $origin.native_path -is [string]){$details.native_path=Protect-DevourInstallFailureText -Text $origin.native_path -Limit 320}
            if($origin.PSObject.Properties['native_operation'] -and $origin.native_operation -is [string]){$details.native_operation=[regex]::Replace((Protect-DevourInstallFailureText -Text $origin.native_operation -Limit 64),'[^A-Za-z0-9_.:-]','_')}
            if($origin.PSObject.Properties['native_cleanup_error'] -and ($origin.native_cleanup_error -is [int] -or $origin.native_cleanup_error -is [long]) -and $origin.native_cleanup_error -ge [int]::MinValue -and $origin.native_cleanup_error -le [uint32]::MaxValue){$details.native_cleanup_error=[long]$origin.native_cleanup_error}
            if($origin.PSObject.Properties['native_cleanup_path'] -and $origin.native_cleanup_path -is [string]){$details.native_cleanup_path=Protect-DevourInstallFailureText -Text $origin.native_cleanup_path -Limit 160}
            if($origin.PSObject.Properties['native_cleanup_operation'] -and $origin.native_cleanup_operation -is [string]){$details.native_cleanup_operation=[regex]::Replace((Protect-DevourInstallFailureText -Text $origin.native_cleanup_operation -Limit 64),'[^A-Za-z0-9_.:-]','_')}
        }catch {
            $r11Caught581=(Initialize-DevourPrimaryFailure -Failure $_)
            try {$details.source_file='';$details.source_line=0}
            catch {Throw-DevourPrimaryFailure -Primary $r11Caught581 -Secondary $_ -Result 'HandlingFailed'}
        }
    }
    $publicMessage=$details.message
    if($details.Contains('native_path')){
        # The native message may contain the private publication path. Only the
        # protected JSON carries that path; GUI/stdout receive fixed metadata.
        $publicOperation=if($details.Contains('native_operation')){$details.native_operation}else{'file operation'}
        $publicError=if($details.Contains('native_error')){[string]$details.native_error}else{'unavailable'}
        $publicMessage='Native IO '+$publicOperation+' refused (Win32 '+$publicError+'). See protected attempt log.'
    }
    $nativeError=if($details.Contains('native_error')){[int]$details.native_error}else{0}
    $Script:OpenVpnUnavailableReason=Get-DevourOptionalComponentReasonCode -Text $publicMessage -Code $mapped.Code -NativeError $nativeError
    $record=([ordered]@{magic='RBINSTALLAUX1';optional_component_failure=$details}|ConvertTo-Json -Depth 4 -Compress)
    # Reserve native attempt-log space for the immutable core origin and fixed
    # rollback metadata. Keep the object/code even for a long localized error.
    if([Text.Encoding]::UTF8.GetByteCount($record) -gt 1600){
        $details.message='[message omitted: diagnostic byte bound]'
        $record=([ordered]@{magic='RBINSTALLAUX1';optional_component_failure=$details}|ConvertTo-Json -Depth 4 -Compress)
    }
    if([Text.Encoding]::UTF8.GetByteCount($record) -gt 1600){
        $details.exception_type=Protect-DevourInstallFailureText -Text $details.exception_type -Limit 64
        $details.source_file=Protect-DevourInstallFailureText -Text $details.source_file -Limit 40
        if($details.Contains('native_path')){$details.native_path=Protect-DevourInstallFailureText -Text $details.native_path -Limit 240}
        if($details.Contains('native_cleanup_path')){
            if($details.Contains('native_path')){$details.native_path=Protect-DevourInstallFailureText -Text $details.native_path -Limit 160}
            $details.native_cleanup_path=Protect-DevourInstallFailureText -Text $details.native_cleanup_path -Limit 96
            $details.exception_type=Protect-DevourInstallFailureText -Text $details.exception_type -Limit 40
            $details.source_file=Protect-DevourInstallFailureText -Text $details.source_file -Limit 24
        }
        $record=([ordered]@{magic='RBINSTALLAUX1';optional_component_failure=$details}|ConvertTo-Json -Depth 4 -Compress)
    }
    $Script:DevourOptionalOpenVpnRecord=$record
}

function Write-DevourOptionalOpenVpnResult {
    param([string]$AttemptId,[switch]$CoreFailed)
    $record=Get-Variable DevourOptionalOpenVpnRecord -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if(-not $AttemptId -or -not ($record -is [string]) -or $record.Length -gt 1800){return}
    try {
        Initialize-DevourInstallLogNative
        $existing=Read-DevourInstallAttempt $AttemptId
        if(-not $existing){return}
        if($existing.State -ceq 'PENDING' -and $CoreFailed){return}
        # Before MSI commit this is inert optional diagnostic metadata beside
        # PENDING. Only the explicit commit writer can publish core success.
        [void][DevourInstallLogNative]::Append($AttemptId,$record)
    }catch {
        $r11Caught582=(Initialize-DevourPrimaryFailure -Failure $_)
        try {Write-Warning 'Optional OpenVPN diagnostic could not be appended; the installed core and existing terminal result are retained.' -WarningAction Continue}
        catch {Throw-DevourPrimaryFailure -Primary $r11Caught582 -Secondary $_ -Result 'HandlingFailed'}
    }
}

function Set-DevourOptionalEngineFailure {
    param([ValidateSet('AmneziaWG','Hysteria2','VLESS')][string]$Component,[string]$Stage,$Failure)
    $records=Get-Variable DevourOptionalEngineRecords -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if(-not $records){$records=[ordered]@{};$Script:DevourOptionalEngineRecords=$records}
    if($records.Contains($Component)){return}
    $exception=if($Failure -is [Exception]){$Failure}elseif($Failure){$Failure.Exception}else{$null}
    if(-not $exception){$exception=[IO.IOException]::new('Optional engine is unavailable')}
    $origin=Get-DevourPrimaryOrigin $exception;if($origin -is [Exception]){$exception=$origin}
    $mapped=Get-DevourInstallFailure $exception 'RB_PROVISION_FAILED'
    $step=if($Stage -cmatch '^[A-Za-z][A-Za-z0-9]{0,31}$'){$Stage}else{'OptionalEngine'}
    $details=[ordered]@{component=$Component;component_code=$mapped.Code;step=$step;
        exception_type=(Protect-DevourInstallFailureText $exception.GetType().FullName -Limit 64);
        message=(Protect-DevourInstallFailureText $exception.Message -Limit 160)}
    $native=Get-DevourNativeIoFailureDetails $exception
    foreach($name in @('native_error','native_operation','native_path')){
        if($native.Contains($name)){$details[$name]=if($native[$name] -is [string]){Protect-DevourInstallFailureText $native[$name] -Limit 96}else{$native[$name]}}
    }
    $reasons=Get-Variable DevourOptionalEngineUnavailableReasons -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if(-not $reasons){$reasons=[ordered]@{};$Script:DevourOptionalEngineUnavailableReasons=$reasons}
    $nativeError=if($native.Contains('native_error')){[int]$native.native_error}else{0}
    $reasons[$Component]=Get-DevourOptionalComponentReasonCode -Text $details.message -Code $mapped.Code -NativeError $nativeError
    $record=([ordered]@{magic='RBINSTALLAUX1';optional_component_failure=$details}|ConvertTo-Json -Compress -Depth 4)
    while([Text.Encoding]::UTF8.GetByteCount($record) -gt 768 -and $details.message.Length -gt 8){
        $details.message=$details.message.Substring(0,[Math]::Max(8,$details.message.Length-16))
        $record=([ordered]@{magic='RBINSTALLAUX1';optional_component_failure=$details}|ConvertTo-Json -Compress -Depth 4)
    }
    $records[$Component]=$record
}
function Write-DevourOptionalEngineResults {
    param([string]$AttemptId,[switch]$CoreFailed)
    $records=Get-Variable DevourOptionalEngineRecords -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if(-not $AttemptId -or -not $records){return}
    foreach($component in @('AmneziaWG','Hysteria2','VLESS')){
        if(-not $records.Contains($component)){continue}
        try{
            Initialize-DevourInstallLogNative
            $existing=Read-DevourInstallAttempt $AttemptId
            if(-not $existing -or ($existing.State -ceq 'PENDING' -and $CoreFailed)){continue}
            [void][DevourInstallLogNative]::Append($AttemptId,$records[$component])
        }catch{
$r11Caught91007=(Initialize-DevourPrimaryFailure -Failure $_)
try {
            # This component's diagnostic cannot replace the immutable core
            # origin, terminalize PENDING, or fail an otherwise working install.
            Write-Warning ('Optional '+$component+' diagnostic could not be appended; core result retained.') -WarningAction Continue
        
}catch {Throw-DevourPrimaryFailure -Primary $r11Caught91007 -Secondary $_ -Result 'HandlingFailed'}
}
    }
}
