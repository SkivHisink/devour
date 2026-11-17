if(-not(Get-Command New-DevourInstallException -ErrorAction SilentlyContinue)){. (Join-Path $PSScriptRoot 'devour-install-diagnostics.ps1')}
# Read-only local evidence. Never query a domain controller or parse localized tools.
function Test-DevourIndividualUserEvidence {
    param($Evidence)
    if(-not $Evidence.Canonical -or $Evidence.NonUser -or $Evidence.Disabled){return $false}
    if($Evidence.Local){return [bool]$Evidence.NormalSamUser}
    return [bool]$Evidence.ProtectedProfile -and ([bool]$Evidence.InteractiveUser -or [bool]$Evidence.RetainedUserProof)
}
function Test-DevourCanonicalIndividualUserSid {
    param([string]$Sid)
    if($Sid -cnotmatch '^S-1-(5-21|12-1)-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})$'){return $false}
    $nonzero=$false
    foreach($part in $Sid.Split('-')[4..7]){
        [uint32]$value=0
        if(-not [uint32]::TryParse($part,[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$value) -or ($value -eq 0 -and $Sid.StartsWith('S-1-5-21-',[StringComparison]::Ordinal))){return $false}
        $nonzero=$nonzero -or $value -gt 0
    }
    return $nonzero
}
function ConvertFrom-DevourIndividualUserProof {
    param([string]$Raw)
    if($Raw.Length -gt 32767 -or $Raw -cmatch '[^\x00-\x7F]'){throw (New-DevourInstallException -Code 'RB_ACCOUNT_PROOF_CORRUPT')}
    try{$doc=$Raw|ConvertFrom-Json -ErrorAction Stop}catch{throw (New-DevourInstallException -Code 'RB_ACCOUNT_PROOF_CORRUPT')}
    if(-not $doc){throw (New-DevourInstallException -Code 'RB_ACCOUNT_PROOF_CORRUPT')}
    $keys=@($doc.PSObject.Properties.Name)
    if($keys.Count -ne 2 -or $keys -cnotcontains 'magic' -or $keys -cnotcontains 'sids' -or $doc.magic -cne 'RBUACCT1' -or -not ($doc.sids -is [Array]) -or @($doc.sids).Count -gt 256){throw (New-DevourInstallException -Code 'RB_ACCOUNT_PROOF_CORRUPT')}
    $previous=''
    foreach($sid in @($doc.sids)){
        if(-not ($sid -is [string]) -or -not (Test-DevourCanonicalIndividualUserSid $sid) -or ($previous -and [StringComparer]::Ordinal.Compare($previous,$sid) -ge 0)){throw (New-DevourInstallException -Code 'RB_ACCOUNT_PROOF_CORRUPT')}
        $previous=$sid
    }
    return ,([string[]]@($doc.sids))
}
function New-DevourIndividualUserProofText {
    param([string[]]$RetainedSids,[string[]]$ProvedSids)
    $sids=[Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach($sid in @($RetainedSids)+@($ProvedSids)){
        if(-not (Test-DevourCanonicalIndividualUserSid $sid)){throw (New-DevourInstallException -Code 'RB_ACCOUNT_PROOF_CORRUPT')}
        [void]$sids.Add($sid)
    }
    if($sids.Count -gt 256){throw (New-DevourInstallException -Code 'RB_ACCOUNT_PROOF_CORRUPT')}
    $raw=[ordered]@{magic='RBUACCT1';sids=@($sids)}|ConvertTo-Json -Compress -Depth 4
    ConvertFrom-DevourIndividualUserProof $raw | Out-Null
    return $raw
}
function Initialize-DevourUserAccountNative {
    Initialize-DevourInstallerNative
}

function Get-DevourIndividualUserEvidence {
    param([string]$Sid,[string[]]$RetainedUserSids=@())
    Initialize-DevourUserAccountNative
    $e=[DevourIndividualUserNative]::Observe($Sid)
    $e.RetainedUserProof=($RetainedUserSids -ccontains $Sid)
    return $e
}
function Read-DevourRetainedIndividualUserSids {
    param($RegistryKey)
    Initialize-DevourUserAccountNative
    if(-not $RegistryKey -or $RegistryKey.GetValueNames() -cnotcontains 'IndividualUserProofsV1'){return ,([string[]]@())}
    if(-not [DevourIndividualUserNative]::ProtectedRegistry($RegistryKey) -or $RegistryKey.GetValueKind('IndividualUserProofsV1') -ne [Microsoft.Win32.RegistryValueKind]::String){throw (New-DevourInstallException -Code 'RB_ACCOUNT_PROOF_CORRUPT')}
    $raw=$RegistryKey.GetValue('IndividualUserProofsV1')
    return ,(ConvertFrom-DevourIndividualUserProof $raw)
}
