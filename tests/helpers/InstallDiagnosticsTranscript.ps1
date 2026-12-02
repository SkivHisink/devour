function Get-DevourTestPrimaryTranscriptLine {
    param([string]$Text,[string]$Expected,[string]$Code,[int]$Reason,[string]$BootstrapCode,[string]$ImmutableDetails)

    $lines=@([regex]::Split($Text.TrimEnd(), '\r?\n'))
    $bootstrap=$Code -ceq 'RB_PREFLIGHT_BOOTSTRAP'
    $hasDetails=$bootstrap -or $Code -ceq 'RB_CUTOVER_OWNED_CLEANUP'
    $count=if($bootstrap){3}elseif($hasDetails){2}else{1}
    if($lines.Count -ne $count -or $Text.TrimEnd() -cnotmatch '^[\x20-\x7E\r\n]+$'){
        throw 'Diagnostic transcript count or ASCII encoding differs'
    }
    if($lines[0] -cne $Expected -or $Expected -cnotmatch '^[\x20-\x7E]+$'){
        throw 'Diagnostic transcript primary line differs'
    }
    if($bootstrap -and $lines[1] -cne ('RB_BOOT_FAILURE reason='+$Reason+'; code='+$BootstrapCode)){
        throw 'Bootstrap stdout reason or code differs'
    }
    if($hasDetails){
        $detailLine=$lines[-1]
        if([Text.Encoding]::UTF8.GetByteCount($ImmutableDetails) -gt 2048 -or
           [Text.Encoding]::UTF8.GetByteCount($detailLine) -gt 4096 -or
           -not $detailLine.StartsWith('RB_INSTALL_DETAIL1 ',[StringComparison]::Ordinal)){
            throw 'Diagnostic detail is missing or unbounded'
        }
        $first=$ImmutableDetails|ConvertFrom-Json -ErrorAction Stop
        $expectedDetail=[ordered]@{}
        foreach($field in @('step','exception_type','message','source_file','native_operation','native_command')){
            if($first.PSObject.Properties[$field]){
                if($first.$field -isnot [string] -or $first.$field.Length -gt 384){
                    throw 'First-cause detail string exceeds the output projection'
                }
                $expectedDetail[$field]=$first.$field
            }
        }
        foreach($field in @('hresult','source_line','native_error','native_exit_code')){
            if($first.PSObject.Properties[$field]){
                if($first.$field -isnot [ValueType]){throw 'First-cause detail number lost its type'}
                $expectedDetail[$field]=[long]$first.$field
            }
        }
        foreach($field in @('step','exception_type','message','source_file','hresult','source_line')){
            if(-not $expectedDetail.Contains($field)){throw 'First-cause detail omitted a required field'}
        }
        if($detailLine -cne ('RB_INSTALL_DETAIL1 '+($expectedDetail|ConvertTo-Json -Depth 2 -Compress))){
            throw 'Diagnostic stdout detail differs from the immutable first cause'
        }
    }
    return $lines[0]
}
