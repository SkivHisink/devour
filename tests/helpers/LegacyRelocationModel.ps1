# TEST-ONLY retired callback model. No production caller; NOT coordinator evidence.
# Kept solely to preserve old model assertions without counting fictional edges.
function Invoke-TestOnlyLegacyRelocationModel {
    param([scriptblock]$Stop,[scriptblock]$Cleanup,[scriptblock]$Publish,[scriptblock]$Recover)
    # Every input byte is already staged in the fresh namespace. Recovery may
    # only republish that prepared tuple, never restart the legacy executable.
    try { & $Stop; & $Cleanup; & $Publish }
    catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught1=(Initialize-DevourPrimaryFailure -Failure $_)
        try {
        $failure=$_
        try { & $Recover } catch {
        # R11 PRIMARY handler: original operations stay in this scope.
        $r11Caught2=(Initialize-DevourPrimaryFailure -Failure $_)
        try {throw (New-DevourInstallException -SourceFailure $failure -RollbackResult 'ForwardRecoveryIncomplete' -SecondaryResult 'RollbackFailed')
        }catch {Throw-DevourPrimaryFailure -Primary $failure -Secondary $_ -Result 'HandlingFailed'}
    }
        throw (New-DevourInstallException -SourceFailure $failure -RollbackResult 'ForwardRecovered')
    
        }catch {Throw-DevourPrimaryFailure -Primary $r11Caught1 -Secondary $_ -Result 'HandlingFailed'}
    }
}

