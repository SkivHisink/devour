param([Parameter(Mandatory)][string]$SourceDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
function Check([bool]$Ok,[string]$Why){if(-not$Ok){throw $Why}}
function Refuses([scriptblock]$Action,[string]$Why){$caught=$false;try{&$Action}catch{$caught=$true};Check $caught $Why}
# Compile and execute managed validation only. Capture/Restore methods
# are deliberately never called: no real SCM, service, registry or file IO.
Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $SourceDirectory 'packaging/windows/installer-native/ServiceStatusReadOnly.cs')))
$snapshot=[DevourOwnedServiceSnapshot]::new();$snapshot.Dependencies=@('BFE','Nsi','Tcpip');$snapshot.ResetPeriod=86400
$snapshot.RebootMessage='';$snapshot.Command='';$snapshot.ActionTypes=@(1,1,1);$snapshot.ActionDelays=@(5000,15000,60000);$snapshot.FailureOnNonCrash=$true
[DevourOwnedServiceConfiguration]::Validate($snapshot)
$snapshot.Dependencies=@();$snapshot.ActionTypes=@();$snapshot.ActionDelays=@();[DevourOwnedServiceConfiguration]::Validate($snapshot)
$snapshot.ActionTypes=@(1);Refuses {[DevourOwnedServiceConfiguration]::Validate($snapshot)} 'Mismatched recovery action/delay arrays accepted'
$snapshot.ActionDelays=@(1);$snapshot.ActionTypes=@(4);Refuses {[DevourOwnedServiceConfiguration]::Validate($snapshot)} 'Unsupported SCM recovery action accepted'
$snapshot.ActionTypes=@(1);$snapshot.Dependencies=@(('BFE'+[char]0+'Foreign'));Refuses {[DevourOwnedServiceConfiguration]::Validate($snapshot)} 'Embedded NUL dependency accepted'
$snapshot.Dependencies=@('BFE');$snapshot.Command='x'*32768;Refuses {[DevourOwnedServiceConfiguration]::Validate($snapshot)} 'Unbounded SCM recovery command accepted'
Write-Output 'Owned service configuration PASS: managed native-helper compilation and bounded rollback configuration admission only'

# Execute the production registration decision against an inert SCM snapshot.
$parseErrors=$null
$source=Join-Path $SourceDirectory 'scripts/provision-agent.ps1'
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$parseErrors)
Check (-not $parseErrors) 'Provisioner syntax inspection failed'
$definition=$ast.Find({param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -ceq 'Set-DevourOwnedServiceRegistration'
},$false)
. ([scriptblock]::Create($definition.Extent.Text))
$ServiceName='DevourVpnAgent'
$fixtureAgent='C:\Fixture Only\DevourVpnAgent.exe'
$script:registration=[pscustomobject]@{ImagePath='"'+$fixtureAgent+'"';ObjectName='LocalSystem'}
$script:configuration=[pscustomobject]@{
    Dependencies=@('BFE','Nsi','Tcpip');ResetPeriod=3600;RebootMessage='';Command=''
    ActionTypes=@(1,1,1);ActionDelays=@(2000,5000,10000);FailureOnNonCrash=$true
}
$script:serviceExists=$true
$script:mutations=[Collections.Generic.List[string]]::new()
function Get-Service {param($Name,$ErrorAction)
    Check ($Name -ceq $ServiceName) 'Unexpected fake service'
    if($script:serviceExists){[pscustomobject]@{Status='Stopped';StartType='Disabled'}}
}
function Get-ItemProperty {param($LiteralPath,$ErrorAction)
    Check ($LiteralPath -ceq 'HKLM:\SYSTEM\CurrentControlSet\Services\DevourVpnAgent') 'Unexpected fake SCM key'
    return $script:registration
}
function Get-DevourOwnedServiceConfiguration {return $script:configuration}
function Invoke-DevourScCommand {
    $script:mutations.Add([string]$args[0])
    $script:LASTEXITCODE=0
}
function Set-AgentServiceRecovery {param($Name) $script:mutations.Add('recovery')}
Set-DevourOwnedServiceRegistration -AgentTarget $fixtureAgent
Check ($script:mutations.Count -eq 0) ('Identical owned service configuration was rewritten: '+($script:mutations -join ','))
$script:configuration.ActionDelays=@(1000,5000,10000)
Set-DevourOwnedServiceRegistration -AgentTarget $fixtureAgent
Check (($script:mutations -join ',') -ceq 'recovery') 'Recovery drift must be corrected without reconfiguring the service'
$script:mutations.Clear()
$script:configuration.ActionDelays=@(2000,5000,10000)
$script:configuration.Dependencies=@('BFE','Tcpip')
Set-DevourOwnedServiceRegistration -AgentTarget $fixtureAgent
Check (($script:mutations -join ',') -ceq 'config') 'Dependency drift must be corrected in place'
$script:mutations.Clear()
$script:serviceExists=$false
Set-DevourOwnedServiceRegistration -AgentTarget $fixtureAgent
Check (($script:mutations -join ',') -ceq 'create,recovery') 'New service must be created with recovery policy'
Write-Output 'Owned service upgrade PASS: unchanged, recovery-only drift, dependency drift, and first installation'
