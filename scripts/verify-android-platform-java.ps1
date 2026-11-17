[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $JavacExecutable,
    [Parameter(Mandatory = $true)][string] $JavaExecutable
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$classes = Join-Path $repositoryRoot 'out\.codex-tmp\android-platform-java\classes'
New-Item -ItemType Directory -Path $classes -Force | Out-Null
$sources = @(
    'tests\android\platform-stubs\android\content\Context.java',
    'tests\android\platform-stubs\android\net\ConnectivityManager.java',
    'tests\android\platform-stubs\android\net\Network.java',
    'tests\android\platform-stubs\android\net\NetworkCapabilities.java',
    'tests\android\platform-stubs\android\net\NetworkRequest.java',
    'tests\android\platform-stubs\android\provider\Settings.java',
    'tests\android\platform-stubs\app\devour\client\DevourProfileValidityStore.java',
    'tests\android\platform-stubs\app\devour\client\DevourVpnIpc.java',
    'tests\android\stubs\android\os\SystemClock.java',
    'android\src\app\devour\client\DevourAndroidPlatformRuntime.java',
    'android\src\app\devour\client\DevourMobileWireGuardHandoff.java',
    'android\src\app\devour\client\DevourMobileAmneziaWireGuardHandoff.java',
    'android\src\app\devour\client\DevourMobileProtocolHandoff.java',
    'tests\android\validity-stubs\app\devour\client\DevourVpnDiagnostics.java',
    'tests\android\java\app\devour\client\DevourProtocolHandoffTestFixture.java',
    'tests\android\java\app\devour\client\DevourAndroidEndpointGenerationTests.java'
) | ForEach-Object { Join-Path $repositoryRoot $_ }
& $JavacExecutable --release 11 -Xlint:all -Werror -d $classes @sources
if ($LASTEXITCODE -ne 0) { throw 'Android platform Java compilation failed.' }
& $JavaExecutable -cp $classes app.devour.client.DevourAndroidEndpointGenerationTests
if ($LASTEXITCODE -ne 0) { throw 'Android platform Java contracts failed.' }
