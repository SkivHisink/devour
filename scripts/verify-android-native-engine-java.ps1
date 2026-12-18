<#
.SYNOPSIS
Compiles and executes the host-only Android native-engine ordering contract.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $JavacExecutable,

    [Parameter(Mandatory = $true)]
    [string] $JavaExecutable,

    [switch] $EngineOnly,

    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

foreach ($entry in @(
        [pscustomobject]@{ Path = $JavacExecutable; Name = 'javac' },
        [pscustomobject]@{ Path = $JavaExecutable; Name = 'java' })) {
    if (-not (Test-Path -LiteralPath $entry.Path -PathType Leaf)) {
        throw "$($entry.Name) executable does not exist: '$($entry.Path)'."
    }
}

$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $repositoryRoot 'out\.codex-tmp\android-native-engine-java'
}
$classes = Join-Path $OutputDirectory 'classes'
$headers = Join-Path $OutputDirectory 'headers'
New-Item -ItemType Directory -Path $classes,$headers -Force | Out-Null

$sources = @(
    'tests\android\stubs\android\R.java',
    'tests\android\stubs\android\app\Activity.java',
    'tests\android\stubs\android\app\Application.java',
    'tests\android\stubs\android\app\AlarmManager.java',
    'tests\android\stubs\android\app\Notification.java',
    'tests\android\stubs\android\app\NotificationChannel.java',
    'tests\android\stubs\android\app\NotificationManager.java',
    'tests\android\stubs\android\app\PendingIntent.java',
    'tests\android\stubs\android\app\Service.java',
    'tests\android\stubs\android\content\Context.java',
    'tests\android\stubs\android\content\BroadcastReceiver.java',
    'tests\android\stubs\android\content\IntentFilter.java',
    'tests\android\stubs\android\content\ComponentName.java',
    'tests\android\stubs\android\content\ServiceConnection.java',
    'tests\android\stubs\android\content\Intent.java',
    'tests\android\stubs\android\content\pm\ServiceInfo.java',
    'tests\android\stubs\android\content\pm\ApplicationInfo.java',
    'tests\android\stubs\android\content\pm\PackageManager.java',
    'tests\android\stubs\android\content\pm\PackageInfo.java',
    'tests\android\stubs\android\content\res\AssetManager.java',
    'tests\android\stubs\android\graphics\drawable\Icon.java',
    'tests\android\stubs\android\net\Network.java',
    'tests\android\stubs\android\net\ConnectivityManager.java',
    'tests\android\stubs\android\net\NetworkCapabilities.java',
    'tests\android\stubs\android\net\NetworkRequest.java',
    'tests\android\stubs\android\net\Uri.java',
    'tests\android\stubs\android\net\IpPrefix.java',
    'tests\android\stubs\android\net\VpnService.java',
    'tests\android\stubs\android\system\OsConstants.java',
    'tests\android\stubs\android\system\Os.java',
    'tests\android\stubs\android\util\Log.java',
    'tests\android\stubs\android\os\Build.java',
    'tests\android\stubs\android\os\Binder.java',
    'tests\android\stubs\android\os\IBinder.java',
    'tests\android\stubs\android\os\Parcel.java',
    'tests\android\stubs\android\os\Parcelable.java',
    'tests\android\stubs\android\os\Process.java',
    'tests\android\stubs\android\os\RemoteException.java',
    'tests\android\stubs\android\os\Looper.java',
    'tests\android\stubs\android\os\PowerManager.java',
    'tests\android\stubs\android\os\ParcelFileDescriptor.java',
    'tests\android\stubs\android\os\SystemClock.java',
    'tests\android\stubs\app\devour\client\R.java',
    'tests\android\stubs\org\qtproject\qt\android\bindings\QtActivity.java',
    'android\src\app\devour\client\DevourActivity.java',
    'tests\android\stubs\app\devour\client\DevourAndroidPlatformRuntime.java',
    'tests\android\stubs\app\devour\client\DevourSecureRecordStore.java',
    'android\src\app\devour\client\DevourProfileValidityStore.java',
    'android\src\app\devour\client\DevourMobileProtocolHandoff.java',
    'android\src\app\devour\client\DevourMobileAmneziaWireGuardHandoff.java',
    'android\src\app\devour\client\DevourMobileWireGuardHandoff.java',
    'android\src\app\devour\client\DevourPreparedPacketSession.java',
    'android\src\app\devour\client\DevourPreparedWireGuardSession.java',
    'android\src\app\devour\client\DevourPreparedAmneziaWireGuardSession.java',
    'android\src\app\devour\client\DevourMobileUserspaceConfiguration.java',
    'android\src\app\devour\client\DevourPreparedUserspaceSession.java',
    'android\src\app\devour\client\DevourPreparedOpenVpnSession.java',
    'android\src\app\devour\client\DevourVpnPreparedStartRegistry.java',
    'android\src\app\devour\client\DevourVpnTunnelBuilder.java',
    'android\src\app\devour\client\DevourAndroidSocketRouter.java',
    'android\src\app\devour\client\DevourNativePacketEngine.java',
    'android\src\app\devour\client\DevourTunnelMuxNativeBridge.java',
    'android\src\app\devour\client\DevourRunningPacketEngine.java',
    'android\src\app\devour\client\DevourWireGuardNativeBridge.java',
    'android\src\app\devour\client\DevourAmneziaWireGuardNativeBridge.java',
    'android\src\app\devour\client\DevourUserspaceNativeBridge.java',
    'android\src\app\devour\client\DevourUserspacePacketEngine.java',
    'android\src\app\devour\client\DevourOpenVpnTunnelPlan.java',
    'android\src\app\devour\client\DevourOpenVpnNativeBridge.java',
    'android\src\app\devour\client\DevourOpenVpnPacketEngine.java',
    'android\src\app\devour\client\DevourVpnServiceContract.java',
    'android\src\app\devour\client\DevourVpnIpc.java',
    'android\src\app\devour\client\DevourTrafficJournal.java',
    'android\src\app\devour\client\DevourRoutingRules.java',
    'android\src\app\devour\client\DevourVpnPlan.java',
    'android\src\app\devour\client\DevourProfileRenewalReason.java',
    'android\src\app\devour\client\DevourHotReservePolicy.java',
    'android\src\app\devour\client\DevourVpnDiagnostics.java',
    'android\src\app\devour\client\DevourDiagnosticLogStore.java',
    'tests\android\stubs\app\devour\client\DevourDiagnosticProvider.java',
    'android\src\app\devour\client\DevourVpnService.java',
    'android\src\app\devour\client\DevourProfileRenewalSchedule.java',
    'android\src\app\devour\client\DevourProfileRenewalService.java',
    'tests\android\stubs\org\qtproject\qt\android\bindings\QtService.java',
    'tests\android\stubs\android\os\Handler.java',
    'tests\android\java\app\devour\client\DevourProtocolHandoffTestFixture.java',
    'tests\android\java\app\devour\client\DevourMobileAmneziaWireGuardHandoffContractTests.java',
    'tests\android\java\app\devour\client\DevourNativePacketEngineContractTests.java',
    'tests\android\java\app\devour\client\DevourVpnDataPlaneContractTests.java',
    'tests\android\java\app\devour\client\DevourVpnServiceContractTests.java'
    'tests\android\java\app\devour\client\DevourVpnIpcContractTests.java'
    'tests\android\java\app\devour\client\DevourTrafficJournalTests.java'
    'tests\android\java\app\devour\client\DevourHotReserveServiceContractTests.java'
    'tests\android\java\app\devour\client\DevourDiagnosticLogStoreTests.java'
    'tests\android\java\app\devour\client\DevourProfileRenewalContractTests.java'
    'tests\android\java\app\devour\client\DevourRenewalPlanReasonTests.java'
) | ForEach-Object { Join-Path $repositoryRoot $_ }

& $JavacExecutable --release 11 -Xlint:all -Werror `
    -h $headers -d $classes @sources
if ($LASTEXITCODE -ne 0) {
    throw "Android native-engine Java contract compilation failed with exit code $LASTEXITCODE."
}
$generatedHeader = Join-Path $headers `
    'app_devour_client_DevourWireGuardNativeBridge.h'
$generatedAmneziaHeader = Join-Path $headers `
    'app_devour_client_DevourAmneziaWireGuardNativeBridge.h'
$generatedMuxHeader = Join-Path $headers `
    'app_devour_client_DevourTunnelMuxNativeBridge.h'
$generatedUserspaceHeader = Join-Path $headers `
    'app_devour_client_DevourUserspaceNativeBridge.h'
$generatedOpenVpnHeader = Join-Path $headers `
    'app_devour_client_DevourOpenVpnNativeBridge.h'
$jniSourcePath = Join-Path $repositoryRoot `
    'android\wireguard-go-fork\libwg-go\jni.c'
if (-not (Test-Path -LiteralPath $generatedHeader -PathType Leaf)) {
    throw 'javac did not generate the RBWG0001 JNI header.'
}
$amneziaJniSourcePath = Join-Path $repositoryRoot `
    'android\amneziawg-go-fork\libawg-go\jni.c'
if (-not (Test-Path -LiteralPath $generatedAmneziaHeader -PathType Leaf)) {
    throw 'javac did not generate the RBAWG001 JNI header.'
}
$userspaceJniSourcePath = Join-Path $repositoryRoot `
    'android\sing-box-fork\jni.c'
if (-not (Test-Path -LiteralPath $generatedUserspaceHeader -PathType Leaf)) {
    throw 'javac did not generate the RBSE0001 JNI header.'
}
$openVpnJniSourcePath = Join-Path $repositoryRoot `
    'android\openvpn3-fork\jni.cpp'
if (-not (Test-Path -LiteralPath $generatedOpenVpnHeader -PathType Leaf)) {
    throw 'javac did not generate the RBOV0001 JNI header.'
}
$headerSource = Get-Content -LiteralPath $generatedHeader -Raw
$jniSource = Get-Content -LiteralPath $jniSourcePath -Raw
$amneziaHeaderSource = Get-Content -LiteralPath $generatedAmneziaHeader -Raw
$amneziaJniSource = Get-Content -LiteralPath $amneziaJniSourcePath -Raw
$trafficJniSource = Get-Content -LiteralPath (Join-Path $repositoryRoot `
    'android\go-engines-fork\traffic-jni.c') -Raw
$jniSource += $trafficJniSource
$amneziaJniSource += $trafficJniSource
$standbyWgJniSource = Get-Content -LiteralPath (Join-Path $repositoryRoot `
    'android\go-engines-fork\a4\wgapi\standby-jni.c') -Raw
$standbyAwgJniSource = Get-Content -LiteralPath (Join-Path $repositoryRoot `
    'android\go-engines-fork\a4\awgapi\standby-jni.c') -Raw
$jniSource += $standbyWgJniSource
$amneziaJniSource += $standbyAwgJniSource
$muxHeaderSource = Get-Content -LiteralPath $generatedMuxHeader -Raw
$userspaceHeaderSource = Get-Content -LiteralPath $generatedUserspaceHeader -Raw
$userspaceJniSource = Get-Content -LiteralPath $userspaceJniSourcePath -Raw
$openVpnHeaderSource = Get-Content -LiteralPath $generatedOpenVpnHeader -Raw
$openVpnJniSource = Get-Content -LiteralPath $openVpnJniSourcePath -Raw
foreach ($entryPoint in @(
        'nativeOpenEmptyDevice',
        'nativeSocketV4',
        'nativeSocketV6',
        'nativeApplyBinaryConfiguration',
        'nativeHealthy',
        'nativeAwaitStopped',
        'nativeHandshakeAgeSeconds',
        'nativeTrafficStatistics',
        'nativeOpenOnMux',
        'nativeMuxActivate',
        'nativeMuxIsActive',
        'nativeSetKeepalive',
        'nativeProbe',
        'nativeProbeEntry',
        'nativeClose')) {
    $symbol = 'Java_app_devour_client_DevourWireGuardNativeBridge_' + `
        $entryPoint
    if (-not $headerSource.Contains($symbol) `
            -or -not $jniSource.Contains($symbol)) {
        throw "RBWG0001 JNI symbol mismatch: '$symbol'."
    }
    $amneziaSymbol = `
        'Java_app_devour_client_DevourAmneziaWireGuardNativeBridge_' + `
        $entryPoint
    if (-not $amneziaHeaderSource.Contains($amneziaSymbol) `
            -or -not $amneziaJniSource.Contains($amneziaSymbol)) {
        throw "RBAWG001 JNI symbol mismatch: '$amneziaSymbol'."
    }
}
foreach ($entryPoint in @('nativeOpen', 'nativeClose')) {
    $symbol = 'Java_app_devour_client_DevourTunnelMuxNativeBridge_' + $entryPoint
    if (-not $muxHeaderSource.Contains($symbol) `
            -or -not $standbyWgJniSource.Contains($symbol)) {
        throw "Shared TUN mux JNI symbol mismatch: '$symbol'."
    }
}
foreach ($entryPoint in @(
        'nativeStart', 'nativeHealthy', 'nativeConnected', 'nativeClose')) {
    $symbol = 'Java_app_devour_client_DevourOpenVpnNativeBridge_' + `
        $entryPoint
    if (-not $openVpnHeaderSource.Contains($symbol) `
            -or -not $openVpnJniSource.Contains($symbol)) {
        throw "RBOV0001 JNI symbol mismatch: '$symbol'."
    }
}
foreach ($entryPoint in @('nativeStart', 'nativeHealthy', 'nativeClose')) {
    $symbol = 'Java_app_devour_client_DevourUserspaceNativeBridge_' + `
        $entryPoint
    if (-not $userspaceHeaderSource.Contains($symbol) `
            -or -not $userspaceJniSource.Contains($symbol)) {
        throw "RBSE0001 JNI symbol mismatch: '$symbol'."
    }
}
if (-not $EngineOnly) {
    & $JavaExecutable -cp $classes `
        app.devour.client.DevourMobileAmneziaWireGuardHandoffContractTests
    if ($LASTEXITCODE -ne 0) {
        throw "Android AmneziaWG Java contract failed with exit code $LASTEXITCODE."
    }
}
& $JavaExecutable -cp $classes `
    app.devour.client.DevourNativePacketEngineContractTests
if ($LASTEXITCODE -ne 0) {
    throw "Android native-engine Java contract failed with exit code $LASTEXITCODE."
}
if ($EngineOnly) { return }
& $JavaExecutable -cp $classes `
    app.devour.client.DevourVpnDataPlaneContractTests
if ($LASTEXITCODE -ne 0) {
    throw "Android data-plane Java contract failed with exit code $LASTEXITCODE."
}
& $JavaExecutable -cp $classes `
    app.devour.client.DevourVpnServiceContractTests
if ($LASTEXITCODE -ne 0) {
    throw "Android VpnService Java contract failed with exit code $LASTEXITCODE."
}
& $JavaExecutable -cp $classes app.devour.client.DevourVpnIpcContractTests
if ($LASTEXITCODE -ne 0) { throw 'Android private VPN Binder/lifetime contracts failed.' }
& $JavaExecutable -cp $classes app.devour.client.DevourTrafficJournalTests
if ($LASTEXITCODE -ne 0) { throw 'Android traffic journal contracts failed.' }
& $JavaExecutable -cp $classes app.devour.client.DevourHotReserveServiceContractTests
if ($LASTEXITCODE -ne 0) { throw 'Android hot reserve service contracts failed.' }
& $JavaExecutable -cp $classes app.devour.client.DevourDiagnosticLogStoreTests `
    (Join-Path $OutputDirectory ('diagnostic-' + [Guid]::NewGuid().ToString('N')))
if ($LASTEXITCODE -ne 0) { throw 'Android diagnostic log store contracts failed.' }
& $JavaExecutable -cp $classes app.devour.client.DevourProfileRenewalContractTests
if ($LASTEXITCODE -ne 0) { throw 'Android profile renewal contracts failed.' }
& $JavaExecutable -cp $classes app.devour.client.DevourRenewalPlanReasonTests
if ($LASTEXITCODE -ne 0) { throw 'Android renewal plan/reason contracts failed.' }
