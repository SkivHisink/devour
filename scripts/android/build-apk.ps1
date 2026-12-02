param([switch]$JournalTest)
. "$PSScriptRoot/env.ps1" -JournalTest:$JournalTest
& "$PSScriptRoot/configure-apk.ps1" -JournalTest:$JournalTest
if ($LASTEXITCODE -ne 0) { throw 'Android configure failed' }
# Release APK is unsigned. No device, product process, signer or keystore runs.
& cmake --build $buildRoot --target apk --parallel 6
if ($LASTEXITCODE -ne 0) { throw 'Unsigned Android APK build failed' }
$apk = Join-Path $buildRoot 'qml\android-build\build\outputs\apk\release\android-build-release-unsigned.apk'
if (-not (Test-Path -LiteralPath $apk -PathType Leaf)) { throw 'Expected unsigned Release APK is missing' }
$deployment = Get-Content -LiteralPath (Join-Path $buildRoot 'qml\android-Devour-deployment-settings.json') -Raw | ConvertFrom-Json
$displayVersion = $deployment.'android-version-name'
if ($displayVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { throw 'Unexpected Android display version' }
# The display version is shared by UI-only rebuilds; the versionCode tells them apart.
$versionCode = [string]$deployment.'android-version-code'
if ($versionCode -notmatch '^[1-9][0-9]*$') { throw 'Unexpected Android version code' }
$artifactDirectory = Join-Path $root 'out\android\artifacts'
New-Item -ItemType Directory -Force -Path $artifactDirectory | Out-Null
$suffix = if ($JournalTest) { 'journal-test-unsigned' } else { 'unsigned' }
$artifact = Join-Path $artifactDirectory "Devour-$displayVersion-$versionCode-arm64-$suffix.apk"
if (Test-Path -LiteralPath $artifact) {
    if ((Get-FileHash -LiteralPath $artifact).Hash -ne (Get-FileHash -LiteralPath $apk).Hash) {
        throw "Preserve the previous differing APK before replacing: $artifact"
    }
} else {
    Copy-Item -LiteralPath $apk -Destination $artifact
}
Write-Output "Unsigned APK: $artifact"
