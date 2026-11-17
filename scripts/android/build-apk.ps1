. "$PSScriptRoot/env.ps1"
& "$PSScriptRoot/configure-apk.ps1"
if ($LASTEXITCODE -ne 0) { throw 'Android configure failed' }
# Release APK is unsigned. No device, product process, signer or keystore runs.
& cmake --build $buildRoot --target apk --parallel 6
if ($LASTEXITCODE -ne 0) { throw 'Unsigned Android APK build failed' }
$apk = Join-Path $buildRoot 'qml\android-build\build\outputs\apk\release\android-build-release-unsigned.apk'
if (-not (Test-Path -LiteralPath $apk -PathType Leaf)) { throw 'Expected unsigned Release APK is missing' }
$deployment = Get-Content -LiteralPath (Join-Path $buildRoot 'qml\android-Devour-deployment-settings.json') -Raw | ConvertFrom-Json
$displayVersion = $deployment.'android-version-name'
if ($displayVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+-android-[0-9]+\.[0-9]+\.[0-9]+$') { throw 'Unexpected Android display version' }
$artifactDirectory = Join-Path $root 'out\android\artifacts'
New-Item -ItemType Directory -Force -Path $artifactDirectory | Out-Null
$artifact = Join-Path $artifactDirectory "Devour-$displayVersion-arm64-unsigned.apk"
if (Test-Path -LiteralPath $artifact) {
    if ((Get-FileHash -LiteralPath $artifact).Hash -ne (Get-FileHash -LiteralPath $apk).Hash) {
        throw "Preserve the previous differing APK before replacing: $artifact"
    }
} else {
    Copy-Item -LiteralPath $apk -Destination $artifact
}
Write-Output "Unsigned APK: $artifact"
