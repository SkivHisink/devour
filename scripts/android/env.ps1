param([switch]$JournalTest)
# Process-local, offline Android build environment. Toolchains are only read.
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$toolchains = Join-Path $root 'out\toolchains'
$offline = Join-Path $root 'out\android\offline'
$evidence = Join-Path $root 'out\diag\m047b'
$temporary = Join-Path $root 'out\diag\tmp'
$buildRoot = Join-Path $root $(if ($JournalTest) { 'out\android\apk-journal-a' } else { 'out\android\apk-arm64-release' })
foreach ($override in @(
    @{ Name='DEVOUR_ANDROID_EVIDENCE_DIR'; Variable='evidence' },
    @{ Name='DEVOUR_ANDROID_BUILD_ROOT'; Variable='buildRoot' })) {
    $value = [Environment]::GetEnvironmentVariable($override.Name, 'Process')
    if (-not [string]::IsNullOrWhiteSpace($value)) {
        $resolved = [IO.Path]::GetFullPath($value)
        if (-not $resolved.StartsWith($root + [IO.Path]::DirectorySeparatorChar,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw "$($override.Name) must stay inside the live repository"
        }
        Set-Variable -Name $override.Variable -Value $resolved
    }
}
$qt = Join-Path $offline 'qt6.11-android-ssl'
$ninja = 'D:\Qt\Tools\Ninja\ninja.exe'
New-Item -ItemType Directory -Force -Path $evidence,$temporary | Out-Null
$env:TEMP=$temporary; $env:TMP=$temporary; $env:TMPDIR=$temporary
$env:CMAKE_BUILD_PARALLEL_LEVEL='6'
$env:GRADLE_USER_HOME=Join-Path $offline 'gradle-seed'
# Qt 6.11's wrapper downloads before Gradle can apply its offline init script.
# Its exact distribution URL maps to this imported cache key. Fail before
# androiddeployqt if either the completion marker or executable is absent.
$gradleDistribution = Join-Path $env:GRADLE_USER_HOME 'wrapper\dists\gradle-9.3.1-bin\23ovyewtku6u96viwx3xl3oks'
foreach ($required in @('gradle-9.3.1-bin.zip.ok','gradle-9.3.1\bin\gradle.bat')) {
    if (-not (Test-Path -LiteralPath (Join-Path $gradleDistribution $required) -PathType Leaf)) {
        throw "Offline Gradle distribution incomplete: $required"
    }
}
$env:ANDROID_USER_HOME=Join-Path $root 'out\android\android-user'
$env:ANDROID_SDK_ROOT=Join-Path $toolchains 'android-sdk'
$env:ANDROID_NDK_ROOT=Join-Path $env:ANDROID_SDK_ROOT 'ndk\27.2.12479018'
$env:ANDROID_NDK_HOME=$env:ANDROID_NDK_ROOT
$env:JAVA_HOME=Join-Path $toolchains 'temurin-jdk21\runtime\jdk-21.0.12+8'
$env:QT_HOST_ROOT='D:/Qt/6.11.0/msvc2022_64'
$env:VCPKG_ROOT=Join-Path $toolchains 'vcpkg-full'
$env:VCPKG_DOWNLOADS=Join-Path $root 'out\android\vcpkg-downloads'
$env:VCPKG_DISABLE_METRICS='1'; $env:VCPKG_MAX_CONCURRENCY='6'
$env:VCPKG_BINARY_SOURCES='clear'
$env:X_VCPKG_REGISTRIES_CACHE=Join-Path $root 'out\android\vcpkg-registries'
$env:LOCALAPPDATA=Join-Path $root 'out\android\localappdata'
$env:APPDATA=Join-Path $root 'out\android\appdata'
$env:JAVA_TOOL_OPTIONS="-Djava.io.tmpdir=$temporary -Duser.home=$root/out/android/java-home -XX:ActiveProcessorCount=6"
$env:GRADLE_OPTS='-Dorg.gradle.daemon=false -Dorg.gradle.workers.max=6 -Dorg.gradle.parallel=false'
$env:PATH="$env:JAVA_HOME\bin;D:\Qt\Tools\Ninja;$env:PATH"
$env:SOURCE_DATE_EPOCH='1786233600'
$env:GOPROXY='off'; $env:GOSUMDB='off'; $env:GOTOOLCHAIN='local'
# androiddeployqt invokes the wrapper itself, so enforce offline in Gradle's
# own initialization rather than relying on a caller's command-line switches.
$init = Join-Path $env:GRADLE_USER_HOME 'init.d\devour-offline.gradle'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $init) | Out-Null
[IO.File]::WriteAllText($init, "gradle.startParameter.offline = true`ngradle.startParameter.maxWorkerCount = 6`n", [Text.UTF8Encoding]::new($false))
