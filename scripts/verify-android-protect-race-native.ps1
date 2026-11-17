<# Host-only JNI lifetime tests. No Android library or APK is built. #>
[CmdletBinding()]
param([switch] $MutationControls)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$raceRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$raceOut = Join-Path $raceRoot 'out/diag/android-protect-race'
$raceNdk = Join-Path $raceRoot 'out/toolchains/android-sdk/ndk/27.2.12479018/toolchains/llvm/prebuilt/windows-x86_64'
$raceVs = 'C:\Program Files\Microsoft Visual Studio\18\Enterprise'
$raceMsvc = Join-Path $raceVs 'VC/Tools/MSVC/14.51.36231'
foreach ($directory in @('temp', 'include', 'clang-resource/lib/windows')) {
    New-Item -ItemType Directory -Force -Path (Join-Path $raceOut $directory) | Out-Null
}
Copy-Item -LiteralPath "$raceNdk/sysroot/usr/include/jni.h" -Destination "$raceOut/include/jni.h"
foreach ($library in @('clang_rt.asan_dynamic-x86_64.lib',
        'clang_rt.asan_dynamic_runtime_thunk-x86_64.lib',
        'clang_rt.asan_static_runtime_thunk-x86_64.lib', 'clang_rt.builtins-x86_64.lib')) {
    Copy-Item -LiteralPath "$raceMsvc/lib/x64/$library" -Destination "$raceOut/clang-resource/lib/windows/$library"
}
Copy-Item -LiteralPath "$raceMsvc/bin/Hostx64/x64/clang_rt.asan_dynamic-x86_64.dll" -Destination $raceOut
$setup = @"
@echo off
set "PATH=C:\Program Files (x86)\Microsoft Visual Studio\Installer;%PATH%"
call "$raceVs\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64
if errorlevel 1 exit /b %errorlevel%
set "TEMP=$raceOut\temp"
set "TMP=%TEMP%"
set "PATH=$raceMsvc\bin\Hostx64\x64;%PATH%"
"@
$cFlags = "--target=x86_64-pc-windows-msvc -fuse-ld=link -std=c11 -g -O1 -Wall -Wextra -Werror -fsanitize=address -shared-libasan -resource-dir `"$raceOut/clang-resource`" -isystem `"$raceNdk/lib/clang/18/include`" -fno-omit-frame-pointer -I `"$raceOut/include`" -I tests/android/native/win32-pthread -L `"$raceMsvc/lib/x64`""
$cCompile = "`"$raceNdk/bin/clang.exe`" $cFlags tests/android/native/protect_race_test.c -o `"$raceOut/protect_race_test.exe`""
$cppFlags = "/nologo /std:c++20 /EHsc /W4 /WX /fsanitize=address /Zi /O1 /FI tests/android/native/msvc-jni-compat.h /I . /I `"$raceOut/include`""
$cppCompile = "cl.exe $cppFlags tests/android/native/openvpn_close_test.cpp /Fo`"$raceOut/openvpn_close_test.obj`" /Fe`"$raceOut/openvpn_close_test.exe`" /Fd`"$raceOut/openvpn_close_test.pdb`""
$commands = @($setup, $cCompile, 'if errorlevel 1 exit /b %errorlevel%',
    "`"$raceOut/protect_race_test.exe`"", 'if errorlevel 1 exit /b %errorlevel%',
    $cppCompile, 'if errorlevel 1 exit /b %errorlevel%',
    "`"$raceOut/openvpn_close_test.exe`"", 'if errorlevel 1 exit /b %errorlevel%', 'exit /b 0')
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllLines("$raceOut/build-native-tests.cmd", $commands, $utf8)
Push-Location -LiteralPath $raceRoot
try {
    & "$raceOut/build-native-tests.cmd"
    if ($LASTEXITCODE) { throw 'Native JNI ASan suites failed.' }
    # Syntax-only checks against actual Android pthread/JNI/C++ headers.
    foreach ($source in @('android/sing-box-fork/jni.c', 'android/openvpn3-fork/jni.cpp')) {
        $standard = if ($source.EndsWith('.c')) { '-std=c11' } else { '-std=c++20' }
        & "$raceNdk/bin/clang.exe" --target=aarch64-linux-android28 "--sysroot=$raceNdk/sysroot" $standard -Wall -Wextra -Werror -I . -fsyntax-only $source
        if ($LASTEXITCODE) { throw "Android syntax check failed: $source" }
        Write-Output "PASS Android ARM64 syntax: $source"
    }
    if ($MutationControls) {
        $oldCompile = $cCompile.Replace('tests/android/native/protect_race_test.c', "`"$raceOut/baseline-protect-uaf.c`"").Replace('/protect_race_test.exe', '/baseline-protect-uaf.exe')
        [IO.File]::WriteAllLines("$raceOut/build-protect-baseline.cmd", @($setup, $oldCompile, 'exit /b %errorlevel%'), $utf8)
        & "$raceOut/build-protect-baseline.cmd" *> "$raceOut/protect-baseline-build.log"
        if ($LASTEXITCODE) { throw 'Pre-fix protect baseline did not compile.' }
        & "$raceOut/baseline-protect-uaf.exe" *> "$raceOut/protect-baseline.log"
        $oldExit = $LASTEXITCODE
        if ($oldExit -eq 0 -or -not ([IO.File]::ReadAllText("$raceOut/protect-baseline.log").Contains('AddressSanitizer: heap-use-after-free'))) {
            throw 'Pre-fix protect baseline failed to expose the expected UAF.'
        }
        Write-Output "PASS pre-fix sing-box GetEnv/close overlap control: ASan UAF, exit $oldExit"
        $source = [IO.File]::ReadAllText("$raceRoot/android/sing-box-fork/jni.c")
        $wait = "    while (context->in_flight != 0)`n        pthread_cond_wait(&context_drained, &context_mutex);"
        $source = $source.Replace("`r`n", "`n")
        if (-not $source.Contains($wait)) { throw 'Drain mutation target missing.' }
        [IO.File]::WriteAllText("$raceOut/mutant-jni.c", $source.Replace($wait, ''), $utf8)
        $driver = "#define DEVOUR_JNI_SOURCE `"$($raceOut.Replace('\','/'))/mutant-jni.c`"`n#include `"$($raceRoot.Replace('\','/'))/tests/android/native/protect_race_test.c`"`n"
        [IO.File]::WriteAllText("$raceOut/mutant-protect.c", $driver, $utf8)
        $mutantCompile = $cCompile.Replace('tests/android/native/protect_race_test.c', "`"$raceOut/mutant-protect.c`"").Replace('/protect_race_test.exe', '/mutant-protect.exe')
        [IO.File]::WriteAllLines("$raceOut/build-drain-mutation.cmd", @($setup, $mutantCompile, 'exit /b %errorlevel%'), $utf8)
        & "$raceOut/build-drain-mutation.cmd" *> "$raceOut/native-drain-mutation-build.log"
        if ($LASTEXITCODE) { throw 'Drain mutation did not compile.' }
        & "$raceOut/mutant-protect.exe" *> "$raceOut/native-drain-mutation.log"
        $mutationExit = $LASTEXITCODE
        Write-Output "Drain removed: exit $mutationExit (expected nonzero)"
        if ($mutationExit -eq 0 -or -not ([IO.File]::ReadAllText("$raceOut/native-drain-mutation.log").Contains('active == 0'))) {
            throw 'Drain regression failed to reject premature ref deletion.'
        }
        $baseline = "$raceOut/baseline/android/openvpn3-fork/jni.cpp"
        if (-not (Test-Path -LiteralPath $baseline)) { throw 'Pre-fix OpenVPN baseline missing.' }
        $driver = "#define DEVOUR_OPENVPN_JNI_SOURCE `"$($baseline.Replace('\','/'))`"`n#include `"$($raceRoot.Replace('\','/'))/tests/android/native/openvpn_close_test.cpp`"`n"
        [IO.File]::WriteAllText("$raceOut/baseline-openvpn.cpp", $driver, $utf8)
        $baselineCompile = $cppCompile.Replace('tests/android/native/openvpn_close_test.cpp', "`"$raceOut/baseline-openvpn.cpp`"").Replace('/openvpn_close_test.', '/baseline-openvpn.')
        [IO.File]::WriteAllLines("$raceOut/build-openvpn-baseline.cmd", @($setup, $baselineCompile, 'exit /b %errorlevel%'), $utf8)
        & "$raceOut/build-openvpn-baseline.cmd" *> "$raceOut/openvpn-baseline-build.log"
        if ($LASTEXITCODE) { throw 'Pre-fix OpenVPN baseline did not compile.' }
        & "$raceOut/baseline-openvpn.exe" --duplicate-close-only *> "$raceOut/openvpn-baseline.log"
        $baselineExit = $LASTEXITCODE
        if ($baselineExit -eq 0 -or -not ([IO.File]::ReadAllText("$raceOut/openvpn-baseline.log").Contains('global ref deleted while callback worker is still running'))) {
            throw 'Pre-fix OpenVPN failed to expose the expected race.'
        }
        Write-Output "PASS pre-fix OpenVPN duplicate-close control: exit $baselineExit"
        # Confirm the sanitizer runtime is active, rather than only linked.
        [IO.File]::WriteAllText("$raceOut/asan-probe.c", "#include <stdlib.h>`nint main(void) { volatile char *p = malloc(1); free((void *)p); return *p; }`n", $utf8)
        $probeCompile = $cCompile.Replace('tests/android/native/protect_race_test.c', "`"$raceOut/asan-probe.c`"").Replace('/protect_race_test.exe', '/asan-probe.exe')
        [IO.File]::WriteAllLines("$raceOut/build-asan-probe.cmd", @($setup, $probeCompile, 'exit /b %errorlevel%'), $utf8)
        & "$raceOut/build-asan-probe.cmd" *> "$raceOut/asan-probe-build.log"
        if ($LASTEXITCODE) { throw 'ASan probe did not compile.' }
        & "$raceOut/asan-probe.exe" *> "$raceOut/asan-probe.log"
        $probeExit = $LASTEXITCODE
        if ($probeExit -eq 0 -or -not ([IO.File]::ReadAllText("$raceOut/asan-probe.log").Contains('AddressSanitizer: heap-use-after-free'))) {
            throw 'ASan did not detect the intentional UAF probe.'
        }
        Write-Output "PASS ASan runtime intentional-UAF control: exit $probeExit"
    }
} finally { Pop-Location }
$global:LASTEXITCODE = 0
