param([switch]$JournalTest)
. "$PSScriptRoot/env.ps1" -JournalTest:$JournalTest
$arguments=@('--preset','android-arm64-release','-B',$buildRoot,
    "-DCMAKE_TOOLCHAIN_FILE=$qt/lib/cmake/Qt6/qt.toolchain.cmake",
    "-DCMAKE_MAKE_PROGRAM=$ninja",'-DCMAKE_AUTOGEN_PARALLEL=1',
    '-DVCPKG_MANIFEST_INSTALL=OFF',
    "-DVCPKG_INSTALLED_DIR=$offline/vcpkg_installed",
    '-DCMAKE_PROJECT_TOP_LEVEL_INCLUDES=',
    '-DDEVOUR_ENABLE_DEMO_MODE=OFF',
    "-DDEVOUR_ANDROID_COMBINED_GO_LIBRARY=$root/out/android/combined-go/artifacts/libdevour-go-engines.so",
    "-DDEVOUR_ANDROID_COMBINED_GO_MANIFEST=$root/out/android/combined-go/artifacts/libdevour-go-engines.manifest.json",
    "-DDEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY=$offline/candidates/wireguard/libdevour-wg-go.so",
    "-DDEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST=$offline/candidates/wireguard/libdevour-wg-go.manifest.json",
    "-DDEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY=$offline/candidates/amneziawg/libdevour-awg-go.so",
    "-DDEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST=$offline/candidates/amneziawg/libdevour-awg-go.manifest.json",
    "-DDEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY=$offline/candidates/sing-box/libdevour-sing-box.so",
    "-DDEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST=$offline/candidates/sing-box/libdevour-sing-box.manifest.json",
    "-DDEVOUR_MOBILE_OPENVPN3_SOURCE_DIR=$root/out/android/src-git/openvpn3",
    '-DDEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY=',
    '-DDEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST=')
if ($JournalTest) {
    $arguments += @('-DDEVOUR_ENABLE_CLIENT_LIFECYCLE=OFF','-DDEVOUR_REQUIRE_PRODUCTION_RUNTIME=OFF',
        '-DDEVOUR_CLIENT_API_CA_PEM_FILE=', '-DDEVOUR_CLIENT_API_TLS_TRUST_MODE=ca',
        '-DDEVOUR_CLIENT_API_TLS_LEAF_SHA256=', '-DDEVOUR_CLIENT_API_TLS_SPKI_SHA256=',
        '-DDEVOUR_MANIFEST_SIGNING_KEY_ID=', '-DDEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX=',
        '-DDEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID=', '-DDEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX=')
} else {
    $arguments += @('-DDEVOUR_ENABLE_CLIENT_LIFECYCLE=ON','-DDEVOUR_REQUIRE_PRODUCTION_RUNTIME=ON',
        '-DDEVOUR_CLIENT_API_TRANSPORT=https-tcp','-DDEVOUR_CLIENT_API_TLS_TRUST_MODE=spki-sha256',
        '-DDEVOUR_CLIENT_API_TLS_LEAF_SHA256=','-DDEVOUR_CLIENT_API_CA_PEM_FILE=',
        "-DDEVOUR_CLIENT_API_TLS_SPKI_SHA256=$env:DEVOUR_PROVIDER_TLS_SPKI_SHA256",
        "-DDEVOUR_MANIFEST_SIGNING_KEY_ID=$env:DEVOUR_PROVIDER_SIGNING_KEY_ID",
        "-DDEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX=$env:DEVOUR_PROVIDER_SIGNING_PUBLIC_KEY_HEX")
}
$arguments | ConvertTo-Json | Set-Content (Join-Path $evidence 'build-flow-apk-configure-arguments.json') -Encoding utf8
& cmake @arguments
exit $LASTEXITCODE
