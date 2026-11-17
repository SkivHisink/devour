cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

set(presets_file "${DEVOUR_SOURCE_DIR}/CMakePresets.json")
file(READ "${presets_file}" presets_json)

function(devour_find_preset array_name preset_name output_index)
    string(JSON preset_count LENGTH "${presets_json}" "${array_name}")
    math(EXPR last_index "${preset_count} - 1")
    foreach(index RANGE 0 ${last_index})
        string(
            JSON current_name
            GET "${presets_json}" "${array_name}" ${index} name
        )
        if(current_name STREQUAL preset_name)
            set(${output_index} ${index} PARENT_SCOPE)
            return()
        endif()
    endforeach()
    message(FATAL_ERROR "Missing ${array_name} preset '${preset_name}'")
endfunction()

function(devour_expect_cache preset_name variable expected)
    devour_find_preset("configurePresets" "${preset_name}" preset_index)
    string(
        JSON actual
        GET "${presets_json}"
        configurePresets ${preset_index} cacheVariables "${variable}"
    )
    if(NOT actual STREQUAL expected)
        message(
            FATAL_ERROR
            "Preset ${preset_name} expected ${variable}=${expected}, got '${actual}'"
        )
    endif()
endfunction()

function(devour_expect_build_target preset_name expected)
    devour_find_preset("buildPresets" "${preset_name}" preset_index)
    string(
        JSON target_count
        LENGTH "${presets_json}" buildPresets ${preset_index} targets
    )
    if(NOT target_count EQUAL 1)
        message(FATAL_ERROR "Build preset ${preset_name} must have one target")
    endif()
    string(
        JSON actual
        GET "${presets_json}" buildPresets ${preset_index} targets 0
    )
    if(NOT actual STREQUAL expected)
        message(
            FATAL_ERROR
            "Build preset ${preset_name} expected target ${expected}, got ${actual}"
        )
    endif()
endfunction()

devour_expect_cache("pinned-mobile-release" "DEVOUR_BUILD_TESTS" "OFF")
devour_expect_cache("pinned-mobile-release" "DEVOUR_ENABLE_DEMO_MODE" "OFF")
devour_expect_cache(
    "pinned-mobile-release" "DEVOUR_EXPECTED_QT_VERSION" "6.11.0")
devour_expect_cache(
    "pinned-mobile-release"
    "QT_USE_VCPKG"
    "ON"
)
devour_expect_cache(
    "pinned-android-release" "DEVOUR_EXPECTED_TARGET_PLATFORM" "android")
devour_expect_cache(
    "pinned-android-release" "DEVOUR_ANDROID_MIN_SDK_VERSION" "28")
devour_expect_cache(
    "pinned-android-release" "DEVOUR_ANDROID_TARGET_SDK_VERSION" "36")
devour_expect_cache("android-arm64-release" "ANDROID_ABI" "arm64-v8a")
devour_expect_cache(
    "android-arm64-release" "VCPKG_TARGET_TRIPLET" "arm64-android")
devour_expect_cache("android-x64-release" "ANDROID_ABI" "x86_64")
devour_expect_cache(
    "android-x64-release" "VCPKG_TARGET_TRIPLET" "x64-android")
devour_expect_cache(
    "ios-arm64-release" "DEVOUR_EXPECTED_TARGET_PLATFORM" "ios")
devour_expect_cache(
    "ios-arm64-release" "CMAKE_OSX_DEPLOYMENT_TARGET" "17.0")
devour_expect_cache(
    "ios-arm64-release" "CMAKE_XCODE_ATTRIBUTE_CODE_SIGNING_ALLOWED" "NO")
devour_expect_cache(
    "ios-simulator-x64-release" "DEVOUR_EXPECTED_TARGET_PLATFORM" "ios")
devour_expect_cache(
    "ios-simulator-x64-release" "CMAKE_OSX_ARCHITECTURES" "x86_64")
devour_expect_cache(
    "ios-simulator-x64-release" "CMAKE_OSX_SYSROOT" "iphonesimulator")
devour_expect_cache(
    "ios-simulator-x64-release" "VCPKG_TARGET_TRIPLET" "x64-ios")

devour_expect_build_target("android-arm64-release" "Devour")
devour_expect_build_target("android-arm64-apk" "apk")
devour_expect_build_target("android-arm64-aab" "aab")
devour_expect_build_target("android-x64-release" "Devour")
devour_expect_build_target("android-x64-apk" "apk")
devour_expect_build_target("android-x64-aab" "aab")
devour_expect_build_target("ios-arm64-release" "Devour")
devour_expect_build_target("ios-simulator-x64-release" "Devour")

foreach(required_script IN ITEMS
        build-android-wireguard-fork.ps1
        build-android-amneziawg-fork.ps1
        build-android-sing-box-engine.ps1
        build-android-openvpn3-fork.ps1
        verify-android-emulator.ps1
        build-apple-packet-engines-go.sh
        verify-mobile-openvpn3-host.sh
        mobile-build-common.cmake
        verify-android.cmake
        verify-ios.cmake)
    if(NOT EXISTS "${DEVOUR_SOURCE_DIR}/scripts/${required_script}")
        message(FATAL_ERROR "Missing mobile build script ${required_script}")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/CMakeLists.txt" cmake_lists)
file(READ "${DEVOUR_SOURCE_DIR}/qml/CMakeLists.txt" qml_cmake_lists)
string(APPEND cmake_lists "${qml_cmake_lists}")
file(READ
    "${DEVOUR_SOURCE_DIR}/cmake/AppleWireGuardExtension.cmake"
    apple_packet_engine_cmake)
string(APPEND cmake_lists "${apple_packet_engine_cmake}")
file(READ
    "${DEVOUR_SOURCE_DIR}/cmake/MobileOpenVpn3.cmake"
    mobile_openvpn3_cmake)
string(APPEND cmake_lists "${mobile_openvpn3_cmake}")
foreach(required_contract IN ITEMS
        DEVOUR_EXPECTED_TARGET_PLATFORM
        DEVOUR_ANDROID_ABI
        QT_ANDROID_ABIS
        DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY
        DEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST
        DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY
        DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST
        RBAWG001
        DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY
        DEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST
        RBSE0001
        DEVOUR_APPLE_AMNEZIAWG_SOURCE_DIR
        DEVOUR_APPLE_SING_BOX_SOURCE_DIR
        DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE
        DEVOUR_APPLE_PACKET_ENGINES_GO_MANIFEST
        RBAPG001
        DEVOUR_APPLE_USERSPACE_ENGINES_AVAILABLE
        DevourBinaryUserspaceEngine.swift
        DevourMobileUserspaceHandoff.swift
        DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR
        devour_mobile_openvpn3
        release/3.11.7
        DEVOUR_APPLE_OPENVPN3_AVAILABLE
        DevourBinaryOpenVpnEngine.swift
        DevourMobileOpenVpnHandoff.swift
        CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED
        add_dependencies
        QT_ANDROID_EXTRA_LIBS)
    if(NOT cmake_lists MATCHES "${required_contract}")
        message(FATAL_ERROR "CMake mobile contract lost ${required_contract}")
    endif()
endforeach()

set(versioned_mobile_configuration
    "${presets_json}${cmake_lists}")
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-android.cmake"
    android_script)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-ios.cmake"
    ios_script)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/build-android-openvpn3-fork.ps1"
    android_openvpn3_builder)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/build-apple-packet-engines-go.sh"
    apple_packet_engines_builder)
string(APPEND versioned_mobile_configuration
    "${android_script}${ios_script}${android_openvpn3_builder}")
foreach(required_android_verifier_preset IN ITEMS
        android-arm64-release
        android-arm64-apk
        android-arm64-aab
        android-x64-release
        android-x64-apk
        android-x64-aab)
    if(NOT android_script MATCHES "${required_android_verifier_preset}")
        message(FATAL_ERROR
            "Android verifier lost build preset '${required_android_verifier_preset}'")
    endif()
endforeach()
foreach(required_android_openvpn3_builder_contract IN ITEMS
        RBOVPN001
        18edfae7e7fd8051c93bd4746ec69be91eb02dbb
        e4bdc67f4492b6997c64f521be8a9853f02fc6f2
        27[.]2[.]12479018
        DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR
        devour_mobile_openvpn3
        libdevour-openvpn3[.]so
        libc[+][+]_shared[.]so
        nativeConnected
        CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED)
    if(NOT android_openvpn3_builder MATCHES
       "${required_android_openvpn3_builder_contract}")
        message(FATAL_ERROR
            "Android OpenVPN 3 builder lost '${required_android_openvpn3_builder_contract}'")
    endif()
endforeach()
foreach(required_apple_simulator_contract IN ITEMS
        iphonesimulator
        mios-simulator-version-min
        IPHONESIMULATOR_DEPLOYMENT_TARGET
        devour_certificate_sha256_test[.]go
        736801ea1c31cee85568ed37fe15ee73f965d5688244f06b72badc9dd4d43469
        golang.org/x/crypto@v0[.]55[.]0
        golang.org/x/mod@v0[.]40[.]0
        golang.org/x/net@v0[.]58[.]0
        golang.org/x/sync@v0[.]22[.]0
        golang.org/x/sys@v0[.]47[.]0
        golang.org/x/text@v0[.]41[.]0
        "unsupported Apple platform/architecture pair")
    if(NOT apple_packet_engines_builder MATCHES
       "${required_apple_simulator_contract}")
        message(FATAL_ERROR
            "Apple packet-engine builder lost simulator contract '${required_apple_simulator_contract}'")
    endif()
endforeach()
foreach(required_ios_verifier_contract IN ITEMS
        DEVOUR_IOS_SDK
        iphoneos
        iphonesimulator
        ios-arm64-release
        ios-simulator-x64-release)
    if(NOT ios_script MATCHES "${required_ios_verifier_contract}")
        message(FATAL_ERROR
            "iOS verifier lost '${required_ios_verifier_contract}'")
    endif()
endforeach()
if(NOT apple_packet_engine_cmake MATCHES
   "_devour_apple_expected_sdk_platform" OR
   NOT apple_packet_engine_cmake MATCHES "iphonesimulator")
    message(FATAL_ERROR
        "Apple candidate manifest gate does not distinguish device and simulator SDKs")
endif()
set(apple_certificate_test
    "${DEVOUR_SOURCE_DIR}/mobile/sing-box-fork/patches/devour_certificate_sha256_test.go")
if(NOT EXISTS "${apple_certificate_test}")
    message(FATAL_ERROR
        "Apple sing-box certificate verifier test overlay is missing")
endif()
file(SHA256 "${apple_certificate_test}" apple_certificate_test_sha256)
if(NOT apple_certificate_test_sha256 STREQUAL
   "736801ea1c31cee85568ed37fe15ee73f965d5688244f06b72badc9dd4d43469")
    message(FATAL_ERROR
        "Apple sing-box certificate verifier test overlay hash drifted")
endif()
foreach(required_android_candidate_forwarding IN ITEMS
        DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY
        DEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST
        DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY
        DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST
        DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY
        DEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST
        DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR
        "supplied together")
    if(NOT android_script MATCHES
       "${required_android_candidate_forwarding}")
        message(
            FATAL_ERROR
            "Android verifier lost RBWG0001 candidate contract '${required_android_candidate_forwarding}'"
        )
    endif()
endforeach()
foreach(required_android_release_audit IN ITEMS
        DEVOUR_NINJA_EXECUTABLE
        CMAKE_MAKE_PROGRAM
        GRADLE_OPTS
        org[.]gradle[.]daemon=false
        apksigner
        release-unsigned[.]apk
        bundle/release
        devour_assert_unsigned_apk
        devour_assert_unsigned_aab)
    if(NOT android_script MATCHES "${required_android_release_audit}")
        message(FATAL_ERROR
            "Android verifier lost release audit '${required_android_release_audit}'")
    endif()
endforeach()
foreach(secret_setting IN ITEMS
        QT_ANDROID_SIGN_APK
        QT_ANDROID_SIGN_AAB
        ANDROID_KEYSTORE
        DEVELOPMENT_TEAM
        PROVISIONING_PROFILE_SPECIFIER)
    if(versioned_mobile_configuration MATCHES "${secret_setting}")
        message(
            FATAL_ERROR
            "Versioned mobile build configuration must not contain ${secret_setting}"
        )
    endif()
endforeach()

message(STATUS "Mobile configure/build/package contract is internally consistent")
