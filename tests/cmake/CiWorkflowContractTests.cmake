cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR DEVOUR_SOURCE_DIR STREQUAL "")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR is required")
endif()

set(workflow
    "${DEVOUR_SOURCE_DIR}/.github/workflows/cross-platform-release-proof.yml")
if(NOT EXISTS "${workflow}")
    message(FATAL_ERROR "Cross-platform release-proof workflow is missing")
endif()
file(READ "${workflow}" workflow_contents)
set(actionlint_configuration
    "${DEVOUR_SOURCE_DIR}/.github/actionlint.yaml")
if(NOT EXISTS "${actionlint_configuration}")
    message(FATAL_ERROR "actionlint self-hosted runner policy is missing")
endif()
file(READ "${actionlint_configuration}" actionlint_contents)
foreach(required_runner_label IN ITEMS
        devour-pinned-2026-08-12
        devour-android
        devour-ios)
    if(NOT actionlint_contents MATCHES "${required_runner_label}")
        message(FATAL_ERROR
            "actionlint policy lost runner label '${required_runner_label}'")
    endif()
endforeach()

foreach(required_contract IN ITEMS
        "workflow_dispatch:"
        "push:"
        "permissions:"
        "contents: read"
        "cancel-in-progress: false"
        "persist-credentials: false"
        "self-hosted"
        "devour-pinned-2026-08-12"
        "timeout-minutes:"
        "retention-days: 30"
        "if-no-files-found: error"
        "Windows x64 build, test, package"
        "Windows package security gate"
        "windows-x64-security-reports"
        "Windows Authenticode signing handoff"
        "environment: windows-production-signing"
        "verify-windows-authenticode-signing.ps1"
        "windows-x64-signed-release-candidate"
        "digest-mismatch: error"
        "Sanitizers"
        "name: Linux"
        "name: macOS"
        "name: Android"
        "name: iOS"
        "matrix.arch"
        "matrix.abi"
        "matrix.sdk"
        "arm64-v8a"
        "x86_64"
        "iphoneos"
        "iphonesimulator"
        "preset_arch: arm64"
        "package_arch: x86_64"
        "package_arch: aarch64"
        "desktop-linux-"
        "linux-x64-asan-ubsan"
        "linux-arm64-asan-ubsan"
        "macos-arm64-asan-ubsan"
        "macos-x64-asan-ubsan"
        "ASAN_OPTIONS"
        "UBSAN_OPTIONS"
        "verify-windows-desktop.ps1"
        "DEVOUR_CI_WINDOWS_WIREGUARDNT_LIBRARY"
        "DEVOUR_CI_WINDOWS_WIREGUARDNT_MANIFEST"
        "verify-unix-desktop.cmake"
        "verify-linux-runtime-matrix.sh"
        "Run native Ubuntu 22.04/24.04 runtime acceptance"
        "matrix.arch == 'x64'"
        "linux-x64-ubuntu-runtime-acceptance"
        "Linux APT repository signing handoff"
        "environment: linux-production-signing"
        "--acquire-by-hash"
        "verify-linux-apt-repository.sh"
        "linux-signed-apt-repository-candidate"
        "verify-android.cmake"
        "verify-ios.cmake"
        "DEVOUR_PRODUCTION_RUNTIME=ON"
        "DEVOUR_FRESH=ON"
        "SOURCE_DATE_EPOCH: \"1786233600\"")
    if(NOT workflow_contents MATCHES "${required_contract}")
        message(FATAL_ERROR
            "CI workflow lost required contract '${required_contract}'")
    endif()
endforeach()

if(workflow_contents MATCHES "pull_request:")
    message(FATAL_ERROR
        "Untrusted pull_request code must not run on production self-hosted runners")
endif()
if(workflow_contents MATCHES
   "uses:[ ]+[^\r\n]+@(main|master|v[0-9]|HEAD)([ #\r\n]|$)")
    message(FATAL_ERROR "CI workflow contains a floating action reference")
endif()

string(REGEX MATCHALL "uses:[ ]+[^\r\n]+" action_lines
    "${workflow_contents}")
list(LENGTH action_lines action_count)
if(action_count LESS 10)
    message(FATAL_ERROR
        "CI workflow action inventory is unexpectedly small: ${action_count}")
endif()
foreach(action_line IN LISTS action_lines)
    if(NOT action_line MATCHES
       "^uses:[ ]+actions/(checkout|upload-artifact|download-artifact)@([0-9a-f]+)")
        message(FATAL_ERROR
            "CI workflow action is not approved: '${action_line}'")
    endif()
    set(action_sha "${CMAKE_MATCH_2}")
    string(LENGTH "${action_sha}" action_sha_length)
    if(NOT action_sha_length EQUAL 40)
        message(FATAL_ERROR
            "CI workflow action is not pinned to a full commit: '${action_line}'")
    endif()
endforeach()

foreach(approved_pin IN ITEMS
        "actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5"
        "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
        "actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c")
    if(NOT workflow_contents MATCHES "${approved_pin}")
        message(FATAL_ERROR
            "CI workflow lost approved immutable action '${approved_pin}'")
    endif()
endforeach()

message(STATUS "Cross-platform CI workflow contract passed")
