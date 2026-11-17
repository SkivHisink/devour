cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the snapshot root")
endif()
if(NOT DEFINED DEVOUR_TEST_BINARY_DIR)
    set(DEVOUR_TEST_BINARY_DIR "${DEVOUR_SOURCE_DIR}/out/tests/android-prebuilt-openvpn3")
endif()
set(_candidate "${DEVOUR_SOURCE_DIR}/out/android/offline/candidates/openvpn3")
set(_fixture "${DEVOUR_TEST_BINARY_DIR}/fixture")
set(_module "${DEVOUR_SOURCE_DIR}/cmake/MobileOpenVpn3.cmake")
set(ANDROID TRUE)
set(APPLE FALSE)
set(CMAKE_ANDROID_ARCH_ABI "arm64-v8a")
set(CMAKE_SYSTEM_VERSION "28")
set(DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR "${DEVOUR_SOURCE_DIR}/out/android/offline/upstream/openvpn3")
set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY "${_candidate}/libdevour-openvpn3.so")
set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST "${_candidate}/libdevour-openvpn3.manifest.json")

# Every subprocess executes the production validator, with real payload bytes.
# Deliberately never discover Git or enable a source/dependency build.
if(DEFINED DEVOUR_OPENVPN3_TEST_CASE)
    if(DEVOUR_OPENVPN3_TEST_CASE MATCHES "^metadata:(.+)$")
        set(_field "${CMAKE_MATCH_1}")
        file(READ "${DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST}" _json)
        string(JSON _json SET "${_json}" "${_field}" "\"mutation\"")
        file(WRITE "${_fixture}/libdevour-openvpn3.manifest.json" "${_json}")
        set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY "${_fixture}/libdevour-openvpn3.so")
        set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST "${_fixture}/libdevour-openvpn3.manifest.json")
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "non-android")
        set(ANDROID FALSE)
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "apple")
        set(APPLE TRUE)
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "abi")
        set(CMAKE_ANDROID_ARCH_ABI x86_64)
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "api")
        set(CMAKE_SYSTEM_VERSION 30)
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "legacy-ndk")
        set(CMAKE_SYSTEM_VERSION 1)
        set(ANDROID_PLATFORM_LEVEL 28)
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "legacy-api")
        set(ANDROID_PLATFORM_LEVEL 29)
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "missing-manifest")
        set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST "${_candidate}/missing.json")
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "relative-library")
        set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY "libdevour-openvpn3.so")
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "directory-mismatch")
        set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST "${_fixture}/libdevour-openvpn3.manifest.json")
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "basename")
        file(CREATE_LINK "${_candidate}/libdevour-openvpn3.so" "${_fixture}/wrong-name.so" COPY_ON_ERROR)
        set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY "${_fixture}/wrong-name.so")
        set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST "${_fixture}/libdevour-openvpn3.manifest.json")
    elseif(DEVOUR_OPENVPN3_TEST_CASE MATCHES "^payload:(.+)$")
        set(_payload "${CMAKE_MATCH_1}")
        file(COPY_FILE "${_candidate}/libdevour-openvpn3.manifest.json"
            "${_fixture}/libdevour-openvpn3.manifest.json")
        file(APPEND "${_fixture}/${_payload}" "mutation")
        set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY "${_fixture}/libdevour-openvpn3.so")
        set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST "${_fixture}/libdevour-openvpn3.manifest.json")
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "source")
        set(_module "${DEVOUR_TEST_BINARY_DIR}/source/cmake/MobileOpenVpn3.cmake")
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "upstream-license")
        set(DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR "${DEVOUR_TEST_BINARY_DIR}/bad-license")
    elseif(DEVOUR_OPENVPN3_TEST_CASE STREQUAL "ndk")
        set(CMAKE_ANDROID_NDK "${DEVOUR_TEST_BINARY_DIR}/bad-ndk")
    endif()
    include("${_module}")
    devour_validate_android_openvpn3_candidate()
    return()
endif()

file(MAKE_DIRECTORY "${_fixture}")
foreach(_file IN ITEMS libdevour-openvpn3.so libdevour-openvpn3.manifest.json
        openvpn3-mpl-2.0.txt libc++_shared.so)
    file(COPY_FILE "${_candidate}/${_file}" "${_fixture}/${_file}")
endforeach()
file(MAKE_DIRECTORY "${DEVOUR_TEST_BINARY_DIR}/source/cmake"
    "${DEVOUR_TEST_BINARY_DIR}/source/mobile/openvpn3-fork"
    "${DEVOUR_TEST_BINARY_DIR}/source/android/openvpn3-fork"
    "${DEVOUR_TEST_BINARY_DIR}/bad-license/LICENSES"
    "${DEVOUR_TEST_BINARY_DIR}/bad-ndk")
file(COPY_FILE "${_module}" "${DEVOUR_TEST_BINARY_DIR}/source/cmake/MobileOpenVpn3.cmake")
foreach(_file IN ITEMS mobile/openvpn3-fork/DevourOpenVpn3Bridge.cpp
        mobile/openvpn3-fork/DevourOpenVpn3Bridge.h android/openvpn3-fork/jni.cpp)
    file(COPY_FILE "${DEVOUR_SOURCE_DIR}/${_file}" "${DEVOUR_TEST_BINARY_DIR}/source/${_file}")
endforeach()
file(APPEND "${DEVOUR_TEST_BINARY_DIR}/source/android/openvpn3-fork/jni.cpp" "// mutation\n")
file(WRITE "${DEVOUR_TEST_BINARY_DIR}/bad-license/LICENSES/MPL-2.0.txt" "mutation")
file(WRITE "${DEVOUR_TEST_BINARY_DIR}/bad-ndk/source.properties" "Pkg.Revision = 27.1.1\n")

function(expect_validation case expected_result expected_error)
    execute_process(COMMAND "${CMAKE_COMMAND}"
        "-DDEVOUR_SOURCE_DIR=${DEVOUR_SOURCE_DIR}"
        "-DDEVOUR_TEST_BINARY_DIR=${DEVOUR_TEST_BINARY_DIR}"
        "-DDEVOUR_OPENVPN3_TEST_CASE=${case}"
        -P "${CMAKE_CURRENT_LIST_FILE}"
        RESULT_VARIABLE _result OUTPUT_VARIABLE _out ERROR_VARIABLE _error)
    if(expected_result STREQUAL "pass")
        if(NOT _result EQUAL 0)
            message(FATAL_ERROR "${case} unexpectedly failed: ${_out}${_error}")
        endif()
    elseif(_result EQUAL 0 OR NOT "${_out}${_error}" MATCHES "${expected_error}")
        message(FATAL_ERROR "${case} did not fail at expected gate: ${_out}${_error}")
    endif()
    message(STATUS "PASS: ${case}")
endfunction()

expect_validation(real-artifact pass "")
expect_validation(legacy-ndk pass "")
foreach(_field IN ITEMS contract abi apiLevel openVpn3Branch openVpn3Commit
        openVpn3Tree vcpkgCommit opensslVersion ndkRevision bridgeSha256
        bridgeHeaderSha256 jniSha256 license licenseFile licenseBytes licenseSha256
        library bytes sha256 cxxRuntime cxxRuntimeBytes cxxRuntimeSha256 acceptance)
    expect_validation("metadata:${_field}" fail "manifest identity mismatch")
endforeach()
expect_validation(non-android fail "Android-only")
expect_validation(apple fail "Android-only")
expect_validation(abi fail "arm64-v8a API 28")
expect_validation(api fail "arm64-v8a API 28")
expect_validation(legacy-api fail "arm64-v8a API 28")
expect_validation(missing-manifest fail "existing absolute")
expect_validation(relative-library fail "existing absolute")
expect_validation(directory-mismatch fail "basename or directory mismatch")
expect_validation(basename fail "basename or directory mismatch")
foreach(_file IN ITEMS libdevour-openvpn3.so openvpn3-mpl-2.0.txt libc++_shared.so)
    expect_validation("payload:${_file}" fail "payload bytes/hash mismatch")
    file(COPY_FILE "${_candidate}/${_file}" "${_fixture}/${_file}")
endforeach()
expect_validation(source fail "original source mismatch")
expect_validation(upstream-license fail "upstream MPL bytes/hash mismatch")
expect_validation(ndk fail "requires NDK")

# A real configure proves the validated path creates the imported SHARED target
# and reports CONFIGURED=1; validator-only success is insufficient.
file(MAKE_DIRECTORY "${DEVOUR_TEST_BINARY_DIR}/project")
file(WRITE "${DEVOUR_TEST_BINARY_DIR}/project/CMakeLists.txt"
    "cmake_minimum_required(VERSION 3.25)\nproject(OpenVpn3CandidateTest LANGUAGES NONE)\n"
    "set(ANDROID TRUE)\nset(CMAKE_ANDROID_ARCH_ABI arm64-v8a)\nset(CMAKE_SYSTEM_VERSION 28)\n"
    "set(DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR \"${DEVOUR_SOURCE_DIR}/out/android/offline/upstream/openvpn3\")\n"
    "set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY \"${_candidate}/libdevour-openvpn3.so\")\n"
    "set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST \"${_candidate}/libdevour-openvpn3.manifest.json\")\n"
    "include(\"${_module}\")\ndevour_configure_mobile_openvpn3()\n"
    "if(NOT TARGET devour_mobile_openvpn3 OR NOT DEVOUR_MOBILE_OPENVPN3_CONFIGURED EQUAL 1)\n"
    "message(FATAL_ERROR \"Missing imported target/configured flag\")\nendif()\n"
    "get_target_property(_type devour_mobile_openvpn3 TYPE)\n"
    "get_target_property(_imported devour_mobile_openvpn3 IMPORTED)\n"
    "if(NOT _type STREQUAL \"SHARED_LIBRARY\" OR NOT _imported)\n"
    "message(FATAL_ERROR \"Candidate target must be imported SHARED\")\nendif()\n")
find_program(_ninja NAMES ninja HINTS "${DEVOUR_TEST_NINJA_DIR}" "D:/Qt/Tools/Ninja" REQUIRED)
execute_process(COMMAND "${CMAKE_COMMAND}" -G Ninja "-DCMAKE_MAKE_PROGRAM=${_ninja}"
    -S "${DEVOUR_TEST_BINARY_DIR}/project" -B "${DEVOUR_TEST_BINARY_DIR}/build"
    RESULT_VARIABLE _result OUTPUT_VARIABLE _out ERROR_VARIABLE _error)
if(NOT _result EQUAL 0)
    message(FATAL_ERROR "Candidate configure failed: ${_out}${_error}")
endif()
message(STATUS "PASS: imported SHARED configure; 41 checks passed, no Git/network/device")
