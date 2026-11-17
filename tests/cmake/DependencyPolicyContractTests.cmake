cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR DEVOUR_SOURCE_DIR STREQUAL "")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR is required")
endif()

set(policy_module
    "${DEVOUR_SOURCE_DIR}/cmake/DependencyPolicy.cmake")
if(NOT EXISTS "${policy_module}")
    message(FATAL_ERROR "Dependency policy module is missing")
endif()

if(DEFINED DEVOUR_DEPENDENCY_POLICY_PROBE_SCENARIO)
    include("${policy_module}")
    set(DEVOUR_TARGET_PLATFORM windows)
    set(DEVOUR_BUILD_TESTS ON)
    set(DEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS OFF)
    set(CMAKE_BUILD_TYPE Debug)
    set(CMAKE_CONFIGURATION_TYPES "")
    set(VCPKG_MANIFEST_MODE ON)
    set(VCPKG_MANIFEST_DIR "${DEVOUR_SOURCE_DIR}")
    set(VCPKG_INSTALLED_DIR "${DEVOUR_SOURCE_DIR}/out")
    set(VCPKG_TARGET_TRIPLET x64-windows-static-md)
    if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Windows")
        set(VCPKG_HOST_TRIPLET x64-windows)
        set(wrong_host_triplet x64-linux)
    elseif(CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
        set(VCPKG_HOST_TRIPLET x64-linux)
        set(wrong_host_triplet x64-windows)
    elseif(CMAKE_HOST_SYSTEM_NAME STREQUAL "Darwin")
        set(VCPKG_HOST_TRIPLET arm64-osx)
        set(wrong_host_triplet x64-linux)
    else()
        message(FATAL_ERROR
            "Unsupported dependency-policy test host '${CMAKE_HOST_SYSTEM_NAME}'")
    endif()

    if(DEVOUR_DEPENDENCY_POLICY_PROBE_SCENARIO STREQUAL
       "unpinned-debug")
        set(DEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS ON)
    elseif(DEVOUR_DEPENDENCY_POLICY_PROBE_SCENARIO STREQUAL
           "unpinned-release")
        set(DEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS ON)
        set(CMAKE_BUILD_TYPE Release)
    elseif(DEVOUR_DEPENDENCY_POLICY_PROBE_SCENARIO STREQUAL
           "unpinned-multi-release")
        set(DEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS ON)
        set(CMAKE_BUILD_TYPE "")
        set(CMAKE_CONFIGURATION_TYPES "Debug;Release")
    elseif(DEVOUR_DEPENDENCY_POLICY_PROBE_SCENARIO STREQUAL
           "missing-manifest-mode")
        set(VCPKG_MANIFEST_MODE OFF)
    elseif(DEVOUR_DEPENDENCY_POLICY_PROBE_SCENARIO STREQUAL
           "wrong-manifest-root")
        set(VCPKG_MANIFEST_DIR "${DEVOUR_SOURCE_DIR}/cmake")
    elseif(DEVOUR_DEPENDENCY_POLICY_PROBE_SCENARIO STREQUAL
           "wrong-target-triplet")
        set(VCPKG_TARGET_TRIPLET x64-windows)
    elseif(DEVOUR_DEPENDENCY_POLICY_PROBE_SCENARIO STREQUAL
           "missing-host-triplet")
        set(VCPKG_HOST_TRIPLET "")
    elseif(DEVOUR_DEPENDENCY_POLICY_PROBE_SCENARIO STREQUAL
           "wrong-host-triplet")
        set(VCPKG_HOST_TRIPLET "${wrong_host_triplet}")
    elseif(NOT DEVOUR_DEPENDENCY_POLICY_PROBE_SCENARIO STREQUAL
               "pinned-valid")
        message(FATAL_ERROR
            "Unknown dependency policy probe scenario")
    endif()

    devour_enforce_dependency_policy("${DEVOUR_SOURCE_DIR}")
    return()
endif()

function(run_policy_probe scenario expect_success expected_pattern)
    execute_process(
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${DEVOUR_SOURCE_DIR}"
            "-DDEVOUR_DEPENDENCY_POLICY_PROBE_SCENARIO=${scenario}"
            -P "${CMAKE_CURRENT_LIST_FILE}"
        RESULT_VARIABLE probe_result
        OUTPUT_VARIABLE probe_stdout
        ERROR_VARIABLE probe_stderr
    )
    set(probe_output "${probe_stdout}\n${probe_stderr}")
    if(expect_success)
        if(NOT probe_result EQUAL 0)
            message(FATAL_ERROR
                "Dependency policy probe '${scenario}' failed:\n${probe_output}")
        endif()
    else()
        if(probe_result EQUAL 0)
            message(FATAL_ERROR
                "Dependency policy probe '${scenario}' unexpectedly passed")
        endif()
        if(NOT probe_output MATCHES "${expected_pattern}")
            message(FATAL_ERROR
                "Dependency policy probe '${scenario}' missed '${expected_pattern}':\n${probe_output}")
        endif()
    endif()
endfunction()

run_policy_probe(pinned-valid TRUE "")
run_policy_probe(unpinned-debug TRUE "")
run_policy_probe(unpinned-release FALSE
    "must not be used for a Release build")
run_policy_probe(unpinned-multi-release FALSE
    "must not expose a Release configuration")
run_policy_probe(missing-manifest-mode FALSE
    "require vcpkg manifest mode")
run_policy_probe(wrong-manifest-root FALSE
    "does[ \r\n]+not[ \r\n]+match[ \r\n]+project[ \r\n]+root")
run_policy_probe(wrong-target-triplet FALSE
    "target triplet.*is not reviewed")
run_policy_probe(missing-host-triplet FALSE
    "requires VCPKG_HOST_TRIPLET")
run_policy_probe(wrong-host-triplet FALSE
    "host triplet.*is not reviewed")

file(READ "${DEVOUR_SOURCE_DIR}/CMakePresets.json" presets_json)
string(JSON configure_preset_count LENGTH
    "${presets_json}" configurePresets)

function(require_preset_triplets preset_name expected_target expected_host)
    set(found FALSE)
    math(EXPR last_preset "${configure_preset_count} - 1")
    foreach(index RANGE 0 ${last_preset})
        string(JSON candidate_name GET
            "${presets_json}" configurePresets ${index} name)
        if(NOT candidate_name STREQUAL preset_name)
            continue()
        endif()
        set(found TRUE)
        string(JSON actual_target ERROR_VARIABLE target_error GET
            "${presets_json}" configurePresets ${index}
            cacheVariables VCPKG_TARGET_TRIPLET)
        string(JSON actual_host ERROR_VARIABLE host_error GET
            "${presets_json}" configurePresets ${index}
            cacheVariables VCPKG_HOST_TRIPLET)
        if(NOT target_error STREQUAL "NOTFOUND" OR
           NOT actual_target STREQUAL expected_target)
            message(FATAL_ERROR
                "${preset_name} target triplet is '${actual_target}', expected '${expected_target}'")
        endif()
        if(NOT host_error STREQUAL "NOTFOUND" OR
           NOT actual_host STREQUAL expected_host)
            message(FATAL_ERROR
                "${preset_name} host triplet is '${actual_host}', expected '${expected_host}'")
        endif()
    endforeach()
    if(NOT found)
        message(FATAL_ERROR "Configure preset '${preset_name}' is missing")
    endif()
endfunction()

require_preset_triplets(desktop-windows-release
    x64-windows-static x64-windows)
require_preset_triplets(desktop-linux-x64-release
    x64-linux x64-linux)
require_preset_triplets(desktop-linux-arm64-release
    arm64-linux arm64-linux)
require_preset_triplets(desktop-macos-arm64-release
    arm64-osx arm64-osx)
require_preset_triplets(desktop-macos-x64-release
    x64-osx x64-osx)
require_preset_triplets(android-arm64-release
    arm64-android x64-windows)
require_preset_triplets(android-x64-release
    x64-android x64-windows)
require_preset_triplets(ios-arm64-release
    arm64-ios arm64-osx)
require_preset_triplets(ios-simulator-x64-release
    x64-ios x64-osx)

file(READ "${DEVOUR_SOURCE_DIR}/CMakeLists.txt" root_cmake)
foreach(required_gate IN ITEMS
        devour_enforce_dependency_policy
        devour_require_resolved_dependency_from_vcpkg
        nlohmann_json_DIR
        OPENSSL_INCLUDE_DIR)
    if(NOT root_cmake MATCHES "${required_gate}")
        message(FATAL_ERROR
            "Root CMake lost dependency policy gate '${required_gate}'")
    endif()
endforeach()

message(STATUS "Pinned dependency policy contract passed")
