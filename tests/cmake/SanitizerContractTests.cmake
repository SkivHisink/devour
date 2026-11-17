cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/CMakeLists.txt" cmake_lists)
foreach(required_policy IN ITEMS
        DEVOUR_ENABLE_ASAN_UBSAN
        "reviewed only for Linux and macOS"
        "GNU, Clang, or AppleClang"
        "-fsanitize=address,undefined"
        "-fno-omit-frame-pointer"
        "-fno-sanitize-recover=all")
    if(NOT cmake_lists MATCHES "${required_policy}")
        message(FATAL_ERROR
            "Sanitizer CMake policy lost '${required_policy}'")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/CMakePresets.json" presets_json)

function(devour_find_sanitizer_preset array_name preset_name output_index)
    string(JSON preset_count LENGTH "${presets_json}" "${array_name}")
    math(EXPR last_index "${preset_count} - 1")
    foreach(index RANGE 0 ${last_index})
        string(JSON current_name GET
            "${presets_json}" "${array_name}" ${index} name)
        if(current_name STREQUAL preset_name)
            set(${output_index} ${index} PARENT_SCOPE)
            return()
        endif()
    endforeach()
    message(FATAL_ERROR "Missing ${array_name} preset '${preset_name}'")
endfunction()

function(devour_expect_sanitizer_cache preset_name variable expected)
    devour_find_sanitizer_preset(
        "configurePresets" "${preset_name}" preset_index)
    string(JSON actual GET "${presets_json}"
        configurePresets ${preset_index} cacheVariables "${variable}")
    if(NOT actual STREQUAL expected)
        message(FATAL_ERROR
            "Preset ${preset_name} expected ${variable}=${expected}, got '${actual}'")
    endif()
endfunction()

foreach(base_cache IN ITEMS
        "CMAKE_BUILD_TYPE|RelWithDebInfo"
        "DEVOUR_BUILD_GUI|OFF"
        "DEVOUR_BUILD_TESTS|ON"
        "DEVOUR_ENABLE_DEMO_MODE|OFF"
        "DEVOUR_ENABLE_ASAN_UBSAN|ON"
        "VCPKG_MANIFEST_MODE|ON")
    string(REPLACE "|" ";" base_parts "${base_cache}")
    list(GET base_parts 0 variable)
    list(GET base_parts 1 expected)
    devour_expect_sanitizer_cache(
        "pinned-desktop-sanitizer" "${variable}" "${expected}")
endforeach()

foreach(preset_contract IN ITEMS
        "linux-x64-asan-ubsan|linux|x64-linux|x64-linux"
        "linux-arm64-asan-ubsan|linux|arm64-linux|arm64-linux"
        "macos-arm64-asan-ubsan|macos|arm64-osx|arm64-osx"
        "macos-x64-asan-ubsan|macos|x64-osx|x64-osx")
    string(REPLACE "|" ";" preset_parts "${preset_contract}")
    list(GET preset_parts 0 preset_name)
    list(GET preset_parts 1 platform)
    list(GET preset_parts 2 host_triplet)
    list(GET preset_parts 3 target_triplet)
    devour_expect_sanitizer_cache(
        "${preset_name}" "DEVOUR_EXPECTED_TARGET_PLATFORM" "${platform}")
    devour_expect_sanitizer_cache(
        "${preset_name}" "VCPKG_HOST_TRIPLET" "${host_triplet}")
    devour_expect_sanitizer_cache(
        "${preset_name}" "VCPKG_TARGET_TRIPLET" "${target_triplet}")
    devour_find_sanitizer_preset(
        "buildPresets" "${preset_name}" build_index)
    devour_find_sanitizer_preset(
        "testPresets" "${preset_name}" test_index)
endforeach()

devour_find_sanitizer_preset(
    "testPresets" "pinned-desktop-sanitizer" test_base_index)
foreach(environment_contract IN ITEMS
        "ASAN_OPTIONS|detect_leaks=1:halt_on_error=1:strict_string_checks=1"
        "UBSAN_OPTIONS|halt_on_error=1:print_stacktrace=1")
    string(REPLACE "|" ";" environment_parts "${environment_contract}")
    list(GET environment_parts 0 variable)
    list(GET environment_parts 1 expected)
    string(JSON actual GET "${presets_json}"
        testPresets ${test_base_index} environment "${variable}")
    if(NOT actual STREQUAL expected)
        message(FATAL_ERROR
            "Sanitizer test environment expected ${variable}=${expected}, got '${actual}'")
    endif()
endforeach()

file(READ
    "${DEVOUR_SOURCE_DIR}/.github/workflows/cross-platform-release-proof.yml"
    workflow_contents)
foreach(required_ci_gate IN ITEMS
        "Sanitizers"
        "linux-x64-asan-ubsan"
        "linux-arm64-asan-ubsan"
        "macos-arm64-asan-ubsan"
        "macos-x64-asan-ubsan"
        "ASAN_OPTIONS"
        "UBSAN_OPTIONS"
        "CMAKE_BUILD_PARALLEL_LEVEL: \"2\""
        "cmake --build --preset"
        "--parallel 2"
        "ctest --preset")
    if(NOT workflow_contents MATCHES "${required_ci_gate}")
        message(FATAL_ERROR
            "Sanitizer CI contract lost '${required_ci_gate}'")
    endif()
endforeach()

message(STATUS "Pinned ASan/UBSan policy and CI contract passed")
