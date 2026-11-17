cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

if(DEFINED DEVOUR_TRUST_TEST_CASE)
    set(DEVOUR_ENABLE_CLIENT_LIFECYCLE ON)
    set(DEVOUR_MANIFEST_SIGNING_KEY_ID "current-2026")
    set(DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "")
    set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "")
    string(REPEAT "1" 64 next_hex)

    if(DEVOUR_TRUST_TEST_CASE STREQUAL "disabled_empty")
        set(DEVOUR_ENABLE_CLIENT_LIFECYCLE OFF)
        set(DEVOUR_MANIFEST_SIGNING_KEY_ID "")
        set(DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX "")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "current_only")
        # Existing single-pin configurations remain valid.
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "zero_key_compatibility")
        set(DEVOUR_MANIFEST_SIGNING_KEY_ID "0")
        string(REPEAT "0" 64 DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX)
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "overlap_uppercase")
        string(TOUPPER "${DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX}"
            DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX)
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "next-2026")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "${next_hex}")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "maximum_id")
        string(REPEAT "a" 64 DEVOUR_MANIFEST_SIGNING_KEY_ID)
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "enabled_empty")
        set(DEVOUR_MANIFEST_SIGNING_KEY_ID "")
        set(DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX "")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "current_id_only")
        set(DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX "")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "current_key_only")
        set(DEVOUR_MANIFEST_SIGNING_KEY_ID "")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "next_id_only")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "next-2026")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "next_key_only")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "${next_hex}")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "next_without_current")
        set(DEVOUR_MANIFEST_SIGNING_KEY_ID "")
        set(DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX "")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "next-2026")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "${next_hex}")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "duplicate_ids")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "${DEVOUR_MANIFEST_SIGNING_KEY_ID}")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "${next_hex}")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "duplicate_bytes_case_insensitive")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "next-2026")
        string(TOUPPER "${DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX}"
            DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX)
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "invalid_current_id")
        set(DEVOUR_MANIFEST_SIGNING_KEY_ID "Current-2026")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "invalid_next_id")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "_next")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "${next_hex}")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "newline_next_id")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "next-2026\n")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "${next_hex}")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "newline_next_hex")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "next-2026")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "${next_hex}\n")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "long_next_id")
        string(REPEAT "n" 65 DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID)
        set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "${next_hex}")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "invalid_current_hex")
        string(REPEAT "z" 64 DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX)
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "invalid_next_hex")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "next-2026")
        string(REPEAT "g" 64 DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX)
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "short_next_hex")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "next-2026")
        string(REPEAT "1" 63 DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX)
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "long_next_hex")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "next-2026")
        string(REPEAT "1" 65 DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX)
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "disabled_injection")
        set(DEVOUR_ENABLE_CLIENT_LIFECYCLE OFF)
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "next\";malformed")
        set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "${next_hex}")
    elseif(DEVOUR_TRUST_TEST_CASE STREQUAL "disabled_partial")
        set(DEVOUR_ENABLE_CLIENT_LIFECYCLE OFF)
        set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "next-2026")
    else()
        message(FATAL_ERROR "Unknown signing-trust test case")
    endif()

    include("${DEVOUR_SOURCE_DIR}/cmake/ClientSigningTrust.cmake")
    devour_validate_client_signing_trust()
    return()
endif()

set(passed 0)
function(run_case case_name expected_result)
    execute_process(
        COMMAND "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${DEVOUR_SOURCE_DIR}"
            "-DDEVOUR_TRUST_TEST_CASE=${case_name}"
            -P "${CMAKE_CURRENT_LIST_FILE}"
        RESULT_VARIABLE actual_result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
    )
    if(expected_result STREQUAL "PASS")
        if(NOT actual_result EQUAL 0)
            message(FATAL_ERROR "${case_name} unexpectedly failed: ${output}${error}")
        endif()
    else()
        if(actual_result EQUAL 0 OR NOT "${error}" MATCHES "signing")
            message(FATAL_ERROR "${case_name} did not fail signing validation: ${output}${error}")
        endif()
    endif()
    math(EXPR passed "${passed} + 1")
    set(passed "${passed}" PARENT_SCOPE)
    message(STATUS "[PASS] ${case_name}")
endfunction()

foreach(case_name IN ITEMS disabled_empty current_only zero_key_compatibility
        overlap_uppercase maximum_id)
    run_case("${case_name}" PASS)
endforeach()
foreach(case_name IN ITEMS enabled_empty current_id_only current_key_only
        next_id_only next_key_only next_without_current duplicate_ids
        duplicate_bytes_case_insensitive invalid_current_id invalid_next_id
        newline_next_id newline_next_hex
        long_next_id invalid_current_hex invalid_next_hex short_next_hex
        long_next_hex disabled_injection disabled_partial)
    run_case("${case_name}" FAIL)
endforeach()
message(STATUS "${passed}/24 signing-trust configuration cases passed")

if(WIN32)
    find_program(devour_powershell NAMES pwsh powershell REQUIRED)
    execute_process(
        COMMAND "${devour_powershell}" -NoProfile -ExecutionPolicy Bypass
            -File "${DEVOUR_SOURCE_DIR}/tests/cmake/WindowsClientSigningTrustTests.ps1"
            -SourceDirectory "${DEVOUR_SOURCE_DIR}"
        RESULT_VARIABLE windows_result
        OUTPUT_VARIABLE windows_output
        ERROR_VARIABLE windows_error
    )
    if(NOT windows_result EQUAL 0)
        message(FATAL_ERROR "Windows signing-trust wrapper failed: ${windows_output}${windows_error}")
    endif()
    message(STATUS "${windows_output}")
endif()
