cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()
file(READ "${DEVOUR_SOURCE_DIR}/scripts/verify-unix-desktop.cmake" wrapper)

# Evaluate only these pure argument helpers and the checked process helper.
# Never include the wrapper, which would configure/build/package a release.
foreach(function_name IN ITEMS devour_run_checked
        devour_production_handoff_command)
    string(FIND "${wrapper}" "function(${function_name} " start)
    if(start LESS 0)
        message(FATAL_ERROR "Missing Unix wrapper helper ${function_name}")
    endif()
    string(SUBSTRING "${wrapper}" ${start} -1 function_tail)
    string(FIND "${function_tail}" "endfunction()" finish)
    math(EXPR function_length "${finish} + 13")
    string(SUBSTRING "${function_tail}" 0 ${function_length} function_code)
    cmake_language(EVAL CODE "${function_code}")
endforeach()

set(DEVOUR_MANIFEST_SIGNING_KEY_ID "release-current")
string(REPEAT "ab" 32 DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX)
set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "")
set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "")
set(package_root "/package with spaces")
set(metadata_relative_path "share/doc/devour/Devour.client-public-configuration.json")
devour_production_handoff_command(command "${package_root}" "/python with spaces" "${metadata_relative_path}")
set(expected "/python with spaces" -B
    "${DEVOUR_SOURCE_DIR}/scripts/verify-production-handoff.py"
    --package-root "${package_root}"
    --metadata-relative-path "${metadata_relative_path}"
    --expected-current-key-id "${DEVOUR_MANIFEST_SIGNING_KEY_ID}"
    --expected-current-public-key-hex "${DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX}")
if(NOT "${command}" STREQUAL "${expected}")
    message(FATAL_ERROR "Unix current-only handoff command lost explicit configuration")
endif()

set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "release-next")
string(REPEAT "cd" 32 DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX)
devour_production_handoff_command(command "${package_root}" "/python with spaces" "${metadata_relative_path}")
set(expected "/python with spaces" -B
    "${DEVOUR_SOURCE_DIR}/scripts/verify-production-handoff.py"
    --package-root "${package_root}"
    --metadata-relative-path "${metadata_relative_path}"
    --expected-current-key-id "${DEVOUR_MANIFEST_SIGNING_KEY_ID}"
    --expected-current-public-key-hex "${DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX}"
    --expected-next-key-id "${DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID}"
    --expected-next-public-key-hex "${DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX}")
if(NOT "${command}" STREQUAL "${expected}")
    message(FATAL_ERROR "Unix overlap handoff command lost the next pin")
endif()

set(DEVOUR_CLIENT_API_TLS_TRUST_MODE "spki-sha256")
string(SHA256 DEVOUR_CLIENT_API_TLS_SPKI_SHA256 "synthetic SPKI")
devour_production_handoff_command(command "${package_root}" "/python with spaces" "${metadata_relative_path}")
list(APPEND expected --expected-tls-trust-mode "spki-sha256"
    --expected-tls-spki-sha256 "${DEVOUR_CLIENT_API_TLS_SPKI_SHA256}")
if(NOT "${command}" STREQUAL "${expected}")
    message(FATAL_ERROR "Unix SPKI handoff command lost the independent TLS trust inputs")
endif()

if(wrapper MATCHES "CLIENT_API_(BASE_URL|ORIGINS)|--expected-origin")
    message(FATAL_ERROR "Unix wrapper still accepts compiled bootstrap origins")
endif()

string(FIND "${wrapper}" "if(NOT packaged_agent_sha256 STREQUAL expected_agent_sha256)" hash_gate)
string(FIND "${wrapper}" "devour_production_handoff_command(handoff_command" preflight_gate)
if(hash_gate LESS 0 OR preflight_gate LESS hash_gate OR
   NOT wrapper MATCHES "if\\(NOT handoff_result EQUAL 0\\)" OR
   NOT wrapper MATCHES "if\\(NOT public_configuration_count EQUAL 1\\)")
    message(FATAL_ERROR "Unix production package preflight placement or failure gate was lost")
endif()
message(STATUS "4/4 Unix production-handoff forwarding and placement checks passed")
