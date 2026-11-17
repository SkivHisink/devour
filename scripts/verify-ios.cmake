cmake_minimum_required(VERSION 3.25)

get_filename_component(
    DEVOUR_SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}/.." REALPATH)
include("${CMAKE_CURRENT_LIST_DIR}/mobile-build-common.cmake")

if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Darwin")
    message(FATAL_ERROR "iOS verification requires a native macOS/Xcode host")
endif()
if(NOT DEFINED DEVOUR_FRESH)
    set(DEVOUR_FRESH ON)
endif()
if(NOT DEFINED DEVOUR_PRODUCTION_RUNTIME)
    set(DEVOUR_PRODUCTION_RUNTIME OFF)
endif()
if(NOT DEFINED DEVOUR_IOS_SDK)
    set(DEVOUR_IOS_SDK iphoneos)
endif()
if(NOT DEVOUR_IOS_SDK STREQUAL "iphoneos" AND
   NOT DEVOUR_IOS_SDK STREQUAL "iphonesimulator")
    message(FATAL_ERROR
        "DEVOUR_IOS_SDK must be 'iphoneos' or 'iphonesimulator'")
endif()

devour_prepare_mobile_toolchains(qt_cmake)
find_program(xcodebuild xcodebuild REQUIRED)
find_program(xcrun xcrun REQUIRED)
find_program(dwarfdump dwarfdump REQUIRED)

execute_process(
    COMMAND "${xcodebuild}" -version
    RESULT_VARIABLE xcode_result
    OUTPUT_VARIABLE xcode_version
    ERROR_VARIABLE xcode_error
    ENCODING UTF-8
)
if(NOT xcode_result EQUAL 0)
    message(FATAL_ERROR "xcodebuild -version failed: ${xcode_error}")
endif()
if(NOT xcode_version MATCHES "Xcode[ \t]+([0-9]+)")
    message(FATAL_ERROR "Unable to parse Xcode version: ${xcode_version}")
endif()
if(CMAKE_MATCH_1 LESS 15)
    message(FATAL_ERROR "Qt 6.11 iOS builds require Xcode 15 or newer")
endif()
execute_process(
    COMMAND "${xcrun}" --sdk "${DEVOUR_IOS_SDK}" --show-sdk-path
    RESULT_VARIABLE sdk_result
    OUTPUT_VARIABLE ios_sdk
    ERROR_VARIABLE sdk_error
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ENCODING UTF-8
)
if(NOT sdk_result EQUAL 0 OR NOT IS_DIRECTORY "${ios_sdk}")
    message(FATAL_ERROR
        "A usable ${DEVOUR_IOS_SDK} SDK is required: ${sdk_error}")
endif()

if(DEVOUR_IOS_SDK STREQUAL "iphonesimulator")
    set(devour_preset "ios-simulator-x64-release")
    set(devour_target_description "iOS Simulator x86_64")
else()
    set(devour_preset "ios-arm64-release")
    set(devour_target_description "iOS arm64 device")
endif()
set(configure_command "${qt_cmake}" --preset "${devour_preset}")
set(apple_legacy_candidate_variables
    DEVOUR_APPLE_WIREGUARD_SOURCE_DIR
    DEVOUR_APPLE_WIREGUARD_GO_ARCHIVE
    DEVOUR_APPLE_WIREGUARD_GO_MANIFEST)
set(apple_combined_candidate_variables
    DEVOUR_APPLE_WIREGUARD_SOURCE_DIR
    DEVOUR_APPLE_AMNEZIAWG_SOURCE_DIR
    DEVOUR_APPLE_SING_BOX_SOURCE_DIR
    DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE
    DEVOUR_APPLE_PACKET_ENGINES_GO_MANIFEST
    DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR)
set(apple_legacy_candidate_count 0)
foreach(variable IN LISTS apple_legacy_candidate_variables)
    if(DEFINED ${variable})
        math(EXPR apple_legacy_candidate_count
            "${apple_legacy_candidate_count} + 1")
    endif()
endforeach()
set(apple_combined_candidate_count 0)
foreach(variable IN LISTS apple_combined_candidate_variables)
    if(DEFINED ${variable})
        math(EXPR apple_combined_candidate_count
            "${apple_combined_candidate_count} + 1")
    endif()
endforeach()
if(DEVOUR_PRODUCTION_RUNTIME)
    foreach(required_runtime_input IN LISTS
            apple_combined_candidate_variables)
        if(NOT DEFINED ${required_runtime_input} OR
           "${${required_runtime_input}}" STREQUAL "")
            message(FATAL_ERROR
                "iOS production verification requires -D${required_runtime_input}=<path>")
        endif()
    endforeach()
    if(NOT DEFINED DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP OR
       DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP STREQUAL "")
        message(FATAL_ERROR
            "iOS production verification requires -DDEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP=<entitlement>")
    endif()
endif()
if(apple_combined_candidate_count GREATER 1)
    if(NOT apple_combined_candidate_count EQUAL 6 OR
       NOT DEFINED DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP)
        message(FATAL_ERROR
            "RBAPG001 WireGuard, AmneziaWG, sing-box, and OpenVPN3 sources, archive, manifest, and Keychain group must be supplied together")
    endif()
    foreach(variable IN LISTS apple_combined_candidate_variables)
        list(APPEND configure_command "-D${variable}=${${variable}}")
    endforeach()
    list(APPEND configure_command
        "-DDEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP=${DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP}")
elseif(apple_legacy_candidate_count GREATER 0)
    if(NOT apple_legacy_candidate_count EQUAL 3 OR
       NOT DEFINED DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP)
        message(FATAL_ERROR
            "RBWA0001 source, archive, manifest, and Keychain group must be supplied together")
    endif()
    foreach(variable IN LISTS apple_legacy_candidate_variables)
        list(APPEND configure_command "-D${variable}=${${variable}}")
    endforeach()
    list(APPEND configure_command
        "-DDEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP=${DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP}")
endif()
devour_append_production_client_configuration(configure_command)
if(DEVOUR_FRESH)
    list(APPEND configure_command --fresh)
endif()
devour_run_checked("iOS configure" ${configure_command})
devour_run_checked(
    "iOS unsigned application-bundle build"
    "${CMAKE_COMMAND}" --build --preset "${devour_preset}"
)

set(build_root "${DEVOUR_SOURCE_DIR}/out/build/${devour_preset}")
file(GLOB_RECURSE app_candidates LIST_DIRECTORIES TRUE "${build_root}/*.app")
set(application_bundle "")
foreach(candidate IN LISTS app_candidates)
    if(IS_DIRECTORY "${candidate}" AND
       EXISTS "${candidate}/Devour" AND
       NOT IS_DIRECTORY "${candidate}/Devour")
        set(application_bundle "${candidate}")
        break()
    endif()
endforeach()
if(application_bundle STREQUAL "")
    message(
        FATAL_ERROR
        "iOS build completed without a Devour.app executable bundle"
    )
endif()

if(DEVOUR_PRODUCTION_RUNTIME)
    set(packet_tunnel_executable
        "${application_bundle}/PlugIns/DevourPacketTunnel.appex/DevourPacketTunnel")
    if(NOT EXISTS "${packet_tunnel_executable}" OR
       IS_DIRECTORY "${packet_tunnel_executable}")
        message(FATAL_ERROR
            "iOS production bundle has no embedded all-protocol packet-tunnel extension")
    endif()
endif()

set(symbol_contracts
    "${application_bundle}/Devour|Devour.app.dSYM|Devour")
if(DEVOUR_PRODUCTION_RUNTIME)
    list(APPEND symbol_contracts
        "${packet_tunnel_executable}|DevourPacketTunnel.appex.dSYM|DevourPacketTunnel")
endif()
set(symbol_stage "${build_root}/symbol-package-stage")
file(REMOVE_RECURSE "${symbol_stage}")
file(MAKE_DIRECTORY "${symbol_stage}")
set(symbol_manifest_entries "")
foreach(symbol_contract IN LISTS symbol_contracts)
    string(REPLACE "|" ";" symbol_parts "${symbol_contract}")
    list(GET symbol_parts 0 binary_path)
    list(GET symbol_parts 1 dsym_name)
    list(GET symbol_parts 2 logical_name)
    file(GLOB_RECURSE dsym_candidates LIST_DIRECTORIES TRUE
        "${build_root}/${dsym_name}")
    set(dsym_bundle "")
    foreach(candidate IN LISTS dsym_candidates)
        if(IS_DIRECTORY "${candidate}" AND
           candidate MATCHES "/${dsym_name}$")
            if(NOT dsym_bundle STREQUAL "")
                message(FATAL_ERROR
                    "iOS build produced multiple ${dsym_name} bundles")
            endif()
            set(dsym_bundle "${candidate}")
        endif()
    endforeach()
    if(dsym_bundle STREQUAL "")
        message(FATAL_ERROR
            "iOS Release build produced no ${dsym_name}")
    endif()
    execute_process(
        COMMAND "${dwarfdump}" --uuid "${binary_path}"
        RESULT_VARIABLE binary_uuid_result
        OUTPUT_VARIABLE binary_uuid_output
        ERROR_VARIABLE binary_uuid_error
        ENCODING UTF-8)
    execute_process(
        COMMAND "${dwarfdump}" --uuid "${dsym_bundle}"
        RESULT_VARIABLE dsym_uuid_result
        OUTPUT_VARIABLE dsym_uuid_output
        ERROR_VARIABLE dsym_uuid_error
        ENCODING UTF-8)
    string(REGEX MATCH "UUID: ([0-9A-Fa-f-]+)"
        binary_uuid_match "${binary_uuid_output}")
    set(binary_uuid "${CMAKE_MATCH_1}")
    string(REGEX MATCH "UUID: ([0-9A-Fa-f-]+)"
        dsym_uuid_match "${dsym_uuid_output}")
    set(dsym_uuid "${CMAKE_MATCH_1}")
    if(NOT binary_uuid_result EQUAL 0 OR
       NOT dsym_uuid_result EQUAL 0 OR
       binary_uuid STREQUAL "" OR
       NOT binary_uuid STREQUAL dsym_uuid)
        message(FATAL_ERROR
            "iOS binary/dSYM UUID mismatch for ${logical_name}: '${binary_uuid}' vs '${dsym_uuid}'; ${binary_uuid_error} ${dsym_uuid_error}")
    endif()
    file(COPY "${dsym_bundle}" DESTINATION "${symbol_stage}")
    if(NOT symbol_manifest_entries STREQUAL "")
        string(APPEND symbol_manifest_entries ",\n")
    endif()
    string(APPEND symbol_manifest_entries
        "    {\"binary\":\"${logical_name}\",\"symbol\":\"${dsym_name}\",\"uuid\":\"${binary_uuid}\"}")
endforeach()
file(READ "${DEVOUR_SOURCE_DIR}/vcpkg.json" manifest_contents)
string(JSON release_version GET "${manifest_contents}" version-semver)
get_filename_component(application_bundle_parent
    "${application_bundle}" DIRECTORY)
get_filename_component(application_bundle_name
    "${application_bundle}" NAME)
set(security_input_archive
    "${build_root}/Devour-${release_version}-${DEVOUR_IOS_SDK}.security-input.tar.gz")
file(REMOVE
    "${security_input_archive}"
    "${security_input_archive}.sha256")
execute_process(
    COMMAND "${CMAKE_COMMAND}" -E tar czf
        "${security_input_archive}" --format=gnutar
        "${application_bundle_name}"
    WORKING_DIRECTORY "${application_bundle_parent}"
    RESULT_VARIABLE security_input_result
    ERROR_VARIABLE security_input_error
    COMMAND_ECHO STDOUT
    ENCODING UTF-8)
if(NOT security_input_result EQUAL 0)
    message(FATAL_ERROR
        "iOS application security-input archive creation failed: ${security_input_error}")
endif()
devour_require_file("${security_input_archive}"
    "iOS application security-input archive")
file(SHA256 "${security_input_archive}" security_input_sha256)
get_filename_component(security_input_name "${security_input_archive}" NAME)
file(WRITE "${security_input_archive}.sha256"
    "${security_input_sha256}  ${security_input_name}\n")
message(STATUS
    "iOS application security input: ${security_input_archive}; SHA-256 ${security_input_sha256}")
set(symbol_manifest_path "${symbol_stage}/Devour.symbols.json")
file(WRITE "${symbol_manifest_path}"
    "{\n  \"schema\":\"devour.release-symbols.v1\",\n  \"platform\":\"ios\",\n  \"sdk\":\"${DEVOUR_IOS_SDK}\",\n  \"format\":\"MACHO_DSYM\",\n  \"coverage\":\"FIRST_PARTY_APP_AND_PACKET_EXTENSION_ONLY_IMPORTED_ENGINE_SYMBOLS_NOT_INCLUDED\",\n  \"entries\":[\n${symbol_manifest_entries}\n  ]\n}\n")
set(symbol_archive
    "${build_root}/Devour-${release_version}-${DEVOUR_IOS_SDK}.symbols.tar.gz")
file(REMOVE "${symbol_archive}")
execute_process(
    COMMAND "${CMAKE_COMMAND}" -E tar czf "${symbol_archive}" --format=gnutar .
    WORKING_DIRECTORY "${symbol_stage}"
    RESULT_VARIABLE symbol_archive_result
    COMMAND_ECHO STDOUT
    ENCODING UTF-8)
if(NOT symbol_archive_result EQUAL 0)
    message(FATAL_ERROR "iOS dSYM archive creation failed")
endif()
file(SHA256 "${symbol_archive}" symbol_archive_sha256)
get_filename_component(symbol_archive_name "${symbol_archive}" NAME)
file(WRITE "${symbol_archive}.sha256"
    "${symbol_archive_sha256}  ${symbol_archive_name}\n")
message(STATUS
    "iOS symbol archive: ${symbol_archive}; SHA-256 ${symbol_archive_sha256}")

if(DEVOUR_PRODUCTION_RUNTIME)
    message(
        STATUS
        "Unsigned ${devour_target_description} all-protocol runtime bundle proof completed at '${application_bundle}'; this is not codesign, provisioning, device, live Network Extension, or App Store acceptance"
    )
else()
    message(
        STATUS
        "Unsigned ${devour_target_description} bundle proof completed at '${application_bundle}'; this is not codesign, provisioning, device, Network Extension, or App Store acceptance"
    )
endif()
