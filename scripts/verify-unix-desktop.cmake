cmake_minimum_required(VERSION 3.25)

get_filename_component(
    DEVOUR_SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}/.." REALPATH)
set(DEVOUR_PINNED_QT_VERSION "6.11.0")
set(DEVOUR_SOURCE_DATE_EPOCH "1786233600")

function(devour_require_directory variable description)
    if(NOT DEFINED ${variable} OR "${${variable}}" STREQUAL "")
        message(
            FATAL_ERROR
            "${description} must be supplied as -D${variable}=<path>"
        )
    endif()
    if(NOT IS_ABSOLUTE "${${variable}}")
        message(
            FATAL_ERROR
            "${description} must be an absolute path: '${${variable}}'"
        )
    endif()
    if(NOT IS_DIRECTORY "${${variable}}")
        message(
            FATAL_ERROR
            "${description} directory does not exist: '${${variable}}'"
        )
    endif()
    file(REAL_PATH "${${variable}}" resolved)
    set(${variable} "${resolved}" PARENT_SCOPE)
endfunction()

function(devour_require_file path description)
    if(NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
        message(FATAL_ERROR "${description} file does not exist: '${path}'")
    endif()
endfunction()

function(devour_run_checked description)
    execute_process(
        COMMAND ${ARGN}
        WORKING_DIRECTORY "${DEVOUR_SOURCE_DIR}"
        RESULT_VARIABLE result
        COMMAND_ECHO STDOUT
        ENCODING UTF-8
    )
    if(NOT result EQUAL 0)
        message(FATAL_ERROR "${description} failed with exit code ${result}")
    endif()
endfunction()

function(devour_production_handoff_command output package_root python_executable metadata_relative_path)
    set(command "${python_executable}" -B
        "${DEVOUR_SOURCE_DIR}/scripts/verify-production-handoff.py"
        --package-root "${package_root}"
        --metadata-relative-path "${metadata_relative_path}")
    list(APPEND command
        --expected-current-key-id "${DEVOUR_MANIFEST_SIGNING_KEY_ID}"
        --expected-current-public-key-hex "${DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX}")
    if(NOT "${DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID}" STREQUAL "" OR
       NOT "${DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX}" STREQUAL "")
        list(APPEND command
            --expected-next-key-id "${DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID}"
            --expected-next-public-key-hex "${DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX}")
    endif()
    if(DEFINED DEVOUR_CLIENT_API_TLS_TRUST_MODE)
        list(APPEND command --expected-tls-trust-mode "${DEVOUR_CLIENT_API_TLS_TRUST_MODE}")
    endif()
    if(NOT "${DEVOUR_CLIENT_API_TLS_SPKI_SHA256}" STREQUAL "")
        list(APPEND command --expected-tls-spki-sha256 "${DEVOUR_CLIENT_API_TLS_SPKI_SHA256}")
    endif()
    set(${output} "${command}" PARENT_SCOPE)
endfunction()

if(NOT DEFINED DEVOUR_DESKTOP_PLATFORM OR
   DEVOUR_DESKTOP_PLATFORM STREQUAL "")
    message(
        FATAL_ERROR
        "DEVOUR_DESKTOP_PLATFORM must be linux or macos"
    )
endif()
if(DEVOUR_DESKTOP_PLATFORM STREQUAL "linux")
    set(expected_host "Linux")
    set(package_extension "tar.gz")
    find_program(uname uname REQUIRED)
    execute_process(
        COMMAND "${uname}" -m
        RESULT_VARIABLE uname_result
        OUTPUT_VARIABLE host_architecture
        ERROR_VARIABLE uname_error
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ENCODING UTF-8
    )
    if(NOT uname_result EQUAL 0)
        message(FATAL_ERROR
            "Unable to determine native Linux architecture: ${uname_error}")
    elseif(host_architecture MATCHES "^(x86_64|amd64|AMD64)$")
        set(devour_preset "desktop-linux-x64-release")
        set(devour_qmllint_preset "desktop-linux-x64-qmllint")
    elseif(host_architecture MATCHES "^(aarch64|arm64|ARM64)$")
        set(devour_preset "desktop-linux-arm64-release")
        set(devour_qmllint_preset "desktop-linux-arm64-qmllint")
    else()
        message(FATAL_ERROR
            "Linux verification supports native x86_64 or arm64 hosts; uname -m reported '${host_architecture}'")
    endif()
elseif(DEVOUR_DESKTOP_PLATFORM STREQUAL "macos")
    set(expected_host "Darwin")
    set(package_extension "dmg")
    if(NOT DEFINED DEVOUR_MACOS_ARCH OR DEVOUR_MACOS_ARCH STREQUAL "")
        set(DEVOUR_MACOS_ARCH "arm64")
    endif()
    if(DEVOUR_MACOS_ARCH STREQUAL "arm64")
        set(devour_preset "desktop-macos-arm64-release")
        set(devour_qmllint_preset "desktop-macos-arm64-qmllint")
    elseif(DEVOUR_MACOS_ARCH STREQUAL "x86_64")
        set(devour_preset "desktop-macos-x64-release")
        set(devour_qmllint_preset "desktop-macos-x64-qmllint")
    else()
        message(
            FATAL_ERROR
            "DEVOUR_MACOS_ARCH must be arm64 or x86_64"
        )
    endif()
else()
    message(FATAL_ERROR "DEVOUR_DESKTOP_PLATFORM must be linux or macos")
endif()
set(build_root "${DEVOUR_SOURCE_DIR}/out/build/${devour_preset}")

if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL expected_host)
    message(
        FATAL_ERROR
        "${DEVOUR_DESKTOP_PLATFORM} desktop verification requires a native "
        "${expected_host} host; current host is ${CMAKE_HOST_SYSTEM_NAME}"
    )
endif()
if(NOT DEFINED DEVOUR_FRESH)
    set(DEVOUR_FRESH ON)
endif()
if(NOT DEFINED DEVOUR_PRODUCTION_RUNTIME)
    set(DEVOUR_PRODUCTION_RUNTIME OFF)
endif()

devour_require_directory(DEVOUR_QT_ROOT "Qt desktop-kit root")
devour_require_directory(DEVOUR_VCPKG_ROOT "vcpkg root")
devour_require_file(
    "${DEVOUR_VCPKG_ROOT}/.vcpkg-root"
    "vcpkg root marker"
)
devour_require_file(
    "${DEVOUR_VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake"
    "vcpkg CMake integration"
)

set(qt_version_file
    "${DEVOUR_QT_ROOT}/lib/cmake/Qt6/Qt6ConfigVersionImpl.cmake")
devour_require_file("${qt_version_file}" "Qt package-version metadata")
file(READ "${qt_version_file}" qt_version_contents)
string(
    REGEX MATCH
    "set\\(PACKAGE_VERSION[ \t]+\"([0-9]+\\.[0-9]+\\.[0-9]+)\"\\)"
    qt_version_match
    "${qt_version_contents}"
)
if(NOT qt_version_match)
    message(FATAL_ERROR "Unable to read Qt version from '${qt_version_file}'")
endif()
if(NOT CMAKE_MATCH_1 STREQUAL DEVOUR_PINNED_QT_VERSION)
    message(
        FATAL_ERROR
        "Qt ${CMAKE_MATCH_1} does not match pinned Qt "
        "${DEVOUR_PINNED_QT_VERSION}"
    )
endif()

find_program(devour_ctest ctest REQUIRED)
find_program(devour_cpack cpack REQUIRED)
find_program(devour_sh sh REQUIRED)
set(ENV{QT_ROOT} "${DEVOUR_QT_ROOT}")
set(ENV{VCPKG_ROOT} "${DEVOUR_VCPKG_ROOT}")
set(ENV{SOURCE_DATE_EPOCH} "${DEVOUR_SOURCE_DATE_EPOCH}")
set(ENV{QT_QPA_PLATFORM} "offscreen")

# Explicit stages retained here so a verifier log proves cmake --preset,
# cmake --build, ctest, cpack, package audit, and Devour --help smoke.
set(configure_command "${CMAKE_COMMAND}" --preset "${devour_preset}")
if(DEVOUR_PRODUCTION_RUNTIME)
    foreach(required_value IN ITEMS
            DEVOUR_MANIFEST_SIGNING_KEY_ID
            DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX)
        if(NOT DEFINED ${required_value} OR "${${required_value}}" STREQUAL "")
            message(FATAL_ERROR
                "Production verification requires -D${required_value}=<value>")
        endif()
    endforeach()
    list(APPEND configure_command
        "-DDEVOUR_ENABLE_DEMO_MODE=OFF"
        "-DDEVOUR_ENABLE_CLIENT_LIFECYCLE=ON"
        "-DDEVOUR_REQUIRE_PRODUCTION_RUNTIME=ON")
    include("${DEVOUR_SOURCE_DIR}/cmake/ClientSigningTrust.cmake")
    devour_append_signing_trust_configuration(configure_command)
    if(NOT DEFINED DEVOUR_CLIENT_API_TRANSPORT)
        set(DEVOUR_CLIENT_API_TRANSPORT "https-tcp")
    endif()
    if(NOT DEVOUR_CLIENT_API_TRANSPORT STREQUAL "https-tcp")
        message(FATAL_ERROR "Unix production verification requires HTTPS TCP")
    endif()
    if(NOT DEFINED DEVOUR_CLIENT_API_TLS_TRUST_MODE)
        set(DEVOUR_CLIENT_API_TLS_TRUST_MODE "ca")
    endif()
    include("${DEVOUR_SOURCE_DIR}/cmake/ClientApiUdpTransport.cmake")
    devour_validate_client_api_tls_trust()
    if(NOT "${DEVOUR_CLIENT_API_CA_PEM_FILE}" STREQUAL "")
        devour_require_file("${DEVOUR_CLIENT_API_CA_PEM_FILE}"
            "Client API CA certificate")
    endif()
    list(APPEND configure_command
        "-DDEVOUR_CLIENT_API_TRANSPORT=${DEVOUR_CLIENT_API_TRANSPORT}"
        "-DDEVOUR_CLIENT_API_TLS_TRUST_MODE=${DEVOUR_CLIENT_API_TLS_TRUST_MODE}"
        "-DDEVOUR_CLIENT_API_TLS_LEAF_SHA256="
        "-DDEVOUR_CLIENT_API_TLS_SPKI_SHA256=${DEVOUR_CLIENT_API_TLS_SPKI_SHA256}"
        "-DDEVOUR_CLIENT_API_CA_PEM_FILE=${DEVOUR_CLIENT_API_CA_PEM_FILE}")

    if(DEVOUR_DESKTOP_PLATFORM STREQUAL "linux")
        foreach(required_value IN ITEMS
                DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE
                DEVOUR_LINUX_AMNEZIAWG_MANIFEST
                DEVOUR_LINUX_HYSTERIA_EXECUTABLE
                DEVOUR_LINUX_HYSTERIA_MANIFEST
                DEVOUR_LINUX_XRAY_EXECUTABLE
                DEVOUR_LINUX_XRAY_MANIFEST
                DEVOUR_LINUX_OPENVPN_EXECUTABLE
                DEVOUR_LINUX_OPENVPN_MANIFEST)
            if(NOT DEFINED ${required_value} OR
               "${${required_value}}" STREQUAL "")
                message(FATAL_ERROR
                    "Linux production verification requires -D${required_value}=<value>")
            endif()
        endforeach()
        foreach(required_file_variable IN ITEMS
                DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE
                DEVOUR_LINUX_AMNEZIAWG_MANIFEST
                DEVOUR_LINUX_HYSTERIA_EXECUTABLE
                DEVOUR_LINUX_HYSTERIA_MANIFEST
                DEVOUR_LINUX_XRAY_EXECUTABLE
                DEVOUR_LINUX_XRAY_MANIFEST
                DEVOUR_LINUX_OPENVPN_EXECUTABLE
                DEVOUR_LINUX_OPENVPN_MANIFEST)
            devour_require_file("${${required_file_variable}}"
                "${required_file_variable}")
            list(APPEND configure_command
                "-D${required_file_variable}=${${required_file_variable}}")
        endforeach()
        # The desktop client pins the exact privileged-agent bytes. The agent
        # does not depend on that pin, so bootstrap the production graph with a
        # syntactically valid placeholder, build only the agent, hash it, and
        # then reconfigure the client with the derived digest below. This
        # avoids an unverifiable/cyclic caller-supplied identity value.
        set(requested_linux_agent_sha256 "")
        if(DEFINED DEVOUR_LINUX_AGENT_EXPECTED_SHA256 AND
           NOT DEVOUR_LINUX_AGENT_EXPECTED_SHA256 STREQUAL "")
            string(TOLOWER "${DEVOUR_LINUX_AGENT_EXPECTED_SHA256}"
                requested_linux_agent_sha256)
        endif()
        list(APPEND configure_command
            "-DDEVOUR_LINUX_AGENT_EXPECTED_SHA256=0000000000000000000000000000000000000000000000000000000000000000")
    else()
        foreach(required_directory_variable IN ITEMS
                DEVOUR_APPLE_WIREGUARD_SOURCE_DIR
                DEVOUR_APPLE_AMNEZIAWG_SOURCE_DIR
                DEVOUR_APPLE_SING_BOX_SOURCE_DIR
                DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR)
            devour_require_directory(${required_directory_variable}
                "${required_directory_variable}")
            list(APPEND configure_command
                "-D${required_directory_variable}=${${required_directory_variable}}")
        endforeach()
        foreach(required_file_variable IN ITEMS
                DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE
                DEVOUR_APPLE_PACKET_ENGINES_GO_MANIFEST)
            if(NOT DEFINED ${required_file_variable} OR
               "${${required_file_variable}}" STREQUAL "")
                message(FATAL_ERROR
                    "macOS production verification requires -D${required_file_variable}=<path>")
            endif()
            devour_require_file("${${required_file_variable}}"
                "${required_file_variable}")
            list(APPEND configure_command
                "-D${required_file_variable}=${${required_file_variable}}")
        endforeach()
        if(NOT DEFINED DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP OR
           DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP STREQUAL "")
            message(FATAL_ERROR
                "macOS production verification requires -DDEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP=<entitlement>")
        endif()
        list(APPEND configure_command
            "-DDEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP=${DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP}")
    endif()
endif()
set(final_configure_command "${configure_command}")
if(DEVOUR_FRESH)
    list(APPEND configure_command --fresh)
endif()
devour_run_checked("${DEVOUR_DESKTOP_PLATFORM} configure" "${configure_command}")
if(DEVOUR_PRODUCTION_RUNTIME AND
   DEVOUR_DESKTOP_PLATFORM STREQUAL "linux")
    devour_run_checked(
        "linux privileged-agent bootstrap build"
        "${CMAKE_COMMAND}" --build "${build_root}" --config Release
        --target devour_linux_privileged_agent
    )
    set(built_linux_agent "${build_root}/devour-vpn-agent")
    devour_require_file("${built_linux_agent}"
        "Built Linux privileged agent")
    file(SHA256 "${built_linux_agent}"
        derived_linux_agent_sha256)
    string(TOLOWER "${derived_linux_agent_sha256}"
        derived_linux_agent_sha256)
    if(NOT requested_linux_agent_sha256 STREQUAL "" AND
       NOT requested_linux_agent_sha256 STREQUAL derived_linux_agent_sha256)
        message(FATAL_ERROR
            "Caller-supplied Linux privileged-agent SHA-256 '${requested_linux_agent_sha256}' does not match the built agent '${derived_linux_agent_sha256}'")
    endif()
    set(DEVOUR_LINUX_AGENT_EXPECTED_SHA256
        "${derived_linux_agent_sha256}")
    list(APPEND final_configure_command
        "-DDEVOUR_LINUX_AGENT_EXPECTED_SHA256=${DEVOUR_LINUX_AGENT_EXPECTED_SHA256}")
    devour_run_checked(
        "linux client identity-pin configure"
        "${final_configure_command}"
    )
endif()
devour_run_checked(
    "${DEVOUR_DESKTOP_PLATFORM} Release build"
    "${CMAKE_COMMAND}" --build --preset "${devour_preset}"
)
devour_run_checked(
    "${DEVOUR_DESKTOP_PLATFORM} qmllint"
    "${CMAKE_COMMAND}" --build --preset "${devour_qmllint_preset}"
)
devour_run_checked(
    "${DEVOUR_DESKTOP_PLATFORM} CTest suite"
    "${devour_ctest}" --preset "${devour_preset}"
)
if(DEVOUR_DESKTOP_PLATFORM STREQUAL "linux")
    # A previous interrupted proof must not let the verifier select an older
    # DEB revision. CPack regenerates the one exact release package below.
    file(GLOB stale_deb_packages
        LIST_DIRECTORIES FALSE
        "${build_root}/devour_*.deb"
        "${build_root}/devour_*.deb.sha256")
    if(stale_deb_packages)
        file(REMOVE ${stale_deb_packages})
    endif()
endif()
devour_run_checked(
    "${DEVOUR_DESKTOP_PLATFORM} package"
    "${devour_cpack}" --preset "${devour_preset}"
)

file(
    GLOB package_candidates
    LIST_DIRECTORIES FALSE
    "${build_root}/Devour-*.${package_extension}"
)
list(FILTER package_candidates EXCLUDE REGEX "[.]symbols[.]")
list(LENGTH package_candidates package_count)
if(NOT package_count EQUAL 1)
    message(
        FATAL_ERROR
        "Expected one ${package_extension} package in '${build_root}', found "
        "${package_count}: ${package_candidates}"
    )
endif()
list(GET package_candidates 0 package_path)
file(SIZE "${package_path}" package_size)
file(SHA256 "${package_path}" package_sha256)
get_filename_component(package_name "${package_path}" NAME)
set(package_checksum_path "${package_path}.sha256")
file(WRITE "${package_checksum_path}"
    "${package_sha256}  ${package_name}\n")
file(READ "${package_checksum_path}" package_checksum_contents)
if(NOT package_checksum_contents STREQUAL
   "${package_sha256}  ${package_name}\n")
    message(FATAL_ERROR
        "Desktop package SHA-256 sidecar write/read verification failed")
endif()
if(DEVOUR_DESKTOP_PLATFORM STREQUAL "linux")
    include("${DEVOUR_SOURCE_DIR}/scripts/audit-linux-deb.cmake")
endif()

set(symbol_stage "${build_root}/symbol-package-stage")
file(REMOVE_RECURSE "${symbol_stage}")
file(MAKE_DIRECTORY "${symbol_stage}")
get_filename_component(package_stem "${package_name}" NAME_WLE)
if(package_extension STREQUAL "tar.gz")
    string(REGEX REPLACE "[.]tar$" "" package_stem "${package_stem}")
endif()

if(DEVOUR_DESKTOP_PLATFORM STREQUAL "linux")
    find_program(devour_readelf readelf REQUIRED)
    set(linux_symbol_contracts
        "${build_root}/qml/Devour|${build_root}/symbols/Devour.debug|Devour"
        "${build_root}/devour-vpn-agent|${build_root}/symbols/devour-vpn-agent.debug|devour-vpn-agent")
    set(symbol_manifest_entries "")
    foreach(symbol_contract IN LISTS linux_symbol_contracts)
        string(REPLACE "|" ";" symbol_parts "${symbol_contract}")
        list(GET symbol_parts 0 binary_path)
        list(GET symbol_parts 1 symbol_path)
        list(GET symbol_parts 2 logical_name)
        devour_require_file("${binary_path}"
            "Linux first-party Release binary")
        devour_require_file("${symbol_path}"
            "Linux detached DWARF symbol")

        execute_process(
            COMMAND "${devour_readelf}" --sections "${symbol_path}"
            RESULT_VARIABLE symbol_sections_result
            OUTPUT_VARIABLE symbol_sections
            ERROR_VARIABLE symbol_sections_error
            ENCODING UTF-8)
        if(NOT symbol_sections_result EQUAL 0 OR
           NOT symbol_sections MATCHES "[.]debug_info" OR
           NOT symbol_sections MATCHES "[.]symtab")
            message(FATAL_ERROR
                "Linux symbol '${symbol_path}' has no complete DWARF/symbol table: ${symbol_sections_error}")
        endif()
        execute_process(
            COMMAND "${devour_readelf}" --sections "${binary_path}"
            RESULT_VARIABLE binary_sections_result
            OUTPUT_VARIABLE binary_sections
            ERROR_VARIABLE binary_sections_error
            ENCODING UTF-8)
        if(NOT binary_sections_result EQUAL 0 OR
           binary_sections MATCHES "[.]debug_info")
            message(FATAL_ERROR
                "Linux runtime binary retains private DWARF sections: '${binary_path}': ${binary_sections_error}")
        endif()
        execute_process(
            COMMAND "${devour_readelf}"
                "--string-dump=.gnu_debuglink" "${binary_path}"
            RESULT_VARIABLE debuglink_result
            OUTPUT_VARIABLE debuglink_output
            ERROR_VARIABLE debuglink_error
            ENCODING UTF-8)
        get_filename_component(symbol_name "${symbol_path}" NAME)
        if(NOT debuglink_result EQUAL 0 OR
           NOT debuglink_output MATCHES "${symbol_name}")
            message(FATAL_ERROR
                "Linux runtime binary has no matching GNU debuglink for '${symbol_name}': ${debuglink_error}")
        endif()
        execute_process(
            COMMAND "${devour_readelf}" --notes "${binary_path}"
            RESULT_VARIABLE binary_notes_result
            OUTPUT_VARIABLE binary_notes
            ERROR_VARIABLE binary_notes_error
            ENCODING UTF-8)
        execute_process(
            COMMAND "${devour_readelf}" --notes "${symbol_path}"
            RESULT_VARIABLE symbol_notes_result
            OUTPUT_VARIABLE symbol_notes
            ERROR_VARIABLE symbol_notes_error
            ENCODING UTF-8)
        string(REGEX MATCH "Build ID: ([0-9a-f]+)"
            binary_build_id_match "${binary_notes}")
        set(binary_build_id "${CMAKE_MATCH_1}")
        string(REGEX MATCH "Build ID: ([0-9a-f]+)"
            symbol_build_id_match "${symbol_notes}")
        set(symbol_build_id "${CMAKE_MATCH_1}")
        if(NOT binary_notes_result EQUAL 0 OR
           NOT symbol_notes_result EQUAL 0 OR
           binary_build_id STREQUAL "" OR
           NOT binary_build_id STREQUAL symbol_build_id)
            message(FATAL_ERROR
                "Linux binary/symbol Build ID mismatch for ${logical_name}: '${binary_build_id}' vs '${symbol_build_id}'; ${binary_notes_error} ${symbol_notes_error}")
        endif()
        file(SHA256 "${binary_path}" binary_sha256)
        file(SHA256 "${symbol_path}" symbol_sha256)
        file(COPY "${symbol_path}" DESTINATION "${symbol_stage}")
        if(NOT symbol_manifest_entries STREQUAL "")
            string(APPEND symbol_manifest_entries ",\n")
        endif()
        string(APPEND symbol_manifest_entries
            "    {\"binary\":\"${logical_name}\",\"binarySha256\":\"${binary_sha256}\",\"symbol\":\"${symbol_name}\",\"symbolSha256\":\"${symbol_sha256}\",\"buildId\":\"${binary_build_id}\"}")
    endforeach()
    set(symbol_format "ELF_DWARF_GNU_DEBUGLINK")
    set(symbol_architecture "${host_architecture}")
elseif(DEVOUR_DESKTOP_PLATFORM STREQUAL "macos")
    find_program(devour_dwarfdump dwarfdump REQUIRED)
    set(macos_symbol_contracts
        "${build_root}/symbols/Devour.dSYM|Devour"
        "${build_root}/symbols/DevourPacketTunnel.dSYM|DevourPacketTunnel")
    set(symbol_manifest_entries "")
    foreach(symbol_contract IN LISTS macos_symbol_contracts)
        string(REPLACE "|" ";" symbol_parts "${symbol_contract}")
        list(GET symbol_parts 0 symbol_bundle)
        list(GET symbol_parts 1 logical_name)
        if(NOT IS_DIRECTORY "${symbol_bundle}")
            message(FATAL_ERROR
                "macOS dSYM bundle is missing: '${symbol_bundle}'")
        endif()
        execute_process(
            COMMAND "${devour_dwarfdump}" --uuid "${symbol_bundle}"
            RESULT_VARIABLE uuid_result
            OUTPUT_VARIABLE uuid_output
            ERROR_VARIABLE uuid_error
            ENCODING UTF-8)
        string(REGEX MATCH
            "UUID: ([0-9A-Fa-f-]+)" uuid_match "${uuid_output}")
        set(symbol_uuid "${CMAKE_MATCH_1}")
        if(NOT uuid_result EQUAL 0 OR symbol_uuid STREQUAL "")
            message(FATAL_ERROR
                "macOS dSYM has no UUID: '${symbol_bundle}': ${uuid_error}")
        endif()
        file(COPY "${symbol_bundle}" DESTINATION "${symbol_stage}")
        if(NOT symbol_manifest_entries STREQUAL "")
            string(APPEND symbol_manifest_entries ",\n")
        endif()
        string(APPEND symbol_manifest_entries
            "    {\"binary\":\"${logical_name}\",\"symbol\":\"${logical_name}.dSYM\",\"uuid\":\"${symbol_uuid}\"}")
    endforeach()
    set(symbol_format "MACHO_DSYM")
    set(symbol_architecture "${DEVOUR_MACOS_ARCH}")
endif()

set(symbol_manifest_path "${symbol_stage}/Devour.symbols.json")
file(WRITE "${symbol_manifest_path}"
    "{\n  \"schema\":\"devour.release-symbols.v1\",\n  \"platform\":\"${DEVOUR_DESKTOP_PLATFORM}\",\n  \"architecture\":\"${symbol_architecture}\",\n  \"format\":\"${symbol_format}\",\n  \"coverage\":\"FIRST_PARTY_EXECUTABLES_ONLY_EXTERNAL_ENGINE_SYMBOLS_NOT_INCLUDED\",\n  \"entries\":[\n${symbol_manifest_entries}\n  ]\n}\n")
set(symbol_archive
    "${build_root}/${package_stem}.symbols.tar.gz")
file(REMOVE "${symbol_archive}")
execute_process(
    COMMAND "${CMAKE_COMMAND}" -E tar czf "${symbol_archive}" --format=gnutar .
    WORKING_DIRECTORY "${symbol_stage}"
    RESULT_VARIABLE symbol_archive_result
    COMMAND_ECHO STDOUT
    ENCODING UTF-8)
if(NOT symbol_archive_result EQUAL 0)
    message(FATAL_ERROR "Desktop Release symbol archive creation failed")
endif()
devour_require_file("${symbol_archive}"
    "Desktop Release symbol archive")
file(SHA256 "${symbol_archive}" symbol_archive_sha256)
get_filename_component(symbol_archive_name "${symbol_archive}" NAME)
set(symbol_checksum_path "${symbol_archive}.sha256")
file(WRITE "${symbol_checksum_path}"
    "${symbol_archive_sha256}  ${symbol_archive_name}\n")
message(STATUS
    "Desktop symbol archive: ${symbol_archive}; SHA-256 ${symbol_archive_sha256}")

if(DEVOUR_DESKTOP_PLATFORM STREQUAL "linux")
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E tar tf "${package_path}"
        RESULT_VARIABLE list_result
        OUTPUT_VARIABLE package_listing
        ERROR_VARIABLE list_error
        ENCODING UTF-8
    )
    if(NOT list_result EQUAL 0)
        message(FATAL_ERROR "Unable to list TGZ package: ${list_error}")
    endif()
    foreach(required_path IN ITEMS
            "/bin/Devour"
            "/lib/libQt6Core.so.6"
            "/plugins/platforms/libqoffscreen.so"
            "/plugins/platforms/libqxcb.so"
            "/qml/QtQuick/Controls/Basic/qmldir")
        if(NOT package_listing MATCHES "${required_path}([\n\r]|$)")
            message(FATAL_ERROR "Linux TGZ is missing '${required_path}'")
        endif()
    endforeach()
    if(DEVOUR_PRODUCTION_RUNTIME)
        foreach(required_runtime_path IN ITEMS
                "/libexec/devour-vpn-agent"
                "/libexec/devour/engines/amneziawg/amneziawg-go"
                "/libexec/devour/engines/hysteria2/hysteria"
                "/libexec/devour/engines/xray/xray"
                "/libexec/devour/engines/openvpn/openvpn"
                "/lib/systemd/system/devour-vpn-agent.service"
                "/share/dbus-1/system.d/app.devour.client.Agent1.conf"
                "/share/dbus-1/system-services/app.devour.client.Agent1.service"
                "/share/polkit-1/actions/app.devour.client.agent.policy")
            if(NOT package_listing MATCHES
               "${required_runtime_path}([\n\r]|$)")
                message(FATAL_ERROR
                    "Linux production TGZ is missing '${required_runtime_path}'")
            endif()
        endforeach()
    endif()
    foreach(forbidden_path IN ITEMS
            "/symbols/"
            "[.]debug$"
            "[.]dSYM/"
            "/plugins/imageformats/libqtiff[.]so"
            "/plugins/platformthemes/libqgtk3[.]so"
            "/plugins/qmltooling/"
            "/qml/QtTest/"
            "/qml/QtQuickTest/"
            "/qml/QtQuick/Controls/Fusion/"
            "/qml/QtQuick/Controls/Imagine/"
            "/qml/QtQuick/Controls/Material/"
            "/qml/QtQuick/Controls/Universal/")
        if(package_listing MATCHES "${forbidden_path}")
            message(
                FATAL_ERROR
                "Linux TGZ contains forbidden payload '${forbidden_path}'"
            )
        endif()
    endforeach()

    set(audit_root "${build_root}/package-smoke")
    file(REMOVE_RECURSE "${audit_root}")
    file(MAKE_DIRECTORY "${audit_root}")
    # Extraction stays isolated below the configured build tree; never unpack
    # an audited distribution over the source checkout.
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E tar xzf "${package_path}"
        WORKING_DIRECTORY "${audit_root}"
        RESULT_VARIABLE extract_result
        COMMAND_ECHO STDOUT
        ENCODING UTF-8
    )
    if(NOT extract_result EQUAL 0)
        message(FATAL_ERROR "Linux TGZ extraction failed")
    endif()
    file(
        GLOB_RECURSE extracted_files
        LIST_DIRECTORIES FALSE
        "${audit_root}/*"
    )
    set(application_executable "")
    foreach(candidate IN LISTS extracted_files)
        if(candidate MATCHES "/bin/Devour$")
            set(application_executable "${candidate}")
            break()
        endif()
    endforeach()
    if(application_executable STREQUAL "")
        message(FATAL_ERROR "Extracted Linux package has no Devour executable")
    endif()
    if(DEVOUR_PRODUCTION_RUNTIME)
        # GNUInstallDirs paths are relative to the installed prefix of bin/Devour.
        get_filename_component(package_bin "${application_executable}" DIRECTORY)
        get_filename_component(package_prefix "${package_bin}" DIRECTORY)
        set(packaged_agent "${package_prefix}/libexec/devour-vpn-agent")
        if(NOT EXISTS "${packaged_agent}" OR IS_DIRECTORY "${packaged_agent}" OR
           IS_SYMLINK "${packaged_agent}" OR IS_SYMLINK "${package_prefix}/libexec")
            message(FATAL_ERROR
                "Extracted Linux production package has no regular privileged agent under its install prefix")
        endif()
        file(SHA256 "${packaged_agent}" packaged_agent_sha256)
        string(TOLOWER "${DEVOUR_LINUX_AGENT_EXPECTED_SHA256}"
            expected_agent_sha256)
        if(NOT packaged_agent_sha256 STREQUAL expected_agent_sha256)
            message(FATAL_ERROR
                "Packaged Linux privileged-agent SHA-256 '${packaged_agent_sha256}' does not match the application identity pin '${expected_agent_sha256}'")
        endif()
        set(release_metadata_root "")
        foreach(candidate IN LISTS extracted_files)
            if(candidate MATCHES "/Devour[.]spdx[.]json$")
                get_filename_component(release_metadata_root
                    "${candidate}" DIRECTORY)
            endif()
        endforeach()
        foreach(required_release_metadata IN ITEMS
                LICENSE NOTICE Devour.spdx.json
                Devour.release-materials.json
                Devour.client-public-configuration.json)
            if(release_metadata_root STREQUAL "" OR
               NOT EXISTS
                   "${release_metadata_root}/${required_release_metadata}")
                message(FATAL_ERROR
                    "Extracted Linux package is missing ${required_release_metadata}")
            endif()
        endforeach()
        set(public_configuration_files)
        foreach(candidate IN LISTS extracted_files)
            if(candidate MATCHES "/Devour[.]client-public-configuration[.]json$")
                list(APPEND public_configuration_files "${candidate}")
            endif()
        endforeach()
        list(LENGTH public_configuration_files public_configuration_count)
        if(NOT public_configuration_count EQUAL 1)
            message(FATAL_ERROR
                "Extracted Linux production package requires exactly one public configuration")
        endif()
        list(GET public_configuration_files 0 public_configuration_file)
        file(RELATIVE_PATH public_configuration_relative
            "${package_prefix}" "${public_configuration_file}")
        find_program(devour_handoff_python NAMES python3 REQUIRED)
        devour_production_handoff_command(handoff_command
            "${package_prefix}" "${devour_handoff_python}" "${public_configuration_relative}")
        execute_process(
            COMMAND ${handoff_command}
            RESULT_VARIABLE handoff_result
            OUTPUT_VARIABLE handoff_report
            ERROR_VARIABLE handoff_error
            TIMEOUT 60
            ENCODING UTF-8)
        message(STATUS "${handoff_report}")
        if(NOT handoff_result EQUAL 0)
            message(FATAL_ERROR
                "Packaged Linux production handoff preflight failed; public configuration or agent binding is not accepted")
        endif()
        file(READ "${release_metadata_root}/Devour.spdx.json"
            sbom_contents)
        string(JSON spdx_version ERROR_VARIABLE sbom_error
            GET "${sbom_contents}" spdxVersion)
        if(sbom_error OR NOT spdx_version STREQUAL "SPDX-2.3")
            message(FATAL_ERROR
                "Extracted Linux SPDX document is invalid: ${sbom_error}")
        endif()
        string(JSON package_count ERROR_VARIABLE package_count_error
            LENGTH "${sbom_contents}" packages)
        if(package_count_error)
            message(FATAL_ERROR
                "Extracted Linux SPDX package inventory is invalid: ${package_count_error}")
        endif()
        set(actual_package_names)
        math(EXPR last_package_index "${package_count} - 1")
        foreach(package_index RANGE 0 ${last_package_index})
            string(JSON package_name GET
                "${sbom_contents}" packages ${package_index} name)
            list(APPEND actual_package_names "${package_name}")
        endforeach()
        foreach(required_package IN ITEMS
                Devour Qt OpenSSL nlohmann-json amneziawg-go Hysteria2
                Xray-core OpenVPN)
            if(NOT required_package IN_LIST actual_package_names)
                message(FATAL_ERROR
                    "Extracted Linux SPDX document is missing ${required_package}")
            endif()
        endforeach()
        file(READ
            "${release_metadata_root}/Devour.release-materials.json"
            materials_contents)
        string(JSON materials_verdict ERROR_VARIABLE materials_error
            GET "${materials_contents}" verdict)
        string(JSON production_runtime GET
            "${materials_contents}" productionRuntimeConfigured)
        if(materials_error OR NOT production_runtime OR
           NOT materials_verdict STREQUAL
               "UNSIGNED_BUILD_MATERIALS_NOT_SLSA_PROVENANCE_OR_RELEASE_SIGNATURE")
            message(FATAL_ERROR
                "Extracted Linux release-materials manifest is invalid")
        endif()
        foreach(material_name IN ITEMS LICENSE NOTICE Devour.spdx.json)
            file(SHA256 "${release_metadata_root}/${material_name}"
                material_sha256)
            string(JSON expected_material_sha256 GET
                "${materials_contents}" materials "${material_name}")
            if(NOT material_sha256 STREQUAL expected_material_sha256)
                message(FATAL_ERROR
                    "Extracted Linux ${material_name} failed its SHA-256 gate")
            endif()
        endforeach()
        set(packaged_systemd_service "")
        set(packaged_dbus_service "")
        foreach(candidate IN LISTS extracted_files)
            if(candidate MATCHES
               "/lib/systemd/system/devour-vpn-agent[.]service$")
                set(packaged_systemd_service "${candidate}")
            elseif(candidate MATCHES
                   "/share/dbus-1/system-services/com[.]devour[.]vpn[.]Agent1[.]service$")
                set(packaged_dbus_service "${candidate}")
            endif()
        endforeach()
        if(packaged_systemd_service STREQUAL "" OR
           packaged_dbus_service STREQUAL "")
            message(FATAL_ERROR
                "Extracted Linux production package has no service activation files")
        endif()
        file(READ "${packaged_systemd_service}" systemd_service_contents)
        file(READ "${packaged_dbus_service}" dbus_service_contents)
        if(NOT systemd_service_contents MATCHES
           "ExecStart=/usr/libexec/devour-vpn-agent([\n\r]|$)")
            message(FATAL_ERROR
                "Linux systemd service does not target the /usr installation")
        endif()
        if(NOT dbus_service_contents MATCHES
           "Exec=/usr/libexec/devour-vpn-agent([\n\r]|$)")
            message(FATAL_ERROR
                "Linux D-Bus activation service does not target the /usr installation")
        endif()
        set(service_activation_contents
            "${systemd_service_contents}\n${dbus_service_contents}")
        if(service_activation_contents MATCHES
           "(/workspace/|/out/build/|/out/install/)")
            message(FATAL_ERROR
                "Linux service activation files leak a build/staging path")
        endif()
    endif()
    execute_process(
        COMMAND
            "${CMAKE_COMMAND}" -E env
            "QT_QPA_PLATFORM=offscreen"
            "${application_executable}" --help
        WORKING_DIRECTORY "${audit_root}"
        RESULT_VARIABLE smoke_result
        OUTPUT_VARIABLE smoke_output
        ERROR_VARIABLE smoke_error
        TIMEOUT 20
        ENCODING UTF-8
    )
    if(NOT smoke_result EQUAL 0)
        message(
            FATAL_ERROR
            "Extracted Linux Devour --help smoke failed: ${smoke_error}"
        )
    endif()
    # CMake's execute_process(TIMEOUT) can terminate only the immediate
    # `cmake -E env` wrapper and orphan the GUI child. Run the long-lived smoke
    # through a POSIX supervisor that proves five seconds of liveness and then
    # always reaps the exact child with a bounded TERM -> KILL sequence.
    set(qml_smoke_stdout "${audit_root}/qml-smoke.stdout.log")
    set(qml_smoke_stderr "${audit_root}/qml-smoke.stderr.log")
    set(qml_smoke_supervisor [=[
set -u
application=$1
stdout_path=$2
stderr_path=$3
QT_QPA_PLATFORM=offscreen "$application" >"$stdout_path" 2>"$stderr_path" &
application_pid=$!
cleanup()
{
  kill -TERM "$application_pid" 2>/dev/null || true
  wait "$application_pid" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM
sleep 5
if ! kill -0 "$application_pid" 2>/dev/null; then
  wait "$application_pid"
  exit $?
fi
kill -TERM "$application_pid" 2>/dev/null || true
attempt=0
while kill -0 "$application_pid" 2>/dev/null && [ "$attempt" -lt 50 ]; do
  sleep 0.1
  attempt=$((attempt + 1))
done
if kill -0 "$application_pid" 2>/dev/null; then
  kill -KILL "$application_pid" 2>/dev/null || true
fi
wait "$application_pid" 2>/dev/null || true
trap - EXIT HUP INT TERM
if kill -0 "$application_pid" 2>/dev/null; then
  exit 125
fi
exit 0
]=])
    execute_process(
        COMMAND
            "${devour_sh}" -c "${qml_smoke_supervisor}"
            devour-qml-smoke
            "${application_executable}"
            "${qml_smoke_stdout}"
            "${qml_smoke_stderr}"
        WORKING_DIRECTORY "${audit_root}"
        RESULT_VARIABLE qml_smoke_result
        OUTPUT_VARIABLE qml_smoke_supervisor_output
        ERROR_VARIABLE qml_smoke_supervisor_error
        TIMEOUT 15
        ENCODING UTF-8
    )
    if(EXISTS "${qml_smoke_stdout}")
        file(READ "${qml_smoke_stdout}" qml_smoke_output)
    else()
        set(qml_smoke_output "")
    endif()
    if(EXISTS "${qml_smoke_stderr}")
        file(READ "${qml_smoke_stderr}" qml_smoke_error)
    else()
        set(qml_smoke_error "")
    endif()
    set(qml_smoke_transcript "${qml_smoke_output}\n${qml_smoke_error}")
    if(NOT qml_smoke_result EQUAL 0)
        message(
            FATAL_ERROR
            "Extracted Linux GUI did not stay alive and exit cleanly after "
            "the smoke interval: ${qml_smoke_result}\n"
            "${qml_smoke_supervisor_output}\n"
            "${qml_smoke_supervisor_error}\n${qml_smoke_transcript}"
        )
    endif()
    foreach(qml_startup_failure IN ITEMS
            "QQmlApplicationEngine failed"
            "module .* is not installed"
            "Type .* unavailable"
            "Cannot load library")
        if(qml_smoke_transcript MATCHES "${qml_startup_failure}")
            message(
                FATAL_ERROR
                "Extracted Linux GUI startup failed '${qml_startup_failure}': "
                "${qml_smoke_transcript}"
            )
        endif()
    endforeach()
else()
    find_program(hdiutil hdiutil REQUIRED)
    devour_run_checked(
        "macOS DMG integrity verification"
        "${hdiutil}" verify "${package_path}"
    )

    set(mount_root "${build_root}/package-mount")
    file(REMOVE_RECURSE "${mount_root}")
    file(MAKE_DIRECTORY "${mount_root}")
    execute_process(
        COMMAND
            "${hdiutil}" attach "${package_path}"
            -readonly -nobrowse -mountpoint "${mount_root}"
        RESULT_VARIABLE attach_result
        OUTPUT_VARIABLE attach_output
        ERROR_VARIABLE attach_error
        ENCODING UTF-8
    )
    if(NOT attach_result EQUAL 0)
        message(FATAL_ERROR "Unable to mount DMG: ${attach_error}")
    endif()

    set(audit_failure "")
    file(GLOB app_candidates LIST_DIRECTORIES TRUE "${mount_root}/*.app")
    list(LENGTH app_candidates app_count)
    if(NOT app_count EQUAL 1)
        string(APPEND audit_failure
            "Expected one .app bundle in DMG, found ${app_count}. ")
    else()
        list(GET app_candidates 0 application_bundle)
        set(application_executable
            "${application_bundle}/Contents/MacOS/Devour")
        foreach(required_path IN ITEMS
                "${application_executable}"
                "${application_bundle}/Contents/PlugIns/platforms/libqcocoa.dylib"
                "${application_bundle}/Contents/Resources/qml/QtQuick/Controls/Basic/qmldir")
            if(NOT EXISTS "${required_path}" OR IS_DIRECTORY "${required_path}")
                string(APPEND audit_failure
                    "DMG bundle is missing '${required_path}'. ")
            endif()
        endforeach()
        if(DEVOUR_PRODUCTION_RUNTIME)
            set(packet_tunnel_executable
                "${application_bundle}/Contents/PlugIns/DevourPacketTunnel.appex/Contents/MacOS/DevourPacketTunnel")
            if(NOT EXISTS "${packet_tunnel_executable}" OR
               IS_DIRECTORY "${packet_tunnel_executable}")
                string(APPEND audit_failure
                    "Production DMG bundle is missing the all-protocol packet-tunnel extension. ")
            endif()
        endif()
        foreach(forbidden_path IN ITEMS
                "${application_bundle}/Contents/Resources/qml/QtTest"
                "${application_bundle}/Contents/Resources/qml/QtQuickTest"
                "${application_bundle}/Contents/Resources/qml/QtQuick/Controls/Fusion"
                "${application_bundle}/Contents/Resources/qml/QtQuick/Controls/Imagine"
                "${application_bundle}/Contents/Resources/qml/QtQuick/Controls/Material"
                "${application_bundle}/Contents/Resources/qml/QtQuick/Controls/Universal")
            if(EXISTS "${forbidden_path}")
                string(APPEND audit_failure
                    "DMG bundle contains forbidden '${forbidden_path}'. ")
            endif()
        endforeach()
        if(audit_failure STREQUAL "")
            execute_process(
                COMMAND
                    "${CMAKE_COMMAND}" -E env
                    "QT_QPA_PLATFORM=cocoa"
                    "${application_executable}" --help
                RESULT_VARIABLE smoke_result
                OUTPUT_VARIABLE smoke_output
                ERROR_VARIABLE smoke_error
                TIMEOUT 20
                ENCODING UTF-8
            )
            if(NOT smoke_result EQUAL 0)
                string(APPEND audit_failure
                    "Mounted Devour --help smoke failed: ${smoke_error}. ")
            endif()
        endif()
        if(audit_failure STREQUAL "")
            get_filename_component(application_bundle_name
                "${application_bundle}" NAME)
            set(security_input_archive
                "${build_root}/${package_stem}.security-input.tar.gz")
            file(REMOVE
                "${security_input_archive}"
                "${security_input_archive}.sha256")
            execute_process(
                COMMAND "${CMAKE_COMMAND}" -E tar czf
                    "${security_input_archive}" --format=gnutar
                    "${application_bundle_name}"
                WORKING_DIRECTORY "${mount_root}"
                RESULT_VARIABLE security_input_result
                ERROR_VARIABLE security_input_error
                COMMAND_ECHO STDOUT
                ENCODING UTF-8)
            if(NOT security_input_result EQUAL 0)
                string(APPEND audit_failure
                    "Unable to archive the final DMG application payload for the release-security gate: ${security_input_error}. ")
            else()
                file(SHA256 "${security_input_archive}"
                    security_input_sha256)
                get_filename_component(security_input_name
                    "${security_input_archive}" NAME)
                file(WRITE "${security_input_archive}.sha256"
                    "${security_input_sha256}  ${security_input_name}\n")
                message(STATUS
                    "macOS final-DMG security input: ${security_input_archive}; SHA-256 ${security_input_sha256}")
            endif()
        endif()
    endif()
    execute_process(
        COMMAND "${hdiutil}" detach "${mount_root}"
        RESULT_VARIABLE detach_result
        OUTPUT_VARIABLE detach_output
        ERROR_VARIABLE detach_error
        ENCODING UTF-8
    )
    if(NOT detach_result EQUAL 0)
        string(APPEND audit_failure
            "Unable to detach DMG mount: ${detach_error}. ")
    endif()
    if(NOT audit_failure STREQUAL "")
        message(FATAL_ERROR "macOS DMG audit failed: ${audit_failure}")
    endif()
endif()

if(DEVOUR_PRODUCTION_RUNTIME)
    message(
        STATUS
        "${DEVOUR_DESKTOP_PLATFORM} ${devour_preset} all-protocol runtime "
        "build/test/package proof completed: ${package_path}; ${package_size} "
        "bytes; SHA-256 ${package_sha256}${linux_deb_summary}. This remains "
        "unsigned and is not "
        "notarization, installation, live-network, or production acceptance."
    )
else()
    message(
        STATUS
        "${DEVOUR_DESKTOP_PLATFORM} ${devour_preset} build/test/package proof "
        "completed: ${package_path}; ${package_size} bytes; SHA-256 "
        "${package_sha256}. This unsigned shell is not signing, notarization, "
        "native tunnel, live-network, or production acceptance."
    )
endif()
