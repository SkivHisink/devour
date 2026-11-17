include_guard(GLOBAL)

# Produce a JSON string that is also safe to store in a CMake list. Escaping
# semicolons and brackets avoids list splitting/balance rules before list(JOIN).
function(_devour_release_json_string output_variable value)
    string(REPLACE "\\" "\\\\" escaped "${value}")
    string(REPLACE "\"" "\\\"" escaped "${escaped}")
    string(REPLACE ";" "\\u003b" escaped "${escaped}")
    string(REPLACE "[" "\\u005b" escaped "${escaped}")
    string(REPLACE "]" "\\u005d" escaped "${escaped}")
    foreach(code RANGE 1 31)
        string(ASCII ${code} control)
        math(EXPR hex "${code}" OUTPUT_FORMAT HEXADECIMAL)
        string(SUBSTRING "${hex}" 2 -1 hex)
        string(LENGTH "${hex}" hex_length)
        if(hex_length EQUAL 1)
            set(hex "0${hex}")
        endif()
        string(REPLACE "${control}" "\\u00${hex}" escaped "${escaped}")
    endforeach()
    set(${output_variable} "\"${escaped}\"" PARENT_SCOPE)
endfunction()

function(_devour_spdx_package output_variable spdx_id name version license download_location comment)
    foreach(required_value IN ITEMS spdx_id name version license download_location)
        if("${${required_value}}" STREQUAL "")
            message(FATAL_ERROR
                "Release SBOM package ${required_value} must not be empty")
        endif()
    endforeach()
    foreach(field IN ITEMS spdx_id name version license download_location comment)
        _devour_release_json_string(${field}_json "${${field}}")
    endforeach()

    string(CONCAT package_json
        "    {\n"
        "      \"SPDXID\": ${spdx_id_json},\n"
        "      \"name\": ${name_json},\n"
        "      \"versionInfo\": ${version_json},\n"
        "      \"downloadLocation\": ${download_location_json},\n"
        "      \"filesAnalyzed\": false,\n"
        "      \"licenseConcluded\": ${license_json},\n"
        "      \"licenseDeclared\": ${license_json},\n"
        "      \"copyrightText\": \"NOASSERTION\""
    )
    if(NOT comment STREQUAL "")
        string(APPEND package_json ",\n      \"comment\": ${comment_json}")
    endif()
    string(APPEND package_json "\n    }")
    set(${output_variable} "${package_json}" PARENT_SCOPE)
endfunction()

function(devour_generate_release_metadata)
    set(one_value_arguments
        OUTPUT_DIRECTORY
        SOURCE_DIRECTORY
        PLATFORM
        ARCHITECTURE
        VERSION
        QT_VERSION
        SOURCE_DATE_EPOCH
        PRODUCTION_RUNTIME)
    cmake_parse_arguments(
        ARG
        ""
        "${one_value_arguments}"
        ""
        ${ARGN})

    foreach(required_argument IN LISTS one_value_arguments)
        if(NOT DEFINED ARG_${required_argument} OR
           ARG_${required_argument} STREQUAL "")
            message(FATAL_ERROR
                "devour_generate_release_metadata requires ${required_argument}")
        endif()
    endforeach()
    if(NOT IS_ABSOLUTE "${ARG_OUTPUT_DIRECTORY}" OR
       NOT IS_ABSOLUTE "${ARG_SOURCE_DIRECTORY}")
        message(FATAL_ERROR
            "Release metadata source and output directories must be absolute")
    endif()
    if(NOT ARG_PLATFORM MATCHES "^(windows|linux|android|apple)$")
        message(FATAL_ERROR
            "Release metadata platform must be windows, linux, android, or apple")
    endif()
    if(NOT ARG_ARCHITECTURE MATCHES "^[A-Za-z0-9._-]+$" OR
       NOT ARG_VERSION MATCHES "^[0-9]+[.][0-9]+[.][0-9]+$" OR
       NOT ARG_QT_VERSION MATCHES "^[0-9]+[.][0-9]+[.][0-9]+$" OR
       NOT ARG_SOURCE_DATE_EPOCH MATCHES "^[0-9]+$")
        message(FATAL_ERROR
            "Release metadata architecture, versions, or epoch are invalid")
    endif()
    if(NOT ARG_PRODUCTION_RUNTIME MATCHES "^(0|1|FALSE|TRUE|OFF|ON)$")
        message(FATAL_ERROR
            "Release metadata production-runtime flag is invalid")
    endif()
    set(had_source_date_epoch FALSE)
    if(DEFINED ENV{SOURCE_DATE_EPOCH})
        set(had_source_date_epoch TRUE)
        set(previous_source_date_epoch "$ENV{SOURCE_DATE_EPOCH}")
    endif()
    set(ENV{SOURCE_DATE_EPOCH} "${ARG_SOURCE_DATE_EPOCH}")
    string(TIMESTAMP release_created_utc "%Y-%m-%dT%H:%M:%SZ" UTC)
    if(had_source_date_epoch)
        set(ENV{SOURCE_DATE_EPOCH} "${previous_source_date_epoch}")
    else()
        unset(ENV{SOURCE_DATE_EPOCH})
    endif()
    if(release_created_utc STREQUAL "")
        message(FATAL_ERROR
            "Release metadata could not convert SOURCE_DATE_EPOCH")
    endif()
    foreach(required_source_file IN ITEMS LICENSE NOTICE)
        if(NOT EXISTS "${ARG_SOURCE_DIRECTORY}/${required_source_file}" OR
           IS_DIRECTORY "${ARG_SOURCE_DIRECTORY}/${required_source_file}")
            message(FATAL_ERROR
                "Release metadata requires ${ARG_SOURCE_DIRECTORY}/${required_source_file}")
        endif()
    endforeach()

    file(MAKE_DIRECTORY "${ARG_OUTPUT_DIRECTORY}")
    set(package_entries)
    set(dependency_ids)

    # A function preserves argument bytes; macro textual substitution reparses
    # backslashes in dependency metadata before the JSON encoder can see them.
    function(devour_append_spdx_dependency id name version license location comment)
        _devour_spdx_package(
            package_json
            "SPDXRef-Package-${id}"
            "${name}"
            "${version}"
            "${license}"
            "${location}"
            "${comment}")
        list(APPEND package_entries "${package_json}")
        _devour_release_json_string(dependency_id_json "SPDXRef-Package-${id}")
        list(APPEND dependency_ids "${dependency_id_json}")
        set(package_entries "${package_entries}" PARENT_SCOPE)
        set(dependency_ids "${dependency_ids}" PARENT_SCOPE)
    endfunction()

    _devour_spdx_package(
        application_package
        "SPDXRef-Package-Devour"
        "Devour"
        "${ARG_VERSION}"
        "GPL-3.0-or-later"
        "NOASSERTION"
        "Cross-platform VPN client application")
    list(APPEND package_entries "${application_package}")

    set(qt_linkage_comment "Dynamically linked Qt runtime")
    if(DEVOUR_WINDOWS_STATIC_QT)
        set(qt_linkage_comment
            "Statically linked Qt runtime (Qt libraries, plugins and QML modules are inside Devour.exe)")
    endif()
    devour_append_spdx_dependency(
        Qt Qt "${ARG_QT_VERSION}" "LGPL-3.0-only OR GPL-3.0-only"
        "https://download.qt.io/official_releases/qt/6.11/${ARG_QT_VERSION}/"
        "${qt_linkage_comment}")
    devour_append_spdx_dependency(
        OpenSSL OpenSSL "3.6.3" "Apache-2.0"
        "https://github.com/openssl/openssl"
        "Cryptographic and TLS dependency")
    devour_append_spdx_dependency(
        nlohmann-json nlohmann-json "3.12.0" "MIT"
        "https://github.com/nlohmann/json"
        "JSON parser dependency")
    devour_append_spdx_dependency(
        libssh2 libssh2 "1.11.1" "BSD-3-Clause"
        "https://github.com/libssh2/libssh2"
        "Self-hosted installer SSH client; pinned vcpkg port 1.11.1#3, OpenSSL backend, compression disabled")

    if(ARG_PLATFORM STREQUAL "windows")
        if(DEVOUR_WINDOWS_WIREGUARDNT_CONFIGURED)
            devour_append_spdx_dependency(
                WireGuardNT WireGuardNT
                "${DEVOUR_WIREGUARDNT_VERSION}" "NOASSERTION"
                "${DEVOUR_WIREGUARDNT_SOURCE_REPOSITORY}"
                "Exact upstream-signed prebuilt DLL; bundled license is LicenseRef-WireGuardNT-Prebuilt")
        endif()
        if(DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_CONFIGURED)
            devour_append_spdx_dependency(
                AmneziaWG-Windows AmneziaWG-Windows
                "${DEVOUR_AMNEZIAWG_WINDOWS_TAG}" "MIT"
                "${DEVOUR_AMNEZIAWG_WINDOWS_REPOSITORY}"
                "Exact pinned tunnel.dll runtime")
            devour_append_spdx_dependency(
                Wintun Wintun "${DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_VERSION}"
                "MIT" "https://www.wintun.net/"
                "Exact pinned Windows TUN driver library")
        endif()
        if(DEVOUR_WINDOWS_HYSTERIA_CONFIGURED)
            devour_append_spdx_dependency(
                Hysteria2 Hysteria2 "${DEVOUR_HYSTERIA_VERSION}" "MIT"
                "${DEVOUR_HYSTERIA_REPOSITORY}"
                "Exact pinned Windows protocol engine")
        endif()
        if(DEVOUR_WINDOWS_XRAY_CONFIGURED)
            devour_append_spdx_dependency(
                Xray-core Xray-core "${DEVOUR_XRAY_VERSION}" "MPL-2.0"
                "${DEVOUR_XRAY_REPOSITORY}"
                "Exact pinned Windows protocol engine")
        endif()
        if(DEVOUR_WINDOWS_OPENVPN_CONFIGURED)
            devour_append_spdx_dependency(
                OpenVPN OpenVPN "${DEVOUR_OPENVPN_VERSION}"
                "GPL-2.0-only"
                "${DEVOUR_OPENVPN_REPOSITORY}"
                "Exact pinned signed Windows installer; upstream carries an OpenSSL linking exception")
        endif()
    elseif(ARG_PLATFORM STREQUAL "linux")
        if(DEVOUR_LINUX_AMNEZIAWG_CONFIGURED)
            devour_append_spdx_dependency(
                AmneziaWG-Go amneziawg-go
                "${DEVOUR_AMNEZIAWG_GO_VERSION}" "MIT"
                "${DEVOUR_AMNEZIAWG_GO_REPOSITORY}"
                "Exact pinned Linux userspace engine")
        endif()
        if(DEVOUR_LINUX_HYSTERIA_CONFIGURED)
            devour_append_spdx_dependency(
                Hysteria2 Hysteria2 "${DEVOUR_HYSTERIA_VERSION}" "MIT"
                "${DEVOUR_HYSTERIA_REPOSITORY}"
                "Exact pinned Linux protocol engine")
        endif()
        if(DEVOUR_LINUX_XRAY_CONFIGURED)
            devour_append_spdx_dependency(
                Xray-core Xray-core "${DEVOUR_XRAY_VERSION}" "MPL-2.0"
                "${DEVOUR_XRAY_REPOSITORY}"
                "Exact pinned Linux protocol engine")
        endif()
        if(DEVOUR_LINUX_OPENVPN_CONFIGURED)
            devour_append_spdx_dependency(
                OpenVPN OpenVPN "${DEVOUR_OPENVPN_VERSION}"
                "GPL-2.0-only"
                "${DEVOUR_OPENVPN_REPOSITORY}"
                "Exact pinned static Linux protocol engine; upstream carries an OpenSSL linking exception")
        endif()
    elseif(ARG_PLATFORM STREQUAL "android")
        if(DEVOUR_ANDROID_WIREGUARD_CANDIDATE_CONFIGURED)
            devour_append_spdx_dependency(
                WireGuard-Android wireguard-android
                "${DEVOUR_WIREGUARD_ANDROID_SOURCE_TAG}" "Apache-2.0"
                "${DEVOUR_WIREGUARD_ANDROID_SOURCE_REPOSITORY}"
                "Reviewed single-VpnService source fork")
            devour_append_spdx_dependency(
                WireGuard-Go wireguard-go
                "${DEVOUR_WIREGUARD_GO_MODULE_REVISION}" "MIT"
                "https://git.zx2c4.com/wireguard-go"
                "Exact pinned userspace engine with reviewed Android device overlay")
        endif()
        if(DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_CONFIGURED)
            devour_append_spdx_dependency(
                AmneziaWG-Go amneziawg-go
                "${DEVOUR_AMNEZIAWG_GO_VERSION}" "MIT"
                "${DEVOUR_AMNEZIAWG_GO_REPOSITORY}"
                "Reviewed Android JNI source fork")
        endif()
        if(DEVOUR_ANDROID_SING_BOX_CANDIDATE_CONFIGURED)
            devour_append_spdx_dependency(
                sing-box sing-box "${DEVOUR_SING_BOX_VERSION}"
                "GPL-3.0-or-later" "${DEVOUR_SING_BOX_REPOSITORY}"
                "Reviewed typed-CBOR and platform-protect source overlays")
        endif()
        if(DEVOUR_MOBILE_OPENVPN3_CONFIGURED)
            devour_append_spdx_dependency(
                OpenVPN3-Core OpenVPN3-Core "3.11.7" "MPL-2.0"
                "https://github.com/OpenVPN/openvpn3"
                "Exact release/3.11.7 mobile source")
            devour_append_spdx_dependency(
                asio asio "1.32.0" "BSL-1.0"
                "https://github.com/chriskohlhoff/asio"
                "OpenVPN3 build dependency")
            devour_append_spdx_dependency(
                lz4 lz4 "1.10.0" "BSD-2-Clause"
                "https://github.com/lz4/lz4"
                "OpenVPN3 build dependency")
        endif()
    elseif(ARG_PLATFORM STREQUAL "apple")
        if(DEVOUR_APPLE_PACKET_ENGINES_CANDIDATE_CONFIGURED)
            devour_append_spdx_dependency(
                WireGuard-Apple wireguard-apple
                "${DEVOUR_WIREGUARD_APPLE_TAG}" "MIT"
                "${DEVOUR_WIREGUARD_APPLE_REPOSITORY}"
                "Exact pinned packet-tunnel source")
            devour_append_spdx_dependency(
                WireGuard-Go wireguard-go
                "${DEVOUR_WIREGUARD_APPLE_WIREGUARD_GO_REVISION}" "MIT"
                "https://git.zx2c4.com/wireguard-go"
                "Exact pinned userspace engine with reviewed Apple binary bridge")
            devour_append_spdx_dependency(
                AmneziaWG-Go amneziawg-go
                "${DEVOUR_AMNEZIAWG_GO_VERSION}" "MIT"
                "${DEVOUR_AMNEZIAWG_GO_REPOSITORY}"
                "Reviewed Apple binary bridge source")
            devour_append_spdx_dependency(
                sing-box sing-box "${DEVOUR_SING_BOX_VERSION}"
                "GPL-3.0-or-later" "${DEVOUR_SING_BOX_REPOSITORY}"
                "Reviewed typed-CBOR and certificate-verifier overlays")
        endif()
        if(DEVOUR_MOBILE_OPENVPN3_CONFIGURED)
            devour_append_spdx_dependency(
                OpenVPN3-Core OpenVPN3-Core "3.11.7" "MPL-2.0"
                "https://github.com/OpenVPN/openvpn3"
                "Exact release/3.11.7 mobile source")
            devour_append_spdx_dependency(
                asio asio "1.32.0" "BSL-1.0"
                "https://github.com/chriskohlhoff/asio"
                "OpenVPN3 build dependency")
            devour_append_spdx_dependency(
                lz4 lz4 "1.10.0" "BSD-2-Clause"
                "https://github.com/lz4/lz4"
                "OpenVPN3 build dependency")
        endif()
    endif()

    list(JOIN package_entries ",\n" packages_json)
    string(CONCAT document_relationship
        "    {\n"
        "      \"spdxElementId\": \"SPDXRef-DOCUMENT\",\n"
        "      \"relationshipType\": \"DESCRIBES\",\n"
        "      \"relatedSpdxElement\": \"SPDXRef-Package-Devour\"\n"
        "    }")
    set(relationship_entries "${document_relationship}")
    foreach(dependency_id IN LISTS dependency_ids)
        string(CONCAT dependency_relationship
            "    {\n"
            "      \"spdxElementId\": \"SPDXRef-Package-Devour\",\n"
            "      \"relationshipType\": \"DEPENDS_ON\",\n"
            "      \"relatedSpdxElement\": ${dependency_id}\n"
            "    }")
        list(APPEND relationship_entries "${dependency_relationship}")
    endforeach()
    list(JOIN relationship_entries ",\n" relationships_json)

    set(document_namespace
        "https://devour.invalid/spdx/Devour/${ARG_VERSION}/${ARG_PLATFORM}/${ARG_ARCHITECTURE}/${ARG_SOURCE_DATE_EPOCH}")
    _devour_release_json_string(document_name_json
        "Devour-${ARG_VERSION}-${ARG_PLATFORM}-${ARG_ARCHITECTURE}")
    _devour_release_json_string(document_namespace_json "${document_namespace}")
    _devour_release_json_string(release_created_utc_json "${release_created_utc}")
    string(CONCAT sbom_contents
        "{\n"
        "  \"spdxVersion\": \"SPDX-2.3\",\n"
        "  \"dataLicense\": \"CC0-1.0\",\n"
        "  \"SPDXID\": \"SPDXRef-DOCUMENT\",\n"
        "  \"name\": ${document_name_json},\n"
        "  \"documentNamespace\": ${document_namespace_json},\n"
        "  \"creationInfo\": {\n"
        "    \"created\": ${release_created_utc_json},\n"
        "    \"creators\": [\"Organization: Devour\"]\n"
        "  },\n"
        "  \"documentDescribes\": [\"SPDXRef-Package-Devour\"],\n"
        "  \"packages\": [\n${packages_json}\n  ],\n"
        "  \"relationships\": [\n${relationships_json}\n  ]\n"
        "}\n")
    string(JSON parsed_spdx_version ERROR_VARIABLE sbom_error
        GET "${sbom_contents}" spdxVersion)
    if(sbom_error OR NOT parsed_spdx_version STREQUAL "SPDX-2.3")
        message(FATAL_ERROR "Generated release SBOM is invalid: ${sbom_error}")
    endif()

    set(sbom_path "${ARG_OUTPUT_DIRECTORY}/Devour.spdx.json")
    set(license_path "${ARG_OUTPUT_DIRECTORY}/LICENSE")
    set(notice_path "${ARG_OUTPUT_DIRECTORY}/NOTICE")
    file(WRITE "${sbom_path}" "${sbom_contents}")
    configure_file("${ARG_SOURCE_DIRECTORY}/LICENSE" "${license_path}" COPYONLY)
    configure_file("${ARG_SOURCE_DIRECTORY}/NOTICE" "${notice_path}" COPYONLY)
    file(SHA256 "${sbom_path}" sbom_sha256)
    file(SHA256 "${license_path}" license_sha256)
    file(SHA256 "${notice_path}" notice_sha256)

    if(ARG_PRODUCTION_RUNTIME)
        set(production_runtime_json true)
    else()
        set(production_runtime_json false)
    endif()
    foreach(field IN ITEMS ARG_VERSION ARG_PLATFORM ARG_ARCHITECTURE ARG_QT_VERSION
            license_sha256 notice_sha256 sbom_sha256)
        _devour_release_json_string(${field}_json "${${field}}")
    endforeach()
    string(CONCAT materials_contents
        "{\n"
        "  \"schema\": \"devour.release-materials.v1\",\n"
        "  \"product\": \"Devour\",\n"
        "  \"version\": ${ARG_VERSION_json},\n"
        "  \"platform\": ${ARG_PLATFORM_json},\n"
        "  \"architecture\": ${ARG_ARCHITECTURE_json},\n"
        "  \"qtVersion\": ${ARG_QT_VERSION_json},\n"
        "  \"sourceDateEpoch\": ${ARG_SOURCE_DATE_EPOCH},\n"
        "  \"vcpkgBuiltinBaseline\": \"40f3c709db80acf154ac4b17a1f83c564ebd022e\",\n"
        "  \"productionRuntimeConfigured\": ${production_runtime_json},\n"
        "  \"materials\": {\n"
        "    \"LICENSE\": ${license_sha256_json},\n"
        "    \"NOTICE\": ${notice_sha256_json},\n"
        "    \"Devour.spdx.json\": ${sbom_sha256_json}\n"
        "  },\n"
        "  \"verdict\": \"UNSIGNED_BUILD_MATERIALS_NOT_SLSA_PROVENANCE_OR_RELEASE_SIGNATURE\"\n"
        "}\n")
    string(JSON materials_schema ERROR_VARIABLE materials_error
        GET "${materials_contents}" schema)
    if(materials_error OR
       NOT materials_schema STREQUAL "devour.release-materials.v1")
        message(FATAL_ERROR
            "Generated release materials manifest is invalid: ${materials_error}")
    endif()
    set(materials_path
        "${ARG_OUTPUT_DIRECTORY}/Devour.release-materials.json")
    file(WRITE "${materials_path}" "${materials_contents}")

    set(DEVOUR_RELEASE_METADATA_DIRECTORY
        "${ARG_OUTPUT_DIRECTORY}" PARENT_SCOPE)
    set(DEVOUR_RELEASE_SBOM_FILE "${sbom_path}" PARENT_SCOPE)
    set(DEVOUR_RELEASE_LICENSE_FILE "${license_path}" PARENT_SCOPE)
    set(DEVOUR_RELEASE_NOTICE_FILE "${notice_path}" PARENT_SCOPE)
    set(DEVOUR_RELEASE_MATERIALS_FILE "${materials_path}" PARENT_SCOPE)
endfunction()
