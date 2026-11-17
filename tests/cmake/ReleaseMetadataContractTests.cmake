cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR
   NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

include("${DEVOUR_SOURCE_DIR}/cmake/MobileTunnelBackendPins.cmake")
include("${DEVOUR_SOURCE_DIR}/cmake/ProtocolEnginePins.cmake")
include("${DEVOUR_SOURCE_DIR}/cmake/ReleaseMetadata.cmake")

set(DEVOUR_WINDOWS_WIREGUARDNT_CONFIGURED 1)
set(DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_CONFIGURED 1)
set(DEVOUR_WINDOWS_HYSTERIA_CONFIGURED 1)
set(DEVOUR_WINDOWS_XRAY_CONFIGURED 1)
set(DEVOUR_WINDOWS_OPENVPN_CONFIGURED 1)

set(output_one "${CMAKE_CURRENT_BINARY_DIR}/release-metadata-contract-one")
set(output_two "${CMAKE_CURRENT_BINARY_DIR}/release-metadata-contract-two")
set(output_android
    "${CMAKE_CURRENT_BINARY_DIR}/release-metadata-contract-android")
set(output_linux
    "${CMAKE_CURRENT_BINARY_DIR}/release-metadata-contract-linux")
file(REMOVE_RECURSE "${output_one}" "${output_two}" "${output_android}"
    "${output_linux}")

foreach(output_directory IN ITEMS "${output_one}" "${output_two}")
    devour_generate_release_metadata(
        OUTPUT_DIRECTORY "${output_directory}"
        SOURCE_DIRECTORY "${DEVOUR_SOURCE_DIR}"
        PLATFORM windows
        ARCHITECTURE AMD64
        VERSION 0.2.0
        QT_VERSION 6.11.0
        SOURCE_DATE_EPOCH 1786233600
        PRODUCTION_RUNTIME 1)
endforeach()

foreach(required_file IN ITEMS
        LICENSE
        NOTICE
        Devour.spdx.json
        Devour.release-materials.json)
    if(NOT EXISTS "${output_one}/${required_file}" OR
       IS_DIRECTORY "${output_one}/${required_file}")
        message(FATAL_ERROR
            "Release metadata generator is missing ${required_file}")
    endif()
    file(SHA256 "${output_one}/${required_file}" first_sha256)
    file(SHA256 "${output_two}/${required_file}" second_sha256)
    if(NOT first_sha256 STREQUAL second_sha256)
        message(FATAL_ERROR
            "Release metadata ${required_file} is not deterministic")
    endif()
endforeach()

file(READ "${output_one}/Devour.spdx.json" sbom_contents)
string(JSON spdx_version GET "${sbom_contents}" spdxVersion)
string(JSON data_license GET "${sbom_contents}" dataLicense)
string(JSON created_utc GET "${sbom_contents}" creationInfo created)
string(JSON package_count LENGTH "${sbom_contents}" packages)
if(NOT spdx_version STREQUAL "SPDX-2.3" OR
   NOT data_license STREQUAL "CC0-1.0" OR
   NOT created_utc STREQUAL "2026-08-09T00:00:00Z" OR
   NOT package_count EQUAL 11)
    message(FATAL_ERROR "Release SPDX header or package count is invalid")
endif()
set(package_names)
math(EXPR last_package_index "${package_count} - 1")
foreach(package_index RANGE 0 ${last_package_index})
    string(JSON package_name GET
        "${sbom_contents}" packages ${package_index} name)
    list(APPEND package_names "${package_name}")
endforeach()
foreach(required_package IN ITEMS
        Devour Qt OpenSSL nlohmann-json libssh2 WireGuardNT AmneziaWG-Windows Wintun
        Hysteria2 Xray-core OpenVPN)
    if(NOT required_package IN_LIST package_names)
        message(FATAL_ERROR
            "Release SPDX document is missing ${required_package}")
    endif()
endforeach()

file(READ "${output_one}/Devour.release-materials.json"
    materials_contents)
string(JSON schema GET "${materials_contents}" schema)
string(JSON production_runtime GET
    "${materials_contents}" productionRuntimeConfigured)
string(JSON verdict GET "${materials_contents}" verdict)
if(NOT schema STREQUAL "devour.release-materials.v1" OR
   NOT production_runtime OR
   NOT verdict STREQUAL
       "UNSIGNED_BUILD_MATERIALS_NOT_SLSA_PROVENANCE_OR_RELEASE_SIGNATURE")
    message(FATAL_ERROR "Release materials boundary is invalid")
endif()
foreach(material_name IN ITEMS LICENSE NOTICE Devour.spdx.json)
    file(SHA256 "${output_one}/${material_name}" actual_sha256)
    string(JSON expected_sha256 GET
        "${materials_contents}" materials "${material_name}")
    if(NOT actual_sha256 STREQUAL expected_sha256)
        message(FATAL_ERROR
            "Release material ${material_name} failed its hash gate")
    endif()
endforeach()

set(DEVOUR_ANDROID_WIREGUARD_CANDIDATE_CONFIGURED 1)
set(DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_CONFIGURED 1)
set(DEVOUR_ANDROID_SING_BOX_CANDIDATE_CONFIGURED 1)
set(DEVOUR_MOBILE_OPENVPN3_CONFIGURED 1)
devour_generate_release_metadata(
    OUTPUT_DIRECTORY "${output_android}"
    SOURCE_DIRECTORY "${DEVOUR_SOURCE_DIR}"
    PLATFORM android
    ARCHITECTURE arm64-v8a
    VERSION 0.2.0
    QT_VERSION 6.11.0
    SOURCE_DATE_EPOCH 1786233600
    PRODUCTION_RUNTIME 1)
file(READ "${output_android}/Devour.spdx.json" android_sbom)
string(JSON android_package_count LENGTH "${android_sbom}" packages)
if(NOT android_package_count EQUAL 12)
    message(FATAL_ERROR
        "Android release SPDX package count is ${android_package_count}, expected 12")
endif()
set(android_package_names)
math(EXPR android_last_package_index "${android_package_count} - 1")
foreach(package_index RANGE 0 ${android_last_package_index})
    string(JSON package_name GET
        "${android_sbom}" packages ${package_index} name)
    list(APPEND android_package_names "${package_name}")
endforeach()
foreach(required_package IN ITEMS
        Devour Qt OpenSSL nlohmann-json libssh2 wireguard-android wireguard-go
        amneziawg-go sing-box OpenVPN3-Core asio lz4)
    if(NOT required_package IN_LIST android_package_names)
        message(FATAL_ERROR
            "Android release SPDX document is missing ${required_package}")
    endif()
endforeach()

set(DEVOUR_LINUX_AMNEZIAWG_CONFIGURED 1)
set(DEVOUR_LINUX_HYSTERIA_CONFIGURED 1)
set(DEVOUR_LINUX_XRAY_CONFIGURED 1)
set(DEVOUR_LINUX_OPENVPN_CONFIGURED 1)
devour_generate_release_metadata(
    OUTPUT_DIRECTORY "${output_linux}"
    SOURCE_DIRECTORY "${DEVOUR_SOURCE_DIR}"
    PLATFORM linux
    ARCHITECTURE x86_64
    VERSION 0.2.0
    QT_VERSION 6.11.0
    SOURCE_DATE_EPOCH 1786233600
    PRODUCTION_RUNTIME 1)
file(READ "${output_linux}/Devour.spdx.json" linux_sbom)
string(JSON linux_package_count LENGTH "${linux_sbom}" packages)
if(NOT linux_package_count EQUAL 9)
    message(FATAL_ERROR
        "Linux release SPDX package count is ${linux_package_count}, expected 9")
endif()
set(linux_package_names)
math(EXPR linux_last_package_index "${linux_package_count} - 1")
foreach(package_index RANGE 0 ${linux_last_package_index})
    string(JSON package_name GET
        "${linux_sbom}" packages ${package_index} name)
    list(APPEND linux_package_names "${package_name}")
endforeach()
foreach(required_package IN ITEMS
        Devour Qt OpenSSL nlohmann-json libssh2 amneziawg-go Hysteria2 Xray-core
        OpenVPN)
    if(NOT required_package IN_LIST linux_package_names)
        message(FATAL_ERROR
            "Linux release SPDX document is missing ${required_package}")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/CMakeLists.txt" root_cmake)
file(READ "${DEVOUR_SOURCE_DIR}/qml/CMakeLists.txt" qml_cmake)
file(READ "${DEVOUR_SOURCE_DIR}/scripts/verify-windows-desktop.ps1"
    windows_verifier)
file(READ "${DEVOUR_SOURCE_DIR}/scripts/verify-unix-desktop.cmake"
    unix_verifier)
file(READ "${DEVOUR_SOURCE_DIR}/scripts/verify-android.cmake"
    android_verifier)
foreach(required_integration IN ITEMS
        "install("
        "DEVOUR_RELEASE_SBOM_FILE"
        "DEVOUR_RELEASE_MATERIALS_FILE")
    string(FIND "${root_cmake}" "${required_integration}"
        integration_index)
    if(integration_index LESS 0)
        message(FATAL_ERROR
            "Desktop release metadata integration lost ${required_integration}")
    endif()
endforeach()
foreach(required_android_integration IN ITEMS
        "android-package-source"
        "assets/release"
        "DEVOUR_RELEASE_SBOM_FILE"
        "DEVOUR_RELEASE_MATERIALS_FILE")
    string(FIND "${qml_cmake}" "${required_android_integration}"
        integration_index)
    if(integration_index LESS 0)
        message(FATAL_ERROR
            "Android release metadata integration lost ${required_android_integration}")
    endif()
endforeach()
foreach(verifier_text_variable IN ITEMS
        windows_verifier unix_verifier android_verifier)
    foreach(required_verifier_contract IN ITEMS
            "Devour.spdx.json"
            "Devour.release-materials.json"
            "UNSIGNED_BUILD_MATERIALS_NOT_SLSA_PROVENANCE_OR_RELEASE_SIGNATURE"
            ".sha256")
        string(FIND "${${verifier_text_variable}}"
            "${required_verifier_contract}" verifier_index)
        if(verifier_index LESS 0)
            message(FATAL_ERROR
                "${verifier_text_variable} lost ${required_verifier_contract}")
        endif()
    endforeach()
endforeach()

file(REMOVE_RECURSE "${output_one}" "${output_two}" "${output_android}"
    "${output_linux}")
message(STATUS "Release metadata contract passed")
