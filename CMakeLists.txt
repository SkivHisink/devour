cmake_minimum_required(VERSION 3.25)

if(POLICY CMP0219)
    # CMake 4.4+ must preserve the backslash in Qt deployment regexes. Older
    # supported CMake releases do not know this policy and retain their
    # compatibility behavior.
    cmake_policy(SET CMP0219 NEW)
endif()

option(DEVOUR_LINUX_RELEASE_VCPKG_OVERLAY
    "Prepare the reviewed Linux x64 dependency recipes before vcpkg installation" OFF)
if(DEVOUR_LINUX_RELEASE_VCPKG_OVERLAY)
    include(cmake/vcpkg/LinuxReleaseOverlayBootstrap.cmake)
    devour_prepare_linux_release_vcpkg_overlay()
endif()

project(
    Devour
    VERSION 0.7.6
    DESCRIPTION "Cross-platform Devour client"
    LANGUAGES CXX
)

include(FetchContent)
include(GNUInstallDirs)
include(cmake/InstallerNative.cmake)
if(WIN32)
    enable_language(RC)
    include(cmake/WindowsVersionResource.cmake)
    add_library(devour_msi_guard SHARED packaging/windows/DevourMsiGuard.cpp)
    devour_add_windows_version_resource(devour_msi_guard "Devour installer guard" devour_msi_guard.dll VFT_DLL)
    target_link_libraries(devour_msi_guard PRIVATE msi shell32 ole32 advapi32 bcrypt userenv wtsapi32)
    target_compile_features(devour_msi_guard PRIVATE cxx_std_20)
    set_target_properties(devour_msi_guard PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF
        MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    # Separate sequential bootstrapper. It is deliberately outside the MSI/ZIP
    # install graph: OpenVPN must finish before the Devour MSI starts.
    add_executable(devour-setup-stub WIN32 packaging/windows/DevourSetup.cpp)
    target_compile_features(devour-setup-stub PRIVATE cxx_std_20)
    target_link_libraries(devour-setup-stub PRIVATE bcrypt crypt32 wintrust advapi32 shell32 ole32 userenv wtsapi32 msi)
    set_target_properties(devour-setup-stub PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF
        MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    if(MSVC)
        target_compile_options(devour-setup-stub PRIVATE /utf-8)
        target_compile_options(devour_msi_guard PRIVATE /utf-8)
        # Self-tests never elevate; only the explicit install path requests UAC.
        target_link_options(devour-setup-stub PRIVATE
            "/MANIFESTUAC:level='asInvoker' uiAccess='false'" /DEPENDENTLOADFLAG:0x800)
    endif()
endif()
include(cmake/MobileTunnelBackendPins.cmake)
include(cmake/ProtocolEnginePins.cmake)
include(cmake/WindowsEngineReleaseReceipts.cmake)
include(cmake/ReleaseMetadata.cmake)
include(cmake/ReleaseSymbols.cmake)
include(cmake/LinuxQtDeployment.cmake)

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/vcpkg.json" DEVOUR_VCPKG_MANIFEST)
string(
    JSON
    DEVOUR_VCPKG_PACKAGE_VERSION
    ERROR_VARIABLE DEVOUR_VCPKG_VERSION_ERROR
    GET
    "${DEVOUR_VCPKG_MANIFEST}"
    version-semver
)
if(NOT DEVOUR_VCPKG_VERSION_ERROR STREQUAL "NOTFOUND")
    message(
        FATAL_ERROR
        "vcpkg.json must contain a valid version-semver: ${DEVOUR_VCPKG_VERSION_ERROR}"
    )
endif()
if(NOT DEVOUR_VCPKG_PACKAGE_VERSION STREQUAL PROJECT_VERSION)
    message(
        FATAL_ERROR
        "Project version ${PROJECT_VERSION} does not match vcpkg.json version-semver ${DEVOUR_VCPKG_PACKAGE_VERSION}"
    )
endif()

if(ANDROID)
    set(DEVOUR_TARGET_PLATFORM "android")
    set(DEVOUR_TARGET_MOBILE 1)
elseif(IOS OR CMAKE_SYSTEM_NAME STREQUAL "iOS")
    set(DEVOUR_TARGET_PLATFORM "ios")
    set(DEVOUR_TARGET_MOBILE 1)
elseif(WIN32)
    set(DEVOUR_TARGET_PLATFORM "windows")
    set(DEVOUR_TARGET_MOBILE 0)
elseif(APPLE)
    set(DEVOUR_TARGET_PLATFORM "macos")
    set(DEVOUR_TARGET_MOBILE 0)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(DEVOUR_TARGET_PLATFORM "linux")
    set(DEVOUR_TARGET_MOBILE 0)
else()
    message(
        FATAL_ERROR
        "Unsupported Devour target platform: ${CMAKE_SYSTEM_NAME}"
    )
endif()

message(STATUS "Devour target platform: ${DEVOUR_TARGET_PLATFORM}")

set(
    DEVOUR_EXPECTED_TARGET_PLATFORM
    ""
    CACHE STRING
    "Fail configure unless the selected toolchain targets this Devour platform"
)
set_property(
    CACHE DEVOUR_EXPECTED_TARGET_PLATFORM
    PROPERTY STRINGS "" windows macos linux android ios
)
if(NOT DEVOUR_EXPECTED_TARGET_PLATFORM STREQUAL "" AND
   NOT DEVOUR_EXPECTED_TARGET_PLATFORM STREQUAL DEVOUR_TARGET_PLATFORM)
    message(
        FATAL_ERROR
        "Devour preset expected '${DEVOUR_EXPECTED_TARGET_PLATFORM}' but the "
        "selected toolchain targets '${DEVOUR_TARGET_PLATFORM}'. Cross-platform "
        "presets must be configured through the target Qt qt-cmake wrapper."
    )
endif()

set(
    DEVOUR_EXPECTED_QT_VERSION
    ""
    CACHE STRING
    "Fail configure unless the resolved Qt package has this exact version"
)
if(NOT DEVOUR_EXPECTED_QT_VERSION STREQUAL "" AND
   NOT DEVOUR_EXPECTED_QT_VERSION MATCHES
       "^[0-9]+\\.[0-9]+\\.[0-9]+$")
    message(
        FATAL_ERROR
        "DEVOUR_EXPECTED_QT_VERSION must be empty or an exact major.minor.patch version"
    )
endif()

option(
    DEVOUR_WINDOWS_STATIC_QT
    "Windows: link a static Qt (-static -static-runtime) and the static MSVC runtime so the app and agent ship without Qt or CRT DLLs"
    OFF
)
if(DEVOUR_WINDOWS_STATIC_QT)
    if(NOT WIN32 OR NOT MSVC)
        message(FATAL_ERROR "DEVOUR_WINDOWS_STATIC_QT requires an MSVC Windows build")
    endif()
    if(NOT VCPKG_TARGET_TRIPLET STREQUAL "x64-windows-static")
        message(
            FATAL_ERROR
            "DEVOUR_WINDOWS_STATIC_QT requires VCPKG_TARGET_TRIPLET=x64-windows-static, got '${VCPKG_TARGET_TRIPLET}'"
        )
    endif()
    # Qt's own helpers switch only the targets they create to /MT. Plain
    # add_library/add_executable targets (core, agent, tests) must match the
    # static Qt and vcpkg runtime too, or the link fails with LNK2038.
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(DEVOUR_BUILD_TESTS_DEFAULT ON)
if(DEVOUR_TARGET_MOBILE)
    set(DEVOUR_BUILD_TESTS_DEFAULT OFF)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()

option(DEVOUR_BUILD_GUI "Build the Qt Quick application shell" ON)
# A9 is an off-package console; shipped GUI/package dispatch changes only in A13.
option(DEVOUR_BUILD_CLIENT_CONSOLE "Build the standalone A5 client console" OFF)
option(DEVOUR_BUILD_CLIENT_RUNTIME
    "Build the shared QtCore/Network client runtime without a GUI shell"
    ${DEVOUR_BUILD_GUI})
option(
    DEVOUR_BUILD_TESTS
    "Build focused host unit and Qt tests"
    ${DEVOUR_BUILD_TESTS_DEFAULT}
)
option(
    DEVOUR_ENABLE_DEMO_MODE
    "Compile the interactive FakeVpnAgent fallback into the application"
    ON
)
option(
    DEVOUR_REQUIRE_PRODUCTION_RUNTIME
    "Fail configure unless this target has lifecycle plus native VPN runtime and no demo fallback"
    OFF
)
set(
    DEVOUR_LINUX_AGENT_EXPECTED_SHA256
    ""
    CACHE STRING
    "Pinned SHA-256 of the installed root-owned Linux privileged agent"
)
if(NOT DEVOUR_LINUX_AGENT_EXPECTED_SHA256 STREQUAL "")
    string(LENGTH "${DEVOUR_LINUX_AGENT_EXPECTED_SHA256}"
        DEVOUR_LINUX_AGENT_SHA256_LENGTH)
    if(NOT DEVOUR_LINUX_AGENT_SHA256_LENGTH EQUAL 64 OR
       NOT DEVOUR_LINUX_AGENT_EXPECTED_SHA256 MATCHES "^[0-9A-Fa-f]+$")
        message(FATAL_ERROR
            "DEVOUR_LINUX_AGENT_EXPECTED_SHA256 must contain exactly 64 hexadecimal characters")
    endif()
endif()
set(
    DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY
    ""
    CACHE FILEPATH
    "Pinned RWGNT001 official WireGuardNT 1.1 AMD64 wireguard.dll"
)
set(
    DEVOUR_WINDOWS_WIREGUARDNT_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RWGNT001 WireGuardNT candidate"
)
set(DEVOUR_WINDOWS_WIREGUARDNT_CONFIGURED 0)
if((DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY STREQUAL "" AND
    NOT DEVOUR_WINDOWS_WIREGUARDNT_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY STREQUAL "" AND
    DEVOUR_WINDOWS_WIREGUARDNT_MANIFEST STREQUAL ""))
    message(FATAL_ERROR
        "WireGuardNT library and RWGNT001 manifest must be supplied together")
endif()
if(NOT DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY STREQUAL "")
    if(NOT WIN32)
        message(FATAL_ERROR "The RWGNT001 candidate is Windows-only")
    endif()
    foreach(candidate_file IN ITEMS
            DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY
            DEVOUR_WINDOWS_WIREGUARDNT_MANIFEST)
        if(NOT EXISTS "${${candidate_file}}" OR
           IS_DIRECTORY "${${candidate_file}}")
            message(FATAL_ERROR
                "${candidate_file} is not a file: '${${candidate_file}}'")
        endif()
    endforeach()
    get_filename_component(wireguardnt_candidate_name
        "${DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY}" NAME)
    get_filename_component(wireguardnt_candidate_directory
        "${DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY}" DIRECTORY)
    get_filename_component(wireguardnt_manifest_name
        "${DEVOUR_WINDOWS_WIREGUARDNT_MANIFEST}" NAME)
    get_filename_component(wireguardnt_manifest_directory
        "${DEVOUR_WINDOWS_WIREGUARDNT_MANIFEST}" DIRECTORY)
    if(NOT wireguardnt_candidate_name STREQUAL "wireguard.dll" OR
       NOT wireguardnt_manifest_name STREQUAL
           "wireguard-nt.manifest.json" OR
       NOT wireguardnt_candidate_directory STREQUAL
           wireguardnt_manifest_directory)
        message(FATAL_ERROR
            "RWGNT001 library and manifest must use exact names in one bundle directory")
    endif()
    set(DEVOUR_WINDOWS_WIREGUARDNT_ARCHIVE
        "${wireguardnt_candidate_directory}/${DEVOUR_WIREGUARDNT_ARCHIVE}")
    set(DEVOUR_WINDOWS_WIREGUARDNT_LICENSE
        "${wireguardnt_candidate_directory}/wireguard-nt-license.txt")
    foreach(bundle_file IN ITEMS
            DEVOUR_WINDOWS_WIREGUARDNT_ARCHIVE
            DEVOUR_WINDOWS_WIREGUARDNT_LICENSE)
        if(NOT EXISTS "${${bundle_file}}" OR
           IS_DIRECTORY "${${bundle_file}}")
            message(FATAL_ERROR
                "RWGNT001 bundle is missing '${${bundle_file}}'")
        endif()
    endforeach()
    file(READ "${DEVOUR_WINDOWS_WIREGUARDNT_MANIFEST}"
        wireguardnt_candidate_manifest_json)
    foreach(candidate_field IN ITEMS
            contract version sourceRepository distributionUrl archive
            archiveBytes archiveSha256 platform architecture library
            libraryBytes librarySha256 fileVersion signatureType
            signerThumbprintSha1 signerCertificateSha256
            timestampCertificateSha256 license licenseFile licenseBytes
            licenseSha256 loading packaging acceptance)
        string(JSON wireguardnt_candidate_${candidate_field}
            ERROR_VARIABLE wireguardnt_candidate_${candidate_field}_error
            GET "${wireguardnt_candidate_manifest_json}" "${candidate_field}")
        if(NOT wireguardnt_candidate_${candidate_field}_error STREQUAL
           "NOTFOUND")
            message(FATAL_ERROR
                "Invalid RWGNT001 field '${candidate_field}': ${wireguardnt_candidate_${candidate_field}_error}")
        endif()
    endforeach()
    string(LENGTH "${wireguardnt_candidate_timestampCertificateSha256}"
        wireguardnt_timestamp_certificate_sha256_length)
    if(NOT wireguardnt_candidate_contract STREQUAL "RWGNT001" OR
       NOT wireguardnt_candidate_version STREQUAL
           DEVOUR_WIREGUARDNT_VERSION OR
       NOT wireguardnt_candidate_sourceRepository STREQUAL
           DEVOUR_WIREGUARDNT_SOURCE_REPOSITORY OR
       NOT wireguardnt_candidate_distributionUrl STREQUAL
           DEVOUR_WIREGUARDNT_DISTRIBUTION_URL OR
       NOT wireguardnt_candidate_archive STREQUAL
           DEVOUR_WIREGUARDNT_ARCHIVE OR
       NOT wireguardnt_candidate_archiveBytes EQUAL
           DEVOUR_WIREGUARDNT_ARCHIVE_BYTES OR
       NOT wireguardnt_candidate_archiveSha256 STREQUAL
           DEVOUR_WIREGUARDNT_ARCHIVE_SHA256 OR
       NOT wireguardnt_candidate_platform STREQUAL "windows" OR
       NOT wireguardnt_candidate_architecture STREQUAL "amd64" OR
       NOT wireguardnt_candidate_library STREQUAL "wireguard.dll" OR
       NOT wireguardnt_candidate_libraryBytes EQUAL
           DEVOUR_WIREGUARDNT_WINDOWS_AMD64_BYTES OR
       NOT wireguardnt_candidate_librarySha256 STREQUAL
           DEVOUR_WIREGUARDNT_WINDOWS_AMD64_SHA256 OR
       NOT wireguardnt_candidate_fileVersion STREQUAL
           DEVOUR_WIREGUARDNT_VERSION OR
       NOT wireguardnt_candidate_signatureType STREQUAL
           "AUTHENTICODE_VALID_TIMESTAMPED" OR
       NOT wireguardnt_candidate_signerThumbprintSha1 STREQUAL
           DEVOUR_WIREGUARDNT_SIGNER_THUMBPRINT_SHA1 OR
       NOT wireguardnt_candidate_signerCertificateSha256 STREQUAL
           DEVOUR_WIREGUARDNT_SIGNER_CERTIFICATE_SHA256 OR
       NOT wireguardnt_timestamp_certificate_sha256_length EQUAL 64 OR
       NOT wireguardnt_candidate_timestampCertificateSha256 MATCHES
           "^[0-9a-f]+$" OR
       NOT wireguardnt_candidate_license STREQUAL
           DEVOUR_WIREGUARDNT_LICENSE OR
       NOT wireguardnt_candidate_licenseFile STREQUAL
           "wireguard-nt-license.txt" OR
       NOT wireguardnt_candidate_licenseBytes EQUAL
           DEVOUR_WIREGUARDNT_LICENSE_BYTES OR
       NOT wireguardnt_candidate_licenseSha256 STREQUAL
           DEVOUR_WIREGUARDNT_LICENSE_SHA256 OR
       NOT wireguardnt_candidate_loading STREQUAL
           "LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR_SYSTEM32" OR
       NOT wireguardnt_candidate_packaging STREQUAL
           "SIDE_BY_SIDE_NO_INSTALL_TIME_NETWORK" OR
       NOT wireguardnt_candidate_acceptance STREQUAL
           "UPSTREAM_SIGNED_ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED")
        message(FATAL_ERROR
            "RWGNT001 manifest does not match the pinned WireGuardNT bundle")
    endif()
    file(SIZE "${DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY}"
        wireguardnt_library_actual_bytes)
    file(SHA256 "${DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY}"
        wireguardnt_library_actual_sha256)
    file(SIZE "${DEVOUR_WINDOWS_WIREGUARDNT_ARCHIVE}"
        wireguardnt_archive_actual_bytes)
    file(SHA256 "${DEVOUR_WINDOWS_WIREGUARDNT_ARCHIVE}"
        wireguardnt_archive_actual_sha256)
    file(SIZE "${DEVOUR_WINDOWS_WIREGUARDNT_LICENSE}"
        wireguardnt_license_actual_bytes)
    file(SHA256 "${DEVOUR_WINDOWS_WIREGUARDNT_LICENSE}"
        wireguardnt_license_actual_sha256)
    if(NOT wireguardnt_candidate_libraryBytes EQUAL
           wireguardnt_library_actual_bytes OR
       NOT wireguardnt_candidate_librarySha256 STREQUAL
           wireguardnt_library_actual_sha256 OR
       NOT wireguardnt_candidate_archiveBytes EQUAL
           wireguardnt_archive_actual_bytes OR
       NOT wireguardnt_candidate_archiveSha256 STREQUAL
           wireguardnt_archive_actual_sha256 OR
       NOT wireguardnt_candidate_licenseBytes EQUAL
           wireguardnt_license_actual_bytes OR
       NOT wireguardnt_candidate_licenseSha256 STREQUAL
           wireguardnt_license_actual_sha256)
        message(FATAL_ERROR
            "RWGNT001 library, archive, or license failed exact verification")
    endif()
    set(DEVOUR_WINDOWS_WIREGUARDNT_CONFIGURED 1)
endif()
set(
    DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY
    ""
    CACHE FILEPATH
    "Pinned RAWG0006 x64 tunnel.dll built from third_party/amneziawg-windows"
)
set(
    DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RAWG0006 tunnel.dll bundle candidate"
)
option(DEVOUR_WINDOWS_OWNER_SINGLE_ENGINE_BUILD
    "Explicit owner CPU-limit exception for exact pinned AWG/Hy2/Xray single builds" OFF)
set(DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_CONFIGURED 0)
set(devour_windows_amneziawg_runtime_sha256 "${DEVOUR_AMNEZIAWG_WINDOWS_X64_TUNNEL_SHA256}")
if((DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY STREQUAL "" AND
    NOT DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY STREQUAL "" AND
    DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_MANIFEST STREQUAL ""))
    message(
        FATAL_ERROR
        "AmneziaWG tunnel candidate library and manifest must be supplied together"
    )
endif()

set(
    DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE
    ""
    CACHE FILEPATH
    "Deterministic RAWGL001 amneziawg-go Linux candidate"
)
set(
    DEVOUR_LINUX_AMNEZIAWG_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RAWGL001 AmneziaWG candidate"
)
set(DEVOUR_LINUX_AMNEZIAWG_CONFIGURED 0)
if((DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE STREQUAL "" AND
    NOT DEVOUR_LINUX_AMNEZIAWG_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE STREQUAL "" AND
    DEVOUR_LINUX_AMNEZIAWG_MANIFEST STREQUAL ""))
    message(FATAL_ERROR
        "Linux AmneziaWG executable and RAWGL001 manifest must be supplied together")
endif()

set(
    DEVOUR_LINUX_OPENVPN_EXECUTABLE
    ""
    CACHE FILEPATH
    "Deterministic ROVPL001 static OpenVPN Linux candidate"
)
set(
    DEVOUR_LINUX_OPENVPN_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the ROVPL001 OpenVPN Linux candidate"
)
set(DEVOUR_LINUX_OPENVPN_CONFIGURED 0)
if((DEVOUR_LINUX_OPENVPN_EXECUTABLE STREQUAL "" AND
    NOT DEVOUR_LINUX_OPENVPN_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_LINUX_OPENVPN_EXECUTABLE STREQUAL "" AND
    DEVOUR_LINUX_OPENVPN_MANIFEST STREQUAL ""))
    message(FATAL_ERROR
        "Linux OpenVPN executable and ROVPL001 manifest must be supplied together")
endif()

set(
    DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE
    ""
    CACHE FILEPATH
    "Pinned RHY20004 Windows amd64 hysteria.exe built from third_party/hysteria"
)
set(
    DEVOUR_WINDOWS_HYSTERIA_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RHY20004 Hysteria candidate"
)
set(DEVOUR_WINDOWS_HYSTERIA_CONFIGURED 0)
set(devour_windows_hysteria_runtime_sha256 "${DEVOUR_HYSTERIA_WINDOWS_AMD64_SHA256}")
if((DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE STREQUAL "" AND
    NOT DEVOUR_WINDOWS_HYSTERIA_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE STREQUAL "" AND
    DEVOUR_WINDOWS_HYSTERIA_MANIFEST STREQUAL ""))
    message(FATAL_ERROR
        "Hysteria executable and RHY20004 manifest must be supplied together")
endif()
if(NOT DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE STREQUAL "")
    if(NOT WIN32)
        message(FATAL_ERROR "The RHY20004 candidate is Windows-only")
    endif()
    foreach(candidate_file IN ITEMS
            DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE
            DEVOUR_WINDOWS_HYSTERIA_MANIFEST)
        if(NOT EXISTS "${${candidate_file}}" OR
           IS_DIRECTORY "${${candidate_file}}")
            message(FATAL_ERROR
                "${candidate_file} is not a file: '${${candidate_file}}'")
        endif()
    endforeach()
    get_filename_component(hy2_candidate_name
        "${DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE}" NAME)
    get_filename_component(hy2_candidate_directory
        "${DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE}" DIRECTORY)
    if(NOT hy2_candidate_name STREQUAL "hysteria.exe")
        message(FATAL_ERROR "RHY20004 candidate must be named hysteria.exe")
    endif()
    # Sources live in the repository; the bundle ships no source archive or
    # dependency patch.
    set(DEVOUR_WINDOWS_HYSTERIA_LICENSE
        "${hy2_candidate_directory}/hysteria-license.md")
    if(NOT EXISTS "${DEVOUR_WINDOWS_HYSTERIA_LICENSE}" OR
       IS_DIRECTORY "${DEVOUR_WINDOWS_HYSTERIA_LICENSE}")
        message(FATAL_ERROR
            "RHY20004 bundle is missing '${DEVOUR_WINDOWS_HYSTERIA_LICENSE}'")
    endif()
    file(READ "${DEVOUR_WINDOWS_HYSTERIA_MANIFEST}"
        hy2_candidate_manifest_json)
    string(JSON hy2_contract GET "${hy2_candidate_manifest_json}" contract)
    if(hy2_contract STREQUAL "RHY20005")
        get_filename_component(hy2_manifest_name "${DEVOUR_WINDOWS_HYSTERIA_MANIFEST}" NAME)
        if(NOT hy2_manifest_name STREQUAL "hysteria.manifest.json")
            message(FATAL_ERROR "RHY20005 receipt must be named hysteria.manifest.json")
        endif()
        devour_verify_windows_engine_release_receipt("${hy2_candidate_manifest_json}" RHY20005)
        string(JSON hy2_overlay_record GET "${hy2_candidate_manifest_json}" dependencyOverlayRecord)
        devour_verify_windows_engine_release_file("${hy2_candidate_manifest_json}"
            "${CMAKE_CURRENT_SOURCE_DIR}/${hy2_overlay_record}" dependencyOverlayRecordBytes dependencyOverlayRecordSha256)
        devour_verify_windows_engine_release_file("${hy2_candidate_manifest_json}"
            "${DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE}" executableBytes executableSha256)
        devour_verify_windows_engine_release_file("${hy2_candidate_manifest_json}"
            "${DEVOUR_WINDOWS_HYSTERIA_LICENSE}" licenseBytes licenseSha256)
        string(JSON devour_windows_hysteria_runtime_sha256 GET "${hy2_candidate_manifest_json}" executableSha256)
        set(DEVOUR_WINDOWS_HYSTERIA_CONFIGURED 1)
    endif()
endif()
if(NOT DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE STREQUAL "" AND NOT DEVOUR_WINDOWS_HYSTERIA_CONFIGURED)
    foreach(candidate_field IN ITEMS
            contract version tag sourceRepository sourceCommit sourceTree
            sourceDirectory sourceTreeDigest sourceTreeFiles
            dependencyCompressVersion dependencyCryptoVersion
            dependencyTextVersion dependencyOverlayRecordSha256
            goVersion goExecutableSha256
            goOpenPgpLinked signature platform architecture executable
            executableBytes executableSha256 authenticode
            license licenseFile licenseBytes licenseSha256
            configTransport processContainment routingPolicy acceptance)
        string(JSON hy2_candidate_${candidate_field}
            ERROR_VARIABLE hy2_candidate_${candidate_field}_error
            GET "${hy2_candidate_manifest_json}" "${candidate_field}")
        if(NOT hy2_candidate_${candidate_field}_error STREQUAL "NOTFOUND")
            message(FATAL_ERROR
                "Invalid RHY20004 field '${candidate_field}': ${hy2_candidate_${candidate_field}_error}")
        endif()
    endforeach()
    # This Windows pin was built once under the owner's CPU limit. Do not
    # turn absent reproducibility/symbol audits into a fictitious false result.
    if(NOT DEVOUR_WINDOWS_OWNER_SINGLE_ENGINE_BUILD)
        message(FATAL_ERROR "Hy2 single owner build requires explicit DEVOUR_WINDOWS_OWNER_SINGLE_ENGINE_BUILD=ON")
    endif()
    string(JSON hy2_openpgp_type TYPE "${hy2_candidate_manifest_json}" goOpenPgpLinked)
    if(NOT hy2_openpgp_type STREQUAL "NULL")
        message(FATAL_ERROR "Hy2 owner build must declare JSON null goOpenPgpLinked")
    endif()
    foreach(evidence IN ITEMS ownerBuildCount reproducibilityVerified symbolAudit ownerCpuLimitMax2 sourceTreeDigestScope sourceTreeExcludedFiles)
        string(JSON hy2_evidence_${evidence} ERROR_VARIABLE hy2_evidence_error GET "${hy2_candidate_manifest_json}" "${evidence}")
        if(NOT hy2_evidence_error STREQUAL "NOTFOUND")
            message(FATAL_ERROR "Hy2 owner build is missing ${evidence}")
        endif()
    endforeach()
    string(JSON hy2_build_count_type TYPE "${hy2_candidate_manifest_json}" ownerBuildCount)
    string(JSON hy2_repro_type TYPE "${hy2_candidate_manifest_json}" reproducibilityVerified)
    string(JSON hy2_cpu_type TYPE "${hy2_candidate_manifest_json}" ownerCpuLimitMax2)
    string(JSON hy2_excluded_type TYPE "${hy2_candidate_manifest_json}" sourceTreeExcludedFiles)
    string(JSON hy2_excluded_count LENGTH "${hy2_candidate_manifest_json}" sourceTreeExcludedFiles)
    if(NOT hy2_build_count_type STREQUAL "NUMBER" OR NOT hy2_evidence_ownerBuildCount STREQUAL "1" OR
       NOT hy2_repro_type STREQUAL "BOOLEAN" OR hy2_evidence_reproducibilityVerified OR
       NOT hy2_cpu_type STREQUAL "BOOLEAN" OR NOT hy2_evidence_ownerCpuLimitMax2 OR
       NOT hy2_evidence_symbolAudit STREQUAL "NOT_RUN_OWNER_CPU_LIMIT" OR
       NOT hy2_evidence_sourceTreeDigestScope STREQUAL DEVOUR_HYSTERIA_WINDOWS_SOURCE_TREE_DIGEST_SCOPE OR
       NOT hy2_excluded_type STREQUAL "ARRAY" OR NOT hy2_excluded_count EQUAL 3)
        message(FATAL_ERROR "Hy2 owner build evidence is invalid")
    endif()
    set(hy2_excluded_expected "core/internal/integration_tests/test.key" "app/internal/http/test.key" "vendor/github.com/subosito/gotenv/.env")
    foreach(index RANGE 0 2)
        string(JSON hy2_excluded_value GET "${hy2_candidate_manifest_json}" sourceTreeExcludedFiles ${index})
        list(GET hy2_excluded_expected ${index} hy2_excluded_pin)
        if(NOT hy2_excluded_value STREQUAL hy2_excluded_pin)
            message(FATAL_ERROR "Hy2 source digest exclusion differs from its fixed build-input scope")
        endif()
    endforeach()
    if(NOT hy2_candidate_contract STREQUAL "RHY20004" OR
       NOT hy2_candidate_version STREQUAL DEVOUR_HYSTERIA_VERSION OR
       NOT hy2_candidate_tag STREQUAL DEVOUR_HYSTERIA_TAG OR
       NOT hy2_candidate_sourceRepository STREQUAL DEVOUR_HYSTERIA_REPOSITORY OR
       NOT hy2_candidate_sourceCommit STREQUAL DEVOUR_HYSTERIA_COMMIT OR
       NOT hy2_candidate_sourceTree STREQUAL DEVOUR_HYSTERIA_TREE OR
       NOT hy2_candidate_sourceDirectory STREQUAL
           DEVOUR_HYSTERIA_WINDOWS_SOURCE_DIRECTORY OR
       NOT hy2_candidate_sourceTreeDigest STREQUAL
           DEVOUR_HYSTERIA_WINDOWS_SOURCE_TREE_DIGEST OR
       NOT hy2_candidate_sourceTreeFiles EQUAL
           DEVOUR_HYSTERIA_WINDOWS_SOURCE_TREE_FILES OR
       NOT hy2_candidate_dependencyOverlayRecordSha256 STREQUAL
           DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH_SHA256 OR
       NOT hy2_candidate_dependencyCompressVersion STREQUAL
           DEVOUR_HYSTERIA_COMPRESS_VERSION OR
       NOT hy2_candidate_dependencyCryptoVersion STREQUAL
           DEVOUR_HYSTERIA_WINDOWS_CRYPTO_VERSION OR
       NOT hy2_candidate_dependencyTextVersion STREQUAL
           DEVOUR_HYSTERIA_WINDOWS_TEXT_VERSION OR
       NOT hy2_candidate_goVersion STREQUAL "go${DEVOUR_HYSTERIA_GO_VERSION}" OR
       NOT hy2_candidate_goExecutableSha256 STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_GO_EXECUTABLE_SHA256 OR
       hy2_candidate_goOpenPgpLinked OR
       NOT hy2_candidate_signature STREQUAL
           "VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD" OR
       NOT hy2_candidate_platform STREQUAL "windows" OR
       NOT hy2_candidate_architecture STREQUAL "amd64" OR
       NOT hy2_candidate_executable STREQUAL "hysteria.exe" OR
       NOT hy2_candidate_executableBytes EQUAL
           DEVOUR_HYSTERIA_WINDOWS_AMD64_BYTES OR
       NOT hy2_candidate_executableSha256 STREQUAL
           DEVOUR_HYSTERIA_WINDOWS_AMD64_SHA256 OR
       NOT hy2_candidate_authenticode STREQUAL
           "NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD" OR
       NOT hy2_candidate_license STREQUAL "MIT" OR
       NOT hy2_candidate_licenseFile STREQUAL "hysteria-license.md" OR
       NOT hy2_candidate_licenseSha256 STREQUAL DEVOUR_HYSTERIA_LICENSE_SHA256 OR
       NOT hy2_candidate_configTransport STREQUAL "LOCAL_SYSTEM_ONLY_NAMED_PIPE" OR
       NOT hy2_candidate_processContainment STREQUAL "JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE" OR
       NOT hy2_candidate_routingPolicy STREQUAL
           "UNDERLAY_BOUND_JOURNALED_IPHELPER_WFP" OR
       NOT hy2_candidate_acceptance STREQUAL
            "ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED")
        message(FATAL_ERROR "RHY20004 manifest does not match pinned Hysteria")
    endif()
    file(SIZE "${DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE}"
        hy2_candidate_actual_bytes)
    file(SHA256 "${DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE}"
        hy2_candidate_actual_sha256)
    file(SIZE "${DEVOUR_WINDOWS_HYSTERIA_LICENSE}"
        hy2_license_actual_bytes)
    file(SHA256 "${DEVOUR_WINDOWS_HYSTERIA_LICENSE}"
        hy2_license_actual_sha256)
    file(SHA256
        "${CMAKE_CURRENT_SOURCE_DIR}/packaging/hysteria-v2.12.1-security/${DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH}"
        hy2_overlay_record_actual_sha256)
    if(NOT hy2_candidate_executableBytes EQUAL hy2_candidate_actual_bytes OR
       NOT hy2_candidate_executableSha256 STREQUAL hy2_candidate_actual_sha256 OR
       NOT hy2_candidate_licenseBytes EQUAL hy2_license_actual_bytes OR
       NOT hy2_candidate_licenseBytes EQUAL DEVOUR_HYSTERIA_LICENSE_BYTES OR
       NOT hy2_candidate_licenseSha256 STREQUAL hy2_license_actual_sha256 OR
       NOT hy2_overlay_record_actual_sha256 STREQUAL
           DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH_SHA256)
        message(FATAL_ERROR
            "RHY20004 executable, license, or overlay record failed exact verification")
    endif()
    set(DEVOUR_WINDOWS_HYSTERIA_CONFIGURED 1)
endif()

set(
    DEVOUR_LINUX_HYSTERIA_EXECUTABLE
    ""
    CACHE FILEPATH
    "Pinned RHY2L004 Linux source-built Hysteria candidate"
)
set(
    DEVOUR_LINUX_HYSTERIA_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RHY2L004 Hysteria candidate"
)
set(DEVOUR_LINUX_HYSTERIA_CONFIGURED 0)
if((DEVOUR_LINUX_HYSTERIA_EXECUTABLE STREQUAL "" AND
    NOT DEVOUR_LINUX_HYSTERIA_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_LINUX_HYSTERIA_EXECUTABLE STREQUAL "" AND
    DEVOUR_LINUX_HYSTERIA_MANIFEST STREQUAL ""))
    message(FATAL_ERROR
        "Linux Hysteria executable and RHY2L004 manifest must be supplied together")
endif()
if(NOT DEVOUR_LINUX_HYSTERIA_EXECUTABLE STREQUAL "")
    if(NOT EXISTS "${DEVOUR_LINUX_HYSTERIA_MANIFEST}" OR
       IS_DIRECTORY "${DEVOUR_LINUX_HYSTERIA_MANIFEST}" OR
       IS_SYMLINK "${DEVOUR_LINUX_HYSTERIA_MANIFEST}")
        message(FATAL_ERROR "Linux Hysteria requires a regular manifest")
    endif()
    file(READ "${DEVOUR_LINUX_HYSTERIA_MANIFEST}" _devour_linux_hysteria_manifest)
    string(JSON _devour_linux_hysteria_contract ERROR_VARIABLE _devour_linux_hysteria_error
        GET "${_devour_linux_hysteria_manifest}" contract)
    if(NOT _devour_linux_hysteria_error STREQUAL "NOTFOUND")
        message(FATAL_ERROR "Invalid Linux Hysteria contract: ${_devour_linux_hysteria_error}")
    endif()
    # RHY2L002 validated its historical dependency patch against
    # DEVOUR_HYSTERIA_DEPENDENCY_PATCH_SHA256. Both it and RHY2L003 predate
    # agent-owned Linux routing and remain historical engine inputs.
    if(NOT _devour_linux_hysteria_contract STREQUAL "RHY2L004")
        message(FATAL_ERROR "Linux Hysteria requires an RHY2L004 bundle with agent-owned routing")
    endif()
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "The RHY2L004 candidate is Linux-only")
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        set(hy2_linux_expected_architecture "amd64")
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
        set(hy2_linux_expected_architecture "arm64")
    else()
        message(FATAL_ERROR "RHY2L004 has no pinned artifact for ${CMAKE_SYSTEM_PROCESSOR}")
    endif()
    include(cmake/LinuxEngineReceipts.cmake)
    devour_validate_linux_hysteria_reviewed_bundle(
        "${DEVOUR_LINUX_HYSTERIA_EXECUTABLE}"
        "${DEVOUR_LINUX_HYSTERIA_MANIFEST}" reviewed_hy2 "${hy2_linux_expected_architecture}")
    set(hy2_linux_expected_sha256 "${reviewed_hy2_EXPECTED_SHA256}")
    set(hy2_linux_expected_bytes "${reviewed_hy2_EXPECTED_BYTES}")
    set(DEVOUR_LINUX_HYSTERIA_SOURCE_ARCHIVE "${reviewed_hy2_SOURCE_ARCHIVE}")
    set(DEVOUR_LINUX_HYSTERIA_DEPENDENCY_PATCH "${reviewed_hy2_DEPENDENCY_PATCH}")
    set(DEVOUR_LINUX_HYSTERIA_LICENSE "${reviewed_hy2_LICENSE}")
    set(DEVOUR_LINUX_HYSTERIA_PROVENANCE_FILES "${reviewed_hy2_PROVENANCE_FILES}")
    set(DEVOUR_LINUX_HYSTERIA_CONFIGURED 1)
endif()

set(
    DEVOUR_WINDOWS_XRAY_EXECUTABLE
    ""
    CACHE FILEPATH
    "Pinned RXRY0004 Windows amd64 xray.exe built from third_party/xray-core"
)
set(
    DEVOUR_WINDOWS_XRAY_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RXRY0004 Xray candidate"
)
set(DEVOUR_WINDOWS_XRAY_CONFIGURED 0)
set(devour_windows_xray_runtime_sha256 "${DEVOUR_XRAY_WINDOWS_X64_EXECUTABLE_SHA256}")
set(DEVOUR_WINDOWS_XRAY_APPLICATION_SPLIT_CONFIGURED 0)
if((DEVOUR_WINDOWS_XRAY_EXECUTABLE STREQUAL "" AND
    NOT DEVOUR_WINDOWS_XRAY_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_WINDOWS_XRAY_EXECUTABLE STREQUAL "" AND
    DEVOUR_WINDOWS_XRAY_MANIFEST STREQUAL ""))
    message(FATAL_ERROR
        "Xray executable and RXRY0004 manifest must be supplied together")
endif()
if(NOT DEVOUR_WINDOWS_XRAY_EXECUTABLE STREQUAL "")
    if(NOT WIN32)
        message(FATAL_ERROR "The RXRY0004 candidate is Windows-only")
    endif()
    foreach(candidate_file IN ITEMS
            DEVOUR_WINDOWS_XRAY_EXECUTABLE
            DEVOUR_WINDOWS_XRAY_MANIFEST)
        if(NOT EXISTS "${${candidate_file}}" OR
           IS_DIRECTORY "${${candidate_file}}")
            message(FATAL_ERROR
                "${candidate_file} is not a file: '${${candidate_file}}'")
        endif()
    endforeach()
    get_filename_component(xray_candidate_name
        "${DEVOUR_WINDOWS_XRAY_EXECUTABLE}" NAME)
    get_filename_component(xray_manifest_name
        "${DEVOUR_WINDOWS_XRAY_MANIFEST}" NAME)
    get_filename_component(xray_candidate_directory
        "${DEVOUR_WINDOWS_XRAY_EXECUTABLE}" DIRECTORY)
    if(NOT xray_candidate_name STREQUAL "xray.exe" OR
       NOT xray_manifest_name STREQUAL "xray.manifest.json")
        message(FATAL_ERROR
            "RXRY0004 candidate must use exact executable/manifest names")
    endif()
    # Sources live in the repository. The bundle carries no upstream release
    # archive (it contains upstream's prebuilt xray.exe) and no source archive.
    set(DEVOUR_WINDOWS_XRAY_WINTUN
        "${xray_candidate_directory}/wintun.dll")
    set(DEVOUR_WINDOWS_XRAY_LICENSE
        "${xray_candidate_directory}/xray-license.txt")
    set(DEVOUR_WINDOWS_XRAY_WINTUN_LICENSE
        "${xray_candidate_directory}/wintun-license.txt")
    foreach(bundle_file IN ITEMS
            DEVOUR_WINDOWS_XRAY_WINTUN
            DEVOUR_WINDOWS_XRAY_LICENSE
            DEVOUR_WINDOWS_XRAY_WINTUN_LICENSE)
        if(NOT EXISTS "${${bundle_file}}" OR
           IS_DIRECTORY "${${bundle_file}}")
            message(FATAL_ERROR
                "RXRY0004 bundle is missing '${${bundle_file}}'")
        endif()
    endforeach()
    file(READ "${DEVOUR_WINDOWS_XRAY_MANIFEST}"
        xray_candidate_manifest_json)
    string(JSON xray_contract GET "${xray_candidate_manifest_json}" contract)
    if(xray_contract STREQUAL "RXRY0005")
        devour_verify_windows_engine_release_receipt("${xray_candidate_manifest_json}" RXRY0005)
        devour_verify_windows_engine_release_file("${xray_candidate_manifest_json}"
            "${CMAKE_CURRENT_SOURCE_DIR}/packaging/xray-v26.3.27-security/windows/go.mod" goModBytes goModSha256)
        devour_verify_windows_engine_release_file("${xray_candidate_manifest_json}"
            "${CMAKE_CURRENT_SOURCE_DIR}/packaging/xray-v26.3.27-security/windows/go.sum" goSumBytes goSumSha256)
        devour_verify_windows_engine_release_file("${xray_candidate_manifest_json}"
            "${DEVOUR_WINDOWS_XRAY_EXECUTABLE}" executableBytes executableSha256)
        devour_verify_windows_engine_release_file("${xray_candidate_manifest_json}"
            "${DEVOUR_WINDOWS_XRAY_WINTUN}" wintunBytes wintunSha256)
        devour_verify_windows_engine_release_file("${xray_candidate_manifest_json}"
            "${DEVOUR_WINDOWS_XRAY_LICENSE}" licenseBytes licenseSha256)
        devour_verify_windows_engine_release_file("${xray_candidate_manifest_json}"
            "${DEVOUR_WINDOWS_XRAY_WINTUN_LICENSE}" wintunLicenseBytes wintunLicenseSha256)
        string(JSON devour_windows_xray_runtime_sha256 GET "${xray_candidate_manifest_json}" executableSha256)
        set(DEVOUR_WINDOWS_XRAY_CONFIGURED 1)
        string(JSON xray_application_routing GET "${xray_candidate_manifest_json}" applicationRouting)
        if(xray_application_routing STREQUAL "XRAY_PROCESS_SPLIT_V1")
            set(DEVOUR_WINDOWS_XRAY_APPLICATION_SPLIT_CONFIGURED 1)
        endif()
    endif()
endif()
if(NOT DEVOUR_WINDOWS_XRAY_EXECUTABLE STREQUAL "" AND NOT DEVOUR_WINDOWS_XRAY_CONFIGURED)
    foreach(candidate_field IN ITEMS
            contract version tag sourceRepository sourceCommit sourceTree
            sourceDirectory sourceTreeDigest sourceTreeFiles
            upstreamGoModSha256 upstreamGoSumSha256 goVersion
            goExecutableSha256 goModBytes goModSha256 goSumBytes goSumSha256
            dependencyGrpcVersion dependencyCryptoVersion
            dependencyNetVersion dependencyTextVersion
            dependencyAmneziawgGoVersion amneziawgGoSourceTreeDigest amneziawgGoSourceTreeFiles
            goOpenPgpLinked reproducibilityVerified signature platform architecture
            executable executableBytes
            executableSha256 authenticode wintunVersion wintun wintunBytes
            wintunSha256 wintunSignerThumbprint license licenseFile
            licenseBytes licenseSha256 wintunLicenseFile wintunLicenseBytes
            wintunLicenseSha256 configTransport processContainment
            routingPolicy acceptance)
        string(JSON xray_candidate_${candidate_field}
            ERROR_VARIABLE xray_candidate_${candidate_field}_error
            GET "${xray_candidate_manifest_json}" "${candidate_field}")
        if(NOT xray_candidate_${candidate_field}_error STREQUAL "NOTFOUND")
            message(FATAL_ERROR
                "Invalid RXRY0004 field '${candidate_field}': ${xray_candidate_${candidate_field}_error}")
        endif()
    endforeach()
    foreach(evidence IN ITEMS goOpenPgpLinked reproducibilityVerified)
        string(JSON xray_evidence_type TYPE "${xray_candidate_manifest_json}" ${evidence})
        if(NOT xray_evidence_type STREQUAL "BOOLEAN")
            message(FATAL_ERROR "RXRY0004 field '${evidence}' must be boolean")
        endif()
    endforeach()
    if(NOT xray_candidate_contract STREQUAL "RXRY0004" OR
       NOT xray_candidate_version STREQUAL DEVOUR_XRAY_VERSION OR
       NOT xray_candidate_tag STREQUAL DEVOUR_XRAY_TAG OR
       NOT xray_candidate_sourceRepository STREQUAL DEVOUR_XRAY_REPOSITORY OR
       NOT xray_candidate_sourceCommit STREQUAL DEVOUR_XRAY_COMMIT OR
       NOT xray_candidate_sourceTree STREQUAL DEVOUR_XRAY_TREE OR
       NOT xray_candidate_sourceDirectory STREQUAL
           DEVOUR_XRAY_WINDOWS_SOURCE_DIRECTORY OR
       NOT xray_candidate_sourceTreeDigest STREQUAL
           DEVOUR_XRAY_WINDOWS_SOURCE_TREE_DIGEST OR
       NOT xray_candidate_sourceTreeFiles EQUAL
           DEVOUR_XRAY_WINDOWS_SOURCE_TREE_FILES OR
       NOT xray_candidate_upstreamGoModSha256 STREQUAL
           DEVOUR_XRAY_UPSTREAM_GO_MOD_SHA256 OR
       NOT xray_candidate_upstreamGoSumSha256 STREQUAL
           DEVOUR_XRAY_UPSTREAM_GO_SUM_SHA256 OR
       NOT xray_candidate_goVersion STREQUAL "go${DEVOUR_XRAY_GO_VERSION}" OR
       NOT xray_candidate_goExecutableSha256 STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_GO_EXECUTABLE_SHA256 OR
       NOT xray_candidate_goModBytes EQUAL
           DEVOUR_XRAY_WINDOWS_OVERLAY_GO_MOD_BYTES OR
       NOT xray_candidate_goModSha256 STREQUAL
           DEVOUR_XRAY_WINDOWS_OVERLAY_GO_MOD_SHA256 OR
       NOT xray_candidate_goSumBytes EQUAL
           DEVOUR_XRAY_WINDOWS_OVERLAY_GO_SUM_BYTES OR
       NOT xray_candidate_goSumSha256 STREQUAL
           DEVOUR_XRAY_WINDOWS_OVERLAY_GO_SUM_SHA256 OR
       NOT xray_candidate_dependencyGrpcVersion STREQUAL
           DEVOUR_XRAY_WINDOWS_GRPC_VERSION OR
       NOT xray_candidate_dependencyCryptoVersion STREQUAL
           DEVOUR_XRAY_WINDOWS_CRYPTO_VERSION OR
       NOT xray_candidate_dependencyNetVersion STREQUAL
           DEVOUR_XRAY_WINDOWS_NET_VERSION OR
       NOT xray_candidate_dependencyTextVersion STREQUAL
           DEVOUR_XRAY_WINDOWS_TEXT_VERSION OR
       NOT xray_candidate_dependencyAmneziawgGoVersion STREQUAL DEVOUR_XRAY_WINDOWS_AMNEZIAWG_GO_VERSION OR
       NOT xray_candidate_amneziawgGoSourceTreeDigest STREQUAL DEVOUR_XRAY_WINDOWS_AMNEZIAWG_GO_TREE_DIGEST OR
       NOT xray_candidate_amneziawgGoSourceTreeFiles EQUAL DEVOUR_XRAY_WINDOWS_AMNEZIAWG_GO_TREE_FILES OR
       xray_candidate_goOpenPgpLinked OR NOT xray_candidate_reproducibilityVerified OR
       NOT xray_candidate_signature STREQUAL
           "VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD" OR
       NOT xray_candidate_platform STREQUAL "windows" OR
       NOT xray_candidate_architecture STREQUAL "amd64" OR
       NOT xray_candidate_executable STREQUAL "xray.exe" OR
       NOT xray_candidate_executableSha256 STREQUAL
           DEVOUR_XRAY_WINDOWS_X64_EXECUTABLE_SHA256 OR
       NOT xray_candidate_authenticode STREQUAL "NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD" OR
       NOT xray_candidate_wintunVersion STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_VERSION OR
       NOT xray_candidate_wintun STREQUAL "wintun.dll" OR
       NOT xray_candidate_wintunSha256 STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_X64_WINTUN_SHA256 OR
       NOT xray_candidate_wintunSignerThumbprint STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_SIGNER_THUMBPRINT OR
       NOT xray_candidate_license STREQUAL DEVOUR_XRAY_LICENSE OR
       NOT xray_candidate_licenseFile STREQUAL "xray-license.txt" OR
       NOT xray_candidate_licenseSha256 STREQUAL DEVOUR_XRAY_LICENSE_SHA256 OR
       NOT xray_candidate_wintunLicenseFile STREQUAL "wintun-license.txt" OR
       NOT xray_candidate_wintunLicenseSha256 STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_LICENSE_SHA256 OR
       NOT xray_candidate_configTransport STREQUAL
           "INHERITED_LENGTH_FRAMED_STDIN_PIPE" OR
       NOT xray_candidate_processContainment STREQUAL
           "JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE" OR
       NOT xray_candidate_routingPolicy STREQUAL
           "UNDERLAY_BOUND_JOURNALED_IPHELPER_WFP" OR
       NOT xray_candidate_acceptance STREQUAL
           "ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED")
        message(FATAL_ERROR "RXRY0004 manifest does not match pinned Xray")
    endif()
    foreach(file_kind IN ITEMS executable wintun license wintunLicense)
        if(file_kind STREQUAL "executable")
            set(candidate_path "${DEVOUR_WINDOWS_XRAY_EXECUTABLE}")
            set(pinned_bytes "${DEVOUR_XRAY_WINDOWS_X64_EXECUTABLE_BYTES}")
            set(pinned_sha "${DEVOUR_XRAY_WINDOWS_X64_EXECUTABLE_SHA256}")
        elseif(file_kind STREQUAL "wintun")
            set(candidate_path "${DEVOUR_WINDOWS_XRAY_WINTUN}")
            set(pinned_bytes "${DEVOUR_AMNEZIAWG_WINDOWS_X64_WINTUN_BYTES}")
            set(pinned_sha "${DEVOUR_AMNEZIAWG_WINDOWS_X64_WINTUN_SHA256}")
        elseif(file_kind STREQUAL "license")
            set(candidate_path "${DEVOUR_WINDOWS_XRAY_LICENSE}")
            set(pinned_bytes "${DEVOUR_XRAY_LICENSE_BYTES}")
            set(pinned_sha "${DEVOUR_XRAY_LICENSE_SHA256}")
        else()
            set(candidate_path "${DEVOUR_WINDOWS_XRAY_WINTUN_LICENSE}")
            set(pinned_bytes
                "${DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_LICENSE_BYTES}")
            set(pinned_sha
                "${DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_LICENSE_SHA256}")
        endif()
        file(SIZE "${candidate_path}" actual_bytes)
        file(SHA256 "${candidate_path}" actual_sha)
        if(NOT actual_bytes EQUAL pinned_bytes OR
           NOT actual_sha STREQUAL pinned_sha OR
           NOT xray_candidate_${file_kind}Bytes EQUAL actual_bytes OR
           NOT xray_candidate_${file_kind}Sha256 STREQUAL actual_sha)
            message(FATAL_ERROR
                "RXRY0004 ${file_kind} failed exact byte/hash verification")
        endif()
    endforeach()
    set(DEVOUR_WINDOWS_XRAY_CONFIGURED 1)
    # The pre-item engine cannot enforce process routing safely. An optional
    # receipt field alone must never upgrade that exact old executable.
    string(JSON xray_application_routing ERROR_VARIABLE xray_application_routing_error
        GET "${xray_candidate_manifest_json}" applicationRouting)
    if(xray_application_routing_error STREQUAL "NOTFOUND" AND
       xray_application_routing STREQUAL "XRAY_PROCESS_SPLIT_V1" AND
       NOT xray_candidate_executableSha256 STREQUAL
           "027813f968352e1facc8ca9c317ff1e431a8f7515edee76e35e18642739c8a72")
        set(DEVOUR_WINDOWS_XRAY_APPLICATION_SPLIT_CONFIGURED 1)
    endif()
endif()

set(
    DEVOUR_LINUX_XRAY_EXECUTABLE
    ""
    CACHE FILEPATH
    "Pinned RXRL0002 Linux Xray candidate"
)
set(
    DEVOUR_LINUX_XRAY_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RXRL0002 Linux Xray candidate"
)
set(DEVOUR_LINUX_XRAY_CONFIGURED 0)
if((DEVOUR_LINUX_XRAY_EXECUTABLE STREQUAL "" AND
    NOT DEVOUR_LINUX_XRAY_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_LINUX_XRAY_EXECUTABLE STREQUAL "" AND
    DEVOUR_LINUX_XRAY_MANIFEST STREQUAL ""))
    message(FATAL_ERROR
        "Linux Xray executable and RXRL0002 manifest must be supplied together")
endif()
if(NOT DEVOUR_LINUX_XRAY_EXECUTABLE STREQUAL "")
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "The RXRL0002 candidate is Linux-only")
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        set(xray_linux_expected_architecture "amd64")
        set(xray_linux_expected_archive
            "${DEVOUR_XRAY_LINUX_AMD64_ARCHIVE}")
        set(xray_linux_expected_archive_bytes
            "${DEVOUR_XRAY_LINUX_AMD64_ARCHIVE_BYTES}")
        set(xray_linux_expected_archive_sha256
            "${DEVOUR_XRAY_LINUX_AMD64_ARCHIVE_SHA256}")
        set(xray_linux_expected_digest_bytes
            "${DEVOUR_XRAY_LINUX_AMD64_DIGEST_BYTES}")
        set(xray_linux_expected_digest_sha256
            "${DEVOUR_XRAY_LINUX_AMD64_DIGEST_SHA256}")
        set(xray_linux_expected_executable_bytes
            "${DEVOUR_XRAY_LINUX_AMD64_EXECUTABLE_BYTES}")
        set(xray_linux_expected_executable_sha256
            "${DEVOUR_XRAY_LINUX_AMD64_EXECUTABLE_SHA256}")
        set(xray_linux_expected_machine "3e00")
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
        set(xray_linux_expected_architecture "arm64")
        set(xray_linux_expected_archive
            "${DEVOUR_XRAY_LINUX_ARM64_ARCHIVE}")
        set(xray_linux_expected_archive_bytes
            "${DEVOUR_XRAY_LINUX_ARM64_ARCHIVE_BYTES}")
        set(xray_linux_expected_archive_sha256
            "${DEVOUR_XRAY_LINUX_ARM64_ARCHIVE_SHA256}")
        set(xray_linux_expected_digest_bytes
            "${DEVOUR_XRAY_LINUX_ARM64_DIGEST_BYTES}")
        set(xray_linux_expected_digest_sha256
            "${DEVOUR_XRAY_LINUX_ARM64_DIGEST_SHA256}")
        set(xray_linux_expected_executable_bytes
            "${DEVOUR_XRAY_LINUX_ARM64_EXECUTABLE_BYTES}")
        set(xray_linux_expected_executable_sha256
            "${DEVOUR_XRAY_LINUX_ARM64_EXECUTABLE_SHA256}")
        set(xray_linux_expected_machine "b700")
    else()
        message(FATAL_ERROR
            "RXRL0002 has no pinned artifact for ${CMAKE_SYSTEM_PROCESSOR}")
    endif()
    foreach(candidate_file IN ITEMS
            DEVOUR_LINUX_XRAY_EXECUTABLE
            DEVOUR_LINUX_XRAY_MANIFEST)
        if(NOT EXISTS "${${candidate_file}}" OR
           IS_DIRECTORY "${${candidate_file}}")
            message(FATAL_ERROR
                "${candidate_file} is not a file: '${${candidate_file}}'")
        endif()
    endforeach()
    get_filename_component(xray_linux_candidate_name
        "${DEVOUR_LINUX_XRAY_EXECUTABLE}" NAME)
    get_filename_component(xray_linux_manifest_name
        "${DEVOUR_LINUX_XRAY_MANIFEST}" NAME)
    get_filename_component(xray_linux_candidate_directory
        "${DEVOUR_LINUX_XRAY_EXECUTABLE}" DIRECTORY)
    if(NOT xray_linux_candidate_name STREQUAL "xray" OR
       NOT xray_linux_manifest_name STREQUAL "xray.manifest.json")
        message(FATAL_ERROR
            "RXRL0002 candidate must use exact executable/manifest names")
    endif()
    set(DEVOUR_LINUX_XRAY_ARCHIVE
        "${xray_linux_candidate_directory}/${xray_linux_expected_archive}")
    set(DEVOUR_LINUX_XRAY_DIGEST
        "${DEVOUR_LINUX_XRAY_ARCHIVE}.dgst")
    set(DEVOUR_LINUX_XRAY_SOURCE_ARCHIVE
        "${xray_linux_candidate_directory}/${DEVOUR_XRAY_SOURCE_ARCHIVE}")
    set(DEVOUR_LINUX_XRAY_GO_MOD
        "${xray_linux_candidate_directory}/go.mod")
    set(DEVOUR_LINUX_XRAY_GO_SUM
        "${xray_linux_candidate_directory}/go.sum")
    set(DEVOUR_LINUX_XRAY_LICENSE
        "${xray_linux_candidate_directory}/xray-license.txt")
    foreach(bundle_file IN ITEMS
            DEVOUR_LINUX_XRAY_ARCHIVE
            DEVOUR_LINUX_XRAY_DIGEST
            DEVOUR_LINUX_XRAY_SOURCE_ARCHIVE
            DEVOUR_LINUX_XRAY_GO_MOD
            DEVOUR_LINUX_XRAY_GO_SUM
            DEVOUR_LINUX_XRAY_LICENSE)
        if(NOT EXISTS "${${bundle_file}}" OR
           IS_DIRECTORY "${${bundle_file}}")
            message(FATAL_ERROR
                "RXRL0002 bundle is missing '${${bundle_file}}'")
        endif()
    endforeach()
    file(READ "${DEVOUR_LINUX_XRAY_MANIFEST}"
        xray_linux_manifest_json)
    foreach(candidate_field IN ITEMS
            contract version tag sourceRepository sourceCommit sourceTree
            sourceArchive sourceArchiveBytes sourceArchiveSha256
            upstreamGoModSha256 upstreamGoSumSha256 goVersion goImage
            goImageSha256 goMod goModBytes goModSha256 goSum goSumBytes
            goSumSha256 goOpenPgpLinked platform architecture archive archiveBytes archiveSha256
            digest digestBytes digestSha256 executable executableBytes
            executableSha256 signature license licenseFile licenseBytes
            licenseSha256 configTransport processContainment routingPolicy
            acceptance)
        string(JSON xray_linux_${candidate_field}
            ERROR_VARIABLE xray_linux_${candidate_field}_error
            GET "${xray_linux_manifest_json}" "${candidate_field}")
        if(NOT xray_linux_${candidate_field}_error STREQUAL "NOTFOUND")
            message(FATAL_ERROR
                "Invalid RXRL0002 field '${candidate_field}': ${xray_linux_${candidate_field}_error}")
        endif()
    endforeach()
    if(NOT xray_linux_contract STREQUAL "RXRL0002" OR
       NOT xray_linux_version STREQUAL DEVOUR_XRAY_VERSION OR
       NOT xray_linux_tag STREQUAL DEVOUR_XRAY_TAG OR
       NOT xray_linux_sourceRepository STREQUAL DEVOUR_XRAY_REPOSITORY OR
       NOT xray_linux_sourceCommit STREQUAL DEVOUR_XRAY_COMMIT OR
       NOT xray_linux_sourceTree STREQUAL DEVOUR_XRAY_TREE OR
       NOT xray_linux_sourceArchive STREQUAL DEVOUR_XRAY_SOURCE_ARCHIVE OR
       NOT xray_linux_sourceArchiveSha256 STREQUAL
           DEVOUR_XRAY_SOURCE_ARCHIVE_SHA256 OR
       NOT xray_linux_upstreamGoModSha256 STREQUAL
           DEVOUR_XRAY_UPSTREAM_GO_MOD_SHA256 OR
       NOT xray_linux_upstreamGoSumSha256 STREQUAL
           DEVOUR_XRAY_UPSTREAM_GO_SUM_SHA256 OR
       NOT xray_linux_goVersion STREQUAL "go${DEVOUR_XRAY_GO_VERSION}" OR
       NOT xray_linux_goImage STREQUAL DEVOUR_XRAY_GO_IMAGE OR
       NOT xray_linux_goImageSha256 STREQUAL
           DEVOUR_XRAY_GO_IMAGE_SHA256 OR
       NOT xray_linux_goMod STREQUAL "go.mod" OR
       NOT xray_linux_goModSha256 STREQUAL
           DEVOUR_XRAY_OVERLAY_GO_MOD_SHA256 OR
       NOT xray_linux_goSum STREQUAL "go.sum" OR
       NOT xray_linux_goSumSha256 STREQUAL
           DEVOUR_XRAY_OVERLAY_GO_SUM_SHA256 OR
       xray_linux_goOpenPgpLinked OR
       NOT xray_linux_platform STREQUAL "linux" OR
       NOT xray_linux_architecture STREQUAL
           xray_linux_expected_architecture OR
       NOT xray_linux_archive STREQUAL xray_linux_expected_archive OR
       NOT xray_linux_archiveSha256 STREQUAL
           xray_linux_expected_archive_sha256 OR
       NOT xray_linux_digest STREQUAL
           "${xray_linux_expected_archive}.dgst" OR
       NOT xray_linux_digestSha256 STREQUAL
           xray_linux_expected_digest_sha256 OR
       NOT xray_linux_executable STREQUAL "xray" OR
       NOT xray_linux_executableSha256 STREQUAL
           xray_linux_expected_executable_sha256 OR
       NOT xray_linux_signature STREQUAL
           "SOURCE_OVERLAY_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD" OR
       NOT xray_linux_license STREQUAL DEVOUR_XRAY_LICENSE OR
       NOT xray_linux_licenseFile STREQUAL "xray-license.txt" OR
       NOT xray_linux_licenseSha256 STREQUAL DEVOUR_XRAY_LICENSE_SHA256 OR
       NOT xray_linux_configTransport STREQUAL "SEALED_MEMFD_PROC_FD_3" OR
       NOT xray_linux_processContainment STREQUAL
           "SYSTEMD_CONTROL_GROUP_PDEATHSIG_PROCESS_GROUP" OR
       NOT xray_linux_routingPolicy STREQUAL
           "MARKED_SOCKET_NETLINK_RESOLVED_NFTABLES" OR
       NOT xray_linux_acceptance STREQUAL
           "ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED")
        message(FATAL_ERROR
            "RXRL0002 manifest does not match pinned Linux Xray")
    endif()
    file(SIZE "${DEVOUR_LINUX_XRAY_ARCHIVE}"
        xray_linux_archive_actual_bytes)
    file(SHA256 "${DEVOUR_LINUX_XRAY_ARCHIVE}"
        xray_linux_archive_actual_sha256)
    file(SIZE "${DEVOUR_LINUX_XRAY_DIGEST}"
        xray_linux_digest_actual_bytes)
    file(SHA256 "${DEVOUR_LINUX_XRAY_DIGEST}"
        xray_linux_digest_actual_sha256)
    file(SIZE "${DEVOUR_LINUX_XRAY_SOURCE_ARCHIVE}"
        xray_linux_source_archive_actual_bytes)
    file(SHA256 "${DEVOUR_LINUX_XRAY_SOURCE_ARCHIVE}"
        xray_linux_source_archive_actual_sha256)
    file(SIZE "${DEVOUR_LINUX_XRAY_GO_MOD}"
        xray_linux_go_mod_actual_bytes)
    file(SHA256 "${DEVOUR_LINUX_XRAY_GO_MOD}"
        xray_linux_go_mod_actual_sha256)
    file(SIZE "${DEVOUR_LINUX_XRAY_GO_SUM}"
        xray_linux_go_sum_actual_bytes)
    file(SHA256 "${DEVOUR_LINUX_XRAY_GO_SUM}"
        xray_linux_go_sum_actual_sha256)
    file(SIZE "${DEVOUR_LINUX_XRAY_EXECUTABLE}"
        xray_linux_executable_actual_bytes)
    file(SHA256 "${DEVOUR_LINUX_XRAY_EXECUTABLE}"
        xray_linux_executable_actual_sha256)
    file(SIZE "${DEVOUR_LINUX_XRAY_LICENSE}"
        xray_linux_license_actual_bytes)
    file(SHA256 "${DEVOUR_LINUX_XRAY_LICENSE}"
        xray_linux_license_actual_sha256)
    file(READ "${DEVOUR_LINUX_XRAY_EXECUTABLE}"
        xray_linux_elf_header LIMIT 20 HEX)
    string(SUBSTRING "${xray_linux_elf_header}" 0 12
        xray_linux_elf_identity)
    string(SUBSTRING "${xray_linux_elf_header}" 36 4
        xray_linux_elf_machine)
    if(NOT xray_linux_archiveBytes EQUAL
            xray_linux_archive_actual_bytes OR
       NOT xray_linux_archiveBytes EQUAL
            xray_linux_expected_archive_bytes OR
       NOT xray_linux_archiveSha256 STREQUAL
            xray_linux_archive_actual_sha256 OR
       NOT xray_linux_digestBytes EQUAL
            xray_linux_digest_actual_bytes OR
       NOT xray_linux_digestBytes EQUAL
            xray_linux_expected_digest_bytes OR
       NOT xray_linux_digestSha256 STREQUAL
            xray_linux_digest_actual_sha256 OR
       NOT xray_linux_sourceArchiveBytes EQUAL
            xray_linux_source_archive_actual_bytes OR
       NOT xray_linux_sourceArchiveBytes EQUAL
            DEVOUR_XRAY_SOURCE_ARCHIVE_BYTES OR
       NOT xray_linux_sourceArchiveSha256 STREQUAL
            xray_linux_source_archive_actual_sha256 OR
       NOT xray_linux_goModBytes EQUAL
            xray_linux_go_mod_actual_bytes OR
       NOT xray_linux_goModBytes EQUAL
            DEVOUR_XRAY_OVERLAY_GO_MOD_BYTES OR
       NOT xray_linux_goModSha256 STREQUAL
            xray_linux_go_mod_actual_sha256 OR
       NOT xray_linux_goSumBytes EQUAL
            xray_linux_go_sum_actual_bytes OR
       NOT xray_linux_goSumBytes EQUAL
            DEVOUR_XRAY_OVERLAY_GO_SUM_BYTES OR
       NOT xray_linux_goSumSha256 STREQUAL
            xray_linux_go_sum_actual_sha256 OR
       NOT xray_linux_executableBytes EQUAL
            xray_linux_executable_actual_bytes OR
       NOT xray_linux_executableBytes EQUAL
            xray_linux_expected_executable_bytes OR
       NOT xray_linux_executableSha256 STREQUAL
            xray_linux_executable_actual_sha256 OR
       NOT xray_linux_licenseBytes EQUAL
            xray_linux_license_actual_bytes OR
       NOT xray_linux_licenseBytes EQUAL DEVOUR_XRAY_LICENSE_BYTES OR
       NOT xray_linux_licenseSha256 STREQUAL
            xray_linux_license_actual_sha256 OR
       NOT xray_linux_elf_identity STREQUAL "7f454c460201" OR
       NOT xray_linux_elf_machine STREQUAL xray_linux_expected_machine)
        message(FATAL_ERROR
            "RXRL0002 bundle failed exact byte/hash/ELF verification")
    endif()
    file(READ "${DEVOUR_LINUX_XRAY_DIGEST}"
        xray_linux_digest_contents)
    string(FIND "${xray_linux_digest_contents}"
        "SHA2-256= ${xray_linux_expected_archive_sha256}"
        xray_linux_digest_match)
    if(xray_linux_digest_match LESS 0)
        message(FATAL_ERROR "RXRL0002 .dgst does not cover the archive pin")
    endif()
    set(DEVOUR_LINUX_XRAY_CONFIGURED 1)
endif()

set(
    DEVOUR_WINDOWS_OPENVPN_INSTALLER
    ""
    CACHE FILEPATH
    "Pinned ROVPN001 OpenVPN 2.7 Windows amd64 MSI candidate"
)
set(
    DEVOUR_WINDOWS_OPENVPN_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the ROVPN001 OpenVPN candidate"
)
set(DEVOUR_WINDOWS_OPENVPN_CONFIGURED 0)
if((DEVOUR_WINDOWS_OPENVPN_INSTALLER STREQUAL "" AND
    NOT DEVOUR_WINDOWS_OPENVPN_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_WINDOWS_OPENVPN_INSTALLER STREQUAL "" AND
    DEVOUR_WINDOWS_OPENVPN_MANIFEST STREQUAL ""))
    message(FATAL_ERROR
        "OpenVPN installer and ROVPN001 manifest must be supplied together")
endif()
if(NOT DEVOUR_WINDOWS_OPENVPN_INSTALLER STREQUAL "")
    if(NOT WIN32)
        message(FATAL_ERROR "The ROVPN001 candidate is Windows-only")
    endif()
    foreach(candidate_file IN ITEMS
            DEVOUR_WINDOWS_OPENVPN_INSTALLER
            DEVOUR_WINDOWS_OPENVPN_MANIFEST)
        if(NOT EXISTS "${${candidate_file}}" OR
           IS_DIRECTORY "${${candidate_file}}")
            message(FATAL_ERROR
                "${candidate_file} is not a file: '${${candidate_file}}'")
        endif()
    endforeach()
    get_filename_component(openvpn_candidate_name
        "${DEVOUR_WINDOWS_OPENVPN_INSTALLER}" NAME)
    get_filename_component(openvpn_manifest_name
        "${DEVOUR_WINDOWS_OPENVPN_MANIFEST}" NAME)
    get_filename_component(openvpn_candidate_directory
        "${DEVOUR_WINDOWS_OPENVPN_INSTALLER}" DIRECTORY)
    if(NOT openvpn_candidate_name STREQUAL
            DEVOUR_OPENVPN_WINDOWS_AMD64_MSI OR
       NOT openvpn_manifest_name STREQUAL "openvpn.manifest.json")
        message(FATAL_ERROR
            "ROVPN001 candidate must use exact installer/manifest names")
    endif()
    set(DEVOUR_WINDOWS_OPENVPN_LICENSE
        "${openvpn_candidate_directory}/openvpn-license.txt")
    if(NOT EXISTS "${DEVOUR_WINDOWS_OPENVPN_LICENSE}" OR
       IS_DIRECTORY "${DEVOUR_WINDOWS_OPENVPN_LICENSE}")
        message(FATAL_ERROR "ROVPN001 combined license is missing")
    endif()
    file(READ "${DEVOUR_WINDOWS_OPENVPN_MANIFEST}"
        openvpn_candidate_manifest_json)
    foreach(candidate_field IN ITEMS
            contract version tag sourceRepository sourceCommit sourceTree
            platform architecture installer installerBytes installerSha256
            installerSignerThumbprint installFeatures dcoVersion tapDriverVersion
            persistentAdapter license licenseFile licenseBytes licenseSha256
            configTransport processContainment routingPolicy acceptance)
        string(JSON openvpn_candidate_${candidate_field}
            ERROR_VARIABLE openvpn_candidate_${candidate_field}_error
            GET "${openvpn_candidate_manifest_json}" "${candidate_field}")
        if(NOT openvpn_candidate_${candidate_field}_error STREQUAL "NOTFOUND")
            message(FATAL_ERROR
                "Invalid ROVPN001 field '${candidate_field}': ${openvpn_candidate_${candidate_field}_error}")
        endif()
    endforeach()
    if(NOT openvpn_candidate_contract STREQUAL "ROVPN001" OR
       NOT openvpn_candidate_version STREQUAL DEVOUR_OPENVPN_VERSION OR
       NOT openvpn_candidate_tag STREQUAL DEVOUR_OPENVPN_TAG OR
       NOT openvpn_candidate_sourceRepository STREQUAL
           DEVOUR_OPENVPN_REPOSITORY OR
       NOT openvpn_candidate_sourceCommit STREQUAL DEVOUR_OPENVPN_COMMIT OR
       NOT openvpn_candidate_sourceTree STREQUAL DEVOUR_OPENVPN_TREE OR
       NOT openvpn_candidate_platform STREQUAL "windows" OR
       NOT openvpn_candidate_architecture STREQUAL "amd64" OR
       NOT openvpn_candidate_installer STREQUAL
           DEVOUR_OPENVPN_WINDOWS_AMD64_MSI OR
       NOT openvpn_candidate_installerBytes EQUAL
           DEVOUR_OPENVPN_WINDOWS_AMD64_MSI_BYTES OR
       NOT openvpn_candidate_installerSha256 STREQUAL
           DEVOUR_OPENVPN_WINDOWS_AMD64_MSI_SHA256 OR
       NOT openvpn_candidate_installerSignerThumbprint STREQUAL
           DEVOUR_OPENVPN_WINDOWS_SIGNER_THUMBPRINT OR
       NOT openvpn_candidate_installFeatures STREQUAL
           "OpenVPN,Drivers.OvpnDco,Drivers.TAPWindows6" OR
       NOT openvpn_candidate_dcoVersion STREQUAL
           DEVOUR_OPENVPN_WINDOWS_DCO_VERSION OR
       NOT openvpn_candidate_tapDriverVersion STREQUAL
           DEVOUR_OPENVPN_WINDOWS_TAP_DRIVER_VERSION OR
       NOT openvpn_candidate_persistentAdapter STREQUAL "DevourOpenVPN" OR
       NOT openvpn_candidate_license STREQUAL
           "GPL-2.0-with-OpenSSL-and-Apache-2.0-linking-exceptions" OR
       NOT openvpn_candidate_licenseFile STREQUAL "openvpn-license.txt" OR
       NOT openvpn_candidate_licenseBytes EQUAL DEVOUR_OPENVPN_LICENSE_BYTES OR
       NOT openvpn_candidate_licenseSha256 STREQUAL
           DEVOUR_OPENVPN_LICENSE_SHA256 OR
       NOT openvpn_candidate_configTransport STREQUAL
           "INHERITED_ANONYMOUS_STDIN_PIPE" OR
       NOT openvpn_candidate_processContainment STREQUAL
           "JOB_OBJECT_KILL_ON_CLOSE_GRACEFUL_SERVICE_EVENT" OR
       NOT openvpn_candidate_routingPolicy STREQUAL
           "NEGOTIATED_IPV4_ADOPTED_JOURNALED_IPHELPER_WFP" OR
       NOT openvpn_candidate_acceptance STREQUAL
           "ENGINE_INSTALLER_VERIFIED_NOT_LIVE_ACCEPTED")
        message(FATAL_ERROR "ROVPN001 manifest does not match pinned OpenVPN")
    endif()
    foreach(payload_name IN ITEMS
            "openvpn.exe" "libcrypto-3-x64.dll" "libssl-3-x64.dll"
            "libpkcs11-helper-1.dll" "vcruntime140.dll" "tapctl.exe")
        string(JSON payload_bytes ERROR_VARIABLE payload_bytes_error
            GET "${openvpn_candidate_manifest_json}"
            runtimePayload "${payload_name}" bytes)
        string(JSON payload_sha ERROR_VARIABLE payload_sha_error
            GET "${openvpn_candidate_manifest_json}"
            runtimePayload "${payload_name}" sha256)
        string(JSON payload_signer ERROR_VARIABLE payload_signer_error
            GET "${openvpn_candidate_manifest_json}"
            runtimePayload "${payload_name}" signerThumbprint)
        if(NOT payload_bytes_error STREQUAL "NOTFOUND" OR
           NOT payload_sha_error STREQUAL "NOTFOUND" OR
           NOT payload_signer_error STREQUAL "NOTFOUND")
            message(FATAL_ERROR
                "ROVPN001 runtimePayload entry '${payload_name}' is invalid")
        endif()
        if(payload_name STREQUAL "openvpn.exe")
            set(expected_bytes "${DEVOUR_OPENVPN_WINDOWS_EXECUTABLE_BYTES}")
            set(expected_sha "${DEVOUR_OPENVPN_WINDOWS_EXECUTABLE_SHA256}")
            set(expected_signer
                "${DEVOUR_OPENVPN_WINDOWS_SIGNER_THUMBPRINT}")
        elseif(payload_name STREQUAL "libcrypto-3-x64.dll")
            set(expected_bytes "${DEVOUR_OPENVPN_WINDOWS_LIBCRYPTO_BYTES}")
            set(expected_sha "${DEVOUR_OPENVPN_WINDOWS_LIBCRYPTO_SHA256}")
            set(expected_signer
                "${DEVOUR_OPENVPN_WINDOWS_SIGNER_THUMBPRINT}")
        elseif(payload_name STREQUAL "libssl-3-x64.dll")
            set(expected_bytes "${DEVOUR_OPENVPN_WINDOWS_LIBSSL_BYTES}")
            set(expected_sha "${DEVOUR_OPENVPN_WINDOWS_LIBSSL_SHA256}")
            set(expected_signer
                "${DEVOUR_OPENVPN_WINDOWS_SIGNER_THUMBPRINT}")
        elseif(payload_name STREQUAL "libpkcs11-helper-1.dll")
            set(expected_bytes "${DEVOUR_OPENVPN_WINDOWS_PKCS11_BYTES}")
            set(expected_sha "${DEVOUR_OPENVPN_WINDOWS_PKCS11_SHA256}")
            set(expected_signer
                "${DEVOUR_OPENVPN_WINDOWS_SIGNER_THUMBPRINT}")
        elseif(payload_name STREQUAL "vcruntime140.dll")
            set(expected_bytes "${DEVOUR_OPENVPN_WINDOWS_VCRUNTIME_BYTES}")
            set(expected_sha "${DEVOUR_OPENVPN_WINDOWS_VCRUNTIME_SHA256}")
            set(expected_signer
                "${DEVOUR_OPENVPN_WINDOWS_VCRUNTIME_SIGNER_THUMBPRINT}")
        else()
            set(expected_bytes "${DEVOUR_OPENVPN_WINDOWS_TAPCTL_BYTES}")
            set(expected_sha "${DEVOUR_OPENVPN_WINDOWS_TAPCTL_SHA256}")
            set(expected_signer
                "${DEVOUR_OPENVPN_WINDOWS_SIGNER_THUMBPRINT}")
        endif()
        if(NOT payload_bytes EQUAL expected_bytes OR
           NOT payload_sha STREQUAL expected_sha OR
           NOT payload_signer STREQUAL expected_signer)
            message(FATAL_ERROR
                "ROVPN001 runtimePayload '${payload_name}' does not match pins")
        endif()
    endforeach()
    file(SIZE "${DEVOUR_WINDOWS_OPENVPN_INSTALLER}"
        openvpn_installer_actual_bytes)
    file(SHA256 "${DEVOUR_WINDOWS_OPENVPN_INSTALLER}"
        openvpn_installer_actual_sha)
    file(SIZE "${DEVOUR_WINDOWS_OPENVPN_LICENSE}"
        openvpn_license_actual_bytes)
    file(SHA256 "${DEVOUR_WINDOWS_OPENVPN_LICENSE}"
        openvpn_license_actual_sha)
    if(NOT openvpn_installer_actual_bytes EQUAL
            DEVOUR_OPENVPN_WINDOWS_AMD64_MSI_BYTES OR
       NOT openvpn_installer_actual_sha STREQUAL
            DEVOUR_OPENVPN_WINDOWS_AMD64_MSI_SHA256 OR
       NOT openvpn_license_actual_bytes EQUAL DEVOUR_OPENVPN_LICENSE_BYTES OR
       NOT openvpn_license_actual_sha STREQUAL DEVOUR_OPENVPN_LICENSE_SHA256)
        message(FATAL_ERROR
            "ROVPN001 installer or license failed exact verification")
    endif()
    set(DEVOUR_WINDOWS_OPENVPN_CONFIGURED 1)
endif()

if(NOT DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE STREQUAL "")
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "The RAWGL001 candidate is Linux-only")
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        set(awg_linux_expected_architecture "amd64")
        set(awg_linux_expected_bytes
            "${DEVOUR_AMNEZIAWG_GO_LINUX_AMD64_BYTES}")
        set(awg_linux_expected_sha256
            "${DEVOUR_AMNEZIAWG_GO_LINUX_AMD64_SHA256}")
        set(awg_linux_expected_machine "3e00")
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
        set(awg_linux_expected_architecture "arm64")
        set(awg_linux_expected_bytes
            "${DEVOUR_AMNEZIAWG_GO_LINUX_ARM64_BYTES}")
        set(awg_linux_expected_sha256
            "${DEVOUR_AMNEZIAWG_GO_LINUX_ARM64_SHA256}")
        set(awg_linux_expected_machine "b700")
    else()
        message(FATAL_ERROR
            "RAWGL001 has no pin for '${CMAKE_SYSTEM_PROCESSOR}'")
    endif()
    foreach(candidate_file IN ITEMS
            DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE
            DEVOUR_LINUX_AMNEZIAWG_MANIFEST)
        if(NOT EXISTS "${${candidate_file}}" OR
           IS_DIRECTORY "${${candidate_file}}")
            message(FATAL_ERROR
                "${candidate_file} is not a file: '${${candidate_file}}'")
        endif()
    endforeach()
    get_filename_component(awg_linux_candidate_name
        "${DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE}" NAME)
    get_filename_component(awg_linux_manifest_name
        "${DEVOUR_LINUX_AMNEZIAWG_MANIFEST}" NAME)
    get_filename_component(awg_linux_candidate_directory
        "${DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE}" DIRECTORY)
    if(NOT awg_linux_candidate_name STREQUAL "amneziawg-go" OR
       NOT awg_linux_manifest_name STREQUAL
           "amneziawg-go.manifest.json")
        message(FATAL_ERROR
            "RAWGL001 candidate must use exact executable/manifest names")
    endif()
    set(DEVOUR_LINUX_AMNEZIAWG_SOURCE_ARCHIVE
        "${awg_linux_candidate_directory}/${DEVOUR_AMNEZIAWG_GO_SOURCE_ARCHIVE}")
    set(DEVOUR_LINUX_AMNEZIAWG_LICENSE
        "${awg_linux_candidate_directory}/LICENSE")
    set(DEVOUR_LINUX_AMNEZIAWG_GO_MOD
        "${awg_linux_candidate_directory}/go.mod")
    set(DEVOUR_LINUX_AMNEZIAWG_GO_SUM
        "${awg_linux_candidate_directory}/go.sum")
    foreach(bundle_file IN ITEMS
            DEVOUR_LINUX_AMNEZIAWG_SOURCE_ARCHIVE
            DEVOUR_LINUX_AMNEZIAWG_LICENSE
            DEVOUR_LINUX_AMNEZIAWG_GO_MOD
            DEVOUR_LINUX_AMNEZIAWG_GO_SUM)
        if(NOT EXISTS "${${bundle_file}}" OR
           IS_DIRECTORY "${${bundle_file}}")
            message(FATAL_ERROR
                "RAWGL001 bundle is missing '${${bundle_file}}'")
        endif()
    endforeach()
    file(READ "${DEVOUR_LINUX_AMNEZIAWG_MANIFEST}"
        awg_linux_manifest_json)
    foreach(candidate_field IN ITEMS
            contract version tag sourceRepository sourceCommit sourceTree
            sourceArchive sourceArchiveBytes sourceArchiveSha256
            goVersion goImage goImageSha256 buildFlags
            platform architecture executable executableBytes executableSha256
            signature license licenseFile licenseBytes licenseSha256
            goMod goModBytes goModSha256 goSum goSumBytes goSumSha256
            configTransport processContainment routingPolicy acceptance)
        string(JSON awg_linux_${candidate_field}
            ERROR_VARIABLE awg_linux_${candidate_field}_error
            GET "${awg_linux_manifest_json}" "${candidate_field}")
        if(NOT awg_linux_${candidate_field}_error STREQUAL "NOTFOUND")
            message(FATAL_ERROR
                "Invalid RAWGL001 field '${candidate_field}': ${awg_linux_${candidate_field}_error}")
        endif()
    endforeach()
    if(NOT awg_linux_contract STREQUAL "RAWGL001" OR
       NOT awg_linux_version STREQUAL DEVOUR_AMNEZIAWG_GO_VERSION OR
       NOT awg_linux_tag STREQUAL DEVOUR_AMNEZIAWG_GO_TAG OR
       NOT awg_linux_sourceRepository STREQUAL
           DEVOUR_AMNEZIAWG_GO_REPOSITORY OR
       NOT awg_linux_sourceCommit STREQUAL DEVOUR_AMNEZIAWG_GO_COMMIT OR
       NOT awg_linux_sourceTree STREQUAL DEVOUR_AMNEZIAWG_GO_TREE OR
       NOT awg_linux_sourceArchive STREQUAL
           DEVOUR_AMNEZIAWG_GO_SOURCE_ARCHIVE OR
       NOT awg_linux_sourceArchiveBytes EQUAL
           DEVOUR_AMNEZIAWG_GO_SOURCE_ARCHIVE_BYTES OR
       NOT awg_linux_sourceArchiveSha256 STREQUAL
           DEVOUR_AMNEZIAWG_GO_SOURCE_ARCHIVE_SHA256 OR
       NOT awg_linux_goVersion STREQUAL
           DEVOUR_AMNEZIAWG_GO_TOOLCHAIN_VERSION OR
       NOT awg_linux_goImage STREQUAL DEVOUR_AMNEZIAWG_GO_IMAGE OR
       NOT awg_linux_goImageSha256 STREQUAL
           DEVOUR_AMNEZIAWG_GO_IMAGE_SHA256 OR
       NOT awg_linux_buildFlags STREQUAL
           "CGO_ENABLED=0 GOOS=linux -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid=" OR
       NOT awg_linux_platform STREQUAL "linux" OR
       NOT awg_linux_architecture STREQUAL
           awg_linux_expected_architecture OR
       NOT awg_linux_executable STREQUAL "amneziawg-go" OR
       NOT awg_linux_executableBytes EQUAL awg_linux_expected_bytes OR
       NOT awg_linux_executableSha256 STREQUAL
           awg_linux_expected_sha256 OR
       NOT awg_linux_signature STREQUAL
           "SOURCE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD" OR
       NOT awg_linux_license STREQUAL DEVOUR_AMNEZIAWG_GO_LICENSE OR
       NOT awg_linux_licenseFile STREQUAL "LICENSE" OR
       NOT awg_linux_licenseBytes EQUAL
           DEVOUR_AMNEZIAWG_GO_LICENSE_BYTES OR
       NOT awg_linux_licenseSha256 STREQUAL
           DEVOUR_AMNEZIAWG_GO_LICENSE_SHA256 OR
       NOT awg_linux_goMod STREQUAL "go.mod" OR
       NOT awg_linux_goModBytes EQUAL DEVOUR_AMNEZIAWG_GO_MOD_BYTES OR
       NOT awg_linux_goModSha256 STREQUAL
           DEVOUR_AMNEZIAWG_GO_MOD_SHA256 OR
       NOT awg_linux_goSum STREQUAL "go.sum" OR
       NOT awg_linux_goSumBytes EQUAL DEVOUR_AMNEZIAWG_GO_SUM_BYTES OR
       NOT awg_linux_goSumSha256 STREQUAL
           DEVOUR_AMNEZIAWG_GO_SUM_SHA256 OR
       NOT awg_linux_configTransport STREQUAL
           "ROOT_OWNED_UNIX_UAPI_NO_SHELL" OR
       NOT awg_linux_processContainment STREQUAL
           "SYSTEMD_CONTROL_GROUP_PDEATHSIG_PROCESS_GROUP" OR
       NOT awg_linux_routingPolicy STREQUAL
           "MARKED_SOCKET_NETLINK_RESOLVED_NFTABLES" OR
       NOT awg_linux_acceptance STREQUAL
           "ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED")
        message(FATAL_ERROR
            "RAWGL001 manifest does not match pinned AmneziaWG")
    endif()
    foreach(exact_file IN ITEMS
            DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE
            DEVOUR_LINUX_AMNEZIAWG_SOURCE_ARCHIVE
            DEVOUR_LINUX_AMNEZIAWG_LICENSE
            DEVOUR_LINUX_AMNEZIAWG_GO_MOD
            DEVOUR_LINUX_AMNEZIAWG_GO_SUM)
        file(SIZE "${${exact_file}}" ${exact_file}_actual_bytes)
        file(SHA256 "${${exact_file}}" ${exact_file}_actual_sha256)
    endforeach()
    if(NOT DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE_actual_bytes EQUAL
            awg_linux_expected_bytes OR
       NOT DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE_actual_sha256 STREQUAL
            awg_linux_expected_sha256 OR
       NOT DEVOUR_LINUX_AMNEZIAWG_SOURCE_ARCHIVE_actual_bytes EQUAL
            DEVOUR_AMNEZIAWG_GO_SOURCE_ARCHIVE_BYTES OR
       NOT DEVOUR_LINUX_AMNEZIAWG_SOURCE_ARCHIVE_actual_sha256 STREQUAL
            DEVOUR_AMNEZIAWG_GO_SOURCE_ARCHIVE_SHA256 OR
       NOT DEVOUR_LINUX_AMNEZIAWG_LICENSE_actual_bytes EQUAL
            DEVOUR_AMNEZIAWG_GO_LICENSE_BYTES OR
       NOT DEVOUR_LINUX_AMNEZIAWG_LICENSE_actual_sha256 STREQUAL
            DEVOUR_AMNEZIAWG_GO_LICENSE_SHA256 OR
       NOT DEVOUR_LINUX_AMNEZIAWG_GO_MOD_actual_bytes EQUAL
            DEVOUR_AMNEZIAWG_GO_MOD_BYTES OR
       NOT DEVOUR_LINUX_AMNEZIAWG_GO_MOD_actual_sha256 STREQUAL
            DEVOUR_AMNEZIAWG_GO_MOD_SHA256 OR
       NOT DEVOUR_LINUX_AMNEZIAWG_GO_SUM_actual_bytes EQUAL
            DEVOUR_AMNEZIAWG_GO_SUM_BYTES OR
       NOT DEVOUR_LINUX_AMNEZIAWG_GO_SUM_actual_sha256 STREQUAL
            DEVOUR_AMNEZIAWG_GO_SUM_SHA256)
        message(FATAL_ERROR
            "RAWGL001 executable or provenance bundle failed exact verification")
    endif()
    file(READ "${DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE}"
        awg_linux_elf_header OFFSET 0 LIMIT 20 HEX)
    string(SUBSTRING "${awg_linux_elf_header}" 0 12
        awg_linux_elf_identity)
    string(SUBSTRING "${awg_linux_elf_header}" 36 4
        awg_linux_elf_machine)
    if(NOT awg_linux_elf_identity STREQUAL "7f454c460201" OR
       NOT awg_linux_elf_machine STREQUAL awg_linux_expected_machine)
        message(FATAL_ERROR
            "RAWGL001 executable is not the expected little-endian ELF64 machine")
    endif()
    set(DEVOUR_LINUX_AMNEZIAWG_CONFIGURED 1)
endif()

if(NOT DEVOUR_LINUX_OPENVPN_EXECUTABLE STREQUAL "")
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "The ROVPL001 candidate is Linux-only")
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        set(openvpn_linux_expected_architecture "amd64")
        set(openvpn_linux_expected_bytes
            "${DEVOUR_OPENVPN_LINUX_AMD64_EXECUTABLE_BYTES}")
        set(openvpn_linux_expected_sha256
            "${DEVOUR_OPENVPN_LINUX_AMD64_EXECUTABLE_SHA256}")
        set(openvpn_linux_expected_machine "3e00")
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
        set(openvpn_linux_expected_architecture "arm64")
        set(openvpn_linux_expected_bytes
            "${DEVOUR_OPENVPN_LINUX_ARM64_EXECUTABLE_BYTES}")
        set(openvpn_linux_expected_sha256
            "${DEVOUR_OPENVPN_LINUX_ARM64_EXECUTABLE_SHA256}")
        set(openvpn_linux_expected_machine "b700")
    else()
        message(FATAL_ERROR
            "ROVPL001 has no pin for '${CMAKE_SYSTEM_PROCESSOR}'")
    endif()
    foreach(candidate_file IN ITEMS
            DEVOUR_LINUX_OPENVPN_EXECUTABLE
            DEVOUR_LINUX_OPENVPN_MANIFEST)
        if(NOT EXISTS "${${candidate_file}}" OR
           IS_DIRECTORY "${${candidate_file}}")
            message(FATAL_ERROR
                "${candidate_file} is not a file: '${${candidate_file}}'")
        endif()
    endforeach()
    get_filename_component(openvpn_linux_candidate_name
        "${DEVOUR_LINUX_OPENVPN_EXECUTABLE}" NAME)
    get_filename_component(openvpn_linux_manifest_name
        "${DEVOUR_LINUX_OPENVPN_MANIFEST}" NAME)
    get_filename_component(openvpn_linux_candidate_directory
        "${DEVOUR_LINUX_OPENVPN_EXECUTABLE}" DIRECTORY)
    if(NOT openvpn_linux_candidate_name STREQUAL "openvpn" OR
       NOT openvpn_linux_manifest_name STREQUAL "openvpn.manifest.json")
        message(FATAL_ERROR
            "ROVPL001 candidate must use exact executable/manifest names")
    endif()
    set(DEVOUR_LINUX_OPENVPN_SOURCE_ARCHIVE
        "${openvpn_linux_candidate_directory}/openvpn-2.7.5.tar.gz")
    set(DEVOUR_LINUX_OPENVPN_SOURCE_SIGNATURE
        "${openvpn_linux_candidate_directory}/openvpn-2.7.5.tar.gz.asc")
    set(DEVOUR_LINUX_OPENVPN_SECURITY_KEY
        "${openvpn_linux_candidate_directory}/openvpn-security-key.asc")
    set(DEVOUR_LINUX_OPENVPN_OPENVPN_COPYING
        "${openvpn_linux_candidate_directory}/OPENVPN-COPYING")
    set(DEVOUR_LINUX_OPENVPN_OPENSSL_LICENSE
        "${openvpn_linux_candidate_directory}/OPENSSL-LICENSE.txt")
    set(DEVOUR_LINUX_OPENVPN_LIBCAP_LICENSE
        "${openvpn_linux_candidate_directory}/LIBCAP-NG-COPYING")
    set(DEVOUR_LINUX_OPENVPN_MUSL_LICENSE
        "${openvpn_linux_candidate_directory}/MUSL-COPYRIGHT")
    set(DEVOUR_LINUX_OPENVPN_GCC_COPYING
        "${openvpn_linux_candidate_directory}/GCC-COPYING3")
    set(DEVOUR_LINUX_OPENVPN_GCC_RUNTIME
        "${openvpn_linux_candidate_directory}/GCC-COPYING.RUNTIME")
    foreach(bundle_file IN ITEMS
            DEVOUR_LINUX_OPENVPN_SOURCE_ARCHIVE
            DEVOUR_LINUX_OPENVPN_SOURCE_SIGNATURE
            DEVOUR_LINUX_OPENVPN_SECURITY_KEY
            DEVOUR_LINUX_OPENVPN_OPENVPN_COPYING
            DEVOUR_LINUX_OPENVPN_OPENSSL_LICENSE
            DEVOUR_LINUX_OPENVPN_LIBCAP_LICENSE
            DEVOUR_LINUX_OPENVPN_MUSL_LICENSE
            DEVOUR_LINUX_OPENVPN_GCC_COPYING
            DEVOUR_LINUX_OPENVPN_GCC_RUNTIME)
        if(NOT EXISTS "${${bundle_file}}" OR
           IS_DIRECTORY "${${bundle_file}}")
            message(FATAL_ERROR
                "ROVPL001 bundle is missing '${${bundle_file}}'")
        endif()
    endforeach()
    file(READ "${DEVOUR_LINUX_OPENVPN_MANIFEST}"
        openvpn_linux_manifest_json)
    foreach(candidate_field IN ITEMS
            contract version tag sourceRepository sourceCommit sourceTree
            sourceArchive sourceArchiveBytes sourceArchiveSha256
            sourceSignature sourceSignatureBytes sourceSignatureSha256
            securityKeyFingerprint securityKeyFile securityKeyBytes
            securityKeySha256 buildImage buildImageSha256 buildPackages
            buildFlags platform architecture executable executableBytes
            executableSha256 signature linkage configTransport
            processContainment routingPolicy acceptance)
        string(JSON openvpn_linux_${candidate_field}
            ERROR_VARIABLE openvpn_linux_${candidate_field}_error
            GET "${openvpn_linux_manifest_json}" "${candidate_field}")
        if(NOT openvpn_linux_${candidate_field}_error STREQUAL "NOTFOUND")
            message(FATAL_ERROR
                "Invalid ROVPL001 field '${candidate_field}': ${openvpn_linux_${candidate_field}_error}")
        endif()
    endforeach()
    if(NOT openvpn_linux_contract STREQUAL "ROVPL001" OR
       NOT openvpn_linux_version STREQUAL DEVOUR_OPENVPN_VERSION OR
       NOT openvpn_linux_tag STREQUAL DEVOUR_OPENVPN_TAG OR
       NOT openvpn_linux_sourceRepository STREQUAL DEVOUR_OPENVPN_REPOSITORY OR
       NOT openvpn_linux_sourceCommit STREQUAL DEVOUR_OPENVPN_COMMIT OR
       NOT openvpn_linux_sourceTree STREQUAL DEVOUR_OPENVPN_TREE OR
       NOT openvpn_linux_sourceArchive STREQUAL
           DEVOUR_OPENVPN_LINUX_SOURCE_ARCHIVE OR
       NOT openvpn_linux_sourceArchiveBytes EQUAL
           DEVOUR_OPENVPN_LINUX_SOURCE_ARCHIVE_BYTES OR
       NOT openvpn_linux_sourceArchiveSha256 STREQUAL
           DEVOUR_OPENVPN_LINUX_SOURCE_ARCHIVE_SHA256 OR
       NOT openvpn_linux_sourceSignature STREQUAL
           "openvpn-2.7.5.tar.gz.asc" OR
       NOT openvpn_linux_sourceSignatureBytes EQUAL
           DEVOUR_OPENVPN_LINUX_SOURCE_SIGNATURE_BYTES OR
       NOT openvpn_linux_sourceSignatureSha256 STREQUAL
           DEVOUR_OPENVPN_LINUX_SOURCE_SIGNATURE_SHA256 OR
       NOT openvpn_linux_securityKeyFingerprint STREQUAL
           DEVOUR_OPENVPN_LINUX_SECURITY_KEY_FINGERPRINT OR
       NOT openvpn_linux_securityKeyFile STREQUAL
           "openvpn-security-key.asc" OR
       NOT openvpn_linux_securityKeyBytes EQUAL
           DEVOUR_OPENVPN_LINUX_SECURITY_KEY_BYTES OR
       NOT openvpn_linux_securityKeySha256 STREQUAL
           DEVOUR_OPENVPN_LINUX_SECURITY_KEY_SHA256 OR
       NOT openvpn_linux_buildImage STREQUAL
           "alpine@sha256:${DEVOUR_OPENVPN_LINUX_BUILD_IMAGE_SHA256}" OR
       NOT openvpn_linux_buildImageSha256 STREQUAL
           DEVOUR_OPENVPN_LINUX_BUILD_IMAGE_SHA256 OR
       NOT openvpn_linux_buildPackages STREQUAL
           "alpine=3.22.5 gcc=14.2.0-r6 musl=1.2.5-r12 openssl=3.5.7-r0 libcap-ng=0.8.5-r0" OR
       NOT openvpn_linux_buildFlags STREQUAL
           "--disable-shared --enable-static --disable-plugins --disable-pkcs11 --disable-lzo --disable-lz4 --disable-systemd --disable-dco LDFLAGS=-all-static" OR
       NOT openvpn_linux_platform STREQUAL "linux" OR
       NOT openvpn_linux_architecture STREQUAL
           openvpn_linux_expected_architecture OR
       NOT openvpn_linux_executable STREQUAL "openvpn" OR
       NOT openvpn_linux_executableBytes EQUAL
           openvpn_linux_expected_bytes OR
       NOT openvpn_linux_executableSha256 STREQUAL
           openvpn_linux_expected_sha256 OR
       NOT openvpn_linux_signature STREQUAL
           "UPSTREAM_GPG_SOURCE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD" OR
       NOT openvpn_linux_linkage STREQUAL "STATIC_MUSL_OPENSSL" OR
       NOT openvpn_linux_configTransport STREQUAL "SEALED_MEMFD_FD3" OR
       NOT openvpn_linux_processContainment STREQUAL
           "SYSTEMD_CONTROL_GROUP_PDEATHSIG_PROCESS_GROUP" OR
       NOT openvpn_linux_routingPolicy STREQUAL
           "OPENVPN_MARK_NETLINK_RESOLVED_NFTABLES" OR
       NOT openvpn_linux_acceptance STREQUAL
           "ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED")
        message(FATAL_ERROR
            "ROVPL001 manifest does not match pinned OpenVPN")
    endif()
    foreach(exact_file IN ITEMS
            DEVOUR_LINUX_OPENVPN_EXECUTABLE
            DEVOUR_LINUX_OPENVPN_SOURCE_ARCHIVE
            DEVOUR_LINUX_OPENVPN_SOURCE_SIGNATURE
            DEVOUR_LINUX_OPENVPN_SECURITY_KEY
            DEVOUR_LINUX_OPENVPN_OPENVPN_COPYING
            DEVOUR_LINUX_OPENVPN_OPENSSL_LICENSE
            DEVOUR_LINUX_OPENVPN_LIBCAP_LICENSE
            DEVOUR_LINUX_OPENVPN_MUSL_LICENSE
            DEVOUR_LINUX_OPENVPN_GCC_COPYING
            DEVOUR_LINUX_OPENVPN_GCC_RUNTIME)
        file(SIZE "${${exact_file}}" ${exact_file}_actual_bytes)
        file(SHA256 "${${exact_file}}" ${exact_file}_actual_sha256)
    endforeach()
    if(NOT DEVOUR_LINUX_OPENVPN_EXECUTABLE_actual_bytes EQUAL
            openvpn_linux_expected_bytes OR
       NOT DEVOUR_LINUX_OPENVPN_EXECUTABLE_actual_sha256 STREQUAL
            openvpn_linux_expected_sha256 OR
       NOT DEVOUR_LINUX_OPENVPN_SOURCE_ARCHIVE_actual_bytes EQUAL
            DEVOUR_OPENVPN_LINUX_SOURCE_ARCHIVE_BYTES OR
       NOT DEVOUR_LINUX_OPENVPN_SOURCE_ARCHIVE_actual_sha256 STREQUAL
            DEVOUR_OPENVPN_LINUX_SOURCE_ARCHIVE_SHA256 OR
       NOT DEVOUR_LINUX_OPENVPN_SOURCE_SIGNATURE_actual_bytes EQUAL
            DEVOUR_OPENVPN_LINUX_SOURCE_SIGNATURE_BYTES OR
       NOT DEVOUR_LINUX_OPENVPN_SOURCE_SIGNATURE_actual_sha256 STREQUAL
            DEVOUR_OPENVPN_LINUX_SOURCE_SIGNATURE_SHA256 OR
       NOT DEVOUR_LINUX_OPENVPN_SECURITY_KEY_actual_bytes EQUAL
            DEVOUR_OPENVPN_LINUX_SECURITY_KEY_BYTES OR
       NOT DEVOUR_LINUX_OPENVPN_SECURITY_KEY_actual_sha256 STREQUAL
            DEVOUR_OPENVPN_LINUX_SECURITY_KEY_SHA256 OR
       NOT DEVOUR_LINUX_OPENVPN_OPENVPN_COPYING_actual_bytes EQUAL
            DEVOUR_OPENVPN_LINUX_OPENVPN_COPYING_BYTES OR
       NOT DEVOUR_LINUX_OPENVPN_OPENVPN_COPYING_actual_sha256 STREQUAL
            DEVOUR_OPENVPN_LINUX_OPENVPN_COPYING_SHA256 OR
       NOT DEVOUR_LINUX_OPENVPN_OPENSSL_LICENSE_actual_bytes EQUAL
            DEVOUR_OPENVPN_LINUX_OPENSSL_LICENSE_BYTES OR
       NOT DEVOUR_LINUX_OPENVPN_OPENSSL_LICENSE_actual_sha256 STREQUAL
            DEVOUR_OPENVPN_LINUX_OPENSSL_LICENSE_SHA256 OR
       NOT DEVOUR_LINUX_OPENVPN_LIBCAP_LICENSE_actual_bytes EQUAL
            DEVOUR_OPENVPN_LINUX_LIBCAP_LICENSE_BYTES OR
       NOT DEVOUR_LINUX_OPENVPN_LIBCAP_LICENSE_actual_sha256 STREQUAL
            DEVOUR_OPENVPN_LINUX_LIBCAP_LICENSE_SHA256 OR
       NOT DEVOUR_LINUX_OPENVPN_MUSL_LICENSE_actual_bytes EQUAL
            DEVOUR_OPENVPN_LINUX_MUSL_LICENSE_BYTES OR
       NOT DEVOUR_LINUX_OPENVPN_MUSL_LICENSE_actual_sha256 STREQUAL
            DEVOUR_OPENVPN_LINUX_MUSL_LICENSE_SHA256 OR
       NOT DEVOUR_LINUX_OPENVPN_GCC_COPYING_actual_bytes EQUAL
            DEVOUR_OPENVPN_LINUX_GCC_COPYING_BYTES OR
       NOT DEVOUR_LINUX_OPENVPN_GCC_COPYING_actual_sha256 STREQUAL
            DEVOUR_OPENVPN_LINUX_GCC_COPYING_SHA256 OR
       NOT DEVOUR_LINUX_OPENVPN_GCC_RUNTIME_actual_bytes EQUAL
            DEVOUR_OPENVPN_LINUX_GCC_RUNTIME_BYTES OR
       NOT DEVOUR_LINUX_OPENVPN_GCC_RUNTIME_actual_sha256 STREQUAL
            DEVOUR_OPENVPN_LINUX_GCC_RUNTIME_SHA256)
        message(FATAL_ERROR
            "ROVPL001 executable or provenance bundle failed exact verification")
    endif()
    file(READ "${DEVOUR_LINUX_OPENVPN_EXECUTABLE}"
        openvpn_linux_elf_header OFFSET 0 LIMIT 20 HEX)
    string(SUBSTRING "${openvpn_linux_elf_header}" 0 12
        openvpn_linux_elf_identity)
    string(SUBSTRING "${openvpn_linux_elf_header}" 36 4
        openvpn_linux_elf_machine)
    if(NOT openvpn_linux_elf_identity STREQUAL "7f454c460201" OR
       NOT openvpn_linux_elf_machine STREQUAL
           openvpn_linux_expected_machine)
        message(FATAL_ERROR
            "ROVPL001 executable is not the expected little-endian ELF64 machine")
    endif()
    set(DEVOUR_LINUX_OPENVPN_CONFIGURED 1)
endif()

if(NOT DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY STREQUAL "")
    if(NOT WIN32)
        message(
            FATAL_ERROR
            "The RAWG0005 Windows tunnel candidate is Windows-only"
        )
    endif()
    foreach(candidate_file IN ITEMS
            DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY
            DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_MANIFEST)
        if(NOT EXISTS "${${candidate_file}}" OR
           IS_DIRECTORY "${${candidate_file}}")
            message(
                FATAL_ERROR
                "${candidate_file} is not a file: '${${candidate_file}}'"
            )
        endif()
    endforeach()
    get_filename_component(
        awg_candidate_library_name
        "${DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY}"
        NAME
    )
    if(NOT awg_candidate_library_name STREQUAL "tunnel.dll")
        message(
            FATAL_ERROR
            "RAWG0005 candidate library must be named tunnel.dll"
        )
    endif()
    get_filename_component(
        awg_candidate_directory
        "${DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY}"
        DIRECTORY
    )
    set(
        DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LIBRARY
        "${awg_candidate_directory}/wintun.dll"
    )
    set(
        DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LICENSE
        "${awg_candidate_directory}/wintun-license.txt"
    )
    set(DEVOUR_WINDOWS_AMNEZIAWG_GO_MOD
        "${awg_candidate_directory}/security.mod")
    set(DEVOUR_WINDOWS_AMNEZIAWG_GO_SUM
        "${awg_candidate_directory}/security.sum")
    foreach(bundle_file IN ITEMS
            DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LIBRARY
            DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LICENSE
            DEVOUR_WINDOWS_AMNEZIAWG_GO_MOD
            DEVOUR_WINDOWS_AMNEZIAWG_GO_SUM)
        if(NOT EXISTS "${${bundle_file}}" OR
           IS_DIRECTORY "${${bundle_file}}")
            message(
                FATAL_ERROR
                "RAWG0005 bundle is missing ${bundle_file}: '${${bundle_file}}'"
            )
        endif()
    endforeach()
    file(READ
        "${DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_MANIFEST}"
        awg_candidate_manifest_json)
    string(JSON awg_contract GET "${awg_candidate_manifest_json}" contract)
    if(awg_contract STREQUAL "RAWG0007")
        get_filename_component(awg_manifest_name "${DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_MANIFEST}" NAME)
        if(NOT awg_manifest_name STREQUAL "tunnel.manifest.json")
            message(FATAL_ERROR "RAWG0007 receipt must be named tunnel.manifest.json")
        endif()
        devour_verify_windows_engine_release_receipt("${awg_candidate_manifest_json}" RAWG0007)
        string(JSON awg_patch_record GET "${awg_candidate_manifest_json}" sourcePatchRecord)
        devour_verify_windows_engine_release_file("${awg_candidate_manifest_json}"
            "${CMAKE_CURRENT_SOURCE_DIR}/${awg_patch_record}" sourcePatchRecordBytes sourcePatchRecordSha256)
        set(awg_reviewed_overlay "${CMAKE_CURRENT_SOURCE_DIR}/packaging/amneziawg-windows-v3-security")
        devour_verify_windows_engine_release_file("${awg_candidate_manifest_json}"
            "${awg_reviewed_overlay}/security.mod" dependencyGoModBytes dependencyGoModSha256)
        devour_verify_windows_engine_release_file("${awg_candidate_manifest_json}"
            "${awg_reviewed_overlay}/security.sum" dependencyGoSumBytes dependencyGoSumSha256)
        devour_verify_windows_engine_release_file("${awg_candidate_manifest_json}"
            "${DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY}" bytes sha256)
        devour_verify_windows_engine_release_file("${awg_candidate_manifest_json}"
            "${DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LIBRARY}" wintunBytes wintunSha256)
        devour_verify_windows_engine_release_file("${awg_candidate_manifest_json}"
            "${DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LICENSE}" wintunLicenseBytes wintunLicenseSha256)
        devour_verify_windows_engine_release_file("${awg_candidate_manifest_json}"
            "${DEVOUR_WINDOWS_AMNEZIAWG_GO_MOD}" dependencyGoModBytes dependencyGoModSha256)
        devour_verify_windows_engine_release_file("${awg_candidate_manifest_json}"
            "${DEVOUR_WINDOWS_AMNEZIAWG_GO_SUM}" dependencyGoSumBytes dependencyGoSumSha256)
        string(JSON devour_windows_amneziawg_runtime_sha256 GET "${awg_candidate_manifest_json}" sha256)
        set(DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_CONFIGURED 1)
    endif()
endif()
if(NOT DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY STREQUAL "" AND NOT DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_CONFIGURED)
    foreach(candidate_field IN ITEMS
            contract version tag sourceRepository sourceCommit sourceTree
            sourceDirectory sourceTreeDigest sourceTreeFiles
            goVersion goExecutableSha256 dependencyGoMod dependencyGoModBytes
            dependencyGoModSha256 dependencyGoSum dependencyGoSumBytes
            dependencyGoSumSha256 dependencyCryptoVersion
            dependencySysVersion dependencyTextVersion goOpenPgpLinked
            signature authenticode platform architecture
            library bytes sha256 license
            wintunVersion wintunLibrary wintunBytes wintunSha256
            wintunSignerThumbprint wintunLicense wintunLicenseBytes
            wintunLicenseSha256 acceptance
            managedCapability managedAbiSize managedAbiVersion managedFirewallMode managedCapabilityWord managedNeutralUnderlay
            managedEntryPoint managedCapabilityEntryPoint legacyEntryPoint)
        string(
            JSON
            awg_candidate_${candidate_field}
            ERROR_VARIABLE awg_candidate_${candidate_field}_error
            GET
            "${awg_candidate_manifest_json}"
            "${candidate_field}"
        )
        if(NOT awg_candidate_${candidate_field}_error STREQUAL "NOTFOUND")
            message(
                FATAL_ERROR
                "Invalid RAWG0005 candidate manifest field '${candidate_field}': ${awg_candidate_${candidate_field}_error}"
            )
        endif()
    endforeach()
    set(awg_expected_signature "VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD")
    set(awg_expected_authenticode "NOT_SIGNED_SINGLE_OWNER_SOURCE_BUILD")
    if(NOT DEVOUR_WINDOWS_OWNER_SINGLE_ENGINE_BUILD)
        message(FATAL_ERROR "AWG V2 single owner build requires explicit DEVOUR_WINDOWS_OWNER_SINGLE_ENGINE_BUILD=ON")
    endif()
    string(JSON awg_openpgp_type TYPE "${awg_candidate_manifest_json}" goOpenPgpLinked)
    if(NOT awg_openpgp_type STREQUAL "NULL")
        message(FATAL_ERROR "AWG unaudited owner build must declare JSON null goOpenPgpLinked")
    endif()
    foreach(owner_field IN ITEMS reproducibility goOpenPgpAudit buildCount buildPriority buildParallelism goBuildCache goArchive goArchiveBytes goArchiveSha256 llvmMingwTreeDigest llvmMingwTreeFiles)
        string(JSON awg_owner_${owner_field} ERROR_VARIABLE awg_owner_error GET "${awg_candidate_manifest_json}" ${owner_field})
        if(NOT awg_owner_error STREQUAL "NOTFOUND")
            message(FATAL_ERROR "AWG owner build receipt is missing ${owner_field}")
        endif()
    endforeach()
    foreach(number_field IN ITEMS buildCount buildParallelism goArchiveBytes llvmMingwTreeFiles)
        string(JSON awg_owner_number_type TYPE "${awg_candidate_manifest_json}" "${number_field}")
        if(NOT awg_owner_number_type STREQUAL "NUMBER")
            message(FATAL_ERROR "AWG owner receipt ${number_field} must be numeric")
        endif()
    endforeach()
    if(NOT awg_owner_reproducibility STREQUAL "NOT_EXECUTED_OWNER_CPU_LIMIT" OR
       NOT awg_owner_goOpenPgpAudit STREQUAL "NOT_EXECUTED_OWNER_CPU_LIMIT" OR
       NOT awg_owner_buildCount STREQUAL "1" OR NOT awg_owner_buildParallelism STREQUAL "1" OR
       NOT awg_owner_buildPriority STREQUAL "High" OR
       NOT awg_owner_goBuildCache STREQUAL "REUSED_EXISTING_CACHE_NOT_CLEANED" OR
       NOT awg_owner_goArchive STREQUAL DEVOUR_AMNEZIAWG_WINDOWS_GO_ARCHIVE OR
       NOT awg_owner_goArchiveBytes STREQUAL DEVOUR_AMNEZIAWG_WINDOWS_GO_ARCHIVE_BYTES OR
       NOT awg_owner_goArchiveSha256 STREQUAL DEVOUR_AMNEZIAWG_WINDOWS_GO_SHA256 OR
       NOT awg_owner_llvmMingwTreeDigest STREQUAL DEVOUR_AMNEZIAWG_WINDOWS_LLVM_MINGW_TREE_DIGEST OR
       NOT awg_owner_llvmMingwTreeFiles STREQUAL DEVOUR_AMNEZIAWG_WINDOWS_LLVM_MINGW_TREE_FILES)
        message(FATAL_ERROR "AWG owner build receipt differs from exact pins")
    endif()
    foreach(patch_field IN ITEMS sourcePatchRecord sourcePatchRecordBytes sourcePatchRecordSha256)
        string(JSON awg_${patch_field} ERROR_VARIABLE awg_patch_error
            GET "${awg_candidate_manifest_json}" ${patch_field})
        if(NOT awg_patch_error STREQUAL "NOTFOUND")
            message(FATAL_ERROR "AWG source patch provenance is missing: ${patch_field}")
        endif()
    endforeach()
    if(NOT awg_sourcePatchRecord STREQUAL DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_PATCH_RECORD OR
       NOT awg_sourcePatchRecordBytes EQUAL DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_PATCH_RECORD_BYTES OR
       NOT awg_sourcePatchRecordSha256 STREQUAL DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_PATCH_RECORD_SHA256)
        message(FATAL_ERROR "AWG source patch provenance differs from exact pins")
    endif()
    set(awg_patch_path "${CMAKE_CURRENT_SOURCE_DIR}/${DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_PATCH_RECORD}")
    file(SIZE "${awg_patch_path}" awg_patch_bytes)
    file(SHA256 "${awg_patch_path}" awg_patch_sha256)
    if(NOT awg_patch_bytes EQUAL DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_PATCH_RECORD_BYTES OR
       NOT awg_patch_sha256 STREQUAL DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_PATCH_RECORD_SHA256)
        message(FATAL_ERROR "AWG source patch bytes differ from exact pins")
    endif()
    if(NOT awg_candidate_contract STREQUAL "RAWG0006" OR
       NOT awg_candidate_managedCapability STREQUAL "agent_managed_firewall_v1" OR
       NOT awg_candidate_managedAbiSize EQUAL 40 OR
       NOT awg_candidate_managedAbiVersion EQUAL 2 OR
       NOT awg_candidate_managedCapabilityWord STREQUAL "171798822913" OR
       NOT awg_candidate_managedNeutralUnderlay STREQUAL "AGENT_SELECTED_ROUTED_UNDERLAY_V2" OR
       NOT awg_candidate_managedFirewallMode EQUAL 1 OR
       NOT awg_candidate_managedEntryPoint STREQUAL "DevourAgentManagedAwgTunnelServiceV2" OR
       NOT awg_candidate_managedCapabilityEntryPoint STREQUAL "DevourAgentManagedAwgCapabilityV2" OR
       NOT awg_candidate_legacyEntryPoint STREQUAL "WireGuardTunnelService" OR
       NOT awg_candidate_version STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_VERSION OR
       NOT awg_candidate_tag STREQUAL DEVOUR_AMNEZIAWG_WINDOWS_TAG OR
       NOT awg_candidate_sourceRepository STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_REPOSITORY OR
       NOT awg_candidate_platform STREQUAL "windows" OR
       NOT awg_candidate_architecture STREQUAL "x64" OR
       NOT awg_candidate_sourceCommit STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_COMMIT OR
       NOT awg_candidate_sourceTree STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_TREE OR
       NOT awg_candidate_sourceDirectory STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_DIRECTORY OR
       NOT awg_candidate_sourceTreeDigest STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_TREE_DIGEST OR
       NOT awg_candidate_sourceTreeFiles EQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_SOURCE_TREE_FILES OR
       NOT awg_candidate_dependencyCryptoVersion STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_CRYPTO_VERSION OR
       NOT awg_candidate_dependencySysVersion STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_SYS_VERSION OR
       NOT awg_candidate_dependencyTextVersion STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_TEXT_VERSION OR
       NOT awg_candidate_signature STREQUAL
           awg_expected_signature OR
       NOT awg_candidate_authenticode STREQUAL
           awg_expected_authenticode OR
       NOT awg_candidate_license STREQUAL DEVOUR_AMNEZIAWG_WINDOWS_LICENSE OR
       NOT awg_candidate_goVersion STREQUAL
           "go${DEVOUR_AMNEZIAWG_WINDOWS_GO_VERSION}" OR
       NOT awg_candidate_goExecutableSha256 STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_GO_EXECUTABLE_SHA256 OR
       NOT awg_candidate_dependencyGoMod STREQUAL "security.mod" OR
       NOT awg_candidate_dependencyGoModBytes EQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_GO_MOD_BYTES OR
       NOT awg_candidate_dependencyGoModSha256 STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_GO_MOD_SHA256 OR
       NOT awg_candidate_dependencyGoSum STREQUAL "security.sum" OR
       NOT awg_candidate_dependencyGoSumBytes EQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_GO_SUM_BYTES OR
       NOT awg_candidate_dependencyGoSumSha256 STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_GO_SUM_SHA256 OR
       awg_candidate_goOpenPgpLinked OR
       NOT awg_candidate_library STREQUAL "tunnel.dll" OR
       NOT awg_candidate_bytes EQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_X64_TUNNEL_BYTES OR
       NOT awg_candidate_sha256 STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_X64_TUNNEL_SHA256 OR
       NOT awg_candidate_wintunVersion STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_VERSION OR
       NOT awg_candidate_wintunLibrary STREQUAL "wintun.dll" OR
       NOT awg_candidate_wintunSha256 STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_X64_WINTUN_SHA256 OR
       NOT awg_candidate_wintunSignerThumbprint STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_SIGNER_THUMBPRINT OR
       NOT awg_candidate_wintunLicense STREQUAL
           "wintun-license.txt" OR
       NOT awg_candidate_wintunLicenseSha256 STREQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_LICENSE_SHA256 OR
       NOT awg_candidate_acceptance STREQUAL
           "ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED")
        message(
            FATAL_ERROR
            "RAWG0005 candidate manifest identity does not match the pinned Windows engine bundle"
        )
    endif()
    file(SIZE
        "${DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY}"
        awg_candidate_actual_bytes)
    file(SHA256
        "${DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY}"
        awg_candidate_actual_sha256)
    if(NOT awg_candidate_bytes EQUAL awg_candidate_actual_bytes OR
       NOT awg_candidate_sha256 STREQUAL awg_candidate_actual_sha256)
        message(
            FATAL_ERROR
            "RAWG0005 tunnel artifact size or SHA-256 does not match its manifest"
        )
    endif()
    foreach(dependency_kind IN ITEMS GoMod GoSum)
        if(dependency_kind STREQUAL "GoMod")
            set(awg_candidate_dependency_path
                "${DEVOUR_WINDOWS_AMNEZIAWG_GO_MOD}")
        else()
            set(awg_candidate_dependency_path
                "${DEVOUR_WINDOWS_AMNEZIAWG_GO_SUM}")
        endif()
        file(SIZE "${awg_candidate_dependency_path}"
            awg_candidate_${dependency_kind}_actual_bytes)
        file(SHA256 "${awg_candidate_dependency_path}"
            awg_candidate_${dependency_kind}_actual_sha256)
        if(NOT awg_candidate_dependency${dependency_kind}Bytes EQUAL
               awg_candidate_${dependency_kind}_actual_bytes OR
           NOT awg_candidate_dependency${dependency_kind}Sha256 STREQUAL
               awg_candidate_${dependency_kind}_actual_sha256)
            message(FATAL_ERROR
                "RAWG0005 ${dependency_kind} overlay failed exact byte/hash verification")
        endif()
    endforeach()
    file(SIZE
        "${DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LIBRARY}"
        awg_candidate_wintun_actual_bytes)
    file(SHA256
        "${DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LIBRARY}"
        awg_candidate_wintun_actual_sha256)
    file(SIZE
        "${DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LICENSE}"
        awg_candidate_wintun_license_actual_bytes)
    file(SHA256
        "${DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LICENSE}"
        awg_candidate_wintun_license_actual_sha256)
    if(NOT awg_candidate_wintunBytes EQUAL
           awg_candidate_wintun_actual_bytes OR
       NOT awg_candidate_wintunBytes EQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_X64_WINTUN_BYTES OR
       NOT awg_candidate_wintunSha256 STREQUAL
           awg_candidate_wintun_actual_sha256 OR
       NOT awg_candidate_wintunLicenseBytes EQUAL
           awg_candidate_wintun_license_actual_bytes OR
       NOT awg_candidate_wintunLicenseBytes EQUAL
           DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_LICENSE_BYTES OR
       NOT awg_candidate_wintunLicenseSha256 STREQUAL
           awg_candidate_wintun_license_actual_sha256)
        message(
            FATAL_ERROR
            "RAWG0005 Wintun runtime or license does not match the pinned bundle"
        )
    endif()
    set(DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_CONFIGURED 1)
endif()
set(
    DEVOUR_PACKAGE_IDENTIFIER
    "app.devour.client"
    CACHE STRING
    "Reverse-DNS application identifier used by Android and Apple bundles"
)
if(NOT DEVOUR_PACKAGE_IDENTIFIER MATCHES
   "^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+$")
    message(
        FATAL_ERROR
        "DEVOUR_PACKAGE_IDENTIFIER must be a lowercase reverse-DNS identifier"
    )
endif()
set(
    DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP
    ""
    CACHE STRING
    "Signed Apple Keychain access group; empty keeps secure state app-local"
)
string(
    LENGTH
    "${DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP}"
    DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP_LENGTH
)
if(DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP_LENGTH GREATER 255 OR
   (NOT DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP STREQUAL "" AND
    NOT DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP MATCHES
        "^[A-Za-z0-9][A-Za-z0-9.-]*$"))
    message(
        FATAL_ERROR
        "DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP must be empty or a 1-255 character signed entitlement identifier"
    )
endif()
include(cmake/LinuxTunnelBackendGates.cmake)
include(cmake/AppleWireGuardExtension.cmake)
include(cmake/MobileOpenVpn3.cmake)
set(
    DEVOUR_ANDROID_MIN_SDK_VERSION
    "28"
    CACHE STRING
    "Minimum Android API level supported by the packaged application"
)
set(
    DEVOUR_ANDROID_TARGET_SDK_VERSION
    "36"
    CACHE STRING
    "Android API level used to compile and target the packaged application"
)
set(
    DEVOUR_ANDROID_ABI
    ""
    CACHE STRING
    "Single Android ABI packaged by this configured build"
)
set_property(
    CACHE DEVOUR_ANDROID_ABI
    PROPERTY STRINGS "" arm64-v8a x86_64
)
set(
    DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY
    ""
    CACHE FILEPATH
    "Verified RBWG0001 c-shared runtime to package for WireGuard"
)
set(
    DEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RBWG0001 c-shared candidate"
)
set(DEVOUR_ANDROID_WIREGUARD_CANDIDATE_CONFIGURED 0)
if((DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY STREQUAL "" AND
    NOT DEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY STREQUAL "" AND
    DEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST STREQUAL ""))
    message(
        FATAL_ERROR
        "Android WireGuard candidate library and manifest must be supplied together"
    )
endif()
if(NOT DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY STREQUAL "")
    if(NOT ANDROID)
        message(
            FATAL_ERROR
            "Android WireGuard candidates may only be consumed by an Android target"
        )
    endif()
    foreach(candidate_file IN ITEMS
            DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY
            DEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST)
        if(NOT EXISTS "${${candidate_file}}" OR
           IS_DIRECTORY "${${candidate_file}}")
            message(
                FATAL_ERROR
                "${candidate_file} is not a file: '${${candidate_file}}'"
            )
        endif()
    endforeach()
    get_filename_component(
        candidate_library_name
        "${DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY}"
        NAME
    )
    if(NOT candidate_library_name STREQUAL "libdevour-wg-go.so")
        message(
            FATAL_ERROR
            "RBWG0001 candidate library must be named libdevour-wg-go.so"
        )
    endif()
    file(READ
        "${DEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST}"
        candidate_manifest_json)
    foreach(candidate_field IN ITEMS
            contract abi apiLevel wireguardGoCommit goVersion
            goExecutableSha256 dependencyGoModSha256
            dependencyGoSumSha256 goOpenPgpLinked ndkRevision
            library bytes sha256 acceptance)
        string(
            JSON
            candidate_${candidate_field}
            ERROR_VARIABLE candidate_${candidate_field}_error
            GET
            "${candidate_manifest_json}"
            "${candidate_field}"
        )
        if(NOT candidate_${candidate_field}_error STREQUAL "NOTFOUND")
            message(
                FATAL_ERROR
                "Invalid RBWG0001 candidate manifest field '${candidate_field}': ${candidate_${candidate_field}_error}"
            )
        endif()
    endforeach()
    if(NOT candidate_contract STREQUAL "RBWG0001" OR
       NOT candidate_abi STREQUAL DEVOUR_ANDROID_ABI OR
       NOT candidate_apiLevel EQUAL DEVOUR_ANDROID_MIN_SDK_VERSION OR
       NOT candidate_wireguardGoCommit STREQUAL
           DEVOUR_WIREGUARD_GO_MODULE_REVISION OR
       NOT candidate_goVersion STREQUAL "go1.25.13" OR
       NOT candidate_goExecutableSha256 STREQUAL
           "3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6" OR
       NOT candidate_dependencyGoModSha256 STREQUAL
           DEVOUR_WIREGUARD_ANDROID_GO_MOD_SHA256 OR
       NOT candidate_dependencyGoSumSha256 STREQUAL
           DEVOUR_WIREGUARD_ANDROID_GO_SUM_SHA256 OR
       candidate_goOpenPgpLinked OR
       NOT candidate_ndkRevision STREQUAL "27.2.12479018" OR
       NOT candidate_library STREQUAL candidate_library_name OR
       NOT candidate_acceptance STREQUAL
           "CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED")
        message(
            FATAL_ERROR
            "RBWG0001 candidate manifest identity does not match the Android target"
        )
    endif()
    file(SIZE
        "${DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY}"
        candidate_actual_bytes)
    file(SHA256
        "${DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY}"
        candidate_actual_sha256)
    if(NOT candidate_bytes EQUAL candidate_actual_bytes OR
       NOT candidate_sha256 STREQUAL candidate_actual_sha256)
        message(
            FATAL_ERROR
            "RBWG0001 candidate artifact size or SHA-256 does not match its manifest"
        )
    endif()
    set(DEVOUR_ANDROID_WIREGUARD_CANDIDATE_CONFIGURED 1)
endif()
set(
    DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY
    ""
    CACHE FILEPATH
    "Verified RBAWG001 c-shared runtime to package for AmneziaWG"
)
set(
    DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RBAWG001 c-shared runtime"
)
set(DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_CONFIGURED 0)
if((DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY STREQUAL "" AND
    NOT DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY STREQUAL "" AND
    DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST STREQUAL ""))
    message(
        FATAL_ERROR
        "Android AmneziaWG candidate library and manifest must be supplied together"
    )
endif()
if(NOT DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY STREQUAL "")
    if(NOT ANDROID)
        message(
            FATAL_ERROR
            "Android AmneziaWG candidates may only be consumed by an Android target"
        )
    endif()
    foreach(awg_android_candidate_file IN ITEMS
            DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY
            DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST)
        if(NOT EXISTS "${${awg_android_candidate_file}}" OR
           IS_DIRECTORY "${${awg_android_candidate_file}}")
            message(
                FATAL_ERROR
                "${awg_android_candidate_file} is not a file: '${${awg_android_candidate_file}}'"
            )
        endif()
    endforeach()
    get_filename_component(
        awg_android_candidate_library_name
        "${DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY}"
        NAME
    )
    if(NOT awg_android_candidate_library_name STREQUAL
       "libdevour-awg-go.so")
        message(
            FATAL_ERROR
            "RBAWG001 candidate library must be named libdevour-awg-go.so"
        )
    endif()
    file(READ
        "${DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST}"
        awg_android_candidate_manifest_json)
    foreach(awg_android_candidate_field IN ITEMS
            contract abi apiLevel amneziaWgVersion amneziaWgTag
            amneziaWgCommit amneziaWgTree goVersion goExecutableSha256
            dependencyGoModSha256 dependencyGoSumSha256 goOpenPgpLinked
            ndkRevision
            library bytes sha256 acceptance)
        string(
            JSON
            awg_android_candidate_${awg_android_candidate_field}
            ERROR_VARIABLE
                awg_android_candidate_${awg_android_candidate_field}_error
            GET
            "${awg_android_candidate_manifest_json}"
            "${awg_android_candidate_field}"
        )
        if(NOT
           awg_android_candidate_${awg_android_candidate_field}_error
           STREQUAL "NOTFOUND")
            message(
                FATAL_ERROR
                "Invalid RBAWG001 candidate manifest field '${awg_android_candidate_field}': ${awg_android_candidate_${awg_android_candidate_field}_error}"
            )
        endif()
    endforeach()
    if(NOT awg_android_candidate_contract STREQUAL "RBAWG001" OR
       NOT awg_android_candidate_abi STREQUAL DEVOUR_ANDROID_ABI OR
       NOT awg_android_candidate_apiLevel EQUAL
           DEVOUR_ANDROID_MIN_SDK_VERSION OR
       NOT awg_android_candidate_amneziaWgVersion STREQUAL
           "3.0.20260805" OR
       NOT awg_android_candidate_amneziaWgTag STREQUAL
           "v3.0.20260805" OR
       NOT awg_android_candidate_amneziaWgCommit STREQUAL
           "08d68cdae27762c3e07f36bbb12d2bad32f81926" OR
       NOT awg_android_candidate_amneziaWgTree STREQUAL
           "5e8fb58678fb72d3a7c3c3a6f4f99503dfb578bd" OR
       NOT awg_android_candidate_goVersion STREQUAL "go1.25.13" OR
       NOT awg_android_candidate_goExecutableSha256 STREQUAL
           "3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6" OR
       NOT awg_android_candidate_dependencyGoModSha256 STREQUAL
           DEVOUR_ANDROID_AMNEZIAWG_SECURITY_GO_MOD_SHA256 OR
       NOT awg_android_candidate_dependencyGoSumSha256 STREQUAL
           DEVOUR_ANDROID_AMNEZIAWG_SECURITY_GO_SUM_SHA256 OR
       awg_android_candidate_goOpenPgpLinked OR
       NOT awg_android_candidate_ndkRevision STREQUAL "27.2.12479018" OR
       NOT awg_android_candidate_library STREQUAL
           awg_android_candidate_library_name OR
       NOT awg_android_candidate_acceptance STREQUAL
           "CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED")
        message(
            FATAL_ERROR
            "RBAWG001 candidate manifest identity does not match the Android target"
        )
    endif()
    file(SIZE
        "${DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY}"
        awg_android_candidate_actual_bytes)
    file(SHA256
        "${DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY}"
        awg_android_candidate_actual_sha256)
    if(NOT awg_android_candidate_bytes EQUAL
           awg_android_candidate_actual_bytes OR
       NOT awg_android_candidate_sha256 STREQUAL
           awg_android_candidate_actual_sha256)
        message(
            FATAL_ERROR
            "RBAWG001 candidate artifact size or SHA-256 does not match its manifest"
        )
    endif()
    set(DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_CONFIGURED 1)
endif()
set(
    DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY
    ""
    CACHE FILEPATH
    "Verified RBSE0001 c-shared runtime for Xray/Reality and Hysteria2"
)
set(
    DEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RBSE0001 c-shared runtime"
)
set(DEVOUR_ANDROID_SING_BOX_CANDIDATE_CONFIGURED 0)
if((DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY STREQUAL "" AND
    NOT DEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST STREQUAL "") OR
   (NOT DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY STREQUAL "" AND
    DEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST STREQUAL ""))
    message(
        FATAL_ERROR
        "Android sing-box candidate library and manifest must be supplied together"
    )
endif()
if(NOT DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY STREQUAL "")
    if(NOT ANDROID)
        message(
            FATAL_ERROR
            "Android sing-box candidates may only be consumed by an Android target"
        )
    endif()
    foreach(sing_box_candidate_file IN ITEMS
            DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY
            DEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST)
        if(NOT EXISTS "${${sing_box_candidate_file}}" OR
           IS_DIRECTORY "${${sing_box_candidate_file}}")
            message(
                FATAL_ERROR
                "${sing_box_candidate_file} is not a file: '${${sing_box_candidate_file}}'"
            )
        endif()
    endforeach()
    get_filename_component(
        sing_box_candidate_library_name
        "${DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY}"
        NAME
    )
    get_filename_component(
        sing_box_candidate_directory
        "${DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY}"
        DIRECTORY
    )
    if(NOT sing_box_candidate_library_name STREQUAL
       "libdevour-sing-box.so")
        message(
            FATAL_ERROR
            "RBSE0001 candidate library must be named libdevour-sing-box.so"
        )
    endif()
    set(DEVOUR_ANDROID_SING_BOX_LICENSE
        "${sing_box_candidate_directory}/sing-box-license.txt")
    if(NOT EXISTS "${DEVOUR_ANDROID_SING_BOX_LICENSE}" OR
       IS_DIRECTORY "${DEVOUR_ANDROID_SING_BOX_LICENSE}")
        message(FATAL_ERROR "RBSE0001 sing-box license is missing")
    endif()
    file(READ
        "${DEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST}"
        sing_box_candidate_manifest_json)
    foreach(sing_box_candidate_field IN ITEMS
            contract abi apiLevel singBoxVersion singBoxTag singBoxCommit
            singBoxTree goVersion goExecutableSha256 dependencyGoModSha256
            dependencyGoSumSha256 goOpenPgpLinked ndkRevision buildTags
            configurationTransport certificatePin sourcePatchSha256
            platformProtectPatchSha256 license
            licenseFile licenseBytes licenseSha256 library bytes sha256
            acceptance)
        string(
            JSON
            sing_box_candidate_${sing_box_candidate_field}
            ERROR_VARIABLE sing_box_candidate_${sing_box_candidate_field}_error
            GET
            "${sing_box_candidate_manifest_json}"
            "${sing_box_candidate_field}"
        )
        if(NOT sing_box_candidate_${sing_box_candidate_field}_error
           STREQUAL "NOTFOUND")
            message(
                FATAL_ERROR
                "Invalid RBSE0001 candidate field '${sing_box_candidate_field}': ${sing_box_candidate_${sing_box_candidate_field}_error}"
            )
        endif()
    endforeach()
    if(NOT sing_box_candidate_contract STREQUAL "RBSE0001" OR
       NOT sing_box_candidate_abi STREQUAL DEVOUR_ANDROID_ABI OR
       NOT sing_box_candidate_apiLevel EQUAL
           DEVOUR_ANDROID_MIN_SDK_VERSION OR
       NOT sing_box_candidate_singBoxVersion STREQUAL
           DEVOUR_SING_BOX_VERSION OR
       NOT sing_box_candidate_singBoxTag STREQUAL DEVOUR_SING_BOX_TAG OR
       NOT sing_box_candidate_singBoxCommit STREQUAL
           DEVOUR_SING_BOX_COMMIT OR
       NOT sing_box_candidate_singBoxTree STREQUAL DEVOUR_SING_BOX_TREE OR
       NOT sing_box_candidate_goVersion STREQUAL
           "go${DEVOUR_SING_BOX_GO_VERSION}" OR
       NOT sing_box_candidate_goExecutableSha256 STREQUAL
           "3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6" OR
       NOT sing_box_candidate_dependencyGoModSha256 STREQUAL
           DEVOUR_ANDROID_SING_BOX_SECURITY_GO_MOD_SHA256 OR
       NOT sing_box_candidate_dependencyGoSumSha256 STREQUAL
           DEVOUR_ANDROID_SING_BOX_SECURITY_GO_SUM_SHA256 OR
       sing_box_candidate_goOpenPgpLinked OR
       NOT sing_box_candidate_ndkRevision STREQUAL "27.2.12479018" OR
       NOT sing_box_candidate_buildTags STREQUAL "with_gvisor,with_quic,with_utls" OR
       NOT sing_box_candidate_configurationTransport STREQUAL
           "TYPED_CBOR_NO_JSON_NO_LOCAL_PROXY" OR
       NOT sing_box_candidate_certificatePin STREQUAL "LEAF_DER_SHA256" OR
       NOT sing_box_candidate_sourcePatchSha256 STREQUAL
           DEVOUR_SING_BOX_SOURCE_PATCH_SHA256 OR
       NOT sing_box_candidate_platformProtectPatchSha256 STREQUAL
           DEVOUR_SING_BOX_PLATFORM_PROTECT_PATCH_SHA256 OR
       NOT sing_box_candidate_license STREQUAL DEVOUR_SING_BOX_LICENSE OR
       NOT sing_box_candidate_licenseFile STREQUAL
           "sing-box-license.txt" OR
       NOT sing_box_candidate_library STREQUAL
           sing_box_candidate_library_name OR
       NOT sing_box_candidate_acceptance STREQUAL
           "CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED")
        message(
            FATAL_ERROR
            "RBSE0001 manifest identity does not match the Android target"
        )
    endif()
    file(SIZE "${DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY}"
        sing_box_candidate_actual_bytes)
    file(SHA256 "${DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY}"
        sing_box_candidate_actual_sha256)
    file(SIZE "${DEVOUR_ANDROID_SING_BOX_LICENSE}"
        sing_box_license_actual_bytes)
    file(SHA256 "${DEVOUR_ANDROID_SING_BOX_LICENSE}"
        sing_box_license_actual_sha256)
    if(NOT sing_box_candidate_bytes EQUAL
           sing_box_candidate_actual_bytes OR
       NOT sing_box_candidate_sha256 STREQUAL
           sing_box_candidate_actual_sha256 OR
       NOT sing_box_candidate_licenseBytes EQUAL
           sing_box_license_actual_bytes OR
       NOT sing_box_candidate_licenseBytes EQUAL
           DEVOUR_SING_BOX_LICENSE_BYTES OR
       NOT sing_box_candidate_licenseSha256 STREQUAL
           sing_box_license_actual_sha256 OR
       NOT sing_box_candidate_licenseSha256 STREQUAL
           DEVOUR_SING_BOX_LICENSE_SHA256)
        message(
            FATAL_ERROR
            "RBSE0001 candidate artifact or license hash does not match"
        )
    endif()
    set(DEVOUR_ANDROID_SING_BOX_CANDIDATE_CONFIGURED 1)
endif()
if(ANDROID)
    if(NOT DEVOUR_ANDROID_ABI STREQUAL "arm64-v8a" AND
       NOT DEVOUR_ANDROID_ABI STREQUAL "x86_64")
        message(
            FATAL_ERROR
            "DEVOUR_ANDROID_ABI must be arm64-v8a or x86_64 for a Devour Android build"
        )
    endif()
    if(DEFINED CMAKE_ANDROID_ARCH_ABI AND
       NOT CMAKE_ANDROID_ARCH_ABI STREQUAL "" AND
       NOT CMAKE_ANDROID_ARCH_ABI STREQUAL DEVOUR_ANDROID_ABI)
        message(
            FATAL_ERROR
            "Qt/NDK toolchain ABI '${CMAKE_ANDROID_ARCH_ABI}' does not match "
            "DEVOUR_ANDROID_ABI '${DEVOUR_ANDROID_ABI}'"
        )
    endif()
    if(DEVOUR_ANDROID_MIN_SDK_VERSION LESS 28 OR
       DEVOUR_ANDROID_TARGET_SDK_VERSION LESS
           DEVOUR_ANDROID_MIN_SDK_VERSION)
        message(
            FATAL_ERROR
            "Android SDK contract requires min API >= 28 and target API >= min API"
        )
    endif()
endif()
if((IOS OR CMAKE_SYSTEM_NAME STREQUAL "iOS") AND
   (NOT DEFINED CMAKE_OSX_DEPLOYMENT_TARGET OR
    CMAKE_OSX_DEPLOYMENT_TARGET VERSION_LESS "17.0"))
    message(
        FATAL_ERROR
        "Devour iOS builds require CMAKE_OSX_DEPLOYMENT_TARGET >= 17.0"
    )
endif()
math(
    EXPR
    DEVOUR_PACKAGE_VERSION_CODE
    "${PROJECT_VERSION_MAJOR} * 1000000 + ${PROJECT_VERSION_MINOR} * 1000 + ${PROJECT_VERSION_PATCH}"
)
if(DEVOUR_TARGET_MOBILE AND DEVOUR_BUILD_TESTS)
    message(
        FATAL_ERROR
        "DEVOUR_BUILD_TESTS is a host-test switch and must be OFF for Android/iOS; mobile device acceptance uses a separate platform harness"
    )
endif()
option(
    DEVOUR_ENABLE_CLIENT_LIFECYCLE
    "Enable the production Client API/profile lifecycle composition"
    OFF
)
option(
    DEVOUR_ENABLE_WINDOWS_AGENT_IPC
    "Enable the pinned Windows named-pipe client for the privileged agent"
    OFF
)
# API locations come only from a v2 access key and authenticated cached policy.
# Clear obsolete cache entries when upgrading an existing build directory.
unset(DEVOUR_CLIENT_API_BASE_URL CACHE)
unset(DEVOUR_CLIENT_API_BASE_URL)
unset(DEVOUR_CLIENT_API_ORIGINS CACHE)
unset(DEVOUR_CLIENT_API_ORIGINS)
set(
    DEVOUR_CLIENT_API_CA_PEM_FILE
    ""
    CACHE FILEPATH
    "PEM bundle of the only roots the client will trust for the Client API"
)
include(cmake/ClientSigningTrust.cmake)
include(cmake/UpdateReleaseTrust.cmake)
set(DEVOUR_CLIENT_API_TRANSPORT "https-tcp" CACHE STRING
    "Client API transport: https-tcp or HTTP/3 with independently pinned TCP fallback")
set_property(CACHE DEVOUR_CLIENT_API_TRANSPORT PROPERTY STRINGS https-tcp http3-udp)
set(DEVOUR_CLIENT_API_TLS_TRUST_MODE "ca" CACHE STRING
    "Client API TLS trust: CA roots, HTTPS/TCP SPKI SHA-256, or HTTP/3-only leaf SHA-256")
set_property(CACHE DEVOUR_CLIENT_API_TLS_TRUST_MODE PROPERTY STRINGS ca spki-sha256 leaf-sha256)
set(DEVOUR_CLIENT_API_TLS_LEAF_SHA256 "" CACHE STRING
    "Independent exact lowercase SHA-256 of the authorized HTTP/3 leaf certificate DER")
set(DEVOUR_CLIENT_API_TLS_SPKI_SHA256 "" CACHE STRING
    "Independent authorized public-key SHA-256 for HTTPS/TCP or HTTP/3 TCP fallback")
include(cmake/ClientApiUdpTransport.cmake)
devour_validate_client_api_tls_trust()
set(DEVOUR_CLIENT_API_UDP_HELPER_EXECUTABLE "" CACHE FILEPATH
    "Exact locally built HTTP/3 helper to copy into the Windows package")
set(DEVOUR_CLIENT_API_UDP_HELPER_SHA256 "" CACHE STRING
    "Independent SHA-256 pin of the Client API HTTP/3 helper")
set(
    DEVOUR_WINDOWS_AGENT_PIPE_NAME
    "\\\\.\\pipe\\Devour.VpnAgent.v1"
    CACHE STRING
    "Local-only Windows named-pipe name for the privileged agent"
)
set(
    DEVOUR_WINDOWS_AGENT_EXPECTED_SID
    "S-1-5-18"
    CACHE STRING
    "Expected Windows service account SID for the privileged agent"
)
set(
    DEVOUR_WINDOWS_AGENT_EXPECTED_SHA256
    ""
    CACHE STRING
    "Pinned SHA-256 of the installed privileged-agent executable"
)
set(
    DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE
    ""
    CACHE FILEPATH
    "Pre-signed privileged-agent executable to bind into the Windows release package"
)
set(
    DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256
    ""
    CACHE STRING
    "DER SHA-256 of the Authenticode certificate on the pre-signed packaged agent"
)
set(
    DEVOUR_WINDOWS_AGENT_ADAPTER_GUID
    ""
    CACHE STRING
    "Canonical GUID of the installer-owned WireGuard adapter"
)
option(
    DEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS
    "Permit test-only dependency fallbacks outside the vcpkg manifest"
    OFF
)
option(
    DEVOUR_REPRODUCIBLE_RELEASE
    "Request reproducible output from supported Release toolchains"
    ON
)
option(
    DEVOUR_ENABLE_ASAN_UBSAN
    "Instrument Linux/macOS C++ targets with fail-fast AddressSanitizer and UndefinedBehaviorSanitizer"
    OFF
)
if(DEVOUR_ENABLE_ASAN_UBSAN)
    if(NOT DEVOUR_TARGET_PLATFORM STREQUAL "linux" AND
       NOT DEVOUR_TARGET_PLATFORM STREQUAL "macos")
        message(FATAL_ERROR
            "DEVOUR_ENABLE_ASAN_UBSAN is reviewed only for Linux and macOS")
    endif()
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
        message(FATAL_ERROR
            "DEVOUR_ENABLE_ASAN_UBSAN requires GNU, Clang, or AppleClang; "
            "got '${CMAKE_CXX_COMPILER_ID}'")
    endif()

    add_compile_options(
        -fsanitize=address,undefined
        -fno-omit-frame-pointer
        -fno-sanitize-recover=all
    )
    add_link_options(
        -fsanitize=address,undefined
        -fno-omit-frame-pointer
        -fno-sanitize-recover=all
    )
endif()
if(MSVC AND DEVOUR_REPRODUCIBLE_RELEASE)
    # MSVC otherwise writes wall-clock-derived COFF/debug timestamps into
    # object files, static libraries, and PE files. Apply /Brepro at all three
    # stages. Map the two machine-local roots as well: generated Qt sources and
    # debug records otherwise retain the absolute build/source directory and
    # make two equivalent Release build trees hash differently.
    file(TO_NATIVE_PATH "${CMAKE_BINARY_DIR}" DEVOUR_BINARY_DIR_NATIVE)
    file(TO_NATIVE_PATH "${CMAKE_SOURCE_DIR}" DEVOUR_SOURCE_DIR_NATIVE)
    add_compile_options(
        "$<$<CONFIG:Release>:/experimental:deterministic>"
        "$<$<CONFIG:Release>:/Brepro>"
        "$<$<CONFIG:Release>:/pathmap:${CMAKE_BINARY_DIR}=/_build>"
        "$<$<CONFIG:Release>:/pathmap:${CMAKE_SOURCE_DIR}=/_src>"
        "$<$<CONFIG:Release>:/pathmap:${DEVOUR_BINARY_DIR_NATIVE}=/_build>"
        "$<$<CONFIG:Release>:/pathmap:${DEVOUR_SOURCE_DIR_NATIVE}=/_src>"
    )
    add_link_options("$<$<CONFIG:Release>:/Brepro>")
    string(APPEND CMAKE_STATIC_LINKER_FLAGS_RELEASE " /Brepro")
endif()

devour_validate_client_signing_trust()
set(DEVOUR_CLIENT_LIFECYCLE_CONFIGURED 0)
set(DEVOUR_CLIENT_API_CA_PEM "")
if(DEVOUR_ENABLE_CLIENT_LIFECYCLE)
    if(NOT DEVOUR_BUILD_GUI AND NOT DEVOUR_BUILD_CLIENT_RUNTIME)
        message(
            FATAL_ERROR
            "DEVOUR_ENABLE_CLIENT_LIFECYCLE requires DEVOUR_BUILD_GUI=ON or DEVOUR_BUILD_CLIENT_RUNTIME=ON"
        )
    endif()
    if(NOT WIN32 AND NOT APPLE AND NOT ANDROID AND
       NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(
            FATAL_ERROR
            "The current lifecycle composition requires Windows DPAPI, Apple Keychain, Linux Secret Service, or Android Keystore stores"
        )
    endif()
    # Access keys carry literal IPv4 bootstrap endpoints. Their identity must
    # be checked against explicit trust before sending enrollment credentials.
    if(DEVOUR_CLIENT_API_CA_PEM_FILE STREQUAL "")
        if(DEVOUR_CLIENT_API_TLS_TRUST_MODE STREQUAL "ca")
            message(FATAL_ERROR
                "DEVOUR_CLIENT_API_CA_PEM_FILE is required for key-discovered Client API address origins")
        endif()
        set(DEVOUR_CLIENT_API_CA_PEM "")
    else()
        file(READ "${DEVOUR_CLIENT_API_CA_PEM_FILE}" DEVOUR_CLIENT_API_CA_PEM)
        if(NOT DEVOUR_CLIENT_API_CA_PEM MATCHES "BEGIN CERTIFICATE")
            message(
                FATAL_ERROR
                "DEVOUR_CLIENT_API_CA_PEM_FILE holds no PEM certificate"
            )
        endif()
        if(DEVOUR_CLIENT_API_CA_PEM MATCHES "PRIVATE KEY")
            message(
                FATAL_ERROR
                "DEVOUR_CLIENT_API_CA_PEM_FILE contains a private key; pin "
                "the certificate only"
            )
        endif()
    endif()
    set(DEVOUR_CLIENT_LIFECYCLE_CONFIGURED 1)
endif()

include(cmake/ClientApiUdpTransport.cmake)
devour_configure_client_api_udp_transport()

set(DEVOUR_WINDOWS_AGENT_IPC_CONFIGURED 0)
if(DEVOUR_ENABLE_WINDOWS_AGENT_IPC)
    if(NOT WIN32 OR NOT DEVOUR_ENABLE_CLIENT_LIFECYCLE)
        message(
            FATAL_ERROR
            "DEVOUR_ENABLE_WINDOWS_AGENT_IPC requires Windows and DEVOUR_ENABLE_CLIENT_LIFECYCLE=ON"
        )
    endif()
    if(NOT DEVOUR_WINDOWS_AGENT_PIPE_NAME MATCHES
       "^\\\\\\\\\\.\\\\pipe\\\\Devour\\.[A-Za-z0-9._-]+$")
        # Printed back, because the value that fails this is almost always a
        # backslash that did not survive a shell, and no amount of restating
        # the rule helps when you cannot see what arrived.
        message(
            FATAL_ERROR
            "DEVOUR_WINDOWS_AGENT_PIPE_NAME must be a local "
            "\\\\.\\pipe\\Devour.* name; got "
            "[${DEVOUR_WINDOWS_AGENT_PIPE_NAME}]"
        )
    endif()
    if(NOT DEVOUR_WINDOWS_AGENT_EXPECTED_SID MATCHES
       "^S-[0-9]+(-[0-9]+)+$")
        message(
            FATAL_ERROR
            "DEVOUR_WINDOWS_AGENT_EXPECTED_SID must be a canonical SID string"
        )
    endif()
    string(
        LENGTH
        "${DEVOUR_WINDOWS_AGENT_EXPECTED_SHA256}"
        DEVOUR_AGENT_SHA256_LENGTH
    )
    # Either case. scripts/provision-agent.ps1 prints this very flag for the
    # operator to paste, and prints it lowercase; demanding uppercase here made
    # the build reject the line the installer had just told them to use. The
    # agent compares these digests without regard to case for the same reason.
    if(NOT DEVOUR_AGENT_SHA256_LENGTH EQUAL 64 OR
       NOT DEVOUR_WINDOWS_AGENT_EXPECTED_SHA256 MATCHES
           "^[0-9A-Fa-f]+$")
        message(
            FATAL_ERROR
            "DEVOUR_WINDOWS_AGENT_EXPECTED_SHA256 must contain exactly 64 hexadecimal characters"
        )
    endif()
    string(
        LENGTH
        "${DEVOUR_WINDOWS_AGENT_ADAPTER_GUID}"
        DEVOUR_AGENT_ADAPTER_GUID_LENGTH
    )
    if(NOT DEVOUR_AGENT_ADAPTER_GUID_LENGTH EQUAL 36 OR
       NOT DEVOUR_WINDOWS_AGENT_ADAPTER_GUID MATCHES
       "^[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]-[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]-[1-5][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]-[89AaBb][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]-[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]$")
        message(
            FATAL_ERROR
            "DEVOUR_WINDOWS_AGENT_ADAPTER_GUID must be a canonical non-braced RFC 4122 GUID"
        )
    endif()
    set(DEVOUR_WINDOWS_AGENT_IPC_CONFIGURED 1)
    target_compile_definitions(devour_msi_guard PRIVATE
        DEVOUR_MSI_AGENT_EXPECTED_SHA256="${DEVOUR_WINDOWS_AGENT_EXPECTED_SHA256}")
endif()

# Authenticode changes PE bytes. A client built against the unsigned agent hash
# cannot authenticate the signed service it will actually execute. Production
# signing therefore has an explicit agent-first phase: the exact signed agent
# is supplied here, its final byte hash is compiled into the client, and that
# same file is installed into the package instead of the build-tree target.
set(DEVOUR_WINDOWS_SIGNED_AGENT_BOUND_CONFIGURED 0)
if((NOT DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE STREQUAL "") OR
   (NOT DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256 STREQUAL ""))
    if(NOT WIN32 OR NOT DEVOUR_WINDOWS_AGENT_IPC_CONFIGURED)
        message(FATAL_ERROR
            "A pre-signed packaged Windows agent requires the configured Windows IPC lifecycle")
    endif()
    if(DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE STREQUAL "" OR
       (DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256 STREQUAL "" AND
        NOT DEVOUR_OWN_RELEASE_PROFILE STREQUAL "unsigned-own-release"))
        message(FATAL_ERROR
            "DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE and DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256 must be supplied together")
    endif()
    if(NOT IS_ABSOLUTE "${DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE}" OR
       NOT EXISTS "${DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE}" OR
       IS_DIRECTORY "${DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE}")
        message(FATAL_ERROR
            "DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE must be an existing absolute file")
    endif()
    string(LENGTH
        "${DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256}"
        DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256_LENGTH)
    if(NOT DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256 STREQUAL "" AND
       (NOT DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256_LENGTH EQUAL 64 OR
        NOT DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256 MATCHES "^[0-9A-Fa-f]+$"))
        message(FATAL_ERROR "DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256 must contain exactly 64 hexadecimal characters")
    endif()
    file(SHA256
        "${DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE}"
        DEVOUR_WINDOWS_PACKAGED_AGENT_SHA256)
    string(TOLOWER
        "${DEVOUR_WINDOWS_PACKAGED_AGENT_SHA256}"
        DEVOUR_WINDOWS_PACKAGED_AGENT_SHA256)
    string(TOLOWER
        "${DEVOUR_WINDOWS_AGENT_EXPECTED_SHA256}"
        DEVOUR_WINDOWS_EXPECTED_AGENT_SHA256_LOWER)
    if(NOT DEVOUR_WINDOWS_PACKAGED_AGENT_SHA256 STREQUAL
       DEVOUR_WINDOWS_EXPECTED_AGENT_SHA256_LOWER)
        message(FATAL_ERROR
            "The pre-signed packaged agent SHA-256 must equal DEVOUR_WINDOWS_AGENT_EXPECTED_SHA256 compiled into the client")
    endif()
    string(TOLOWER
        "${DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256}"
        DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256_LOWER)
    set(DEVOUR_WINDOWS_SIGNED_AGENT_BOUND_CONFIGURED 1)
    set(DEVOUR_WINDOWS_OWN_AGENT_BINDING_VERDICT "SIGNED_AGENT_BYTES_BOUND_NOT_INSTALLED_OR_LIVE_ACCEPTED")
    if(DEVOUR_OWN_RELEASE_PROFILE STREQUAL "unsigned-own-release")
        set(DEVOUR_WINDOWS_OWN_AGENT_BINDING_VERDICT "UNSIGNED_OWN_AGENT_BYTES_BOUND_OFFLINE_RELEASE_AUTHORITY_REQUIRED")
    endif()
endif()

set(DEVOUR_PRODUCTION_RUNTIME_CONFIGURED 0)
set(DEVOUR_WINDOWS_ALL_PROTOCOL_RUNTIME_CONFIGURED 0)
set(DEVOUR_MOBILE_ALL_PROTOCOL_RUNTIME_CONFIGURED 0)
set(DEVOUR_LINUX_ALL_PROTOCOL_RUNTIME_CONFIGURED 0)
if(WIN32 AND
   DEVOUR_CLIENT_LIFECYCLE_CONFIGURED AND
   DEVOUR_WINDOWS_AGENT_IPC_CONFIGURED AND
   DEVOUR_WINDOWS_WIREGUARDNT_CONFIGURED AND
   DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_CONFIGURED AND
   DEVOUR_WINDOWS_HYSTERIA_CONFIGURED AND
   DEVOUR_WINDOWS_XRAY_CONFIGURED AND
   DEVOUR_WINDOWS_OPENVPN_CONFIGURED)
    set(DEVOUR_WINDOWS_ALL_PROTOCOL_RUNTIME_CONFIGURED 1)
    set(DEVOUR_PRODUCTION_RUNTIME_CONFIGURED 1)
endif()
if(ANDROID AND
   DEVOUR_CLIENT_LIFECYCLE_CONFIGURED AND
   DEVOUR_ANDROID_WIREGUARD_CANDIDATE_CONFIGURED AND
   DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_CONFIGURED AND
   DEVOUR_ANDROID_SING_BOX_CANDIDATE_CONFIGURED AND
   NOT DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR STREQUAL "")
    set(DEVOUR_MOBILE_ALL_PROTOCOL_RUNTIME_CONFIGURED 1)
    set(DEVOUR_PRODUCTION_RUNTIME_CONFIGURED 1)
endif()
if(APPLE AND
   DEVOUR_CLIENT_LIFECYCLE_CONFIGURED AND
   DEVOUR_APPLE_PACKET_ENGINES_CANDIDATE_CONFIGURED AND
   NOT DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR STREQUAL "" AND
   NOT DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP STREQUAL "")
    set(DEVOUR_MOBILE_ALL_PROTOCOL_RUNTIME_CONFIGURED 1)
    set(DEVOUR_PRODUCTION_RUNTIME_CONFIGURED 1)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
   DEVOUR_CLIENT_LIFECYCLE_CONFIGURED AND
   DEVOUR_LINUX_AMNEZIAWG_CONFIGURED AND
   DEVOUR_LINUX_HYSTERIA_CONFIGURED AND
   DEVOUR_LINUX_XRAY_CONFIGURED AND
   DEVOUR_LINUX_OPENVPN_CONFIGURED AND
   NOT DEVOUR_LINUX_AGENT_EXPECTED_SHA256 STREQUAL "")
    set(DEVOUR_LINUX_ALL_PROTOCOL_RUNTIME_CONFIGURED 1)
    set(DEVOUR_PRODUCTION_RUNTIME_CONFIGURED 1)
endif()
if(DEVOUR_REQUIRE_PRODUCTION_RUNTIME)
    if(DEVOUR_ENABLE_DEMO_MODE)
        message(
            FATAL_ERROR
            "DEVOUR_REQUIRE_PRODUCTION_RUNTIME requires DEVOUR_ENABLE_DEMO_MODE=OFF"
        )
    endif()
    if(NOT DEVOUR_BUILD_GUI AND NOT DEVOUR_BUILD_CLIENT_RUNTIME)
        message(
            FATAL_ERROR
            "DEVOUR_REQUIRE_PRODUCTION_RUNTIME requires DEVOUR_BUILD_GUI=ON or DEVOUR_BUILD_CLIENT_RUNTIME=ON"
        )
    endif()
    if(DEVOUR_EXPECTED_QT_VERSION STREQUAL "")
        message(
            FATAL_ERROR
            "Production runtime builds must pin DEVOUR_EXPECTED_QT_VERSION"
        )
    endif()
    if(NOT DEVOUR_REPRODUCIBLE_RELEASE OR
       DEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS)
        message(
            FATAL_ERROR
            "Production runtime builds require pinned dependencies and reproducible Release settings"
        )
    endif()
    if(CMAKE_CONFIGURATION_TYPES)
        if(NOT CMAKE_CONFIGURATION_TYPES STREQUAL "Release")
            message(
                FATAL_ERROR
                "Production runtime multi-config builds must expose Release only"
            )
        endif()
    elseif(NOT CMAKE_BUILD_TYPE STREQUAL "Release")
        message(
            FATAL_ERROR
            "Production runtime builds require CMAKE_BUILD_TYPE=Release"
        )
    endif()
    if(NOT DEVOUR_PRODUCTION_RUNTIME_CONFIGURED)
        message(
            FATAL_ERROR
            "No production lifecycle plus native VPN runtime is implemented for target '${DEVOUR_TARGET_PLATFORM}'"
        )
    endif()
endif()

file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/generated/app")
configure_file(
    app/ClientBootstrapConfiguration.h.in
    "${CMAKE_CURRENT_BINARY_DIR}/generated/app/ClientBootstrapConfiguration.h"
    @ONLY
)
# Keep the API core version independent from the Android interface version.
set(DEVOUR_ANDROID_UI_VERSION "0.1.0" CACHE STRING
    "Android interface version, major.minor.patch with major/minor <= 9 and patch <= 99")
if(NOT DEVOUR_ANDROID_UI_VERSION MATCHES "^([0-9])\\.([0-9])\\.([0-9]?[0-9])$")
    message(FATAL_ERROR
        "DEVOUR_ANDROID_UI_VERSION must be major.minor.patch with major/minor <= 9 and patch <= 99")
endif()
# 0.4.7 + 0.1.0 -> 4070100; grows with both the core and Android UI version.
math(EXPR DEVOUR_ANDROID_VERSION_CODE
    "(${PROJECT_VERSION_MAJOR} * 10000 + ${PROJECT_VERSION_MINOR} * 100 + ${PROJECT_VERSION_PATCH}) * 10000 + ${CMAKE_MATCH_1} * 1000 + ${CMAKE_MATCH_2} * 100 + ${CMAKE_MATCH_3}")
# One version name on every platform. DEVOUR_ANDROID_UI_VERSION only feeds the
# versionCode, so an interface-only Android rebuild still upgrades in place.
set(DEVOUR_DISPLAY_VERSION "${PROJECT_VERSION}")
configure_file(
    app/ApplicationVersion.h.in
    "${CMAKE_CURRENT_BINARY_DIR}/generated/app/ApplicationVersion.h"
    @ONLY
)

include(cmake/DependencyPolicy.cmake)
devour_enforce_dependency_policy("${CMAKE_CURRENT_SOURCE_DIR}")

if(DEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS)
    message(
        WARNING
        "Using unpinned local dependencies; this is not an acceptance or production configuration"
    )
endif()

set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(nlohmann_json 3.12 CONFIG QUIET)
if(NOT nlohmann_json_FOUND)
    if(NOT DEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS)
        message(
            FATAL_ERROR
            "nlohmann-json >= 3.12 must resolve from the configured package manager"
        )
    endif()
    set(JSON_BuildTests OFF CACHE INTERNAL "")
    FetchContent_Declare(
        nlohmann_json
        GIT_REPOSITORY https://github.com/nlohmann/json.git
        GIT_TAG v3.12.0
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(nlohmann_json)
    message(
        WARNING
        "Using FetchContent nlohmann-json for local tests; not an acceptance configuration"
    )
endif()
devour_require_resolved_dependency_from_vcpkg(
    "nlohmann-json" "${nlohmann_json_DIR}")
if(WIN32)
    target_link_libraries(devour_msi_guard PRIVATE nlohmann_json::nlohmann_json)
endif()

if(DEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS)
    find_package(OpenSSL 1.1.1 REQUIRED COMPONENTS Crypto)
    message(
        WARNING
        "Using legacy OpenSSL for local compatibility tests; not a production configuration"
    )
else()
    find_package(OpenSSL 3.6.3 REQUIRED COMPONENTS Crypto)
endif()
devour_require_resolved_dependency_from_vcpkg(
    "OpenSSL" "${OPENSSL_INCLUDE_DIR}")

# Legacy PKCS#12 import must not load a provider DLL from the environment or
# a default module search path in the privileged service. Only a provider
# already linked into the pinned Windows libcrypto is eligible.
if(WIN32)
    include(CheckCXXSourceCompiles)
    function(devour_check_builtin_legacy_provider)
        set(CMAKE_REQUIRED_LIBRARIES OpenSSL::Crypto)
        check_cxx_source_compiles([=[
            #include <openssl/core.h>
            #include <openssl/provider.h>
            extern "C" int ossl_legacy_provider_init(
                const OSSL_CORE_HANDLE*, const OSSL_DISPATCH*,
                const OSSL_DISPATCH**, void**);
            int main() {
                return OSSL_PROVIDER_add_builtin(nullptr, "devour-pkcs12-legacy",
                    ossl_legacy_provider_init) == 1 ? 0 : 1;
            }
        ]=] DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER)
    endfunction()
    devour_check_builtin_legacy_provider()
endif()

function(devour_enable_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive-)
    else()
        target_compile_options(
            ${target}
            PRIVATE
                -Wall
                -Wextra
                -Wpedantic
                -Wconversion
                -Wsign-conversion
        )
    endif()
endfunction()

set(DEVOUR_DIAGNOSTIC_LOG_SOURCE src/diagnostics/DiagnosticLog.cpp)
if(ANDROID)
    # Derive only Android's private-storage opening from the current shared
    # logger. Claude's protected source remains byte-for-byte untouched.
    include(cmake/AndroidDiagnosticLog.cmake)
    devour_android_diagnostic_log_source(
        "${CMAKE_CURRENT_SOURCE_DIR}/src/diagnostics/DiagnosticLog.cpp"
        DEVOUR_DIAGNOSTIC_LOG_SOURCE)
endif()

add_library(
    devour_core
    STATIC
        ${DEVOUR_DIAGNOSTIC_LOG_SOURCE}
        src/diagnostics/DiagnosticLog.h
        src/agent/LocalAgentContract.cpp
        src/agent/LocalAgentVpnAgent.cpp
        src/agent/LocalAgentWire.cpp
        src/agent/TrafficJournal.cpp
        src/agent/RoutingRulesCodec.cpp
        src/agent/ConnectionDiagnosticContract.cpp
        src/agent/ConnectionDiagnosticContract.h
        src/agent/ConnectionDiagnosticService.h
        src/agent/DiagnosticActor.h
        src/agent/ProtectionState.cpp
        src/agent/ProtectionState.h
        src/agent/ProtectionControl.cpp
        src/agent/ProtectionControl.h
        src/agent/ProtectionJournalCodec.cpp
        src/agent/ProtectionJournalCodec.h
        src/diagnostics/ConnectionDiagnosticModel.cpp
        src/diagnostics/ConnectionDiagnosticModel.h
        src/client/DiagnosticsContract.cpp
        src/client/DiagnosticsContract.h
        src/agent/OpenVpnLanContract.cpp
        src/agent/OpenVpnLanContract.h
        src/agent/OpenVpnLanProfile.cpp
        src/agent/OpenVpnLanProfile.h
        src/agent/OpenVpnLanSession.cpp
        src/agent/OpenVpnLanSession.h
        src/agent/ResumableOpenVpnLanSession.cpp
        src/agent/ResumableOpenVpnLanSession.h
        src/agent/UnavailableVpnAgent.cpp
        src/agent/linux/LinuxEncryptedJournal.cpp
        src/agent/linux/LinuxEncryptedJournal.h
        src/agent/linux/LinuxAgentEncryptionIdentityStore.cpp
        src/agent/linux/LinuxAgentEncryptionIdentityStore.h
        src/agent/linux/LinuxPrivilegedAgentService.cpp
        src/agent/linux/LinuxPrivilegedAgentService.h
        src/agent/linux/LinuxPolkitAuthorizer.cpp
        src/agent/linux/LinuxPolkitAuthorizer.h
        src/agent/linux/LinuxProfileValidityStore.cpp
        src/agent/linux/LinuxProfileValidityStore.h
        src/agent/linux/LinuxProfileValidityState.cpp
        src/agent/linux/LinuxProfileValidityState.h
        src/agent/linux/LinuxNetworkConfigurationApi.cpp
        src/agent/linux/LinuxNetworkConfigurationApi.h
        src/agent/linux/LinuxNftablesGuardHandover.cpp
        src/agent/linux/LinuxNftablesGuardHandover.h
        src/agent/linux/LinuxSealedRuntimeJournal.cpp
        src/agent/linux/LinuxSealedRuntimeJournal.h
        src/agent/linux/LinuxSealedUserspaceRuntimeJournal.cpp
        src/agent/linux/LinuxSealedUserspaceRuntimeJournal.h
        src/agent/linux/LinuxSystemBusAgentClient.cpp
        src/agent/linux/LinuxSystemBusAgentClient.h
        src/agent/linux/LinuxAgentIdentity.cpp
        src/agent/linux/LinuxAgentIdentity.h
        src/agent/linux/LinuxAgentExecutableTrust.cpp
        src/agent/linux/LinuxWireGuardRuntime.cpp
        src/agent/linux/LinuxWireGuardRuntime.h
        src/agent/linux/LinuxWireGuardAgentBackend.cpp
        src/agent/linux/LinuxWireGuardAgentBackend.h
        src/agent/linux/LinuxWireGuardVpnAdapter.cpp
        src/agent/linux/LinuxWireGuardVpnAdapter.h
        src/agent/linux/LinuxDeviceRoutingRules.h
        src/agent/linux/LinuxVpnAgentBackend.cpp
        src/agent/linux/LinuxVpnAgentBackend.h
        src/agent/linux/LinuxUserspaceTunnelRuntime.cpp
        src/agent/linux/LinuxUserspaceTunnelRuntime.h
        src/agent/linux/LinuxUserspaceNetworkConfigurationApi.cpp
        src/agent/linux/LinuxUserspaceNetworkConfigurationApi.h
        src/agent/linux/LinuxHysteria2Runtime.cpp
        src/agent/linux/LinuxHysteria2NetworkApi.cpp
        src/agent/linux/LinuxHysteria2Runtime.h
        src/agent/linux/LinuxAmneziaWireGuardRuntime.cpp
        src/agent/linux/LinuxAmneziaWireGuardRuntime.h
        src/agent/linux/LinuxAmneziaWireGuardVpnAdapter.cpp
        src/agent/linux/LinuxAmneziaWireGuardVpnAdapter.h
        src/agent/linux/LinuxAmneziaWireGuardUapi.cpp
        src/agent/linux/LinuxAmneziaWireGuardUapi.h
        src/agent/linux/LinuxXrayRealityRuntime.cpp
        src/agent/linux/LinuxXrayRealityRuntime.h
        src/agent/linux/LinuxOpenVpnRuntime.cpp
        src/agent/linux/LinuxOpenVpnRuntime.h
        src/agent/linux/LinuxXrayEndpointUnderlayApi.cpp
        src/agent/linux/LinuxXrayEndpointUnderlayApi.h
        src/agent/android/AndroidVpnServiceProtocol.cpp
        src/agent/android/AndroidVpnServiceProtocol.h
        src/agent/android/AndroidEndpointPreparationProtocol.cpp
        src/agent/android/AndroidEndpointPreparationProtocol.h
        src/agent/AgentEncryptionIdentity.cpp
        src/agent/AmneziaWireGuardAdapter.cpp
        src/agent/AmneziaWireGuardAdapter.h
        src/agent/AgentManagedAwgContract.cpp src/agent/AgentManagedAwgContract.h
        src/agent/WindowsClientUserContract.cpp src/agent/WindowsClientUserContract.h
        src/agent/WindowsClientUserScope.cpp src/agent/WindowsClientUserScope.h
        src/agent/WindowsUserReattachReceipt.cpp src/agent/WindowsUserReattachReceipt.h
        src/agent/AmneziaWireGuardQuickConfig.cpp
        src/agent/AmneziaWireGuardQuickConfig.h
        src/agent/Hysteria2Adapter.cpp
        src/agent/Hysteria2Adapter.h
        src/agent/Hysteria2ClientConfig.cpp
        src/agent/Hysteria2ClientConfig.h
        src/agent/OpenVpnAdapter.cpp
        src/agent/OpenVpnAdapter.h
        src/agent/OpenVpnClientConfig.cpp
        src/agent/OpenVpnClientConfig.h
        src/agent/XrayRealityAdapter.cpp
        src/agent/XrayRealityAdapter.h
        src/agent/XrayRealityClientConfig.cpp
        src/agent/XrayRealityClientConfig.h
        src/agent/CredentialEnvelope.cpp
        src/agent/ProfileValidityLease.cpp
        src/agent/ProfileValidityLease.h
        src/agent/ProfileValidityProof.cpp
        src/agent/ProfileValidityProof.h
        src/agent/mobile/MobileInProcessAgentClient.cpp
        src/agent/mobile/MobileInProcessAgentClient.h
        src/agent/mobile/MobileVpnAgent.cpp
        src/agent/mobile/MobileVpnAgent.h
        src/agent/mobile/MobileStageProfileActivation.cpp
        src/agent/mobile/MobileStageProfileActivation.h
        src/agent/mobile/MobileStageProfileStore.cpp
        src/agent/mobile/MobileStageProfileStore.h
        src/agent/mobile/MobileAmneziaWireGuardHandoff.cpp
        src/agent/mobile/MobileAmneziaWireGuardHandoff.h
        src/agent/mobile/MobileProtocolHandoff.cpp
        src/agent/mobile/MobileProtocolHandoff.h
        src/agent/mobile/MobileWireGuardHandoff.cpp
        src/agent/mobile/MobileWireGuardHandoff.h
        src/agent/ProtocolDescriptor.cpp
        src/agent/ProtocolDescriptor.h
        src/agent/ProtocolConfiguration.cpp
        src/agent/TypedProtocolConfigurations.cpp
        src/agent/TypedProtocolConfigurations.h
        src/agent/VpnAdapter.cpp
        src/agent/VpnAdapter.h
        src/agent/StageProfileJournal.cpp
        src/agent/WireGuardConfiguration.cpp
        src/client/AccessKey.cpp
        src/client/LocalNetworkInvite.cpp
        src/client/LocalNetworkInvite.h
        src/client/LocalNetworkApi.cpp
        src/client/LocalNetworkApi.h
        src/client/XrayShareLink.cpp
        src/client/XrayShareLink.h
        src/client/SelfHostedKeyCatalog.cpp
        src/client/SelfHostedKeyCatalog.h
        src/client/SelfHostedKeyCatalogCodec.cpp
        src/client/SelfHostedKeyCatalogCodec.h
        src/client/NativeWireGuardImport.cpp
        src/client/NativeWireGuardImport.h
        src/client/PoolWireGuardImport.cpp
        src/client/PoolWireGuardImport.h
        src/client/SelfHostedInstall.cpp
        src/client/SelfHostedInstall.h
        src/client/android/AndroidKeystoreJniProtocol.cpp
        src/client/android/AndroidKeystoreJniProtocol.h
        src/client/ClientEncoding.cpp
        src/client/ClientApi.cpp
        src/client/CatalogLifecycle.cpp
        src/client/CatalogRefreshStateRecordCodec.cpp
        src/client/CatalogRefreshStateStore.cpp
        src/client/ClientControlOperationAtomicJournal.cpp
        src/client/ClientControlOperationJournal.cpp
        src/client/ClientControlOperationRecordCodec.cpp
        src/client/ClientRuntime.cpp
        src/client/DeviceCredentialRecordCodec.cpp
        src/client/DeviceCredentialStore.cpp
        src/client/DeviceIdentity.cpp
        src/client/DeviceProof.cpp
        src/client/EnrollmentLifecycle.cpp
        src/client/EnrollmentCompletionAdoption.cpp
        src/client/PairingContract.cpp src/client/PairingLifecycle.cpp
        src/client/PendingPairingStore.cpp src/client/PendingPairingRecordCodec.cpp
        src/client/SignedPolicy.cpp
        src/client/UpdateReleaseManifest.cpp src/client/UpdateReleaseTrust.cpp
        src/client/UpdateAuthorizationRecordCodec.cpp src/client/UpdateAuthorizationStore.cpp
        src/client/UpdateDownloadPlan.cpp src/client/UpdatePrivilegedVerifierModel.cpp
        src/client/UpdateProductionTrustConfiguration.cpp src/agent/UpdateControl.cpp
        src/client/ClientNoticesStatus.cpp
        src/client/ClientSubscription.cpp
        src/client/SubscriptionReminder.cpp
        src/client/PendingEnrollmentRecordCodec.cpp
        src/client/SecretServiceRecordEnvelope.cpp
        src/client/SecretServiceSessionCrypto.cpp
        src/client/PendingEnrollmentStore.cpp
        src/client/ProfileActivation.cpp
        src/client/ProfileLifecycle.cpp
        src/client/SignedProfileImportFile.cpp
        src/client/OfflineProfileRequest.cpp
        src/failover/FailoverController.cpp
        src/failover/PostOnlinePeerRxStall.cpp
        src/failover/FailoverStateAtomicStore.cpp
        src/failover/FailoverStateRecordCodec.cpp
        src/failover/FailoverStateStore.cpp
        src/failover/NetworkScope.cpp
        src/failover/SingleTunnelAgentAdapter.cpp
        src/failover/android/AndroidPlatformRuntimeProtocol.cpp
        src/failover/android/AndroidPlatformRuntimeProtocol.h
        src/profile/Encoding.cpp
        src/profile/CatalogTrust.cpp
        src/profile/ManifestCache.cpp
        src/profile/ManifestParser.cpp
        src/profile/ServerDescription.cpp
        src/profile/ServerDirectoryMetadata.cpp
        src/profile/ManifestTrust.cpp
        src/profile/ManifestVersionAtomicStore.cpp
        src/profile/ManifestVersionRecordCodec.cpp
        src/profile/OpenSslCrypto.cpp
        src/profile/PosixStoragePolicy.cpp
        src/profile/StorageSupport.cpp
        src/profile/SigningTrustConfiguration.cpp
)

# Device routing rules (ROADMAP 19): Xray reads geosite/geoip lists from its
# executable directory. The shipped lists are pinned; a changed file must
# change SHA256SUMS and the generated category index together.
set(DEVOUR_GEODATA_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/geodata")
file(STRINGS "${DEVOUR_GEODATA_DIR}/SHA256SUMS" _devour_geodata_sums)
foreach(_devour_geodata_line IN LISTS _devour_geodata_sums)
    if(_devour_geodata_line MATCHES "^([0-9a-f]+) \\*?([a-z]+\\.dat)$")
        file(SHA256 "${DEVOUR_GEODATA_DIR}/${CMAKE_MATCH_2}" _devour_geodata_actual)
        if(NOT _devour_geodata_actual STREQUAL CMAKE_MATCH_1)
            message(FATAL_ERROR "Pinned routing list ${CMAKE_MATCH_2} does not match SHA256SUMS")
        endif()
    endif()
endforeach()

if(WIN32)
    file(SHA256 "${DEVOUR_GEODATA_DIR}/geoip.dat" _devour_geoip_sha256)
    file(SHA256 "${DEVOUR_GEODATA_DIR}/geosite.dat" _devour_geosite_sha256)
    target_compile_definitions(devour_core PRIVATE
        DEVOUR_GEOIP_SHA256="${_devour_geoip_sha256}" DEVOUR_GEOSITE_SHA256="${_devour_geosite_sha256}")
    target_sources(
        devour_core
        PRIVATE
            src/agent/windows/WindowsNamedPipeAgent.cpp
            src/agent/windows/WindowsTrafficJournalEtw.cpp
            src/agent/windows/WindowsTrafficJournalObserver.cpp
            src/agent/windows/WindowsTrafficJournalProcessor.cpp
            src/agent/windows/WindowsClientRuntimeTrust.cpp src/agent/windows/WindowsClientRuntimeTrust.h
            src/agent/windows/WindowsHysteria2Runtime.cpp
            src/agent/windows/WindowsHysteria2Runtime.h
            src/agent/windows/WindowsHysteria2RuntimePool.cpp
            src/agent/windows/WindowsHysteria2RuntimePool.h
            src/agent/windows/WindowsUserspaceRuntimeSupport.cpp
            src/agent/windows/WindowsUserspaceRuntimeSupport.h
            src/agent/windows/WindowsUserspaceAdapterCleanup.cpp
            src/agent/windows/WindowsUserspaceAdapterCleanup.h
            src/agent/windows/WindowsUserspaceReserveProbe.cpp
            src/agent/windows/WindowsUserspaceReserveProbe.h
            src/agent/windows/WindowsOperatorEgressProbe.cpp
            src/agent/windows/WindowsOperatorEgressProbe.h
            src/agent/windows/WindowsUserspaceFirewallCleanup.cpp
            src/agent/windows/WindowsUserspaceFirewallCleanup.h
            src/agent/windows/WindowsHysteria2InboundPermit.cpp
            src/agent/windows/WindowsHysteria2InboundPermit.h
        src/agent/windows/WindowsOpenVpnRuntime.cpp
        src/agent/windows/WindowsOpenVpnLogReadiness.cpp
        src/agent/windows/WindowsOpenVpnLogReadiness.h
            src/agent/windows/WindowsOpenVpnRuntime.h
            src/agent/windows/WindowsXrayRealityRuntime.cpp
            src/agent/windows/WindowsXrayRealityRuntime.h
            src/agent/windows/WindowsXrayRealityRuntimePool.cpp
            src/agent/windows/WindowsXrayRealityRuntimePool.h
            src/agent/windows/WindowsAmneziaWireGuardRuntime.cpp
            src/agent/windows/WindowsAmneziaWireGuardRuntime.h
            src/agent/windows/WindowsAmneziaWireGuardRuntimeStore.cpp
            src/agent/windows/WindowsManagedAwgPhaseStore.cpp src/agent/windows/WindowsManagedAwgPhaseStore.h
            src/agent/windows/WindowsManagedAwgNetworkObserver.cpp src/agent/windows/WindowsManagedAwgNetworkObserver.h
            src/agent/windows/WindowsWintunCoexistence.cpp src/agent/windows/WindowsWintunCoexistence.h
            src/agent/windows/WindowsInterfaceLookup.cpp src/agent/windows/WindowsInterfaceLookup.h
            src/agent/windows/WindowsRuntimeRecoveryInspection.cpp src/agent/windows/WindowsRuntimeRecoveryInspection.h
            src/agent/windows/WindowsAgentManagedAwgRuntime.cpp src/agent/windows/WindowsAgentManagedAwgRuntime.h
            src/agent/windows/WindowsAmneziaWireGuardTunnelLibrary.cpp
            src/agent/windows/WindowsAmneziaWireGuardTunnelLibrary.h
            src/agent/windows/WindowsProcessIdentity.cpp
            src/agent/windows/WindowsForeignVpnTransport.cpp src/agent/windows/WindowsForeignVpnTransport.h
            src/agent/windows/WindowsClientUsersPolicy.cpp src/agent/windows/WindowsClientUsersPolicy.h
            src/agent/windows/WindowsAgentBootstrap.cpp src/agent/windows/WindowsAgentBootstrap.h
            src/agent/windows/WindowsPrivateReceipt.cpp src/agent/windows/WindowsPrivateReceipt.h
            src/agent/windows/WindowsIndividualUserAccount.cpp src/agent/windows/WindowsIndividualUserAccount.h
            src/agent/windows/WindowsClientUserScopeRouter.cpp src/agent/windows/WindowsClientUserScopeRouter.h
            src/agent/windows/WindowsProtectionStateStore.cpp
            src/agent/windows/WindowsProtectionStateStore.h
            src/agent/windows/WindowsProtectionStateFileIo.cpp
            src/agent/windows/WindowsProtectionStateFileIo.h
            src/agent/windows/WindowsUpdateAuthorizationFileIo.cpp
            src/agent/windows/WindowsUpdateAuthorizationFileIo.h
            src/agent/windows/WindowsUpdateAuthorizationBackend.cpp src/agent/windows/WindowsUpdateAuthorizationBackend.h
            src/agent/windows/WindowsUpdateArtifactStage.cpp src/agent/windows/WindowsUpdateArtifactStage.h
            src/agent/windows/WindowsUpdateVerifier.cpp src/agent/windows/WindowsUpdateVerifier.h
            src/agent/windows/WindowsUpdateLaunch.cpp src/agent/windows/WindowsUpdateLaunch.h
            src/agent/windows/WindowsProtectionCoordinator.cpp
            src/agent/windows/WindowsProtectionCoordinator.h
            src/agent/windows/WindowsOfflineOwnerStop.cpp
            src/agent/windows/WindowsOfflineOwnerStop.h
            src/agent/windows/WindowsProtectionRuntime.cpp
            src/agent/windows/WindowsProtectionRuntime.h
            src/agent/windows/WindowsProtectionLifecycleGate.cpp
            src/agent/windows/WindowsProtectionLifecycleGate.h
            src/agent/windows/WindowsConnectionDiagnosticSession.cpp
            src/agent/windows/WindowsConnectionDiagnosticSession.h
            src/agent/windows/WindowsConnectionDiagnosticService.cpp
            src/agent/windows/WindowsConnectionDiagnosticService.h
            src/agent/windows/WindowsConnectionDiagnosticNativeApi.cpp
            src/agent/windows/WindowsConnectionDiagnosticNativeApi.h
            src/agent/windows/WindowsDiagnosticNativeOperations.cpp
            src/agent/windows/WindowsDiagnosticNativeOperations.h
            src/agent/windows/WindowsProfileValidityBootAnchor.cpp
            src/agent/windows/WindowsProfileValidityBootAnchor.h
            src/agent/windows/WindowsDpapiAgentEncryptionIdentityStore.cpp
            src/agent/windows/WindowsStageProfileJournal.cpp
            src/agent/windows/WindowsTunnelHealthProbe.cpp
            src/agent/windows/WindowsWireGuardEndpointResolver.cpp
            src/agent/windows/WindowsWireGuardIpHelperApi.cpp
            src/agent/windows/WindowsWireGuardNetworkJournal.cpp
            src/agent/windows/WindowsWireGuardWfpLeakGuard.cpp
            src/agent/windows/WindowsSplitApplicationIdentity.cpp
            src/agent/windows/WindowsWireGuardNtAdapter.cpp
            src/agent/windows/WindowsWireGuardNetworkPolicy.cpp
            src/agent/windows/WindowsWireGuardRoutingRules.cpp
            src/agent/windows/WindowsInverseDns.cpp
            src/agent/windows/WindowsInverseDns.h
            src/agent/windows/WindowsInverseDnsNative.cpp
            src/agent/windows/WindowsLanDns.cpp
            src/agent/windows/WindowsNativeDnsSupervisor.cpp
            src/agent/windows/WindowsProfileDnsPolicy.cpp
            src/agent/windows/WindowsInversePolicyService.cpp
            src/agent/windows/WindowsXrayRoutingSnapshot.cpp
            src/agent/windows/WindowsApplicationDns.cpp
            src/agent/windows/WindowsInversePolicyService.h
            src/agent/windows/WindowsWireGuardConnectWatchdog.cpp
            src/agent/windows/WindowsWireGuardSession.cpp
            src/agent/windows/WindowsWireGuardSessionJournal.cpp
            src/agent/windows/WindowsWireGuardStandbyJournal.cpp
            src/agent/windows/WindowsStandbyRollbackCleanup.cpp
            src/profile/WindowsDpapiManifestVersionStore.cpp
            src/client/WindowsDpapiCatalogRefreshStateStore.cpp
            src/client/WindowsDpapiSelfHostedKeyStore.cpp
            src/client/WindowsDpapiSelfHostedKeyStore.h
            src/client/WindowsDpapiDeviceCredentialStore.cpp
            src/client/WindowsDpapiClientControlOperationJournal.cpp
            src/client/WindowsDpapiPendingEnrollmentStore.cpp
            src/client/WindowsDpapiPendingPairingStore.cpp
            src/failover/WindowsDpapiFailoverStateStore.cpp
            src/failover/windows/WindowsFailoverControllerLease.cpp
            src/failover/windows/WindowsFailoverSessionTime.cpp
            src/failover/windows/WindowsNetworkScope.cpp
    )
endif()
if(WIN32)
    target_link_libraries(devour_core PRIVATE netapi32 secur32 setupapi cfgmgr32 ole32 oleaut32 shell32 uuid wintrust crypt32 ws2_32)
endif()
if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(devour_core PRIVATE
        src/agent/linux/LinuxTrafficJournalDecode.cpp
        src/agent/linux/LinuxTrafficJournalObserver.cpp
        src/agent/linux/LinuxTrafficJournalProcessor.cpp)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(
        devour_core
        PRIVATE
            src/agent/linux/LinuxRootJournalStore.cpp
            src/agent/linux/LinuxRootJournalStore.h
            src/agent/linux/LinuxRootSealedRecordStore.cpp
            src/agent/linux/LinuxRootSealedRecordStore.h
            src/agent/linux/LinuxNftablesLeakGuardApi.cpp
            src/agent/linux/LinuxNftablesLeakGuardApi.h
            src/agent/linux/LinuxNftGuardRetirement.h
            src/agent/linux/LinuxAmneziaWireGuardDeviceApi.cpp
            src/agent/linux/LinuxAmneziaWireGuardDeviceApi.h
            src/agent/linux/LinuxUserspaceProcessApi.cpp
            src/agent/linux/LinuxUserspaceProcessApi.h
            src/agent/linux/LinuxTunnelInterfaceApi.cpp
            src/agent/linux/LinuxTunnelInterfaceApi.h
            src/agent/linux/LinuxTrafficJournalNative.cpp
            src/agent/linux/LinuxUserspaceNftablesLeakGuardApi.cpp
            src/agent/linux/LinuxUserspaceNftablesLeakGuardApi.h
            src/agent/linux/LinuxRouteNetlinkApi.cpp
            src/agent/linux/LinuxRouteNetlinkApi.h
            src/agent/linux/LinuxWireGuardNetlinkApi.cpp
            src/agent/linux/LinuxWireGuardNetlinkApi.h
            src/failover/linux/LinuxPlatformRuntime.cpp
            src/failover/linux/LinuxPlatformRuntime.h
    )
    target_link_libraries(devour_core PRIVATE ${CMAKE_DL_LIBS})
endif()
if(APPLE)
    enable_language(OBJCXX)
    target_sources(
        devour_core
        PRIVATE
            src/agent/apple/ApplePacketTunnelController.h
            src/agent/apple/ApplePacketTunnelController.mm
            src/agent/apple/AppleMobileVpnPlatformRuntime.h
            src/agent/apple/AppleMobileVpnPlatformRuntime.mm
            src/agent/apple/ApplePacketTunnelHandoffStore.cpp
            src/agent/apple/ApplePacketTunnelHandoffStore.h
            src/agent/apple/AppleKeychainMobileStageProfileBackend.cpp
            src/agent/apple/AppleKeychainMobileStageProfileBackend.h
            src/client/AppleKeychainDeviceCredentialStore.cpp
            src/client/AppleKeychainDeviceCredentialStore.h
            src/client/AppleKeychainCatalogRefreshStateStore.cpp
            src/client/AppleKeychainCatalogRefreshStateStore.h
            src/client/AppleKeychainClientControlOperationJournal.cpp
            src/client/AppleKeychainClientControlOperationJournal.h
            src/client/AppleKeychainPendingEnrollmentStore.cpp
            src/client/AppleKeychainPendingEnrollmentStore.h
            src/client/apple/AppleKeychainRecordStore.cpp
            src/client/apple/AppleKeychainRecordStore.h
            src/failover/AppleKeychainFailoverStateStore.cpp
            src/failover/AppleKeychainFailoverStateStore.h
            src/failover/apple/ApplePlatformRuntime.h
            src/failover/apple/ApplePlatformRuntime.mm
            src/profile/AppleKeychainManifestVersionStore.cpp
            src/profile/AppleKeychainManifestVersionStore.h
    )
    find_library(
        DEVOUR_COREFOUNDATION_FRAMEWORK
        CoreFoundation
        REQUIRED
    )
    find_library(DEVOUR_SECURITY_FRAMEWORK Security REQUIRED)
    find_library(
        DEVOUR_NETWORK_EXTENSION_FRAMEWORK
        NetworkExtension
        REQUIRED
    )
    find_library(DEVOUR_NETWORK_FRAMEWORK Network REQUIRED)
    target_link_libraries(
        devour_core
        PRIVATE
            ${DEVOUR_COREFOUNDATION_FRAMEWORK}
            ${DEVOUR_NETWORK_FRAMEWORK}
            ${DEVOUR_NETWORK_EXTENSION_FRAMEWORK}
            ${DEVOUR_SECURITY_FRAMEWORK}
    )
    target_compile_options(
        devour_core
        PRIVATE
            $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>
    )
endif()
devour_configure_mobile_openvpn3()

target_include_directories(
    devour_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_compile_features(devour_core PUBLIC cxx_std_20)
target_compile_definitions(devour_core PRIVATE
    DEVOUR_UPDATE_CURRENT_KEY_ID="${DEVOUR_UPDATE_CURRENT_KEY_ID}"
    DEVOUR_UPDATE_CURRENT_PUBLIC_KEY="${DEVOUR_UPDATE_CURRENT_PUBLIC_KEY}"
    DEVOUR_UPDATE_NEXT_KEY_ID="${DEVOUR_UPDATE_NEXT_KEY_ID}"
    DEVOUR_UPDATE_NEXT_PUBLIC_KEY="${DEVOUR_UPDATE_NEXT_PUBLIC_KEY}"
    DEVOUR_UPDATE_CHANNEL="${DEVOUR_UPDATE_CHANNEL}"
    DEVOUR_UPDATE_VERIFIER_SHA256="${DEVOUR_WINDOWS_UPDATE_VERIFIER_EXPECTED_SHA256}"
    DEVOUR_UPDATE_INSTALLED_VERSION="${PROJECT_VERSION}")
if(WIN32 AND DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER)
    target_compile_definitions(devour_core PRIVATE
        DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER=1)
endif()
find_package(Threads REQUIRED)
target_link_libraries(
    devour_core
    PUBLIC
        nlohmann_json::nlohmann_json
    PRIVATE
        OpenSSL::Crypto
        Threads::Threads
)
if(ANDROID)
    # NDK r27 exposes C++20 cancellation through its experimental library.
    target_compile_options(devour_core PUBLIC -fexperimental-library)
    target_link_options(devour_core INTERFACE -fexperimental-library)
    target_link_libraries(devour_core PUBLIC log)
endif()
if(WIN32)
    target_link_libraries(
        devour_core
        PRIVATE
            Advapi32
            Bcrypt
            Crypt32
            Msi
            Setupapi
            Shell32
            Dnsapi
            Fwpuclnt
            Iphlpapi
            Ole32
            PowrProf
            Secur32
            Uuid
            Winhttp
            Ws2_32
    )
endif()
devour_enable_warnings(devour_core)

if(DEVOUR_BUILD_TESTS OR
   ((DEVOUR_BUILD_GUI OR DEVOUR_BUILD_CLIENT_RUNTIME) AND DEVOUR_ENABLE_DEMO_MODE))
    add_library(
        devour_fake_agent
        STATIC
            agent/common/FakeVpnAgent.cpp
            agent/common/FakeMultiTunnelAgent.cpp
    )

    target_include_directories(
        devour_fake_agent
        PUBLIC
            "${CMAKE_CURRENT_SOURCE_DIR}"
    )

    target_link_libraries(devour_fake_agent PUBLIC devour_core)
    target_compile_features(devour_fake_agent PUBLIC cxx_std_20)
    devour_enable_warnings(devour_fake_agent)
endif()

if(WIN32)
    enable_language(RC)
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/generated/agent")
    # Only the already validated public ROVPN001 fields become preflight trust.
    # No paths or host metadata from a build manifest are embedded.
    set(_openvpn_preflight_json "{}")
    if(DEVOUR_WINDOWS_OPENVPN_INSTALLER)
        foreach(_field IN ITEMS contract version tag sourceRepository sourceCommit
                sourceTree platform architecture installer installerBytes
                installerSha256 installerSignerThumbprint installFeatures
                dcoVersion tapDriverVersion persistentAdapter runtimePayload)
            string(JSON _value GET "${openvpn_candidate_manifest_json}" "${_field}")
            string(JSON _type TYPE "${openvpn_candidate_manifest_json}" "${_field}")
            if(_type STREQUAL "STRING")
                set(_value "\"${_value}\"")
            endif()
            string(JSON _openvpn_preflight_json SET "${_openvpn_preflight_json}" "${_field}" "${_value}")
        endforeach()
    endif()
    # Agent-first pinning configures twice. Preserve the unchanged header's
    # timestamp so a client-pin-only configure cannot rebuild the pinned agent.
    file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/generated/agent/OpenVpnPreflightManifest.h"
        CONTENT "#pragma once\ninline constexpr char DevourOpenVpnPreflightManifest[] = R\"RBOVPN(${_openvpn_preflight_json})RBOVPN\";\n"
        @ONLY)
    configure_file(
        agent/windows/DevourVpnAgent.rc.in
        "${CMAKE_CURRENT_BINARY_DIR}/generated/agent/DevourVpnAgent.rc"
        @ONLY
    )
    # Kept out of devour_core: only the service starts the desktop application.
    add_library(devour_windows_sign_in_launch STATIC src/agent/windows/WindowsSignInLaunch.cpp)
    target_link_libraries(devour_windows_sign_in_launch
        PUBLIC devour_core PRIVATE advapi32 userenv wtsapi32 shell32 ole32 bcrypt)
    target_include_directories(devour_windows_sign_in_launch PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_features(devour_windows_sign_in_launch PUBLIC cxx_std_20)
    devour_enable_warnings(devour_windows_sign_in_launch)
    add_executable(
        devour-vpn-agent
        agent/windows/AgentServiceMain.cpp
        "${CMAKE_CURRENT_BINARY_DIR}/generated/agent/DevourVpnAgent.rc"
    )
    target_link_libraries(
        devour-vpn-agent
        PRIVATE
            devour_core
            devour_windows_sign_in_launch
            Advapi32
    )
    target_compile_features(
        devour-vpn-agent
        PRIVATE
            cxx_std_20
    )
    target_include_directories(devour-vpn-agent PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated/agent")
    target_compile_definitions(
        devour-vpn-agent
        PRIVATE
            DEVOUR_AMNEZIAWG_WINDOWS_TUNNEL_SHA256="${devour_windows_amneziawg_runtime_sha256}"
            DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_SHA256="${DEVOUR_AMNEZIAWG_WINDOWS_X64_WINTUN_SHA256}"
            DEVOUR_HYSTERIA_WINDOWS_SHA256="${devour_windows_hysteria_runtime_sha256}"
            DEVOUR_XRAY_WINDOWS_SHA256="${devour_windows_xray_runtime_sha256}"
            DEVOUR_WINDOWS_XRAY_APPLICATION_SPLIT_CONFIGURED=${DEVOUR_WINDOWS_XRAY_APPLICATION_SPLIT_CONFIGURED}
            DEVOUR_XRAY_WINDOWS_WINTUN_SHA256="${DEVOUR_AMNEZIAWG_WINDOWS_X64_WINTUN_SHA256}"
            DEVOUR_OPENVPN_WINDOWS_SHA256="${DEVOUR_OPENVPN_WINDOWS_EXECUTABLE_SHA256}"
            DEVOUR_OPENVPN_WINDOWS_LIBCRYPTO_SHA256="${DEVOUR_OPENVPN_WINDOWS_LIBCRYPTO_SHA256}"
            DEVOUR_OPENVPN_WINDOWS_LIBSSL_SHA256="${DEVOUR_OPENVPN_WINDOWS_LIBSSL_SHA256}"
            DEVOUR_OPENVPN_WINDOWS_PKCS11_SHA256="${DEVOUR_OPENVPN_WINDOWS_PKCS11_SHA256}"
            DEVOUR_OPENVPN_WINDOWS_VCRUNTIME_SHA256="${DEVOUR_OPENVPN_WINDOWS_VCRUNTIME_SHA256}"
    )
    if(MSVC)
        target_link_options(devour-vpn-agent PRIVATE /DEPENDENTLOADFLAG:0x800)
    endif()
    devour_enable_warnings(devour-vpn-agent)
    # Diagnostic-only twin: identical prepared reader/configuration/bootstrap
    # validation, but the entry point refuses every service/maintenance command.
    # Not a packaged target and never selected as the production agent pin.
    if(DEVOUR_BUILD_TESTS)
        add_executable(devour_agent_bootstrap_readonly agent/windows/AgentServiceMain.cpp)
        target_link_libraries(devour_agent_bootstrap_readonly PRIVATE devour_core devour_windows_sign_in_launch Advapi32)
        target_compile_features(devour_agent_bootstrap_readonly PRIVATE cxx_std_20)
        target_include_directories(devour_agent_bootstrap_readonly PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated/agent")
        get_target_property(_devour_agent_bootstrap_definitions devour-vpn-agent COMPILE_DEFINITIONS)
        add_executable(devour_windows_maintenance_dispatch_tests tests/unit/WindowsMaintenanceDispatchTests.cpp)
        target_link_libraries(devour_windows_maintenance_dispatch_tests PRIVATE devour_core devour_windows_sign_in_launch Advapi32)
        target_compile_features(devour_windows_maintenance_dispatch_tests PRIVATE cxx_std_20)
        target_include_directories(devour_windows_maintenance_dispatch_tests PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated/agent")
        target_compile_definitions(devour_windows_maintenance_dispatch_tests PRIVATE ${_devour_agent_bootstrap_definitions} DEVOUR_MAINTENANCE_DISPATCH_TEST=1)
        set_target_properties(devour_windows_maintenance_dispatch_tests PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        add_test(NAME windows-maintenance-dispatch COMMAND devour_windows_maintenance_dispatch_tests "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-maintenance-origin-provisioning COMMAND powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsMaintenanceOriginTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        set_tests_properties(windows-maintenance-origin-provisioning PROPERTIES TIMEOUT 30)
        target_compile_definitions(devour_agent_bootstrap_readonly PRIVATE ${_devour_agent_bootstrap_definitions} DEVOUR_BOOTSTRAP_READONLY_ONLY=1)
        if(MSVC)
            target_link_options(devour_agent_bootstrap_readonly PRIVATE /DEPENDENTLOADFLAG:0x800)
        endif()
    endif()
    add_executable(devour-update-verifier agent/windows/UpdateVerifierMain.cpp)
    devour_add_windows_version_resource(devour-update-verifier "Devour update verifier" devour-update-verifier.exe VFT_APP)
    target_link_libraries(devour-update-verifier PRIVATE devour_core)
    target_compile_features(devour-update-verifier PRIVATE cxx_std_20)
    devour_enable_warnings(devour-update-verifier)
    devour_stage_release_symbols(devour-vpn-agent devour-vpn-agent)
endif()

if(DEVOUR_BUILD_GUI OR DEVOUR_BUILD_CLIENT_RUNTIME)
    if(DEVOUR_BUILD_GUI AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
        find_program(DEVOUR_PATCHELF_EXECUTABLE patchelf)
        if(NOT DEVOUR_PATCHELF_EXECUTABLE)
            message(
                FATAL_ERROR
                "Linux Qt runtime packaging requires patchelf"
            )
        endif()
        # Qt captures these variables while loading its deploy support. They
        # must be set before find_package(Qt6), not merely before finalization.
        set(QT_DEPLOY_USE_PATCHELF ON)
        set(
            QT_DEPLOY_PATCHELF_EXECUTABLE
            "${DEVOUR_PATCHELF_EXECUTABLE}"
        )
    endif()
    set(DEVOUR_QT_COMPONENTS Core Network)
    if(DEVOUR_BUILD_GUI)
        list(APPEND DEVOUR_QT_COMPONENTS Quick QuickControls2)
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" OR
       (WIN32 AND DEVOUR_BUILD_TESTS))
        list(APPEND DEVOUR_QT_COMPONENTS DBus)
    endif()
    find_package(
        Qt6 6.8
        REQUIRED
        COMPONENTS ${DEVOUR_QT_COMPONENTS}
    )
    # QtQuick.Shapes is a QML module and does not expose a public CMake target
    # in every supported Qt distribution (notably Debian's Qt 6 packages).
    # Link the optional target where Qt ships it, while relying on the QML
    # import/runtime module elsewhere.
    if(DEVOUR_BUILD_GUI)
        find_package(Qt6 6.8 QUIET COMPONENTS QuickShapes)
    endif()
    set(DEVOUR_QT_QUICKSHAPES_LINK_TARGET)
    if(TARGET Qt6::QuickShapes)
        list(APPEND DEVOUR_QT_QUICKSHAPES_LINK_TARGET Qt6::QuickShapes)
    endif()
    if(NOT DEVOUR_EXPECTED_QT_VERSION STREQUAL "" AND
       NOT Qt6_VERSION STREQUAL DEVOUR_EXPECTED_QT_VERSION)
        message(
            FATAL_ERROR
            "Resolved Qt ${Qt6_VERSION}, but this preset requires exact Qt "
            "${DEVOUR_EXPECTED_QT_VERSION}"
        )
    endif()
    if(WIN32)
        get_target_property(DEVOUR_QT_CORE_TYPE Qt6::Core TYPE)
        if(DEVOUR_WINDOWS_STATIC_QT AND
           NOT DEVOUR_QT_CORE_TYPE STREQUAL "STATIC_LIBRARY")
            message(
                FATAL_ERROR
                "DEVOUR_WINDOWS_STATIC_QT requires a static Qt, but ${Qt6_DIR} provides ${DEVOUR_QT_CORE_TYPE}"
            )
        endif()
        if(NOT DEVOUR_WINDOWS_STATIC_QT AND
           DEVOUR_QT_CORE_TYPE STREQUAL "STATIC_LIBRARY")
            message(
                FATAL_ERROR
                "A static Qt at ${Qt6_DIR} requires -DDEVOUR_WINDOWS_STATIC_QT=ON"
            )
        endif()
    endif()
    set(DEVOUR_WINDOWS_QT_CORE_LIBRARY "" CACHE FILEPATH
        "Reviewed local QtCore archive for the static Windows release")
    set(DEVOUR_WINDOWS_QT_CORE_SHA256 "" CACHE STRING
        "Exact SHA-256 of the reviewed local QtCore archive")
    set(DEVOUR_WINDOWS_QT_WIDGETS_LIBRARY "" CACHE FILEPATH
        "Reviewed local QtWidgets archive for the static Windows release")
    set(DEVOUR_WINDOWS_QT_WIDGETS_SHA256 "" CACHE STRING
        "Exact SHA-256 of the reviewed local QtWidgets archive")
    if(DEVOUR_BUILD_GUI AND NOT "${DEVOUR_WINDOWS_QT_CORE_LIBRARY}${DEVOUR_WINDOWS_QT_CORE_SHA256}${DEVOUR_WINDOWS_QT_WIDGETS_LIBRARY}${DEVOUR_WINDOWS_QT_WIDGETS_SHA256}" STREQUAL "")
        find_package(Qt6 ${Qt6_VERSION} EXACT REQUIRED COMPONENTS Widgets)
    endif()
    include(cmake/WindowsQtLibraryOverrides.cmake)
    set(_devour_qt_override_mode)
    if(NOT DEVOUR_BUILD_GUI)
        set(_devour_qt_override_mode CORE_ONLY)
    endif()
    devour_use_windows_qt_libraries(
        "${DEVOUR_WINDOWS_QT_CORE_LIBRARY}" "${DEVOUR_WINDOWS_QT_CORE_SHA256}"
        "${DEVOUR_WINDOWS_QT_WIDGETS_LIBRARY}" "${DEVOUR_WINDOWS_QT_WIDGETS_SHA256}"
        ${_devour_qt_override_mode})
    qt_standard_project_setup(REQUIRES 6.8)

    if(ANDROID)
        set(DEVOUR_RELEASE_METADATA_PLATFORM "android")
        set(DEVOUR_RELEASE_METADATA_ARCHITECTURE "${DEVOUR_ANDROID_ABI}")
    elseif(APPLE)
        set(DEVOUR_RELEASE_METADATA_PLATFORM "apple")
        if(CMAKE_OSX_ARCHITECTURES)
            set(DEVOUR_RELEASE_METADATA_ARCHITECTURE
                "${CMAKE_OSX_ARCHITECTURES}")
            string(REPLACE ";" "-"
                DEVOUR_RELEASE_METADATA_ARCHITECTURE
                "${DEVOUR_RELEASE_METADATA_ARCHITECTURE}")
        else()
            set(DEVOUR_RELEASE_METADATA_ARCHITECTURE
                "${CMAKE_SYSTEM_PROCESSOR}")
        endif()
    else()
        set(DEVOUR_RELEASE_METADATA_PLATFORM "${DEVOUR_TARGET_PLATFORM}")
        set(DEVOUR_RELEASE_METADATA_ARCHITECTURE
            "${CMAKE_SYSTEM_PROCESSOR}")
    endif()
    devour_generate_release_metadata(
        OUTPUT_DIRECTORY
            "${CMAKE_CURRENT_BINARY_DIR}/generated/release"
        SOURCE_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        PLATFORM "${DEVOUR_RELEASE_METADATA_PLATFORM}"
        ARCHITECTURE "${DEVOUR_RELEASE_METADATA_ARCHITECTURE}"
        VERSION "${PROJECT_VERSION}"
        QT_VERSION "${Qt6_VERSION}"
        SOURCE_DATE_EPOCH "1786233600"
        PRODUCTION_RUNTIME "${DEVOUR_PRODUCTION_RUNTIME_CONFIGURED}"
    )
    include(cmake/ClientPublicConfiguration.cmake)
    devour_generate_client_public_configuration()
    set(DEVOUR_WINDOWS_AGENT_BINDING_FILE "")
    if(DEVOUR_WINDOWS_SIGNED_AGENT_BOUND_CONFIGURED)
        set(DEVOUR_WINDOWS_AGENT_BINDING_FILE
            "${CMAKE_CURRENT_BINARY_DIR}/generated/release/Devour.windows-agent-binding.json")
        string(CONCAT DEVOUR_WINDOWS_AGENT_BINDING_CONTENTS
            "{\n"
            "  \"schema\": \"devour.windows-agent-binding.v1\",\n"
            "  \"agentPath\": \"bin/devour-vpn-agent.exe\",\n"
            "  \"agentSha256\": \"${DEVOUR_WINDOWS_PACKAGED_AGENT_SHA256}\",\n"
            "  \"signerCertificateSha256\": \"${DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256_LOWER}\",\n"
            "  \"clientBinding\": \"EXACT_AGENT_SHA256_COMPILED_INTO_CLIENT\",\n"
            "  \"expectedServiceSid\": \"${DEVOUR_WINDOWS_AGENT_EXPECTED_SID}\",\n"
            "  \"verdict\": \"${DEVOUR_WINDOWS_OWN_AGENT_BINDING_VERDICT}\"\n"
            "}\n")
        string(JSON DEVOUR_WINDOWS_AGENT_BINDING_SCHEMA ERROR_VARIABLE
            DEVOUR_WINDOWS_AGENT_BINDING_ERROR GET
            "${DEVOUR_WINDOWS_AGENT_BINDING_CONTENTS}" schema)
        if(DEVOUR_WINDOWS_AGENT_BINDING_ERROR OR
           NOT DEVOUR_WINDOWS_AGENT_BINDING_SCHEMA STREQUAL
               "devour.windows-agent-binding.v1")
            message(FATAL_ERROR
                "Generated Windows agent binding is invalid: ${DEVOUR_WINDOWS_AGENT_BINDING_ERROR}")
        endif()
        file(WRITE "${DEVOUR_WINDOWS_AGENT_BINDING_FILE}"
            "${DEVOUR_WINDOWS_AGENT_BINDING_CONTENTS}")
    endif()

    add_library(
        devour_qt_client
        STATIC
            src/client/QtNetworkClientApi.cpp
            src/client/QtNetworkClientApi.h
            src/client/QtClientApiUdpTransport.cpp
            src/client/QtClientApiUdpTransport.h
            src/client/QtTunnelBoundProxy.cpp
            src/client/QtTunnelBoundProxy.h
            src/client/QtUpdateArtifactDownloader.cpp src/client/QtUpdateArtifactDownloader.h
    )
    target_include_directories(
        devour_qt_client
        PUBLIC
            "${CMAKE_CURRENT_SOURCE_DIR}/src"
    )
    target_link_libraries(
        devour_qt_client
        PUBLIC
            devour_core
            Qt6::Network
        PRIVATE
            nlohmann_json::nlohmann_json
    )
    target_compile_features(devour_qt_client PUBLIC cxx_std_20)
    if(WIN32)
        target_link_libraries(devour_qt_client PRIVATE ws2_32 iphlpapi advapi32)
    endif()
    devour_enable_warnings(devour_qt_client)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" OR
       (WIN32 AND DEVOUR_BUILD_TESTS))
        # The protocol client is platform-neutral and unit tested in
        # devour_core. This target additionally compiles the real Qt system-bus
        # transport on Windows CI without treating that host as Linux evidence.
        add_library(
            devour_linux_system_bus_transport
            STATIC
                src/agent/linux/QtLinuxSystemBusAgentObject.cpp
                src/agent/linux/QtLinuxSystemBusAgentObject.h
                src/agent/linux/QtLinuxPolkitAuthorityTransport.cpp
                src/agent/linux/QtLinuxPrivilegedAgentHost.cpp
                src/agent/linux/QtLinuxPrivilegedAgentHost.h
                src/agent/linux/QtLinuxResolvedHostnameApi.cpp
                src/agent/linux/QtLinuxResolvedHostnameApi.h
                src/agent/linux/QtLinuxTunnelRouteApi.cpp
                src/agent/linux/QtLinuxTunnelRouteApi.h
                src/agent/linux/QtLinuxSystemBusAgentTransport.cpp
        )
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            # DNS publication verifies Linux tunnel-link ownership via netlink.
            target_sources(devour_linux_system_bus_transport PRIVATE
                src/agent/linux/QtLinuxResolvedDnsApi.cpp
                src/agent/linux/QtLinuxResolvedDnsApi.h)
        endif()
        target_include_directories(
            devour_linux_system_bus_transport
            PUBLIC
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_link_libraries(
            devour_linux_system_bus_transport
            PUBLIC
                devour_core
            PRIVATE
                OpenSSL::Crypto
                Qt6::Core
                Qt6::DBus
                Qt6::Network
        )
        target_compile_features(
            devour_linux_system_bus_transport PUBLIC cxx_std_20
        )
        target_compile_definitions(
            devour_linux_system_bus_transport PRIVATE
                DEVOUR_LINUX_AGENT_EXECUTABLE="${CMAKE_INSTALL_FULL_LIBEXECDIR}/devour-vpn-agent"
        )
        devour_enable_warnings(devour_linux_system_bus_transport)
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        qt_add_executable(
            devour_linux_privileged_agent
            src/agent/linux/LinuxPrivilegedAgentMain.cpp
            src/agent/linux/LinuxNetworkRestore.cpp
            src/agent/linux/LinuxNetworkRestore.h
            src/agent/linux/QtLinuxNetworkRestoreHost.cpp
            src/agent/linux/QtLinuxNetworkRestoreHost.h
        )
        set_target_properties(
            devour_linux_privileged_agent
            PROPERTIES
                OUTPUT_NAME devour-vpn-agent
                # The client pins the installed privileged-agent bytes. Use
                # the final package-local RPATH in the build tree so CPack does
                # not rewrite the executable after its SHA-256 is embedded.
                BUILD_WITH_INSTALL_RPATH TRUE
                INSTALL_RPATH "$ORIGIN;$ORIGIN/../lib/devour"
        )
        target_include_directories(
            devour_linux_privileged_agent
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_link_libraries(
            devour_linux_privileged_agent
            PRIVATE
                devour_core
                devour_linux_system_bus_transport
                Qt6::Core
                Qt6::DBus
                Qt6::Network
        )
        target_compile_features(
            devour_linux_privileged_agent PRIVATE cxx_std_20
        )
        if(DEVOUR_LINUX_AMNEZIAWG_CONFIGURED)
            target_compile_definitions(
                devour_linux_privileged_agent
                PRIVATE
                    DEVOUR_AMNEZIAWG_LINUX_SHA256="${awg_linux_expected_sha256}"
                    DEVOUR_AMNEZIAWG_LINUX_EXECUTABLE="${CMAKE_INSTALL_FULL_LIBEXECDIR}/devour/engines/amneziawg/amneziawg-go"
            )
        endif()
        if(DEVOUR_LINUX_HYSTERIA_CONFIGURED)
            target_compile_definitions(
                devour_linux_privileged_agent
                PRIVATE
                    DEVOUR_HYSTERIA_LINUX_SHA256="${hy2_linux_expected_sha256}"
                    DEVOUR_HYSTERIA_LINUX_EXECUTABLE="${CMAKE_INSTALL_FULL_LIBEXECDIR}/devour/engines/hysteria2/hysteria"
            )
        endif()
        if(DEVOUR_LINUX_XRAY_CONFIGURED)
            target_compile_definitions(
                devour_linux_privileged_agent
                PRIVATE
                    DEVOUR_XRAY_LINUX_SHA256="${xray_linux_expected_executable_sha256}"
                    DEVOUR_XRAY_LINUX_EXECUTABLE="${CMAKE_INSTALL_FULL_LIBEXECDIR}/devour/engines/xray/xray"
            )
        endif()
        if(DEVOUR_LINUX_OPENVPN_CONFIGURED)
            target_compile_definitions(
                devour_linux_privileged_agent
                PRIVATE
                    DEVOUR_OPENVPN_LINUX_SHA256="${openvpn_linux_expected_sha256}"
                    DEVOUR_OPENVPN_LINUX_EXECUTABLE="${CMAKE_INSTALL_FULL_LIBEXECDIR}/devour/engines/openvpn/openvpn"
            )
        endif()
        devour_enable_warnings(devour_linux_privileged_agent)
        devour_embed_linux_qt_conf(devour_linux_privileged_agent)
        devour_stage_release_symbols(
            devour_linux_privileged_agent devour-vpn-agent)

        add_library(
            devour_linux_secure_storage
            STATIC
                src/client/linux/LinuxSecretServiceRecordStore.cpp
                src/client/linux/LinuxSecretServiceRecordStore.h
                src/client/linux/LinuxFileRecordStore.cpp
                src/client/linux/LinuxFileRecordStore.h
                src/client/linux/LinuxSecretServiceLifecycleStores.cpp
                src/client/linux/LinuxSecretServiceLifecycleStores.h
        )
        target_include_directories(
            devour_linux_secure_storage
            PUBLIC
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_link_libraries(
            devour_linux_secure_storage
            PUBLIC
                devour_core
            PRIVATE
                OpenSSL::Crypto
                Qt6::Core
                Qt6::DBus
        )
        target_compile_features(
            devour_linux_secure_storage PUBLIC cxx_std_20
        )
        devour_enable_warnings(devour_linux_secure_storage)
    elseif(WIN32 AND DEVOUR_BUILD_TESTS)
        # Compile the complete Qt D-Bus and typed-store path on every host.
        # The platform lock is a fail-closed stub here; only a real Linux build
        # can provide native XDG ownership/mode/flock acceptance evidence.
        add_library(
            devour_linux_secure_storage_host_contract
            STATIC
                src/client/linux/LinuxSecretServiceRecordStore.cpp
                src/client/linux/LinuxSecretServiceRecordStore.h
                src/client/linux/LinuxSecretServiceLifecycleStores.cpp
                src/client/linux/LinuxSecretServiceLifecycleStores.h
        )
        target_include_directories(
            devour_linux_secure_storage_host_contract
            PUBLIC
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_compile_definitions(
            devour_linux_secure_storage_host_contract
            PRIVATE
                DEVOUR_LINUX_STORAGE_HOST_CONTRACT=1
        )
        target_link_libraries(
            devour_linux_secure_storage_host_contract
            PUBLIC
                devour_core
            PRIVATE
                OpenSSL::Crypto
                Qt6::Core
                Qt6::DBus
        )
        target_compile_features(
            devour_linux_secure_storage_host_contract PUBLIC cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_secure_storage_host_contract
        )
    endif()

    if(ANDROID)
        add_library(
            devour_android_secure_storage
            STATIC
                src/agent/android/AndroidKeystoreMobileStageProfileBackend.cpp
                src/agent/android/AndroidKeystoreMobileStageProfileBackend.h
                src/client/android/AndroidKeystoreRecordStore.cpp
                src/client/android/AndroidKeystoreRecordStore.h
                src/client/android/AndroidKeystoreLifecycleStores.cpp
                src/client/android/AndroidKeystoreLifecycleStores.h
                src/client/android/AndroidKeystoreSelfHostedKeyStore.cpp
                src/client/android/AndroidKeystoreSelfHostedKeyStore.h
        )
        target_include_directories(
            devour_android_secure_storage
            PUBLIC
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_link_libraries(
            devour_android_secure_storage
            PUBLIC
                devour_core
            PRIVATE
                Qt6::Core
        )
        target_compile_features(
            devour_android_secure_storage PUBLIC cxx_std_20
        )
        devour_enable_warnings(devour_android_secure_storage)
    elseif(WIN32 AND DEVOUR_BUILD_TESTS)
        # Compile the complete typed Android storage path on the Windows
        # verification host. The JNI operation itself is a fail-closed stub;
        # only Android device tests may claim Keystore or AtomicFile evidence.
        add_library(
            devour_android_secure_storage_host_contract
            STATIC
                src/agent/android/AndroidKeystoreMobileStageProfileBackend.cpp
                src/agent/android/AndroidKeystoreMobileStageProfileBackend.h
                src/client/android/AndroidKeystoreRecordStore.cpp
                src/client/android/AndroidKeystoreRecordStore.h
                src/client/android/AndroidKeystoreLifecycleStores.cpp
                src/client/android/AndroidKeystoreLifecycleStores.h
                src/client/android/AndroidKeystoreSelfHostedKeyStore.cpp
                src/client/android/AndroidKeystoreSelfHostedKeyStore.h
        )
        target_include_directories(
            devour_android_secure_storage_host_contract
            PUBLIC
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_compile_definitions(
            devour_android_secure_storage_host_contract
            PRIVATE
                DEVOUR_ANDROID_STORAGE_HOST_CONTRACT=1
        )
        target_link_libraries(
            devour_android_secure_storage_host_contract
            PUBLIC
                devour_core
            PRIVATE
                Qt6::Core
        )
        target_compile_features(
            devour_android_secure_storage_host_contract
            PUBLIC
                cxx_std_20
        )
        devour_enable_warnings(
            devour_android_secure_storage_host_contract
        )
    endif()

    if(ANDROID)
        add_library(
            devour_android_vpn_service_bridge
            STATIC
                src/agent/android/AndroidVpnServiceBridge.cpp
                src/agent/android/AndroidVpnServiceBridge.h
                src/agent/android/AndroidMobileVpnPlatformRuntime.cpp
                src/agent/android/AndroidMobileVpnPlatformRuntime.h
        )
        target_include_directories(
            devour_android_vpn_service_bridge
            PUBLIC
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_link_libraries(
            devour_android_vpn_service_bridge
            PUBLIC
                devour_core
            PRIVATE
                Qt6::Core
        )
        target_compile_features(
            devour_android_vpn_service_bridge PUBLIC cxx_std_20
        )
        devour_enable_warnings(devour_android_vpn_service_bridge)
    elseif(WIN32 AND DEVOUR_BUILD_TESTS)
        # Compile the JNI facade on the available host. Its non-Android branch
        # must always publish ServiceUnavailable and cannot call Java.
        add_library(
            devour_android_vpn_service_bridge_host_contract
            STATIC
                src/agent/android/AndroidVpnServiceBridge.cpp
                src/agent/android/AndroidVpnServiceBridge.h
                src/agent/android/AndroidMobileVpnPlatformRuntime.cpp
                src/agent/android/AndroidMobileVpnPlatformRuntime.h
        )
        target_include_directories(
            devour_android_vpn_service_bridge_host_contract
            PUBLIC
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_compile_definitions(
            devour_android_vpn_service_bridge_host_contract
            PRIVATE
                DEVOUR_ANDROID_VPN_HOST_CONTRACT=1
        )
        target_link_libraries(
            devour_android_vpn_service_bridge_host_contract
            PUBLIC
                devour_core
        )
        target_compile_features(
            devour_android_vpn_service_bridge_host_contract PUBLIC cxx_std_20
        )
        devour_enable_warnings(
            devour_android_vpn_service_bridge_host_contract
        )
    endif()

    if(WIN32 AND DEVOUR_BUILD_TESTS)
        # Compile the Apple shared-Keychain handoff facade on the available
        # host. Its non-Apple branch must consume the payload and fail closed.
        add_library(
            devour_apple_packet_tunnel_handoff_host_contract
            STATIC
                src/agent/apple/ApplePacketTunnelHandoffStore.cpp
                src/agent/apple/ApplePacketTunnelHandoffStore.h
        )
        target_include_directories(
            devour_apple_packet_tunnel_handoff_host_contract
            PUBLIC
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_compile_definitions(
            devour_apple_packet_tunnel_handoff_host_contract
            PRIVATE
                DEVOUR_APPLE_PACKET_TUNNEL_HOST_CONTRACT=1
        )
        target_link_libraries(
            devour_apple_packet_tunnel_handoff_host_contract
            PUBLIC
                devour_core
        )
        target_compile_features(
            devour_apple_packet_tunnel_handoff_host_contract
            PUBLIC
                cxx_std_20
        )
        devour_enable_warnings(
            devour_apple_packet_tunnel_handoff_host_contract
        )
    endif()

    if(ANDROID)
        add_library(
            devour_android_platform_runtime
            STATIC
                src/failover/android/AndroidPlatformRuntime.cpp
                src/failover/android/AndroidPlatformRuntime.h
        )
        target_include_directories(
            devour_android_platform_runtime
            PUBLIC
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_link_libraries(
            devour_android_platform_runtime
            PUBLIC
                devour_core
            PRIVATE
                Qt6::Core
        )
        target_compile_features(
            devour_android_platform_runtime PUBLIC cxx_std_20
        )
        devour_enable_warnings(devour_android_platform_runtime)
    elseif(WIN32 AND DEVOUR_BUILD_TESTS)
        # Compile the complete typed Android lease/network/time facade on the
        # Windows verifier. JNI is an unconditional fail-closed stub here;
        # only target/device tests may claim Android OS primitive evidence.
        add_library(
            devour_android_platform_runtime_host_contract
            STATIC
                src/failover/android/AndroidPlatformRuntime.cpp
                src/failover/android/AndroidPlatformRuntime.h
        )
        target_include_directories(
            devour_android_platform_runtime_host_contract
            PUBLIC
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_compile_definitions(
            devour_android_platform_runtime_host_contract
            PRIVATE
                DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT=1
        )
        target_link_libraries(
            devour_android_platform_runtime_host_contract
            PUBLIC
                devour_core
        )
        target_compile_features(
            devour_android_platform_runtime_host_contract PUBLIC cxx_std_20
        )
        devour_enable_warnings(
            devour_android_platform_runtime_host_contract
        )
    endif()

    include(cmake/ClientRuntimeTargets.cmake)
endif()

if(DEVOUR_BUILD_GUI)
    add_library(
        devour_application
        STATIC
            app/ApplicationController.cpp
            app/ApplicationController.h
            app/KeyPoolController.cpp app/KeyPoolController.h
            app/KeyPoolQrDecoder.cpp app/KeyPoolQrDecoder.h
            app/SelfHostedInstallerController.cpp app/SelfHostedInstallerController.h
            src/client/Libssh2SelfHostedInstallRemote.cpp src/client/Libssh2SelfHostedInstallRemote.h
            app/BackgroundMemoryGuard.cpp
            app/BackgroundMemoryGuard.h
    )

    if(NOT DEVOUR_TARGET_MOBILE)
        target_sources(devour_application PRIVATE
            app/AgentLogSwitch.cpp app/AgentLogSwitch.h
            app/DesktopDiagnostics.cpp app/DesktopDiagnostics.h)
    endif()

    if(WIN32)
        target_sources(
            devour_application
            PRIVATE
                app/WindowsUsersRuntime.cpp app/WindowsUsersRuntime.h
        )
        target_link_libraries(devour_application PRIVATE psapi)
    elseif(ANDROID)
        find_package(Qt6 ${Qt6_VERSION} EXACT REQUIRED COMPONENTS CorePrivate)
        target_sources(
            devour_application
            PRIVATE
                app/AndroidDiagnostics.cpp app/AndroidDiagnostics.h
                app/AndroidProfileRenewal.cpp app/AndroidProfileRenewal.h
        )
        target_link_libraries(devour_application PRIVATE Qt6::CorePrivate)
    endif()

    find_package(Libssh2 1.11.1 CONFIG REQUIRED)
    devour_require_resolved_dependency_from_vcpkg("libssh2" "${Libssh2_DIR}")
    target_link_libraries(devour_application PRIVATE Libssh2::libssh2)
    qt_add_resources(devour_application devour_self_hosted_installer
        PREFIX "/devour/self-hosted"
        BASE "${CMAKE_SOURCE_DIR}/resources/self-hosted"
        FILES "${CMAKE_SOURCE_DIR}/resources/self-hosted/install-xray.py")

    target_include_directories(
        devour_application
        PUBLIC
            "${CMAKE_CURRENT_SOURCE_DIR}"
        PRIVATE
            "${CMAKE_CURRENT_BINARY_DIR}/generated"
    )

    target_link_libraries(
        devour_application
        PUBLIC
            devour_client_runtime
            devour_core
            Qt6::Core
        PRIVATE
            devour_qt_client
            Qt6::Gui
    )
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_libraries(
            devour_application
            PRIVATE
                devour_linux_secure_storage
                devour_linux_system_bus_transport
        )
    endif()
    if(ANDROID)
        target_link_libraries(
            devour_application
            PRIVATE
                devour_android_secure_storage
                devour_android_platform_runtime
                devour_android_vpn_service_bridge
        )
    endif()
    if(DEVOUR_ENABLE_DEMO_MODE)
        target_link_libraries(
            devour_application
            PUBLIC
                devour_fake_agent
        )
    endif()
    target_compile_definitions(
        devour_application
        PUBLIC
            DEVOUR_ENABLE_DEMO_MODE=$<BOOL:${DEVOUR_ENABLE_DEMO_MODE}>
    )
    target_compile_features(devour_application PUBLIC cxx_std_20)
    devour_enable_warnings(devour_application)

    set(
        DEVOUR_QML_FILE_ALIASES
        App.qml
        components/AppButton.qml
        components/AppComboBox.qml
        components/AppMenu.qml
        components/AppMenuItem.qml
        components/ApplicationSplitDraftPanel.qml
        components/InverseSplitDraftPanel.qml
        components/AppDialog.qml
        components/AppSwitch.qml
        components/AppRadioButton.qml
        components/AppSearchField.qml
        components/AppIcon.qml
        components/BottomTabBar.qml
        components/ConnectionButton.qml
        components/CustomServerDialog.qml
        components/SelfHostedInstallDialog.qml
        components/DiagnosticsReportDialog.qml
        components/SubscriptionNotificationAdapter.qml
        components/LabeledField.qml
        components/NavigationRow.qml
        components/OfflineProfileDialog.qml
        components/OpenVpnLanDialog.qml
        components/PageHeader.qml
        components/PrivacyNotice.qml
        components/RouteProtocolSettings.qml
        components/RouteSettings.qml
        components/SettingCard.qml
        components/SheetHeader.qml
        components/StatusBadge.qml
        components/ToggleRow.qml
        components/TrayIcon.qml
        components/WindowChrome.qml
        pages/AboutPage.qml
        pages/ActivationPage.qml
        pages/ApplicationSettingsPage.qml
        pages/PrivacyPage.qml
        components/ProtectionPanel.qml
        components/ExitModeChoice.qml
        components/ProtectionModeChoice.qml
        components/UpdatePanel.qml
        components/UpdateNotice.qml
        components/DevicesPanel.qml
        components/WindowsUsersPanel.qml
        components/PairingPanel.qml
        pages/ConnectionPage.qml
        pages/HomePage.qml
        pages/LocationsPage.qml
        pages/ModsPage.qml
        pages/ModPanelPage.qml
        pages/ServerDirectoryPage.qml
        pages/SplitTunnelingPage.qml
        pages/RoutingRulesPage.qml
        pages/TrafficJournalPage.qml
        pages/ServersPage.qml
        pages/SettingsPage.qml
        pages/LocalNetworkPage.qml
        theme/Diagnostics.qml
        theme/Theme.qml
    )
    set(DEVOUR_QML_FILES)
    foreach(DEVOUR_QML_FILE_ALIAS IN LISTS DEVOUR_QML_FILE_ALIASES)
        set(
            DEVOUR_QML_FILE
            "${CMAKE_CURRENT_SOURCE_DIR}/qml/${DEVOUR_QML_FILE_ALIAS}"
        )
        list(APPEND DEVOUR_QML_FILES "${DEVOUR_QML_FILE}")
        set_source_files_properties(
            "${DEVOUR_QML_FILE}"
            PROPERTIES QT_RESOURCE_ALIAS "${DEVOUR_QML_FILE_ALIAS}"
        )
    endforeach()
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/qml/theme/Theme.qml"
        "${CMAKE_CURRENT_SOURCE_DIR}/qml/theme/Diagnostics.qml"
        PROPERTIES QT_QML_SINGLETON_TYPE TRUE
    )

    # Keep the executable's source directory scoped to qml/. The Qt QML import
    # scanner recursively scans a target's source directory; creating this
    # target from the repository root would also scan tests/ and generated
    # build trees below out/ and leak their imports into production packages.
    # It also keeps QML cache output paths free of sibling-directory '..'
    # segments, which Ninja cannot materialize reliably on Windows.
    add_subdirectory(qml)
    if(WIN32)
        enable_language(RC)
        set(
            DEVOUR_WINDOWS_APP_ICON
            "${CMAKE_CURRENT_SOURCE_DIR}/app/windows/Devour.ico"
        )
        if(NOT EXISTS "${DEVOUR_WINDOWS_APP_ICON}")
            message(FATAL_ERROR
                "Windows application icon is missing: ${DEVOUR_WINDOWS_APP_ICON}")
        endif()
        configure_file(
            app/Devour.rc.in
            "${CMAKE_CURRENT_BINARY_DIR}/generated/app/Devour.rc"
            @ONLY
        )
        target_sources(
            Devour
            PRIVATE
                "${CMAKE_CURRENT_BINARY_DIR}/generated/app/Devour.rc"
        )
        # Build for the GUI subsystem. Without this the loader allocates a
        # console, so every user gets a black window behind the application
        # for as long as it runs, and anything Qt writes to stderr is shown to
        # them. The test targets below set this to FALSE deliberately -- they
        # are console programs -- which is why its absence here was easy to
        # miss.
        set_target_properties(Devour PROPERTIES WIN32_EXECUTABLE TRUE)
        # Taskbar overlay badge (ITaskbarList3 in app/main.cpp).
        target_link_libraries(Devour PRIVATE ole32 uuid)
    endif()
    if(APPLE)
        set_source_files_properties(
            "${DEVOUR_RELEASE_LICENSE_FILE}"
            "${DEVOUR_RELEASE_NOTICE_FILE}"
            "${DEVOUR_RELEASE_SBOM_FILE}"
            "${DEVOUR_RELEASE_MATERIALS_FILE}"
            "${DEVOUR_CLIENT_PUBLIC_CONFIGURATION_FILE}"
            PROPERTIES
                MACOSX_PACKAGE_LOCATION "Resources/release"
        )
        target_sources(
            Devour
            PRIVATE
                "${DEVOUR_RELEASE_LICENSE_FILE}"
                "${DEVOUR_RELEASE_NOTICE_FILE}"
                "${DEVOUR_RELEASE_SBOM_FILE}"
                "${DEVOUR_RELEASE_MATERIALS_FILE}"
                "${DEVOUR_CLIENT_PUBLIC_CONFIGURATION_FILE}"
        )
        set_target_properties(
            Devour
            PROPERTIES
                MACOSX_BUNDLE TRUE
                MACOSX_BUNDLE_BUNDLE_NAME "Devour"
                MACOSX_BUNDLE_GUI_IDENTIFIER
                    "${DEVOUR_PACKAGE_IDENTIFIER}"
                MACOSX_BUNDLE_SHORT_VERSION_STRING
                    "${PROJECT_VERSION}"
                MACOSX_BUNDLE_BUNDLE_VERSION
                    "${DEVOUR_PACKAGE_VERSION_CODE}"
                XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER
                    "${DEVOUR_PACKAGE_IDENTIFIER}"
        )
        devour_add_apple_packet_tunnel(Devour)
    endif()
    if(ANDROID AND NOT DEVOUR_ANDROID_APP_FINALIZED_IN_QML)
        message(FATAL_ERROR
            "Android Devour must be configured and finalized in qml/")
    endif()

    if(NOT ANDROID AND DEVOUR_MOBILE_OPENVPN3_CONFIGURED)
        qt_add_resources(
            Devour devour_mobile_openvpn3_license
            PREFIX "/licenses/openvpn3"
            BASE
                "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/LICENSES"
            FILES
                "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/LICENSES/MPL-2.0.txt"
        )
    endif()

    if(NOT ANDROID)
        target_link_libraries(
            Devour
            PRIVATE
                devour_application
                Qt6::Quick
                Qt6::QuickControls2
                ${DEVOUR_QT_QUICKSHAPES_LINK_TARGET}
        )
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        devour_embed_linux_qt_conf(Devour)
        # Some distro Qt packages install individual plugin package configs but
        # omit the aggregate *Plugins.cmake files. Load and select the runtime
        # plugins explicitly so Qt's deployment API can produce a runnable TGZ
        # instead of an executable with no QPA/TLS/image backends.
        set(
            DEVOUR_LINUX_QT_GUI_PLUGIN_PACKAGES
            QXcbIntegrationPlugin
            QWaylandIntegrationPlugin
            QOffscreenIntegrationPlugin
            QXcbEglIntegrationPlugin
            QXcbGlxIntegrationPlugin
            QComposePlatformInputContextPlugin
            QIbusPlatformInputContextPlugin
            QGifPlugin
            QICOPlugin
            QJpegPlugin
        )
        set(
            DEVOUR_LINUX_QT_NETWORK_PLUGIN_PACKAGES
            QTlsBackendCertOnlyPlugin
            QTlsBackendOpenSSLPlugin
            QGlibNetworkInformationPlugin
            QNetworkManagerNetworkInformationPlugin
        )
        set(DEVOUR_LINUX_QT_DEPLOY_PLUGIN_TARGETS)
        set(DEVOUR_LINUX_QT_DEPLOY_PLUGIN_NAMES)
        foreach(
            DEVOUR_LINUX_QT_PLUGIN_PACKAGE
            IN LISTS DEVOUR_LINUX_QT_GUI_PLUGIN_PACKAGES
        )
            find_package(
                "Qt6${DEVOUR_LINUX_QT_PLUGIN_PACKAGE}"
                QUIET CONFIG
                PATHS "${Qt6Gui_DIR}"
                NO_DEFAULT_PATH
            )
            if(TARGET "Qt6::${DEVOUR_LINUX_QT_PLUGIN_PACKAGE}")
                list(
                    APPEND DEVOUR_LINUX_QT_DEPLOY_PLUGIN_TARGETS
                    "Qt6::${DEVOUR_LINUX_QT_PLUGIN_PACKAGE}"
                )
                list(
                    APPEND DEVOUR_LINUX_QT_DEPLOY_PLUGIN_NAMES
                    "${DEVOUR_LINUX_QT_PLUGIN_PACKAGE}"
                )
            endif()
        endforeach()
        foreach(
            DEVOUR_LINUX_QT_PLUGIN_PACKAGE
            IN LISTS DEVOUR_LINUX_QT_NETWORK_PLUGIN_PACKAGES
        )
            find_package(
                "Qt6${DEVOUR_LINUX_QT_PLUGIN_PACKAGE}"
                QUIET CONFIG
                PATHS "${Qt6Network_DIR}"
                NO_DEFAULT_PATH
            )
            if(TARGET "Qt6::${DEVOUR_LINUX_QT_PLUGIN_PACKAGE}")
                list(
                    APPEND DEVOUR_LINUX_QT_DEPLOY_PLUGIN_TARGETS
                    "Qt6::${DEVOUR_LINUX_QT_PLUGIN_PACKAGE}"
                )
                list(
                    APPEND DEVOUR_LINUX_QT_DEPLOY_PLUGIN_NAMES
                    "${DEVOUR_LINUX_QT_PLUGIN_PACKAGE}"
                )
            endif()
        endforeach()
        if(DEVOUR_LINUX_QT_DEPLOY_PLUGIN_TARGETS)
            qt_import_plugins(
                Devour
                INCLUDE ${DEVOUR_LINUX_QT_DEPLOY_PLUGIN_TARGETS}
            )
            # Qt's deploy finalizer normally discovers dynamic plugins through
            # each Qt module's generated aggregate *Plugins.cmake metadata.
            # Debian splits the individual plugin packages out but omits that
            # aggregate metadata. Supply the same target property on a private
            # interface dependency so the supported Qt deployment API retains
            # the selected QPA, input, image, TLS, and network backends.
            add_library(devour_linux_qt_runtime_plugins INTERFACE)
            set_property(
                TARGET devour_linux_qt_runtime_plugins
                PROPERTY _qt_plugins
                    ${DEVOUR_LINUX_QT_DEPLOY_PLUGIN_NAMES}
            )
            target_link_libraries(
                Devour
                PRIVATE devour_linux_qt_runtime_plugins
            )
        endif()
    endif()

    if(NOT ANDROID)
        target_include_directories(
            Devour
            PRIVATE
                "${CMAKE_CURRENT_BINARY_DIR}/generated"
        )

        devour_enable_warnings(Devour)

        if(DEVOUR_WINDOWS_STATIC_QT)
            # A static QtCore keeps its build prefix as the plugin/QML search
            # root, which on a user machine may be a writable path. The embedded
            # qt.conf resolves relative to the executable, keeping the search
            # inside the protected install root like the shared-Qt bin/qt.conf.
            qt_add_resources(
                Devour
                devour_static_qt_conf
                PREFIX "/qt/etc"
                BASE "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows"
                FILES "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/qt.conf"
            )
        endif()

        if(NOT DEVOUR_TARGET_MOBILE)
            # The notification-area icon (qml/components/TrayIcon.qml). PNG,
            # not the .ico, because PNG decoding is built into QtGui while
            # .ico needs an image-format plugin a static build may not link.
            qt_add_resources(
                Devour
                devour_tray_icon
                PREFIX "/devour"
                BASE "${CMAKE_CURRENT_SOURCE_DIR}/app"
                FILES
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/tray-icon.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/tray-connected.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/tray-attention.png"
                    # Window/taskbar icon (QGuiApplication::setWindowIcon).
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-16.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-24.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-32.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-48.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-64.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-256.png"
                    # The same, with the shield-check badge, while connected.
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-connected-16.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-connected-24.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-connected-32.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-connected-48.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-connected-64.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/app-icon-connected-256.png"
                    # Taskbar overlay badge while connected (ITaskbarList3).
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/taskbar-connected-16.png"
                    "${CMAKE_CURRENT_SOURCE_DIR}/app/taskbar-connected-32.png"
            )
        endif()

        # Country flags (ISO 3166 alpha-2, flat PNG 80 px wide in each flag's
        # own proportions, public-domain designs)
        # beside the exit locations the operator offers. Generic: the app
        # knows no operator's countries, only how to draw any of them.
        file(GLOB DEVOUR_FLAG_FILES
            "${CMAKE_CURRENT_SOURCE_DIR}/app/flags/*.png")
        qt_add_resources(
            Devour
            devour_flags
            PREFIX "/devour/flags"
            BASE "${CMAKE_CURRENT_SOURCE_DIR}/app/flags"
            FILES ${DEVOUR_FLAG_FILES}
        )
        # ISO 3166 code -> English country name, for the same labels.
        qt_add_resources(
            Devour
            devour_countries
            PREFIX "/devour"
            BASE "${CMAKE_CURRENT_SOURCE_DIR}/app"
            FILES "${CMAKE_CURRENT_SOURCE_DIR}/app/countries.json"
        )
        # Keep every selectable language in the packaged executable. Explicit
        # inputs also fail configuration if a catalog was omitted from a merge.
        set(DEVOUR_TRANSLATION_FILES)
        foreach(language IN ITEMS ru en de fr hi zh es)
            list(APPEND DEVOUR_TRANSLATION_FILES
                "${CMAKE_CURRENT_SOURCE_DIR}/app/i18n/devour_${language}.qm")
        endforeach()
        if(DEVOUR_TRANSLATION_FILES)
            qt_add_resources(
                Devour
                devour_translations
                PREFIX "/devour/i18n"
                BASE "${CMAKE_CURRENT_SOURCE_DIR}/app/i18n"
                FILES ${DEVOUR_TRANSLATION_FILES}
            )
        endif()

        # Devour loads the reusable Devour QML module at runtime. Scope its
        # deployment scan to the production QML tree explicitly before the target
        # is finalized, so test-only imports never become runtime dependencies.
        set_target_properties(
            Devour
            PROPERTIES
                QT_QML_IMPORT_SCANNER_EXTRA_ROOT_PATHS
                    "${CMAKE_CURRENT_SOURCE_DIR}/qml"
        )
        qt_finalize_target(Devour)
    endif()
    if(NOT DEVOUR_TARGET_MOBILE)
        if(WIN32 AND NOT DEVOUR_WINDOWS_STATIC_QT)
            # windeployqt discovers the DirectX shader compiler and the MSVC
            # redistributable through the Visual Studio developer environment.
            # Without it CPack can still return success while silently omitting
            # dxcompiler.dll, dxil.dll, and vc_redist.x64.exe. Fail before the
            # install graph mutates a package staging tree. A static Qt build
            # links Qt, its plugins/QML and the CRT into the executables and
            # deploys none of these files.
            install(CODE [[
                if("$ENV{VCINSTALLDIR}" STREQUAL "")
                    message(
                        FATAL_ERROR
                        "Windows packaging requires the Visual Studio developer environment; use scripts/verify-windows-desktop.ps1 -Package"
                    )
                endif()
            ]] COMPONENT Runtime)
        endif()
        if(WIN32)
            if(DEVOUR_WINDOWS_SIGNED_AGENT_BOUND_CONFIGURED)
                install(
                    PROGRAMS "${DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE}"
                    DESTINATION "${CMAKE_INSTALL_BINDIR}"
                    RENAME devour-vpn-agent.exe
                    COMPONENT Runtime
                )
            else()
                install(
                    TARGETS devour-vpn-agent
                    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
                    COMPONENT Runtime
                )
            endif()
            install(
                PROGRAMS scripts/provision-agent.ps1 scripts/windows/install-devour.ps1
                    scripts/windows/devour-user-account.ps1
                    scripts/windows/devour-install-diagnostics.ps1
                DESTINATION .
                COMPONENT Runtime
            )
            add_dependencies(Devour devour_installer_native)
            install(FILES "${DEVOUR_INSTALLER_NATIVE_DLL}" "${DEVOUR_INSTALLER_NATIVE_LOADER}"
                DESTINATION . COMPONENT Runtime)
            install(TARGETS devour_msi_guard RUNTIME DESTINATION install-support COMPONENT Runtime)
            if(DEVOUR_UPDATE_AUTHORITY_CONFIGURED)
                install(PROGRAMS "${DEVOUR_WINDOWS_PACKAGED_UPDATE_VERIFIER}" RENAME devour-update-verifier.exe
                    DESTINATION "${CMAKE_INSTALL_BINDIR}" COMPONENT Runtime)
            else()
                install(TARGETS devour-update-verifier RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}" COMPONENT Runtime)
            endif()
            if(DEVOUR_WINDOWS_WIREGUARDNT_CONFIGURED)
                install(
                    FILES
                        "${DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY}"
                        "${DEVOUR_WINDOWS_WIREGUARDNT_MANIFEST}"
                        "${DEVOUR_WINDOWS_WIREGUARDNT_ARCHIVE}"
                        "${DEVOUR_WINDOWS_WIREGUARDNT_LICENSE}"
                    DESTINATION
                        "${CMAKE_INSTALL_BINDIR}/engines/wireguard"
                    COMPONENT Runtime
                )
            endif()
            if(DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_CONFIGURED)
                install(
                    FILES
                        "${DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY}"
                        "${DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_MANIFEST}"
                        "${DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LICENSE}"
                        "${DEVOUR_WINDOWS_AMNEZIAWG_GO_MOD}"
                        "${DEVOUR_WINDOWS_AMNEZIAWG_GO_SUM}"
                    DESTINATION
                        "${CMAKE_INSTALL_BINDIR}/engines/amneziawg"
                    COMPONENT Runtime
                )
                install(
                    FILES
                        "${DEVOUR_WINDOWS_AMNEZIAWG_WINTUN_LIBRARY}"
                    DESTINATION "${CMAKE_INSTALL_BINDIR}"
                    COMPONENT Runtime
                )
            endif()
            if(DEVOUR_WINDOWS_HYSTERIA_CONFIGURED)
                install(
                    FILES
                        "${DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE}"
                        "${DEVOUR_WINDOWS_HYSTERIA_MANIFEST}"
                        "${DEVOUR_WINDOWS_HYSTERIA_LICENSE}"
                    DESTINATION
                        "${CMAKE_INSTALL_BINDIR}/engines/hysteria2"
                    COMPONENT Runtime
                )
            endif()
            if(DEVOUR_WINDOWS_XRAY_CONFIGURED)
                install(
                    FILES
                        "${DEVOUR_GEODATA_DIR}/geoip.dat"
                        "${DEVOUR_GEODATA_DIR}/geosite.dat"
                    DESTINATION
                        "${CMAKE_INSTALL_BINDIR}/engines/xray"
                    COMPONENT Runtime
                )
                install(
                    FILES
                        "${DEVOUR_WINDOWS_XRAY_EXECUTABLE}"
                        "${DEVOUR_WINDOWS_XRAY_MANIFEST}"
                        "${DEVOUR_WINDOWS_XRAY_WINTUN}"
                        "${DEVOUR_WINDOWS_XRAY_LICENSE}"
                        "${DEVOUR_WINDOWS_XRAY_WINTUN_LICENSE}"
                    DESTINATION
                        "${CMAKE_INSTALL_BINDIR}/engines/xray"
                    COMPONENT Runtime
                )
            endif()
            if(DEVOUR_WINDOWS_OPENVPN_CONFIGURED)
                install(
                    FILES
                        "${DEVOUR_WINDOWS_OPENVPN_INSTALLER}"
                        "${DEVOUR_WINDOWS_OPENVPN_MANIFEST}"
                        "${DEVOUR_WINDOWS_OPENVPN_LICENSE}"
                    DESTINATION
                        "${CMAKE_INSTALL_BINDIR}/engines/openvpn"
                    COMPONENT Runtime
                )
            endif()
        endif()
        install(
            TARGETS Devour
            BUNDLE DESTINATION .
            RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
            COMPONENT Runtime
        )
        # Beside Devour: devour-cli starts the binary in its own directory.
        if(TARGET devour-cli)
            install(
                TARGETS devour-cli
                RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
                COMPONENT Runtime
            )
        endif()
        if(DEVOUR_CLIENT_API_UDP_CONFIGURED)
            install(PROGRAMS "${DEVOUR_CLIENT_API_UDP_HELPER_EXECUTABLE}"
                DESTINATION "${CMAKE_INSTALL_BINDIR}/engines/client-api-udp"
                COMPONENT Runtime)
            # Licences, notices and the helper's source ship with it; the
            # scripts that built it name this workspace's own directories and
            # mean nothing on a user's machine.
            install(DIRECTORY "${DEVOUR_CLIENT_API_UDP_MATERIALS_DIRECTORY}/"
                DESTINATION "${CMAKE_INSTALL_BINDIR}/engines/client-api-udp/materials"
                COMPONENT Runtime
                PATTERN "build-client-api-udp*" EXCLUDE)
        endif()
        set(DEVOUR_RELEASE_INSTALL_FILES
            "${DEVOUR_RELEASE_LICENSE_FILE}"
            "${DEVOUR_RELEASE_NOTICE_FILE}"
            "${DEVOUR_RELEASE_SBOM_FILE}"
            "${DEVOUR_RELEASE_MATERIALS_FILE}"
            "${DEVOUR_CLIENT_PUBLIC_CONFIGURATION_FILE}")
        if(NOT DEVOUR_WINDOWS_AGENT_BINDING_FILE STREQUAL "")
            list(APPEND DEVOUR_RELEASE_INSTALL_FILES
                "${DEVOUR_WINDOWS_AGENT_BINDING_FILE}")
        endif()
        # The install root is the application folder on Windows, but /usr on
        # Linux: loose /usr/LICENSE and /usr/NOTICE collide with any other
        # package doing the same (dpkg refuses to overwrite them). Linux keeps
        # the release metadata together under the package's doc directory.
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            set(DEVOUR_RELEASE_INSTALL_DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/devour")
        else()
            set(DEVOUR_RELEASE_INSTALL_DESTINATION .)
        endif()
        install(
            FILES ${DEVOUR_RELEASE_INSTALL_FILES}
            DESTINATION "${DEVOUR_RELEASE_INSTALL_DESTINATION}"
            COMPONENT Runtime
        )
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            set(DEVOUR_LINUX_QT_LICENSE_MATERIALS_DIRECTORY "" CACHE PATH
                "Verified official Qt 6.11.0 license materials for Linux packages")
            if(NOT DEVOUR_LINUX_QT_LICENSE_MATERIALS_DIRECTORY STREQUAL "")
                if(NOT IS_DIRECTORY "${DEVOUR_LINUX_QT_LICENSE_MATERIALS_DIRECTORY}")
                    message(FATAL_ERROR "Linux Qt license materials directory does not exist")
                endif()
                install(DIRECTORY "${DEVOUR_LINUX_QT_LICENSE_MATERIALS_DIRECTORY}/"
                    DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/devour/qt-6.11.0"
                    COMPONENT Runtime)
            endif()
            configure_file(
                linux/systemd/devour-vpn-agent.service.in
                "${CMAKE_CURRENT_BINARY_DIR}/devour-vpn-agent.service"
                @ONLY
            )
            configure_file(
                linux/dbus/app.devour.client.Agent1.service.in
                "${CMAKE_CURRENT_BINARY_DIR}/app.devour.client.Agent1.service"
                @ONLY
            )
            configure_file(
                linux/systemd/devour-network-restore.service.in
                "${CMAKE_CURRENT_BINARY_DIR}/devour-network-restore.service"
                @ONLY
            )
            configure_file(
                linux/dbus/app.devour.client.NetworkRestore1.service.in
                "${CMAKE_CURRENT_BINARY_DIR}/app.devour.client.NetworkRestore1.service"
                @ONLY
            )
            install(
                TARGETS devour_linux_privileged_agent
                RUNTIME DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}"
                COMPONENT Runtime
            )
            if(DEVOUR_LINUX_AMNEZIAWG_CONFIGURED)
                install(
                    PROGRAMS "${DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE}"
                    DESTINATION
                        "${CMAKE_INSTALL_LIBEXECDIR}/devour/engines/amneziawg"
                    COMPONENT Runtime
                )
                install(
                    FILES
                        "${DEVOUR_LINUX_AMNEZIAWG_MANIFEST}"
                        "${DEVOUR_LINUX_AMNEZIAWG_SOURCE_ARCHIVE}"
                        "${DEVOUR_LINUX_AMNEZIAWG_LICENSE}"
                        "${DEVOUR_LINUX_AMNEZIAWG_GO_MOD}"
                        "${DEVOUR_LINUX_AMNEZIAWG_GO_SUM}"
                    DESTINATION
                        "${CMAKE_INSTALL_LIBEXECDIR}/devour/engines/amneziawg"
                    COMPONENT Runtime
                )
            endif()
            if(DEVOUR_LINUX_HYSTERIA_CONFIGURED)
                install(
                    PROGRAMS "${DEVOUR_LINUX_HYSTERIA_EXECUTABLE}"
                    DESTINATION
                        "${CMAKE_INSTALL_LIBEXECDIR}/devour/engines/hysteria2"
                    COMPONENT Runtime
                )
                install(
                    FILES
                        "${DEVOUR_LINUX_HYSTERIA_MANIFEST}"
                        "${DEVOUR_LINUX_HYSTERIA_SOURCE_ARCHIVE}"
                        "${DEVOUR_LINUX_HYSTERIA_DEPENDENCY_PATCH}"
                        "${DEVOUR_LINUX_HYSTERIA_LICENSE}"
                        ${DEVOUR_LINUX_HYSTERIA_PROVENANCE_FILES}
                    DESTINATION
                        "${CMAKE_INSTALL_LIBEXECDIR}/devour/engines/hysteria2"
                    COMPONENT Runtime
                )
            endif()
            if(DEVOUR_LINUX_OPENVPN_CONFIGURED)
                install(
                    PROGRAMS "${DEVOUR_LINUX_OPENVPN_EXECUTABLE}"
                    DESTINATION
                        "${CMAKE_INSTALL_LIBEXECDIR}/devour/engines/openvpn"
                    COMPONENT Runtime
                )
                install(
                    FILES
                        "${DEVOUR_LINUX_OPENVPN_MANIFEST}"
                        "${DEVOUR_LINUX_OPENVPN_SOURCE_ARCHIVE}"
                        "${DEVOUR_LINUX_OPENVPN_SOURCE_SIGNATURE}"
                        "${DEVOUR_LINUX_OPENVPN_SECURITY_KEY}"
                        "${DEVOUR_LINUX_OPENVPN_OPENVPN_COPYING}"
                        "${DEVOUR_LINUX_OPENVPN_OPENSSL_LICENSE}"
                        "${DEVOUR_LINUX_OPENVPN_LIBCAP_LICENSE}"
                        "${DEVOUR_LINUX_OPENVPN_MUSL_LICENSE}"
                        "${DEVOUR_LINUX_OPENVPN_GCC_COPYING}"
                        "${DEVOUR_LINUX_OPENVPN_GCC_RUNTIME}"
                    DESTINATION
                        "${CMAKE_INSTALL_LIBEXECDIR}/devour/engines/openvpn"
                    COMPONENT Runtime
                )
            endif()
            if(DEVOUR_LINUX_XRAY_CONFIGURED)
                install(
                    FILES
                        "${DEVOUR_GEODATA_DIR}/geoip.dat"
                        "${DEVOUR_GEODATA_DIR}/geosite.dat"
                    DESTINATION
                        "${CMAKE_INSTALL_LIBEXECDIR}/devour/engines/xray"
                    COMPONENT Runtime
                )
                install(
                    PROGRAMS "${DEVOUR_LINUX_XRAY_EXECUTABLE}"
                    DESTINATION
                        "${CMAKE_INSTALL_LIBEXECDIR}/devour/engines/xray"
                    COMPONENT Runtime
                )
                install(
                    FILES
                        "${DEVOUR_LINUX_XRAY_MANIFEST}"
                        "${DEVOUR_LINUX_XRAY_ARCHIVE}"
                        "${DEVOUR_LINUX_XRAY_DIGEST}"
                        "${DEVOUR_LINUX_XRAY_SOURCE_ARCHIVE}"
                        "${DEVOUR_LINUX_XRAY_GO_MOD}"
                        "${DEVOUR_LINUX_XRAY_GO_SUM}"
                        "${DEVOUR_LINUX_XRAY_LICENSE}"
                    DESTINATION
                        "${CMAKE_INSTALL_LIBEXECDIR}/devour/engines/xray"
                    COMPONENT Runtime
                )
            endif()
            install(
                FILES
                    "${CMAKE_CURRENT_BINARY_DIR}/devour-vpn-agent.service"
                    "${CMAKE_CURRENT_BINARY_DIR}/devour-network-restore.service"
                # systemd only reads <prefix>/lib/systemd/system; GNUInstallDirs'
                # multiarch LIBDIR (lib/x86_64-linux-gnu on a fresh Debian/Ubuntu
                # configure) would hide the unit from systemctl and the postinst.
                DESTINATION "lib/systemd/system"
                COMPONENT Runtime
            )
            install(
                FILES
                    linux/dbus/app.devour.client.Agent1.conf
                DESTINATION "${CMAKE_INSTALL_DATADIR}/dbus-1/system.d"
                COMPONENT Runtime
            )
            install(
                FILES
                    "${CMAKE_CURRENT_BINARY_DIR}/app.devour.client.Agent1.service"
                    "${CMAKE_CURRENT_BINARY_DIR}/app.devour.client.NetworkRestore1.service"
                DESTINATION "${CMAKE_INSTALL_DATADIR}/dbus-1/system-services"
                COMPONENT Runtime
            )
            install(
                FILES
                    linux/polkit/app.devour.client.agent.policy
                DESTINATION "${CMAKE_INSTALL_DATADIR}/polkit-1/actions"
                COMPONENT Runtime
            )
            # Administrators control the tunnel from any session (SSH, console,
            # sudo). polkit >= 0.106 reads the vendor rule directly; for 0.105
            # the postinst copies the .pkla into its vendor directory.
            install(
                FILES
                    linux/polkit/50-app.devour.client.agent.rules
                DESTINATION "${CMAKE_INSTALL_DATADIR}/polkit-1/rules.d"
                COMPONENT Runtime
            )
            install(
                FILES
                    linux/polkit/app.devour.client.agent.pkla
                DESTINATION "${CMAKE_INSTALL_DATADIR}/devour/polkit"
                COMPONENT Runtime
            )
            install(
                FILES linux/applications/app.devour.client.desktop
                DESTINATION "${CMAKE_INSTALL_DATADIR}/applications"
                COMPONENT Runtime
            )
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            devour_generate_linux_qt_deploy_script(Devour DEVOUR_DEPLOY_SCRIPT)
        elseif(NOT DEVOUR_WINDOWS_STATIC_QT)
            qt_generate_deploy_qml_app_script(
                TARGET Devour
                OUTPUT_SCRIPT DEVOUR_DEPLOY_SCRIPT
                DEPLOY_USER_QML_MODULES_ON_UNSUPPORTED_PLATFORM
                NO_TRANSLATIONS
                DEPLOY_TOOL_OPTIONS
                    --skip-plugin-types qmltooling
            )
        endif()
        if(NOT DEVOUR_WINDOWS_STATIC_QT)
            install(SCRIPT "${DEVOUR_DEPLOY_SCRIPT}" COMPONENT Runtime)
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            foreach(DEVOUR_LINUX_REQUIRED_QPA_PLUGIN IN ITEMS
                    Qt6::QOffscreenIntegrationPlugin
                    Qt6::QWaylandIntegrationPlugin)
                if(NOT TARGET "${DEVOUR_LINUX_REQUIRED_QPA_PLUGIN}")
                    message(FATAL_ERROR
                        "Linux production packaging requires ${DEVOUR_LINUX_REQUIRED_QPA_PLUGIN}")
                endif()
            endforeach()
            # Qt's generic deployer normally selects XCB for the Gui module.
            # Retain both required alternatives explicitly: Wayland for desktop
            # sessions and offscreen for package smoke/diagnostics. The deploy
            # script also scans Wayland as an additional module so its Qt
            # libraries and runtime integration plugins are deployed first.
            install(
                FILES
                    "$<TARGET_FILE:Qt6::QOffscreenIntegrationPlugin>"
                    "$<TARGET_FILE:Qt6::QWaylandIntegrationPlugin>"
                DESTINATION lib/devour/plugins/platforms
                COMPONENT Runtime
            )
            # Qt 6.11.0 serializes the QML deploy macro's multi-value plugin
            # filters as one semicolon-prefixed argument when they are mixed
            # with NO_TRANSLATIONS. Prune only the package-owned optional
            # plugins after the normal dependency deployment instead of
            # patching the pinned third-party Qt kit.
            configure_file(
                cmake/LinuxQtRuntimePrune.cmake.in
                "${CMAKE_CURRENT_BINARY_DIR}/LinuxQtRuntimePrune.cmake"
                @ONLY
            )
            install(
                SCRIPT
                    "${CMAKE_CURRENT_BINARY_DIR}/LinuxQtRuntimePrune.cmake"
                COMPONENT Runtime
            )
            configure_file(
                cmake/LinuxQtRuntimeRpath.cmake.in
                "${CMAKE_CURRENT_BINARY_DIR}/LinuxQtRuntimeRpath.cmake"
                @ONLY
            )
            # Distro Qt libraries are commonly stripped of their upstream
            # relative RPATH. Restore a package-local lookup after Qt copies
            # the runtime so indirect Qt dependencies never fall back to a
            # host installation with a different patch level.
            install(
                SCRIPT
                    "${CMAKE_CURRENT_BINARY_DIR}/LinuxQtRuntimeRpath.cmake"
                COMPONENT Runtime
            )
        endif()

        set(CPACK_PACKAGE_NAME "Devour")
        set(CPACK_PACKAGE_VENDOR "Devour")
        set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
            "Devour cross-platform VPN client")
        set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
        set(
            CPACK_PACKAGE_FILE_NAME
            "Devour-${PROJECT_VERSION}-${CMAKE_SYSTEM_NAME}-${CMAKE_SYSTEM_PROCESSOR}"
        )
        if(WIN32)
            set(CPACK_GENERATOR "ZIP")
            # Keep the default release artifact relocatable. The dedicated
            # build-windows-msi.ps1 handoff opts into WiX after binding the
            # installer to an audited ZIP and a passing security summary.
            set(CPACK_PACKAGE_INSTALL_DIRECTORY "Devour")
            set(CPACK_WIX_VERSION "4")
            set(CPACK_WIX_UPGRADE_GUID
                "3293EA6A-A489-504C-B448-46C35EB18FB8")
            set(CPACK_WIX_INSTALL_SCOPE "perMachine")
            set(CPACK_WIX_ARCHITECTURE "x64")
            set(CPACK_WIX_TEMPLATE
                "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/devour-wix-template.in")
            set(CPACK_WIX_PRODUCT_ICON "${DEVOUR_WINDOWS_APP_ICON}")
            # One-page installer: license, Install, finish with an optional
            # launch. No setup-type or directory choice, so every install and
            # every same-UpgradeCode update lands in Program Files.
            set(CPACK_WIX_UI_REF "WixUI_Minimal")
            set(
                CPACK_WIX_EXTRA_SOURCES
                "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/devour-desktop-shortcut.wxs"
                "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/devour-root-guard.wxs"
            )
            set(CPACK_WIX_PATCH_FILE
                "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/devour-desktop-shortcut-patch.xml")
            # The first page says Update/Repair instead of Install when an
            # older or the same version is installed (WixUI string overrides).
            set(CPACK_WIX_CULTURES "en-US")
            set(CPACK_WIX_BUILD_EXTRA_FLAGS
                "-loc"
                "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/devour-installer-en-us.wxl")
            list(APPEND CPACK_WIX_BUILD_EXTRA_FLAGS
                "-d" "DevourGuardDirectory=Devour" "-d" "DevourGuardFile=provision-agent.ps1"
                "-d" "DevourGuardComponentGuid=BF36405B-D4EA-5D98-B199-AA1397335B27"
                "-d" "DevourPackageFileVersion=${PROJECT_VERSION}.0"
                "-d" "DevourMsiGuardDll=${CMAKE_CURRENT_BINARY_DIR}/devour_msi_guard.dll")
        elseif(APPLE)
            set(CPACK_GENERATOR "DragNDrop")
        else()
            # Keep the relocatable TGZ for portable/offline acceptance while
            # also producing a native Debian-family installer with explicit
            # dependency and systemd lifecycle metadata.
            set(CPACK_GENERATOR "TGZ;DEB")
            set(CPACK_DEBIAN_PACKAGE_NAME "devour")
            set(CPACK_DEBIAN_PACKAGE_MAINTAINER
                "Devour Release Engineering <release@devour.invalid>")
            set(CPACK_DEBIAN_PACKAGE_HOMEPAGE "https://devour.invalid")
            set(CPACK_DEBIAN_PACKAGE_SECTION "net")
            set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
            set(CPACK_DEBIAN_PACKAGE_RELEASE "1")
            set(CPACK_DEBIAN_FILE_NAME "DEB-DEFAULT")
            set(CPACK_DEBIAN_COMPRESSION_TYPE "zstd")
            set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
            # Qt and its non-system dependency closure are bundled. Keep the
            # glibc/display/D-Bus/systemd libraries and privileged runtime
            # tooling explicit with names shared by Jammy and Debian 13.
            string(CONCAT CPACK_DEBIAN_PACKAGE_DEPENDS
                "libc6 (>= 2.35), dbus, init-system-helpers (>= 1.62), "
                "libdbus-1-3, libsystemd0, libegl1, libgl1, "
                "libwayland-client0, libwayland-cursor0, "
                "libwayland-egl1, libx11-6, libx11-xcb1, libxcb1, "
                "libxcb-cursor0, libxcb-glx0, libxcb-icccm4, "
                "libxcb-image0, libxcb-keysyms1, libxcb-randr0, "
                "libxcb-render0, libxcb-render-util0, libxcb-shape0, "
                "libxcb-shm0, libxcb-sync1, libxcb-xfixes0, libxcb-xkb1, "
                "libxkbcommon0, libxkbcommon-x11-0, iproute2, nftables, polkitd | policykit-1, "
                "gnome-keyring | keepassxc, "
                "systemd, systemd-resolved | systemd (<< 250)")
            configure_file(packaging/linux/deb/postinst "${CMAKE_CURRENT_BINARY_DIR}/deb/postinst" @ONLY)
            set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
                "${CMAKE_CURRENT_SOURCE_DIR}/packaging/linux/deb/preinst"
                "${CMAKE_CURRENT_BINARY_DIR}/deb/postinst"
                "${CMAKE_CURRENT_SOURCE_DIR}/packaging/linux/deb/prerm"
                "${CMAKE_CURRENT_SOURCE_DIR}/packaging/linux/deb/postrm")
            set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION ON)
        endif()
        set(CPACK_INCLUDE_TOPLEVEL_DIRECTORY ON)
        include(CPack)
    endif()
endif()

if(WIN32)
    # Run the real export inventory on every installer build, including builds
    # with unit tests disabled. A header macro must never become a DLL literal.
    add_custom_target(devour_windows_native_entrypoints_check
        COMMAND "${DEVOUR_NATIVE_ENTRYPOINT_TEST}" "${CMAKE_CURRENT_SOURCE_DIR}"
            "${DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY}" "${DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY}"
        DEPENDS "${DEVOUR_NATIVE_ENTRYPOINT_TEST}" VERBATIM)
    add_dependencies(devour_installer_native devour_windows_native_entrypoints_check)
    add_dependencies(devour_msi_guard devour_windows_native_entrypoints_check)
endif()

# Amnezia share keys use Qt's qCompress framing, but the bounded importer is
# Qt-free. Reuse the already pinned bundled zlib where the static Qt kit has
# one; headless/system-Qt builds use the platform zlib development package.
add_library(devour_import_zlib INTERFACE)
if(TARGET Qt6::BundledZLIB)
    get_target_property(devour_qt_core_includes Qt6::Core INTERFACE_INCLUDE_DIRECTORIES)
    find_path(DEVOUR_IMPORT_ZLIB_INCLUDE_DIRECTORY zlib.h
        HINTS ${devour_qt_core_includes} PATH_SUFFIXES QtZlib NO_DEFAULT_PATH REQUIRED)
    # Qt's patched public zlib header uses qglobal.h and Q_CORE_EXPORT. Apply
    # its matching kit includes/definitions only to this importer source.
    target_include_directories(devour_import_zlib INTERFACE "${DEVOUR_IMPORT_ZLIB_INCLUDE_DIRECTORY}")
    target_link_libraries(devour_import_zlib INTERFACE Qt6::BundledZLIB Qt6::Core)
    set_property(SOURCE src/client/PoolWireGuardImport.cpp APPEND PROPERTY
        INCLUDE_DIRECTORIES "${devour_qt_core_includes}")
    set_property(SOURCE src/client/PoolWireGuardImport.cpp APPEND PROPERTY
        COMPILE_DEFINITIONS "$<TARGET_PROPERTY:Qt6::Core,INTERFACE_COMPILE_DEFINITIONS>")
    set_property(SOURCE src/client/PoolWireGuardImport.cpp APPEND PROPERTY
        COMPILE_OPTIONS "$<TARGET_PROPERTY:Qt6::Core,INTERFACE_COMPILE_OPTIONS>")
else()
    find_package(ZLIB REQUIRED)
    set(DEVOUR_IMPORT_ZLIB_INCLUDE_DIRECTORY "${ZLIB_INCLUDE_DIRS}")
    target_link_libraries(devour_import_zlib INTERFACE ZLIB::ZLIB)
endif()
set(devour_import_zlib_source_includes "${DEVOUR_IMPORT_ZLIB_INCLUDE_DIRECTORY}")
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # An explicit -isystem /usr/include on this source precedes libstdc++'s
    # headers and breaks their #include_next <stdlib.h> with GCC's system kit.
    list(REMOVE_ITEM devour_import_zlib_source_includes
        ${CMAKE_CXX_IMPLICIT_INCLUDE_DIRECTORIES})
endif()
set_property(SOURCE src/client/PoolWireGuardImport.cpp APPEND PROPERTY
    INCLUDE_DIRECTORIES "${devour_import_zlib_source_includes}")
target_link_libraries(devour_core PRIVATE "$<LINK_ONLY:devour_import_zlib>")

if(DEVOUR_BUILD_TESTS)
    foreach(c11_case IN ITEMS WindowsUserReattachReceipt WindowsClientUserScope)
        string(REGEX REPLACE "([a-z])([A-Z])" "\\1_\\2" c11_target "${c11_case}")
        string(TOLOWER "${c11_target}" c11_target)
        add_executable(devour_${c11_target}_tests tests/unit/${c11_case}Tests.cpp)
        target_link_libraries(devour_${c11_target}_tests PRIVATE devour_core nlohmann_json::nlohmann_json)
        target_compile_features(devour_${c11_target}_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_${c11_target}_tests)
        string(REPLACE "_" "-" c11_registration "${c11_target}")
        add_test(NAME ${c11_registration} COMMAND devour_${c11_target}_tests)
    endforeach()
    add_executable(devour_windows_client_user_contract_tests tests/unit/WindowsClientUserContractTests.cpp)
    target_link_libraries(devour_windows_client_user_contract_tests PRIVATE devour_core)
    target_compile_features(devour_windows_client_user_contract_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_windows_client_user_contract_tests)
    add_test(NAME windows-client-user-contract COMMAND devour_windows_client_user_contract_tests)
    if(WIN32)
        add_executable(devour_windows_gui_process_hardening_tests
            tests/unit/WindowsGuiProcessHardeningTests.cpp app/WindowsGuiProcessHardening.cpp)
        target_include_directories(devour_windows_gui_process_hardening_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_windows_gui_process_hardening_tests PRIVATE advapi32)
        target_compile_features(devour_windows_gui_process_hardening_tests PRIVATE cxx_std_20)
        set_target_properties(devour_windows_gui_process_hardening_tests PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        devour_enable_warnings(devour_windows_gui_process_hardening_tests)
        add_test(NAME windows-gui-process-hardening COMMAND devour_windows_gui_process_hardening_tests)
        add_library(devour_msi_guard_fixture SHARED packaging/windows/DevourMsiGuard.cpp)
        target_compile_definitions(devour_msi_guard_fixture PRIVATE DEVOUR_MSI_GUARD_TEST=1)
        target_link_libraries(devour_msi_guard_fixture PRIVATE msi shell32 ole32 advapi32 bcrypt userenv wtsapi32 nlohmann_json::nlohmann_json)
        target_compile_definitions(devour_msi_guard_fixture PRIVATE
            DEVOUR_MSI_AGENT_EXPECTED_SHA256="${DEVOUR_WINDOWS_AGENT_EXPECTED_SHA256}")
        target_compile_features(devour_msi_guard_fixture PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(devour_msi_guard_fixture PRIVATE /utf-8)
        endif()
        set_target_properties(devour_msi_guard_fixture PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        add_executable(devour_inert_msi_session tests/helpers/WindowsInertMsiSession.cpp)
        add_executable(devour_windows_msi_guard_boundary_tests tests/unit/WindowsMsiGuardBoundaryTests.cpp)
        target_link_libraries(devour_windows_msi_guard_boundary_tests PRIVATE msi shell32 ole32 advapi32 bcrypt userenv wtsapi32 nlohmann_json::nlohmann_json)
        target_compile_definitions(devour_windows_msi_guard_boundary_tests PRIVATE DEVOUR_MSI_GUARD_TEST=1
            DEVOUR_MSI_AGENT_EXPECTED_SHA256="${DEVOUR_WINDOWS_AGENT_EXPECTED_SHA256}")
        if(MSVC)
            target_compile_options(devour_windows_msi_guard_boundary_tests PRIVATE /utf-8)
        endif()
        target_compile_features(devour_windows_msi_guard_boundary_tests PRIVATE cxx_std_20)
        set_target_properties(devour_windows_msi_guard_boundary_tests PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        add_test(NAME windows-msi-guard-boundary COMMAND devour_windows_msi_guard_boundary_tests)
        add_executable(devour_windows_installer_console_tail_stub tests/helpers/WindowsInstallerConsoleTailStub.cpp)
        target_compile_features(devour_windows_installer_console_tail_stub PRIVATE cxx_std_20)
        set_target_properties(devour_windows_installer_console_tail_stub PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        add_dependencies(devour_windows_msi_guard_boundary_tests devour_windows_installer_console_tail_stub)
        add_test(NAME windows-installer-native-console-tail COMMAND devour_windows_msi_guard_boundary_tests
            --native-console-tail "$<TARGET_FILE:devour_windows_installer_console_tail_stub>")
        set_tests_properties(windows-installer-native-console-tail PROPERTIES TIMEOUT 10)
        add_test(NAME windows-installer-guard-recovery COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsInstallerGuardRecoveryTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}"
            -GuardBoundaryExecutable "$<TARGET_FILE:devour_windows_msi_guard_boundary_tests>")
        set_tests_properties(windows-installer-guard-recovery PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
        add_executable(devour_windows_interactive_launch_stub tests/helpers/WindowsInteractiveLaunchStub.cpp)
        add_executable(devour_windows_interactive_user_launch_tests tests/unit/WindowsInteractiveUserLaunchTests.cpp)
        target_compile_features(devour_windows_interactive_launch_stub PRIVATE cxx_std_20)
        target_compile_features(devour_windows_interactive_user_launch_tests PRIVATE cxx_std_20)
        target_link_libraries(devour_windows_interactive_user_launch_tests PRIVATE advapi32 userenv wtsapi32 shell32 ole32 bcrypt)
        set_target_properties(devour_windows_interactive_launch_stub devour_windows_interactive_user_launch_tests
            PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        add_dependencies(devour_windows_interactive_user_launch_tests devour_windows_interactive_launch_stub)
        if(MSVC)
            target_compile_options(devour_windows_interactive_launch_stub PRIVATE /utf-8)
            target_compile_options(devour_windows_interactive_user_launch_tests PRIVATE /utf-8)
        endif()
        add_test(NAME windows-interactive-user-launch COMMAND devour_windows_interactive_user_launch_tests
            "$<TARGET_FILE:devour_windows_interactive_launch_stub>")
        set_tests_properties(windows-interactive-user-launch PROPERTIES TIMEOUT 30)
        add_test(NAME windows-interactive-user-launch-inert COMMAND devour_windows_interactive_user_launch_tests --inert-contract)
        set_tests_properties(windows-interactive-user-launch-inert PROPERTIES TIMEOUT 30)
        add_executable(devour_windows_setup_policy_tests tests/unit/WindowsSetupPolicyTests.cpp)
        target_compile_features(devour_windows_setup_policy_tests PRIVATE cxx_std_20)
        target_link_libraries(devour_windows_setup_policy_tests PRIVATE bcrypt crypt32 wintrust advapi32 shell32 ole32 userenv wtsapi32 msi)
        set_target_properties(devour_windows_setup_policy_tests PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        if(MSVC)
            target_compile_options(devour_windows_setup_policy_tests PRIVATE /utf-8)
        endif()
        add_test(NAME windows-setup-policy COMMAND devour_windows_setup_policy_tests "${DEVOUR_WINDOWS_OPENVPN_INSTALLER}")
        set_tests_properties(windows-setup-policy PROPERTIES TIMEOUT 30)
        add_executable(devour_windows_minimum_build_real_os_tests tests/unit/WindowsMinimumBuildRealOsTests.cpp)
        target_compile_features(devour_windows_minimum_build_real_os_tests PRIVATE cxx_std_20)
        target_link_libraries(devour_windows_minimum_build_real_os_tests PRIVATE advapi32)
        set_target_properties(devour_windows_minimum_build_real_os_tests PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        add_dependencies(devour_windows_minimum_build_real_os_tests devour_msi_guard)
        add_test(NAME windows-minimum-build-real-os COMMAND devour_windows_minimum_build_real_os_tests
            "$<TARGET_FILE:devour_msi_guard>")
        set_tests_properties(windows-minimum-build-real-os PROPERTIES TIMEOUT 30)
        add_test(NAME windows-minimum-build-real-os-compat COMMAND devour_windows_minimum_build_real_os_tests
            "$<TARGET_FILE:devour_msi_guard>" --require-version-shim)
        set_tests_properties(windows-minimum-build-real-os-compat PROPERTIES TIMEOUT 30 ENVIRONMENT "__COMPAT_LAYER=VISTARTM")
        add_test(NAME windows-setup-cl1-contract COMMAND powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsSetupCl1ContractTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        set_tests_properties(windows-setup-cl1-contract PROPERTIES TIMEOUT 30)
        add_executable(devour_windows_installer_092_policy_tests tests/unit/WindowsInstaller092PolicyTests.cpp)
        target_include_directories(devour_windows_installer_092_policy_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_compile_features(devour_windows_installer_092_policy_tests PRIVATE cxx_std_20)
        set_target_properties(devour_windows_installer_092_policy_tests PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        if(MSVC)
            target_compile_options(devour_windows_installer_092_policy_tests PRIVATE /utf-8)
        endif()
        add_test(NAME windows-installer-092-policy COMMAND devour_windows_installer_092_policy_tests)
        add_test(NAME windows-installer-092-regressions COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsInstaller092Regressions.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_executable(devour_windows_msi_guard_transaction_tests tests/unit/WindowsMsiGuardTransactionTests.cpp)
        target_compile_features(devour_windows_msi_guard_transaction_tests PRIVATE cxx_std_20)
        target_include_directories(devour_windows_msi_guard_transaction_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        set_target_properties(devour_windows_msi_guard_transaction_tests PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        add_test(NAME windows-msi-guard-transaction COMMAND devour_windows_msi_guard_transaction_tests)
        add_test(NAME windows-installer-native COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsInstallerNativeTests.ps1"
            -SourceRoot "${CMAKE_CURRENT_SOURCE_DIR}" -HelperDirectory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}")
        add_test(NAME windows-native-entrypoints COMMAND "${DEVOUR_NATIVE_ENTRYPOINT_TEST}"
            "${CMAKE_CURRENT_SOURCE_DIR}" "${DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY}" "${DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY}")
        set_tests_properties(windows-native-entrypoints PROPERTIES TIMEOUT 30)
        add_test(NAME windows-rollback-102-regressions COMMAND powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsRollback102Regressions.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-owned-adapter-debt-104 COMMAND powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsOwnedAdapterDebt104Tests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        set_tests_properties(windows-owned-adapter-debt-104 PROPERTIES TIMEOUT 30)
        add_test(NAME windows-hysteria-owner-build-contract COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsHysteriaOwnerBuildContractTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-msi-relocation-sequence COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsMsiRelocationSequenceTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-msi-selective-upgrade COMMAND powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsMsiSelectiveUpgradeTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-installer-resilience COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsInstallerResilienceTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-installer-scenario-recovery COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsInstallerScenarioRecoveryTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}" -HelperDirectory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}")
        add_test(NAME windows-owned-service-configuration COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsOwnedServiceConfigurationTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-installer-msi-transaction COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsInstallerMsiTransactionTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_inert_msi_session PRIVATE msi)
        set_target_properties(devour_inert_msi_session PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        add_executable(devour_windows_individual_user_account_tests tests/unit/WindowsIndividualUserAccountTests.cpp)
        add_executable(devour_windows_installer_acl_tests tests/unit/WindowsInstallerAclTests.cpp)
        target_compile_definitions(devour_windows_installer_acl_tests PRIVATE DEVOUR_INSTALLER_ACL_TEST=1)
        target_link_libraries(devour_windows_installer_acl_tests PRIVATE advapi32)
        target_compile_features(devour_windows_installer_acl_tests PRIVATE cxx_std_20)
        set_target_properties(devour_windows_installer_acl_tests PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        if(MSVC)
            target_compile_options(devour_windows_installer_acl_tests PRIVATE /utf-8)
        endif()
        add_test(NAME windows-installer-acl COMMAND devour_windows_installer_acl_tests)
        set_tests_properties(windows-installer-acl PROPERTIES TIMEOUT 30)
        add_test(NAME windows-installer-acl-loader COMMAND powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsInstallerAclLoaderTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        set_tests_properties(windows-installer-acl-loader PROPERTIES TIMEOUT 30)
        add_test(NAME windows-installer-cl1-regressions COMMAND powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsInstallerCl1RegressionTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}" -HelperDirectory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}")
        set_tests_properties(windows-installer-cl1-regressions PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
        target_link_libraries(devour_windows_individual_user_account_tests PRIVATE devour_core)
        target_compile_features(devour_windows_individual_user_account_tests PRIVATE cxx_std_20)
        add_test(NAME windows-individual-user-account COMMAND devour_windows_individual_user_account_tests)
        add_executable(devour_windows_process_image_cache_stub tests/helpers/WindowsProcessImageCacheStub.cpp)
        target_compile_features(devour_windows_process_image_cache_stub PRIVATE cxx_std_20)
        set_target_properties(devour_windows_process_image_cache_stub PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        add_executable(devour_windows_process_image_cache_tests tests/unit/WindowsProcessImageCacheTests.cpp)
        target_link_libraries(devour_windows_process_image_cache_tests PRIVATE devour_core)
        target_compile_features(devour_windows_process_image_cache_tests PRIVATE cxx_std_20)
        add_dependencies(devour_windows_process_image_cache_tests devour_windows_process_image_cache_stub)
        add_test(NAME windows-process-image-cache COMMAND devour_windows_process_image_cache_tests
            "$<TARGET_FILE:devour_windows_process_image_cache_stub>")
        set_tests_properties(windows-process-image-cache PROPERTIES TIMEOUT 100 RUN_SERIAL TRUE)
        add_executable(devour_windows_foreign_vpn_telemetry_stub tests/helpers/WindowsForeignVpnTelemetryStub.cpp)
        target_compile_features(devour_windows_foreign_vpn_telemetry_stub PRIVATE cxx_std_20)
        set_target_properties(devour_windows_foreign_vpn_telemetry_stub PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        add_executable(devour_windows_foreign_vpn_transport_tests tests/unit/WindowsForeignVpnTransportTests.cpp)
        add_executable(devour_foreign_vpn_probe tools/diagnostics/WindowsForeignVpnProbe.cpp)
        target_link_libraries(devour_foreign_vpn_probe PRIVATE devour_core)
        target_compile_features(devour_foreign_vpn_probe PRIVATE cxx_std_20)
        set_target_properties(devour_foreign_vpn_probe PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        target_link_libraries(devour_windows_foreign_vpn_transport_tests PRIVATE devour_core)
        target_compile_features(devour_windows_foreign_vpn_transport_tests PRIVATE cxx_std_20)
        add_dependencies(devour_windows_foreign_vpn_transport_tests devour_windows_foreign_vpn_telemetry_stub)
        add_test(NAME windows-foreign-vpn-transport COMMAND devour_windows_foreign_vpn_transport_tests
            "$<TARGET_FILE:devour_windows_foreign_vpn_telemetry_stub>")
        set_tests_properties(windows-foreign-vpn-transport PROPERTIES TIMEOUT 15)
        add_test(NAME windows-service-recovery-0423 COMMAND powershell.exe -NoProfile -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsServiceRecovery0423Tests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        # The installer PowerShell fixtures import the pinned helper DLL. A core
        # (GUI-less) build has no other consumer of it, so build it for the tests.
        if(TARGET devour_installer_native AND NOT TARGET devour_test_installer_native)
            add_custom_target(devour_test_installer_native ALL)
            add_dependencies(devour_test_installer_native devour_installer_native)
        endif()
        add_test(NAME windows-individual-user-evidence COMMAND powershell.exe -NoProfile -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsIndividualUserEvidenceTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}" -HelperDirectory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}")
        add_test(NAME install-diagnostics COMMAND powershell.exe -NoProfile -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/InstallDiagnosticsTests.ps1" -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        # Reserve the CTest slots for the exhaustive property workers. This
        # check visits the entire production origin graph and can take hours.
        set_tests_properties(install-diagnostics PROPERTIES PROCESSORS 8 TIMEOUT 14400
            ENVIRONMENT "DEVOUR_PRIMARY_PROPERTY_WORKERS=8")
        add_test(NAME windows-prepared-openvpn-receipt COMMAND powershell.exe -NoProfile -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsPreparedOpenVpnReceiptTests.ps1" -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-xray-install-package COMMAND powershell.exe -NoProfile -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsXrayInstallPackageTests.ps1" -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-hysteria2-install-package COMMAND powershell.exe -NoProfile -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsHysteria2InstallPackageTests.ps1" -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_executable(devour_windows_agent_bootstrap_tests tests/unit/WindowsAgentBootstrapTests.cpp)
        target_link_libraries(devour_windows_agent_bootstrap_tests PRIVATE devour_core)
        target_compile_features(devour_windows_agent_bootstrap_tests PRIVATE cxx_std_20)
        add_test(NAME windows-agent-bootstrap COMMAND devour_windows_agent_bootstrap_tests)
        add_test(NAME windows-bootstrap-ancestor-parity COMMAND powershell.exe -NoProfile -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsBootstrapAncestorParityTests.ps1" -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}" -NativeExecutable "$<TARGET_FILE:devour_windows_agent_bootstrap_tests>")
        add_test(NAME windows-openvpn-preflight COMMAND powershell.exe -NoProfile -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsOpenVpnPreflightTests.ps1" -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}" -HelperDirectory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}")
        add_executable(devour_windows_client_users_admin_tests tests/unit/WindowsClientUsersAdminTests.cpp)
        target_link_libraries(devour_windows_client_users_admin_tests PRIVATE devour_core)
        target_compile_features(devour_windows_client_users_admin_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_client_users_admin_tests)
        add_test(NAME windows-client-users-admin COMMAND devour_windows_client_users_admin_tests)
        add_test(NAME windows-client-users-provisioning COMMAND powershell.exe
            -NoProfile -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsClientUsersProvisioningTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
    endif()
    include(CTest)
    enable_testing()

    if(WIN32 AND TARGET Qt6::Core)
        add_executable(devour_windows_client_storage_route_tests tests/unit/WindowsClientStorageRouteTests.cpp app/ClientAccounts.cpp)
        target_include_directories(devour_windows_client_storage_route_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
        target_link_libraries(devour_windows_client_storage_route_tests PRIVATE devour_core Qt6::Core)
        target_compile_features(devour_windows_client_storage_route_tests PRIVATE cxx_std_20)
        add_test(NAME windows-client-storage-route COMMAND devour_windows_client_storage_route_tests)
        add_executable(devour_windows_known_folder_storage_root_tests tests/unit/WindowsKnownFolderStorageRootTests.cpp)
        target_link_libraries(devour_windows_known_folder_storage_root_tests PRIVATE devour_core)
        target_compile_features(devour_windows_known_folder_storage_root_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_known_folder_storage_root_tests)
        add_test(NAME windows-known-folder-storage-root COMMAND devour_windows_known_folder_storage_root_tests)
        add_test(NAME windows-public-agent-image-access COMMAND powershell.exe -NoProfile
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsPublicAgentImageAccessTests.ps1"
            -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}" -HelperDirectory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}")
        # The native helper creates only the final path component of its scratch
        # child, so the checkout-local TEMP parent must exist on a clean checkout.
        file(MAKE_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/out/diag/tmp")
        set_tests_properties(windows-public-agent-image-access PROPERTIES
            ENVIRONMENT "TEMP=${CMAKE_CURRENT_SOURCE_DIR}/out/diag/tmp;TMP=${CMAKE_CURRENT_SOURCE_DIR}/out/diag/tmp")
    endif()

    add_executable(devour_diagnostic_log_tests tests/unit/DiagnosticLogTests.cpp)
    target_link_libraries(devour_diagnostic_log_tests PRIVATE devour_core nlohmann_json::nlohmann_json)
    target_compile_features(devour_diagnostic_log_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_diagnostic_log_tests)
    add_test(NAME diagnostic-log COMMAND devour_diagnostic_log_tests)

    add_executable(devour_foreign_vpn_classifier_tests tests/unit/ForeignVpnClassifierTests.cpp)
    target_include_directories(devour_foreign_vpn_classifier_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_include_directories(devour_foreign_vpn_classifier_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(devour_foreign_vpn_classifier_tests PRIVATE nlohmann_json::nlohmann_json)
    target_compile_definitions(devour_foreign_vpn_classifier_tests PRIVATE
        DEVOUR_TEST_CORPVPN_ROUTES_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/bughunt-20261020/corpvpn-routes.json")
    target_compile_features(devour_foreign_vpn_classifier_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_foreign_vpn_classifier_tests)
    add_test(NAME foreign-vpn-classifier COMMAND devour_foreign_vpn_classifier_tests)

    add_test(
        NAME mobile-build-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/MobileBuildContractTests.cmake"
    )

    add_test(
        NAME release-metadata-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/ReleaseMetadataContractTests.cmake"
    )

    add_test(
        NAME android-emulator-acceptance-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/AndroidEmulatorAcceptanceContractTests.cmake"
    )

    add_test(
        NAME desktop-build-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/DesktopBuildContractTests.cmake"
    )

    add_test(
        NAME sanitizer-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/SanitizerContractTests.cmake"
    )

    add_test(
        NAME release-symbol-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/ReleaseSymbolContractTests.cmake"
    )

    add_test(
        NAME security-verification-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/SecurityVerificationContractTests.cmake"
    )

    add_test(
        NAME linux-deb-package-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/LinuxDebPackageContractTests.cmake"
    )

    add_test(
        NAME linux-runtime-closure-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/LinuxRuntimeClosureTests.cmake"
    )
    add_test(NAME linux-deb-dependencies-contract
        COMMAND "${CMAKE_COMMAND}" "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/LinuxDebDependenciesTests.cmake")
    add_test(NAME linux-qt-deployment-contract
        COMMAND "${CMAKE_COMMAND}" "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/LinuxQtDeploymentTests.cmake")

    add_test(
        NAME production-runtime-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DDEVOUR_MAKE_PROGRAM=${CMAKE_MAKE_PROGRAM}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/ProductionRuntimeContractTests.cmake"
    )

    add_test(
        NAME mobile-verifier-helper
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/MobileVerifierHelperTests.cmake"
    )

    if(WIN32)
        add_test(NAME windows-engine-security-pins
            COMMAND "${CMAKE_COMMAND}"
                "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsEngineSecurityPinsTests.cmake")
    endif()

    add_test(
        NAME windows-amnezia-wireguard-runtime-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsAmneziaWireGuardRuntimeContractTests.cmake"
    )

    add_test(
        NAME windows-wireguard-nt-package-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsWireGuardNtPackageContractTests.cmake"
    )

    add_test(
        NAME windows-signing-order-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsSigningOrderContractTests.cmake"
    )

    if(WIN32)
        add_test(
            NAME windows-github-msi-launch-contract
            COMMAND
                "${CMAKE_COMMAND}"
                "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsGitHubMsiLaunchContractTests.cmake"
        )
        add_test(
            NAME windows-msi-handoff-contract
            COMMAND
                "${CMAKE_COMMAND}"
                "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
                "-DDEVOUR_INSTALLER_NATIVE_DIRECTORY=${DEVOUR_INSTALLER_NATIVE_DIRECTORY}"
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsMsiHandoffContractTests.cmake"
        )
        set_tests_properties(windows-msi-handoff-contract PROPERTIES
            SKIP_REGULAR_EXPRESSION "SKIP: incoming MSI payload validation")
        add_test(
            NAME windows-msi-handoff-released-metadata
            COMMAND
                "${CMAKE_COMMAND}"
                "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
                "-DDEVOUR_INSTALLER_NATIVE_DIRECTORY=${DEVOUR_INSTALLER_NATIVE_DIRECTORY}"
                "-DDEVOUR_MSI_HANDOFF_RELEASED_METADATA=ON"
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsMsiHandoffContractTests.cmake"
        )
        set_tests_properties(windows-msi-handoff-released-metadata PROPERTIES
            SKIP_REGULAR_EXPRESSION "SKIP: released MSI metadata fixture")
    endif()

    add_test(
        NAME windows-hysteria2-runtime-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsHysteria2RuntimeContractTests.cmake"
    )

    add_test(
        NAME windows-xray-reality-runtime-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsXrayRealityRuntimeContractTests.cmake"
    )

    add_test(
        NAME windows-openvpn-runtime-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsOpenVpnRuntimeContractTests.cmake"
    )

    add_test(
        NAME linux-userspace-runtime-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/LinuxUserspaceRuntimeContractTests.cmake"
    )

    add_test(
        NAME linux-xray-reality-runtime-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/LinuxXrayRealityRuntimeContractTests.cmake"
    )

    add_test(
        NAME linux-amnezia-wireguard-runtime-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/LinuxAmneziaWireGuardRuntimeContractTests.cmake"
    )

    add_test(
        NAME linux-openvpn-runtime-contract
        COMMAND
            "${CMAKE_COMMAND}"
            "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/LinuxOpenVpnRuntimeContractTests.cmake"
    )

    add_executable(
        devour_failover_tests
        tests/unit/FailoverControllerTests.cpp
    )

    target_link_libraries(
        devour_failover_tests
        PRIVATE
            devour_core
            devour_fake_agent
    )

    target_compile_features(devour_failover_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_failover_tests)

    add_test(NAME failover-controller COMMAND devour_failover_tests)

    add_executable(devour_post_online_peer_rx_stall_tests
        tests/unit/PostOnlinePeerRxStallTests.cpp)
    target_link_libraries(devour_post_online_peer_rx_stall_tests PRIVATE devour_core)
    target_compile_features(devour_post_online_peer_rx_stall_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_post_online_peer_rx_stall_tests)
    add_test(NAME post-online-peer-rx-stall COMMAND devour_post_online_peer_rx_stall_tests)

    add_executable(
        devour_multi_tunnel_tests
        tests/unit/MultiTunnelAgentTests.cpp
    )

    target_link_libraries(
        devour_multi_tunnel_tests
        PRIVATE
            devour_core
            devour_fake_agent
    )

    target_compile_features(devour_multi_tunnel_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_multi_tunnel_tests)

    add_test(NAME multi-tunnel-agent COMMAND devour_multi_tunnel_tests)

    add_executable(
        devour_network_scope_tests
        tests/unit/NetworkScopeTests.cpp
    )

    target_link_libraries(
        devour_network_scope_tests
        PRIVATE
            devour_core
    )

    target_compile_features(
        devour_network_scope_tests PRIVATE cxx_std_20
    )
    devour_enable_warnings(devour_network_scope_tests)

    add_test(NAME network-scope COMMAND devour_network_scope_tests)

    add_executable(
        devour_secret_service_storage_tests
        tests/unit/SecretServiceStorageTests.cpp
    )
    target_link_libraries(
        devour_secret_service_storage_tests
        PRIVATE
            devour_core
            OpenSSL::Crypto
    )
    target_compile_features(
        devour_secret_service_storage_tests PRIVATE cxx_std_20
    )
    devour_enable_warnings(devour_secret_service_storage_tests)
    add_test(
        NAME secret-service-storage
        COMMAND devour_secret_service_storage_tests
    )

    add_executable(
        devour_android_keystore_jni_protocol_tests
        tests/unit/AndroidKeystoreJniProtocolTests.cpp
    )
    target_link_libraries(
        devour_android_keystore_jni_protocol_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_android_keystore_jni_protocol_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(
        devour_android_keystore_jni_protocol_tests
    )
    add_test(
        NAME android-keystore-jni-protocol
        COMMAND devour_android_keystore_jni_protocol_tests
    )

    add_executable(
        devour_android_vpn_service_protocol_tests
        tests/unit/AndroidVpnServiceProtocolTests.cpp
    )
    target_link_libraries(
        devour_android_vpn_service_protocol_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_android_vpn_service_protocol_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(
        devour_android_vpn_service_protocol_tests
    )
    add_test(
        NAME android-vpn-service-protocol
        COMMAND devour_android_vpn_service_protocol_tests
    )

    add_executable(
        devour_android_platform_runtime_protocol_tests
        tests/unit/AndroidPlatformRuntimeProtocolTests.cpp
    )
    target_link_libraries(
        devour_android_platform_runtime_protocol_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_android_platform_runtime_protocol_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(
        devour_android_platform_runtime_protocol_tests
    )
    add_test(
        NAME android-platform-runtime-protocol
        COMMAND devour_android_platform_runtime_protocol_tests
    )

    add_executable(
        devour_android_endpoint_preparation_protocol_tests
        tests/unit/AndroidEndpointPreparationProtocolTests.cpp
    )
    target_link_libraries(
        devour_android_endpoint_preparation_protocol_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_android_endpoint_preparation_protocol_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(
        devour_android_endpoint_preparation_protocol_tests
    )
    add_test(
        NAME android-endpoint-preparation-protocol
        COMMAND devour_android_endpoint_preparation_protocol_tests
    )

    add_executable(
        devour_mobile_wireguard_handoff_tests
        tests/unit/MobileWireGuardHandoffTests.cpp
    )
    target_link_libraries(
        devour_mobile_wireguard_handoff_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_mobile_wireguard_handoff_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(
        devour_mobile_wireguard_handoff_tests
    )
    add_test(
        NAME mobile-wireguard-handoff
        COMMAND devour_mobile_wireguard_handoff_tests
    )

    add_executable(
        devour_mobile_amnezia_wireguard_handoff_tests
        tests/unit/MobileAmneziaWireGuardHandoffTests.cpp
    )
    target_link_libraries(
        devour_mobile_amnezia_wireguard_handoff_tests
        PRIVATE devour_core
    )
    target_compile_features(
        devour_mobile_amnezia_wireguard_handoff_tests PRIVATE cxx_std_20
    )
    devour_enable_warnings(
        devour_mobile_amnezia_wireguard_handoff_tests
    )
    add_test(
        NAME mobile-amnezia-wireguard-handoff
        COMMAND devour_mobile_amnezia_wireguard_handoff_tests
    )

    add_executable(
        devour_mobile_protocol_handoff_tests
        tests/unit/MobileProtocolHandoffTests.cpp
    )
    target_link_libraries(
        devour_mobile_protocol_handoff_tests
        PRIVATE devour_core
    )
    target_compile_features(
        devour_mobile_protocol_handoff_tests PRIVATE cxx_std_20
    )
    devour_enable_warnings(devour_mobile_protocol_handoff_tests)
    add_test(
        NAME mobile-protocol-handoff
        COMMAND devour_mobile_protocol_handoff_tests
    )

    add_executable(
        devour_mobile_stage_profile_tests
        tests/unit/MobileStageProfileTests.cpp
    )
    target_link_libraries(
        devour_mobile_stage_profile_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_mobile_stage_profile_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(
        devour_mobile_stage_profile_tests
    )
    add_test(
        NAME mobile-stage-profile
        COMMAND devour_mobile_stage_profile_tests
    )

    add_executable(
        devour_mobile_vpn_agent_tests
        tests/unit/MobileVpnAgentTests.cpp
    )
    target_link_libraries(
        devour_mobile_vpn_agent_tests
        PRIVATE devour_core
    )
    target_compile_features(
        devour_mobile_vpn_agent_tests PRIVATE cxx_std_20
    )
    devour_enable_warnings(devour_mobile_vpn_agent_tests)
    add_test(
        NAME mobile-vpn-agent
        COMMAND devour_mobile_vpn_agent_tests
    )

    if(TARGET devour_android_platform_runtime_host_contract)
        add_executable(
            devour_android_platform_runtime_host_contract_tests
            tests/unit/AndroidPlatformRuntimeHostContractTests.cpp
        )
        target_compile_definitions(
            devour_android_platform_runtime_host_contract_tests
            PRIVATE
                DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT=1
        )
        target_link_libraries(
            devour_android_platform_runtime_host_contract_tests
            PRIVATE
                devour_android_platform_runtime_host_contract
        )
        target_compile_features(
            devour_android_platform_runtime_host_contract_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_android_platform_runtime_host_contract_tests
        )
        add_test(
            NAME android-platform-runtime-host-contract
            COMMAND devour_android_platform_runtime_host_contract_tests
        )
    endif()

    if(TARGET devour_android_vpn_service_bridge_host_contract)
        add_executable(
            devour_android_vpn_service_bridge_host_contract_tests
            tests/unit/AndroidVpnServiceBridgeHostContractTests.cpp
        )
        target_compile_definitions(
            devour_android_vpn_service_bridge_host_contract_tests
            PRIVATE
                DEVOUR_ANDROID_VPN_HOST_CONTRACT=1
        )
        target_link_libraries(
            devour_android_vpn_service_bridge_host_contract_tests
            PRIVATE
                devour_android_vpn_service_bridge_host_contract
        )
        target_compile_features(
            devour_android_vpn_service_bridge_host_contract_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_android_vpn_service_bridge_host_contract_tests
        )
        add_test(
            NAME android-vpn-service-bridge-host-contract
            COMMAND devour_android_vpn_service_bridge_host_contract_tests
        )
    endif()

    if(TARGET devour_apple_packet_tunnel_handoff_host_contract)
        add_executable(
            devour_apple_packet_tunnel_handoff_host_contract_tests
            tests/unit/ApplePacketTunnelHandoffStoreHostContractTests.cpp
        )
        target_compile_definitions(
            devour_apple_packet_tunnel_handoff_host_contract_tests
            PRIVATE
                DEVOUR_APPLE_PACKET_TUNNEL_HOST_CONTRACT=1
        )
        target_link_libraries(
            devour_apple_packet_tunnel_handoff_host_contract_tests
            PRIVATE
                devour_apple_packet_tunnel_handoff_host_contract
        )
        target_compile_features(
            devour_apple_packet_tunnel_handoff_host_contract_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_apple_packet_tunnel_handoff_host_contract_tests
        )
        add_test(
            NAME apple-packet-tunnel-handoff-host-contract
            COMMAND devour_apple_packet_tunnel_handoff_host_contract_tests
        )
    endif()

    if(TARGET devour_android_secure_storage_host_contract)
        add_executable(
            devour_android_keystore_host_contract_tests
            tests/unit/AndroidKeystoreHostContractTests.cpp
        )
        target_compile_definitions(
            devour_android_keystore_host_contract_tests
            PRIVATE
                DEVOUR_ANDROID_STORAGE_HOST_CONTRACT=1
        )
        target_link_libraries(
            devour_android_keystore_host_contract_tests
            PRIVATE
                devour_android_secure_storage_host_contract
        )
        target_compile_features(
            devour_android_keystore_host_contract_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_android_keystore_host_contract_tests
        )
        add_test(
            NAME android-keystore-host-contract
            COMMAND devour_android_keystore_host_contract_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET devour_linux_system_bus_transport)
        add_executable(devour_qt_linux_agent_identity_transport_tests
            tests/unit/QtLinuxAgentIdentityTransportTests.cpp)
        target_link_libraries(devour_qt_linux_agent_identity_transport_tests
            PRIVATE devour_core Qt6::Core Qt6::DBus)
        target_compile_features(devour_qt_linux_agent_identity_transport_tests
            PRIVATE cxx_std_20)
        devour_enable_warnings(devour_qt_linux_agent_identity_transport_tests)
        add_test(NAME qt-linux-agent-identity-transport
            COMMAND devour_qt_linux_agent_identity_transport_tests)
        set_tests_properties(qt-linux-agent-identity-transport PROPERTIES
            TIMEOUT 90 SKIP_RETURN_CODE 77)
    endif()

    if(TARGET devour_linux_secure_storage)
        add_executable(
            devour_linux_secret_service_provider_tests
            tests/unit/LinuxSecretServiceProviderTests.cpp
        )
        target_link_libraries(devour_linux_secret_service_provider_tests
            PRIVATE devour_linux_secure_storage Qt6::Core Qt6::DBus)
        target_compile_features(devour_linux_secret_service_provider_tests
            PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_secret_service_provider_tests)
        add_test(NAME linux-secret-service-provider
            COMMAND devour_linux_secret_service_provider_tests)
        set_tests_properties(linux-secret-service-provider PROPERTIES TIMEOUT 180)
    endif()

    if(TARGET devour_linux_secure_storage_host_contract)
        add_executable(
            devour_linux_secret_service_host_contract_tests
            tests/unit/LinuxSecretServiceHostContractTests.cpp
        )
        target_compile_definitions(
            devour_linux_secret_service_host_contract_tests
            PRIVATE
                DEVOUR_LINUX_STORAGE_HOST_CONTRACT=1
        )
        target_link_libraries(
            devour_linux_secret_service_host_contract_tests
            PRIVATE
                devour_linux_secure_storage_host_contract
        )
        target_compile_features(
            devour_linux_secret_service_host_contract_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_secret_service_host_contract_tests
        )
        add_test(
            NAME linux-secret-service-host-contract
            COMMAND devour_linux_secret_service_host_contract_tests
        )
    endif()

    add_executable(
        devour_manifest_trust_tests
        tests/unit/ManifestTrustTests.cpp
    )

    target_link_libraries(
        devour_manifest_trust_tests
        PRIVATE
            devour_core
            nlohmann_json::nlohmann_json
            OpenSSL::Crypto
    )

    target_compile_definitions(
        devour_manifest_trust_tests
        PRIVATE
            DEVOUR_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/contract/fixtures"
    )

    target_compile_features(devour_manifest_trust_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_manifest_trust_tests)

    add_test(NAME manifest-trust COMMAND devour_manifest_trust_tests)

    add_executable(devour_signing_trust_configuration_tests
        tests/unit/SigningTrustConfigurationTests.cpp)
    target_link_libraries(devour_signing_trust_configuration_tests PRIVATE
        devour_core nlohmann_json::nlohmann_json OpenSSL::Crypto)
    target_compile_definitions(devour_signing_trust_configuration_tests PRIVATE
        DEVOUR_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/contract/fixtures")
    target_compile_features(devour_signing_trust_configuration_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_signing_trust_configuration_tests)
    add_test(NAME signing-trust-configuration COMMAND devour_signing_trust_configuration_tests)
    add_test(NAME client-signing-trust-cmake COMMAND "${CMAKE_COMMAND}"
        "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/ClientSigningTrustTests.cmake")
    add_test(NAME production-handoff-wrapper COMMAND "${CMAKE_COMMAND}"
        "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/ProductionHandoffWrapperTests.cmake")
    add_test(NAME client-public-configuration-cmake COMMAND "${CMAKE_COMMAND}"
        "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
        "-DDEVOUR_TEST_OUTPUT_DIR=${CMAKE_CURRENT_BINARY_DIR}/public-configuration-tests"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/ClientPublicConfigurationTests.cmake")
    add_test(NAME client-api-udp-configuration-cmake COMMAND "${CMAKE_COMMAND}"
        "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
        "-DDEVOUR_TEST_OUTPUT_DIR=${CMAKE_CURRENT_BINARY_DIR}/udp-configuration-tests"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/ClientApiUdpTransportTests.cmake")
    add_test(NAME android-ui-resources-cmake COMMAND "${CMAKE_COMMAND}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/AndroidUiResourcesContractTests.cmake")
    add_test(NAME android-diagnostic-log-generation COMMAND "${CMAKE_COMMAND}"
        "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
        "-DDEVOUR_TEST_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/android-diagnostic-log-tests"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/AndroidDiagnosticLogTests.cmake")
    add_test(NAME windows-qt-library-overrides COMMAND "${CMAKE_COMMAND}"
        "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
        "-DDEVOUR_TEST_OUTPUT_DIR=${CMAKE_CURRENT_BINARY_DIR}/qt-library-override-tests"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsQtLibraryOverridesTests.cmake")
    add_executable(devour_signed_profile_import_file_tests
        tests/unit/SignedProfileImportFileTests.cpp)
    target_link_libraries(devour_signed_profile_import_file_tests PRIVATE
        devour_core nlohmann_json::nlohmann_json)
    target_compile_features(devour_signed_profile_import_file_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_signed_profile_import_file_tests)
    add_test(NAME signed-profile-import-file COMMAND devour_signed_profile_import_file_tests)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(devour_linux_hysteria2_network_api_tests
            tests/unit/LinuxHysteria2NetworkApiTests.cpp)
        target_link_libraries(devour_linux_hysteria2_network_api_tests PRIVATE devour_core)
        target_compile_features(devour_linux_hysteria2_network_api_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_hysteria2_network_api_tests)
        add_test(NAME linux-hysteria2-network-api COMMAND devour_linux_hysteria2_network_api_tests)
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(devour_linux_route_netlink_api_tests
            tests/unit/LinuxRouteNetlinkApiTests.cpp)
        target_link_libraries(devour_linux_route_netlink_api_tests PRIVATE devour_core)
        target_compile_features(devour_linux_route_netlink_api_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_route_netlink_api_tests)
        add_test(NAME linux-hysteria2-policy-rule COMMAND devour_linux_route_netlink_api_tests)
    endif()
    if(WIN32)
        add_test(NAME windows-client-signing-trust-wrapper
            COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsClientSigningTrustTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-install-bootstrap
            COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsInstallBootstrapTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-openvpn-setup-handoff
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsOpenVpnSetupHandoffTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-standby-installer-safety
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsStandbyInstallerSafetyTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-amnezia-owner-build-contract
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsAmneziaOwnerBuildContractTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-setup-bootstrap
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsSetupBootstrapTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}"
                -BootstrapExecutable "$<TARGET_FILE:devour-setup-stub>")
        add_test(NAME windows-fresh-namespace-preflight
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsFreshNamespacePreflightTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-provisioning-startup
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsProvisioningStartupTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-install-failure-details
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsInstallFailureDetailsTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}"
                -HelperDirectory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}")
        add_test(NAME windows-bootstrap-protection-details
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsBootstrapProtectionDetailsTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-preflight-scratch-lifetime
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsPreflightScratchLifetimeTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-prepared-legacy-upgrade
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsPreparedLegacyUpgradeTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-prepared-start-rollback
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsPreparedStartRollbackTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-failed-install-safety
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsFailedInstallSafetyTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-runtime-boot-details
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsRuntimeBootDetailsTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-install-attempt-commit
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsInstallAttemptCommitTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}"
                -HelperDirectory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}")
        add_test(NAME windows-trialstation-migration-contract
            COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsTrialStationMigrationContractTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-openvpn-provisioning
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsOpenVpnProvisioningTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-openvpn-adapter-guid
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsOpenVpnAdapterGuidTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-optional-openvpn-provisioning
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsOptionalOpenVpnProvisioningTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-optional-openvpn-diagnostics
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsOptionalOpenVpnDiagnosticsTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}" -HelperDirectory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}")
        add_test(NAME windows-private-publication-retry
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsPrivatePublicationRetryTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-openvpn-intent-retry
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsOpenVpnIntentRetryTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        add_test(NAME windows-native-io-failure-details
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsNativeIoFailureDetailsTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}"
                -HelperDirectory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}")
        add_test(NAME windows-wfp-uninstall
            COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsWfpUninstallTests.ps1"
                -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        if(DEVOUR_WINDOWS_OPENVPN_INSTALLER AND
           EXISTS "${DEVOUR_WINDOWS_OPENVPN_INSTALLER}")
            add_test(NAME windows-openvpn-msi-contract
                COMMAND powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
                    -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/WindowsOpenVpnMsiContractTests.ps1"
                    -InstallerPath "${DEVOUR_WINDOWS_OPENVPN_INSTALLER}"
                    -SourceDirectory "${CMAKE_CURRENT_SOURCE_DIR}")
        endif()
    endif()

    add_executable(
        devour_catalog_trust_tests
        tests/unit/CatalogTrustTests.cpp
    )

    target_link_libraries(
        devour_catalog_trust_tests
        PRIVATE
            devour_core
            nlohmann_json::nlohmann_json
            OpenSSL::Crypto
    )

    target_compile_features(devour_catalog_trust_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_catalog_trust_tests)

    add_test(NAME catalog-trust COMMAND devour_catalog_trust_tests)

    add_executable(devour_signed_policy_tests tests/unit/SignedPolicyTests.cpp)
    target_link_libraries(devour_signed_policy_tests PRIVATE
        devour_core nlohmann_json::nlohmann_json OpenSSL::Crypto)
    target_compile_features(devour_signed_policy_tests PRIVATE cxx_std_20)
    target_compile_definitions(devour_signed_policy_tests PRIVATE
        DEVOUR_W1_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/w1")
    devour_enable_warnings(devour_signed_policy_tests)
    add_test(NAME signed-policy COMMAND devour_signed_policy_tests)
    add_executable(devour_update_verifier_command_contract_tests tests/unit/UpdateVerifierCommandContractTests.cpp)
    target_link_libraries(devour_update_verifier_command_contract_tests PRIVATE devour_core)
    target_compile_features(devour_update_verifier_command_contract_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_update_verifier_command_contract_tests)
    add_test(NAME update-verifier-command-contract COMMAND devour_update_verifier_command_contract_tests)
    add_executable(devour_update_control_tests tests/unit/UpdateControlTests.cpp)
    target_link_libraries(devour_update_control_tests PRIVATE devour_core nlohmann_json::nlohmann_json)
    target_compile_features(devour_update_control_tests PRIVATE cxx_std_20)
    target_compile_definitions(devour_update_control_tests PRIVATE DEVOUR_UPDATE_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/w1")
    devour_enable_warnings(devour_update_control_tests)
    add_test(NAME update-control COMMAND devour_update_control_tests)
    add_test(NAME update-release-trust-cmake COMMAND "${CMAKE_COMMAND}"
        "-DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
        "-DTEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/update-trust-synthetic-tests"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/UpdateReleaseTrustTests.cmake")
    foreach(update_test IN ITEMS release_manifest release_trust authorization_record_codec authorization_store download_plan privileged_verifier_model)
        if(update_test STREQUAL "release_manifest")
            set(update_test_source tests/unit/UpdateReleaseManifestTests.cpp)
        elseif(update_test STREQUAL "release_trust")
            set(update_test_source tests/unit/UpdateReleaseTrustTests.cpp)
        elseif(update_test STREQUAL "authorization_record_codec")
            set(update_test_source tests/unit/UpdateAuthorizationRecordCodecTests.cpp)
        elseif(update_test STREQUAL "authorization_store")
            set(update_test_source tests/unit/UpdateAuthorizationStoreTests.cpp)
        elseif(update_test STREQUAL "download_plan")
            set(update_test_source tests/unit/UpdateDownloadPlanTests.cpp)
        else()
            set(update_test_source tests/unit/UpdatePrivilegedVerifierModelTests.cpp)
        endif()
        add_executable(devour_update_${update_test}_tests ${update_test_source})
        target_link_libraries(devour_update_${update_test}_tests PRIVATE devour_core OpenSSL::Crypto nlohmann_json::nlohmann_json)
        target_compile_features(devour_update_${update_test}_tests PRIVATE cxx_std_20)
        target_compile_definitions(devour_update_${update_test}_tests PRIVATE DEVOUR_W1_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/w1")
        devour_enable_warnings(devour_update_${update_test}_tests)
        string(REPLACE "_" "-" update_test_name "update-${update_test}")
        add_test(NAME ${update_test_name} COMMAND devour_update_${update_test}_tests)
    endforeach()
    if(WIN32)
        add_executable(devour_windows_update_authorization_file_io_tests tests/unit/WindowsUpdateAuthorizationFileIoTests.cpp)
        target_link_libraries(devour_windows_update_authorization_file_io_tests PRIVATE devour_core)
        target_compile_features(devour_windows_update_authorization_file_io_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_update_authorization_file_io_tests)
        add_test(NAME windows-update-authorization-file-io COMMAND devour_windows_update_authorization_file_io_tests)
    endif()

    add_executable(devour_client_notices_status_tests tests/unit/ClientNoticesStatusTests.cpp)
    target_link_libraries(devour_client_notices_status_tests PRIVATE
        devour_core nlohmann_json::nlohmann_json OpenSSL::Crypto)
    target_compile_features(devour_client_notices_status_tests PRIVATE cxx_std_20)
    target_compile_definitions(devour_client_notices_status_tests PRIVATE
        DEVOUR_W1_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/w1")
    devour_enable_warnings(devour_client_notices_status_tests)
    add_test(NAME client-notices-status COMMAND devour_client_notices_status_tests)

    foreach(subscription_test IN ITEMS client_subscription subscription_reminder)
        if(subscription_test STREQUAL "client_subscription")
            set(subscription_test_source tests/unit/ClientSubscriptionTests.cpp)
            set(subscription_test_name client-subscription)
        else()
            set(subscription_test_source tests/unit/SubscriptionReminderTests.cpp)
            set(subscription_test_name subscription-reminder)
        endif()
        add_executable(devour_${subscription_test}_tests ${subscription_test_source})
        target_link_libraries(devour_${subscription_test}_tests PRIVATE
            devour_core nlohmann_json::nlohmann_json OpenSSL::Crypto)
        target_compile_features(devour_${subscription_test}_tests PRIVATE cxx_std_20)
        target_compile_definitions(devour_${subscription_test}_tests PRIVATE
            DEVOUR_W1_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/w1")
        devour_enable_warnings(devour_${subscription_test}_tests)
        add_test(NAME ${subscription_test_name} COMMAND devour_${subscription_test}_tests)
    endforeach()

    foreach(protection_test IN ITEMS protection_state protection_journal_codec protection_wire resumable_openvpn_lan_session)
        if(protection_test STREQUAL "protection_state")
            set(protection_test_source tests/unit/ProtectionStateTests.cpp)
            set(protection_test_name protection-state)
        elseif(protection_test STREQUAL "protection_journal_codec")
            set(protection_test_source tests/unit/ProtectionJournalCodecTests.cpp)
            set(protection_test_name protection-journal-codec)
        elseif(protection_test STREQUAL "protection_wire")
            set(protection_test_source tests/unit/ProtectionWireTests.cpp)
            set(protection_test_name protection-wire)
        else()
            set(protection_test_source tests/unit/ResumableOpenVpnLanSessionTests.cpp)
            set(protection_test_name resumable-openvpn-lan-session)
        endif()
        add_executable(devour_${protection_test}_tests ${protection_test_source})
        target_link_libraries(devour_${protection_test}_tests PRIVATE devour_core OpenSSL::Crypto)
        target_compile_features(devour_${protection_test}_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_${protection_test}_tests)
        add_test(NAME ${protection_test_name} COMMAND devour_${protection_test}_tests)
    endforeach()

    foreach(diagnostic_test IN ITEMS diagnostics_contract connection_diagnostic_model connection_diagnostic_contract)
        if(diagnostic_test STREQUAL "diagnostics_contract")
            set(diagnostic_test_source tests/unit/DiagnosticsContractTests.cpp)
            set(diagnostic_test_name diagnostics-contract)
        elseif(diagnostic_test STREQUAL "connection_diagnostic_model")
            set(diagnostic_test_source tests/unit/ConnectionDiagnosticModelTests.cpp)
            set(diagnostic_test_name connection-diagnostic-model)
        else()
            set(diagnostic_test_source tests/unit/ConnectionDiagnosticContractTests.cpp)
            set(diagnostic_test_name connection-diagnostic-contract)
        endif()
        add_executable(devour_${diagnostic_test}_tests ${diagnostic_test_source})
        target_link_libraries(devour_${diagnostic_test}_tests PRIVATE devour_core OpenSSL::Crypto)
        target_compile_features(devour_${diagnostic_test}_tests PRIVATE cxx_std_20)
        target_compile_definitions(devour_${diagnostic_test}_tests PRIVATE
            DEVOUR_W1_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/w1")
        devour_enable_warnings(devour_${diagnostic_test}_tests)
        add_test(NAME ${diagnostic_test_name} COMMAND devour_${diagnostic_test}_tests)
    endforeach()
    if(WIN32)
        foreach(diagnostic_test IN ITEMS windows_connection_diagnostic_service windows_connection_diagnostic_native_api windows_diagnostic_native_operations windows_process_identity)
            if(diagnostic_test STREQUAL "windows_connection_diagnostic_service")
                set(diagnostic_test_source tests/unit/WindowsConnectionDiagnosticServiceTests.cpp)
                set(diagnostic_test_name windows-connection-diagnostic-service)
            elseif(diagnostic_test STREQUAL "windows_connection_diagnostic_native_api")
                set(diagnostic_test_source tests/unit/WindowsConnectionDiagnosticNativeApiTests.cpp)
                set(diagnostic_test_name windows-connection-diagnostic-native-api)
            elseif(diagnostic_test STREQUAL "windows_diagnostic_native_operations")
                set(diagnostic_test_source tests/unit/WindowsDiagnosticNativeOperationsTests.cpp)
                set(diagnostic_test_name windows-diagnostic-native-operations)
            else()
                set(diagnostic_test_source tests/unit/WindowsProcessIdentityTests.cpp)
                set(diagnostic_test_name windows-process-identity)
            endif()
            add_executable(devour_${diagnostic_test}_tests ${diagnostic_test_source})
            target_link_libraries(devour_${diagnostic_test}_tests PRIVATE devour_core OpenSSL::Crypto)
            target_compile_features(devour_${diagnostic_test}_tests PRIVATE cxx_std_20)
            devour_enable_warnings(devour_${diagnostic_test}_tests)
            add_test(NAME ${diagnostic_test_name} COMMAND devour_${diagnostic_test}_tests)
        endforeach()
        foreach(inverse_test IN ITEMS Dns PolicyService)
            string(TOLOWER "${inverse_test}" inverse_test_suffix)
            add_executable(devour_windows_inverse_${inverse_test_suffix}_tests
                tests/unit/WindowsInverse${inverse_test}Tests.cpp)
            target_link_libraries(devour_windows_inverse_${inverse_test_suffix}_tests PRIVATE devour_core
                nlohmann_json::nlohmann_json)
            target_compile_features(devour_windows_inverse_${inverse_test_suffix}_tests PRIVATE cxx_std_20)
            devour_enable_warnings(devour_windows_inverse_${inverse_test_suffix}_tests)
            add_test(NAME windows-inverse-${inverse_test_suffix}
                COMMAND devour_windows_inverse_${inverse_test_suffix}_tests)
            set_tests_properties(windows-inverse-${inverse_test_suffix} PROPERTIES TIMEOUT 30)
        endforeach()
        add_executable(devour_windows_xray_routing_snapshot_tests tests/unit/WindowsXrayRoutingSnapshotTests.cpp)
        target_link_libraries(devour_windows_xray_routing_snapshot_tests PRIVATE devour_core)
        target_compile_features(devour_windows_xray_routing_snapshot_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_xray_routing_snapshot_tests)
        add_test(NAME windows-xray-routing-snapshot COMMAND devour_windows_xray_routing_snapshot_tests)
        set_tests_properties(windows-xray-routing-snapshot PROPERTIES TIMEOUT 20)
        add_executable(devour_windows_application_dns_tests tests/unit/WindowsApplicationDnsTests.cpp)
        target_link_libraries(devour_windows_application_dns_tests PRIVATE devour_core)
        target_compile_features(devour_windows_application_dns_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_application_dns_tests)
        add_test(NAME windows-application-dns COMMAND devour_windows_application_dns_tests)
        set_tests_properties(windows-application-dns PROPERTIES TIMEOUT 20)
        foreach(protection_test IN ITEMS windows_protection_state_store windows_protection_coordinator windows_protection_lifecycle_gate protection_lifecycle_model)
            if(protection_test STREQUAL "windows_protection_state_store")
                set(protection_test_source tests/unit/WindowsProtectionStateStoreTests.cpp)
                set(protection_test_name windows-protection-state-store)
            elseif(protection_test STREQUAL "windows_protection_lifecycle_gate")
                set(protection_test_source tests/unit/WindowsProtectionLifecycleGateTests.cpp)
                set(protection_test_name windows-protection-lifecycle-gate)
            elseif(protection_test STREQUAL "protection_lifecycle_model")
                set(protection_test_source tests/unit/ProtectionLifecycleModelTests.cpp)
                set(protection_test_name protection-lifecycle-model)
            else()
                set(protection_test_source tests/unit/WindowsProtectionCoordinatorTests.cpp)
                set(protection_test_name windows-protection-coordinator)
            endif()
            add_executable(devour_${protection_test}_tests ${protection_test_source})
            target_link_libraries(devour_${protection_test}_tests PRIVATE devour_core OpenSSL::Crypto)
            target_compile_features(devour_${protection_test}_tests PRIVATE cxx_std_20)
            if(MSVC AND protection_test STREQUAL "windows_protection_coordinator")
                target_compile_options(devour_${protection_test}_tests PRIVATE /bigobj)
            endif()
            devour_enable_warnings(devour_${protection_test}_tests)
            add_test(NAME ${protection_test_name} COMMAND devour_${protection_test}_tests)
        endforeach()
        set_tests_properties(protection-lifecycle-model PROPERTIES TIMEOUT 300)
    endif()

    add_executable(
        devour_manifest_cache_tests
        tests/unit/ManifestCacheTests.cpp
    )

    target_link_libraries(
        devour_manifest_cache_tests
        PRIVATE
            devour_core
            nlohmann_json::nlohmann_json
            OpenSSL::Crypto
    )

    target_compile_definitions(
        devour_manifest_cache_tests
        PRIVATE
            DEVOUR_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/contract/fixtures"
    )

    target_compile_features(devour_manifest_cache_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_manifest_cache_tests)

    add_test(NAME manifest-cache COMMAND devour_manifest_cache_tests)

    add_executable(
        devour_posix_storage_policy_tests
        tests/unit/PosixStoragePolicyTests.cpp
    )
    target_link_libraries(
        devour_posix_storage_policy_tests PRIVATE devour_core
    )
    target_compile_features(
        devour_posix_storage_policy_tests PRIVATE cxx_std_20
    )
    devour_enable_warnings(devour_posix_storage_policy_tests)
    add_test(
        NAME posix-storage-policy
        COMMAND devour_posix_storage_policy_tests
    )

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_platform_runtime_tests
            tests/unit/LinuxPlatformRuntimeTests.cpp
        )
        target_link_libraries(
            devour_linux_platform_runtime_tests PRIVATE devour_core
        )
        target_compile_features(
            devour_linux_platform_runtime_tests PRIVATE cxx_std_20
        )
        devour_enable_warnings(devour_linux_platform_runtime_tests)
        add_test(
            NAME linux-platform-runtime
            COMMAND devour_linux_platform_runtime_tests
        )
    endif()

    add_executable(
        devour_client_contract_tests
        tests/unit/ClientContractTests.cpp
    )
    target_link_libraries(
        devour_client_contract_tests
        PRIVATE
            nlohmann_json::nlohmann_json
    )
    target_compile_definitions(
        devour_client_contract_tests
        PRIVATE
            DEVOUR_CLIENT_API_CONTRACT="${CMAKE_CURRENT_SOURCE_DIR}/contracts/client-api.openapi.json"
            DEVOUR_PROFILE_MANIFEST_V1_CONTRACT="${CMAKE_CURRENT_SOURCE_DIR}/contracts/profile-manifest.schema.json"
            DEVOUR_PROFILE_MANIFEST_V2_CONTRACT="${CMAKE_CURRENT_SOURCE_DIR}/contracts/profile-manifest-v2.schema.json"
    )
    target_compile_features(devour_client_contract_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_client_contract_tests)
    add_test(NAME client-api-contract COMMAND devour_client_contract_tests)

    add_executable(
        devour_catalog_lifecycle_tests
        tests/unit/CatalogLifecycleTests.cpp
    )
    target_link_libraries(
        devour_catalog_lifecycle_tests
        PRIVATE
            devour_core
            nlohmann_json::nlohmann_json
    )
    target_compile_features(
        devour_catalog_lifecycle_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_catalog_lifecycle_tests)
    add_test(
        NAME catalog-lifecycle
        COMMAND devour_catalog_lifecycle_tests)

    add_executable(
        devour_access_key_tests
        tests/unit/AccessKeyTests.cpp
    )
    target_link_libraries(
        devour_access_key_tests
        PRIVATE
            devour_core
            OpenSSL::Crypto
    )
    target_link_libraries(devour_access_key_tests PRIVATE nlohmann_json::nlohmann_json)
    target_compile_definitions(devour_access_key_tests PRIVATE
        DEVOUR_ACCESS_KEY_VECTOR_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/contract/fixtures/access-key-v2.json")
    target_compile_features(devour_access_key_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_access_key_tests)
    add_test(NAME access-key COMMAND devour_access_key_tests)

    add_executable(devour_invoking_user_tests tests/unit/InvokingUserTests.cpp)
    target_include_directories(devour_invoking_user_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(devour_invoking_user_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_invoking_user_tests)
    add_test(NAME linux-invoking-user COMMAND devour_invoking_user_tests)

    add_executable(devour_cli_launcher_arguments_tests tests/unit/DevourCliArgumentsTests.cpp)
    set_target_properties(devour_cli_launcher_arguments_tests devour_invoking_user_tests
        PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
    target_compile_features(devour_cli_launcher_arguments_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_cli_launcher_arguments_tests)
    add_test(NAME devour-cli-arguments COMMAND devour_cli_launcher_arguments_tests)

    add_executable(devour_service_owned_session_refresh_tests
        tests/unit/ServiceOwnedSessionRefreshTests.cpp)
    target_link_libraries(devour_service_owned_session_refresh_tests PRIVATE devour_core)
    target_compile_features(devour_service_owned_session_refresh_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_service_owned_session_refresh_tests)
    add_test(NAME service-owned-session-refresh COMMAND devour_service_owned_session_refresh_tests)

    add_executable(
        devour_local_network_invite_tests
        tests/unit/LocalNetworkInviteTests.cpp
    )
    target_link_libraries(devour_local_network_invite_tests PRIVATE devour_core)
    target_compile_features(devour_local_network_invite_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_local_network_invite_tests)
    add_test(NAME local-network-invite COMMAND devour_local_network_invite_tests)

    add_executable(devour_local_network_api_tests tests/unit/LocalNetworkApiTests.cpp)
    target_link_libraries(devour_local_network_api_tests PRIVATE devour_core nlohmann_json::nlohmann_json)
    target_compile_features(devour_local_network_api_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_local_network_api_tests)
    add_test(NAME local-network-api COMMAND devour_local_network_api_tests)

    add_executable(
        devour_device_identity_tests
        tests/unit/DeviceIdentityTests.cpp
    )
    target_link_libraries(
        devour_device_identity_tests
        PRIVATE
            devour_core
            nlohmann_json::nlohmann_json
            OpenSSL::Crypto
    )
    target_compile_features(devour_device_identity_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_device_identity_tests)
    add_test(NAME device-identity COMMAND devour_device_identity_tests)

    add_executable(
        devour_device_credential_record_codec_tests
        tests/unit/DeviceCredentialRecordCodecTests.cpp
    )
    target_link_libraries(
        devour_device_credential_record_codec_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_device_credential_record_codec_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_device_credential_record_codec_tests)
    add_test(
        NAME device-credential-record-codec
        COMMAND devour_device_credential_record_codec_tests
    )

    add_executable(
        devour_pending_enrollment_record_codec_tests
        tests/unit/PendingEnrollmentRecordCodecTests.cpp
    )
    target_link_libraries(
        devour_pending_enrollment_record_codec_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_pending_enrollment_record_codec_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_pending_enrollment_record_codec_tests)
    add_test(
        NAME pending-enrollment-record-codec
        COMMAND devour_pending_enrollment_record_codec_tests
    )

    add_executable(
        devour_catalog_refresh_state_record_codec_tests
        tests/unit/CatalogRefreshStateRecordCodecTests.cpp
    )
    target_link_libraries(
        devour_catalog_refresh_state_record_codec_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_catalog_refresh_state_record_codec_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_catalog_refresh_state_record_codec_tests)
    add_test(
        NAME catalog-refresh-state-record-codec
        COMMAND devour_catalog_refresh_state_record_codec_tests
    )

    add_executable(
        devour_manifest_version_record_codec_tests
        tests/unit/ManifestVersionRecordCodecTests.cpp
    )

    add_executable(devour_profile_validity_lease_tests
        tests/unit/ProfileValidityLeaseTests.cpp)
    target_link_libraries(devour_profile_validity_lease_tests PRIVATE devour_core)
    target_compile_features(devour_profile_validity_lease_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_profile_validity_lease_tests)
    add_test(NAME profile-validity-lease COMMAND devour_profile_validity_lease_tests)

    add_executable(devour_profile_validity_proof_tests
        tests/unit/ProfileValidityProofTests.cpp)
    target_link_libraries(devour_profile_validity_proof_tests PRIVATE devour_core)
    target_compile_features(devour_profile_validity_proof_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_profile_validity_proof_tests)
    add_test(NAME profile-validity-proof COMMAND devour_profile_validity_proof_tests)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(devour_linux_profile_validity_store_tests
            tests/unit/LinuxProfileValidityStoreTests.cpp)
        target_link_libraries(devour_linux_profile_validity_store_tests PRIVATE devour_core)
        target_compile_features(devour_linux_profile_validity_store_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_profile_validity_store_tests)
        add_test(NAME linux-profile-validity-store COMMAND devour_linux_profile_validity_store_tests)
    endif()

    add_executable(devour_manifest_parser_tests tests/unit/ManifestParserTests.cpp)
    target_link_libraries(devour_manifest_parser_tests PRIVATE devour_core nlohmann_json::nlohmann_json)
    target_compile_definitions(devour_manifest_parser_tests PRIVATE
        DEVOUR_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/contract/fixtures")
    target_compile_features(devour_manifest_parser_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_manifest_parser_tests)
    add_test(NAME manifest-parser COMMAND devour_manifest_parser_tests)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(devour_linux_nftables_guard_handover_tests
            tests/unit/LinuxNftablesGuardHandoverTests.cpp)
        target_link_libraries(devour_linux_nftables_guard_handover_tests PRIVATE
            devour_core nlohmann_json::nlohmann_json)
        target_compile_features(devour_linux_nftables_guard_handover_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_nftables_guard_handover_tests)
        add_test(NAME linux-nftables-guard-handover COMMAND devour_linux_nftables_guard_handover_tests)
    endif()

    if(WIN32)
        add_executable(devour_windows_profile_validity_boot_anchor_tests
            tests/unit/WindowsProfileValidityBootAnchorTests.cpp)
        target_link_libraries(devour_windows_profile_validity_boot_anchor_tests PRIVATE
            devour_core Advapi32 Bcrypt)
        target_compile_features(devour_windows_profile_validity_boot_anchor_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_profile_validity_boot_anchor_tests)
        add_test(NAME windows-profile-validity-boot-anchor COMMAND devour_windows_profile_validity_boot_anchor_tests)
    endif()
    target_link_libraries(
        devour_manifest_version_record_codec_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_manifest_version_record_codec_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_manifest_version_record_codec_tests)
    add_test(
        NAME manifest-version-record-codec
        COMMAND devour_manifest_version_record_codec_tests
    )

    add_executable(
        devour_manifest_version_atomic_store_tests
        tests/unit/ManifestVersionAtomicStoreTests.cpp
    )
    target_link_libraries(
        devour_manifest_version_atomic_store_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_manifest_version_atomic_store_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_manifest_version_atomic_store_tests)
    add_test(
        NAME manifest-version-atomic-store
        COMMAND devour_manifest_version_atomic_store_tests
    )

    add_executable(
        devour_client_control_operation_atomic_journal_tests
        tests/unit/ClientControlOperationAtomicJournalTests.cpp
    )
    target_link_libraries(
        devour_client_control_operation_atomic_journal_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_client_control_operation_atomic_journal_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(
        devour_client_control_operation_atomic_journal_tests
    )
    add_test(
        NAME client-control-operation-atomic-journal
        COMMAND devour_client_control_operation_atomic_journal_tests
    )

    add_executable(
        devour_failover_state_atomic_store_tests
        tests/unit/FailoverStateAtomicStoreTests.cpp
    )
    target_link_libraries(
        devour_failover_state_atomic_store_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_failover_state_atomic_store_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_failover_state_atomic_store_tests)
    add_test(
        NAME failover-state-atomic-store
        COMMAND devour_failover_state_atomic_store_tests
    )

    foreach(pairing_test IN ITEMS pairing_contract pending_pairing_record_codec pairing_lifecycle)
        if(pairing_test STREQUAL "pairing_contract")
            set(pairing_test_source tests/unit/PairingContractTests.cpp)
            set(pairing_test_name pairing-contract)
        elseif(pairing_test STREQUAL "pending_pairing_record_codec")
            set(pairing_test_source tests/unit/PendingPairingRecordCodecTests.cpp)
            set(pairing_test_name pending-pairing-record-codec)
        else()
            set(pairing_test_source tests/unit/PairingLifecycleTests.cpp)
            set(pairing_test_name pairing-lifecycle)
        endif()
        add_executable(devour_${pairing_test}_tests ${pairing_test_source})
        target_link_libraries(devour_${pairing_test}_tests PRIVATE devour_core nlohmann_json::nlohmann_json OpenSSL::Crypto)
        target_compile_features(devour_${pairing_test}_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_${pairing_test}_tests)
        add_test(NAME ${pairing_test_name} COMMAND devour_${pairing_test}_tests)
    endforeach()

    add_executable(
        devour_enrollment_lifecycle_tests
        tests/unit/EnrollmentLifecycleTests.cpp
    )
    target_link_libraries(
        devour_enrollment_lifecycle_tests
        PRIVATE
            devour_core
            nlohmann_json::nlohmann_json
            OpenSSL::Crypto
    )
    target_compile_features(
        devour_enrollment_lifecycle_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_enrollment_lifecycle_tests)
    add_test(
        NAME enrollment-lifecycle
        COMMAND devour_enrollment_lifecycle_tests
    )

    add_executable(
        devour_profile_activation_tests
        tests/unit/ProfileActivationTests.cpp
    )
    target_link_libraries(
        devour_profile_activation_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_profile_activation_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_profile_activation_tests)
    add_test(
        NAME profile-activation
        COMMAND devour_profile_activation_tests
    )

    add_executable(
        devour_agent_encryption_identity_tests
        tests/unit/AgentEncryptionIdentityTests.cpp
    )
    target_link_libraries(
        devour_agent_encryption_identity_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_agent_encryption_identity_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(
        devour_agent_encryption_identity_tests
    )
    add_test(
        NAME agent-encryption-identity
        COMMAND devour_agent_encryption_identity_tests
    )

    add_executable(
        devour_credential_envelope_tests
        tests/unit/CredentialEnvelopeTests.cpp
    )
    target_link_libraries(
        devour_credential_envelope_tests
        PRIVATE
            devour_core
            nlohmann_json::nlohmann_json
    )
    target_compile_definitions(devour_credential_envelope_tests PRIVATE
        DEVOUR_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/contract/fixtures")
    target_compile_features(
        devour_credential_envelope_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_credential_envelope_tests)
    add_test(
        NAME credential-envelope
        COMMAND devour_credential_envelope_tests
    )

    add_executable(
        devour_local_agent_wire_tests
        tests/unit/LocalAgentWireTests.cpp
    )
    target_link_libraries(
        devour_local_agent_wire_tests
        PRIVATE
            devour_core
            nlohmann_json::nlohmann_json
    )
    target_compile_features(
        devour_local_agent_wire_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_local_agent_wire_tests)
    add_test(
        NAME local-agent-wire
        COMMAND devour_local_agent_wire_tests
    )

    if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(devour_linux_traffic_journal_tests tests/unit/LinuxTrafficJournalTests.cpp)
        target_link_libraries(devour_linux_traffic_journal_tests PRIVATE devour_core)
        devour_enable_warnings(devour_linux_traffic_journal_tests)
        add_test(NAME linux-traffic-journal COMMAND devour_linux_traffic_journal_tests)
    endif()

    if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_system_bus_agent_client_tests
            tests/unit/LinuxSystemBusAgentClientTests.cpp
        )
        target_link_libraries(
            devour_linux_system_bus_agent_client_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_system_bus_agent_client_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_system_bus_agent_client_tests
        )
        add_test(
            NAME linux-system-bus-agent-client
            COMMAND devour_linux_system_bus_agent_client_tests
        )
    endif()

    if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(devour_linux_agent_identity_tests
            tests/unit/LinuxAgentIdentityTests.cpp)
        target_link_libraries(devour_linux_agent_identity_tests PRIVATE devour_core)
        target_compile_features(devour_linux_agent_identity_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_agent_identity_tests)
        add_test(NAME linux-agent-identity COMMAND devour_linux_agent_identity_tests)
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(devour_linux_agent_executable_trust_tests
            tests/unit/LinuxAgentExecutableTrustTests.cpp)
        target_link_libraries(devour_linux_agent_executable_trust_tests PRIVATE devour_core)
        target_compile_features(devour_linux_agent_executable_trust_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_agent_executable_trust_tests)
        add_test(NAME linux-agent-executable-trust
            COMMAND devour_linux_agent_executable_trust_tests)
        # Native ownership/symlink fixtures need root. L4 runs them as root;
        # an ordinary unprivileged CTest run records explicit non-execution.
        set_tests_properties(linux-agent-executable-trust PROPERTIES
            SKIP_RETURN_CODE 77)
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # Built with the normal Linux test graph but deliberately not added to
        # CTest: it must run only against an installed, root-owned agent on a
        # real system bus. scripts/verify-linux-privileged-runtime.sh owns that
        # explicit privileged acceptance step. A core-only sanitizer graph has
        # no Qt system-bus transport and must not create this GUI-host probe.
        if(TARGET devour_linux_system_bus_transport)
            add_executable(
                devour_linux_privileged_acceptance_probe
                tests/live/LinuxPrivilegedAgentAcceptanceProbe.cpp
            )
            target_link_libraries(
                devour_linux_privileged_acceptance_probe
                PRIVATE
                    devour_core
                    devour_linux_system_bus_transport
                    nlohmann_json::nlohmann_json
                    OpenSSL::Crypto
                    Qt6::Core
                    Qt6::DBus
                    Qt6::Network
            )
            target_compile_features(
                devour_linux_privileged_acceptance_probe
                PRIVATE
                    cxx_std_20
            )
            devour_enable_warnings(
                devour_linux_privileged_acceptance_probe
            )
        endif()

        # The privileged verifier uses this non-installed helper to launch the
        # exact packaged Hysteria binary as an isolated local server. Its
        # one-use certificate, private key, and YAML exist only in sealed
        # anonymous descriptors and are never persisted or printed.
        add_executable(
            devour_linux_hysteria2_server_fixture
            tests/live/LinuxHysteria2ServerFixture.cpp
        )
        target_link_libraries(
            devour_linux_hysteria2_server_fixture
            PRIVATE
                OpenSSL::Crypto
        )
        target_compile_features(
            devour_linux_hysteria2_server_fixture
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_hysteria2_server_fixture
        )

        # The OpenVPN acceptance helper owns a one-use mutual-TLS CA, server
        # identity, and client identity. Every secret/configuration is held in
        # a sealed anonymous descriptor. The parent retains only the sealed
        # client bundle while the exact packaged OpenVPN child serves the
        # isolated privileged verifier namespace.
        add_executable(
            devour_linux_openvpn_server_fixture
            tests/live/LinuxOpenVpnServerFixture.cpp
        )
        target_link_libraries(
            devour_linux_openvpn_server_fixture
            PRIVATE
                OpenSSL::Crypto
        )
        target_compile_features(
            devour_linux_openvpn_server_fixture
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_openvpn_server_fixture
        )
    endif()

    if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_privileged_agent_service_tests
            tests/unit/LinuxPrivilegedAgentServiceTests.cpp
        )
        target_link_libraries(
            devour_linux_privileged_agent_service_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_privileged_agent_service_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_privileged_agent_service_tests
        )
        add_test(
            NAME linux-privileged-agent-service
            COMMAND devour_linux_privileged_agent_service_tests
        )
    endif()

    if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_polkit_authorizer_tests
            tests/unit/LinuxPolkitAuthorizerTests.cpp
        )
        target_link_libraries(
            devour_linux_polkit_authorizer_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_polkit_authorizer_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_polkit_authorizer_tests
        )
        add_test(
            NAME linux-polkit-authorizer
            COMMAND devour_linux_polkit_authorizer_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_sealed_runtime_journal_tests
            tests/unit/LinuxSealedRuntimeJournalTests.cpp
        )
        target_link_libraries(
            devour_linux_sealed_runtime_journal_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_sealed_runtime_journal_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_sealed_runtime_journal_tests
        )
        add_test(
            NAME linux-sealed-runtime-journal
            COMMAND devour_linux_sealed_runtime_journal_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_wireguard_agent_backend_tests
            tests/unit/LinuxWireGuardAgentBackendTests.cpp
        )
        target_link_libraries(
            devour_linux_wireguard_agent_backend_tests
            PRIVATE
                devour_core
                nlohmann_json::nlohmann_json
        )
        target_compile_features(
            devour_linux_wireguard_agent_backend_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_wireguard_agent_backend_tests
        )
        add_test(
            NAME linux-wireguard-agent-backend
            COMMAND devour_linux_wireguard_agent_backend_tests
        )
    endif()

    if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_vpn_adapter_composition_tests
            tests/unit/LinuxVpnAdapterCompositionTests.cpp
        )
        target_link_libraries(
            devour_linux_vpn_adapter_composition_tests
            PRIVATE
                devour_core
                nlohmann_json::nlohmann_json
        )
        target_compile_features(
            devour_linux_vpn_adapter_composition_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_vpn_adapter_composition_tests)
        add_test(
            NAME linux-vpn-adapter-composition
            COMMAND devour_linux_vpn_adapter_composition_tests
        )
        if(TARGET Qt6::Core)
            target_link_libraries(devour_linux_vpn_adapter_composition_tests PRIVATE Qt6::Core)
            target_compile_definitions(devour_linux_vpn_adapter_composition_tests
                PRIVATE DEVOUR_TEST_AGENT_PROCESS_RECOVERY=1)
        endif()
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_userspace_tunnel_runtime_tests
            tests/unit/LinuxUserspaceTunnelRuntimeTests.cpp
        )
        target_link_libraries(
            devour_linux_userspace_tunnel_runtime_tests
            PRIVATE devour_core
        )
        target_compile_features(
            devour_linux_userspace_tunnel_runtime_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_userspace_tunnel_runtime_tests)
        add_test(
            NAME linux-userspace-tunnel-runtime
            COMMAND devour_linux_userspace_tunnel_runtime_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(devour_linux_userspace_process_api_tests
            tests/unit/LinuxUserspaceProcessApiTests.cpp)
        target_link_libraries(devour_linux_userspace_process_api_tests
            PRIVATE devour_core OpenSSL::Crypto)
        target_compile_features(devour_linux_userspace_process_api_tests
            PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_userspace_process_api_tests)
        add_test(NAME linux-userspace-process-api
            COMMAND devour_linux_userspace_process_api_tests)
        set_tests_properties(linux-userspace-process-api PROPERTIES
            TIMEOUT 45 SKIP_RETURN_CODE 77)
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_userspace_network_configuration_tests
            tests/unit/LinuxUserspaceNetworkConfigurationApiTests.cpp
        )
        target_link_libraries(
            devour_linux_userspace_network_configuration_tests
            PRIVATE devour_core
        )
        target_compile_features(
            devour_linux_userspace_network_configuration_tests PRIVATE cxx_std_20)
        devour_enable_warnings(
            devour_linux_userspace_network_configuration_tests)
        add_test(
            NAME linux-userspace-network-configuration
            COMMAND devour_linux_userspace_network_configuration_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_xray_reality_runtime_tests
            tests/unit/LinuxXrayRealityRuntimeTests.cpp
        )
        target_link_libraries(
            devour_linux_xray_reality_runtime_tests
            PRIVATE devour_core
        )
        target_compile_features(
            devour_linux_xray_reality_runtime_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_xray_reality_runtime_tests)
        add_test(
            NAME linux-xray-reality-runtime
            COMMAND devour_linux_xray_reality_runtime_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_openvpn_runtime_tests
            tests/unit/LinuxOpenVpnRuntimeTests.cpp
        )
        target_link_libraries(
            devour_linux_openvpn_runtime_tests
            PRIVATE devour_core
        )
        target_compile_features(
            devour_linux_openvpn_runtime_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_openvpn_runtime_tests)
        add_test(
            NAME linux-openvpn-runtime
            COMMAND devour_linux_openvpn_runtime_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_xray_endpoint_underlay_tests
            tests/unit/LinuxXrayEndpointUnderlayApiTests.cpp
        )
        target_link_libraries(
            devour_linux_xray_endpoint_underlay_tests
            PRIVATE devour_core
        )
        target_compile_features(
            devour_linux_xray_endpoint_underlay_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_linux_xray_endpoint_underlay_tests)
        add_test(
            NAME linux-xray-endpoint-underlay
            COMMAND devour_linux_xray_endpoint_underlay_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_sealed_userspace_runtime_journal_tests
            tests/unit/LinuxSealedUserspaceRuntimeJournalTests.cpp
        )
        target_link_libraries(
            devour_linux_sealed_userspace_runtime_journal_tests
            PRIVATE devour_core
        )
        target_compile_features(
            devour_linux_sealed_userspace_runtime_journal_tests PRIVATE cxx_std_20)
        devour_enable_warnings(
            devour_linux_sealed_userspace_runtime_journal_tests)
        add_test(
            NAME linux-sealed-userspace-runtime-journal
            COMMAND devour_linux_sealed_userspace_runtime_journal_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_encrypted_journal_tests
            tests/unit/LinuxEncryptedJournalTests.cpp
        )
        target_link_libraries(
            devour_linux_encrypted_journal_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_encrypted_journal_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_encrypted_journal_tests
        )
        add_test(
            NAME linux-encrypted-journal
            COMMAND devour_linux_encrypted_journal_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_agent_encryption_identity_store_tests
            tests/unit/LinuxAgentEncryptionIdentityStoreTests.cpp
        )
        target_link_libraries(
            devour_linux_agent_encryption_identity_store_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_agent_encryption_identity_store_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_agent_encryption_identity_store_tests
        )
        add_test(
            NAME linux-agent-encryption-identity-store
            COMMAND devour_linux_agent_encryption_identity_store_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_wireguard_runtime_tests
            tests/unit/LinuxWireGuardRuntimeTests.cpp
        )
        target_link_libraries(
            devour_linux_wireguard_runtime_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_wireguard_runtime_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_wireguard_runtime_tests
        )
        add_test(
            NAME linux-wireguard-runtime
            COMMAND devour_linux_wireguard_runtime_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_network_configuration_tests
            tests/unit/LinuxNetworkConfigurationApiTests.cpp
        )
        target_link_libraries(
            devour_linux_network_configuration_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_network_configuration_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_network_configuration_tests
        )
        add_test(
            NAME linux-network-configuration
            COMMAND devour_linux_network_configuration_tests
        )
    endif()

    add_executable(
        devour_local_agent_vpn_agent_tests
        tests/unit/LocalAgentVpnAgentTests.cpp
    )
    target_link_libraries(
        devour_local_agent_vpn_agent_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_local_agent_vpn_agent_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(
        devour_local_agent_vpn_agent_tests
    )
    add_test(
        NAME local-agent-vpn-agent
        COMMAND devour_local_agent_vpn_agent_tests
    )

    add_executable(
        devour_unavailable_vpn_agent_tests
        tests/unit/UnavailableVpnAgentTests.cpp
    )
    target_link_libraries(
        devour_unavailable_vpn_agent_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_unavailable_vpn_agent_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_unavailable_vpn_agent_tests)
    add_test(
        NAME unavailable-vpn-agent
        COMMAND devour_unavailable_vpn_agent_tests
    )

    add_executable(
        devour_wireguard_configuration_tests
        tests/unit/WireGuardConfigurationTests.cpp
    )
    target_link_libraries(
        devour_wireguard_configuration_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_wireguard_configuration_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(
        devour_wireguard_configuration_tests
    )
    add_test(
        NAME wireguard-configuration
        COMMAND devour_wireguard_configuration_tests
    )

    add_executable(
        devour_protocol_descriptor_tests
        tests/unit/ProtocolDescriptorTests.cpp
    )
    target_link_libraries(
        devour_protocol_descriptor_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_protocol_descriptor_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_protocol_descriptor_tests)
    add_test(
        NAME protocol-descriptor
        COMMAND devour_protocol_descriptor_tests
    )

    add_executable(
        devour_typed_protocol_configuration_tests
        tests/unit/TypedProtocolConfigurationsTests.cpp
    )

    add_executable(devour_self_hosted_key_catalog_tests tests/unit/SelfHostedKeyCatalogTests.cpp)
    target_link_libraries(devour_self_hosted_key_catalog_tests PRIVATE devour_core nlohmann_json::nlohmann_json)
    target_compile_features(devour_self_hosted_key_catalog_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_self_hosted_key_catalog_tests)
    add_test(NAME self-hosted-key-catalog COMMAND devour_self_hosted_key_catalog_tests)

    add_executable(devour_pool_wireguard_import_tests tests/unit/PoolWireGuardImportTests.cpp)
    target_link_libraries(devour_pool_wireguard_import_tests PRIVATE devour_core devour_import_zlib)
    target_compile_features(devour_pool_wireguard_import_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_pool_wireguard_import_tests)
    add_test(NAME pool-wireguard-import COMMAND devour_pool_wireguard_import_tests)

    add_executable(devour_self_hosted_install_tests tests/unit/SelfHostedInstallTests.cpp)
    target_link_libraries(devour_self_hosted_install_tests PRIVATE devour_core nlohmann_json::nlohmann_json)
    target_compile_features(devour_self_hosted_install_tests PRIVATE cxx_std_20)
    devour_enable_warnings(devour_self_hosted_install_tests)
    add_test(NAME self-hosted-install COMMAND devour_self_hosted_install_tests)

    foreach(xray_test IN ITEMS XrayEntryConfig XrayShareLink)
        string(REGEX REPLACE "([a-z])([A-Z])" "\\1-\\2" xray_test_name "${xray_test}")
        string(TOLOWER "${xray_test_name}" xray_test_name)
        string(REPLACE "-" "_" xray_target_name "${xray_test_name}")
        add_executable(devour_${xray_target_name}_tests tests/unit/${xray_test}Tests.cpp)
        target_link_libraries(devour_${xray_target_name}_tests PRIVATE devour_core nlohmann_json::nlohmann_json)
        target_compile_features(devour_${xray_target_name}_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_${xray_target_name}_tests)
        add_test(NAME ${xray_test_name} COMMAND devour_${xray_target_name}_tests)
    endforeach()
    target_link_libraries(
        devour_typed_protocol_configuration_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_typed_protocol_configuration_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_typed_protocol_configuration_tests)
    add_test(
        NAME typed-protocol-configuration
        COMMAND devour_typed_protocol_configuration_tests
    )

    add_executable(
        devour_vpn_adapter_registry_tests
        tests/unit/VpnAdapterRegistryTests.cpp
    )
    target_link_libraries(
        devour_vpn_adapter_registry_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_vpn_adapter_registry_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_vpn_adapter_registry_tests)
    add_test(
        NAME vpn-adapter-registry
        COMMAND devour_vpn_adapter_registry_tests
    )

    add_executable(
        devour_amnezia_wireguard_quick_config_tests
        tests/unit/AmneziaWireGuardQuickConfigTests.cpp
    )
    target_link_libraries(
        devour_amnezia_wireguard_quick_config_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_amnezia_wireguard_quick_config_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(
        devour_amnezia_wireguard_quick_config_tests)
    add_test(
        NAME amnezia-wireguard-quick-config
        COMMAND devour_amnezia_wireguard_quick_config_tests
    )

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_amnezia_wireguard_uapi_tests
            tests/unit/LinuxAmneziaWireGuardUapiTests.cpp
        )
        target_link_libraries(
            devour_linux_amnezia_wireguard_uapi_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_amnezia_wireguard_uapi_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_amnezia_wireguard_uapi_tests)
        add_test(
            NAME linux-amnezia-wireguard-uapi
            COMMAND devour_linux_amnezia_wireguard_uapi_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_amnezia_wireguard_runtime_tests
            tests/unit/LinuxAmneziaWireGuardRuntimeTests.cpp
        )
        target_link_libraries(
            devour_linux_amnezia_wireguard_runtime_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_amnezia_wireguard_runtime_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_amnezia_wireguard_runtime_tests)
        add_test(
            NAME linux-amnezia-wireguard-runtime
            COMMAND devour_linux_amnezia_wireguard_runtime_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_amnezia_wireguard_vpn_adapter_tests
            tests/unit/LinuxAmneziaWireGuardVpnAdapterTests.cpp
        )
        target_link_libraries(
            devour_linux_amnezia_wireguard_vpn_adapter_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_amnezia_wireguard_vpn_adapter_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_amnezia_wireguard_vpn_adapter_tests)
        add_test(
            NAME linux-amnezia-wireguard-vpn-adapter
            COMMAND devour_linux_amnezia_wireguard_vpn_adapter_tests
        )
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour_linux_amnezia_wireguard_device_api_tests
            tests/unit/LinuxAmneziaWireGuardDeviceApiTests.cpp
        )
        target_link_libraries(
            devour_linux_amnezia_wireguard_device_api_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_linux_amnezia_wireguard_device_api_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_linux_amnezia_wireguard_device_api_tests)
        add_test(
            NAME linux-amnezia-wireguard-device-api
            COMMAND devour_linux_amnezia_wireguard_device_api_tests
        )
    endif()

    add_executable(
        devour_amnezia_wireguard_adapter_tests
        tests/unit/AmneziaWireGuardAdapterTests.cpp
    )
    target_link_libraries(
        devour_amnezia_wireguard_adapter_tests
        PRIVATE
            devour_core
    )
    target_compile_features(
        devour_amnezia_wireguard_adapter_tests
        PRIVATE
            cxx_std_20
    )
    devour_enable_warnings(devour_amnezia_wireguard_adapter_tests)
    add_test(
        NAME amnezia-wireguard-adapter
        COMMAND devour_amnezia_wireguard_adapter_tests
    )

    add_executable(
        devour_hysteria2_adapter_tests
        tests/unit/Hysteria2AdapterTests.cpp
    )
    target_link_libraries(
        devour_hysteria2_adapter_tests
        PRIVATE
            devour_core
    )
    devour_enable_warnings(devour_hysteria2_adapter_tests)
    add_test(
        NAME hysteria2-adapter
        COMMAND devour_hysteria2_adapter_tests
    )

    add_executable(
        devour_xray_reality_adapter_tests
        tests/unit/XrayRealityAdapterTests.cpp
    )
    target_link_libraries(
        devour_xray_reality_adapter_tests
        PRIVATE
            devour_core
    )
    devour_enable_warnings(devour_xray_reality_adapter_tests)
    add_test(
        NAME xray-reality-adapter
        COMMAND devour_xray_reality_adapter_tests
    )

    add_executable(
        devour_openvpn_adapter_tests
        tests/unit/OpenVpnAdapterTests.cpp
    )
    target_link_libraries(
        devour_openvpn_adapter_tests
        PRIVATE
            devour_core
    )
    devour_enable_warnings(devour_openvpn_adapter_tests)
    add_test(
        NAME openvpn-adapter
        COMMAND devour_openvpn_adapter_tests
    )

    add_executable(devour_openvpn_lan_profile_tests
        tests/unit/OpenVpnLanProfileTests.cpp)
    target_link_libraries(devour_openvpn_lan_profile_tests PRIVATE devour_core OpenSSL::Crypto)
    if(WIN32 AND DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER)
        target_compile_definitions(devour_openvpn_lan_profile_tests PRIVATE
            DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER=1)
    endif()
    devour_enable_warnings(devour_openvpn_lan_profile_tests)
    add_test(NAME openvpn-lan-profile COMMAND devour_openvpn_lan_profile_tests)

    add_executable(devour_openvpn_lan_session_tests
        tests/unit/OpenVpnLanSessionTests.cpp)
    target_link_libraries(devour_openvpn_lan_session_tests PRIVATE devour_core OpenSSL::Crypto)
    devour_enable_warnings(devour_openvpn_lan_session_tests)
    add_test(NAME openvpn-lan-session COMMAND devour_openvpn_lan_session_tests)

    if(WIN32)
        add_executable(
            devour_local_agent_test_server
            tests/helpers/WindowsLocalAgentTestServer.cpp
        )
        target_link_libraries(
            devour_local_agent_test_server
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_local_agent_test_server
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(devour_local_agent_test_server)

        foreach(_journal_component IN ITEMS Etw Observer Processor)
            string(TOLOWER "${_journal_component}" _journal_component_name)
            set(_journal_test "devour_windows_traffic_journal_${_journal_component_name}_tests")
            add_executable(${_journal_test} "tests/unit/WindowsTrafficJournal${_journal_component}Tests.cpp")
            target_link_libraries(${_journal_test} PRIVATE devour_core)
            target_compile_features(${_journal_test} PRIVATE cxx_std_20)
            devour_enable_warnings(${_journal_test})
            add_test(NAME "windows-traffic-journal-${_journal_component_name}" COMMAND ${_journal_test})
        endforeach()
        add_test(NAME windows-traffic-journal-etw-live COMMAND devour_windows_traffic_journal_etw_tests --live)
        set_tests_properties(windows-traffic-journal-etw-live PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)

        add_executable(
            devour_windows_amnezia_wireguard_tunnel_library_tests
            tests/unit/WindowsAmneziaWireGuardTunnelLibraryTests.cpp
        )
        target_link_libraries(
            devour_windows_amnezia_wireguard_tunnel_library_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_windows_amnezia_wireguard_tunnel_library_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_amnezia_wireguard_tunnel_library_tests)
        add_test(
            NAME windows-amnezia-wireguard-tunnel-library
            COMMAND devour_windows_amnezia_wireguard_tunnel_library_tests
        )

        add_executable(
            devour_windows_amnezia_wireguard_runtime_tests
            tests/unit/WindowsAmneziaWireGuardRuntimeTests.cpp
        )
        target_link_libraries(
            devour_windows_amnezia_wireguard_runtime_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_windows_amnezia_wireguard_runtime_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_amnezia_wireguard_runtime_tests
        )
        add_test(
            NAME windows-amnezia-wireguard-runtime
            COMMAND devour_windows_amnezia_wireguard_runtime_tests
        )

        add_executable(
            devour_windows_hysteria2_runtime_tests
            tests/unit/WindowsHysteria2RuntimeTests.cpp
        )
        target_link_libraries(
            devour_windows_hysteria2_runtime_tests
            PRIVATE
                devour_core
        )
        devour_enable_warnings(devour_windows_hysteria2_runtime_tests)
        add_test(
            NAME windows-hysteria2-runtime
            COMMAND devour_windows_hysteria2_runtime_tests
        )

        add_executable(
            devour_windows_xray_reality_runtime_tests
            tests/unit/WindowsXrayRealityRuntimeTests.cpp
        )
        target_link_libraries(
            devour_windows_xray_reality_runtime_tests
            PRIVATE
                devour_core
                devour_fake_agent
        )
        target_compile_features(
            devour_windows_xray_reality_runtime_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(devour_windows_xray_reality_runtime_tests)
        add_test(
            NAME windows-xray-reality-runtime
            COMMAND devour_windows_xray_reality_runtime_tests
        )
        add_executable(devour_windows_userspace_reserve_probe_tests
            tests/unit/WindowsUserspaceReserveProbeTests.cpp)
        target_link_libraries(devour_windows_userspace_reserve_probe_tests PRIVATE devour_core)
        target_compile_features(devour_windows_userspace_reserve_probe_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_userspace_reserve_probe_tests)
        add_test(NAME windows-userspace-reserve-probe
            COMMAND devour_windows_userspace_reserve_probe_tests)
        add_executable(devour_windows_operator_egress_probe_tests
            tests/unit/WindowsOperatorEgressProbeTests.cpp)
        target_link_libraries(devour_windows_operator_egress_probe_tests PRIVATE devour_core)
        target_compile_features(devour_windows_operator_egress_probe_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_operator_egress_probe_tests)
        add_test(NAME windows-operator-egress-probe
            COMMAND devour_windows_operator_egress_probe_tests)
        add_executable(devour_windows_userspace_firewall_cleanup_tests
            tests/unit/WindowsUserspaceFirewallCleanupTests.cpp)
        target_link_libraries(devour_windows_userspace_firewall_cleanup_tests PRIVATE devour_core)
        target_compile_features(devour_windows_userspace_firewall_cleanup_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_userspace_firewall_cleanup_tests)
        add_test(NAME windows-userspace-firewall-cleanup
            COMMAND devour_windows_userspace_firewall_cleanup_tests)
        add_executable(devour_windows_hysteria2_inbound_permit_tests
            tests/unit/WindowsHysteria2InboundPermitTests.cpp)
        target_link_libraries(devour_windows_hysteria2_inbound_permit_tests PRIVATE devour_core)
        target_compile_features(devour_windows_hysteria2_inbound_permit_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_hysteria2_inbound_permit_tests)
        add_test(NAME windows-hysteria2-inbound-permit
            COMMAND devour_windows_hysteria2_inbound_permit_tests)

        add_executable(
            devour_windows_openvpn_runtime_tests
            tests/unit/WindowsOpenVpnRuntimeTests.cpp
        )
        add_executable(devour_windows_openvpn_launch_stub tests/helpers/WindowsOpenVpnLaunchStub.cpp)
        set_target_properties(devour_windows_openvpn_launch_stub PROPERTIES WIN32_EXECUTABLE FALSE AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
        target_compile_features(devour_windows_openvpn_launch_stub PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_openvpn_launch_stub)
        add_dependencies(devour_windows_openvpn_runtime_tests devour_windows_openvpn_launch_stub)
        add_executable(devour_windows_openvpn_log_readiness_tests
            tests/unit/WindowsOpenVpnLogReadinessTests.cpp)
        target_link_libraries(devour_windows_openvpn_log_readiness_tests PRIVATE devour_core)
        devour_enable_warnings(devour_windows_openvpn_log_readiness_tests)
        add_test(NAME windows-openvpn-log-readiness
            COMMAND devour_windows_openvpn_log_readiness_tests)
        target_link_libraries(
            devour_windows_openvpn_runtime_tests
            PRIVATE
                devour_core
        )
        devour_enable_warnings(devour_windows_openvpn_runtime_tests)
        add_test(
            NAME windows-openvpn-runtime
            COMMAND devour_windows_openvpn_runtime_tests
                --launch-refusal-stub "$<TARGET_FILE:devour_windows_openvpn_launch_stub>"
        )

        add_executable(
            devour_dpapi_amnezia_wireguard_runtime_store_tests
            tests/unit/WindowsDpapiAmneziaWireGuardRuntimeStoreTests.cpp
        )
        target_link_libraries(
            devour_dpapi_amnezia_wireguard_runtime_store_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_dpapi_amnezia_wireguard_runtime_store_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_dpapi_amnezia_wireguard_runtime_store_tests
        )
        add_test(
            NAME dpapi-amnezia-wireguard-runtime-store
            COMMAND devour_dpapi_amnezia_wireguard_runtime_store_tests
        )

        add_executable(
            devour_windows_named_pipe_agent_tests
            tests/unit/WindowsNamedPipeAgentTests.cpp
        )
        target_link_libraries(
            devour_windows_named_pipe_agent_tests
            PRIVATE
                devour_core
                nlohmann_json::nlohmann_json
        )
        target_compile_definitions(
            devour_windows_named_pipe_agent_tests
            PRIVATE
                DEVOUR_LOCAL_AGENT_TEST_SERVER="$<TARGET_FILE:devour_local_agent_test_server>"
        )
        target_compile_features(
            devour_windows_named_pipe_agent_tests
            PRIVATE
                cxx_std_20
        )
        add_dependencies(
            devour_windows_named_pipe_agent_tests
            devour_local_agent_test_server
        )
        devour_enable_warnings(
            devour_windows_named_pipe_agent_tests
        )
        add_test(
            NAME windows-named-pipe-agent
            COMMAND devour_windows_named_pipe_agent_tests
        )

        # Windows analog of devour_linux_privileged_acceptance_probe: built
        # with the normal Windows test graph but deliberately not added to
        # CTest. It must run only manually against an installed,
        # LocalSystem-owned agent over the real named pipe, dialing a real
        # WireGuard server -- there is no disposable-container harness for
        # it the way scripts/verify-linux-privileged-runtime.sh has for Linux.
        add_executable(
            devour_windows_privileged_acceptance_probe
            tests/live/WindowsPrivilegedAgentAcceptanceProbe.cpp
        )
        target_link_libraries(
            devour_windows_privileged_acceptance_probe
            PRIVATE
                devour_core
                nlohmann_json::nlohmann_json
        )
        target_compile_features(
            devour_windows_privileged_acceptance_probe
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_privileged_acceptance_probe
        )

        add_executable(
            devour_dpapi_agent_encryption_identity_tests
            tests/unit/WindowsDpapiAgentEncryptionIdentityStoreTests.cpp
        )
        target_link_libraries(
            devour_dpapi_agent_encryption_identity_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_dpapi_agent_encryption_identity_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_dpapi_agent_encryption_identity_tests
        )
        add_test(
            NAME dpapi-agent-encryption-identity
            COMMAND devour_dpapi_agent_encryption_identity_tests
        )

        add_executable(
            devour_windows_stage_profile_journal_tests
            tests/unit/WindowsStageProfileJournalTests.cpp
        )
        target_link_libraries(
            devour_windows_stage_profile_journal_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_windows_stage_profile_journal_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_stage_profile_journal_tests
        )
        add_test(
            NAME windows-stage-profile-journal
            COMMAND devour_windows_stage_profile_journal_tests
        )

        add_executable(
            devour_windows_wireguard_network_journal_tests
            tests/unit/WindowsWireGuardNetworkJournalTests.cpp
        )
        target_link_libraries(
            devour_windows_wireguard_network_journal_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_windows_wireguard_network_journal_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_wireguard_network_journal_tests
        )
        add_test(
            NAME windows-wireguard-network-journal
            COMMAND devour_windows_wireguard_network_journal_tests
        )

        add_executable(
            devour_windows_wireguard_nt_adapter_tests
            tests/unit/WindowsWireGuardNtAdapterTests.cpp
        )
        target_link_libraries(
            devour_windows_wireguard_nt_adapter_tests
            PRIVATE
                devour_core
                nlohmann_json::nlohmann_json
        )
        target_compile_features(
            devour_windows_wireguard_nt_adapter_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_wireguard_nt_adapter_tests
        )
        add_test(
            NAME windows-wireguard-nt-adapter
            COMMAND devour_windows_wireguard_nt_adapter_tests
        )

        add_executable(
            devour_windows_wireguard_endpoint_resolver_tests
            tests/unit/WindowsWireGuardEndpointResolverTests.cpp
        )
        target_link_libraries(
            devour_windows_wireguard_endpoint_resolver_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_windows_wireguard_endpoint_resolver_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_wireguard_endpoint_resolver_tests
        )
        add_test(
            NAME windows-wireguard-endpoint-resolver
            COMMAND devour_windows_wireguard_endpoint_resolver_tests
        )

        add_executable(
            devour_windows_tunnel_health_probe_tests
            tests/unit/WindowsTunnelHealthProbeTests.cpp
        )
        target_link_libraries(
            devour_windows_tunnel_health_probe_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_windows_tunnel_health_probe_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_tunnel_health_probe_tests
        )
        add_test(
            NAME windows-tunnel-health-probe
            COMMAND devour_windows_tunnel_health_probe_tests
        )

        add_executable(
            devour_windows_wireguard_session_tests
            tests/unit/WindowsWireGuardSessionTests.cpp
        )
        target_link_libraries(
            devour_windows_wireguard_session_tests
            PRIVATE
                devour_core
                nlohmann_json::nlohmann_json
        )
        target_compile_features(
            devour_windows_wireguard_session_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_wireguard_session_tests
        )
        add_test(
            NAME windows-wireguard-session
            COMMAND devour_windows_wireguard_session_tests
        )

        add_executable(
            devour_windows_wireguard_session_journal_tests
            tests/unit/WindowsWireGuardSessionJournalTests.cpp
        )
        target_link_libraries(
            devour_windows_wireguard_session_journal_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_windows_wireguard_session_journal_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_wireguard_session_journal_tests
        )
        add_test(
            NAME windows-wireguard-session-journal
            COMMAND devour_windows_wireguard_session_journal_tests
        )

        add_executable(
            devour_windows_wireguard_standby_session_tests
            tests/unit/WindowsWireGuardStandbySessionTests.cpp
        )
        target_link_libraries(
            devour_windows_wireguard_standby_session_tests
            PRIVATE devour_core nlohmann_json::nlohmann_json
        )
        target_compile_features(
            devour_windows_wireguard_standby_session_tests
            PRIVATE cxx_std_20
        )
        devour_enable_warnings(devour_windows_wireguard_standby_session_tests)
        add_test(
            NAME windows-wireguard-standby-session
            COMMAND devour_windows_wireguard_standby_session_tests
        )

        add_executable(
            devour_windows_wireguard_standby_journal_tests
            tests/unit/WindowsWireGuardStandbyJournalTests.cpp
        )
        target_link_libraries(
            devour_windows_wireguard_standby_journal_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_windows_wireguard_standby_journal_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_wireguard_standby_journal_tests
        )
        add_test(
            NAME windows-wireguard-standby-journal
            COMMAND devour_windows_wireguard_standby_journal_tests
        )

        add_executable(
            devour_windows_standby_rollback_cleanup_tests
            tests/unit/WindowsStandbyRollbackCleanupTests.cpp
        )
        target_link_libraries(
            devour_windows_standby_rollback_cleanup_tests
            PRIVATE devour_core
        )
        target_compile_features(
            devour_windows_standby_rollback_cleanup_tests
            PRIVATE cxx_std_20
        )
        devour_enable_warnings(devour_windows_standby_rollback_cleanup_tests)
        add_test(
            NAME windows-standby-rollback-cleanup
            COMMAND devour_windows_standby_rollback_cleanup_tests
        )

        add_executable(
            devour_windows_legacy_state_compatibility_tests
            tests/unit/WindowsLegacyStateCompatibilityTests.cpp
        )
        target_link_libraries(
            devour_windows_legacy_state_compatibility_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_windows_legacy_state_compatibility_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_legacy_state_compatibility_tests
        )
        add_test(
            NAME windows-legacy-state-compatibility
            COMMAND devour_windows_legacy_state_compatibility_tests
        )

        add_executable(
            devour_windows_wireguard_network_policy_tests
            tests/unit/WindowsWireGuardNetworkPolicyTests.cpp
        )
        target_link_libraries(
            devour_windows_wireguard_network_policy_tests
            PRIVATE
                devour_core
                nlohmann_json::nlohmann_json
        )
        target_compile_features(
            devour_windows_wireguard_network_policy_tests
            PRIVATE
                cxx_std_20
        )
        target_compile_definitions(devour_windows_wireguard_network_policy_tests PRIVATE
            DEVOUR_TEST_GEODATA_DIR="${DEVOUR_GEODATA_DIR}")
        devour_enable_warnings(
            devour_windows_wireguard_network_policy_tests
        )
        add_test(
            NAME windows-wireguard-network-policy
            COMMAND devour_windows_wireguard_network_policy_tests
        )

        add_executable(devour_windows_wireguard_routing_rules_tests
            tests/unit/WindowsWireGuardRoutingRulesTests.cpp)
        target_link_libraries(devour_windows_wireguard_routing_rules_tests PRIVATE devour_core)
        target_compile_features(devour_windows_wireguard_routing_rules_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_wireguard_routing_rules_tests)
        add_test(NAME windows-wireguard-routing-rules COMMAND devour_windows_wireguard_routing_rules_tests
            "${DEVOUR_GEODATA_DIR}")

        add_executable(devour_windows_profile_dns_policy_tests tests/unit/WindowsProfileDnsPolicyTests.cpp)
        target_link_libraries(devour_windows_profile_dns_policy_tests PRIVATE devour_core)
        target_compile_features(devour_windows_profile_dns_policy_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_profile_dns_policy_tests)
        add_test(NAME windows-profile-dns-policy COMMAND devour_windows_profile_dns_policy_tests)

        add_executable(
            devour_windows_wireguard_ip_helper_tests
            tests/unit/WindowsWireGuardIpHelperApiTests.cpp
        )
        target_link_libraries(
            devour_windows_wireguard_ip_helper_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_windows_wireguard_ip_helper_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_windows_wireguard_ip_helper_tests
        )
        add_test(
            NAME windows-wireguard-ip-helper
            COMMAND devour_windows_wireguard_ip_helper_tests
        )

        add_executable(devour_windows_sign_in_launch_tests tests/unit/WindowsSignInLaunchTests.cpp)
        target_link_libraries(devour_windows_sign_in_launch_tests PRIVATE devour_windows_sign_in_launch)
        devour_enable_warnings(devour_windows_sign_in_launch_tests)
        add_test(NAME windows-sign-in-launch COMMAND devour_windows_sign_in_launch_tests)
        set_tests_properties(windows-sign-in-launch PROPERTIES TIMEOUT 30)

        add_executable(
            devour_windows_wireguard_wfp_leak_guard_tests
            tests/unit/WindowsWireGuardWfpLeakGuardTests.cpp
        )
        target_link_libraries(
            devour_windows_wireguard_wfp_leak_guard_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_windows_wireguard_wfp_leak_guard_tests
            PRIVATE
                cxx_std_20
        )
        target_compile_definitions(devour_windows_wireguard_wfp_leak_guard_tests PRIVATE
            DEVOUR_TEST_CORPVPN_ROUTES_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/bughunt-20261020/corpvpn-routes.json")
        devour_enable_warnings(
            devour_windows_wireguard_wfp_leak_guard_tests
        )
        add_test(
            NAME windows-wireguard-wfp-leak-guard
            COMMAND devour_windows_wireguard_wfp_leak_guard_tests
        )

        add_executable(
            devour_dpapi_version_store_tests
            tests/unit/WindowsDpapiManifestVersionStoreTests.cpp
        )

        target_link_libraries(
            devour_dpapi_version_store_tests
            PRIVATE
                devour_core
        )

        target_compile_features(
            devour_dpapi_version_store_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(devour_dpapi_version_store_tests)

        add_test(
            NAME dpapi-version-store
            COMMAND devour_dpapi_version_store_tests
        )

        add_executable(
            devour_dpapi_catalog_refresh_state_tests
            tests/unit/WindowsDpapiCatalogRefreshStateStoreTests.cpp
        )

        add_executable(devour_dpapi_self_hosted_key_store_tests tests/unit/WindowsDpapiSelfHostedKeyStoreTests.cpp)
        target_link_libraries(devour_dpapi_self_hosted_key_store_tests PRIVATE devour_core)
        target_compile_features(devour_dpapi_self_hosted_key_store_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_dpapi_self_hosted_key_store_tests)
        set(DEVOUR_DPAPI_SELF_HOSTED_TEST_DIR "${CMAKE_CURRENT_BINARY_DIR}/Testing/Temporary/dpapi-self-hosted")
        file(MAKE_DIRECTORY "${DEVOUR_DPAPI_SELF_HOSTED_TEST_DIR}")
        cmake_path(NATIVE_PATH DEVOUR_DPAPI_SELF_HOSTED_TEST_DIR DEVOUR_DPAPI_SELF_HOSTED_TEST_TEMP)
        add_test(NAME dpapi-self-hosted-key-store COMMAND devour_dpapi_self_hosted_key_store_tests
            WORKING_DIRECTORY "${DEVOUR_DPAPI_SELF_HOSTED_TEST_DIR}")
        set_tests_properties(dpapi-self-hosted-key-store PROPERTIES
            ENVIRONMENT "TEMP=${DEVOUR_DPAPI_SELF_HOSTED_TEST_TEMP};TMP=${DEVOUR_DPAPI_SELF_HOSTED_TEST_TEMP}")

        target_link_libraries(
            devour_dpapi_catalog_refresh_state_tests
            PRIVATE
                devour_core
        )

        target_compile_features(
            devour_dpapi_catalog_refresh_state_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_dpapi_catalog_refresh_state_tests
        )

        add_test(
            NAME dpapi-catalog-refresh-state
            COMMAND devour_dpapi_catalog_refresh_state_tests
        )

        add_executable(
            devour_dpapi_failover_state_tests
            tests/unit/WindowsDpapiFailoverStateStoreTests.cpp
        )

        target_link_libraries(
            devour_dpapi_failover_state_tests
            PRIVATE
                devour_core
        )

        target_compile_features(
            devour_dpapi_failover_state_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_dpapi_failover_state_tests
        )

        add_test(
            NAME dpapi-failover-state
            COMMAND devour_dpapi_failover_state_tests
        )

        add_executable(
            devour_failover_controller_lease_tests
            tests/unit/WindowsFailoverControllerLeaseTests.cpp
        )

        target_link_libraries(
            devour_failover_controller_lease_tests
            PRIVATE
                devour_core
        )

        target_compile_features(
            devour_failover_controller_lease_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_failover_controller_lease_tests
        )

        add_test(
            NAME failover-controller-lease
            COMMAND devour_failover_controller_lease_tests
        )

        add_executable(
            devour_dpapi_device_credential_tests
            tests/unit/WindowsDpapiDeviceCredentialStoreTests.cpp
        )
        target_link_libraries(
            devour_dpapi_device_credential_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_dpapi_device_credential_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(devour_dpapi_device_credential_tests)
        add_test(
            NAME dpapi-device-credentials
            COMMAND devour_dpapi_device_credential_tests
        )

        add_executable(
            devour_dpapi_pending_enrollment_tests
            tests/unit/WindowsDpapiPendingEnrollmentStoreTests.cpp
        )
        target_link_libraries(
            devour_dpapi_pending_enrollment_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_dpapi_pending_enrollment_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(devour_dpapi_pending_enrollment_tests)
        add_test(
            NAME dpapi-pending-enrollment
            COMMAND devour_dpapi_pending_enrollment_tests
        )

        add_executable(
            devour_dpapi_client_control_operation_tests
            tests/unit/WindowsDpapiClientControlOperationJournalTests.cpp
        )
        target_link_libraries(
            devour_dpapi_client_control_operation_tests
            PRIVATE
                devour_core
        )
        target_compile_features(
            devour_dpapi_client_control_operation_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(
            devour_dpapi_client_control_operation_tests
        )
        add_test(
            NAME dpapi-client-control-operation
            COMMAND devour_dpapi_client_control_operation_tests
        )
    endif()

    if(DEVOUR_BUILD_GUI)
        find_package(Qt6 6.8 REQUIRED COMPONENTS Test QuickTest)

        qt_add_executable(devour_self_hosted_installer_controller_tests tests/qt/SelfHostedInstallerControllerTests.cpp)
        set_target_properties(devour_self_hosted_installer_controller_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_link_libraries(devour_self_hosted_installer_controller_tests PRIVATE devour_application Qt6::Test)
        target_compile_features(devour_self_hosted_installer_controller_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_self_hosted_installer_controller_tests)
        add_test(NAME self-hosted-installer-controller COMMAND devour_self_hosted_installer_controller_tests)
        set_tests_properties(self-hosted-installer-controller PROPERTIES TIMEOUT 60)

        qt_add_executable(devour_libssh2_self_hosted_install_remote_tests tests/qt/Libssh2SelfHostedInstallRemoteTests.cpp)
        set_target_properties(devour_libssh2_self_hosted_install_remote_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_link_libraries(devour_libssh2_self_hosted_install_remote_tests PRIVATE devour_application Qt6::Test)
        target_compile_features(devour_libssh2_self_hosted_install_remote_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_libssh2_self_hosted_install_remote_tests)
        add_test(NAME libssh2-self-hosted-install-remote COMMAND devour_libssh2_self_hosted_install_remote_tests)
        set_tests_properties(libssh2-self-hosted-install-remote PROPERTIES TIMEOUT 60)

        qt_add_executable(devour_key_pool_controller_tests tests/qt/KeyPoolControllerTests.cpp)
        set_target_properties(devour_key_pool_controller_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_link_libraries(devour_key_pool_controller_tests PRIVATE devour_application Qt6::Test Qt6::Gui)
        target_compile_features(devour_key_pool_controller_tests PRIVATE cxx_std_20)
        target_compile_definitions(devour_key_pool_controller_tests PRIVATE
            DEVOUR_KEY_POOL_TEST_ROOT="${CMAKE_CURRENT_SOURCE_DIR}")
        devour_enable_warnings(devour_key_pool_controller_tests)
        add_test(NAME key-pool-controller COMMAND devour_key_pool_controller_tests)
        set_tests_properties(key-pool-controller PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 60)

        qt_add_executable(devour_key_pool_application_controller_tests tests/qt/KeyPoolApplicationControllerTests.cpp
            app/AppPreferences.cpp app/AppPreferences.h
            app/SignInIntegration.cpp app/SignInIntegration.h
            app/MobileLanguagePreference.cpp app/MobileLanguagePreference.h
            app/RoutingRulesController.cpp app/RoutingRulesController.h
            app/InverseSplitDraft.cpp app/InverseSplitDraft.h
            app/SplitTunnelController.cpp app/SplitTunnelController.h
            app/ApplicationSplitDraft.cpp app/ApplicationSplitDraft.h)
        # This C++ controller test has no QML module or engine-loaded QML.
        # Avoid Qt's directory-wide import scan across unrelated diagnostic trees.
        set_target_properties(devour_key_pool_application_controller_tests PROPERTIES
            WIN32_EXECUTABLE FALSE QT_QML_MODULE_NO_IMPORT_SCAN TRUE)
        target_link_libraries(devour_key_pool_application_controller_tests PRIVATE devour_application Qt6::Test Qt6::Core Qt6::Qml)
        target_compile_features(devour_key_pool_application_controller_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_key_pool_application_controller_tests)
        # On Windows the console output of this suite does not reach CTest.
        add_test(NAME key-pool-application-controller COMMAND devour_key_pool_application_controller_tests
            -o "${CMAKE_CURRENT_BINARY_DIR}/key-pool-application-controller.txt,txt" -o -,txt)
        # The suite retains the full live lifecycle/receipt corpus and adds
        # own-network restage/lease tests with real bounded timer waits.
        set_tests_properties(key-pool-application-controller PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 120)
        if(WIN32)
            target_link_libraries(devour_key_pool_application_controller_tests PRIVATE advapi32 shell32)
            # The Windows suite also runs the native pipe and typed protection rows.
            set_tests_properties(key-pool-application-controller PROPERTIES TIMEOUT 900)
        endif()
        add_test(NAME protection-gui-lifecycle-model COMMAND devour_key_pool_application_controller_tests
            generatedProtectionGuiLifecycleSequences)
        set_tests_properties(protection-gui-lifecycle-model PROPERTIES
            ENVIRONMENT "QT_QPA_PLATFORM=offscreen;DEVOUR_RUN_PROTECTION_GUI_MODEL=1;QTEST_FUNCTION_TIMEOUT=650000"
            TIMEOUT 660)

        qt_add_executable(devour_key_pool_qr_decoder_tests tests/qt/KeyPoolQrDecoderTests.cpp app/KeyPoolQrDecoder.cpp)
        set_target_properties(devour_key_pool_qr_decoder_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_include_directories(devour_key_pool_qr_decoder_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_key_pool_qr_decoder_tests PRIVATE Qt6::Test Qt6::Gui)
        target_compile_features(devour_key_pool_qr_decoder_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_key_pool_qr_decoder_tests)
        add_test(NAME key-pool-qr-decoder COMMAND devour_key_pool_qr_decoder_tests)
        set_tests_properties(key-pool-qr-decoder PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 60)

        qt_add_executable(devour_responsive_tunnel_agent_tests
            tests/unit/ResponsiveTunnelAgentTests.cpp)
        set_target_properties(devour_responsive_tunnel_agent_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_include_directories(devour_responsive_tunnel_agent_tests PRIVATE app)
        target_link_libraries(devour_responsive_tunnel_agent_tests PRIVATE
            devour_core Qt6::Core)
        target_compile_features(devour_responsive_tunnel_agent_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_responsive_tunnel_agent_tests)
        add_test(NAME responsive-tunnel-agent COMMAND devour_responsive_tunnel_agent_tests)
        set_tests_properties(responsive-tunnel-agent PROPERTIES TIMEOUT 30)

        qt_add_executable(devour_openvpn_availability_tests
            tests/qt/OpenVpnAvailabilityTests.cpp)
        qt_add_executable(devour_city_names_tests tests/qt/CityNamesTests.cpp)
        set_target_properties(devour_city_names_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_include_directories(devour_city_names_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_city_names_tests PRIVATE Qt6::Core)
        target_compile_features(devour_city_names_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_city_names_tests)
        add_test(NAME city-names COMMAND devour_city_names_tests "${CMAKE_CURRENT_SOURCE_DIR}/app/i18n")
        set_target_properties(devour_openvpn_availability_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_include_directories(devour_openvpn_availability_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_openvpn_availability_tests PRIVATE Qt6::Core)
        if(WIN32)
            target_link_libraries(devour_openvpn_availability_tests PRIVATE advapi32)
        endif()
        target_compile_features(devour_openvpn_availability_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_openvpn_availability_tests)
        add_test(NAME openvpn-availability COMMAND devour_openvpn_availability_tests)

        qt_add_executable(devour_gui_instance_identity_tests
            tests/qt/GuiInstanceIdentityTests.cpp app/GuiInstanceIdentity.cpp)
        set_target_properties(devour_gui_instance_identity_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_include_directories(devour_gui_instance_identity_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_gui_instance_identity_tests PRIVATE Qt6::Core)
        if(WIN32)
            target_link_libraries(devour_gui_instance_identity_tests PRIVATE advapi32)
        endif()
        target_compile_features(devour_gui_instance_identity_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_gui_instance_identity_tests)
        add_test(NAME gui-instance-identity COMMAND devour_gui_instance_identity_tests)

        qt_add_executable(devour_gui_instance_health_tests
            tests/qt/GuiInstanceHealthTests.cpp app/GuiInstanceHealth.cpp)
        set_target_properties(devour_gui_instance_health_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_include_directories(devour_gui_instance_health_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_gui_instance_health_tests PRIVATE Qt6::Core Qt6::Network)
        if(WIN32)
            target_link_libraries(devour_gui_instance_health_tests PRIVATE devour_core)
        endif()
        target_compile_features(devour_gui_instance_health_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_gui_instance_health_tests)
        add_test(NAME gui-instance-health COMMAND devour_gui_instance_health_tests)
        set_tests_properties(gui-instance-health PROPERTIES TIMEOUT 20)

        # Keep the downloaded fixture independent of the application's debug symbols.
        add_executable(devour_mod_panel_worker_fixture tests/qt/ModPanelWorkerFixture.cpp)
        target_link_libraries(devour_mod_panel_worker_fixture PRIVATE Qt6::Core)
        devour_enable_warnings(devour_mod_panel_worker_fixture)

        qt_add_executable(devour_mods_mcp_tests
            tests/qt/ModsMcpTests.cpp app/AgentMcp.cpp app/ModManager.cpp app/ModManager.h
            app/ModPanelSession.cpp app/ModPanelSession.h)
        set_target_properties(devour_mods_mcp_tests PROPERTIES
            WIN32_EXECUTABLE FALSE QT_QML_MODULE_NO_IMPORT_SCAN TRUE)
        target_link_libraries(devour_mods_mcp_tests PRIVATE devour_application Qt6::Network Qt6::Test)
        target_compile_definitions(devour_mods_mcp_tests PRIVATE
            DEVOUR_MOD_PANEL_WORKER_NAME="$<TARGET_FILE_NAME:devour_mod_panel_worker_fixture>")
        add_dependencies(devour_mods_mcp_tests devour_mod_panel_worker_fixture)
        if(WIN32)
            target_link_libraries(devour_mods_mcp_tests PRIVATE advapi32)
        endif()
        devour_enable_warnings(devour_mods_mcp_tests)
        add_test(NAME mods-mcp COMMAND devour_mods_mcp_tests)
        set_tests_properties(mods-mcp PROPERTIES TIMEOUT 30)

        find_program(DEVOUR_PWSH_EXECUTABLE NAMES pwsh)
        if(DEVOUR_PWSH_EXECUTABLE)
            add_test(NAME companion-mod-schema
                COMMAND "${DEVOUR_PWSH_EXECUTABLE}" -NoProfile -NonInteractive -Command
                    "if ($PSVersionTable.PSVersion -lt [version]'7.4') { exit 77 } else { & ./tests/contract/CompanionModSchemaTests.ps1 }")
            set_tests_properties(companion-mod-schema PROPERTIES
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" SKIP_RETURN_CODE 77 TIMEOUT 30)
        endif()

        qt_add_executable(devour_split_tunnel_controller_tests
            tests/qt/SplitTunnelControllerTests.cpp
            app/InverseSplitDraft.cpp app/InverseSplitDraft.h
            app/SplitTunnelController.cpp app/SplitTunnelController.h
            app/ApplicationSplitDraft.cpp app/ApplicationSplitDraft.h)
        set_target_properties(devour_split_tunnel_controller_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_include_directories(devour_split_tunnel_controller_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_split_tunnel_controller_tests PRIVATE devour_core Qt6::Core Qt6::Network)
        target_compile_features(devour_split_tunnel_controller_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_split_tunnel_controller_tests)
        add_test(NAME split-tunnel-controller COMMAND devour_split_tunnel_controller_tests)
        set_tests_properties(split-tunnel-controller PROPERTIES TIMEOUT 20)

        qt_add_executable(devour_traffic_journal_qt_tests
            tests/qt/RoutingRulesControllerJournalTests.cpp
            app/RoutingRulesController.cpp app/RoutingRulesController.h
            app/InverseSplitDraft.cpp app/InverseSplitDraft.h
            app/SplitTunnelController.cpp app/SplitTunnelController.h
            app/ApplicationSplitDraft.cpp app/ApplicationSplitDraft.h)
        set_target_properties(devour_traffic_journal_qt_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_include_directories(devour_traffic_journal_qt_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_traffic_journal_qt_tests PRIVATE devour_core Qt6::Core Qt6::Network)
        target_compile_features(devour_traffic_journal_qt_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_traffic_journal_qt_tests)
        add_test(NAME traffic-journal-controller COMMAND devour_traffic_journal_qt_tests)
        set_tests_properties(traffic-journal-controller PROPERTIES TIMEOUT 20)

        qt_add_executable(devour_agent_log_switch_tests
            tests/qt/AgentLogSwitchTests.cpp
            app/AgentLogSwitch.cpp app/AgentLogSwitch.h)
        set_target_properties(devour_agent_log_switch_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_include_directories(devour_agent_log_switch_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_agent_log_switch_tests PRIVATE devour_core Qt6::Core)
        target_compile_features(devour_agent_log_switch_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_agent_log_switch_tests)
        add_test(NAME agent-log-switch COMMAND devour_agent_log_switch_tests)
        set_tests_properties(agent-log-switch PROPERTIES TIMEOUT 30)

        qt_add_executable(devour_inverse_split_draft_tests
            tests/qt/InverseSplitDraftTests.cpp
            app/InverseSplitDraft.cpp app/InverseSplitDraft.h)
        set_target_properties(devour_inverse_split_draft_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_include_directories(devour_inverse_split_draft_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_inverse_split_draft_tests PRIVATE Qt6::Core Qt6::Network)
        target_compile_features(devour_inverse_split_draft_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_inverse_split_draft_tests)
        add_test(NAME inverse-split-draft COMMAND devour_inverse_split_draft_tests)
        set_tests_properties(inverse-split-draft PROPERTIES TIMEOUT 20)

        qt_add_executable(devour_application_split_draft_tests
            tests/qt/ApplicationSplitDraftTests.cpp
            app/ApplicationSplitDraft.cpp app/ApplicationSplitDraft.h)
        set_target_properties(devour_application_split_draft_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_include_directories(devour_application_split_draft_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(devour_application_split_draft_tests PRIVATE Qt6::Core)
        if(WIN32)
            target_link_libraries(devour_application_split_draft_tests PRIVATE devour_core)
        endif()
        target_compile_features(devour_application_split_draft_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_application_split_draft_tests)
        add_test(NAME application-split-draft COMMAND devour_application_split_draft_tests)
        set_tests_properties(application-split-draft PROPERTIES TIMEOUT 20)

        qt_add_executable(devour_background_memory_guard_tests
            tests/qt/BackgroundMemoryGuardTests.cpp)
        set_target_properties(devour_background_memory_guard_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_link_libraries(devour_background_memory_guard_tests PRIVATE devour_application Qt6::Core)
        target_compile_features(devour_background_memory_guard_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_background_memory_guard_tests)
        add_test(NAME background-memory-guard COMMAND devour_background_memory_guard_tests)

        if(NOT DEVOUR_TARGET_MOBILE)
            qt_add_executable(devour_diagnostic_cli_tests
                tests/qt/DiagnosticCommandLineTests.cpp app/CommandLine.cpp
                app/InverseSplitDraft.cpp app/InverseSplitDraft.h
                app/SplitTunnelController.cpp app/SplitTunnelController.h
                app/ApplicationSplitDraft.cpp app/ApplicationSplitDraft.h)
            set_target_properties(devour_diagnostic_cli_tests PROPERTIES WIN32_EXECUTABLE FALSE)
            target_link_libraries(devour_diagnostic_cli_tests PRIVATE
                devour_application Qt6::Core Qt6::Network nlohmann_json::nlohmann_json)
            target_compile_features(devour_diagnostic_cli_tests PRIVATE cxx_std_20)
            devour_enable_warnings(devour_diagnostic_cli_tests)
            add_test(NAME diagnostic-cli COMMAND devour_diagnostic_cli_tests)
            set_tests_properties(diagnostic-cli PROPERTIES TIMEOUT 600)
            if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                add_test(NAME linux-held-cli-admission
                    COMMAND devour_diagnostic_cli_tests --probe-linux-held-admission)
                set_tests_properties(linux-held-cli-admission PROPERTIES TIMEOUT 20)
            endif()
        endif()

        qt_add_executable(
            devour_qt_client_api_tests
            tests/qt/QtNetworkClientApiTests.cpp
        )
        set_target_properties(
            devour_qt_client_api_tests
            PROPERTIES
                WIN32_EXECUTABLE FALSE
        )
        target_link_libraries(
            devour_qt_client_api_tests
            PRIVATE
                devour_qt_client
                devour_application
                Qt6::Core
                Qt6::Network
                nlohmann_json::nlohmann_json
        )
        target_compile_features(
            devour_qt_client_api_tests
            PRIVATE
                cxx_std_20
        )
        devour_enable_warnings(devour_qt_client_api_tests)
        target_compile_definitions(devour_qt_client_api_tests PRIVATE
            DEVOUR_W1_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/w1")
        add_test(
            NAME qt-network-client-api
            COMMAND devour_qt_client_api_tests
        )

        if(WIN32)
            add_executable(devour_client_api_udp_test_helper tests/qt/ClientApiUdpTestHelper.cpp)
            target_link_libraries(devour_client_api_udp_test_helper PRIVATE nlohmann_json::nlohmann_json)
            target_compile_features(devour_client_api_udp_test_helper PRIVATE cxx_std_20)
            devour_enable_warnings(devour_client_api_udp_test_helper)
            add_dependencies(devour_qt_client_api_tests devour_client_api_udp_test_helper)
        endif()
        qt_add_executable(devour_client_api_udp_transport_tests
            tests/qt/QtClientApiUdpTransportTests.cpp)
        if(WIN32)
            add_dependencies(devour_client_api_udp_transport_tests devour_client_api_udp_test_helper)
        endif()
        set_target_properties(devour_client_api_udp_transport_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_link_libraries(devour_client_api_udp_transport_tests PRIVATE
            devour_qt_client Qt6::Core Qt6::Network OpenSSL::Crypto nlohmann_json::nlohmann_json)
        target_compile_features(devour_client_api_udp_transport_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_client_api_udp_transport_tests)
        add_test(NAME client-api-udp-transport COMMAND devour_client_api_udp_transport_tests)
        qt_add_executable(devour_configured_client_lifecycle_route_tests
            tests/qt/ConfiguredClientLifecycleRouteTests.cpp)
        set_target_properties(devour_configured_client_lifecycle_route_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_link_libraries(devour_configured_client_lifecycle_route_tests PRIVATE
            devour_application Qt6::Core)
        target_compile_features(devour_configured_client_lifecycle_route_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_configured_client_lifecycle_route_tests)
        add_test(NAME configured-client-lifecycle-route COMMAND devour_configured_client_lifecycle_route_tests)

        foreach(metadata_test IN ITEMS signed_client_metadata_runtime client_metadata_controller client_metadata_bridge client_devices client_devices_bridge)
            if(metadata_test STREQUAL "signed_client_metadata_runtime")
                set(metadata_test_source tests/qt/SignedClientMetadataRuntimeTests.cpp)
                set(metadata_test_name signed-client-metadata-runtime)
            elseif(metadata_test STREQUAL "client_metadata_controller")
                set(metadata_test_source tests/qt/ClientMetadataControllerTests.cpp)
                set(metadata_test_name client-metadata-controller)
            elseif(metadata_test STREQUAL "client_devices")
                set(metadata_test_source tests/qt/ClientDevicesTests.cpp)
                set(metadata_test_name client-devices)
            elseif(metadata_test STREQUAL "client_devices_bridge")
                set(metadata_test_source tests/qt/ClientDevicesBridgeTests.cpp)
                set(metadata_test_name client-devices-bridge)
            else()
                set(metadata_test_source tests/qt/ClientMetadataBridgeTests.cpp)
                set(metadata_test_name client-metadata-bridge)
            endif()
            qt_add_executable(devour_${metadata_test}_tests ${metadata_test_source})
            set_target_properties(devour_${metadata_test}_tests PROPERTIES WIN32_EXECUTABLE FALSE)
            target_link_libraries(devour_${metadata_test}_tests PRIVATE
                devour_application Qt6::Core Qt6::Network OpenSSL::Crypto nlohmann_json::nlohmann_json)
            target_compile_features(devour_${metadata_test}_tests PRIVATE cxx_std_20)
            target_compile_definitions(devour_${metadata_test}_tests PRIVATE
                DEVOUR_W1_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/w1")
            devour_enable_warnings(devour_${metadata_test}_tests)
            add_test(NAME ${metadata_test_name} COMMAND devour_${metadata_test}_tests)
        endforeach()

        qt_add_executable(devour_local_network_controller_tests tests/qt/LocalNetworkControllerTests.cpp)
        set_target_properties(devour_local_network_controller_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_link_libraries(devour_local_network_controller_tests PRIVATE devour_application Qt6::Core)
        target_compile_features(devour_local_network_controller_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_local_network_controller_tests)
        add_test(NAME local-network-controller COMMAND devour_local_network_controller_tests)
        qt_add_executable(devour_own_local_network_tests tests/qt/OwnLocalNetworkTests.cpp)
        set_target_properties(devour_own_local_network_tests PROPERTIES WIN32_EXECUTABLE FALSE)
        target_link_libraries(devour_own_local_network_tests PRIVATE
            devour_application Qt6::Core Qt6::Network Qt6::Test nlohmann_json::nlohmann_json)
        target_compile_features(devour_own_local_network_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_own_local_network_tests)
        add_test(NAME own-local-network COMMAND devour_own_local_network_tests)
        set_tests_properties(own-local-network PROPERTIES TIMEOUT 90)
        add_test(NAME local-network-profile-rebind COMMAND devour_client_lifecycle_controller_tests
            --case-filter "local network routes")

        foreach(subscription_test IN ITEMS signed_subscription_runtime cached_subscription_only_runtime client_subscription_controller subscription_notification_ledger client_subscription_bridge)
            if(subscription_test STREQUAL "signed_subscription_runtime")
                set(subscription_test_source tests/qt/SignedSubscriptionRuntimeTests.cpp)
                set(subscription_test_name signed-subscription-runtime)
            elseif(subscription_test STREQUAL "cached_subscription_only_runtime")
                set(subscription_test_source tests/qt/CachedSubscriptionOnlyRuntimeTests.cpp)
                set(subscription_test_name cached-subscription-only-runtime)
            elseif(subscription_test STREQUAL "client_subscription_controller")
                set(subscription_test_source tests/qt/ClientSubscriptionControllerTests.cpp)
                set(subscription_test_name client-subscription-controller)
            elseif(subscription_test STREQUAL "subscription_notification_ledger")
                set(subscription_test_source tests/qt/SubscriptionNotificationLedgerTests.cpp)
                set(subscription_test_name subscription-notification-ledger)
            else()
                set(subscription_test_source tests/qt/ClientSubscriptionBridgeTests.cpp)
                set(subscription_test_name client-subscription-bridge)
            endif()
            qt_add_executable(devour_${subscription_test}_tests ${subscription_test_source})
            set_target_properties(devour_${subscription_test}_tests PROPERTIES WIN32_EXECUTABLE FALSE)
            target_link_libraries(devour_${subscription_test}_tests PRIVATE
                devour_application Qt6::Core Qt6::Network OpenSSL::Crypto nlohmann_json::nlohmann_json)
            target_compile_features(devour_${subscription_test}_tests PRIVATE cxx_std_20)
            target_compile_definitions(devour_${subscription_test}_tests PRIVATE
                DEVOUR_W1_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/w1")
            devour_enable_warnings(devour_${subscription_test}_tests)
            add_test(NAME ${subscription_test_name} COMMAND devour_${subscription_test}_tests)
        endforeach()

        foreach(diagnostic_test IN ITEMS diagnostics_submission_runtime diagnostics_pending_store diagnostics_controller diagnostics_agent_bridge protection_controller client_update_controller client_update_discovery_controller client_update_discovery_bridge client_signed_update_runtime qt_update_artifact_downloader windows_users_controller)
            if(diagnostic_test STREQUAL "windows_users_controller")
                set(diagnostic_test_source tests/qt/WindowsUsersControllerTests.cpp)
                set(diagnostic_test_name windows-users-controller)
            elseif(diagnostic_test STREQUAL "diagnostics_submission_runtime")
                set(diagnostic_test_source tests/qt/DiagnosticsSubmissionRuntimeTests.cpp)
                set(diagnostic_test_name diagnostics-submission-runtime)
            elseif(diagnostic_test STREQUAL "diagnostics_pending_store")
                set(diagnostic_test_source tests/qt/DiagnosticsPendingStoreTests.cpp)
                set(diagnostic_test_name diagnostics-pending-store)
            elseif(diagnostic_test STREQUAL "diagnostics_agent_bridge")
                set(diagnostic_test_source tests/qt/DiagnosticsAgentBridgeTests.cpp)
                set(diagnostic_test_name diagnostics-agent-bridge)
            elseif(diagnostic_test STREQUAL "protection_controller")
                set(diagnostic_test_source tests/qt/ProtectionControllerTests.cpp)
                set(diagnostic_test_name protection-controller)
            elseif(diagnostic_test STREQUAL "client_update_controller")
                set(diagnostic_test_source tests/qt/ClientUpdateControllerTests.cpp)
                set(diagnostic_test_name client-update-controller)
            elseif(diagnostic_test STREQUAL "client_update_discovery_controller")
                set(diagnostic_test_source tests/qt/ClientUpdateDiscoveryControllerTests.cpp)
                set(diagnostic_test_name client-update-discovery-controller)
            elseif(diagnostic_test STREQUAL "client_update_discovery_bridge")
                set(diagnostic_test_source tests/qt/ClientUpdateDiscoveryBridgeTests.cpp)
                set(diagnostic_test_name client-update-discovery-bridge)
            elseif(diagnostic_test STREQUAL "client_signed_update_runtime")
                set(diagnostic_test_source tests/qt/ClientSignedUpdateRuntimeTests.cpp)
                set(diagnostic_test_name client-signed-update-runtime)
            elseif(diagnostic_test STREQUAL "qt_update_artifact_downloader")
                set(diagnostic_test_source tests/qt/QtUpdateArtifactDownloaderTests.cpp)
                set(diagnostic_test_name qt-update-artifact-downloader)
            else()
                set(diagnostic_test_source tests/qt/DiagnosticsControllerTests.cpp)
                set(diagnostic_test_name diagnostics-controller)
            endif()
            qt_add_executable(devour_${diagnostic_test}_tests ${diagnostic_test_source})
            set_target_properties(devour_${diagnostic_test}_tests PROPERTIES WIN32_EXECUTABLE FALSE)
            target_link_libraries(devour_${diagnostic_test}_tests PRIVATE
                devour_application Qt6::Core Qt6::Network OpenSSL::Crypto nlohmann_json::nlohmann_json)
            target_compile_features(devour_${diagnostic_test}_tests PRIVATE cxx_std_20)
            target_compile_definitions(devour_${diagnostic_test}_tests PRIVATE
                DEVOUR_W1_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/w1")
            devour_enable_warnings(devour_${diagnostic_test}_tests)
            add_test(NAME ${diagnostic_test_name} COMMAND devour_${diagnostic_test}_tests)
        endforeach()

        if(WIN32)
            qt_add_executable(devour_inverse_policy_admission_tests tests/qt/InversePolicyAdmissionTests.cpp)
            set_target_properties(devour_inverse_policy_admission_tests PROPERTIES WIN32_EXECUTABLE FALSE)
            target_link_libraries(devour_inverse_policy_admission_tests PRIVATE devour_application Qt6::Core)
            target_compile_features(devour_inverse_policy_admission_tests PRIVATE cxx_std_20)
            devour_enable_warnings(devour_inverse_policy_admission_tests)
            add_test(NAME inverse-policy-admission COMMAND devour_inverse_policy_admission_tests)
            set_tests_properties(inverse-policy-admission PROPERTIES TIMEOUT 20)
        endif()
        qt_add_executable(
            devour_client_lifecycle_controller_tests
            tests/qt/ClientLifecycleControllerTests.cpp
        )
        set_target_properties(
            devour_client_lifecycle_controller_tests
            PROPERTIES
                WIN32_EXECUTABLE FALSE
        )
        target_link_libraries(
            devour_client_lifecycle_controller_tests
            PRIVATE
                devour_application
                Qt6::Core
        )
        if(WIN32)
            target_sources(devour_client_lifecycle_controller_tests PRIVATE
                app/SplitTunnelController.cpp app/SplitTunnelController.h
                app/InverseSplitDraft.cpp app/InverseSplitDraft.h
                app/ApplicationSplitDraft.cpp app/ApplicationSplitDraft.h)
            target_link_libraries(devour_client_lifecycle_controller_tests PRIVATE Qt6::Network)
        endif()
        target_compile_features(
            devour_client_lifecycle_controller_tests
            PRIVATE
                cxx_std_20
        )

        set(DEVOUR_EXPECT_LOCAL_AGENT_VPN_AGENT_CONFIGURED 0)
        set(DEVOUR_EXPECT_FAILOVER_PERSISTENCE_CONFIGURED 0)
        if(WIN32)
            set(
                DEVOUR_EXPECT_LOCAL_AGENT_VPN_AGENT_CONFIGURED
                ${DEVOUR_WINDOWS_AGENT_IPC_CONFIGURED}
            )
            set(
                DEVOUR_EXPECT_FAILOVER_PERSISTENCE_CONFIGURED
                ${DEVOUR_WINDOWS_AGENT_IPC_CONFIGURED}
            )
        elseif(ANDROID)
            set(
                DEVOUR_EXPECT_LOCAL_AGENT_VPN_AGENT_CONFIGURED
                ${DEVOUR_MOBILE_ALL_PROTOCOL_RUNTIME_CONFIGURED}
            )
            set(
                DEVOUR_EXPECT_FAILOVER_PERSISTENCE_CONFIGURED
                ${DEVOUR_CLIENT_LIFECYCLE_CONFIGURED}
            )
        elseif(APPLE)
            set(
                DEVOUR_EXPECT_LOCAL_AGENT_VPN_AGENT_CONFIGURED
                ${DEVOUR_MOBILE_ALL_PROTOCOL_RUNTIME_CONFIGURED}
            )
            set(
                DEVOUR_EXPECT_FAILOVER_PERSISTENCE_CONFIGURED
                ${DEVOUR_MOBILE_ALL_PROTOCOL_RUNTIME_CONFIGURED}
            )
        elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            set(
                DEVOUR_EXPECT_LOCAL_AGENT_VPN_AGENT_CONFIGURED
                ${DEVOUR_LINUX_ALL_PROTOCOL_RUNTIME_CONFIGURED}
            )
            set(
                DEVOUR_EXPECT_FAILOVER_PERSISTENCE_CONFIGURED
                ${DEVOUR_LINUX_ALL_PROTOCOL_RUNTIME_CONFIGURED}
            )
        endif()
        target_compile_definitions(
            devour_client_lifecycle_controller_tests
            PRIVATE
                DEVOUR_EXPECT_CLIENT_LIFECYCLE_CONFIGURED=${DEVOUR_CLIENT_LIFECYCLE_CONFIGURED}
                DEVOUR_EXPECT_LOCAL_AGENT_VPN_AGENT_CONFIGURED=${DEVOUR_EXPECT_LOCAL_AGENT_VPN_AGENT_CONFIGURED}
                DEVOUR_EXPECT_FAILOVER_PERSISTENCE_CONFIGURED=${DEVOUR_EXPECT_FAILOVER_PERSISTENCE_CONFIGURED}
        )
        devour_enable_warnings(
            devour_client_lifecycle_controller_tests
        )
        if(MSVC)
            target_compile_options(devour_client_lifecycle_controller_tests PRIVATE /bigobj)
        endif()
        add_test(
            NAME client-lifecycle-controller
            COMMAND devour_client_lifecycle_controller_tests
        )
        add_test(NAME client-lifecycle-local-source-regressions
            COMMAND devour_client_lifecycle_controller_tests --case-filter "local source")
        target_compile_definitions(devour_client_lifecycle_controller_tests PRIVATE
            DEVOUR_TEST_TRANSLATION_PATH="${CMAKE_CURRENT_SOURCE_DIR}/app/i18n/devour_ru.qm")
        add_test(NAME client-lifecycle-recovery-regressions
            COMMAND devour_client_lifecycle_controller_tests --case-filter
            "background unauthorized|permanent provisioning|Russian service|network notifications recompute|service disconnect retries busy|Stop cancels service Connect")
        add_test(NAME client-lifecycle-background-availability-regressions
            COMMAND devour_client_lifecycle_controller_tests --case-filter
            "transient profile refresh quiet only Online|background unauthorized")
        add_test(NAME client-lifecycle-update-policy-regressions
            COMMAND devour_client_lifecycle_controller_tests --case-filter "policy")
        set_tests_properties(client-lifecycle-update-policy-regressions
            PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 60)
        add_test(NAME client-lifecycle-stale-identity-regressions
            COMMAND devour_client_lifecycle_controller_tests --case-filter
            "real-shape stale DPAPI|unusable activation flag|same pending key keeps|explicit activation isolates unreadable old state|unproven identity failure refuses reactivation|contradictory identity reactivation fails closed|Russian service protection")
        set_tests_properties(client-lifecycle-stale-identity-regressions
            PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 45)


        # Keep QuickTest's source directory below tests/qml so Qt's recursive
        # import scanner never traverses the repository root or out/.
        if(WIN32)
            get_target_property(
                DEVOUR_QT_QMAKE_EXECUTABLE
                Qt6::qmake
                IMPORTED_LOCATION
            )
            get_filename_component(
                DEVOUR_QT_BINARY_DIRECTORY
                "${DEVOUR_QT_QMAKE_EXECUTABLE}"
                DIRECTORY
            )
        endif()
        add_subdirectory(tests/qml)

        if(WIN32)
            if(TARGET devour_diagnostic_cli_tests)
                set_tests_properties(diagnostic-cli PROPERTIES ENVIRONMENT_MODIFICATION
                    "PATH=path_list_prepend:${DEVOUR_QT_BINARY_DIRECTORY}")
            endif()
            set_tests_properties(
                qt-network-client-api
                client-api-udp-transport
                configured-client-lifecycle-route
                client-lifecycle-controller
                client-lifecycle-recovery-regressions
                client-lifecycle-background-availability-regressions
                client-lifecycle-stale-identity-regressions
                PROPERTIES
                    ENVIRONMENT_MODIFICATION
                        "PATH=path_list_prepend:${DEVOUR_QT_BINARY_DIRECTORY}"
            )
            if(TARGET
               devour_linux_secret_service_host_contract_tests)
                set_tests_properties(
                    linux-secret-service-host-contract
                    PROPERTIES
                        ENVIRONMENT_MODIFICATION
                            "PATH=path_list_prepend:${DEVOUR_QT_BINARY_DIRECTORY}"
                )
            endif()
            if(TARGET
               devour_android_keystore_host_contract_tests)
                set_tests_properties(
                    android-keystore-host-contract
                    PROPERTIES
                        ENVIRONMENT_MODIFICATION
                            "PATH=path_list_prepend:${DEVOUR_QT_BINARY_DIRECTORY}"
                )
            endif()
        endif()
    endif()
endif()

# Wave 1 C8: pure contract and fake native effects only; never load a DLL.
if(DEVOUR_BUILD_TESTS)
    foreach(c8_case IN ITEMS Contract Journal LifecycleModel)
        string(REGEX REPLACE "([a-z])([A-Z])" "\\1-\\2" c8_name "${c8_case}")
        string(TOLOWER "${c8_name}" c8_name)
        add_executable(devour_agent_managed_awg_${c8_name}_tests "tests/unit/AgentManagedAwg${c8_case}Tests.cpp")
        target_link_libraries(devour_agent_managed_awg_${c8_name}_tests PRIVATE devour_core)
        target_compile_features(devour_agent_managed_awg_${c8_name}_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_agent_managed_awg_${c8_name}_tests)
        add_test(NAME agent-managed-awg-${c8_name} COMMAND devour_agent_managed_awg_${c8_name}_tests)
    endforeach()
    add_test(NAME agent-managed-awg-native-boundary
        COMMAND ${CMAKE_COMMAND} -DDEVOUR_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/AgentManagedAwgNativeBoundaryTests.cmake)
    if(WIN32)
        add_executable(devour_windows_managed_awg_phase_store_tests tests/unit/WindowsManagedAwgPhaseStoreTests.cpp)
        target_link_libraries(devour_windows_managed_awg_phase_store_tests PRIVATE devour_core)
        target_compile_features(devour_windows_managed_awg_phase_store_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_managed_awg_phase_store_tests)
        add_test(NAME windows-managed-awg-phase-store COMMAND devour_windows_managed_awg_phase_store_tests)
        add_executable(devour_windows_runtime_recovery_inspection_tests tests/unit/WindowsRuntimeRecoveryInspectionTests.cpp)
        target_link_libraries(devour_windows_runtime_recovery_inspection_tests PRIVATE devour_core)
        target_compile_features(devour_windows_runtime_recovery_inspection_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_runtime_recovery_inspection_tests)
        add_test(NAME windows-runtime-recovery-inspection COMMAND devour_windows_runtime_recovery_inspection_tests)
        add_executable(devour_windows_bootstrap_failure_cleanup_tests tests/unit/WindowsBootstrapFailureCleanupTests.cpp)
        target_link_libraries(devour_windows_bootstrap_failure_cleanup_tests PRIVATE devour_core)
        target_compile_features(devour_windows_bootstrap_failure_cleanup_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_bootstrap_failure_cleanup_tests)
        add_test(NAME windows-bootstrap-failure-cleanup COMMAND devour_windows_bootstrap_failure_cleanup_tests)
        add_executable(devour_windows_bootstrap_protection_release_tests tests/unit/WindowsBootstrapProtectionReleaseTests.cpp)
        target_link_libraries(devour_windows_bootstrap_protection_release_tests PRIVATE devour_core)
        target_compile_features(devour_windows_bootstrap_protection_release_tests PRIVATE cxx_std_20)
        devour_enable_warnings(devour_windows_bootstrap_protection_release_tests)
        add_test(NAME windows-bootstrap-protection-release COMMAND devour_windows_bootstrap_protection_release_tests)
        foreach(c8_native_case IN ITEMS Runtime NetworkObserver)
            if(c8_native_case STREQUAL "Runtime")
                set(c8_native_source "WindowsAgentManagedAwgRuntimeTests.cpp")
                set(c8_native_name "windows-agent-managed-awg-runtime")
            else()
                set(c8_native_source "WindowsManagedAwgNetworkObserverTests.cpp")
                set(c8_native_name "windows-managed-awg-network-observer")
            endif()
            add_executable(devour_${c8_native_name}_tests "tests/unit/${c8_native_source}")
            target_link_libraries(devour_${c8_native_name}_tests PRIVATE devour_core)
            target_compile_features(devour_${c8_native_name}_tests PRIVATE cxx_std_20)
            devour_enable_warnings(devour_${c8_native_name}_tests)
            add_test(NAME ${c8_native_name} COMMAND devour_${c8_native_name}_tests)
        endforeach()
    endif()
endif()

include(cmake/ClientRuntimePhaseATests.cmake)
include(cmake/ClientConsoleTargets.cmake)
include(cmake/ClientLinuxPhaseATests.cmake)
