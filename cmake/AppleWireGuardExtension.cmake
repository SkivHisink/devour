# Apple WireGuardKit packet-tunnel candidate integration. Supplying no inputs
# keeps ordinary host builds unchanged. Supplying inputs is fail-closed: the
# exact upstream checkout and Go archive manifest must match the repository
# pins before an Xcode app-extension target is created.

set(
    DEVOUR_APPLE_WIREGUARD_SOURCE_DIR
    ""
    CACHE PATH
    "Exact pinned wireguard-apple checkout used by the packet-tunnel target"
)
set(
    DEVOUR_APPLE_WIREGUARD_GO_ARCHIVE
    ""
    CACHE FILEPATH
    "RBWA0001 libwg-go.a candidate built for this Apple target"
)
set(
    DEVOUR_APPLE_WIREGUARD_GO_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RBWA0001 libwg-go.a candidate"
)
set(
    DEVOUR_APPLE_AMNEZIAWG_SOURCE_DIR
    ""
    CACHE PATH
    "Exact pinned AmneziaWG v3 checkout used by the combined Apple archive"
)
set(
    DEVOUR_APPLE_SING_BOX_SOURCE_DIR
    ""
    CACHE PATH
    "Exact pinned sing-box v1.13.12 checkout used by the combined Apple archive"
)
set(
    DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE
    ""
    CACHE FILEPATH
    "RBAPG001 combined WireGuard/AmneziaWG archive for this Apple target"
)
set(
    DEVOUR_APPLE_PACKET_ENGINES_GO_MANIFEST
    ""
    CACHE FILEPATH
    "Manifest emitted beside the RBAPG001 combined Apple archive"
)

set(DEVOUR_APPLE_WIREGUARD_CANDIDATE_CONFIGURED 0)
set(DEVOUR_APPLE_PACKET_ENGINES_CANDIDATE_CONFIGURED 0)
if(IOS OR CMAKE_SYSTEM_NAME STREQUAL "iOS")
    string(TOLOWER "${CMAKE_OSX_SYSROOT}" _devour_apple_osx_sysroot)
    if(_devour_apple_osx_sysroot MATCHES "iphonesimulator")
        set(_devour_apple_expected_sdk_platform iphonesimulator)
    else()
        set(_devour_apple_expected_sdk_platform iphoneos)
    endif()
else()
    set(_devour_apple_expected_sdk_platform macosx)
endif()
set(_devour_apple_legacy_input_count 0)
foreach(_devour_apple_legacy_input IN ITEMS
        DEVOUR_APPLE_WIREGUARD_GO_ARCHIVE
        DEVOUR_APPLE_WIREGUARD_GO_MANIFEST)
    if(NOT "${${_devour_apple_legacy_input}}" STREQUAL "")
        math(EXPR _devour_apple_legacy_input_count
            "${_devour_apple_legacy_input_count} + 1")
    endif()
endforeach()
set(_devour_apple_combined_input_count 0)
foreach(_devour_apple_combined_input IN ITEMS
        DEVOUR_APPLE_AMNEZIAWG_SOURCE_DIR
        DEVOUR_APPLE_SING_BOX_SOURCE_DIR
        DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE
        DEVOUR_APPLE_PACKET_ENGINES_GO_MANIFEST)
    if(NOT "${${_devour_apple_combined_input}}" STREQUAL "")
        math(EXPR _devour_apple_combined_input_count
            "${_devour_apple_combined_input_count} + 1")
    endif()
endforeach()
if(_devour_apple_legacy_input_count GREATER 0 AND
   _devour_apple_combined_input_count GREATER 0)
    message(FATAL_ERROR
        "Legacy RBWA0001 and combined RBAPG001 archives are mutually exclusive")
endif()
if((_devour_apple_legacy_input_count GREATER 0 AND
    NOT _devour_apple_legacy_input_count EQUAL 2) OR
   (_devour_apple_combined_input_count GREATER 0 AND
    NOT _devour_apple_combined_input_count EQUAL 4) OR
   ((NOT _devour_apple_legacy_input_count EQUAL 0 OR
     NOT _devour_apple_combined_input_count EQUAL 0) AND
    DEVOUR_APPLE_WIREGUARD_SOURCE_DIR STREQUAL "") OR
   (NOT DEVOUR_APPLE_WIREGUARD_SOURCE_DIR STREQUAL "" AND
    _devour_apple_legacy_input_count EQUAL 0 AND
    _devour_apple_combined_input_count EQUAL 0))
    message(FATAL_ERROR
        "Apple engine sources, archive, and manifest must be supplied as one complete candidate set")
endif()

if(_devour_apple_legacy_input_count EQUAL 2)
    if(NOT APPLE)
        message(FATAL_ERROR
            "Apple WireGuard candidates may only be consumed by an Apple target")
    endif()
    if(NOT CMAKE_GENERATOR STREQUAL "Xcode")
        message(FATAL_ERROR
            "Apple WireGuard packet-tunnel candidates require the Xcode generator")
    endif()
    if(DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP STREQUAL "")
        message(FATAL_ERROR
            "Apple packet-tunnel candidates require a signed shared Keychain access group")
    endif()
    if(NOT IS_DIRECTORY "${DEVOUR_APPLE_WIREGUARD_SOURCE_DIR}")
        message(FATAL_ERROR
            "DEVOUR_APPLE_WIREGUARD_SOURCE_DIR is not a directory")
    endif()
    foreach(_devour_apple_candidate_file IN ITEMS
            DEVOUR_APPLE_WIREGUARD_GO_ARCHIVE
            DEVOUR_APPLE_WIREGUARD_GO_MANIFEST)
        if(NOT EXISTS "${${_devour_apple_candidate_file}}" OR
           IS_DIRECTORY "${${_devour_apple_candidate_file}}")
            message(FATAL_ERROR
                "${_devour_apple_candidate_file} is not a file: '${${_devour_apple_candidate_file}}'")
        endif()
    endforeach()

    set(_devour_apple_source_hash_contracts
        "Package.swift|${DEVOUR_WIREGUARD_APPLE_PACKAGE_SHA256}"
        "Sources/WireGuardKit/WireGuardAdapter.swift|${DEVOUR_WIREGUARD_APPLE_ADAPTER_SHA256}"
        "Sources/WireGuardKit/PacketTunnelSettingsGenerator.swift|${DEVOUR_WIREGUARD_APPLE_SETTINGS_GENERATOR_SHA256}"
        "Sources/WireGuardKitGo/Makefile|${DEVOUR_WIREGUARD_APPLE_GO_MAKEFILE_SHA256}"
        "Sources/WireGuardKitGo/api-apple.go|${DEVOUR_WIREGUARD_APPLE_GO_API_SHA256}"
        "Sources/WireGuardKitGo/go.mod|${DEVOUR_WIREGUARD_APPLE_GO_MOD_SHA256}"
    )
    foreach(_devour_apple_source_hash_contract IN LISTS
            _devour_apple_source_hash_contracts)
        string(REPLACE "|" ";" _devour_apple_source_hash_parts
            "${_devour_apple_source_hash_contract}")
        list(GET _devour_apple_source_hash_parts 0 _devour_apple_source_relative)
        list(GET _devour_apple_source_hash_parts 1 _devour_apple_source_expected_sha256)
        set(_devour_apple_source_file
            "${DEVOUR_APPLE_WIREGUARD_SOURCE_DIR}/${_devour_apple_source_relative}")
        if(NOT EXISTS "${_devour_apple_source_file}")
            message(FATAL_ERROR
                "Pinned WireGuard Apple source is missing '${_devour_apple_source_relative}'")
        endif()
        file(SHA256 "${_devour_apple_source_file}"
            _devour_apple_source_actual_sha256)
        if(NOT _devour_apple_source_actual_sha256 STREQUAL
           _devour_apple_source_expected_sha256)
            message(FATAL_ERROR
                "Pinned WireGuard Apple source hash mismatch for '${_devour_apple_source_relative}'")
        endif()
    endforeach()

    file(READ "${DEVOUR_APPLE_WIREGUARD_GO_MANIFEST}"
        _devour_apple_manifest_json)
    foreach(_devour_apple_manifest_field IN ITEMS
            contractVersion sourceRevision sourceTree platform architectures
            goVersion wireguardGoRevision wireguardGoTree secretBridge
            xcodeVersion archive archiveBytes archiveSha256 verdict)
        string(JSON _devour_apple_manifest_${_devour_apple_manifest_field}
            ERROR_VARIABLE _devour_apple_manifest_${_devour_apple_manifest_field}_error
            GET "${_devour_apple_manifest_json}"
            "${_devour_apple_manifest_field}")
        if(NOT _devour_apple_manifest_${_devour_apple_manifest_field}_error
           STREQUAL "NOTFOUND")
            message(FATAL_ERROR
                "Invalid RBWA0001 manifest field '${_devour_apple_manifest_field}': ${_devour_apple_manifest_${_devour_apple_manifest_field}_error}")
        endif()
    endforeach()

    set(_devour_apple_expected_platform
        "${_devour_apple_expected_sdk_platform}")
    if(CMAKE_OSX_ARCHITECTURES STREQUAL "")
        message(FATAL_ERROR
            "Apple WireGuard candidate builds require explicit CMAKE_OSX_ARCHITECTURES")
    endif()
    set(_devour_apple_expected_architectures "${CMAKE_OSX_ARCHITECTURES}")
    string(REPLACE ";" " " _devour_apple_expected_architectures
        "${_devour_apple_expected_architectures}")
    get_filename_component(_devour_apple_archive_name
        "${DEVOUR_APPLE_WIREGUARD_GO_ARCHIVE}" NAME)

    if(NOT _devour_apple_manifest_contractVersion STREQUAL
           DEVOUR_APPLE_WIREGUARD_CONTRACT_VERSION OR
       NOT _devour_apple_manifest_sourceRevision STREQUAL
           DEVOUR_WIREGUARD_APPLE_REVISION OR
       NOT _devour_apple_manifest_sourceTree STREQUAL
           DEVOUR_WIREGUARD_APPLE_SOURCE_TREE OR
       NOT _devour_apple_manifest_platform STREQUAL
           _devour_apple_expected_platform OR
       NOT _devour_apple_manifest_architectures STREQUAL
           _devour_apple_expected_architectures OR
       NOT _devour_apple_manifest_goVersion STREQUAL
           DEVOUR_WIREGUARD_APPLE_GO_TOOLCHAIN_VERSION OR
       NOT _devour_apple_manifest_wireguardGoRevision STREQUAL
           DEVOUR_WIREGUARD_APPLE_WIREGUARD_GO_REVISION OR
       NOT _devour_apple_manifest_wireguardGoTree STREQUAL
           DEVOUR_WIREGUARD_APPLE_WIREGUARD_GO_TREE OR
       NOT _devour_apple_manifest_secretBridge STREQUAL "BINARY_RBMH0001" OR
       NOT _devour_apple_manifest_archive STREQUAL "libwg-go.a" OR
       NOT _devour_apple_archive_name STREQUAL "libwg-go.a" OR
       NOT _devour_apple_manifest_verdict STREQUAL
           "CANDIDATE_ONLY_NOT_SIGNED_ACCEPTED")
        message(FATAL_ERROR
            "RBWA0001 candidate manifest identity does not match the Apple target")
    endif()

    file(SIZE "${DEVOUR_APPLE_WIREGUARD_GO_ARCHIVE}"
        _devour_apple_archive_actual_bytes)
    file(SHA256 "${DEVOUR_APPLE_WIREGUARD_GO_ARCHIVE}"
        _devour_apple_archive_actual_sha256)
    if(NOT _devour_apple_manifest_archiveBytes EQUAL
           _devour_apple_archive_actual_bytes OR
       NOT _devour_apple_manifest_archiveSha256 STREQUAL
           _devour_apple_archive_actual_sha256)
        message(FATAL_ERROR
            "RBWA0001 archive size or SHA-256 does not match its manifest")
    endif()
    set(DEVOUR_APPLE_WIREGUARD_CANDIDATE_CONFIGURED 1)
endif()

if(_devour_apple_combined_input_count EQUAL 4)
    if(NOT APPLE OR NOT CMAKE_GENERATOR STREQUAL "Xcode")
        message(FATAL_ERROR
            "Combined Apple packet engines require an Apple Xcode target")
    endif()
    if(DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP STREQUAL "")
        message(FATAL_ERROR
            "Combined Apple packet engines require a signed shared Keychain access group")
    endif()
    foreach(_devour_apple_combined_source IN ITEMS
            DEVOUR_APPLE_WIREGUARD_SOURCE_DIR
            DEVOUR_APPLE_AMNEZIAWG_SOURCE_DIR
            DEVOUR_APPLE_SING_BOX_SOURCE_DIR)
        if(NOT IS_DIRECTORY "${${_devour_apple_combined_source}}")
            message(FATAL_ERROR
                "${_devour_apple_combined_source} is not a directory")
        endif()
    endforeach()
    foreach(_devour_apple_combined_file IN ITEMS
            DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE
            DEVOUR_APPLE_PACKET_ENGINES_GO_MANIFEST)
        if(NOT EXISTS "${${_devour_apple_combined_file}}" OR
           IS_DIRECTORY "${${_devour_apple_combined_file}}")
            message(FATAL_ERROR
                "${_devour_apple_combined_file} is not a file")
        endif()
    endforeach()

    find_package(Git REQUIRED)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C
            "${DEVOUR_APPLE_WIREGUARD_SOURCE_DIR}" rev-parse HEAD
        RESULT_VARIABLE _devour_apple_combined_wg_result
        OUTPUT_VARIABLE _devour_apple_combined_wg_revision
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C
            "${DEVOUR_APPLE_WIREGUARD_SOURCE_DIR}" rev-parse HEAD^{tree}
        RESULT_VARIABLE _devour_apple_combined_wg_tree_result
        OUTPUT_VARIABLE _devour_apple_combined_wg_tree
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C
            "${DEVOUR_APPLE_AMNEZIAWG_SOURCE_DIR}" rev-parse HEAD
        RESULT_VARIABLE _devour_apple_combined_awg_result
        OUTPUT_VARIABLE _devour_apple_combined_awg_revision
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C
            "${DEVOUR_APPLE_AMNEZIAWG_SOURCE_DIR}" rev-parse HEAD^{tree}
        RESULT_VARIABLE _devour_apple_combined_awg_tree_result
        OUTPUT_VARIABLE _devour_apple_combined_awg_tree
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C
            "${DEVOUR_APPLE_SING_BOX_SOURCE_DIR}" rev-parse HEAD
        RESULT_VARIABLE _devour_apple_combined_sing_box_result
        OUTPUT_VARIABLE _devour_apple_combined_sing_box_revision
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C
            "${DEVOUR_APPLE_SING_BOX_SOURCE_DIR}" rev-parse HEAD^{tree}
        RESULT_VARIABLE _devour_apple_combined_sing_box_tree_result
        OUTPUT_VARIABLE _devour_apple_combined_sing_box_tree
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(NOT _devour_apple_combined_wg_result EQUAL 0 OR
       NOT _devour_apple_combined_wg_tree_result EQUAL 0 OR
       NOT _devour_apple_combined_awg_result EQUAL 0 OR
       NOT _devour_apple_combined_awg_tree_result EQUAL 0 OR
       NOT _devour_apple_combined_sing_box_result EQUAL 0 OR
       NOT _devour_apple_combined_sing_box_tree_result EQUAL 0 OR
       NOT _devour_apple_combined_wg_revision STREQUAL
           DEVOUR_WIREGUARD_APPLE_REVISION OR
       NOT _devour_apple_combined_wg_tree STREQUAL
           DEVOUR_WIREGUARD_APPLE_SOURCE_TREE OR
       NOT _devour_apple_combined_awg_revision STREQUAL
           "08d68cdae27762c3e07f36bbb12d2bad32f81926" OR
       NOT _devour_apple_combined_awg_tree STREQUAL
           "5e8fb58678fb72d3a7c3c3a6f4f99503dfb578bd" OR
       NOT _devour_apple_combined_sing_box_revision STREQUAL
           "1086ab2563320e0da0c23b3a491d8dfa0939dff4" OR
       NOT _devour_apple_combined_sing_box_tree STREQUAL
           "672c41f925539e51ca282bf12e67641f3b4ad781")
        message(FATAL_ERROR
            "RBAPG001 source checkout identity mismatch")
    endif()

    file(READ "${DEVOUR_APPLE_PACKET_ENGINES_GO_MANIFEST}"
        _devour_apple_combined_manifest_json)
    foreach(_devour_apple_combined_field IN ITEMS
            contractVersion wireguardAppleRevision wireguardAppleTree
            wireguardGoRevision wireguardGoTree amneziaWgVersion
            amneziaWgTag amneziaWgRevision amneziaWgTree
            singBoxVersion singBoxTag singBoxRevision singBoxTree
            singBoxSourcePatchSha256 singBoxPlatformProtectPatchSha256
            singBoxBuildTags
            singBoxConfigTransport singBoxCertificatePin
            singBoxLicense singBoxLicenseFile singBoxLicenseBytes
            singBoxLicenseSha256 secretBridge
            platform architectures goVersion goChiVersion
            klauspostCompressVersion xCryptoVersion xNetVersion
            xSysVersion xSyncVersion xTextVersion xcodeVersion archive
            archiveBytes archiveSha256 verdict)
        string(JSON _devour_apple_combined_${_devour_apple_combined_field}
            ERROR_VARIABLE
                _devour_apple_combined_${_devour_apple_combined_field}_error
            GET "${_devour_apple_combined_manifest_json}"
                "${_devour_apple_combined_field}")
        if(NOT
           _devour_apple_combined_${_devour_apple_combined_field}_error
           STREQUAL "NOTFOUND")
            message(FATAL_ERROR
                "Invalid RBAPG001 manifest field '${_devour_apple_combined_field}'")
        endif()
    endforeach()
    set(_devour_apple_combined_expected_platform
        "${_devour_apple_expected_sdk_platform}")
    if(CMAKE_OSX_ARCHITECTURES STREQUAL "")
        message(FATAL_ERROR
            "RBAPG001 requires explicit CMAKE_OSX_ARCHITECTURES")
    endif()
    set(_devour_apple_combined_expected_architectures
        "${CMAKE_OSX_ARCHITECTURES}")
    string(REPLACE ";" " " _devour_apple_combined_expected_architectures
        "${_devour_apple_combined_expected_architectures}")
    get_filename_component(_devour_apple_combined_archive_name
        "${DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE}" NAME)
    if(NOT _devour_apple_combined_contractVersion STREQUAL "RBAPG001" OR
       NOT _devour_apple_combined_wireguardAppleRevision STREQUAL
           DEVOUR_WIREGUARD_APPLE_REVISION OR
       NOT _devour_apple_combined_wireguardAppleTree STREQUAL
           DEVOUR_WIREGUARD_APPLE_SOURCE_TREE OR
       NOT _devour_apple_combined_wireguardGoRevision STREQUAL
           DEVOUR_WIREGUARD_APPLE_WIREGUARD_GO_REVISION OR
       NOT _devour_apple_combined_wireguardGoTree STREQUAL
           DEVOUR_WIREGUARD_APPLE_WIREGUARD_GO_TREE OR
       NOT _devour_apple_combined_amneziaWgVersion STREQUAL
           "3.0.20260805" OR
       NOT _devour_apple_combined_amneziaWgTag STREQUAL
           "v3.0.20260805" OR
       NOT _devour_apple_combined_amneziaWgRevision STREQUAL
           "08d68cdae27762c3e07f36bbb12d2bad32f81926" OR
       NOT _devour_apple_combined_amneziaWgTree STREQUAL
           "5e8fb58678fb72d3a7c3c3a6f4f99503dfb578bd" OR
       NOT _devour_apple_combined_singBoxVersion STREQUAL "1.13.12" OR
       NOT _devour_apple_combined_singBoxTag STREQUAL "v1.13.12" OR
       NOT _devour_apple_combined_singBoxRevision STREQUAL
           "1086ab2563320e0da0c23b3a491d8dfa0939dff4" OR
       NOT _devour_apple_combined_singBoxTree STREQUAL
           "672c41f925539e51ca282bf12e67641f3b4ad781" OR
       NOT _devour_apple_combined_singBoxSourcePatchSha256 STREQUAL
           "410c6a384480f0a53055ef304e0c7a950f5d3fd07d24620c125b954197ffd5d6" OR
       NOT _devour_apple_combined_singBoxPlatformProtectPatchSha256 STREQUAL
           "73353a3f4af94fa53d5653ee5d4ffc3671fe78f9649b16e829c280e4182fcd31" OR
       NOT _devour_apple_combined_singBoxBuildTags STREQUAL
           "with_gvisor,with_quic,with_utls" OR
       NOT _devour_apple_combined_singBoxConfigTransport STREQUAL
           "RBPH0001_TYPED_CBOR_PROGRAMMATIC_OPTIONS_NO_JSON_NO_LOCAL_PROXY" OR
       NOT _devour_apple_combined_singBoxCertificatePin STREQUAL
           "LEAF_DER_SHA256" OR
       NOT _devour_apple_combined_singBoxLicense STREQUAL
           "GPL-3.0-or-later" OR
       NOT _devour_apple_combined_singBoxLicenseFile STREQUAL
           "sing-box-GPL-3.0-or-later.txt" OR
       NOT _devour_apple_combined_secretBridge STREQUAL
           "BINARY_RBMH0001_RBMA0001_TYPED_CBOR" OR
       NOT _devour_apple_combined_platform STREQUAL
           _devour_apple_combined_expected_platform OR
       NOT _devour_apple_combined_architectures STREQUAL
           _devour_apple_combined_expected_architectures OR
       NOT _devour_apple_combined_goVersion STREQUAL "1.25.13" OR
       NOT _devour_apple_combined_goChiVersion STREQUAL "5.3.0" OR
       NOT _devour_apple_combined_klauspostCompressVersion STREQUAL
           "1.18.7" OR
       NOT _devour_apple_combined_xCryptoVersion STREQUAL "0.53.0" OR
       NOT _devour_apple_combined_xNetVersion STREQUAL "0.56.0" OR
       NOT _devour_apple_combined_xSysVersion STREQUAL "0.46.0" OR
       NOT _devour_apple_combined_xSyncVersion STREQUAL "0.21.0" OR
       NOT _devour_apple_combined_xTextVersion STREQUAL "0.39.0" OR
       NOT _devour_apple_combined_archive STREQUAL
           "libdevour-mobile-go.a" OR
       NOT _devour_apple_combined_archive_name STREQUAL
           "libdevour-mobile-go.a" OR
       NOT _devour_apple_combined_verdict STREQUAL
           "CANDIDATE_ONLY_NOT_SIGNED_ACCEPTED")
        message(FATAL_ERROR
            "RBAPG001 manifest identity does not match the Apple target")
    endif()
    file(SIZE "${DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE}"
        _devour_apple_combined_archive_actual_bytes)
    file(SHA256 "${DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE}"
        _devour_apple_combined_archive_actual_sha256)
    if(NOT _devour_apple_combined_archiveBytes EQUAL
           _devour_apple_combined_archive_actual_bytes OR
       NOT _devour_apple_combined_archiveSha256 STREQUAL
           _devour_apple_combined_archive_actual_sha256)
        message(FATAL_ERROR
            "RBAPG001 archive size or SHA-256 does not match its manifest")
    endif()
    get_filename_component(_devour_apple_combined_manifest_dir
        "${DEVOUR_APPLE_PACKET_ENGINES_GO_MANIFEST}" DIRECTORY)
    set(_devour_apple_combined_license_file
        "${_devour_apple_combined_manifest_dir}/${_devour_apple_combined_singBoxLicenseFile}")
    if(NOT EXISTS "${_devour_apple_combined_license_file}" OR
       IS_DIRECTORY "${_devour_apple_combined_license_file}")
        message(FATAL_ERROR
            "RBAPG001 sing-box license file is missing")
    endif()
    file(SIZE "${_devour_apple_combined_license_file}"
        _devour_apple_combined_license_actual_bytes)
    file(SHA256 "${_devour_apple_combined_license_file}"
        _devour_apple_combined_license_actual_sha256)
    if(NOT _devour_apple_combined_singBoxLicenseBytes EQUAL
           _devour_apple_combined_license_actual_bytes OR
       NOT _devour_apple_combined_singBoxLicenseSha256 STREQUAL
           _devour_apple_combined_license_actual_sha256)
        message(FATAL_ERROR
            "RBAPG001 sing-box license size or SHA-256 does not match its manifest")
    endif()
    set(DEVOUR_APPLE_PACKET_ENGINES_CANDIDATE_CONFIGURED 1)
endif()

function(devour_add_apple_packet_tunnel app_target)
    if(NOT DEVOUR_APPLE_WIREGUARD_CANDIDATE_CONFIGURED AND
       NOT DEVOUR_APPLE_PACKET_ENGINES_CANDIDATE_CONFIGURED)
        return()
    endif()
    if(NOT TARGET "${app_target}")
        message(FATAL_ERROR
            "Apple packet-tunnel host target does not exist: '${app_target}'")
    endif()
    if(DEVOUR_APPLE_PACKET_ENGINES_CANDIDATE_CONFIGURED AND
       NOT DEVOUR_MOBILE_OPENVPN3_CONFIGURED)
        message(FATAL_ERROR
            "The combined Apple all-protocol candidate requires exact OpenVPN 3 release/3.11.7 sources")
    endif()

    enable_language(C)
    enable_language(Swift)

    set(_devour_apple_generated_dir
        "${CMAKE_CURRENT_BINARY_DIR}/generated/apple")
    file(MAKE_DIRECTORY "${_devour_apple_generated_dir}")
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/apple/Devour.entitlements.in"
        "${_devour_apple_generated_dir}/Devour.entitlements"
        @ONLY)
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/Info.plist.in"
        "${_devour_apple_generated_dir}/DevourPacketTunnel-Info.plist"
        @ONLY)
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourPacketTunnel.entitlements.in"
        "${_devour_apple_generated_dir}/DevourPacketTunnel.entitlements"
        @ONLY)

    find_library(_devour_apple_network_framework Network REQUIRED)
    find_library(_devour_apple_network_extension_framework
        NetworkExtension REQUIRED)
    find_library(_devour_apple_security_framework Security REQUIRED)

    if(DEVOUR_APPLE_PACKET_ENGINES_CANDIDATE_CONFIGURED)
        add_library(devour_apple_packet_engines_go STATIC IMPORTED GLOBAL)
        set_target_properties(
            devour_apple_packet_engines_go
            PROPERTIES
                IMPORTED_LOCATION
                    "${DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE}"
                INTERFACE_INCLUDE_DIRECTORIES
                    "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension"
        )
        set(_devour_apple_go_target devour_apple_packet_engines_go)
    else()
        add_library(devour_wireguard_apple_go STATIC IMPORTED GLOBAL)
        set_target_properties(
            devour_wireguard_apple_go
            PROPERTIES
                IMPORTED_LOCATION "${DEVOUR_APPLE_WIREGUARD_GO_ARCHIVE}"
                INTERFACE_INCLUDE_DIRECTORIES
                    "${DEVOUR_APPLE_WIREGUARD_SOURCE_DIR}/Sources/WireGuardKitGo"
        )
        set(_devour_apple_go_target devour_wireguard_apple_go)
    endif()

    add_library(
        devour_packet_tunnel_extension
        MODULE
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourBinaryWireGuardEngine.swift"
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourBinaryAmneziaWireGuardEngine.swift"
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourBinaryUserspaceEngine.swift"
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourBinaryOpenVpnEngine.swift"
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourMobileAmneziaWireGuardHandoff.swift"
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourMobileProtocolHandoff.swift"
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourMobileUserspaceHandoff.swift"
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourMobileOpenVpnHandoff.swift"
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourMobileWireGuardHandoff.swift"
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourPacketTunnelProvider.swift"
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourPacketTunnelEngine.swift"
            "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourTunnelHandoffKeychain.swift"
    )
    target_link_libraries(
        devour_packet_tunnel_extension
        PRIVATE
            ${_devour_apple_go_target}
            "${_devour_apple_network_framework}"
            "${_devour_apple_network_extension_framework}"
            "${_devour_apple_security_framework}"
    )
    if(DEVOUR_APPLE_PACKET_ENGINES_CANDIDATE_CONFIGURED)
        target_compile_definitions(
            devour_packet_tunnel_extension
            PRIVATE
                DEVOUR_APPLE_AMNEZIAWG_AVAILABLE
                DEVOUR_APPLE_USERSPACE_ENGINES_AVAILABLE
        )
    endif()
    if(DEVOUR_MOBILE_OPENVPN3_CONFIGURED)
        target_link_libraries(
            devour_packet_tunnel_extension
            PRIVATE devour_mobile_openvpn3)
        target_compile_definitions(
            devour_packet_tunnel_extension
            PRIVATE DEVOUR_APPLE_OPENVPN3_AVAILABLE)
    endif()
    set_target_properties(
        devour_packet_tunnel_extension
        PROPERTIES
            BUNDLE TRUE
            BUNDLE_EXTENSION appex
            PREFIX ""
            OUTPUT_NAME DevourPacketTunnel
            Swift_MODULE_NAME DevourPacketTunnel
            Swift_LANGUAGE_VERSION 5.0
            XCODE_ATTRIBUTE_SWIFT_OBJC_BRIDGING_HEADER
                "${CMAKE_CURRENT_SOURCE_DIR}/apple/NetworkExtension/DevourWireGuardBridgingHeader.h"
            XCODE_PRODUCT_TYPE "com.apple.product-type.app-extension"
            XCODE_ATTRIBUTE_APPLICATION_EXTENSION_API_ONLY YES
            XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS
                "${_devour_apple_generated_dir}/DevourPacketTunnel.entitlements"
            XCODE_ATTRIBUTE_CURRENT_PROJECT_VERSION
                "${DEVOUR_PACKAGE_VERSION_CODE}"
            XCODE_ATTRIBUTE_GENERATE_INFOPLIST_FILE NO
            XCODE_ATTRIBUTE_INFOPLIST_FILE
                "${_devour_apple_generated_dir}/DevourPacketTunnel-Info.plist"
            XCODE_ATTRIBUTE_MARKETING_VERSION "${PROJECT_VERSION}"
            XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER
                "${DEVOUR_PACKAGE_IDENTIFIER}.packet-tunnel"
            XCODE_ATTRIBUTE_SKIP_INSTALL NO
    )
    devour_stage_release_symbols(
        devour_packet_tunnel_extension DevourPacketTunnel)

    set_target_properties(
        "${app_target}"
        PROPERTIES
            XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS
                "${_devour_apple_generated_dir}/Devour.entitlements"
            XCODE_EMBED_APP_EXTENSIONS_CODE_SIGN_ON_COPY YES
    )
    set_property(
        TARGET "${app_target}"
        APPEND
        PROPERTY XCODE_EMBED_APP_EXTENSIONS devour_packet_tunnel_extension
    )
    add_dependencies("${app_target}" devour_packet_tunnel_extension)
endfunction()
