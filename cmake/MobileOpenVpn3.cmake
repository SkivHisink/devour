# OpenVPN 3 Core is optional for ordinary desktop builds and mandatory for a
# mobile candidate that claims the OpenVPN engine. The source identity is
# verified before any upstream translation unit is compiled.
set(
    DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR
    ""
    CACHE PATH
    "Exact OpenVPN 3 Core release/3.11.7 checkout for Android/Apple"
)
set(DEVOUR_MOBILE_OPENVPN3_CONFIGURED 0)
set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY "" CACHE FILEPATH
    "Previously measured Android arm64 OpenVPN3 candidate; never rebuilds upstream")
set(DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST "" CACHE FILEPATH
    "Original manifest for the pinned Android OpenVPN3 candidate")

# This route consumes the exact historical candidate, not an arbitrary binary
# accompanied by a self-authored receipt. Normal source builds retain all Git
# identity checks below. The original manifest is checked against both immutable
# pins and the supplied bytes, without running Git, vcpkg, or a downloader.
function(devour_validate_android_openvpn3_candidate)
    if(NOT ANDROID OR APPLE)
        message(FATAL_ERROR "OpenVPN3 prebuilt candidate is Android-only")
    endif()
    # NDK's legacy toolchain sets CMAKE_SYSTEM_VERSION=1, while its actual
    # compiler API is ANDROID_PLATFORM_LEVEL. Native CMake uses system version.
    set(_candidate_api "${CMAKE_SYSTEM_VERSION}")
    if(DEFINED ANDROID_PLATFORM_LEVEL)
        set(_candidate_api "${ANDROID_PLATFORM_LEVEL}")
    endif()
    if(NOT CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a" OR
       NOT _candidate_api STREQUAL "28")
        message(FATAL_ERROR "OpenVPN3 prebuilt candidate requires arm64-v8a API 28")
    endif()
    foreach(_input IN ITEMS DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY
            DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST)
        if(NOT IS_ABSOLUTE "${${_input}}" OR NOT EXISTS "${${_input}}" OR
           IS_DIRECTORY "${${_input}}")
            message(FATAL_ERROR "OpenVPN3 candidate requires an existing absolute ${_input}")
        endif()
        file(REAL_PATH "${${_input}}" _canonical)
        if(_canonical MATCHES "^[Ww]:")
            message(FATAL_ERROR "OpenVPN3 candidate cannot use the read-only W drive")
        endif()
        set(${_input} "${_canonical}")
    endforeach()
    get_filename_component(_library_name "${DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY}" NAME)
    get_filename_component(_manifest_name "${DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST}" NAME)
    get_filename_component(_candidate_dir "${DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY}" DIRECTORY)
    get_filename_component(_manifest_dir "${DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST}" DIRECTORY)
    if(NOT _library_name STREQUAL "libdevour-openvpn3.so" OR
       NOT _manifest_name STREQUAL "libdevour-openvpn3.manifest.json" OR
       NOT _candidate_dir STREQUAL _manifest_dir)
        message(FATAL_ERROR "OpenVPN3 candidate library/manifest basename or directory mismatch")
    endif()
    file(READ "${DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST}" _manifest)
    set(_expected
        "contract|RBOVPN001"
        "abi|arm64-v8a"
        "apiLevel|28"
        "openVpn3Branch|release/3.11.7"
        "openVpn3Commit|18edfae7e7fd8051c93bd4746ec69be91eb02dbb"
        "openVpn3Tree|e4bdc67f4492b6997c64f521be8a9853f02fc6f2"
        "vcpkgCommit|40f3c709db80acf154ac4b17a1f83c564ebd022e"
        "opensslVersion|3.6.3"
        "ndkRevision|27.2.12479018"
        "bridgeSha256|2174f68140bef52aba643d642c1161370bd79a4f936f22599e6fc78d50c95a73"
        "bridgeHeaderSha256|e62c8f2718f18c71abcadc70d6032a10d8f9b3dcde86d5eb3b6817a3881ee9ae"
        "jniSha256|a9d2cf09bd5dfdaf5d84b57e9fd489a2dd9b4c5d779e82a81330606fb1be64ed"
        "license|MPL-2.0"
        "licenseFile|openvpn3-mpl-2.0.txt"
        "licenseBytes|17100"
        "licenseSha256|9303ea1cfbf049945652668089d753fb1a7e1f2e52c680615c3d2cea7515c118"
        "library|libdevour-openvpn3.so"
        "bytes|47973752"
        "sha256|3a13009e3deeef85379e0599e0647e9559c414a7c4eb623c61874fbb0dc2864b"
        "cxxRuntime|libc++_shared.so"
        "cxxRuntimeBytes|1794776"
        "cxxRuntimeSha256|f9992c4ba6b7c5a716e3a202fceb1ce029d6a2b0605838ac6b3219f489dd7970"
        "acceptance|CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED")
    foreach(_entry IN LISTS _expected)
        string(REPLACE "|" ";" _pair "${_entry}")
        list(GET _pair 0 _field)
        list(GET _pair 1 _pin)
        string(JSON _actual ERROR_VARIABLE _error GET "${_manifest}" "${_field}")
        if(NOT _error STREQUAL "NOTFOUND" OR NOT _actual STREQUAL _pin)
            message(FATAL_ERROR "OpenVPN3 candidate manifest identity mismatch: ${_field}")
        endif()
    endforeach()
    # Bind the complete measured build receipt as well as the native payload.
    # Keep field-specific identity diagnostics above; this additionally rejects
    # older provenance even after a byte-identical fresh rebuild.
    # 0.5.5-android-0.1.0: rebuilt by build-android-openvpn3-fork.ps1 from the
    # exact release/3.11.7 checkout (historical candidate no longer exists).
    file(SHA256 "${DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST}" _manifest_sha256)
    if(NOT _manifest_sha256 STREQUAL
            "6b2703af58f55b3b1cc53048952224999db3db20a4900269d81b514786318303")
        message(FATAL_ERROR "OpenVPN3 candidate manifest receipt SHA-256 mismatch")
    endif()
    foreach(_entry IN ITEMS
            "${DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY}|47973752|3a13009e3deeef85379e0599e0647e9559c414a7c4eb623c61874fbb0dc2864b"
            "${_candidate_dir}/openvpn3-mpl-2.0.txt|17100|9303ea1cfbf049945652668089d753fb1a7e1f2e52c680615c3d2cea7515c118"
            "${_candidate_dir}/libc++_shared.so|1794776|f9992c4ba6b7c5a716e3a202fceb1ce029d6a2b0605838ac6b3219f489dd7970")
        string(REPLACE "|" ";" _parts "${_entry}")
        list(GET _parts 0 _file)
        list(GET _parts 1 _bytes)
        list(GET _parts 2 _sha256)
        if(NOT EXISTS "${_file}" OR IS_DIRECTORY "${_file}")
            message(FATAL_ERROR "OpenVPN3 candidate payload missing: ${_file}")
        endif()
        file(SIZE "${_file}" _actual_bytes)
        file(SHA256 "${_file}" _actual_sha256)
        if(NOT _actual_bytes EQUAL _bytes OR NOT _actual_sha256 STREQUAL _sha256)
            message(FATAL_ERROR "OpenVPN3 candidate payload bytes/hash mismatch: ${_file}")
        endif()
    endforeach()
    file(READ "${DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY}" _elf LIMIT 20 HEX)
    string(SUBSTRING "${_elf}" 0 32 _elf_ident)
    string(SUBSTRING "${_elf}" 32 8 _elf_type_machine)
    if(NOT _elf_ident STREQUAL "7f454c46020101000000000000000000" OR
       NOT _elf_type_machine STREQUAL "0300b700")
        message(FATAL_ERROR "OpenVPN3 candidate must be a little-endian ELF64 AArch64 shared library")
    endif()
    get_filename_component(_root "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/.." ABSOLUTE)
    foreach(_entry IN ITEMS
            "mobile/openvpn3-fork/DevourOpenVpn3Bridge.cpp|2174f68140bef52aba643d642c1161370bd79a4f936f22599e6fc78d50c95a73"
            "mobile/openvpn3-fork/DevourOpenVpn3Bridge.h|e62c8f2718f18c71abcadc70d6032a10d8f9b3dcde86d5eb3b6817a3881ee9ae"
            "android/openvpn3-fork/jni.cpp|a9d2cf09bd5dfdaf5d84b57e9fd489a2dd9b4c5d779e82a81330606fb1be64ed")
        string(REPLACE "|" ";" _parts "${_entry}")
        list(GET _parts 0 _file)
        list(GET _parts 1 _pin)
        file(SHA256 "${_root}/${_file}" _actual)
        if(NOT _actual STREQUAL _pin)
            message(FATAL_ERROR "OpenVPN3 candidate original source mismatch: ${_file}")
        endif()
    endforeach()
    # qml/CMakeLists.txt packages this upstream license. It must remain the
    # original MPL text even though the upstream sources are not recompiled.
    if(NOT EXISTS "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/LICENSES/MPL-2.0.txt")
        message(FATAL_ERROR "OpenVPN3 candidate requires original upstream MPL license")
    endif()
    file(SIZE "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/LICENSES/MPL-2.0.txt" _mpl_bytes)
    file(SHA256 "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/LICENSES/MPL-2.0.txt" _mpl_sha256)
    if(NOT _mpl_bytes EQUAL 17100 OR NOT _mpl_sha256 STREQUAL
            "9303ea1cfbf049945652668089d753fb1a7e1f2e52c680615c3d2cea7515c118")
        message(FATAL_ERROR "OpenVPN3 candidate upstream MPL bytes/hash mismatch")
    endif()
    if(DEFINED CMAKE_ANDROID_NDK AND EXISTS "${CMAKE_ANDROID_NDK}/source.properties")
        file(STRINGS "${CMAKE_ANDROID_NDK}/source.properties" _revision
            REGEX "^Pkg.Revision[ \t]*=")
        if(NOT _revision MATCHES "^Pkg.Revision[ \t]*=[ \t]*27\\.2\\.12479018$")
            message(FATAL_ERROR "OpenVPN3 candidate requires NDK 27.2.12479018")
        endif()
    endif()
endfunction()

function(devour_configure_mobile_openvpn3)
    if(NOT DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY STREQUAL "" OR
       NOT DEVOUR_ANDROID_OPENVPN3_CANDIDATE_MANIFEST STREQUAL "")
        devour_validate_android_openvpn3_candidate()
        add_library(devour_mobile_openvpn3 SHARED IMPORTED GLOBAL)
        set_target_properties(devour_mobile_openvpn3 PROPERTIES
            IMPORTED_LOCATION "${DEVOUR_ANDROID_OPENVPN3_CANDIDATE_LIBRARY}")
        set(DEVOUR_MOBILE_OPENVPN3_CONFIGURED 1 PARENT_SCOPE)
        message(STATUS "OpenVPN3 pinned Android candidate verified; device acceptance remains pending")
        return()
    endif()
    if(DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR STREQUAL "")
        return()
    endif()
    if(NOT ANDROID AND NOT APPLE)
        message(FATAL_ERROR
            "OpenVPN 3 mobile source may only be consumed by Android or Apple")
    endif()
    if(NOT IS_DIRECTORY "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/.git")
        message(FATAL_ERROR
            "DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR is not a Git checkout")
    endif()
    foreach(_devour_openvpn3_file IN ITEMS
            client/ovpncli.cpp client/ovpncli.hpp
            openvpn/crypto/data_epoch.cpp
            LICENSE.md LICENSES/MPL-2.0.txt)
        if(NOT EXISTS
           "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/${_devour_openvpn3_file}")
            message(FATAL_ERROR
                "OpenVPN 3 source is missing ${_devour_openvpn3_file}")
        endif()
    endforeach()
    file(SIZE
        "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/LICENSES/MPL-2.0.txt"
        _devour_openvpn3_mpl_bytes)
    file(SHA256
        "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/LICENSES/MPL-2.0.txt"
        _devour_openvpn3_mpl_sha256)
    if(NOT _devour_openvpn3_mpl_bytes EQUAL 17100 OR
       NOT _devour_openvpn3_mpl_sha256 STREQUAL
           "9303ea1cfbf049945652668089d753fb1a7e1f2e52c680615c3d2cea7515c118")
        message(FATAL_ERROR
            "OpenVPN 3 MPL-2.0 license identity does not match release/3.11.7")
    endif()

    find_package(Git REQUIRED)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C
            "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}" rev-parse HEAD
        RESULT_VARIABLE _devour_openvpn3_revision_result
        OUTPUT_VARIABLE _devour_openvpn3_revision
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C
            "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}" rev-parse HEAD^{tree}
        RESULT_VARIABLE _devour_openvpn3_tree_result
        OUTPUT_VARIABLE _devour_openvpn3_tree
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C
            "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}" status --porcelain
        RESULT_VARIABLE _devour_openvpn3_status_result
        OUTPUT_VARIABLE _devour_openvpn3_status
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C
            "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}"
            rev-list -n 1 release/3.11.7
        RESULT_VARIABLE _devour_openvpn3_tag_result
        OUTPUT_VARIABLE _devour_openvpn3_tag_revision
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(NOT _devour_openvpn3_revision_result EQUAL 0 OR
       NOT _devour_openvpn3_tree_result EQUAL 0 OR
       NOT _devour_openvpn3_status_result EQUAL 0 OR
       NOT _devour_openvpn3_tag_result EQUAL 0 OR
       NOT _devour_openvpn3_revision STREQUAL
           "18edfae7e7fd8051c93bd4746ec69be91eb02dbb" OR
       NOT _devour_openvpn3_tree STREQUAL
           "e4bdc67f4492b6997c64f521be8a9853f02fc6f2" OR
       NOT _devour_openvpn3_tag_revision STREQUAL
           "18edfae7e7fd8051c93bd4746ec69be91eb02dbb" OR
       NOT _devour_openvpn3_status STREQUAL "")
        message(FATAL_ERROR
            "OpenVPN 3 release/3.11.7 source identity is not exact and clean")
    endif()

    find_package(OpenSSL 3.6.3 REQUIRED COMPONENTS SSL Crypto)
    find_package(asio CONFIG REQUIRED)
    find_package(lz4 CONFIG REQUIRED)
    if(NOT TARGET asio::asio)
        message(FATAL_ERROR "vcpkg asio::asio target is unavailable")
    endif()
    if(TARGET lz4::lz4)
        set(_devour_lz4_target lz4::lz4)
    elseif(TARGET unofficial::lz4::lz4)
        set(_devour_lz4_target unofficial::lz4::lz4)
    else()
        message(FATAL_ERROR "vcpkg lz4 target is unavailable")
    endif()

    if(ANDROID)
        # Keep the exact upstream checkout pristine. The Android builder's
        # two TUN handoffs are patched in the generated include shadow.
        set(_journal_include "${CMAKE_CURRENT_BINARY_DIR}/openvpn3-journal-include")
        set(_builder_client "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/openvpn/tun/builder/client.hpp")
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_builder_client}")
        file(READ "${_builder_client}" _builder)
        set(_read "        parent.tun_recv(pfp->buf);")
        set(_write "            return impl->write(buf);")
        string(FIND "${_builder}" "${_read}" _read_offset)
        string(FIND "${_builder}" "${_write}" _write_offset)
        if(_read_offset LESS 0 OR _write_offset LESS 0)
            message(FATAL_ERROR "OpenVPN3 packet tap requires the pinned TUN builder handoffs")
        endif()
        string(REPLACE "#include <memory>" "#include <memory>\n#include \"android/openvpn3-fork/OpenVpnJournal.h\""
            _builder "${_builder}")
        string(REPLACE "${_read}" "        devour::openvpnjournal::observe(pfp->buf.c_data(), pfp->buf.size(), true);\n${_read}"
            _builder "${_builder}")
        string(REPLACE "${_write}" "        {\n            const bool written = impl->write(buf);\n            if (written) devour::openvpnjournal::observe(buf.c_data(), buf.size(), false);\n            return written;\n        }"
            _builder "${_builder}")
        file(CONFIGURE OUTPUT "${_journal_include}/openvpn/tun/builder/client.hpp" CONTENT "${_builder}" @ONLY)
        add_library(devour_mobile_openvpn3 SHARED
            "${CMAKE_CURRENT_SOURCE_DIR}/mobile/openvpn3-fork/DevourOpenVpn3Bridge.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/android/openvpn3-fork/jni.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/android/openvpn3-fork/OpenVpnJournal.cpp"
            "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/client/ovpncli.cpp"
            "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/openvpn/crypto/data_epoch.cpp")
        target_include_directories(devour_mobile_openvpn3 SYSTEM PRIVATE "${_journal_include}")
        set_target_properties(devour_mobile_openvpn3 PROPERTIES
            OUTPUT_NAME devour-openvpn3)
        target_link_options(devour_mobile_openvpn3 PRIVATE "-Wl,-z,max-page-size=16384")
    else()
        add_library(devour_mobile_openvpn3 STATIC
            "${CMAKE_CURRENT_SOURCE_DIR}/mobile/openvpn3-fork/DevourOpenVpn3Bridge.cpp"
            "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/client/ovpncli.cpp"
            "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/openvpn/crypto/data_epoch.cpp")
    endif()
    target_include_directories(devour_mobile_openvpn3 PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
        "${CMAKE_CURRENT_SOURCE_DIR}")
    # Treat the exact, pinned upstream checkout as a system include. Its public
    # headers intentionally support a wider compiler matrix and must not dilute
    # the warning policy applied to Devour-owned translation units.
    target_include_directories(devour_mobile_openvpn3 SYSTEM PRIVATE
        "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}")
    target_compile_definitions(devour_mobile_openvpn3 PRIVATE
        ASIO_STANDALONE
        USE_ASIO
        USE_TUN_BUILDER
        HAVE_LZ4
        USE_OPENSSL)
    target_compile_features(devour_mobile_openvpn3 PRIVATE cxx_std_20)
    target_link_libraries(devour_mobile_openvpn3 PRIVATE
        devour_core
        asio::asio
        ${_devour_lz4_target}
        OpenSSL::SSL
        OpenSSL::Crypto)
    if(APPLE)
        foreach(_devour_openvpn3_framework IN ITEMS
                CoreFoundation IOKit CoreServices SystemConfiguration)
            find_library(_devour_${_devour_openvpn3_framework}_framework
                ${_devour_openvpn3_framework} REQUIRED)
            target_link_libraries(devour_mobile_openvpn3 PRIVATE
                "${_devour_${_devour_openvpn3_framework}_framework}")
        endforeach()
    endif()
    if(NOT MSVC)
        target_compile_options(devour_mobile_openvpn3 PRIVATE
            -Wall -Wextra -Wpedantic -Wsign-compare -Wnon-virtual-dtor)
    endif()
    set(DEVOUR_MOBILE_OPENVPN3_CONFIGURED 1 PARENT_SCOPE)
endfunction()
