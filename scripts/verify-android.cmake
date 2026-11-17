cmake_minimum_required(VERSION 3.25)

get_filename_component(
    DEVOUR_SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}/.." REALPATH)
include("${CMAKE_CURRENT_LIST_DIR}/mobile-build-common.cmake")

if(NOT DEFINED DEVOUR_ANDROID_ABI OR DEVOUR_ANDROID_ABI STREQUAL "")
    set(DEVOUR_ANDROID_ABI "arm64-v8a")
endif()
if(DEVOUR_ANDROID_ABI STREQUAL "arm64-v8a")
    set(devour_preset "android-arm64-release")
    set(devour_apk_preset "android-arm64-apk")
    set(devour_aab_preset "android-arm64-aab")
elseif(DEVOUR_ANDROID_ABI STREQUAL "x86_64")
    set(devour_preset "android-x64-release")
    set(devour_apk_preset "android-x64-apk")
    set(devour_aab_preset "android-x64-aab")
else()
    message(FATAL_ERROR "DEVOUR_ANDROID_ABI must be arm64-v8a or x86_64")
endif()

if(NOT DEFINED DEVOUR_ANDROID_PACKAGE_KIND OR
   DEVOUR_ANDROID_PACKAGE_KIND STREQUAL "")
    set(DEVOUR_ANDROID_PACKAGE_KIND "both")
endif()
if(NOT DEVOUR_ANDROID_PACKAGE_KIND STREQUAL "none" AND
   NOT DEVOUR_ANDROID_PACKAGE_KIND STREQUAL "apk" AND
   NOT DEVOUR_ANDROID_PACKAGE_KIND STREQUAL "aab" AND
   NOT DEVOUR_ANDROID_PACKAGE_KIND STREQUAL "both")
    message(
        FATAL_ERROR
        "DEVOUR_ANDROID_PACKAGE_KIND must be none, apk, aab, or both"
    )
endif()
if(NOT DEFINED DEVOUR_FRESH)
    set(DEVOUR_FRESH ON)
endif()
if(NOT DEFINED DEVOUR_PRODUCTION_RUNTIME)
    set(DEVOUR_PRODUCTION_RUNTIME OFF)
endif()
if(DEVOUR_PRODUCTION_RUNTIME AND
   DEVOUR_ANDROID_PACKAGE_KIND STREQUAL "none")
    message(FATAL_ERROR
        "Production Android verification must produce an APK, AAB, or both")
endif()

devour_prepare_mobile_toolchains(qt_cmake)
devour_require_directory(DEVOUR_ANDROID_SDK_ROOT "Android SDK root")
devour_require_directory(DEVOUR_ANDROID_NDK_ROOT "Android NDK root")
devour_require_directory(DEVOUR_JAVA_HOME "JDK root")

# CMake's Ninja generator must not depend on the caller's ambient PATH. The Qt
# host installation normally carries Ninja under the sibling Tools directory;
# allow an explicit override for non-standard/CI layouts.
if(DEFINED DEVOUR_NINJA_EXECUTABLE AND
   NOT DEVOUR_NINJA_EXECUTABLE STREQUAL "")
    devour_require_file("${DEVOUR_NINJA_EXECUTABLE}" "Ninja executable")
    file(REAL_PATH "${DEVOUR_NINJA_EXECUTABLE}" devour_ninja)
else()
    get_filename_component(qt_install_root
        "${DEVOUR_QT_HOST_ROOT}/../.." ABSOLUTE)
    find_program(devour_ninja
        NAMES ninja ninja.exe
        HINTS "${qt_install_root}/Tools/Ninja"
        NO_CACHE)
    if(devour_ninja STREQUAL "devour_ninja-NOTFOUND")
        message(FATAL_ERROR
            "Ninja is required; supply -DDEVOUR_NINJA_EXECUTABLE=<absolute path>")
    endif()
endif()

devour_require_file(
    "${DEVOUR_ANDROID_SDK_ROOT}/platforms/android-36/android.jar"
    "Android API 36 platform"
)
if(NOT IS_DIRECTORY
   "${DEVOUR_ANDROID_SDK_ROOT}/build-tools/36.0.0")
    message(
        FATAL_ERROR
        "Android Build Tools 36.0.0 are required under "
        "'${DEVOUR_ANDROID_SDK_ROOT}/build-tools/36.0.0'"
    )
endif()
if(WIN32)
    set(adb "${DEVOUR_ANDROID_SDK_ROOT}/platform-tools/adb.exe")
    set(apksigner
        "${DEVOUR_ANDROID_SDK_ROOT}/build-tools/36.0.0/apksigner.bat")
    set(java "${DEVOUR_JAVA_HOME}/bin/java.exe")
else()
    set(adb "${DEVOUR_ANDROID_SDK_ROOT}/platform-tools/adb")
    set(apksigner
        "${DEVOUR_ANDROID_SDK_ROOT}/build-tools/36.0.0/apksigner")
    set(java "${DEVOUR_JAVA_HOME}/bin/java")
endif()
devour_require_file("${adb}" "Android platform-tools adb")
devour_require_file("${apksigner}" "Android Build Tools apksigner")
devour_require_file("${java}" "JDK java executable")
devour_require_file(
    "${DEVOUR_ANDROID_NDK_ROOT}/build/cmake/android.toolchain.cmake"
    "Android NDK CMake toolchain"
)
file(GLOB ndk_host_tool_roots LIST_DIRECTORIES TRUE
    "${DEVOUR_ANDROID_NDK_ROOT}/toolchains/llvm/prebuilt/*")
list(LENGTH ndk_host_tool_roots ndk_host_tool_root_count)
if(NOT ndk_host_tool_root_count EQUAL 1)
    message(FATAL_ERROR
        "Android NDK must expose exactly one host tool root; found ${ndk_host_tool_root_count}")
endif()
list(GET ndk_host_tool_roots 0 ndk_host_tool_root)
find_program(devour_llvm_readelf
    NAMES llvm-readelf llvm-readelf.exe
    PATHS "${ndk_host_tool_root}/bin"
    NO_DEFAULT_PATH
    REQUIRED)
set(ndk_properties "${DEVOUR_ANDROID_NDK_ROOT}/source.properties")
devour_require_file("${ndk_properties}" "Android NDK version metadata")
file(READ "${ndk_properties}" ndk_contents)
if(NOT ndk_contents MATCHES
   "Pkg\\.Revision[ \t]*=[ \t]*27\\.2\\.12479018")
    message(
        FATAL_ERROR
        "Qt 6.11 mobile proof requires Android NDK 27.2.12479018"
    )
endif()

execute_process(
    COMMAND "${java}" -version
    RESULT_VARIABLE java_result
    OUTPUT_VARIABLE java_output
    ERROR_VARIABLE java_error
    ENCODING UTF-8
)
if(NOT java_result EQUAL 0)
    message(FATAL_ERROR "Unable to run '${java} -version'")
endif()
set(java_version_text "${java_output}\n${java_error}")
string(
    REGEX MATCH
    "version[ \t]+\"([0-9]+)(\\.[0-9]+)*"
    java_version_match
    "${java_version_text}"
)
if(NOT java_version_match OR CMAKE_MATCH_1 LESS 21)
    message(FATAL_ERROR "Qt 6.11 Android builds require JDK 21 or newer")
endif()

set(ENV{ANDROID_SDK_ROOT} "${DEVOUR_ANDROID_SDK_ROOT}")
set(ENV{ANDROID_NDK_ROOT} "${DEVOUR_ANDROID_NDK_ROOT}")
set(ENV{ANDROID_NDK_HOME} "${DEVOUR_ANDROID_NDK_ROOT}")
set(ENV{JAVA_HOME} "${DEVOUR_JAVA_HOME}")
# A long-lived Gradle daemon inherits execute_process() output handles on
# Windows and can keep the verifier blocked after a successful package task.
# Disable it for deterministic local/CI completion without replacing any
# caller-supplied Gradle JVM options.
if(DEFINED ENV{GRADLE_OPTS} AND NOT "$ENV{GRADLE_OPTS}" STREQUAL "")
    if(NOT "$ENV{GRADLE_OPTS}" MATCHES
       "(^|[ 	])-Dorg[.]gradle[.]daemon=false($|[ 	])")
        set(ENV{GRADLE_OPTS}
            "$ENV{GRADLE_OPTS} -Dorg.gradle.daemon=false")
    endif()
else()
    set(ENV{GRADLE_OPTS} "-Dorg.gradle.daemon=false")
endif()

set(configure_command
    "${qt_cmake}" --preset "${devour_preset}"
    "-DCMAKE_MAKE_PROGRAM=${devour_ninja}")
if(DEVOUR_PRODUCTION_RUNTIME)
    foreach(required_runtime_input IN ITEMS
            DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY
            DEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST
            DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY
            DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST
            DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY
            DEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST
            DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR)
        if(NOT DEFINED ${required_runtime_input} OR
           "${${required_runtime_input}}" STREQUAL "")
            message(FATAL_ERROR
                "Android production verification requires -D${required_runtime_input}=<path>")
        endif()
    endforeach()
endif()
if(DEFINED DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY OR
   DEFINED DEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST)
    if(NOT DEFINED DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY OR
       NOT DEFINED DEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST)
        message(
            FATAL_ERROR
            "RBWG0001 candidate library and manifest must be supplied together"
        )
    endif()
    list(
        APPEND
        configure_command
        "-DDEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY=${DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY}"
        "-DDEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST=${DEVOUR_ANDROID_WIREGUARD_CANDIDATE_MANIFEST}"
    )
endif()
if(DEFINED DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY OR
   DEFINED DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST)
    if(NOT DEFINED DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY OR
       NOT DEFINED DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST)
        message(
            FATAL_ERROR
            "RBAWG001 candidate library and manifest must be supplied together"
        )
    endif()
    list(
        APPEND
        configure_command
        "-DDEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY=${DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY}"
        "-DDEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST=${DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_MANIFEST}"
    )
endif()
if(DEFINED DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY OR
   DEFINED DEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST)
    if(NOT DEFINED DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY OR
       NOT DEFINED DEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST)
        message(
            FATAL_ERROR
            "RBSE0001 candidate library and manifest must be supplied together"
        )
    endif()
    list(
        APPEND
        configure_command
        "-DDEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY=${DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY}"
        "-DDEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST=${DEVOUR_ANDROID_SING_BOX_CANDIDATE_MANIFEST}"
    )
endif()
if(DEFINED DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR)
    if(NOT IS_DIRECTORY "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}")
        message(FATAL_ERROR
            "DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR must be an exact release/3.11.7 checkout")
    endif()
    list(APPEND configure_command
        "-DDEVOUR_MOBILE_OPENVPN3_SOURCE_DIR=${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}")
endif()
devour_append_production_client_configuration(configure_command)
if(DEVOUR_FRESH)
    list(APPEND configure_command --fresh)
endif()
devour_run_checked("Android configure" ${configure_command})
devour_run_checked(
    "Android native application build"
    "${CMAKE_COMMAND}" --build --preset "${devour_preset}"
)

set(build_root "${DEVOUR_SOURCE_DIR}/out/build/${devour_preset}")

function(devour_audit_android_all_protocol_archive archive_path)
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E tar tf "${archive_path}"
        RESULT_VARIABLE archive_list_result
        OUTPUT_VARIABLE archive_listing
        ERROR_VARIABLE archive_list_error
        ENCODING UTF-8)
    if(NOT archive_list_result EQUAL 0)
        message(FATAL_ERROR
            "Unable to inspect Android archive '${archive_path}': ${archive_list_error}")
    endif()
    foreach(required_native_library IN ITEMS
            libdevour-wg-go.so
            libdevour-awg-go.so
            libdevour-sing-box.so
            libdevour-openvpn3.so)
        string(FIND "${archive_listing}"
            "lib/${DEVOUR_ANDROID_ABI}/${required_native_library}"
            native_library_match)
        if(native_library_match LESS 0)
            message(FATAL_ERROR
                "Android production archive '${archive_path}' is missing ${required_native_library} for ${DEVOUR_ANDROID_ABI}")
        endif()
    endforeach()

    if(archive_listing MATCHES
       "(^|[\r\n])base/assets/release/Devour[.]spdx[.]json([\r\n]|$)")
        set(archive_metadata_prefix "base/assets/release/")
    elseif(archive_listing MATCHES
           "(^|[\r\n])assets/release/Devour[.]spdx[.]json([\r\n]|$)")
        set(archive_metadata_prefix "assets/release/")
    else()
        message(FATAL_ERROR
            "Android production archive '${archive_path}' has no release metadata root")
    endif()
    foreach(required_release_metadata IN ITEMS
            LICENSE
            NOTICE
            Devour.spdx.json
            Devour.release-materials.json)
        string(FIND "${archive_listing}"
            "${archive_metadata_prefix}${required_release_metadata}"
            release_metadata_match)
        if(release_metadata_match LESS 0)
            message(FATAL_ERROR
                "Android production archive '${archive_path}' is missing ${archive_metadata_prefix}${required_release_metadata}")
        endif()
    endforeach()

    set(metadata_audit_root
        "${build_root}/release-metadata-audit-${DEVOUR_ANDROID_ABI}")
    file(REMOVE_RECURSE "${metadata_audit_root}")
    file(MAKE_DIRECTORY "${metadata_audit_root}")
    file(ARCHIVE_EXTRACT
        INPUT "${archive_path}"
        DESTINATION "${metadata_audit_root}"
        PATTERNS "${archive_metadata_prefix}*")
    set(metadata_root
        "${metadata_audit_root}/${archive_metadata_prefix}")
    file(READ "${metadata_root}/Devour.spdx.json" sbom_contents)
    string(JSON spdx_version ERROR_VARIABLE sbom_error
        GET "${sbom_contents}" spdxVersion)
    string(JSON package_count ERROR_VARIABLE package_count_error
        LENGTH "${sbom_contents}" packages)
    if(sbom_error OR package_count_error OR
       NOT spdx_version STREQUAL "SPDX-2.3")
        message(FATAL_ERROR
            "Android release SBOM is invalid: ${sbom_error} ${package_count_error}")
    endif()
    set(actual_package_names)
    math(EXPR last_package_index "${package_count} - 1")
    foreach(package_index RANGE 0 ${last_package_index})
        string(JSON package_name GET
            "${sbom_contents}" packages ${package_index} name)
        list(APPEND actual_package_names "${package_name}")
    endforeach()
    foreach(required_package IN ITEMS
            Devour Qt OpenSSL nlohmann-json wireguard-android
            wireguard-go amneziawg-go sing-box OpenVPN3-Core asio lz4)
        if(NOT required_package IN_LIST actual_package_names)
            message(FATAL_ERROR
                "Android release SBOM is missing ${required_package}")
        endif()
    endforeach()

    file(READ "${metadata_root}/Devour.release-materials.json"
        materials_contents)
    string(JSON materials_verdict ERROR_VARIABLE materials_error
        GET "${materials_contents}" verdict)
    string(JSON production_runtime GET
        "${materials_contents}" productionRuntimeConfigured)
    if(materials_error OR NOT production_runtime OR
       NOT materials_verdict STREQUAL
           "UNSIGNED_BUILD_MATERIALS_NOT_SLSA_PROVENANCE_OR_RELEASE_SIGNATURE")
        message(FATAL_ERROR
            "Android release materials manifest is invalid: ${materials_error}")
    endif()
    foreach(material_name IN ITEMS LICENSE NOTICE Devour.spdx.json)
        file(SHA256 "${metadata_root}/${material_name}" material_sha256)
        string(JSON expected_material_sha256 GET
            "${materials_contents}" materials "${material_name}")
        if(NOT material_sha256 STREQUAL expected_material_sha256)
            message(FATAL_ERROR
                "Android release material ${material_name} failed its SHA-256 gate")
        endif()
    endforeach()
    file(REMOVE_RECURSE "${metadata_audit_root}")
endfunction()

function(devour_write_sha256_sidecar artifact_path)
    file(SHA256 "${artifact_path}" artifact_sha256)
    get_filename_component(artifact_name "${artifact_path}" NAME)
    set(sidecar_path "${artifact_path}.sha256")
    file(WRITE "${sidecar_path}"
        "${artifact_sha256}  ${artifact_name}\n")
    file(READ "${sidecar_path}" sidecar_contents)
    if(NOT sidecar_contents STREQUAL
       "${artifact_sha256}  ${artifact_name}\n")
        message(FATAL_ERROR
            "Android SHA-256 sidecar write/read verification failed")
    endif()
    message(STATUS
        "Android artifact checksum: ${sidecar_path}; SHA-256 ${artifact_sha256}")
endfunction()

function(devour_assert_unsigned_apk archive_path)
    execute_process(
        COMMAND "${apksigner}" verify --verbose "${archive_path}"
        RESULT_VARIABLE signature_result
        OUTPUT_VARIABLE signature_output
        ERROR_VARIABLE signature_error
        ENCODING UTF-8)
    if(signature_result EQUAL 0)
        message(FATAL_ERROR
            "Android release proof unexpectedly produced a signed APK: '${archive_path}'")
    endif()
    set(signature_diagnostic "${signature_output}\n${signature_error}")
    if(NOT signature_diagnostic MATCHES
       "DOES NOT VERIFY|Missing META-INF/MANIFEST[.]MF|No signatures")
        message(FATAL_ERROR
            "Unable to prove APK is unsigned: '${archive_path}': ${signature_diagnostic}")
    endif()
endfunction()

function(devour_assert_unsigned_aab archive_path)
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E tar tf "${archive_path}"
        RESULT_VARIABLE archive_list_result
        OUTPUT_VARIABLE archive_listing
        ERROR_VARIABLE archive_list_error
        ENCODING UTF-8)
    if(NOT archive_list_result EQUAL 0)
        message(FATAL_ERROR
            "Unable to inspect AAB signing metadata '${archive_path}': ${archive_list_error}")
    endif()
    if(archive_listing MATCHES
       "META-INF/[^/\r\n]+[.](SF|RSA|DSA|EC)(\r?\n|$)")
        message(FATAL_ERROR
            "Android release proof unexpectedly produced a signed AAB: '${archive_path}'")
    endif()
endfunction()

file(
    GLOB_RECURSE deployment_settings
    LIST_DIRECTORIES FALSE
    "${build_root}/android-*-deployment-settings.json"
)
if(NOT deployment_settings)
    message(
        FATAL_ERROR
        "Android build did not generate androiddeployqt deployment settings"
    )
endif()
list(LENGTH deployment_settings deployment_settings_count)
if(NOT deployment_settings_count EQUAL 1)
    message(FATAL_ERROR
        "Android proof requires exactly one deployment settings file, got ${deployment_settings_count}")
endif()
list(GET deployment_settings 0 deployment_settings_file)
get_filename_component(deployment_directory
    "${deployment_settings_file}" DIRECTORY)
set(android_package_output_root
    "${deployment_directory}/android-build/build/outputs")

if(DEVOUR_ANDROID_PACKAGE_KIND STREQUAL "apk" OR
   DEVOUR_ANDROID_PACKAGE_KIND STREQUAL "both")
    devour_run_checked(
        "Android APK packaging"
        "${CMAKE_COMMAND}" --build --preset "${devour_apk_preset}"
    )
    file(
        GLOB apk_artifacts
        LIST_DIRECTORIES FALSE
        "${android_package_output_root}/apk/release/*-release-unsigned.apk"
    )
    list(LENGTH apk_artifacts apk_artifact_count)
    if(NOT apk_artifact_count EQUAL 1)
        message(FATAL_ERROR
            "APK target must produce exactly one unsigned release APK, got ${apk_artifact_count}")
    endif()
    if(DEVOUR_PRODUCTION_RUNTIME)
        foreach(apk_artifact IN LISTS apk_artifacts)
            devour_audit_android_all_protocol_archive("${apk_artifact}")
            devour_assert_unsigned_apk("${apk_artifact}")
        endforeach()
    endif()
    foreach(apk_artifact IN LISTS apk_artifacts)
        devour_write_sha256_sidecar("${apk_artifact}")
    endforeach()
endif()

if(DEVOUR_ANDROID_PACKAGE_KIND STREQUAL "aab" OR
   DEVOUR_ANDROID_PACKAGE_KIND STREQUAL "both")
    devour_run_checked(
        "Android AAB packaging"
        "${CMAKE_COMMAND}" --build --preset "${devour_aab_preset}"
    )
    file(
        GLOB aab_artifacts
        LIST_DIRECTORIES FALSE
        "${android_package_output_root}/bundle/release/*-release.aab"
    )
    list(LENGTH aab_artifacts aab_artifact_count)
    if(NOT aab_artifact_count EQUAL 1)
        message(FATAL_ERROR
            "AAB target must produce exactly one unsigned release AAB, got ${aab_artifact_count}")
    endif()
    if(DEVOUR_PRODUCTION_RUNTIME)
        foreach(aab_artifact IN LISTS aab_artifacts)
            devour_audit_android_all_protocol_archive("${aab_artifact}")
            devour_assert_unsigned_aab("${aab_artifact}")
        endforeach()
    endif()
    foreach(aab_artifact IN LISTS aab_artifacts)
        devour_write_sha256_sidecar("${aab_artifact}")
    endforeach()
endif()

if(NOT DEVOUR_ANDROID_PACKAGE_KIND STREQUAL "none")
    file(GLOB_RECURSE native_symbol_archives
        LIST_DIRECTORIES FALSE
        "${android_package_output_root}/native-debug-symbols/release/native-debug-symbols.zip")
    list(LENGTH native_symbol_archives native_symbol_archive_count)
    if(NOT native_symbol_archive_count EQUAL 1)
        message(FATAL_ERROR
            "Android Release must produce exactly one native-debug-symbols.zip; found ${native_symbol_archive_count}")
    endif()
    list(GET native_symbol_archives 0 native_symbol_archive)
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E tar tf "${native_symbol_archive}"
        RESULT_VARIABLE symbol_list_result
        OUTPUT_VARIABLE symbol_listing
        ERROR_VARIABLE symbol_list_error
        ENCODING UTF-8)
    if(NOT symbol_list_result EQUAL 0)
        message(FATAL_ERROR
            "Unable to list Android native symbols: ${symbol_list_error}")
    endif()
    set(required_native_symbols
        "libDevour_${DEVOUR_ANDROID_ABI}.so.dbg"
        "libdevour-wg-go.so.dbg"
        "libdevour-awg-go.so.dbg"
        "libdevour-sing-box.so.dbg"
        "libdevour-openvpn3.so.dbg")
    foreach(required_symbol IN LISTS required_native_symbols)
        if(NOT symbol_listing MATCHES
           "(^|[\r\n])${DEVOUR_ANDROID_ABI}/${required_symbol}([\r\n]|$)")
            message(FATAL_ERROR
                "Android native symbols are missing ${DEVOUR_ANDROID_ABI}/${required_symbol}")
        endif()
    endforeach()
    if(DEVOUR_ANDROID_ABI STREQUAL "arm64-v8a")
        set(forbidden_symbol_abi "x86_64")
    else()
        set(forbidden_symbol_abi "arm64-v8a")
    endif()
    if(symbol_listing MATCHES
       "(^|[\r\n])${forbidden_symbol_abi}/")
        message(FATAL_ERROR
            "Android native symbol archive mixes target ABIs")
    endif()

    set(symbol_audit_root
        "${build_root}/native-symbol-audit-${DEVOUR_ANDROID_ABI}")
    file(REMOVE_RECURSE "${symbol_audit_root}")
    file(MAKE_DIRECTORY "${symbol_audit_root}")
    file(ARCHIVE_EXTRACT
        INPUT "${native_symbol_archive}"
        DESTINATION "${symbol_audit_root}")
    foreach(required_symbol IN LISTS required_native_symbols)
        set(symbol_path
            "${symbol_audit_root}/${DEVOUR_ANDROID_ABI}/${required_symbol}")
        devour_require_file("${symbol_path}"
            "Android FULL native symbol")
        execute_process(
            COMMAND "${devour_llvm_readelf}" --sections "${symbol_path}"
            RESULT_VARIABLE symbol_sections_result
            OUTPUT_VARIABLE symbol_sections
            ERROR_VARIABLE symbol_sections_error
            ENCODING UTF-8)
        if(NOT symbol_sections_result EQUAL 0 OR
           NOT symbol_sections MATCHES "[.]debug_info" OR
           NOT symbol_sections MATCHES "[.]symtab")
            message(FATAL_ERROR
                "Android native symbol '${required_symbol}' is not FULL DWARF: ${symbol_sections_error}")
        endif()
    endforeach()
    file(REMOVE_RECURSE "${symbol_audit_root}")
    devour_write_sha256_sidecar("${native_symbol_archive}")

    if(aab_artifacts)
        foreach(aab_artifact IN LISTS aab_artifacts)
            execute_process(
                COMMAND "${CMAKE_COMMAND}" -E tar tf "${aab_artifact}"
                RESULT_VARIABLE aab_symbol_list_result
                OUTPUT_VARIABLE aab_symbol_listing
                ERROR_VARIABLE aab_symbol_list_error
                ENCODING UTF-8)
            if(NOT aab_symbol_list_result EQUAL 0)
                message(FATAL_ERROR
                    "Unable to inspect AAB native symbols: ${aab_symbol_list_error}")
            endif()
            foreach(required_symbol IN LISTS required_native_symbols)
                if(NOT aab_symbol_listing MATCHES
                   "BUNDLE-METADATA/com[.]android[.]tools[.]build[.]debugsymbols/${DEVOUR_ANDROID_ABI}/${required_symbol}([\r\n]|$)")
                    message(FATAL_ERROR
                        "AAB is missing FULL native symbol ${required_symbol}")
                endif()
            endforeach()
        endforeach()
    endif()
    message(STATUS
        "Android ${DEVOUR_ANDROID_ABI} FULL native crash-symbol audit passed: ${native_symbol_archive}")
endif()

if(DEVOUR_PRODUCTION_RUNTIME)
    message(
        STATUS
        "Android ${DEVOUR_ANDROID_ABI} all-protocol runtime build/package proof completed; packages are unsigned and are not device, VPN permission, live-network, signing, or store acceptance"
    )
else()
    message(
        STATUS
        "Android ${DEVOUR_ANDROID_ABI} repository build proof completed; packages are unsigned and are not device, VPN, signing, or store acceptance"
    )
endif()
