cmake_minimum_required(VERSION 3.25)

# BEGIN DEVOUR_LINUX_DEB_BUILD_PATH_POLICY
# Only a hash-bound manifest from the published-checksum-verified Qt kit may
# classify Qt's upstream CI paths as informational. Package-owned code remains
# strict, including plugins/QML and scripts; file names alone grant no exception.
function(devour_linux_deb_refuse_secret_path path description)
    string(TOLOWER "${path}" checked_path)
    if(checked_path MATCHES "(^|/)(secrets|[.]env([.][^/]*)?)(/|$)|[.](pem|key|pfx|p12|p8|jks|keystore)$")
        message(FATAL_ERROR "Linux DEB path provenance refuses secret-like ${description}")
    endif()
endfunction()

function(devour_linux_deb_checked_sha path expected description)
    devour_linux_deb_refuse_secret_path("${path}" "${description}")
    string(LENGTH "${expected}" length)
    if(NOT length EQUAL 64 OR NOT expected MATCHES "^[0-9A-Fa-f]+$" OR
       NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
        message(FATAL_ERROR "Linux DEB path provenance requires ${description} and its SHA256")
    endif()
    file(SHA256 "${path}" actual)
    string(TOLOWER "${expected}" expected)
    if(NOT actual STREQUAL expected)
        message(FATAL_ERROR "Linux DEB path provenance SHA256 mismatch: ${description}")
    endif()
endfunction()

function(devour_linux_deb_verified_qt_files root output)
    set(inputs DEVOUR_LINUX_OFFICIAL_QT_RUNTIME_MANIFEST
        DEVOUR_LINUX_OFFICIAL_QT_RUNTIME_MANIFEST_SHA256
        DEVOUR_LINUX_OFFICIAL_QT_KIT_RECEIPT
        DEVOUR_LINUX_OFFICIAL_QT_KIT_RECEIPT_SHA256
        DEVOUR_LINUX_OFFICIAL_QT_KIT_ROOT)
    set(supplied FALSE)
    foreach(input IN LISTS inputs)
        if(DEFINED ${input} AND NOT "${${input}}" STREQUAL "")
            set(supplied TRUE)
        endif()
    endforeach()
    if(NOT supplied)
        set(${output} "" PARENT_SCOPE)
        return()
    endif()
    foreach(input IN LISTS inputs)
        if(NOT DEFINED ${input} OR "${${input}}" STREQUAL "")
            message(FATAL_ERROR "Linux DEB official Qt provenance requires complete inputs: ${input}")
        endif()
    endforeach()
    devour_linux_deb_checked_sha("${DEVOUR_LINUX_OFFICIAL_QT_RUNTIME_MANIFEST}"
        "${DEVOUR_LINUX_OFFICIAL_QT_RUNTIME_MANIFEST_SHA256}" "official Qt runtime manifest")
    devour_linux_deb_checked_sha("${DEVOUR_LINUX_OFFICIAL_QT_KIT_RECEIPT}"
        "${DEVOUR_LINUX_OFFICIAL_QT_KIT_RECEIPT_SHA256}" "published Qt kit receipt")
    file(READ "${DEVOUR_LINUX_OFFICIAL_QT_RUNTIME_MANIFEST}" manifest)
    file(READ "${DEVOUR_LINUX_OFFICIAL_QT_KIT_RECEIPT}" kit_receipt)
    string(JSON schema GET "${manifest}" schema)
    string(JSON qt GET "${manifest}" qt)
    string(JSON kit_binding GET "${manifest}" kit_receipt_sha256)
    string(JSON kit_qt GET "${kit_receipt}" qt)
    if(NOT schema STREQUAL "devour.l2.official-qt-runtime.v1" OR
       NOT qt STREQUAL "6.11.0" OR NOT kit_qt STREQUAL "6.11.0" OR
       NOT kit_binding STREQUAL DEVOUR_LINUX_OFFICIAL_QT_KIT_RECEIPT_SHA256)
        message(FATAL_ERROR "Linux DEB official Qt manifest lost its exact version/kit receipt binding")
    endif()
    string(JSON archive_count LENGTH "${kit_receipt}" archives)
    if(archive_count LESS 1)
        message(FATAL_ERROR "Linux DEB official Qt kit receipt has no published archives")
    endif()
    math(EXPR last_archive "${archive_count} - 1")
    foreach(index RANGE 0 ${last_archive})
        string(JSON published GET "${kit_receipt}" archives ${index} published_sha256)
        string(JSON downloaded GET "${kit_receipt}" archives ${index} sha256)
        string(JSON url GET "${kit_receipt}" archives ${index} url)
        string(LENGTH "${published}" length)
        if(NOT length EQUAL 64 OR NOT published MATCHES "^[0-9a-f]+$" OR
           NOT downloaded STREQUAL published OR NOT url MATCHES
           "^https://download[.]qt[.]io/online/qtsdkrepository/linux_x64/desktop/qt6_6110/")
            message(FATAL_ERROR "Linux DEB Qt kit archive lacks an exact published checksum/official URL")
        endif()
    endforeach()
    if(NOT IS_DIRECTORY "${DEVOUR_LINUX_OFFICIAL_QT_KIT_ROOT}")
        message(FATAL_ERROR "Linux DEB official Qt kit root is missing")
    endif()
    file(REAL_PATH "${DEVOUR_LINUX_OFFICIAL_QT_KIT_ROOT}" kit_root)
    file(REAL_PATH "${root}" payload_root)
    string(JSON count LENGTH "${manifest}" files)
    if(count LESS 1)
        message(FATAL_ERROR "Linux DEB official Qt runtime manifest has no file identities")
    endif()
    math(EXPR last "${count} - 1")
    set(verified)
    foreach(index RANGE 0 ${last})
        string(JSON path GET "${manifest}" files ${index} path)
        string(JSON source GET "${manifest}" files ${index} source_relative)
        string(JSON source_sha GET "${manifest}" files ${index} source_sha256)
        string(JSON deployed_sha GET "${manifest}" files ${index} deployed_sha256)
        if(NOT path MATCHES "^usr/lib/devour/[A-Za-z0-9+_.@/-]+$" OR
           path MATCHES "(^|/)[.][.]?(/|$)" OR path IN_LIST verified)
            message(FATAL_ERROR "Linux DEB official Qt provenance has an unsafe or duplicate payload identity")
        endif()
        string(REGEX REPLACE "^usr/lib/devour/" "" tail "${path}")
        if(tail MATCHES "^(plugins|qml)/")
            set(expected_source "${tail}")
        elseif(tail MATCHES "^lib[^/]+[.]so([.][A-Za-z0-9.]+)?$")
            set(expected_source "lib/${tail}")
        else()
            message(FATAL_ERROR "Linux DEB official Qt provenance cannot exempt application/engine/own code")
        endif()
        if(NOT source STREQUAL expected_source OR IS_SYMLINK "${root}/${path}")
            message(FATAL_ERROR "Linux DEB official Qt provenance changed its source-to-payload mapping")
        endif()
        file(REAL_PATH "${kit_root}/${source}" source_real)
        file(REAL_PATH "${root}/${path}" deployed_real)
        cmake_path(IS_PREFIX kit_root "${source_real}" NORMALIZE source_inside)
        cmake_path(IS_PREFIX payload_root "${deployed_real}" NORMALIZE deployed_inside)
        if(NOT source_inside OR NOT deployed_inside)
            message(FATAL_ERROR "Linux DEB official Qt provenance escapes its verified roots")
        endif()
        devour_linux_deb_checked_sha("${source_real}" "${source_sha}" "official Qt source runtime")
        devour_linux_deb_checked_sha("${deployed_real}" "${deployed_sha}" "deployed Qt runtime")
        list(APPEND verified "${path}")
    endforeach()
    set(${output} "${verified}" PARENT_SCOPE)
endfunction()

# Decode one scalar at a byte offset in a HEX string. This avoids treating
# machine instructions/compressed bytes as paths, while retaining Unicode
# paths at any byte alignment (file(STRINGS ENCODING) can miss those).
function(devour_linux_deb_path_scalar hex_variable offset encoding output consumed)
    set(${output} -1 PARENT_SCOPE)
    set(${consumed} 0 PARENT_SCOPE)
    string(SUBSTRING "${${hex_variable}}" ${offset} 8 window)
    string(LENGTH "${window}" available)
    if(encoding STREQUAL UTF8)
        if(available LESS 2)
            return()
        endif()
        string(SUBSTRING "${window}" 0 2 first)
        math(EXPR scalar "0x${first}")
        set(bytes 1)
        set(minimum 0)
        if(scalar GREATER_EQUAL 194 AND scalar LESS_EQUAL 223)
            math(EXPR scalar "${scalar} & 31")
            set(bytes 2)
            set(minimum 128)
        elseif(scalar GREATER_EQUAL 224 AND scalar LESS_EQUAL 239)
            math(EXPR scalar "${scalar} & 15")
            set(bytes 3)
            set(minimum 2048)
        elseif(scalar GREATER_EQUAL 240 AND scalar LESS_EQUAL 244)
            math(EXPR scalar "${scalar} & 7")
            set(bytes 4)
            set(minimum 65536)
        elseif(scalar GREATER 127)
            return()
        endif()
        math(EXPR width "${bytes} * 2")
        if(available LESS width)
            return()
        endif()
        if(bytes GREATER 1)
            math(EXPR last "${bytes} - 1")
            foreach(index RANGE 1 ${last})
                math(EXPR position "${index} * 2")
                string(SUBSTRING "${window}" ${position} 2 byte)
                math(EXPR byte "0x${byte}")
                if(byte LESS 128 OR byte GREATER 191)
                    return()
                endif()
                math(EXPR scalar "(${scalar} << 6) | (${byte} & 63)")
            endforeach()
        endif()
        if(scalar LESS minimum)
            return()
        endif()
    else()
        set(width 4)
        if(encoding MATCHES "^UTF32")
            set(width 8)
        endif()
        if(available LESS width)
            return()
        endif()
        string(SUBSTRING "${window}" 0 ${width} unit)
        if(encoding MATCHES "LE$")
            string(REGEX MATCHALL ".." bytes "${unit}")
            list(REVERSE bytes)
            string(JOIN "" unit ${bytes})
        endif()
        math(EXPR scalar "0x${unit}")
        if(encoding MATCHES "^UTF16" AND scalar GREATER_EQUAL 55296 AND scalar LESS_EQUAL 56319)
            if(available LESS 8)
                return()
            endif()
            string(SUBSTRING "${window}" 4 4 low)
            if(encoding MATCHES "LE$")
                string(REGEX MATCHALL ".." bytes "${low}")
                list(REVERSE bytes)
                string(JOIN "" low ${bytes})
            endif()
            math(EXPR low "0x${low}")
            if(low LESS 56320 OR low GREATER 57343)
                return()
            endif()
            math(EXPR scalar "65536 + ((${scalar} - 55296) << 10) + ${low} - 56320")
            set(width 8)
        endif()
    endif()
    if(scalar GREATER 1114111 OR (scalar GREATER_EQUAL 55296 AND scalar LESS_EQUAL 57343))
        return()
    endif()
    set(${output} ${scalar} PARENT_SCOPE)
    set(${consumed} ${width} PARENT_SCOPE)
endfunction()

function(devour_linux_deb_hex_drive_path hex_variable output)
    set(${output} FALSE PARENT_SCOPE)
    set(hex "${${hex_variable}}")
    string(LENGTH "${hex}" hex_length)
    foreach(encoding IN ITEMS UTF8 UTF16LE UTF16BE UTF32LE UTF32BE)
        set(padding "")
        set(unit_width 2)
        if(encoding MATCHES "^UTF16")
            set(padding 00)
            set(unit_width 4)
        elseif(encoding MATCHES "^UTF32")
            set(padding 000000)
            set(unit_width 8)
        endif()
        foreach(prefix IN ITEMS 443a2f 443a5c 453a2f 453a5c 643a2f 643a5c 653a2f 653a5c)
            string(REGEX MATCHALL ".." bytes "${prefix}")
            set(encoded "")
            foreach(byte IN LISTS bytes)
                if(encoding MATCHES "BE$")
                    string(APPEND encoded "${padding}${byte}")
                else()
                    string(APPEND encoded "${byte}${padding}")
                endif()
            endforeach()
            string(FIND "${hex}" "${encoded}" position)
            if(position LESS 0)
                continue()
            endif()
            set(search "${hex}")
            set(base 0)
            string(LENGTH "${encoded}" prefix_length)
            while(NOT position LESS 0)
                math(EXPR alignment "${position} % 2")
                if(alignment EQUAL 0)
                    math(EXPR absolute "${base} + ${position}")
                    set(boundary TRUE)
                    if(absolute GREATER_EQUAL unit_width)
                        math(EXPR previous_offset "${absolute} - ${unit_width}")
                        devour_linux_deb_path_scalar(hex ${previous_offset} ${encoding} previous ignored)
                        if((previous GREATER_EQUAL 48 AND previous LESS_EQUAL 57) OR
                           (previous GREATER_EQUAL 65 AND previous LESS_EQUAL 90) OR
                           (previous GREATER_EQUAL 97 AND previous LESS_EQUAL 122))
                            # FILE:/ URI schemes and adjacent Go string-pool
                            # constants such as OPTIMISTE:/ are not drive paths.
                            set(boundary FALSE)
                        endif()
                    endif()
                    if(boundary AND encoding MATCHES "LE$" AND absolute GREATER_EQUAL 2)
                        # A narrow identifier followed by its NUL and a wide
                        # resource string can look like a wide drive path:
                        # "Node\0" + u":/resource" contains e\0:\0/\0. The
                        # drive byte still belongs to the narrow identifier.
                        # Inspect that byte boundary as well as the encoded
                        # scalar above; no file or library identity is exempt.
                        math(EXPR narrow_previous_offset "${absolute} - 2")
                        devour_linux_deb_path_scalar(hex ${narrow_previous_offset} UTF8 narrow_previous ignored)
                        if((narrow_previous GREATER_EQUAL 48 AND narrow_previous LESS_EQUAL 57) OR
                           (narrow_previous GREATER_EQUAL 65 AND narrow_previous LESS_EQUAL 90) OR
                           (narrow_previous GREATER_EQUAL 97 AND narrow_previous LESS_EQUAL 122))
                            set(boundary FALSE)
                        endif()
                    endif()
                    if(boundary)
                        math(EXPR offset "${absolute} + ${prefix_length}")
                        set(component_length 0)
                        while(TRUE)
                            if(offset EQUAL hex_length AND component_length GREATER 0)
                                set(${output} TRUE PARENT_SCOPE)
                                return()
                            endif()
                            devour_linux_deb_path_scalar(hex ${offset} ${encoding} scalar consumed)
                            # Require a complete Unicode component, rather than
                            # an opcode's printable first byte. Immediate NUL
                            # retains rejection of an actual drive-root C-string.
                            if(scalar EQUAL 0 OR (component_length GREATER 0 AND
                               (scalar EQUAL 47 OR scalar EQUAL 92 OR scalar EQUAL 34 OR
                                scalar EQUAL 58 OR scalar EQUAL 9 OR scalar EQUAL 10 OR scalar EQUAL 13)))
                                set(${output} TRUE PARENT_SCOPE)
                                return()
                            endif()
                            if(scalar EQUAL 47 OR scalar EQUAL 92)
                                # Repeated root separators are valid path text.
                            elseif(scalar GREATER_EQUAL 32 AND NOT scalar EQUAL 34 AND
                                   NOT scalar EQUAL 42 AND NOT scalar EQUAL 58 AND
                                   NOT scalar EQUAL 60 AND NOT scalar EQUAL 62 AND
                                   NOT scalar EQUAL 63 AND NOT scalar EQUAL 124)
                                math(EXPR component_length "${component_length} + 1")
                            else()
                                break()
                            endif()
                            math(EXPR offset "${offset} + ${consumed}")
                        endwhile()
                    endif()
                endif()
                # Keep subsequent searches byte-aligned, including when a HEX
                # substring accidentally matched at an odd nibble offset.
                math(EXPR advance "${position} + 2 - ${alignment}")
                math(EXPR base "${base} + ${advance}")
                string(SUBSTRING "${search}" ${advance} -1 search)
                string(FIND "${search}" "${encoded}" position)
            endwhile()
        endforeach()
    endforeach()
endfunction()

function(devour_linux_deb_elf_drive_path path output)
    file(READ "${path}" hex HEX)
    devour_linux_deb_hex_drive_path(hex has_drive_path)
    set(${output} "${has_drive_path}" PARENT_SCOPE)
endfunction()

function(devour_linux_deb_scan_build_paths path relative verified_qt output)
    set(${output} FALSE PARENT_SCOPE)
    devour_linux_deb_refuse_secret_path("${path}" "package code")
    devour_linux_is_elf("${path}" elf)
    file(READ "${path}" prefix LIMIT 2 HEX)
    if(NOT elf AND NOT prefix STREQUAL "2321" AND NOT path MATCHES
       "[.](sh|bash|py|ps1|cmake|qml|js|mjs)$")
        return()
    endif()
    file(STRINGS "${path}" contents)
    set(strict_contents "${contents}")
    if(verified_qt AND contents MATCHES "/home/qt/work(/|[ \t;]|$)")
        # This is a literal upstream CI prefix exception, never a /home wildcard.
        string(REPLACE "/home/qt/work/" "QT_UPSTREAM/" strict_contents "${strict_contents}")
        string(REGEX REPLACE "/home/qt/work([ \t;]|$)" "QT_UPSTREAM\\1"
            strict_contents "${strict_contents}")
        set(${output} TRUE PARENT_SCOPE)
    endif()
    if(elf)
        devour_linux_deb_elf_drive_path("${path}" has_drive_path)
        if(has_drive_path)
            message(FATAL_ERROR "Linux DEB contains a forbidden build path in ${relative}: Windows drive path")
        endif()
    else()
        # Scripts retain literal-prefix checks, including a bare drive root.
        # A list element ending in backslash would escape its list separator.
        foreach(drive IN ITEMS D E d e)
            string(FIND "${strict_contents}" "${drive}:\\" backward)
            string(FIND "${strict_contents}" "${drive}:/" forward)
            if(NOT backward LESS 0 OR NOT forward LESS 0)
                message(FATAL_ERROR "Linux DEB contains a forbidden build path in ${relative}: Windows drive path")
            endif()
        endforeach()
    endif()
    set(forbidden "/opt/devour" "/home/"
        "${DEVOUR_SOURCE_DIR}" "${build_root}"
        ${DEVOUR_LINUX_PACKAGE_BUILD_ROOTS})
    foreach(needle IN LISTS forbidden)
        if(needle STREQUAL "")
            continue()
        endif()
        string(FIND "${strict_contents}" "${needle}" position)
        if(NOT position LESS 0)
            message(FATAL_ERROR "Linux DEB contains a forbidden build path in ${relative}: ${needle}")
        endif()
    endforeach()
endfunction()
# END DEVOUR_LINUX_DEB_BUILD_PATH_POLICY

# Included by verify-unix-desktop.cmake after CPack has produced both the
# portable TGZ and native DEB. It intentionally performs no host installation.
if(NOT COMMAND devour_require_file)
    function(devour_require_file path description)
        if(NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
            message(FATAL_ERROR
                "${description} file does not exist: '${path}'")
        endif()
    endfunction()
endif()

foreach(required_context IN ITEMS
        DEVOUR_SOURCE_DIR build_root host_architecture)
    if(NOT DEFINED ${required_context} OR "${${required_context}}" STREQUAL "")
        message(FATAL_ERROR
            "Linux DEB audit requires ${required_context} from the caller")
    endif()
endforeach()

find_program(devour_dpkg_deb dpkg-deb REQUIRED)
find_program(devour_stat stat REQUIRED)

file(GLOB linux_deb_candidates
    LIST_DIRECTORIES FALSE
    "${build_root}/devour_*.deb")
list(LENGTH linux_deb_candidates linux_deb_count)
if(NOT linux_deb_count EQUAL 1)
    message(FATAL_ERROR
        "Expected one devour DEB in '${build_root}', found "
        "${linux_deb_count}: ${linux_deb_candidates}")
endif()
list(GET linux_deb_candidates 0 linux_deb_package_path)

set(cpack_config "${build_root}/CPackConfig.cmake")
devour_require_file("${cpack_config}" "generated CPack configuration")
file(READ "${cpack_config}" cpack_config_contents)
string(REGEX MATCH
    "set\\(CPACK_PACKAGE_VERSION \"([^\"]+)\"\\)"
    cpack_version_match "${cpack_config_contents}")
if(NOT cpack_version_match)
    message(FATAL_ERROR "Generated CPack configuration has no package version")
endif()
set(expected_deb_version "${CMAKE_MATCH_1}-1")

function(devour_read_deb_field field output_variable)
    execute_process(
        COMMAND "${devour_dpkg_deb}" --field
            "${linux_deb_package_path}" "${field}"
        RESULT_VARIABLE field_result
        OUTPUT_VARIABLE field_value
        ERROR_VARIABLE field_error
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ENCODING UTF-8)
    if(NOT field_result EQUAL 0 OR field_value STREQUAL "")
        message(FATAL_ERROR
            "Unable to read DEB field ${field}: ${field_error}")
    endif()
    string(STRIP "${field_value}" field_value)
    set(${output_variable} "${field_value}" PARENT_SCOPE)
endfunction()

devour_read_deb_field(Package deb_package_name)
devour_read_deb_field(Version deb_package_version)
devour_read_deb_field(Architecture deb_package_architecture)
devour_read_deb_field(Section deb_package_section)
devour_read_deb_field(Priority deb_package_priority)
devour_read_deb_field(Maintainer deb_package_maintainer)
devour_read_deb_field(Homepage deb_package_homepage)
devour_read_deb_field(Depends deb_package_depends)

if(host_architecture MATCHES "^(x86_64|amd64|AMD64)$")
    set(expected_deb_architecture "amd64")
elseif(host_architecture MATCHES "^(aarch64|arm64|ARM64)$")
    set(expected_deb_architecture "arm64")
else()
    message(FATAL_ERROR
        "Unsupported Linux DEB host architecture '${host_architecture}'")
endif()

if(NOT deb_package_name STREQUAL "devour" OR
   NOT deb_package_version STREQUAL expected_deb_version OR
   NOT deb_package_architecture STREQUAL expected_deb_architecture OR
   NOT deb_package_section STREQUAL "net" OR
   NOT deb_package_priority STREQUAL "optional" OR
   NOT deb_package_maintainer STREQUAL
       "Devour Release Engineering <release@devour.invalid>" OR
   NOT deb_package_homepage STREQUAL "https://devour.invalid")
    message(FATAL_ERROR
        "Linux DEB identity mismatch: Package='${deb_package_name}', "
        "Version='${deb_package_version}', "
        "Architecture='${deb_package_architecture}', "
        "Section='${deb_package_section}', "
        "Priority='${deb_package_priority}', "
        "Maintainer='${deb_package_maintainer}', "
        "Homepage='${deb_package_homepage}'")
endif()

include("${DEVOUR_SOURCE_DIR}/cmake/LinuxDebDependencies.cmake")
devour_validate_linux_deb_dependencies("${deb_package_depends}")

execute_process(
    COMMAND "${devour_dpkg_deb}" --contents "${linux_deb_package_path}"
    RESULT_VARIABLE deb_contents_result
    OUTPUT_VARIABLE deb_contents
    ERROR_VARIABLE deb_contents_error
    ENCODING UTF-8)
if(NOT deb_contents_result EQUAL 0)
    message(FATAL_ERROR "Unable to list Linux DEB: ${deb_contents_error}")
endif()
foreach(required_payload IN ITEMS
        "./usr/bin/Devour"
        "./usr/lib/devour/libQt6Core.so.6"
        "./usr/lib/devour/plugins/platforms/libqoffscreen.so"
        "./usr/lib/devour/plugins/platforms/libqxcb.so"
        "./usr/lib/devour/plugins/platforms/libqwayland.so"
        "./usr/lib/devour/plugins/tls/libqopensslbackend.so"
        "./usr/lib/devour/libssl.so.3"
        "./usr/lib/devour/libcrypto.so.3"
        "./usr/lib/devour/libnftables.so.1"
        "./usr/share/devour/runtime-closure.tsv"
        "./usr/lib/devour/qml/QtQuick/Controls/Basic/qmldir"
        "./usr/libexec/devour-vpn-agent"
        "./usr/lib/systemd/system/devour-vpn-agent.service"
        "./usr/share/applications/app.devour.client.desktop"
        "./usr/share/dbus-1/system.d/app.devour.client.Agent1.conf"
        "./usr/share/dbus-1/system-services/app.devour.client.Agent1.service"
        "./usr/share/polkit-1/actions/app.devour.client.agent.policy")
    string(FIND "${deb_contents}" " ${required_payload}"
        required_payload_index)
    if(required_payload_index LESS 0)
        message(FATAL_ERROR "Linux DEB is missing '${required_payload}'")
    endif()
endforeach()
foreach(forbidden_payload IN ITEMS
        "/symbols/" "[.]debug$" "[.]dSYM/"
        "/plugins/imageformats/libqtiff[.]so"
        "/plugins/platformthemes/libqgtk3[.]so"
        "/plugins/qmltooling/" "/qml/QtTest/"
        "/qml/QtQuickTest/"
        "[.]/usr/bin/qt(6)?[.]conf([ \n]|$)"
        "[.]/usr/(plugins|qml)/"
        "[.]/usr/lib/[^/ \n]+[.]so")
    if(deb_contents MATCHES "${forbidden_payload}")
        message(FATAL_ERROR
            "Linux DEB contains forbidden payload '${forbidden_payload}'")
    endif()
endforeach()

set(deb_audit_root "${build_root}/deb-package-audit")
set(deb_control_root "${build_root}/deb-control-audit")
file(REMOVE_RECURSE "${deb_audit_root}" "${deb_control_root}")
file(MAKE_DIRECTORY "${deb_audit_root}" "${deb_control_root}")
execute_process(
    COMMAND "${devour_dpkg_deb}" --extract
        "${linux_deb_package_path}" "${deb_audit_root}"
    RESULT_VARIABLE deb_extract_result
    ERROR_VARIABLE deb_extract_error
    ENCODING UTF-8)
if(NOT deb_extract_result EQUAL 0)
    message(FATAL_ERROR "Linux DEB payload extraction failed: ${deb_extract_error}")
endif()
execute_process(
    COMMAND "${devour_dpkg_deb}" --control
        "${linux_deb_package_path}" "${deb_control_root}"
    RESULT_VARIABLE deb_control_result
    ERROR_VARIABLE deb_control_error
    ENCODING UTF-8)
if(NOT deb_control_result EQUAL 0)
    message(FATAL_ERROR "Linux DEB control extraction failed: ${deb_control_error}")
endif()

# Inspect the actual extracted ELF graph, without executing package code.
# The build-time closure helper and this audit share only the owner allowlist;
# missing/outside-package dependencies in the final DEB are independently fatal.
include("${DEVOUR_SOURCE_DIR}/cmake/LinuxRuntimeClosure.cmake")
set(deb_prefix "${deb_audit_root}/usr")
set(deb_library_dir "${deb_prefix}/lib/devour")
devour_linux_runtime_inventory("${deb_prefix}" "${deb_library_dir}" deb_libraries deb_modules)
file(GET_RUNTIME_DEPENDENCIES
    EXECUTABLES "${deb_prefix}/bin/Devour" "${deb_prefix}/libexec/devour-vpn-agent"
    LIBRARIES ${deb_libraries} MODULES ${deb_modules}
    DIRECTORIES "${deb_library_dir}"
    RESOLVED_DEPENDENCIES_VAR deb_resolved
    UNRESOLVED_DEPENDENCIES_VAR deb_unresolved
    CONFLICTING_DEPENDENCIES_PREFIX deb_conflicts)
if(deb_unresolved OR deb_conflicts_FILENAMES)
    message(FATAL_ERROR "Linux DEB runtime closure is incomplete/conflicting: ${deb_unresolved}; ${deb_conflicts_FILENAMES}")
endif()
foreach(dependency IN LISTS deb_resolved)
    file(REAL_PATH "${dependency}" resolved)
    cmake_path(IS_PREFIX deb_prefix "${resolved}" NORMALIZE inside)
    if(NOT inside)
        get_filename_component(soname "${dependency}" NAME)
        devour_linux_system_soname("${soname}" allowed_system)
        if(NOT allowed_system)
            message(FATAL_ERROR "Linux DEB uses an unbundled non-policy runtime: ${dependency}")
        endif()
    endif()
endforeach()
find_program(devour_readelf readelf REQUIRED)
file(GLOB_RECURSE deb_files LIST_DIRECTORIES FALSE "${deb_audit_root}/*")
devour_linux_deb_verified_qt_files("${deb_audit_root}" verified_official_qt_files)
set(qt_upstream_path_report "path\tdeployed_sha256\tclassification\tprefix\n")
set(qt_upstream_path_count 0)
foreach(path IN LISTS deb_files)
    if(IS_SYMLINK "${path}")
        continue()
    endif()
    file(RELATIVE_PATH relative "${deb_audit_root}" "${path}")
    set(verified_qt FALSE)
    if(relative IN_LIST verified_official_qt_files)
        set(verified_qt TRUE)
    endif()
    devour_linux_deb_scan_build_paths("${path}" "${relative}" "${verified_qt}" qt_upstream_paths)
    if(qt_upstream_paths)
        file(SHA256 "${path}" sha)
        string(APPEND qt_upstream_path_report
            "${relative}\t${sha}\tINFORMATIONAL_VERIFIED_OFFICIAL_QT\t/home/qt/work\n")
        math(EXPR qt_upstream_path_count "${qt_upstream_path_count} + 1")
    endif()
    devour_linux_is_elf("${path}" elf)
    if(NOT elf)
        continue()
    endif()
    execute_process(COMMAND "${devour_readelf}" -W --version-info "${path}"
        RESULT_VARIABLE result OUTPUT_VARIABLE versions ERROR_VARIABLE error)
    if(NOT result EQUAL 0)
        message(FATAL_ERROR "Linux DEB ELF version audit failed: ${path}: ${error}")
    endif()
    string(FIND "${versions}" "Version needs section" needs_position)
    if(NOT needs_position LESS 0)
        string(SUBSTRING "${versions}" ${needs_position} -1 needs)
        string(REGEX MATCHALL "Name: GLIBC_[A-Za-z0-9_.]+" imports "${needs}")
        foreach(import IN LISTS imports)
            string(REPLACE "Name: GLIBC_" "" glibc "${import}")
            if(NOT glibc MATCHES "^[0-9]+([.][0-9]+)+$" OR glibc VERSION_GREATER "2.35")
                message(FATAL_ERROR "Linux DEB exceeds the glibc 2.35 floor: ${path}: ${import}")
            endif()
        endforeach()
    endif()
endforeach()
file(WRITE "${build_root}/linux-deb-upstream-qt-paths.tsv" "${qt_upstream_path_report}")
message(STATUS "Linux DEB build paths: strict own code PASS; ${qt_upstream_path_count} verified official Qt files contain informational upstream /home/qt/work paths")
file(STRINGS "${deb_prefix}/share/devour/runtime-closure.tsv" runtime_receipts)
list(POP_FRONT runtime_receipts receipt_header)
if(NOT receipt_header STREQUAL "soname\tsource_sha256\tdeployed_sha256\torigin")
    message(FATAL_ERROR "Linux DEB runtime closure receipt has an invalid header")
endif()
set(pinned_tls_names)
set(receipt_sonames)
foreach(receipt IN LISTS runtime_receipts)
    if(receipt MATCHES "^([^\t]+)\t([0-9A-Fa-f]+)\t([0-9a-f]+)\t(.+)$")
        set(soname "${CMAKE_MATCH_1}")
        set(source_sha "${CMAKE_MATCH_2}")
        set(expected_sha "${CMAKE_MATCH_3}")
        set(origin "${CMAKE_MATCH_4}")
        if(soname IN_LIST receipt_sonames)
            message(FATAL_ERROR "Linux DEB runtime receipt repeats ${soname}")
        endif()
        list(APPEND receipt_sonames "${soname}")
        if(soname MATCHES "/|[\\\\]" OR NOT soname MATCHES "^lib[A-Za-z0-9+_.-]+[.]so([.][A-Za-z0-9.]+)?$")
            message(FATAL_ERROR "Linux DEB runtime receipt has an unsafe SONAME")
        endif()
        string(LENGTH "${source_sha}" source_length)
        string(LENGTH "${expected_sha}" deployed_length)
        if(NOT source_length EQUAL 64 OR NOT deployed_length EQUAL 64)
            message(FATAL_ERROR "Linux DEB runtime receipt has an invalid SHA256: ${soname}")
        endif()
        file(SHA256 "${deb_library_dir}/${soname}" actual_sha)
        if(NOT actual_sha STREQUAL expected_sha)
            message(FATAL_ERROR "Linux DEB runtime receipt does not match deployed bytes: ${soname}")
        endif()
        if(origin STREQUAL "PINNED_OPENSSL_3.6.3")
            list(APPEND pinned_tls_names "${soname}")
        endif()
    else()
        message(FATAL_ERROR "Linux DEB runtime receipt contains a malformed row")
    endif()
endforeach()
list(SORT pinned_tls_names)
if(NOT pinned_tls_names STREQUAL "libcrypto.so.3;libssl.so.3")
    message(FATAL_ERROR "Linux DEB lacks exactly bound OpenSSL 3.6.3 dlopen runtime receipts")
endif()

foreach(control_script IN ITEMS postinst prerm postrm)
    set(control_path "${deb_control_root}/${control_script}")
    devour_require_file("${control_path}"
        "Linux DEB ${control_script} maintainer script")
    devour_linux_deb_scan_build_paths("${control_path}" "DEBIAN/${control_script}" FALSE ignored)
    execute_process(
        COMMAND "${devour_stat}" -c %a "${control_path}"
        RESULT_VARIABLE stat_result
        OUTPUT_VARIABLE control_mode
        ERROR_VARIABLE stat_error
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ENCODING UTF-8)
    if(NOT stat_result EQUAL 0 OR NOT control_mode STREQUAL "755")
        message(FATAL_ERROR
            "Linux DEB ${control_script} mode is '${control_mode}', expected "
            "755: ${stat_error}")
    endif()
    file(READ "${control_path}" control_contents)
    string(FIND "${control_contents}" "#!/bin/sh\nset -e\n"
        control_header_index)
    if(NOT control_header_index EQUAL 0)
        message(FATAL_ERROR
            "Linux DEB ${control_script} is not a fail-fast POSIX script")
    endif()
endforeach()

file(READ "${deb_control_root}/postinst" postinst_contents)
foreach(required_postinst IN ITEMS
        "deb-systemd-helper unmask"
        "deb-systemd-helper --quiet was-enabled"
        "deb-systemd-helper enable"
        "deb-systemd-helper update-state"
        "systemctl --system daemon-reload"
        "deb-systemd-invoke restart"
        "deb-systemd-invoke start")
    if(NOT postinst_contents MATCHES "${required_postinst}")
        message(FATAL_ERROR
            "Linux DEB postinst lost '${required_postinst}'")
    endif()
endforeach()
file(READ "${deb_control_root}/prerm" prerm_contents)
if(NOT prerm_contents MATCHES "deb-systemd-invoke stop")
    message(FATAL_ERROR "Linux DEB prerm lost fail-closed service stop")
endif()
file(READ "${deb_control_root}/postrm" postrm_contents)
foreach(required_postrm IN ITEMS
        "deb-systemd-helper purge"
        "rm -rf -- /var/lib/devour-vpn"
        "systemctl --system daemon-reload")
    if(NOT postrm_contents MATCHES "${required_postrm}")
        message(FATAL_ERROR "Linux DEB postrm lost '${required_postrm}'")
    endif()
endforeach()

set(deb_desktop_file
    "${deb_audit_root}/usr/share/applications/app.devour.client.desktop")
devour_require_file("${deb_desktop_file}" "Linux desktop integration")
file(READ "${deb_desktop_file}" desktop_contents)
foreach(required_desktop_field IN ITEMS
        "[Desktop Entry]" "Type=Application" "Exec=Devour"
        "TryExec=Devour" "Icon=network-vpn" "Terminal=false"
        "Categories=Network;Security;")
    string(FIND "${desktop_contents}" "${required_desktop_field}"
        desktop_field_index)
    if(desktop_field_index LESS 0)
        message(FATAL_ERROR
            "Linux desktop integration lost '${required_desktop_field}'")
    endif()
endforeach()

if(DEVOUR_PRODUCTION_RUNTIME)
    set(deb_agent "${deb_audit_root}/usr/libexec/devour-vpn-agent")
    devour_require_file("${deb_agent}" "Linux DEB privileged agent")
    file(SHA256 "${deb_agent}" deb_agent_sha256)
    string(TOLOWER "${DEVOUR_LINUX_AGENT_EXPECTED_SHA256}"
        expected_deb_agent_sha256)
    if(NOT deb_agent_sha256 STREQUAL expected_deb_agent_sha256)
        message(FATAL_ERROR
            "Linux DEB privileged-agent SHA-256 '${deb_agent_sha256}' does "
            "not match '${expected_deb_agent_sha256}'")
    endif()
endif()

file(SIZE "${linux_deb_package_path}" linux_deb_package_size)
file(SHA256 "${linux_deb_package_path}" linux_deb_package_sha256)
get_filename_component(linux_deb_package_name
    "${linux_deb_package_path}" NAME)
set(linux_deb_checksum_path "${linux_deb_package_path}.sha256")
file(WRITE "${linux_deb_checksum_path}"
    "${linux_deb_package_sha256}  ${linux_deb_package_name}\n")
string(CONCAT linux_deb_summary
    "; DEB ${linux_deb_package_path}; ${linux_deb_package_size} bytes; "
    "SHA-256 ${linux_deb_package_sha256}")
message(STATUS
    "Linux DEB audit passed: ${linux_deb_package_path}; "
    "${linux_deb_package_size} bytes; SHA-256 ${linux_deb_package_sha256}")
