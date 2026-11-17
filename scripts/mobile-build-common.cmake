cmake_minimum_required(VERSION 3.25)

set(DEVOUR_PINNED_QT_VERSION "6.11.0")

function(devour_require_directory variable description)
    if(NOT DEFINED ${variable} OR "${${variable}}" STREQUAL "")
        message(FATAL_ERROR "${description} must be supplied as -D${variable}=<path>")
    endif()
    if(NOT IS_ABSOLUTE "${${variable}}")
        message(FATAL_ERROR "${description} must be an absolute path: '${${variable}}'")
    endif()
    if(NOT IS_DIRECTORY "${${variable}}")
        message(FATAL_ERROR "${description} directory does not exist: '${${variable}}'")
    endif()
    file(REAL_PATH "${${variable}}" resolved)
    set(${variable} "${resolved}" PARENT_SCOPE)
endfunction()

function(devour_require_file path description)
    if(NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
        message(FATAL_ERROR "${description} file does not exist: '${path}'")
    endif()
endfunction()

function(devour_qt_version qt_root output_variable)
    set(version_file
        "${qt_root}/lib/cmake/Qt6/Qt6ConfigVersionImpl.cmake")
    devour_require_file("${version_file}" "Qt package-version metadata")
    file(READ "${version_file}" version_contents)
    string(
        REGEX MATCH
        "set\\(PACKAGE_VERSION[ \t]+\"([0-9]+\\.[0-9]+\\.[0-9]+)\"\\)"
        version_match
        "${version_contents}"
    )
    if(NOT version_match)
        message(FATAL_ERROR "Unable to read Qt version from '${version_file}'")
    endif()
    set(${output_variable} "${CMAKE_MATCH_1}" PARENT_SCOPE)
endfunction()

function(devour_prepare_mobile_toolchains output_qt_cmake)
    devour_require_directory(DEVOUR_QT_TARGET_ROOT "Target Qt root")
    devour_require_directory(DEVOUR_QT_HOST_ROOT "Host Qt root")
    devour_require_directory(DEVOUR_VCPKG_ROOT "vcpkg root")

    set(qt_toolchain
        "${DEVOUR_QT_TARGET_ROOT}/lib/cmake/Qt6/qt.toolchain.cmake")
    devour_require_file("${qt_toolchain}" "Target Qt toolchain")
    file(READ "${qt_toolchain}" qt_toolchain_contents)
    if(NOT qt_toolchain_contents MATCHES "QT_USE_VCPKG" OR
       NOT qt_toolchain_contents MATCHES "VCPKG_CHAINLOAD_TOOLCHAIN_FILE")
        message(
            FATAL_ERROR
            "Target Qt toolchain does not support the pinned Qt/vcpkg "
            "cross-toolchain composition"
        )
    endif()
    devour_require_file(
        "${DEVOUR_VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake"
        "vcpkg CMake integration"
    )
    devour_require_file(
        "${DEVOUR_VCPKG_ROOT}/.vcpkg-root"
        "vcpkg root marker"
    )

    devour_qt_version("${DEVOUR_QT_TARGET_ROOT}" target_qt_version)
    devour_qt_version("${DEVOUR_QT_HOST_ROOT}" host_qt_version)
    if(NOT target_qt_version STREQUAL DEVOUR_PINNED_QT_VERSION)
        message(
            FATAL_ERROR
            "Target Qt ${target_qt_version} does not match pinned Qt "
            "${DEVOUR_PINNED_QT_VERSION}"
        )
    endif()
    if(NOT host_qt_version STREQUAL target_qt_version)
        message(
            FATAL_ERROR
            "Host Qt ${host_qt_version} does not match target Qt ${target_qt_version}"
        )
    endif()

    if(WIN32)
        set(qt_cmake_candidates
            "${DEVOUR_QT_TARGET_ROOT}/bin/qt-cmake.bat"
            "${DEVOUR_QT_TARGET_ROOT}/bin/qt-cmake.cmd"
            "${DEVOUR_QT_TARGET_ROOT}/bin/qt-cmake.exe"
        )
    else()
        set(qt_cmake_candidates
            "${DEVOUR_QT_TARGET_ROOT}/bin/qt-cmake"
        )
    endif()
    set(qt_cmake "")
    foreach(candidate IN LISTS qt_cmake_candidates)
        if(EXISTS "${candidate}" AND NOT IS_DIRECTORY "${candidate}")
            set(qt_cmake "${candidate}")
            break()
        endif()
    endforeach()
    if(qt_cmake STREQUAL "")
        message(
            FATAL_ERROR
            "Target Qt does not contain an executable qt-cmake wrapper under "
            "'${DEVOUR_QT_TARGET_ROOT}/bin'"
        )
    endif()

    set(ENV{QT_HOST_ROOT} "${DEVOUR_QT_HOST_ROOT}")
    set(ENV{VCPKG_ROOT} "${DEVOUR_VCPKG_ROOT}")
    set(${output_qt_cmake} "${qt_cmake}" PARENT_SCOPE)
    set(DEVOUR_QT_TARGET_ROOT "${DEVOUR_QT_TARGET_ROOT}" PARENT_SCOPE)
    set(DEVOUR_QT_HOST_ROOT "${DEVOUR_QT_HOST_ROOT}" PARENT_SCOPE)
    set(DEVOUR_VCPKG_ROOT "${DEVOUR_VCPKG_ROOT}" PARENT_SCOPE)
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

function(devour_append_production_client_configuration command_variable)
    set(command "${${command_variable}}")
    if(NOT DEFINED DEVOUR_PRODUCTION_RUNTIME OR
       NOT DEVOUR_PRODUCTION_RUNTIME)
        set(${command_variable} "${command}" PARENT_SCOPE)
        return()
    endif()

    foreach(required_value IN ITEMS
            DEVOUR_MANIFEST_SIGNING_KEY_ID
            DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX)
        if(NOT DEFINED ${required_value} OR
           "${${required_value}}" STREQUAL "")
            message(FATAL_ERROR
                "Production mobile verification requires -D${required_value}=<value>")
        endif()
    endforeach()
    list(APPEND command
        "-DDEVOUR_ENABLE_DEMO_MODE=OFF"
        "-DDEVOUR_ENABLE_CLIENT_LIFECYCLE=ON"
        "-DDEVOUR_REQUIRE_PRODUCTION_RUNTIME=ON")
    include("${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../cmake/ClientSigningTrust.cmake")
    devour_append_signing_trust_configuration(command)
    if(DEFINED DEVOUR_CLIENT_API_CA_PEM_FILE AND
       NOT DEVOUR_CLIENT_API_CA_PEM_FILE STREQUAL "")
        devour_require_file("${DEVOUR_CLIENT_API_CA_PEM_FILE}"
            "Client API CA certificate")
        list(APPEND command
            "-DDEVOUR_CLIENT_API_CA_PEM_FILE=${DEVOUR_CLIENT_API_CA_PEM_FILE}")
    endif()
    set(${command_variable} "${command}" PARENT_SCOPE)
endfunction()
