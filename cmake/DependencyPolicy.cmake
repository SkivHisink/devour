set(DEVOUR_REVIEWED_VCPKG_TARGET_TRIPLETS_windows
    x64-windows-static
    x64-windows-static-md)
set(DEVOUR_REVIEWED_VCPKG_TARGET_TRIPLETS_linux
    x64-linux
    arm64-linux)
set(DEVOUR_REVIEWED_VCPKG_TARGET_TRIPLETS_macos
    arm64-osx
    x64-osx)
set(DEVOUR_REVIEWED_VCPKG_TARGET_TRIPLETS_android
    arm64-android
    x64-android)
set(DEVOUR_REVIEWED_VCPKG_TARGET_TRIPLETS_ios
    arm64-ios
    x64-ios)

set(DEVOUR_REVIEWED_VCPKG_HOST_TRIPLETS_Windows
    x64-windows
    arm64-windows)
set(DEVOUR_REVIEWED_VCPKG_HOST_TRIPLETS_Linux
    x64-linux
    arm64-linux)
set(DEVOUR_REVIEWED_VCPKG_HOST_TRIPLETS_Darwin
    arm64-osx
    x64-osx)

function(devour_dependency_policy_require_list_member
         value list_variable label)
    if(NOT DEFINED ${list_variable})
        message(FATAL_ERROR
            "No reviewed ${label} list exists for this platform")
    endif()

    set(reviewed_values ${${list_variable}})
    list(FIND reviewed_values "${value}" reviewed_index)
    if(reviewed_index EQUAL -1)
        list(JOIN reviewed_values ", " reviewed_display)
        message(FATAL_ERROR
            "${label} '${value}' is not reviewed; expected one of: ${reviewed_display}")
    endif()
endfunction()

function(devour_enforce_dependency_policy manifest_root)
    if(DEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS)
        if(NOT DEVOUR_BUILD_TESTS)
            message(FATAL_ERROR
                "Unpinned dependencies are allowed only for a local build with tests enabled")
        endif()

        if(CMAKE_CONFIGURATION_TYPES)
            set(local_configurations ${CMAKE_CONFIGURATION_TYPES})
            list(FIND local_configurations Release release_index)
            if(NOT release_index EQUAL -1)
                message(FATAL_ERROR
                    "Unpinned local dependencies must not expose a Release configuration")
            endif()
        elseif(CMAKE_BUILD_TYPE STREQUAL "Release")
            message(FATAL_ERROR
                "Unpinned local dependencies must not be used for a Release build")
        endif()
        return()
    endif()

    if(NOT VCPKG_MANIFEST_MODE)
        message(FATAL_ERROR
            "Acceptance and Release builds require vcpkg manifest mode")
    endif()
    foreach(required_variable IN ITEMS
            VCPKG_MANIFEST_DIR
            VCPKG_INSTALLED_DIR
            VCPKG_TARGET_TRIPLET
            VCPKG_HOST_TRIPLET)
        if(NOT DEFINED ${required_variable} OR
           "${${required_variable}}" STREQUAL "")
            message(FATAL_ERROR
                "Pinned dependency policy requires ${required_variable}")
        endif()
    endforeach()

    file(REAL_PATH "${manifest_root}" expected_manifest_root)
    file(REAL_PATH "${VCPKG_MANIFEST_DIR}" actual_manifest_root)
    if(WIN32)
        string(TOLOWER "${expected_manifest_root}" expected_manifest_root)
        string(TOLOWER "${actual_manifest_root}" actual_manifest_root)
    endif()
    if(NOT actual_manifest_root STREQUAL expected_manifest_root)
        message(FATAL_ERROR
            "vcpkg manifest root '${VCPKG_MANIFEST_DIR}' does not match project root '${manifest_root}'")
    endif()

    set(target_list_variable
        "DEVOUR_REVIEWED_VCPKG_TARGET_TRIPLETS_${DEVOUR_TARGET_PLATFORM}")
    devour_dependency_policy_require_list_member(
        "${VCPKG_TARGET_TRIPLET}"
        "${target_list_variable}"
        "vcpkg target triplet")

    set(host_list_variable
        "DEVOUR_REVIEWED_VCPKG_HOST_TRIPLETS_${CMAKE_HOST_SYSTEM_NAME}")
    devour_dependency_policy_require_list_member(
        "${VCPKG_HOST_TRIPLET}"
        "${host_list_variable}"
        "vcpkg host triplet")
endfunction()

function(devour_require_resolved_dependency_from_vcpkg
         dependency_name candidate_path)
    if(DEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS)
        return()
    endif()
    if(candidate_path STREQUAL "")
        message(FATAL_ERROR
            "${dependency_name} did not expose a resolved package path")
    endif()

    set(target_root
        "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}")
    file(REAL_PATH "${target_root}" resolved_target_root)
    file(REAL_PATH "${candidate_path}" resolved_candidate_path)
    cmake_path(NORMAL_PATH resolved_target_root)
    cmake_path(NORMAL_PATH resolved_candidate_path)
    if(WIN32)
        string(TOLOWER "${resolved_target_root}" resolved_target_root)
        string(TOLOWER "${resolved_candidate_path}" resolved_candidate_path)
    endif()

    set(target_prefix "${resolved_target_root}/")
    set(candidate_with_separator "${resolved_candidate_path}/")
    string(FIND "${candidate_with_separator}" "${target_prefix}"
        target_prefix_index)
    if(NOT target_prefix_index EQUAL 0)
        message(FATAL_ERROR
            "${dependency_name} resolved outside the reviewed vcpkg target root: '${candidate_path}'")
    endif()
endfunction()
