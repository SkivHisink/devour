include_guard(GLOBAL)

# Called before project(), so the overlay exists before vcpkg's toolchain starts
# manifest installation. Its recipe variables stay local to this function.
function(devour_prepare_linux_release_vcpkg_overlay)
    if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux" OR
       NOT CMAKE_BUILD_TYPE STREQUAL "Release" OR
       NOT DEVOUR_EXPECTED_TARGET_PLATFORM STREQUAL "linux" OR
       NOT VCPKG_TARGET_TRIPLET STREQUAL "x64-linux")
        message(FATAL_ERROR "DEVOUR_LINUX_RELEASE_VCPKG_OVERLAY requires the native Linux x64 Release profile")
    endif()
    if(DEFINED ENV{VCPKG_ROOT} AND NOT "$ENV{VCPKG_ROOT}" STREQUAL "")
        set(DEVOUR_VCPKG_ROOT "$ENV{VCPKG_ROOT}")
    elseif(DEFINED CMAKE_TOOLCHAIN_FILE AND NOT CMAKE_TOOLCHAIN_FILE STREQUAL "")
        get_filename_component(toolchain_directory "${CMAKE_TOOLCHAIN_FILE}" ABSOLUTE BASE_DIR "${CMAKE_SOURCE_DIR}")
        get_filename_component(toolchain_directory "${toolchain_directory}" DIRECTORY)
        file(REAL_PATH "${toolchain_directory}/../.." DEVOUR_VCPKG_ROOT)
    else()
        message(FATAL_ERROR "Linux release overlay requires the existing vcpkg toolchain/root")
    endif()
    file(REAL_PATH "${DEVOUR_VCPKG_ROOT}" DEVOUR_VCPKG_ROOT)
    file(REAL_PATH "${CMAKE_TOOLCHAIN_FILE}" configured_toolchain BASE_DIRECTORY "${CMAKE_SOURCE_DIR}")
    file(REAL_PATH "${DEVOUR_VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake" expected_toolchain)
    if(NOT EXISTS "${configured_toolchain}" OR NOT configured_toolchain STREQUAL expected_toolchain)
        message(FATAL_ERROR "Linux release overlay vcpkg root must match CMAKE_TOOLCHAIN_FILE")
    endif()
    file(REAL_PATH "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../.." recipe_snapshot_root)
    set(expected_triplets "${recipe_snapshot_root}/cmake/vcpkg-triplets")
    set(expected_ports "${recipe_snapshot_root}/out/vcpkg-linux-release-overlay")
    foreach(kind IN ITEMS TRIPLETS PORTS)
        string(TOLOWER "${kind}" lower_kind)
        if(DEFINED VCPKG_OVERLAY_${kind} AND NOT VCPKG_OVERLAY_${kind} STREQUAL "" AND
           NOT VCPKG_OVERLAY_${kind} STREQUAL expected_${lower_kind})
            message(FATAL_ERROR "Linux release overlay refuses to replace a different VCPKG_OVERLAY_${kind}")
        endif()
        set(VCPKG_OVERLAY_${kind} "${expected_${lower_kind}}" CACHE STRING "Reviewed Devour Linux release overlay ${lower_kind}")
    endforeach()
    include("${CMAKE_CURRENT_FUNCTION_LIST_DIR}/PrepareLinuxReleaseOverlay.cmake")
endfunction()
