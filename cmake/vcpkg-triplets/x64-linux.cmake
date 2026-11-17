# Keep the reviewed triplet name and static-library ABI. Only libssh2 needs
# this compiler mapping: OpenSSL records compiler flags in its build-info API,
# so passing physical build roots to that port would create a new path leak.
set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_CMAKE_SYSTEM_NAME Linux)

if(PORT STREQUAL "libssh2")
    if(DEFINED VCPKG_ROOT_DIR AND NOT VCPKG_ROOT_DIR STREQUAL "")
        set(devour_vcpkg_physical_root "${VCPKG_ROOT_DIR}")
    elseif(DEFINED ENV{VCPKG_ROOT} AND NOT "$ENV{VCPKG_ROOT}" STREQUAL "")
        set(devour_vcpkg_physical_root "$ENV{VCPKG_ROOT}")
    else()
        message(FATAL_ERROR "Linux libssh2 source mapping requires the actual VCPKG_ROOT")
    endif()
    file(REAL_PATH "${devour_vcpkg_physical_root}" devour_vcpkg_physical_root)
    if(NOT IS_DIRECTORY "${devour_vcpkg_physical_root}" OR
       devour_vcpkg_physical_root MATCHES "[ \t;=]")
        message(FATAL_ERROR "Linux libssh2 source mapping requires a safe existing vcpkg root")
    endif()
    string(APPEND VCPKG_C_FLAGS " -ffile-prefix-map=${devour_vcpkg_physical_root}=./vcpkg")
    string(APPEND VCPKG_CXX_FLAGS " -ffile-prefix-map=${devour_vcpkg_physical_root}=./vcpkg")
endif()
