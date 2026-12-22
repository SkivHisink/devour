# The installer loads this pinned managed helper; it never invokes csc/Add-Type
# on an owner's machine. The desktop package installs the two outputs together.
if(WIN32)
    find_program(DEVOUR_INSTALLER_CSC NAMES csc.exe
        PATHS "$ENV{WINDIR}/Microsoft.NET/Framework64/v4.0.30319"
              "$ENV{WINDIR}/Microsoft.NET/Framework/v4.0.30319"
        NO_DEFAULT_PATH REQUIRED)
    set(DEVOUR_INSTALLER_NATIVE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/installer-native")
    set(DEVOUR_INSTALLER_NATIVE_DLL "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}/DevourInstallerNative.dll")
    set(DEVOUR_INSTALLER_NATIVE_LOADER "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}/devour-installer-native.ps1")
    set(DEVOUR_NATIVE_ENTRYPOINT_TEST "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}/DevourNativeEntryPointsTests.exe")
    file(TO_NATIVE_PATH "${DEVOUR_NATIVE_ENTRYPOINT_TEST}" _entrypoint_test_exe)
    file(TO_NATIVE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/WindowsNativeEntryPointsTests.cs" _entrypoint_test_source)
    add_custom_command(OUTPUT "${DEVOUR_NATIVE_ENTRYPOINT_TEST}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}"
        COMMAND "${DEVOUR_INSTALLER_CSC}" /nologo /target:exe /platform:x64 /optimize+
            "/out:${_entrypoint_test_exe}" /reference:System.dll /reference:System.Core.dll "${_entrypoint_test_source}"
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/WindowsNativeEntryPointsTests.cs" VERBATIM)
    set(_devour_installer_native_sources)
    set(_devour_installer_native_csc_sources)
    foreach(_unit PrivilegedPathNative LongPath ServiceStatusReadOnly InstallLogNative IndividualUserNative InstallerProcess SignInCleanupNative)
        list(APPEND _devour_installer_native_sources "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/installer-native/${_unit}.cs")
        file(TO_NATIVE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/installer-native/${_unit}.cs" _native_source)
        list(APPEND _devour_installer_native_csc_sources "${_native_source}")
    endforeach()
    # The loader pins the helper bytes. MSI must update both in the same
    # upgrade when the current build has a different helper than 0.6.11.
    set(_native_version_source "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}/FileVersion.cs")
    file(GENERATE OUTPUT "${_native_version_source}" CONTENT
        "[assembly: System.Reflection.AssemblyFileVersion(\"${PROJECT_VERSION}.0\")]\n")
    file(TO_NATIVE_PATH "${_native_version_source}" _native_version_source_arg)
    file(TO_NATIVE_PATH "${DEVOUR_INSTALLER_NATIVE_DLL}" _native_dll)
    add_custom_command(OUTPUT "${DEVOUR_INSTALLER_NATIVE_DLL}" "${DEVOUR_INSTALLER_NATIVE_LOADER}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}"
        COMMAND "${DEVOUR_INSTALLER_CSC}" /nologo /target:library /platform:x64 /optimize+
            "/out:${_native_dll}" /reference:System.dll /reference:System.Core.dll
            /reference:System.Security.dll "${_native_version_source_arg}" ${_devour_installer_native_csc_sources}
        COMMAND "${CMAKE_COMMAND}" "-DDLL=${DEVOUR_INSTALLER_NATIVE_DLL}"
            "-DTEMPLATE=${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/installer-native/devour-installer-native.ps1.in"
            "-DOUTPUT=${DEVOUR_INSTALLER_NATIVE_LOADER}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/WriteInstallerNativeLoader.cmake"
        DEPENDS ${_devour_installer_native_sources} "${_native_version_source}"
            "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/installer-native/devour-installer-native.ps1.in"
            "${CMAKE_CURRENT_SOURCE_DIR}/cmake/WriteInstallerNativeLoader.cmake"
        VERBATIM)
    add_custom_target(devour_installer_native DEPENDS "${DEVOUR_INSTALLER_NATIVE_DLL}" "${DEVOUR_INSTALLER_NATIVE_LOADER}")
endif()
