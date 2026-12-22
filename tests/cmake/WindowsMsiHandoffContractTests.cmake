cmake_minimum_required(VERSION 3.25)

if(DEVOUR_MSI_HANDOFF_RELEASED_METADATA)
    if(NOT "$ENV{DEVOUR_TEST_MSI_METADATA_ONLY}" STREQUAL "1")
        message(STATUS "SKIP: released MSI metadata fixture was not requested")
        return()
    endif()
elseif("$ENV{DEVOUR_TEST_MSI_METADATA_ONLY}" STREQUAL "1")
    message(STATUS "SKIP: incoming MSI payload validation requires the offline WiX fixture")
    return()
endif()

if(NOT DEFINED DEVOUR_SOURCE_DIR OR
   NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

set(project_file "${DEVOUR_SOURCE_DIR}/CMakeLists.txt")
set(msi_builder "${DEVOUR_SOURCE_DIR}/scripts/build-windows-msi.ps1")
foreach(required_file IN ITEMS "${project_file}" "${msi_builder}")
    if(NOT EXISTS "${required_file}" OR IS_DIRECTORY "${required_file}")
        message(FATAL_ERROR
            "Windows MSI handoff contract input is missing: ${required_file}")
    endif()
endforeach()

file(READ "${project_file}" project_text)
foreach(required_project_gate IN ITEMS
        "set(CPACK_GENERATOR \"ZIP\")"
        "set(CPACK_PACKAGE_INSTALL_DIRECTORY \"Devour\")"
        "set(CPACK_WIX_VERSION \"4\")"
        "3293EA6A-A489-504C-B448-46C35EB18FB8"
        "set(CPACK_WIX_INSTALL_SCOPE \"perMachine\")"
        "set(CPACK_WIX_ARCHITECTURE \"x64\")"
        "set(CPACK_WIX_PRODUCT_ICON"
        "set(CPACK_WIX_UI_REF \"WixUI_Minimal\")"
        "CPACK_WIX_EXTRA_SOURCES"
        "CPACK_WIX_TEMPLATE"
        "packaging/windows/devour-wix-template.in"
        "packaging/windows/devour-desktop-shortcut.wxs"
        "CPACK_WIX_PATCH_FILE"
        "packaging/windows/devour-desktop-shortcut-patch.xml"
        "set(CPACK_WIX_CULTURES \"en-US\")"
        "packaging/windows/devour-installer-en-us.wxl"
        "NAME windows-msi-handoff-contract")
    string(FIND "${project_text}" "${required_project_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows CPack metadata lost MSI gate ${required_project_gate}")
    endif()
endforeach()

file(READ "${msi_builder}" msi_text)
foreach(required_msi_gate IN ITEMS
        "4.0.4+a8592982"
        "1d8188b48ef69c5e5c2fd6c67ad42ae663bf8f71cc75509fd5d88f2fdc875523"
        "8a6491809b698edd9644945e5c739e1bf9d3315192e3885981c7be754afcb2ff"
        "CPACK_INCLUDE_TOPLEVEL_DIRECTORY=OFF"
        "CPACK_PACKAGE_INSTALL_DIRECTORY=Devour"
        "CPACK_WIX_VERSION=4"
        "CPACK_WIX_INSTALL_SCOPE=perMachine"
        "CPACK_WIX_ARCHITECTURE=x64"
        "CPACK_WIX_PRODUCT_ICON="
        "CPACK_WIX_UI_REF=WixUI_Minimal"
        "CPACK_WIX_EXTRA_SOURCES="
        "CPACK_WIX_TEMPLATE="
        "MSI lost transactional current-payload relocation ordering"
        "MSI changed critical legacy shared component identity"
        "CPACK_WIX_PATCH_FILE="
        "AuditedZipPath"
        "Windows application icon"
        "Windows desktop shortcut WiX source"
        "Windows desktop shortcut WiX patch"
        "Get-MsiSingleField"
        "MSI omitted or changed the desktop or Start menu shortcut or product icon"
        "SkipSecurityVerdictForLocalTest"
        "NOT_SCANNED_LOCAL_TEST_ONLY"
        "WIX7015"
        "function Get-WixFailureDiagnostics"
        "WiX diagnostic log is not a bounded regular file"
        "Select-Object -First 32"
        "\$wixDiagnostics -match 'WIX7015'"
        "function Assert-WixStagePathLengths"
        "WiX 4 staging path exceeds the safe length"
        "Join-Path \$sourceRoot 'out\\.msi'"
        "New-Item -ItemType Directory -Path \$scratchRoot -ErrorAction Stop"
        "devour.release-security.v1"
        "PASS_NO_FINDINGS_AT_OR_ABOVE_THRESHOLD"
        "Security summary does not accept the exact audited Windows ZIP"
        "Get-AuthenticodeSignature"
        "NotSigned"
        "Get-DevourOfflineMsiFileMap"
        "offlineExtraction = 'pinned WiX decompile -sui; no MSI execution'"
        "EXACT_RELATIVE_PATH_LENGTH_AND_SHA256_MATCH"
        "UpgradeCode = Get-MsiProperty"
        "ProductCode = Get-MsiProperty"
        "ProductVersion = Get-MsiProperty"
        "ALLUSERS = Get-MsiProperty"
        "devour.windows-msi-proof.v1"
        "UNSIGNED_MSI_PAYLOAD_AND_METADATA_VERIFIED_NOT_INSTALLER_LIFECYCLE_ACCEPTED"
        "NO_MACHINE_INSTALL_OR_UNINSTALL_EXECUTED"
        "NO_WINDOWS_SERVICE_LIFECYCLE_ACCEPTANCE_EXECUTED"
        "RBMSI005 PASS"
        "CPACK_WIX_CULTURES=en-US"
        "CPACK_WIX_BUILD_EXTRA_FLAGS=-loc;"
        "Windows installer update/repair wording"
        "MSI lost the update/repair wording or the maintenance Remove choice"
        "RBMSI006 PASS")
    string(FIND "${msi_text}" "${required_msi_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows MSI handoff lost fail-closed gate ${required_msi_gate}")
    endif()
endforeach()

set(app_icon "${DEVOUR_SOURCE_DIR}/app/windows/Devour.ico")
if(NOT EXISTS "${app_icon}" OR IS_DIRECTORY "${app_icon}")
    message(FATAL_ERROR "Windows application icon is missing")
endif()
file(SIZE "${app_icon}" app_icon_size)
if(app_icon_size LESS 1024)
    message(FATAL_ERROR "Windows application icon is unexpectedly small")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/app/Devour.rc.in" rc_template)
foreach(required_icon_resource IN ITEMS
        "IDI_ICON1 ICON"
        "@DEVOUR_WINDOWS_APP_ICON@")
    string(FIND "${rc_template}" "${required_icon_resource}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows executable icon resource lost ${required_icon_resource}")
    endif()
endforeach()

set(shortcut_source
    "${DEVOUR_SOURCE_DIR}/packaging/windows/devour-desktop-shortcut.wxs")
if(NOT EXISTS "${shortcut_source}" OR IS_DIRECTORY "${shortcut_source}")
    message(FATAL_ERROR "Windows desktop shortcut WiX source is missing")
endif()
file(READ "${shortcut_source}" shortcut_text)
foreach(required_shortcut_gate IN ITEMS
        "DevourDesktopShortcutComponent"
        "DesktopFolder"
        "DevourStartMenuShortcutComponent"
        "ProgramMenuFolder"
        "DevourLaunchApplication"
        "Impersonate=\"yes\""
        "Devour"
        "Target=\"[INSTALL_ROOT]bin\\Devour.exe\""
        "Icon=\"ProductIcon.ico\""
        "HKLM"
        "DesktopShortcut")
    string(FIND "${shortcut_text}" "${required_shortcut_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows desktop shortcut opt-in gate lost ${required_shortcut_gate}")
    endif()
endforeach()

set(shortcut_patch
    "${DEVOUR_SOURCE_DIR}/packaging/windows/devour-desktop-shortcut-patch.xml")
if(NOT EXISTS "${shortcut_patch}" OR IS_DIRECTORY "${shortcut_patch}")
    message(FATAL_ERROR "Windows desktop shortcut WiX patch is missing")
endif()
file(READ "${shortcut_patch}" shortcut_patch_text)
foreach(required_shortcut_feature IN ITEMS
        "#PRODUCTFEATURE"
        "DevourDesktopShortcutFeature"
        "DevourDesktopShortcutComponent"
        "DevourStartMenuShortcutComponent"
        "Level=\"1\""
        "AllowAdvertise=\"no\"")
    string(FIND "${shortcut_patch_text}" "${required_shortcut_feature}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows desktop shortcut feature lost ${required_shortcut_feature}")
    endif()
endforeach()

foreach(required_shortcut_gate IN ITEMS
        "After=\"FindRelatedProducts\""
        "DEVOUR_INSTALL_BUTTON"
        "DevourButtonUpdate"
        "Sequence=\"ui\"")
    string(FIND "${shortcut_text}" "${required_shortcut_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows installer update/repair wording lost ${required_shortcut_gate}")
    endif()
endforeach()

set(installer_strings
    "${DEVOUR_SOURCE_DIR}/packaging/windows/devour-installer-en-us.wxl")
if(NOT EXISTS "${installer_strings}" OR IS_DIRECTORY "${installer_strings}")
    message(FATAL_ERROR "Windows installer update/repair wording is missing")
endif()
file(READ "${installer_strings}" installer_strings_text)
foreach(required_string IN ITEMS
        "Id=\"WelcomeEulaDlgInstall\" Value=\"[DEVOUR_INSTALL_BUTTON]\""
        "Id=\"WelcomeEulaDlgTitle\""
        "Id=\"WelcomeEulaDlg_Title\" Value=\"[DEVOUR_SETUP_CAPTION]\""
        "Id=\"MaintenanceWelcomeDlgTitle\"")
    string(FIND "${installer_strings_text}" "${required_string}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows installer update/repair wording lost ${required_string}")
    endif()
endforeach()

foreach(forbidden_license_bypass IN ITEMS
        "WIXTOOLSET_EULA_ACCEPTED"
        "--accept-eula"
        "-accept-eula")
    string(FIND "${msi_text}" "${forbidden_license_bypass}" gate_index)
    if(NOT gate_index LESS 0)
        message(FATAL_ERROR
            "Windows MSI handoff must not accept external licenses: ${forbidden_license_bypass}")
    endif()
endforeach()

string(FIND "${msi_text}" "\$environmentLines | Out-String" environment_dump_index)
if(NOT environment_dump_index LESS 0)
    message(FATAL_ERROR "Windows MSI handoff must not expose captured environment values")
endif()

execute_process(COMMAND powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
    -File "${DEVOUR_SOURCE_DIR}/tests/cmake/WindowsMsiRelocationSequenceTests.ps1"
    -SourceDirectory "${DEVOUR_SOURCE_DIR}"
    RESULT_VARIABLE relocation_result OUTPUT_VARIABLE relocation_output ERROR_VARIABLE relocation_error)
if(NOT relocation_result EQUAL 0)
    message(FATAL_ERROR "Windows relocation sequence fixtures failed: ${relocation_output} ${relocation_error}")
endif()
message(STATUS "${relocation_output}")
execute_process(COMMAND powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
    -File "${DEVOUR_SOURCE_DIR}/tests/cmake/WindowsRelocationPublicationTests.ps1"
    -SourceDirectory "${DEVOUR_SOURCE_DIR}"
    -HelperDirectory "${DEVOUR_INSTALLER_NATIVE_DIRECTORY}"
    RESULT_VARIABLE publication_result OUTPUT_VARIABLE publication_output ERROR_VARIABLE publication_error)
if(NOT publication_result EQUAL 0)
    message(FATAL_ERROR "Actual relocation publication fixtures failed: ${publication_output} ${publication_error}")
endif()
message(STATUS "${publication_output}")
execute_process(COMMAND powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
    -File "${DEVOUR_SOURCE_DIR}/tests/cmake/WindowsMsiOfflinePayloadTests.ps1"
    -SourceDirectory "${DEVOUR_SOURCE_DIR}"
    RESULT_VARIABLE offline_result OUTPUT_VARIABLE offline_output ERROR_VARIABLE offline_error)
if(NOT offline_result EQUAL 0)
    message(FATAL_ERROR "Offline MSI payload fixtures failed: ${offline_output} ${offline_error}")
endif()
message(STATUS "${offline_output}")
if(DEVOUR_MSI_HANDOFF_RELEASED_METADATA)
    message(STATUS "Windows MSI handoff source, transaction fakes and released metadata passed")
else()
    message(STATUS "Windows controlled unsigned-MSI handoff contract passed")
endif()
