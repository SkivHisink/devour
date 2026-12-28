qt_add_executable(
    Devour
    MANUAL_FINALIZATION
    "${CMAKE_CURRENT_LIST_DIR}/main.cpp"
)

# The deploy scanner only discovers QML imports attached directly to an
# executable QML-module target. Keeping the production UI in a separate static
# library made desktop/mobile packages silently omit Qt QML runtime modules.
# Define the module in the same CMake directory as its backing executable so
# Qt also generates the executable's metatype extraction rules correctly.
foreach(
    DEVOUR_QML_FILE_PAIR
    IN ZIP_LISTS DEVOUR_QML_FILES DEVOUR_QML_FILE_ALIASES
)
    set_source_files_properties(
        "${DEVOUR_QML_FILE_PAIR_0}"
        PROPERTIES QT_RESOURCE_ALIAS "${DEVOUR_QML_FILE_PAIR_1}"
    )
endforeach()
# The privacy policy is shown inside the app, also without a connection.
set(DEVOUR_PRIVACY_FILES "${CMAKE_SOURCE_DIR}/docs/PRIVACY.md" "${CMAKE_SOURCE_DIR}/docs/PRIVACY.ru.md")
set_source_files_properties("${CMAKE_SOURCE_DIR}/docs/PRIVACY.md" PROPERTIES QT_RESOURCE_ALIAS "privacy/en.md")
set_source_files_properties("${CMAKE_SOURCE_DIR}/docs/PRIVACY.ru.md" PROPERTIES QT_RESOURCE_ALIAS "privacy/ru.md")
set_source_files_properties(
    "${CMAKE_SOURCE_DIR}/qml/theme/Theme.qml"
    "${CMAKE_SOURCE_DIR}/qml/theme/Diagnostics.qml"
    PROPERTIES QT_QML_SINGLETON_TYPE TRUE
)
qt_add_qml_module(
    Devour
    URI Devour
    VERSION 1.0
    OUTPUT_DIRECTORY
        "${CMAKE_BINARY_DIR}/Devour"
    IMPORT_PATH
        "${CMAKE_BINARY_DIR}"
    QML_FILES
        ${DEVOUR_QML_FILES}
    RESOURCES
        ${DEVOUR_PRIVACY_FILES}
    SOURCES
        "${CMAKE_CURRENT_LIST_DIR}/ServerPing.cpp"
        "${CMAKE_CURRENT_LIST_DIR}/ServerPing.h"
)
target_include_directories(Devour PRIVATE "${CMAKE_CURRENT_LIST_DIR}")
target_link_libraries(Devour PRIVATE Qt6::Network)
if(WIN32)
    target_link_libraries(Devour PRIVATE iphlpapi)
endif()

if(ANDROID)
    # Android finalizes the executable from qml/CMakeLists.txt before the
    # desktop resource section in the root CMakeLists.txt. Register the same
    # country table and bitmap flags here so flagSource() can resolve them.
    # PNG rendering also avoids depending on OEM color-emoji flag support.
    file(GLOB DEVOUR_ANDROID_FLAG_FILES
        "${CMAKE_SOURCE_DIR}/app/flags/*.png")
    qt_add_resources(Devour devour_android_countries
        PREFIX "/devour"
        BASE "${CMAKE_SOURCE_DIR}/app"
        FILES "${CMAKE_SOURCE_DIR}/app/countries.json")
    qt_add_resources(Devour devour_android_flags
        PREFIX "/devour/flags"
        BASE "${CMAKE_SOURCE_DIR}/app/flags"
        FILES ${DEVOUR_ANDROID_FLAG_FILES})
endif()

if(ANDROID)
    # Device routing rules + traffic journal (ROADMAP 18/19); shared QML pages.
    target_sources(
        Devour
        PRIVATE
            "${CMAKE_CURRENT_LIST_DIR}/RoutingRulesController.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/RoutingRulesController.h"
    )
endif()

if(DEVOUR_TARGET_MOBILE)
    target_sources(
        Devour
        PRIVATE
            "${CMAKE_CURRENT_LIST_DIR}/MobileLanguagePreference.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/MobileLanguagePreference.h"
    )
endif()

if(NOT DEVOUR_TARGET_MOBILE)
    target_sources(
        Devour
        PRIVATE
            "${CMAKE_CURRENT_LIST_DIR}/GuiInstanceIdentity.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/GuiInstanceIdentity.h"
            "${CMAKE_CURRENT_LIST_DIR}/GuiInstanceHealth.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/GuiInstanceHealth.h"
            "${CMAKE_CURRENT_LIST_DIR}/AgentMcp.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/AgentMcp.h"
            "${CMAKE_CURRENT_LIST_DIR}/ModManager.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/ModManager.h"
            "${CMAKE_CURRENT_LIST_DIR}/ModPanelSession.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/ModPanelSession.h"
            "${CMAKE_CURRENT_LIST_DIR}/CommandLine.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/CommandLine.h"
            "${CMAKE_CURRENT_LIST_DIR}/AppPreferences.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/AppPreferences.h"
            "${CMAKE_CURRENT_LIST_DIR}/SignInIntegration.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/SignInIntegration.h"
            "${CMAKE_CURRENT_LIST_DIR}/SplitTunnelController.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/SplitTunnelController.h"
            "${CMAKE_CURRENT_LIST_DIR}/RoutingRulesController.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/RoutingRulesController.h"
            "${CMAKE_CURRENT_LIST_DIR}/ApplicationSplitDraft.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/ApplicationSplitDraft.h"
            "${CMAKE_CURRENT_LIST_DIR}/InverseSplitDraft.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/InverseSplitDraft.h"
            "${CMAKE_CURRENT_LIST_DIR}/OpenVpnComponentReport.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/OpenVpnComponentReport.h"
    )
    if(WIN32)
        target_sources(Devour PRIVATE
            "${CMAKE_CURRENT_LIST_DIR}/CrashCapture.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/CrashCapture.h"
            "${CMAKE_CURRENT_LIST_DIR}/WindowsGuiProcessHardening.cpp")
        # Rounded window corners on Windows 11 (DwmSetWindowAttribute);
        # file version of the machine-wide openvpn.exe (GetFileVersionInfoW).
        target_link_libraries(Devour PRIVATE dwmapi version advapi32 dbghelp shell32)
    endif()
    target_compile_definitions(
        Devour
        PRIVATE
            DEVOUR_DESKTOP_CLI=1
    )
    # devour-cli: the terminal front end of this application. No Qt and no
    # VPN state of its own; it runs the Devour binary next to it in command
    # mode (the binary the agent already trusts) and shows its output here.
    if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(
            devour-cli
            "${CMAKE_CURRENT_LIST_DIR}/cli-launcher/DevourCliMain.cpp"
            "${CMAKE_CURRENT_LIST_DIR}/cli-launcher/DevourCliArguments.h"
        )
        target_include_directories(devour-cli PRIVATE "${CMAKE_SOURCE_DIR}/src")
        target_compile_features(devour-cli PRIVATE cxx_std_20)
        target_compile_definitions(devour-cli PRIVATE DEVOUR_CLI_VERSION="${PROJECT_VERSION}")
        set_target_properties(
            devour-cli
            PROPERTIES
                WIN32_EXECUTABLE FALSE
                AUTOMOC OFF
                AUTOUIC OFF
                AUTORCC OFF
        )
        if(WIN32)
            devour_add_windows_version_resource(devour-cli "Devour command-line client" devour-cli.exe VFT_APP)
            target_link_libraries(devour-cli PRIVATE shell32 advapi32 ole32)
            if(MSVC)
                target_compile_options(devour-cli PRIVATE /utf-8)
            endif()
        endif()
        devour_enable_warnings(devour-cli)
        add_dependencies(Devour devour-cli)
    endif()
endif()
