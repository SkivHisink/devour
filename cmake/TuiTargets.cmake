include_guard(GLOBAL)
if(NOT DEVOUR_BUILD_CLIENT_CONSOLE)
    return()
endif()
include("${CMAKE_CURRENT_LIST_DIR}/FTXUIPin.cmake")
devour_add_pinned_ftxui()

# Product presentation only. The one executable owns dispatch and real A5/A10
# transport; no fake server, fixture pulse or companion executable is linked.
add_library(devour_product_tui STATIC
    tui/TuiApplication.cpp tui/TuiEventLoop.cpp tui/TerminalCapabilities.cpp
    tui/TuiTheme.cpp tui/CommandPrompt.cpp tui/CompletionModel.cpp
    tui/PanelRouter.cpp tui/RuntimeBridge.cpp
    tui/panels/OverviewPanel.cpp tui/panels/KeysPanel.cpp tui/panels/RoutePanel.cpp
    tui/panels/SplitPanel.cpp tui/panels/LocalNetworksPanel.cpp
    tui/panels/LogsPanel.cpp tui/panels/SettingsPanel.cpp
    src/presentation/TranslationService.cpp tui/i18n/TuiTranslations.cpp)
target_include_directories(devour_product_tui PUBLIC "${PROJECT_SOURCE_DIR}")
target_link_libraries(devour_product_tui PUBLIC devour_client_console
    Qt6::Core ftxui::component ftxui::dom ftxui::screen)
target_compile_features(devour_product_tui PUBLIC cxx_std_20)
set_target_properties(devour_product_tui PROPERTIES
    AUTOMOC OFF AUTOUIC OFF AUTORCC OFF QT_QML_MODULE_NO_IMPORT_SCAN TRUE
    MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
devour_enable_warnings(devour_product_tui)

# Same seven generated GUI QM files and same resource path/name in each
# separate executable. A duplicate initializer alias is deliberately absent.
qt_add_resources(devour_product_tui devour_translations
    PREFIX "/devour/i18n" BASE "${PROJECT_SOURCE_DIR}/app/i18n"
    FILES app/i18n/devour_ru.qm app/i18n/devour_en.qm app/i18n/devour_de.qm
          app/i18n/devour_fr.qm app/i18n/devour_hi.qm app/i18n/devour_zh.qm app/i18n/devour_es.qm)
if(TARGET devour_product_tui_resources_1)
    set_target_properties(devour_product_tui_resources_1 PROPERTIES
        QT_QML_MODULE_NO_IMPORT_SCAN TRUE
        MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
