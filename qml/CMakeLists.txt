# Keep the executable and its QML module in one CMake directory so Qt can
# finalize metatypes, cache files, import scans, and deployment metadata as a
# single application target. The C++ entry point remains owned by app/.
include("${CMAKE_SOURCE_DIR}/app/CMakeLists.txt")
devour_stage_release_symbols(Devour Devour)

# TARGET-form build events must be attached in the executable's owning CMake
# directory. The root can install its payload but cannot attach this event.
if(DEVOUR_CLIENT_API_UDP_CONFIGURED)
    add_custom_command(TARGET Devour POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E make_directory
            "$<TARGET_FILE_DIR:Devour>/engines/client-api-udp"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${DEVOUR_CLIENT_API_UDP_HELPER_EXECUTABLE}"
            "$<TARGET_FILE_DIR:Devour>/${DEVOUR_CLIENT_API_UDP_HELPER_RELATIVE_PATH}"
        VERBATIM)
endif()

# Qt Android schedules APK dependency collection in the CMake directory that
# created the executable. Finalizing Devour from the repository root after
# qml/ has returned is too late for cmake_language(DEFER), so keep the complete
# Android target configuration and finalization beside qt_add_executable().
if(ANDROID)
    include("${CMAKE_SOURCE_DIR}/cmake/AndroidCombinedGoEngines.cmake")
    devour_validate_android_combined_go_engines()
    set(DEVOUR_ANDROID_PACKAGE_SOURCE_STAGE
        "${CMAKE_CURRENT_BINARY_DIR}/android-package-source")
    file(REMOVE_RECURSE "${DEVOUR_ANDROID_PACKAGE_SOURCE_STAGE}")
    file(MAKE_DIRECTORY "${DEVOUR_ANDROID_PACKAGE_SOURCE_STAGE}")
    file(COPY "${CMAKE_SOURCE_DIR}/android/"
        DESTINATION "${DEVOUR_ANDROID_PACKAGE_SOURCE_STAGE}")
    file(MAKE_DIRECTORY
        "${DEVOUR_ANDROID_PACKAGE_SOURCE_STAGE}/assets/release")
    foreach(release_metadata_file IN ITEMS
            "${DEVOUR_RELEASE_LICENSE_FILE}"
            "${DEVOUR_RELEASE_NOTICE_FILE}"
            "${DEVOUR_RELEASE_SBOM_FILE}"
            "${DEVOUR_RELEASE_MATERIALS_FILE}"
            "${DEVOUR_CLIENT_PUBLIC_CONFIGURATION_FILE}")
        file(COPY "${release_metadata_file}"
            DESTINATION
                "${DEVOUR_ANDROID_PACKAGE_SOURCE_STAGE}/assets/release")
    endforeach()
    file(COPY "${DEVOUR_ANDROID_COMBINED_GO_MANIFEST}"
        DESTINATION "${DEVOUR_ANDROID_PACKAGE_SOURCE_STAGE}/assets/release")
    # Device routing rules (ROADMAP 19): the same pinned geosite/geoip lists
    # as desktop; the VPN process extracts them once per installed version.
    file(COPY "${DEVOUR_GEODATA_DIR}/geoip.dat" "${DEVOUR_GEODATA_DIR}/geosite.dat"
        DESTINATION "${DEVOUR_ANDROID_PACKAGE_SOURCE_STAGE}/assets/geodata")
    set_target_properties(
        Devour
        PROPERTIES
            QT_ANDROID_APP_NAME "Devour"
            QT_ANDROID_PACKAGE_NAME "${DEVOUR_PACKAGE_IDENTIFIER}"
            # <core>-android-<Android UI version>; the API still gets the core version.
            QT_ANDROID_VERSION_NAME "${DEVOUR_DISPLAY_VERSION}"
            QT_ANDROID_VERSION_CODE "${DEVOUR_ANDROID_VERSION_CODE}"
            QT_ANDROID_MIN_SDK_VERSION
                "${DEVOUR_ANDROID_MIN_SDK_VERSION}"
            QT_ANDROID_COMPILE_SDK_VERSION
                "${DEVOUR_ANDROID_TARGET_SDK_VERSION}"
            QT_ANDROID_TARGET_SDK_VERSION
                "${DEVOUR_ANDROID_TARGET_SDK_VERSION}"
            QT_ANDROID_ABIS "${DEVOUR_ANDROID_ABI}"
            QT_ANDROID_PACKAGE_SOURCE_DIR
                "${DEVOUR_ANDROID_PACKAGE_SOURCE_STAGE}"
    )
    # The independent engine receipt gates still run in the root. Deploy one
    # runtime with all three adapters so WG -> AWG -> sing-box never dlopens
    # competing Go signal handlers/runtimes in the Android process.
    set_property(TARGET Devour APPEND PROPERTY QT_ANDROID_EXTRA_LIBS
        "${DEVOUR_ANDROID_COMBINED_GO_LIBRARY}")
    if(DEVOUR_MOBILE_OPENVPN3_CONFIGURED)
        # QT_ANDROID_EXTRA_LIBS only records deployment metadata; it does not
        # add the producer target to Devour's build graph. Keep this
        # dependency explicit so androiddeployqt cannot observe a missing JNI
        # library after an otherwise successful application build.
        add_dependencies(Devour devour_mobile_openvpn3)
        set_property(
            TARGET Devour APPEND PROPERTY QT_ANDROID_EXTRA_LIBS
            "$<TARGET_FILE:devour_mobile_openvpn3>"
        )
        qt_add_resources(
            Devour devour_mobile_openvpn3_license
            PREFIX "/licenses/openvpn3"
            BASE "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/LICENSES"
            FILES
                "${DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR}/LICENSES/MPL-2.0.txt"
        )
    endif()
    target_link_libraries(
        Devour
        PRIVATE
            devour_application
            Qt6::Quick
            Qt6::QuickControls2
            ${DEVOUR_QT_QUICKSHAPES_LINK_TARGET}
    )
    target_include_directories(
        Devour PRIVATE "${CMAKE_BINARY_DIR}/generated"
    )
    devour_enable_warnings(Devour)
    set_target_properties(
        Devour
        PROPERTIES
            QT_QML_IMPORT_SCANNER_EXTRA_ROOT_PATHS
                "${CMAKE_SOURCE_DIR}/qml"
    )
    # Android finalizes in this directory, before the desktop-only resources
    # in the root CMakeLists. Bundle the same reviewed UI language catalogs.
    set(DEVOUR_ANDROID_TRANSLATION_FILES)
    foreach(language IN ITEMS ru en de fr hi zh es)
        list(APPEND DEVOUR_ANDROID_TRANSLATION_FILES
            "${CMAKE_SOURCE_DIR}/app/i18n/devour_${language}.qm")
    endforeach()
    qt_add_resources(Devour devour_android_translations
        PREFIX "/devour/i18n"
        BASE "${CMAKE_SOURCE_DIR}/app/i18n"
        FILES ${DEVOUR_ANDROID_TRANSLATION_FILES})
    qt_finalize_target(Devour)
    set(DEVOUR_ANDROID_APP_FINALIZED_IN_QML TRUE PARENT_SCOPE)
endif()

# QuickTest needs an independently linkable copy of the application QML module.
# Define it in qml/ so qmlimportscanner is rooted at the production QML tree;
# defining it at the repository root recursively scanned tests and out/.
if(DEVOUR_BUILD_TESTS)
    qt_add_library(devour_test_ui STATIC)
    qt_add_qml_module(
        devour_test_ui
        URI Devour
        VERSION 1.0
        PLUGIN_TARGET devour_test_uiplugin
        OUTPUT_DIRECTORY
            "${CMAKE_BINARY_DIR}/test-qml/Devour"
        QML_FILES
            ${DEVOUR_QML_FILES}
        RESOURCES
            ${DEVOUR_PRIVACY_FILES}
        SOURCES
            "${CMAKE_SOURCE_DIR}/app/ServerPing.cpp"
            "${CMAKE_SOURCE_DIR}/app/ServerPing.h"
    )
    target_link_libraries(
        devour_test_ui
        PRIVATE
            Qt6::Network
            Qt6::Quick
            Qt6::QuickControls2
            ${DEVOUR_QT_QUICKSHAPES_LINK_TARGET}
    )
    target_include_directories(devour_test_ui PRIVATE "${CMAKE_SOURCE_DIR}/app")
    if(WIN32)
        target_link_libraries(devour_test_ui PRIVATE iphlpapi)
    endif()
endif()
