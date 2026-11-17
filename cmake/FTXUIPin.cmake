include_guard(GLOBAL)

# Reviewed source package, not a downloaded/built dependency prefix. The archive
# is the unmodified GitHub package at this exact commit; configure is offline.
set(DEVOUR_FTXUI_VERSION "7.0.3")
set(DEVOUR_FTXUI_COMMIT "f921fad208912747c17d129a8ef75ec7624b6eec")
set(DEVOUR_FTXUI_ARCHIVE_SHA512 "f04222b545ce1a4f35e3285c8ec146e4d2bfed7f7e2860adc272014e46b2389f09b3d257c152c4a966de84c3a00be1c5d69abd1d1b2da20e7dce9b60016cd85b")

function(devour_add_pinned_ftxui)
    foreach(dependency IN ITEMS screen dom component ftxui::screen ftxui::dom ftxui::component)
        if(TARGET ${dependency})
            message(FATAL_ERROR "Product TUI refuses an unverified pre-existing FTXUI target: ${dependency}")
        endif()
    endforeach()
    set(package "${PROJECT_SOURCE_DIR}/third_party/ftxui/ArthurSonzogni-FTXUI-${DEVOUR_FTXUI_COMMIT}.tar.gz")
    if(NOT EXISTS "${package}")
        message(FATAL_ERROR "Pinned FTXUI source package missing; network fallback is forbidden")
    endif()
    file(SHA512 "${package}" actual_sha512)
    if(NOT actual_sha512 STREQUAL DEVOUR_FTXUI_ARCHIVE_SHA512)
        message(FATAL_ERROR "FTXUI source package SHA512 differs from the reviewed pin")
    endif()
    # Extract only into this build's private dependency directory. Re-extraction
    # restores exact archive contents on configure; no package manager is run.
    set(source_cache "${PROJECT_BINARY_DIR}/_deps/ftxui-src")
    file(MAKE_DIRECTORY "${source_cache}")
    file(ARCHIVE_EXTRACT INPUT "${package}" DESTINATION "${source_cache}")
    set(source_root "${source_cache}/FTXUI-${DEVOUR_FTXUI_COMMIT}")
    foreach(option IN ITEMS FTXUI_BUILD_DOCS FTXUI_BUILD_EXAMPLES FTXUI_BUILD_MODULES
            FTXUI_BUILD_TESTS FTXUI_BUILD_TESTS_FUZZER FTXUI_CLANG_TIDY
            FTXUI_DEV_WARNINGS FTXUI_ENABLE_COVERAGE FTXUI_ENABLE_INSTALL FTXUI_ENABLE_CCACHE)
        set(${option} OFF CACHE BOOL "Product TUI consumes only pinned static FTXUI libraries" FORCE)
    endforeach()
    set(BUILD_SHARED_LIBS OFF)
    set(CMAKE_POLICY_DEFAULT_CMP0091 NEW)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    set(QT_QML_MODULE_NO_IMPORT_SCAN TRUE)
    add_subdirectory("${source_root}" "${PROJECT_BINARY_DIR}/_deps/ftxui-build" EXCLUDE_FROM_ALL)
    foreach(dependency IN ITEMS screen dom component ftxui)
        set_target_properties(${dependency} PROPERTIES
            AUTOMOC OFF AUTOUIC OFF AUTORCC OFF QT_QML_MODULE_NO_IMPORT_SCAN TRUE
            MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    endforeach()
    file(MAKE_DIRECTORY "${PROJECT_BINARY_DIR}/licenses")
    configure_file("${source_root}/LICENSE" "${PROJECT_BINARY_DIR}/licenses/FTXUI-LICENSE.txt" COPYONLY)
    file(WRITE "${PROJECT_BINARY_DIR}/licenses/FTXUI-provenance.txt"
        "FTXUI ${DEVOUR_FTXUI_VERSION}\ncommit ${DEVOUR_FTXUI_COMMIT}\narchive SHA512 ${DEVOUR_FTXUI_ARCHIVE_SHA512}\nsource https://github.com/ArthurSonzogni/FTXUI/tree/${DEVOUR_FTXUI_COMMIT}\nMIT, Copyright (c) 2019 Arthur Sonzogni.\nFresh static libraries built in this build tree; vcpkg overlay execution is not claimed.\n")
endfunction()
