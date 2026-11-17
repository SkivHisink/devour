vcpkg_check_linkage(ONLY_STATIC_LIBRARY)
if(NOT VCPKG_CRT_LINKAGE STREQUAL "static")
    message(FATAL_ERROR "Devour product TUI requires static FTXUI CRT linkage")
endif()
vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO ArthurSonzogni/FTXUI
    REF f921fad208912747c17d129a8ef75ec7624b6eec
    SHA512 f04222b545ce1a4f35e3285c8ec146e4d2bfed7f7e2860adc272014e46b2389f09b3d257c152c4a966de84c3a00be1c5d69abd1d1b2da20e7dce9b60016cd85b)
vcpkg_cmake_configure(SOURCE_PATH "${SOURCE_PATH}" OPTIONS
    -DCMAKE_POLICY_DEFAULT_CMP0091=NEW
    -DBUILD_SHARED_LIBS=OFF
    -DFTXUI_BUILD_EXAMPLES=OFF
    -DFTXUI_BUILD_TESTS=OFF
    -DFTXUI_BUILD_DOCS=OFF
    -DFTXUI_BUILD_MODULES=OFF
    -DFTXUI_BUILD_TESTS_FUZZER=OFF
    -DFTXUI_ENABLE_CCACHE=OFF
    -DFTXUI_ENABLE_INSTALL=ON)
vcpkg_cmake_install()
vcpkg_cmake_config_fixup(CONFIG_PATH lib/cmake/ftxui)
vcpkg_fixup_pkgconfig()
file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug/include" "${CURRENT_PACKAGES_DIR}/debug/share")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
