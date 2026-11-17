include_guard(GLOBAL)
# A16 does not change the Windows registry or enable native tests there.
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR ANDROID OR DEVOUR_BUILD_GUI OR NOT DEVOUR_BUILD_TESTS
   OR NOT DEVOUR_BUILD_CLIENT_CONSOLE)
    return()
endif()
option(DEVOUR_CLI_A16_LAB "Explicitly admit the offline A16 namespace harness" OFF)
set(DEVOUR_CLI_A16_GUI_BUILD "${CMAKE_CURRENT_SOURCE_DIR}/out/build/cli-a16-linux-gui"
    CACHE PATH "Separate A16 GUI build containing successful qmllint evidence")
find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)

add_executable(devour_a16_headless_link_probe tests/cli-a/ClientOrchestratorHeadlessTests.cpp)
target_link_libraries(devour_a16_headless_link_probe PRIVATE
    "$<LINK_LIBRARY:WHOLE_ARCHIVE,devour_client_runtime>"
    "$<LINK_LIBRARY:WHOLE_ARCHIVE,devour_client_control>")
set_target_properties(devour_a16_headless_link_probe PROPERTIES
    LINK_LIBRARY_OVERRIDE_devour_client_runtime WHOLE_ARCHIVE
    LINK_LIBRARY_OVERRIDE_devour_client_control WHOLE_ARCHIVE)
target_link_options(devour_a16_headless_link_probe PRIVATE
    "-Wl,-Map,${CMAKE_CURRENT_BINARY_DIR}/devour_a16_headless_link_probe.map")
devour_enable_warnings(devour_a16_headless_link_probe)
add_executable(devour_linux_platform_composition_tests tests/cli-a/LinuxPlatformCompositionTests.cpp)
target_link_libraries(devour_linux_platform_composition_tests PRIVATE devour_client_console)
devour_enable_warnings(devour_linux_platform_composition_tests)
add_executable(devour_linux_terminal_fixture tests/cli-a/LinuxTerminalFixture.cpp cli/TuiConsole.cpp)
target_link_libraries(devour_linux_terminal_fixture PRIVATE devour_product_tui)
devour_enable_warnings(devour_linux_terminal_fixture)

add_test(NAME cli-a16.linux-headless-graph COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/cli-a/check_linux_headless_graph.py"
    --build "${CMAKE_BINARY_DIR}" --gui-build "${DEVOUR_CLI_A16_GUI_BUILD}"
    --report "${CMAKE_BINARY_DIR}/cli-a16-headless-graph-result.json")
add_test(NAME cli-a16.linux-platform-composition COMMAND devour_linux_platform_composition_tests)
add_test(NAME cli-a16.namespace-boundary COMMAND /bin/bash
    "${PROJECT_SOURCE_DIR}/scripts/cli-a/test-linux-namespace-boundary.sh"
    --offline --evidence-parent "${CMAKE_BINARY_DIR}/cli-a16-namespace-evidence")
add_test(NAME cli-a16.pty-contract COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/scripts/cli-a/test-linux-terminal.py"
    --binary "$<TARGET_FILE:devour_linux_terminal_fixture>"
    --product-binary "$<TARGET_FILE:devour>"
    --report "${CMAKE_BINARY_DIR}/cli-a16-terminal-result.json")
add_test(NAME cli-a16.linux-registry COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/cli-a/check_a16_registry.py"
    --build "${CMAKE_BINARY_DIR}" --source "${PROJECT_SOURCE_DIR}")
set_tests_properties(cli-a16.linux-headless-graph cli-a16.linux-platform-composition
    cli-a16.namespace-boundary cli-a16.pty-contract cli-a16.linux-registry
    PROPERTIES LABELS "cli-a16" TIMEOUT 120)
if(NOT DEVOUR_CLI_A16_LAB)
    set_tests_properties(cli-a16.namespace-boundary PROPERTIES DISABLED TRUE)
endif()
add_custom_target(devour_cli_a16_tests DEPENDS devour devour-clientd
    devour_a16_headless_link_probe devour_linux_platform_composition_tests devour_linux_terminal_fixture)
