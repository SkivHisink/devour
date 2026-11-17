include_guard(GLOBAL)
# Opt-in, compile-only product frontend. No installation or GUI startup wiring.
if(NOT DEVOUR_BUILD_CLIENT_CONSOLE)
    return()
endif()
if((NOT WIN32 AND NOT CMAKE_SYSTEM_NAME STREQUAL "Linux") OR
   NOT TARGET devour_client_daemon_core)
    message(FATAL_ERROR "Client console requires the Windows or Linux client runtime")
endif()
add_library(devour_client_console STATIC
    cli/CommandParser.cpp cli/CommandParser.h
    cli/CommandDispatcher.cpp cli/CommandDispatcher.h
    cli/ControlClient.cpp cli/ControlClient.h
    cli/JsonOutput.cpp cli/JsonOutput.h
    cli/SecretInput.cpp cli/SecretInput.h
    cli/PlainConsole.cpp cli/PlainConsole.h
    cli/ExportOutput.cpp cli/ExportOutput.h)
target_link_libraries(devour_client_console PUBLIC devour_client_daemon_core Qt6::Core)
target_compile_definitions(devour_client_console PRIVATE DEVOUR_CLI_VERSION="${PROJECT_VERSION}")
target_compile_features(devour_client_console PUBLIC cxx_std_20)
devour_enable_warnings(devour_client_console)
add_executable(devour cli/main.cpp)
target_link_libraries(devour PRIVATE devour_client_console)
set_target_properties(devour PROPERTIES WIN32_EXECUTABLE FALSE)
devour_enable_warnings(devour)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    target_link_options(devour PRIVATE "-Wl,-Map,$<TARGET_FILE:devour>.map")
endif()
# A11 product presentation is compiled independently from GUI composition.
include("${CMAKE_CURRENT_LIST_DIR}/TuiTargets.cmake")
target_sources(devour PRIVATE cli/TuiConsole.cpp cli/TuiConsole.h)
target_link_libraries(devour PRIVATE devour_product_tui)
set_target_properties(devour devour_client_console PROPERTIES QT_QML_MODULE_NO_IMPORT_SCAN TRUE)
if(NOT DEVOUR_BUILD_TESTS)
    return()
endif()
foreach(kind IN ITEMS parser json secret_input daemon_integration)
    if(kind STREQUAL "parser")
        set(test_source tests/unit/CliParserTests.cpp)
    elseif(kind STREQUAL "json")
        set(test_source tests/unit/CliJsonTests.cpp)
    elseif(kind STREQUAL "secret_input")
        set(test_source tests/unit/CliSecretInputTests.cpp)
    else()
        set(test_source tests/qt/CliDaemonIntegrationTests.cpp)
    endif()
    add_executable(devour_cli_${kind}_tests ${test_source})
    target_link_libraries(devour_cli_${kind}_tests PRIVATE devour_client_console)
    devour_enable_warnings(devour_cli_${kind}_tests)
endforeach()
add_test(NAME cli-a9.parser COMMAND devour_cli_parser_tests)
add_test(NAME cli-a9.json COMMAND devour_cli_json_tests)
add_test(NAME cli-a9.secret-input COMMAND devour_cli_secret_input_tests)
foreach(selector IN ITEMS real-daemon-bridge detach-lifecycle readonly-no-launch legacy-hold-fence emergency-stop)
    add_test(NAME cli-a9.${selector} COMMAND devour_cli_daemon_integration_tests ${selector})
endforeach()
set_tests_properties(cli-a9.parser cli-a9.json cli-a9.secret-input
    cli-a9.real-daemon-bridge cli-a9.detach-lifecycle cli-a9.readonly-no-launch
    cli-a9.legacy-hold-fence cli-a9.emergency-stop PROPERTIES LABELS "cli-a9" TIMEOUT 45)
add_custom_target(devour_cli_a9_tests DEPENDS devour devour_cli_parser_tests
    devour_cli_json_tests devour_cli_secret_input_tests devour_cli_daemon_integration_tests)

# A10 exact gates, headless services and in-process transports only.
add_executable(devour_runtime_workflow_tests
    tests/qt/RuntimeWorkflowTests.cpp tests/qt/RuntimeAccountWorkflowTests.cpp
    tests/qt/RuntimePolicyWorkflowTests.cpp tests/qt/RuntimePresentationWorkflowTests.cpp
    tests/unit/RuntimeWorkflowJournalTests.cpp tests/qt/RuntimeCommandSafetyTests.cpp)
target_link_libraries(devour_runtime_workflow_tests PRIVATE devour_client_console)
devour_enable_warnings(devour_runtime_workflow_tests)
add_executable(devour_cli_confirmation_tests tests/qt/CliConfirmationTests.cpp tests/unit/CliExportTests.cpp)
target_link_libraries(devour_cli_confirmation_tests PRIVATE devour_client_console)
devour_enable_warnings(devour_cli_confirmation_tests)
set(_a10_workflows account-key-workflows route-protocol-workflows protection-workflows
    split-workflows local-network-workflows presentation-workflows intent-matched-completion)
foreach(selector IN LISTS _a10_workflows)
    add_test(NAME cli-a10.${selector} COMMAND devour_runtime_workflow_tests ${selector})
    set_tests_properties(cli-a10.${selector} PROPERTIES LABELS "cli-a10" TIMEOUT 45)
endforeach()
add_test(NAME cli-a10.confirmation-policy COMMAND devour_cli_confirmation_tests confirmation-policy)
set_tests_properties(cli-a10.confirmation-policy PROPERTIES LABELS "cli-a10" TIMEOUT 45)
add_custom_target(devour_cli_a10_tests DEPENDS devour_runtime_workflow_tests devour_cli_confirmation_tests devour)

set_target_properties(devour devour_client_console devour_cli_parser_tests
    devour_cli_json_tests devour_cli_secret_input_tests devour_cli_daemon_integration_tests
    devour_runtime_workflow_tests devour_cli_confirmation_tests
    PROPERTIES QT_QML_MODULE_NO_IMPORT_SCAN TRUE)
add_executable(devour_tui_tests tests/qt/TuiTests.cpp
    tests/unit/TuiPresentationTests.cpp tests/unit/TuiTranslationTests.cpp
    tests/qt/TuiRuntimeTests.cpp)
target_link_libraries(devour_tui_tests PRIVATE devour_product_tui)
set_target_properties(devour_tui_tests PROPERTIES QT_QML_MODULE_NO_IMPORT_SCAN TRUE)
devour_enable_warnings(devour_tui_tests)
foreach(selector IN ITEMS layout commands terminal-contract runtime-bridge translations workflows confirmations)
    add_test(NAME cli-a11.${selector} COMMAND devour_tui_tests ${selector})
    set_tests_properties(cli-a11.${selector} PROPERTIES LABELS "cli-a11" TIMEOUT 45)
endforeach()
# A11 artifact scripts assert Windows PE/COFF/static CRT. Linux retains
# package/license, ELF/graph/no-demo and redirected contracts in A16.
if(WIN32)
    add_test(NAME cli-a11.ftxui-build-receipt COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/tests/scripts/test_tui_build.py"
        --source "${PROJECT_SOURCE_DIR}" --build "${CMAKE_BINARY_DIR}"
        --binary "$<TARGET_FILE:devour>" --receipt "${CMAKE_BINARY_DIR}/cli-a11-ftxui-build-receipt.json")
    add_test(NAME cli-a11.no-demo-production COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/tests/scripts/test_tui_production.py"
        --source "${PROJECT_SOURCE_DIR}" --build "${CMAKE_BINARY_DIR}" --binary "$<TARGET_FILE:devour>")
    set_tests_properties(cli-a11.ftxui-build-receipt cli-a11.no-demo-production
        PROPERTIES LABELS "cli-a11" TIMEOUT 45)
endif()
add_custom_target(devour_cli_a11_tests DEPENDS devour devour_tui_tests)
