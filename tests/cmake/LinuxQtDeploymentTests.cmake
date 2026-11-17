cmake_minimum_required(VERSION 3.25)
if(NOT DEFINED DEVOUR_SOURCE_DIR)
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR is required")
endif()
file(READ "${DEVOUR_SOURCE_DIR}/packaging/linux/qt.conf" config)
string(REPLACE "\r\n" "\n" config "${config}")
if(NOT config STREQUAL "[Paths]\nPrefix=..\nLibraries=lib/devour\nPlugins=lib/devour/plugins\nQmlImports=lib/devour/qml\n")
    message(FATAL_ERROR "Embedded Linux Qt search paths must be exactly package-private and relative")
endif()
# Execute the generated content against argument-validating stubs. This proves
# configuration preserves install-time variables and target generator syntax;
# Linux Qt's real deployment and ELF loading remain separate runtime evidence.
if(NOT DEFINED DEVOUR_EXPECT_DEPLOY_EXECUTABLE)
    set(DEVOUR_EXPECT_DEPLOY_EXECUTABLE "$<TARGET_FILE:Devour>")
endif()
if(NOT DEFINED DEVOUR_EXPECT_WAYLAND_PLUGIN)
    set(DEVOUR_EXPECT_WAYLAND_PLUGIN "$<TARGET_FILE:Qt6::QWaylandIntegrationPlugin>")
endif()
function(qt_deploy_qml_imports)
    cmake_parse_arguments(arg "" "TARGET;QML_DIR;PLUGINS_DIR;PLUGINS_FOUND" "" ${ARGN})
    if(arg_UNPARSED_ARGUMENTS OR NOT arg_TARGET STREQUAL Devour OR
       NOT arg_QML_DIR STREQUAL lib/devour/qml OR
       NOT arg_PLUGINS_DIR STREQUAL lib/devour/plugins OR NOT arg_PLUGINS_FOUND)
        message(FATAL_ERROR "Private QML deploy arguments were not preserved")
    endif()
    set("${arg_PLUGINS_FOUND}" "fixture-qml-plugin" PARENT_SCOPE)
endfunction()
function(qt_deploy_runtime_dependencies)
    cmake_parse_arguments(arg "NO_TRANSLATIONS;GENERATE_QT_CONF"
        "EXECUTABLE;LIB_DIR;PLUGINS_DIR;QML_DIR" "ADDITIONAL_MODULES" ${ARGN})
    set(expected_modules "fixture-qml-plugin;${DEVOUR_EXPECT_WAYLAND_PLUGIN}")
    if(arg_UNPARSED_ARGUMENTS OR arg_GENERATE_QT_CONF OR NOT arg_NO_TRANSLATIONS OR
       NOT arg_EXECUTABLE STREQUAL DEVOUR_EXPECT_DEPLOY_EXECUTABLE OR
       NOT arg_LIB_DIR STREQUAL lib/devour OR
       NOT arg_PLUGINS_DIR STREQUAL lib/devour/plugins OR
       NOT arg_QML_DIR STREQUAL lib/devour/qml OR
       NOT arg_ADDITIONAL_MODULES STREQUAL expected_modules)
        message(FATAL_ERROR "Private Qt deploy arguments were not preserved")
    endif()
    set(DEVOUR_PRIVATE_DEPLOY_TEMPLATE_EXECUTED TRUE PARENT_SCOPE)
endfunction()
if(DEFINED DEVOUR_QT_GENERATED_DEPLOY_SCRIPT)
    include("${DEVOUR_QT_GENERATED_DEPLOY_SCRIPT}")
    if(NOT DEVOUR_PRIVATE_DEPLOY_TEMPLATE_EXECUTED)
        message(FATAL_ERROR "Generated private deploy script did not call the runtime API")
    endif()
    message(STATUS "Generated private deploy script preserves install-time variables and target expansion")
    return()
endif()
set(DEVOUR_LINUX_DEPLOY_TARGET Devour)
file(READ "${DEVOUR_SOURCE_DIR}/cmake/LinuxQtDeploy.cmake.in" template)
string(CONFIGURE "${template}" content @ONLY)
cmake_language(EVAL CODE "${content}")
if(NOT DEVOUR_PRIVATE_DEPLOY_TEMPLATE_EXECUTED)
    message(FATAL_ERROR "Private deploy template did not call the runtime API")
endif()

# Exercise the real helper across configure -> file(GENERATE) -> script execute.
# Qt 6.11's versionless wrapper is a macro forwarding unquoted ARGV, unlike the
# PARSE_ARGV function. Reproduce that actual API boundary, including semicolons
# in CONTENT; a legacy-call mutation must fail as the measured Linux probe did.
string(RANDOM LENGTH 16 ALPHABET abcdef0123456789 regression_id)
set(regression_root "${CMAKE_CURRENT_BINARY_DIR}/out/.codex-tmp/linux-qt-deploy-${regression_id}")
file(MAKE_DIRECTORY "${regression_root}/source" "${regression_root}/legacy-module")
file(READ "${DEVOUR_SOURCE_DIR}/cmake/LinuxQtDeployment.cmake" helper)
string(REPLACE "    qt6_generate_deploy_script(TARGET" "    qt_generate_deploy_script(TARGET"
    legacy_helper "${helper}")
file(WRITE "${regression_root}/legacy-module/LinuxQtDeployment.cmake" "${legacy_helper}")
file(COPY "${DEVOUR_SOURCE_DIR}/cmake/LinuxQtDeploy.cmake.in"
    DESTINATION "${regression_root}/legacy-module")
set(regression_project [=[
cmake_minimum_required(VERSION 3.25)
project(LinuxPrivateQtArgumentRegression LANGUAGES NONE)
# No compiler, Qt installation, executable build or foreign platform generator
# is needed to prove the imported target and deployment-script API boundary.
set(CMAKE_SYSTEM_NAME Linux)
add_executable(Devour IMPORTED GLOBAL)
set_target_properties(Devour PROPERTIES
    IMPORTED_LOCATION "${CMAKE_CURRENT_BINARY_DIR}/fixture-Devour")
add_library(Qt6::QWaylandIntegrationPlugin MODULE IMPORTED GLOBAL)
set_target_properties(Qt6::QWaylandIntegrationPlugin PROPERTIES
    IMPORTED_LOCATION "${CMAKE_CURRENT_BINARY_DIR}/fixture-libqwayland.so")
set(QT_DEFAULT_MAJOR_VERSION 6)
macro(qt_generate_deploy_script)
    if(QT_DEFAULT_MAJOR_VERSION EQUAL 6)
        qt6_generate_deploy_script(${ARGV})
    else()
        message(FATAL_ERROR "qt_generate_deploy_script() is only available in Qt 6.")
    endif()
endmacro()
function(qt6_generate_deploy_script)
    cmake_parse_arguments(PARSE_ARGV 0 arg "" "CONTENT;OUTPUT_SCRIPT;NAME;TARGET" "")
    if(arg_UNPARSED_ARGUMENTS)
        message(FATAL_ERROR "Unexpected arguments: ${arg_UNPARSED_ARGUMENTS}")
    endif()
    if(NOT arg_CONTENT OR NOT arg_OUTPUT_SCRIPT OR NOT arg_TARGET STREQUAL Devour)
        message(FATAL_ERROR "Deployment arguments lost their quoted boundaries")
    endif()
    foreach(literal IN ITEMS "\${QT_DEPLOY_LIB_DIR}" "\${QT_DEPLOY_PLUGINS_DIR}"
            "\${QT_DEPLOY_QML_DIR}" "\${devour_qml_plugins}")
        string(FIND "${arg_CONTENT}" "${literal}" position)
        if(position LESS 0)
            message(FATAL_ERROR "Deployment lost install-time variable ${literal}")
        endif()
    endforeach()
    # Same content normalization and generation operation as Qt 6.11's function.
    list(TRANSFORM arg_CONTENT REPLACE "\\$" "\$")
    set(generated "${CMAKE_CURRENT_BINARY_DIR}/deploy-generated.cmake")
    file(GENERATE OUTPUT "${generated}" CONTENT "${arg_CONTENT}")
    set("${arg_OUTPUT_SCRIPT}" "${generated}" PARENT_SCOPE)
endfunction()
if(DEVOUR_LEGACY_QT_WRAPPER)
    include("@regression_root@/legacy-module/LinuxQtDeployment.cmake")
else()
    include("@DEVOUR_SOURCE_DIR@/cmake/LinuxQtDeployment.cmake")
endif()
devour_generate_linux_qt_deploy_script(Devour deploy_script)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/output-path.txt" "${deploy_script}")
]=])
string(CONFIGURE "${regression_project}" regression_project @ONLY)
file(WRITE "${regression_root}/source/CMakeLists.txt" "${regression_project}")
execute_process(COMMAND "${CMAKE_COMMAND}" -S "${regression_root}/source"
    -B "${regression_root}/fixed" RESULT_VARIABLE configured
    OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(NOT configured EQUAL 0)
    message(FATAL_ERROR "Private Qt helper configure/generate regression failed: ${output} ${error}")
endif()
file(READ "${regression_root}/fixed/output-path.txt" generated_script)
execute_process(COMMAND "${CMAKE_COMMAND}" "-DDEVOUR_SOURCE_DIR=${DEVOUR_SOURCE_DIR}"
    "-DDEVOUR_QT_GENERATED_DEPLOY_SCRIPT=${generated_script}"
    "-DDEVOUR_EXPECT_DEPLOY_EXECUTABLE=${regression_root}/fixed/fixture-Devour"
    "-DDEVOUR_EXPECT_WAYLAND_PLUGIN=${regression_root}/fixed/fixture-libqwayland.so"
    -P "${CMAKE_CURRENT_LIST_FILE}" RESULT_VARIABLE executed
    OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(NOT executed EQUAL 0)
    message(FATAL_ERROR "Private Qt generated-script execution failed: ${output} ${error}")
endif()
execute_process(COMMAND "${CMAKE_COMMAND}" -S "${regression_root}/source"
    -B "${regression_root}/legacy" -DDEVOUR_LEGACY_QT_WRAPPER=ON
    RESULT_VARIABLE refused OUTPUT_VARIABLE output ERROR_VARIABLE error)
file(WRITE "${regression_root}/legacy-refusal.log" "${output}\n${error}")
if(refused EQUAL 0 OR NOT error MATCHES "(Unexpected arguments|lost install-time variable)")
    message(FATAL_ERROR "Legacy versionless Qt wrapper mutation was not rejected: ${output} ${error}")
endif()
message(STATUS "Linux private Qt configure/generate/execute and legacy-wrapper mutation PASS; actual Qt deployment NOT_EXECUTED")
