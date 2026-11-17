cmake_minimum_required(VERSION 3.24)
if(NOT DEVOUR_SOURCE_DIR OR NOT DEVOUR_TEST_OUTPUT_DIR)
    message(FATAL_ERROR "Source and test output directories are required")
endif()
file(MAKE_DIRECTORY "${DEVOUR_TEST_OUTPUT_DIR}/source")
file(WRITE "${DEVOUR_TEST_OUTPUT_DIR}/Qt6Core.lib" "public core fixture")
file(WRITE "${DEVOUR_TEST_OUTPUT_DIR}/Qt6Widgets.lib" "public widgets fixture")
file(SHA256 "${DEVOUR_TEST_OUTPUT_DIR}/Qt6Core.lib" core_pin)
file(SHA256 "${DEVOUR_TEST_OUTPUT_DIR}/Qt6Widgets.lib" widgets_pin)
file(WRITE "${DEVOUR_TEST_OUTPUT_DIR}/source/CMakeLists.txt" [=[
cmake_minimum_required(VERSION 3.24)
project(QtOverrideGraph LANGUAGES NONE)
set(WIN32 TRUE)
set(MSVC TRUE)
set(CMAKE_BUILD_TYPE Release)
if(NOT DEFINED DEVOUR_WINDOWS_STATIC_QT)
    set(DEVOUR_WINDOWS_STATIC_QT ON)
endif()
add_library(Qt6::Core STATIC IMPORTED)
add_library(Qt6::Widgets STATIC IMPORTED)
foreach(component Core Widgets)
    set_target_properties(Qt6::${component} PROPERTIES
        IMPORTED_CONFIGURATIONS "RELWITHDEBINFO"
        IMPORTED_LOCATION_RELEASE "original-${component}.lib"
        IMPORTED_LOCATION_MINSIZEREL "original-${component}.lib"
        IMPORTED_LOCATION_RELWITHDEBINFO "original-${component}.lib")
endforeach()
include("${DEVOUR_HELPER}")
devour_use_windows_qt_libraries("${CORE}" "${CORE_PIN}" "${WIDGETS}" "${WIDGETS_PIN}")
foreach(component Core Widgets)
    string(TOUPPER "${component}" argument)
    foreach(configuration RELEASE RELWITHDEBINFO MINSIZEREL)
        get_target_property(location Qt6::${component} IMPORTED_LOCATION_${configuration})
        if(EXPECT_OVERRIDE)
            file(REAL_PATH "${${argument}}" expected)
        else()
            set(expected "original-${component}.lib")
        endif()
        if(NOT location STREQUAL expected)
            message(FATAL_ERROR "Imported graph selected an unexpected ${component} archive")
        endif()
    endforeach()
endforeach()
]=])
function(configure_case name should_pass expected_error)
    execute_process(COMMAND "${CMAKE_COMMAND}"
        -G Ninja
        -S "${DEVOUR_TEST_OUTPUT_DIR}/source"
        -B "${DEVOUR_TEST_OUTPUT_DIR}/${name}"
        "-DDEVOUR_HELPER=${DEVOUR_SOURCE_DIR}/cmake/WindowsQtLibraryOverrides.cmake"
        ${ARGN}
        RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
    string(REGEX REPLACE "[ \t\r\n]+" " " diagnostic "${output}${error}")
    if(should_pass)
        if(NOT result EQUAL 0)
            message(FATAL_ERROR "${name} failed: ${output}${error}")
        endif()
    elseif(result EQUAL 0 OR NOT diagnostic MATCHES "${expected_error}")
        message(FATAL_ERROR "${name} did not reject the unsafe graph: ${output}${error}")
    endif()
    message(STATUS "${name}: PASS")
endfunction()
set(pair
    "-DCORE=${DEVOUR_TEST_OUTPUT_DIR}/Qt6Core.lib" "-DCORE_PIN=${core_pin}"
    "-DWIDGETS=${DEVOUR_TEST_OUTPUT_DIR}/Qt6Widgets.lib" "-DWIDGETS_PIN=${widgets_pin}")
configure_case(legacy-default TRUE "")
configure_case(pinned-imported-configurations TRUE "" ${pair} -DEXPECT_OVERRIDE=ON)
configure_case(partial-pair FALSE "requires an existing archive"
    "-DCORE=${DEVOUR_TEST_OUTPUT_DIR}/Qt6Core.lib" "-DCORE_PIN=${core_pin}")
configure_case(dynamic-qt-rejected FALSE "static Release build"
    ${pair} -DDEVOUR_WINDOWS_STATIC_QT=OFF)
configure_case(malformed-pin FALSE "exact lowercase SHA-256"
    ${pair} -DCORE_PIN=invalid)
file(APPEND "${DEVOUR_TEST_OUTPUT_DIR}/Qt6Widgets.lib" " changed")
configure_case(tampered-archive FALSE "SHA-256 mismatch" ${pair})
