option(
    DEVOUR_ENABLE_RELEASE_SYMBOLS
    "Generate retained crash symbols for first-party Release binaries"
    OFF
)

if(DEVOUR_ENABLE_RELEASE_SYMBOLS)
    if(CMAKE_CONFIGURATION_TYPES)
        set(_devour_symbol_configurations ${CMAKE_CONFIGURATION_TYPES})
        list(LENGTH _devour_symbol_configurations
            _devour_symbol_configuration_count)
        if(NOT _devour_symbol_configuration_count EQUAL 1 OR
           NOT "Release" IN_LIST _devour_symbol_configurations)
            message(FATAL_ERROR
                "Release symbol generation requires a Release-only multi-config graph")
        endif()
    elseif(NOT CMAKE_BUILD_TYPE STREQUAL "Release")
        message(FATAL_ERROR
            "Release symbol generation requires CMAKE_BUILD_TYPE=Release")
    endif()

    if(MSVC)
        # Keep compiler debug records inside deterministic object files. The
        # shipped executable receives only the reproducible linker debug
        # directory; the full records are retained in the separate PDB.
        set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT
            "$<$<CONFIG:Release>:Embedded>")
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
        add_compile_options(
            "$<$<CONFIG:Release>:-g>"
            "$<$<CONFIG:Release>:-fdebug-prefix-map=${CMAKE_SOURCE_DIR}=/_src>"
            "$<$<CONFIG:Release>:-fdebug-prefix-map=${CMAKE_BINARY_DIR}=/_build>"
            "$<$<CONFIG:Release>:-ffile-prefix-map=${CMAKE_SOURCE_DIR}=/_src>"
            "$<$<CONFIG:Release>:-ffile-prefix-map=${CMAKE_BINARY_DIR}=/_build>"
        )
    else()
        message(FATAL_ERROR
            "Release symbols require MSVC, GNU, Clang, or AppleClang; got '${CMAKE_CXX_COMPILER_ID}'")
    endif()
endif()

function(devour_stage_release_symbols target logical_name)
    if(NOT DEVOUR_ENABLE_RELEASE_SYMBOLS)
        return()
    endif()
    if(NOT TARGET "${target}")
        message(FATAL_ERROR
            "Release-symbol target does not exist: '${target}'")
    endif()
    if(NOT logical_name MATCHES "^[A-Za-z0-9._-]+$")
        message(FATAL_ERROR
            "Release-symbol logical name is unsafe: '${logical_name}'")
    endif()

    set(symbol_root "${CMAKE_BINARY_DIR}/symbols")
    if(MSVC)
        target_link_options(
            "${target}"
            PRIVATE
                "$<$<CONFIG:Release>:/DEBUG:FULL>"
                "$<$<CONFIG:Release>:/PDBALTPATH:%_PDB%>"
        )
        set_target_properties(
            "${target}"
            PROPERTIES
                PDB_NAME "${logical_name}"
                PDB_OUTPUT_DIRECTORY "${symbol_root}"
        )
        set_property(TARGET "${target}" PROPERTY
            DEVOUR_RELEASE_SYMBOL_FILE
            "${symbol_root}/${logical_name}.pdb")
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        if(NOT CMAKE_OBJCOPY OR NOT EXISTS "${CMAKE_OBJCOPY}")
            message(FATAL_ERROR
                "Linux Release symbols require CMAKE_OBJCOPY")
        endif()
        set(symbol_file "${symbol_root}/${logical_name}.debug")
        add_custom_command(
            TARGET "${target}"
            POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${symbol_root}"
            COMMAND "${CMAKE_OBJCOPY}"
                --only-keep-debug "$<TARGET_FILE:${target}>" "${symbol_file}"
            COMMAND "${CMAKE_OBJCOPY}"
                --strip-debug "$<TARGET_FILE:${target}>"
            COMMAND "${CMAKE_OBJCOPY}"
                "--add-gnu-debuglink=${symbol_file}"
                "$<TARGET_FILE:${target}>"
            BYPRODUCTS "${symbol_file}"
            COMMENT "Detaching ${logical_name} DWARF crash symbols"
            VERBATIM
        )
        set_property(TARGET "${target}" PROPERTY
            DEVOUR_RELEASE_SYMBOL_FILE "${symbol_file}")
    elseif(APPLE)
        set_target_properties(
            "${target}"
            PROPERTIES
                XCODE_ATTRIBUTE_DEBUG_INFORMATION_FORMAT "dwarf-with-dsym"
                XCODE_ATTRIBUTE_GCC_GENERATE_DEBUGGING_SYMBOLS YES
        )
        if(NOT CMAKE_GENERATOR STREQUAL "Xcode")
            find_program(DEVOUR_DSYMUTIL_EXECUTABLE dsymutil REQUIRED)
            find_program(DEVOUR_APPLE_STRIP_EXECUTABLE strip REQUIRED)
            set(symbol_bundle
                "${symbol_root}/${logical_name}.dSYM")
            add_custom_command(
                TARGET "${target}"
                POST_BUILD
                COMMAND "${CMAKE_COMMAND}" -E make_directory "${symbol_root}"
                COMMAND "${DEVOUR_DSYMUTIL_EXECUTABLE}"
                    "$<TARGET_FILE:${target}>" -o "${symbol_bundle}"
                COMMAND "${DEVOUR_APPLE_STRIP_EXECUTABLE}"
                    -S "$<TARGET_FILE:${target}>"
                BYPRODUCTS "${symbol_bundle}"
                COMMENT "Detaching ${logical_name} dSYM crash symbols"
                VERBATIM
            )
        endif()
    elseif(ANDROID)
        # android/build.gradle owns FULL native symbol extraction after the
        # CMake Release link. The compile flags above preserve DWARF for it.
        set_property(TARGET "${target}" PROPERTY
            DEVOUR_ANDROID_FULL_RELEASE_SYMBOLS TRUE)
    else()
        message(FATAL_ERROR
            "No Release-symbol staging policy exists for ${CMAKE_SYSTEM_NAME}")
    endif()
endfunction()
