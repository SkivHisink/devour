cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/cmake/ReleaseSymbols.cmake"
    symbol_policy)
foreach(required_policy IN ITEMS
        DEVOUR_ENABLE_RELEASE_SYMBOLS
        "Release-only multi-config graph"
        CMAKE_MSVC_DEBUG_INFORMATION_FORMAT
        Embedded
        "/DEBUG:FULL"
        "/PDBALTPATH:%_PDB%"
        "-fdebug-prefix-map"
        "--only-keep-debug"
        "--strip-debug"
        "--add-gnu-debuglink"
        "dwarf-with-dsym"
        dsymutil
        DEVOUR_ANDROID_FULL_RELEASE_SYMBOLS)
    if(NOT symbol_policy MATCHES "${required_policy}")
        message(FATAL_ERROR
            "Release-symbol policy lost '${required_policy}'")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/CMakeLists.txt" cmake_lists)
file(READ "${DEVOUR_SOURCE_DIR}/qml/CMakeLists.txt" qml_cmake_lists)
string(APPEND cmake_lists "\n${qml_cmake_lists}")
foreach(required_target IN ITEMS
        "devour_stage_release_symbols\\([ \t\r\n]*devour-vpn-agent[ \t\r\n]+devour-vpn-agent\\)"
        "devour_stage_release_symbols\\([ \t\r\n]*devour_linux_privileged_agent[ \t\r\n]+devour-vpn-agent\\)"
        "devour_stage_release_symbols\\([ \t\r\n]*Devour[ \t\r\n]+Devour\\)")
    if(NOT cmake_lists MATCHES "${required_target}")
        message(FATAL_ERROR
            "First-party symbol target wiring lost '${required_target}'")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/cmake/AppleWireGuardExtension.cmake"
    apple_extension)
if(NOT apple_extension MATCHES
   "devour_packet_tunnel_extension DevourPacketTunnel")
    message(FATAL_ERROR "Apple packet-extension dSYM wiring is missing")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/android/build.gradle" android_gradle)
foreach(required_android_policy IN ITEMS
        "buildTypes"
        "release"
        "debugSymbolLevel 'FULL'")
    if(NOT android_gradle MATCHES "${required_android_policy}")
        message(FATAL_ERROR
            "Android FULL native-symbol policy lost '${required_android_policy}'")
    endif()
endforeach()

file(READ "${DEVOUR_SOURCE_DIR}/scripts/build-android-sing-box-engine.ps1"
    android_sing_box_builder)
if(android_sing_box_builder MATCHES "-ldflags '-w" OR
   NOT android_sing_box_builder MATCHES "-ldflags '-buildid='")
    message(FATAL_ERROR
        "Android sing-box builder must retain DWARF and clear only the Go build ID")
endif()
file(READ "${DEVOUR_SOURCE_DIR}/scripts/build-apple-packet-engines-go.sh"
    apple_engine_builder)
if(apple_engine_builder MATCHES "-ldflags='-w" OR
   NOT apple_engine_builder MATCHES "-ldflags='-buildid='")
    message(FATAL_ERROR
        "Apple Go engine builder must retain DWARF and clear only the Go build ID")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/CMakePresets.json" presets_json)
foreach(preset_name IN ITEMS pinned-desktop-release pinned-mobile-release)
    string(JSON preset_count LENGTH "${presets_json}" configurePresets)
    math(EXPR last_preset "${preset_count} - 1")
    set(found_preset FALSE)
    foreach(index RANGE 0 ${last_preset})
        string(JSON candidate_name GET "${presets_json}"
            configurePresets ${index} name)
        if(candidate_name STREQUAL preset_name)
            string(JSON symbol_value GET "${presets_json}"
                configurePresets ${index} cacheVariables
                DEVOUR_ENABLE_RELEASE_SYMBOLS)
            if(NOT symbol_value STREQUAL "ON")
                message(FATAL_ERROR
                    "Preset ${preset_name} does not enable Release symbols")
            endif()
            set(found_preset TRUE)
            break()
        endif()
    endforeach()
    if(NOT found_preset)
        message(FATAL_ERROR "Missing preset ${preset_name}")
    endif()
endforeach()

foreach(verifier_contract IN ITEMS
        "scripts/verify-windows-desktop.ps1|PDB_7_0|Devour.symbols.json|symbols.zip"
        "scripts/verify-unix-desktop.cmake|ELF_DWARF_GNU_DEBUGLINK|MACHO_DSYM|symbols.tar.gz"
        "scripts/verify-android.cmake|FULL native crash-symbol audit|native-debug-symbols.zip|.so.dbg|.debug_info"
        "scripts/verify-ios.cmake|binary/dSYM UUID mismatch|MACHO_DSYM|symbols.tar.gz")
    string(REPLACE "|" ";" verifier_parts "${verifier_contract}")
    list(POP_FRONT verifier_parts verifier_path)
    file(READ "${DEVOUR_SOURCE_DIR}/${verifier_path}" verifier_contents)
    foreach(required_token IN LISTS verifier_parts)
        if(NOT verifier_contents MATCHES "${required_token}")
            message(FATAL_ERROR
                "${verifier_path} lost symbol gate '${required_token}'")
        endif()
    endforeach()
endforeach()

file(READ
    "${DEVOUR_SOURCE_DIR}/.github/workflows/cross-platform-release-proof.yml"
    workflow_contents)
foreach(required_ci_policy IN ITEMS
        "private-crash-symbols"
        "private-native-crash-symbols"
        "symbols.zip"
        "symbols.tar.gz"
        "native-debug-symbols.zip"
        "retention-days: 90")
    if(NOT workflow_contents MATCHES "${required_ci_policy}")
        message(FATAL_ERROR
            "CI private symbol retention lost '${required_ci_policy}'")
    endif()
endforeach()

message(STATUS "Cross-platform Release crash-symbol contract passed")
