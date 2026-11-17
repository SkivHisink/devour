cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR
   NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

include("${DEVOUR_SOURCE_DIR}/scripts/mobile-build-common.cmake")

set(DEVOUR_PRODUCTION_RUNTIME ON)
set(DEVOUR_MANIFEST_SIGNING_KEY_ID contract-probe)
set(DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX
    0000000000000000000000000000000000000000000000000000000000000000)
set(command cmake --preset mobile-contract)
devour_append_production_client_configuration(command)

foreach(required_argument IN ITEMS
        -DDEVOUR_ENABLE_DEMO_MODE=OFF
        -DDEVOUR_ENABLE_CLIENT_LIFECYCLE=ON
        -DDEVOUR_REQUIRE_PRODUCTION_RUNTIME=ON
        -DDEVOUR_MANIFEST_SIGNING_KEY_ID=contract-probe
        -DDEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX=0000000000000000000000000000000000000000000000000000000000000000
        -DDEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID=
        -DDEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX=)
    list(FIND command "${required_argument}" argument_index)
    if(argument_index LESS 0)
        message(FATAL_ERROR
            "Production mobile configure command lost '${required_argument}'")
    endif()
endforeach()

foreach(argument IN LISTS command)
    if(argument MATCHES "CLIENT_API_(BASE_URL|ORIGINS)")
        message(FATAL_ERROR "Mobile configure unexpectedly compiled a bootstrap server")
    endif()
endforeach()

set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID contract-next)
string(REPEAT "1" 64 DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX)
set(overlap_command cmake --preset mobile-contract)
devour_append_production_client_configuration(overlap_command)
foreach(required_argument IN ITEMS
        -DDEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID=contract-next
        -DDEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX=1111111111111111111111111111111111111111111111111111111111111111)
    list(FIND overlap_command "${required_argument}" argument_index)
    if(argument_index LESS 0)
        message(FATAL_ERROR "Production mobile command lost overlap pin '${required_argument}'")
    endif()
endforeach()

set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "")
set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "")
set(retired_command cmake --preset mobile-contract)
devour_append_production_client_configuration(retired_command)
foreach(required_argument IN ITEMS
        -DDEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID=
        -DDEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX=)
    list(FIND retired_command "${required_argument}" argument_index)
    if(argument_index LESS 0)
        message(FATAL_ERROR "Production mobile command did not explicitly clear retired pin")
    endif()
endforeach()

set(DEVOUR_PRODUCTION_RUNTIME OFF)
set(shell_command cmake --preset shell-contract)
devour_append_production_client_configuration(shell_command)
list(LENGTH shell_command shell_command_length)
if(NOT shell_command_length EQUAL 3)
    message(FATAL_ERROR
        "Non-production mobile configure command gained production arguments")
endif()

message(STATUS "Mobile verifier production helper contract passed")
