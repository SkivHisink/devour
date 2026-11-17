include_guard(GLOBAL)

set(DEVOUR_MANIFEST_SIGNING_KEY_ID "" CACHE STRING
    "Current pinned manifest/catalog signing key identifier")
set(DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX "" CACHE STRING
    "Current pinned raw Ed25519 public key as 64 hexadecimal characters")
set(DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID "" CACHE STRING
    "Optional next pinned manifest/catalog signing key identifier")
set(DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX "" CACHE STRING
    "Optional next pinned raw Ed25519 public key as 64 hexadecimal characters")

function(devour_validate_signing_key_pair key_id key_hex label)
    string(LENGTH "${key_id}" key_id_length)
    if(key_id_length LESS 1 OR key_id_length GREATER 64 OR
       NOT "${key_id}" MATCHES "^[a-z0-9][a-z0-9._-]*$")
        message(FATAL_ERROR
            "${label} signing key ID must be a 1-64 character lowercase token")
    endif()
    string(LENGTH "${key_hex}" key_hex_length)
    if(NOT key_hex_length EQUAL 64 OR NOT "${key_hex}" MATCHES "^[0-9A-Fa-f]+$")
        message(FATAL_ERROR
            "${label} signing public key must contain exactly 64 hexadecimal characters")
    endif()
endfunction()

# Release wrappers must forward empty next values too, so reusing a build
# directory cannot accidentally retain a pin that this invocation removed.
function(devour_append_signing_trust_configuration command_variable)
    set(DEVOUR_ENABLE_CLIENT_LIFECYCLE ON)
    devour_validate_client_signing_trust()
    set(command "${${command_variable}}")
    list(APPEND command
        "-DDEVOUR_MANIFEST_SIGNING_KEY_ID=${DEVOUR_MANIFEST_SIGNING_KEY_ID}"
        "-DDEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX=${DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX}"
        "-DDEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID=${DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID}"
        "-DDEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX=${DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX}")
    set(${command_variable} "${command}" PARENT_SCOPE)
endfunction()

# Validate even disabled-lifecycle builds when values were supplied: these
# values are substituted into a C++ header, so unvalidated input must not leak
# through merely because this artifact does not enable the network lifecycle.
function(devour_validate_client_signing_trust)
    if(NOT DEVOUR_ENABLE_CLIENT_LIFECYCLE AND
       "${DEVOUR_MANIFEST_SIGNING_KEY_ID}" STREQUAL "" AND
       "${DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX}" STREQUAL "" AND
       "${DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID}" STREQUAL "" AND
       "${DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX}" STREQUAL "")
        return()
    endif()

    devour_validate_signing_key_pair(
        "${DEVOUR_MANIFEST_SIGNING_KEY_ID}"
        "${DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX}" "Current")

    if("${DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID}" STREQUAL "" AND
       "${DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX}" STREQUAL "")
        return()
    endif()
    devour_validate_signing_key_pair(
        "${DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID}"
        "${DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX}" "Next")
    if("${DEVOUR_MANIFEST_SIGNING_KEY_ID}" STREQUAL
       "${DEVOUR_MANIFEST_NEXT_SIGNING_KEY_ID}")
        message(FATAL_ERROR "Current and next signing key IDs must be distinct")
    endif()
    string(TOLOWER "${DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX}" current_hex)
    string(TOLOWER "${DEVOUR_MANIFEST_NEXT_SIGNING_PUBLIC_KEY_HEX}" next_hex)
    if(current_hex STREQUAL next_hex)
        message(FATAL_ERROR "Current and next signing public keys must be distinct")
    endif()
endfunction()
