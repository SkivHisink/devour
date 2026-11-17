cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR
   NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

function(read_required relative_path output_variable)
    set(path "${DEVOUR_SOURCE_DIR}/${relative_path}")
    if(NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
        message(FATAL_ERROR "Required WireGuardNT contract file is missing: ${path}")
    endif()
    file(READ "${path}" contents)
    set(${output_variable} "${contents}" PARENT_SCOPE)
endfunction()

read_required("cmake/ProtocolEnginePins.cmake" pins_source)
read_required("CMakeLists.txt" cmake_source)
read_required("scripts/fetch-windows-wireguardnt-engine.ps1" fetch_source)
read_required("scripts/provision-agent.ps1" provision_source)
read_required("scripts/verify-windows-desktop.ps1" verifier_source)
read_required(".github/workflows/cross-platform-release-proof.yml"
    workflow_source)

foreach(required_pin IN ITEMS
        DEVOUR_WIREGUARDNT_VERSION
        1[.]1
        dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace
        b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3
        c73ffdc13cdb6a85737c68af91ad99c80150d4c09336f01f4d45b04e979b811e
        899d95154986f755d02fea5da6781c6054c83f8b1d32bf28eadeb9fbce0e9003)
    if(NOT pins_source MATCHES "${required_pin}")
        message(FATAL_ERROR "WireGuardNT pins lost '${required_pin}'")
    endif()
endforeach()

foreach(required_cmake_gate IN ITEMS
        DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY
        DEVOUR_WINDOWS_WIREGUARDNT_MANIFEST
        DEVOUR_WINDOWS_WIREGUARDNT_CONFIGURED
        RWGNT001
        AUTHENTICODE_VALID_TIMESTAMPED
        SIDE_BY_SIDE_NO_INSTALL_TIME_NETWORK
        "engines/wireguard")
    if(NOT cmake_source MATCHES "${required_cmake_gate}")
        message(FATAL_ERROR
            "WireGuardNT configure/package gate lost '${required_cmake_gate}'")
    endif()
endforeach()

foreach(required_fetch_gate IN ITEMS
        RWGNT001
        "download[.]wireguard[.]com/wireguard-nt/wireguard-nt-1[.]1[.]zip"
        SignatureType
        TimeStamperCertificate
        signerCertificateSha256
        LicenseRef-WireGuardNT-Prebuilt
        "wireguard-nt/bin/amd64/wireguard[.]dll"
        UPSTREAM_SIGNED_ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED)
    if(NOT fetch_source MATCHES "${required_fetch_gate}")
        message(FATAL_ERROR
            "WireGuardNT fetch verifier lost '${required_fetch_gate}'")
    endif()
endforeach()

foreach(required_provision_gate IN ITEMS
        WireGuardArchiveSha256
        WireGuardDllSha256
        AllowPinnedWireGuardDownload
        packagedWireGuardDll
        "wireguard[.]dll"
        ExpectedArchiveSha256
        Get-CertificateSha256
        "SIDE_BY_SIDE_NO_INSTALL_TIME_NETWORK")
    if(NOT provision_source MATCHES "${required_provision_gate}" AND
       NOT fetch_source MATCHES "${required_provision_gate}")
        message(FATAL_ERROR
            "WireGuardNT provision gate lost '${required_provision_gate}'")
    endif()
endforeach()
if(provision_source MATCHES "wireguard-nt-0[.]10[.]1[.]zip" OR
   provision_source MATCHES "Expand-Archive -Path [$]archive")
    message(FATAL_ERROR
        "WireGuardNT provisioning regained an obsolete or broad archive path")
endif()

foreach(required_verifier_gate IN ITEMS
        WireGuardNtLibrary
        WireGuardNtManifest
        WireGuardNT
        RWGNT001
        signerCertificateSha256
        "wireguard-nt-license[.]txt")
    if(NOT verifier_source MATCHES "${required_verifier_gate}")
        message(FATAL_ERROR
            "Windows package verifier lost WireGuardNT gate '${required_verifier_gate}'")
    endif()
endforeach()

foreach(required_workflow_gate IN ITEMS
        DEVOUR_CI_WINDOWS_WIREGUARDNT_LIBRARY
        DEVOUR_CI_WINDOWS_WIREGUARDNT_MANIFEST
        WireGuardNtLibrary
        WireGuardNtManifest)
    if(NOT workflow_source MATCHES "${required_workflow_gate}")
        message(FATAL_ERROR
            "Windows CI lost WireGuardNT gate '${required_workflow_gate}'")
    endif()
endforeach()

message(STATUS "Windows WireGuardNT package contract passed")
