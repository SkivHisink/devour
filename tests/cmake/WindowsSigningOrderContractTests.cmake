cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR
   NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

set(project_file "${DEVOUR_SOURCE_DIR}/CMakeLists.txt")
set(desktop_verifier
    "${DEVOUR_SOURCE_DIR}/scripts/verify-windows-desktop.ps1")
set(signing_verifier
    "${DEVOUR_SOURCE_DIR}/scripts/verify-windows-authenticode-signing.ps1")
foreach(required_file IN ITEMS
        "${project_file}" "${desktop_verifier}" "${signing_verifier}")
    if(NOT EXISTS "${required_file}" OR IS_DIRECTORY "${required_file}")
        message(FATAL_ERROR
            "Windows signing-order contract input is missing: ${required_file}")
    endif()
endforeach()

file(READ "${project_file}" project_text)
foreach(required_project_gate IN ITEMS
        "DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE"
        "DEVOUR_WINDOWS_AGENT_SIGNER_CERTIFICATE_SHA256"
        "The pre-signed packaged agent SHA-256 must equal DEVOUR_WINDOWS_AGENT_EXPECTED_SHA256 compiled into the client"
        "DEVOUR_WINDOWS_SIGNED_AGENT_BOUND_CONFIGURED"
        "PROGRAMS \"\${DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE}\""
        "devour.windows-agent-binding.v1"
        "EXACT_AGENT_SHA256_COMPILED_INTO_CLIENT"
        "SIGNED_AGENT_BYTES_BOUND_NOT_INSTALLED_OR_LIVE_ACCEPTED")
    string(FIND "${project_text}" "${required_project_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows signed-agent build contract lost ${required_project_gate}")
    endif()
endforeach()

file(READ "${desktop_verifier}" desktop_text)
foreach(required_desktop_gate IN ITEMS
        "SignedAgentExecutable"
        "ExpectedAgentSigningCertificateSha256"
        "Get-AuthenticodeSignature"
        "TimeStamperCertificate"
        "DEVOUR_WINDOWS_PACKAGED_AGENT_EXECUTABLE"
        "Devour.windows-agent-binding.json"
        "Get-AsciiTokenCount"
        "deriveUnsignedAgentHash"
        "cmake --build --preset desktop-windows-release --target devour-vpn-agent"
        "Derived current privileged-agent SHA-256"
        "Packaged Windows client must embed the exact signed-agent SHA-256 once")
    string(FIND "${desktop_text}" "${required_desktop_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows desktop verifier lost signed-agent gate ${required_desktop_gate}")
    endif()
endforeach()

file(READ "${signing_verifier}" signing_text)
foreach(required_signing_gate IN ITEMS
        "ValidateSet('Agent', 'Final')"
        "@('bin/devour-vpn-agent.exe')"
        "@('bin/Devour.exe', 'provision-agent.ps1')"
        "Final signing changed the pre-signed privileged agent"
        "Final signed client does not embed the exact signed-agent SHA-256 once"
        "devour.windows-agent-signing-proof.v1"
        "devour.windows-signing-proof.v2"
        "RBWSA004 PASS"
        "RBWSF004 PASS")
    string(FIND "${signing_text}" "${required_signing_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows signing verifier lost ordered gate ${required_signing_gate}")
    endif()
endforeach()

message(STATUS "Windows two-phase Authenticode signing-order contract passed")
