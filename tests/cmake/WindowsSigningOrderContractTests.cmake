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
set(workflow
    "${DEVOUR_SOURCE_DIR}/.github/workflows/cross-platform-release-proof.yml")
foreach(required_file IN ITEMS
        "${project_file}" "${desktop_verifier}" "${signing_verifier}"
        "${workflow}")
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

file(READ "${workflow}" workflow_text)
foreach(job IN ITEMS
        windows-x64 windows-agent-signing windows-agent-bound
        windows-security windows-signing)
    string(FIND "${workflow_text}" "  ${job}:" "${job}_index")
    if(${job}_index LESS 0)
        message(FATAL_ERROR "Windows release workflow lost job '${job}'")
    endif()
endforeach()
if(NOT (windows-x64_index LESS windows-agent-signing_index AND
        windows-agent-signing_index LESS windows-agent-bound_index AND
        windows-agent-bound_index LESS windows-security_index AND
        windows-security_index LESS windows-signing_index))
    message(FATAL_ERROR
        "Windows release jobs are not ordered agent-signing -> binding -> security -> final-signing")
endif()

math(EXPR agent_signing_length
    "${windows-agent-bound_index} - ${windows-agent-signing_index}")
string(SUBSTRING "${workflow_text}" ${windows-agent-signing_index}
    ${agent_signing_length} agent_signing_job)
foreach(required_agent_job_gate IN ITEMS
        "needs: windows-x64"
        "environment: windows-production-signing"
        "--sign-relative 'bin/devour-vpn-agent.exe'"
        "-Phase Agent"
        "windows-x64-signed-agent-seed")
    string(FIND "${agent_signing_job}" "${required_agent_job_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows agent-signing job lost ${required_agent_job_gate}")
    endif()
endforeach()
foreach(forbidden_agent_job_gate IN ITEMS
        "--sign-relative 'bin/Devour.exe'"
        "--sign-relative 'provision-agent.ps1'")
    string(FIND "${agent_signing_job}" "${forbidden_agent_job_gate}" gate_index)
    if(NOT gate_index LESS 0)
        message(FATAL_ERROR
            "Windows agent-signing job owns later-stage payload ${forbidden_agent_job_gate}")
    endif()
endforeach()

math(EXPR agent_bound_length
    "${windows-security_index} - ${windows-agent-bound_index}")
string(SUBSTRING "${workflow_text}" ${windows-agent-bound_index}
    ${agent_bound_length} agent_bound_job)
foreach(required_agent_bound_gate IN ITEMS
        "needs: windows-agent-signing"
        "devour.windows-agent-signing-proof.v1"
        "Signed-agent ZIP does not match its identity proof"
        "-SignedAgentExecutable"
        "-ExpectedAgentSigningCertificateSha256"
        "windows-x64-agent-bound-unsigned-client-proof")
    string(FIND "${agent_bound_job}" "${required_agent_bound_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows signed-agent binding job lost ${required_agent_bound_gate}")
    endif()
endforeach()

math(EXPR security_length
    "${windows-signing_index} - ${windows-security_index}")
string(SUBSTRING "${workflow_text}" ${windows-security_index}
    ${security_length} security_job)
foreach(required_security_gate IN ITEMS
        "needs: windows-agent-bound"
        "windows-x64-agent-bound-unsigned-client-proof"
        "verify-release-security.sh")
    string(FIND "${security_job}" "${required_security_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows security job lost agent-bound input gate ${required_security_gate}")
    endif()
endforeach()

string(SUBSTRING "${workflow_text}" ${windows-signing_index} -1 final_signing_job)
foreach(required_final_job_gate IN ITEMS
        "needs: windows-security"
        "environment: windows-production-signing"
        "--sign-relative 'bin/Devour.exe'"
        "--sign-relative 'provision-agent.ps1'"
        "-Phase Final")
    string(FIND "${final_signing_job}" "${required_final_job_gate}" gate_index)
    if(gate_index LESS 0)
        message(FATAL_ERROR
            "Windows final-signing job lost ${required_final_job_gate}")
    endif()
endforeach()
string(FIND "${final_signing_job}"
    "--sign-relative 'bin/devour-vpn-agent.exe'" forbidden_agent_resign)
if(NOT forbidden_agent_resign LESS 0)
    message(FATAL_ERROR
        "Windows final-signing job must preserve the already bound agent bytes")
endif()

message(STATUS "Windows two-phase Authenticode signing-order contract passed")
