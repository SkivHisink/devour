cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

function(read_required relative_path output)
    set(path "${DEVOUR_SOURCE_DIR}/${relative_path}")
    if(NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
        message(FATAL_ERROR
            "Missing Hysteria2 runtime contract file ${relative_path}")
    endif()
    file(READ "${path}" contents)
    set(${output} "${contents}" PARENT_SCOPE)
endfunction()

read_required(
    "src/agent/windows/WindowsHysteria2Runtime.h"
    runtime_header)
read_required(
    "src/agent/windows/WindowsHysteria2Runtime.cpp"
    runtime_source)
read_required("src/agent/Hysteria2ClientConfig.cpp" renderer_source)
read_required("agent/windows/AgentServiceMain.cpp" service_source)
read_required("scripts/provision-agent.ps1" provision_source)
read_required("scripts/verify-windows-desktop.ps1" verifier_source)
read_required("scripts/fetch-windows-hysteria-engine.ps1" fetch_source)
read_required("scripts/build-hysteria-engine.ps1" builder_source)
read_required("scripts/build-windows-engines-from-source.ps1"
    windows_builder_source)
read_required(
    "packaging/hysteria-v2.12.1-security/compress-v1.18.7-crypto-v0.56.0.patch"
    dependency_patch_source)
read_required("cmake/ProtocolEnginePins.cmake" pins_source)
read_required("CMakeLists.txt" cmake_source)

read_required(
    "src/agent/windows/WindowsChildHandleList.h"
    child_handle_source)
read_required("src/agent/windows/WindowsUserspaceRuntimeSupport.cpp" process_support)
set(runtime_contract "${runtime_header}${runtime_source}${child_handle_source}${process_support}")
foreach(required_runtime IN ITEMS
        WindowsHysteria2BootstrapLuid
        windowsHysteria2AdapterGuid
        EVP_md5
        PIPE_REJECT_REMOTE_CLIENTS
        ConvertStringSecurityDescriptorToSecurityDescriptorW
        SDDL_REVISION_1
        GetNamedPipeClientProcessId
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        JOB_OBJECT_UILIMIT_HANDLES
        "createRestrictedWindowsEngineProcess\\(WindowsEnginePrivileges::WintunDeviceInstallation"
        holdWindowsVerifiedImage
        CREATE_SUSPENDED
        WindowsChildHandleList
        "attributes[.]initialize"
        "startup[.]lpAttributeList = attributes[.]get"
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST
        AssignProcessToJobObject
        "--disable-update-check"
        "connected to server"
        ConvertInterfaceAliasToLuid
        GetIfEntry2
        install
        remove
        isValidWindowsHysteria2RuntimeConfiguration)
    if(NOT runtime_contract MATCHES "${required_runtime}")
        message(FATAL_ERROR
            "Windows Hysteria2 runtime lost fail-closed contract '${required_runtime}'")
    endif()
endforeach()

if(runtime_source MATCHES "disableGlobalGuard")
    message(FATAL_ERROR
        "Tunnel cleanup must retain global protection until explicit user release")
endif()

foreach(required_renderer IN ITEMS
        Hysteria2TunnelInterfaceName
        "100.100.100.101/30"
        "2001::ffff:ffff:ffff:fff1/126"
        "strict: true"
        ipv4Exclude
        ipv6Exclude
        insecure
        pinSHA256)
    if(NOT renderer_source MATCHES "${required_renderer}")
        message(FATAL_ERROR
            "Hysteria2 protected renderer lost '${required_renderer}'")
    endif()
endforeach()

foreach(required_composition IN ITEMS
        DEVOUR_HYSTERIA_WINDOWS_SHA256
        EnableHysteria2
        Hysteria2ExecutablePath
        Hysteria2ExecutableSha256
        WindowsHysteria2Runtime
        Hysteria2Adapter
        ProtocolEngineKind::Hysteria2
        windowsUserspaceSlotIdentity
        WindowsHysteria2RuntimePool
        VpnAdapterRegistry
        supportedProtocolCodes)
    if(NOT service_source MATCHES "${required_composition}")
        message(FATAL_ERROR
            "Windows agent lost Hysteria2 composition '${required_composition}'")
    endif()
endforeach()

foreach(required_provision IN ITEMS
        EnableHysteria2
        Test-Hysteria2Bundle
        Install-Hysteria2Engine
        PinnedHysteria2Sha256
        RHY20004
        sourceTreeDigest
        LegacyHysteria2EngineFiles
        Remove-LegacyEngineFiles
        hysteria-app-v2[.]12[.]1[.]tar[.]gz
        compress-v1[.]18[.]7-crypto-v0[.]56[.]0[.]patch
        goOpenPgpLinked
        Hysteria2ExecutablePath
        Hysteria2ExecutableSha256
        LOCAL_SYSTEM_ONLY_NAMED_PIPE
        JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE
        Set-RestrictedAcl
        Set-RestrictedRegistryAcl)
    if(NOT provision_source MATCHES "${required_provision}")
        message(FATAL_ERROR
            "Windows provisioning lost Hysteria2 gate '${required_provision}'")
    endif()
endforeach()

foreach(required_verifier IN ITEMS
        Hysteria2Executable
        Hysteria2Manifest
        DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE
        DEVOUR_WINDOWS_HYSTERIA_MANIFEST
        "engines/hysteria2/hysteria.exe"
        RHY20004
        compress-v1[.]18[.]7-crypto-v0[.]56[.]0[.]patch
        goOpenPgpLinked)
    if(NOT verifier_source MATCHES "${required_verifier}")
        message(FATAL_ERROR
            "Windows verifier lost Hysteria2 package gate '${required_verifier}'")
    endif()
endforeach()

foreach(required_fetch IN ITEMS
        build-windows-engines-from-source[.]ps1
        "-Engine hysteria"
        "-FlatOutput")
    if(NOT fetch_source MATCHES "${required_fetch}")
        message(FATAL_ERROR
            "Hysteria2 compatibility entry point lost '${required_fetch}'")
    endif()
endforeach()
if(fetch_source MATCHES "build-hysteria-engine")
    message(FATAL_ERROR
        "Windows Hysteria2 entry point must not use the Docker builder")
endif()

# Windows RHY20004 is built offline from the vendored source tree.
# Compare with the canonical revision pin rather than duplicating an old digest.
string(REGEX MATCH
    "set\\(DEVOUR_HYSTERIA_WINDOWS_SOURCE_TREE_DIGEST[ \t\r\n]+\"([a-f0-9]+)\""
    canonical_hy2_digest "${pins_source}")
if(NOT canonical_hy2_digest)
    message(FATAL_ERROR "Canonical Windows Hy2 source digest is missing")
endif()
set(contract_hy2_digest "${CMAKE_MATCH_1}")
foreach(required_windows_builder IN ITEMS
        RHY20004
        "${contract_hy2_digest}"
        third_party/hysteria
        "'github[.]com/klauspost/compress' = 'v1[.]18[.]7'"
        "'golang[.]org/x/crypto' = 'v0[.]56[.]0'"
        "-mod=vendor"
        "GOPROXY = 'off'"
        goOpenPgpLinked
        "golang[.]org/x/crypto/openpgp"
        Invoke-ReproducibleBuild
        "rebuilds are not byte-for-byte reproducible"
        Remove-WorkDirectory
        "1[.][.]20"
        "Start-Sleep -Milliseconds 250"
        LOCAL_SYSTEM_ONLY_NAMED_PIPE
        VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD)
    if(NOT windows_builder_source MATCHES "${required_windows_builder}")
        message(FATAL_ERROR
            "Windows Hysteria2 vendored source builder lost '${required_windows_builder}'")
    endif()
endforeach()

# The Docker builder remains the Linux RHY2L002 path only.
foreach(required_builder IN ITEMS
        RHY2L002
        91c411e8ba1330570db36285eb72829dcab9270550f675f4d9838c02c56f9841
        59d455307e061a891b3a7793ba5808a5d87f839b23ba23c76b63e7de12a848d6
        github[.]com/klauspost/compress@v1[.]18[.]7
        goOpenPgpLinked
        "golang[.]org/x/crypto/openpgp"
        Invoke-HysteriaBuild
        firstName
        secondName
        Remove-TemporaryDirectory
        "1[.][.]20"
        "Start-Sleep -Milliseconds 250"
        SOURCE_OVERLAY_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD)
    if(NOT builder_source MATCHES "${required_builder}")
        message(FATAL_ERROR
            "Hysteria2 reproducible source builder lost '${required_builder}'")
    endif()
endforeach()

if(NOT dependency_patch_source MATCHES
       "github[.]com/klauspost/compress v1[.]18[.]7" OR
   NOT dependency_patch_source MATCHES
       "github[.]com/klauspost/compress v1[.]17[.]9")
    message(FATAL_ERROR
        "Hysteria2 dependency patch lost the exact security-only transition")
endif()

foreach(required_pin IN ITEMS
        DEVOUR_HYSTERIA_TAG
        DEVOUR_HYSTERIA_COMMIT
        DEVOUR_HYSTERIA_TREE
        DEVOUR_HYSTERIA_GO_VERSION
        DEVOUR_HYSTERIA_GO_IMAGE_SHA256
        DEVOUR_HYSTERIA_SOURCE_ARCHIVE_SHA256
        DEVOUR_HYSTERIA_DEPENDENCY_PATCH_SHA256
        DEVOUR_HYSTERIA_COMPRESS_VERSION
        DEVOUR_HYSTERIA_WINDOWS_AMD64_SHA256
        DEVOUR_HYSTERIA_WINDOWS_SOURCE_TREE_DIGEST
        DEVOUR_HYSTERIA_LICENSE_SHA256)
    if(NOT pins_source MATCHES "${required_pin}")
        message(FATAL_ERROR
            "Hysteria2 engine pins lost '${required_pin}'")
    endif()
endforeach()

foreach(required_build IN ITEMS
        WindowsHysteria2Runtime.cpp
        WindowsHysteria2RuntimeTests.cpp
        DEVOUR_WINDOWS_HYSTERIA_CONFIGURED
        DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE
        "engines/hysteria2")
    if(NOT cmake_source MATCHES "${required_build}")
        message(FATAL_ERROR
            "Windows Hysteria2 build/package graph lost '${required_build}'")
    endif()
endforeach()

if(service_source MATCHES
   "supportedProtocols[ \t\r\n]*=[ \t\r\n]*[{][ \t\r\n]*\"hysteria2\"")
    message(FATAL_ERROR
        "Windows agent hardcodes Hysteria2 capability instead of deriving the live adapter registry")
endif()

message(STATUS
    "Windows Hysteria2 runtime/renderer/composition/package contract PASS")
