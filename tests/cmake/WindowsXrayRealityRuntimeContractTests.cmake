cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

function(read_required relative_path output)
    set(path "${DEVOUR_SOURCE_DIR}/${relative_path}")
    if(NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
        message(FATAL_ERROR "Missing Xray runtime contract file ${relative_path}")
    endif()
    file(READ "${path}" contents)
    set(${output} "${contents}" PARENT_SCOPE)
endfunction()

function(require_contains source label)
    foreach(required IN LISTS ARGN)
        string(FIND "${source}" "${required}" position)
        if(position EQUAL -1)
            message(FATAL_ERROR "${label} lost fail-closed contract '${required}'")
        endif()
    endforeach()
endfunction()

read_required("src/agent/windows/WindowsXrayRealityRuntime.h" runtime_header)
read_required("src/agent/windows/WindowsXrayRealityRuntime.cpp" runtime_source)
read_required("src/agent/windows/WindowsUserspaceRuntimeSupport.cpp" process_support)
read_required("src/agent/XrayRealityClientConfig.cpp" renderer_source)
read_required("agent/windows/AgentServiceMain.cpp" service_source)
read_required("scripts/provision-agent.ps1" provision_source)
read_required("scripts/verify-windows-desktop.ps1" verifier_source)
read_required("scripts/fetch-windows-xray-engine.ps1" fetch_source)
read_required("cmake/ProtocolEnginePins.cmake" pins_source)
read_required("CMakeLists.txt" cmake_source)

set(runtime_contract "${runtime_header}${runtime_source}${process_support}")
require_contains("${runtime_contract}" "Windows Xray runtime"
    WindowsXrayBootstrapLuid
    windowsXrayRealityAdapterGuid
    EVP_md5
    xray.exe
    wintun.dll
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    JOB_OBJECT_UILIMIT_HANDLES
    "createRestrictedWindowsEngineProcess(WindowsEnginePrivileges::WintunDeviceInstallation"
    holdWindowsVerifiedImage
    CREATE_SUSPENDED
    AssignProcessToJobObject
    "run -config=managed-stdin: -format=json -managed-stop-stdin"
    allowWindowsXrayManagedChildToFinish
    record->resumed
    record->stopInput
    "Xray 26.3.27 started"
    GetBestRoute2
    ConvertInterfaceLuidToGuid
    ConvertInterfaceLuidToAlias
    excludedAdapterGuids
    prepare
    prepareUserspaceEndpointLease
    prepareUserspaceStandby
    promoteStandby
    rollback
    releaseMissingInterface
    observeCurrent
    isValidWindowsXrayRealityRuntimeConfiguration)

require_contains("${renderer_source}" "Xray protected renderer"
    XrayRealityTunnelInterfaceName
    "\\\"protocol\\\":\\\"tun\\\""
    "\\\"protocol\\\":\\\"vless\\\""
    "\\\"security\\\":\\\"reality\\\""
    "\\\"show\\\":false"
    "\\\"sockopt\\\":{\\\"interface\\\""
    "\\\"mux\\\":{\\\"enabled\\\":false")

require_contains("${service_source}" "Windows Xray composition"
    DEVOUR_XRAY_WINDOWS_SHA256
    DEVOUR_XRAY_WINDOWS_WINTUN_SHA256
    EnableXrayReality
    XrayExecutablePath
    XrayExecutableSha256
    XrayWintunPath
    XrayWintunSha256
    WindowsXrayRealityRuntime
    XrayRealityAdapter
    ProtocolEngineKind::XrayReality
    windowsUserspaceSlotIdentity
    WindowsXrayRealityRuntimePool
    xray-network
    supportedProtocolCodes)

require_contains("${provision_source}" "Windows Xray provisioning"
    EnableXrayReality
    Test-XrayRealityBundle
    Install-XrayRealityEngine
    RXRY0004
    PinnedXraySha256
    PinnedXraySourceTreeDigest
    LegacyXrayEngineFiles
    Remove-LegacyEngineFiles
    "'Xray-windows-64.zip'"
    XrayExecutablePath
    XrayExecutableSha256
    XrayWintunPath
    XrayWintunSha256
    INHERITED_LENGTH_FRAMED_STDIN_PIPE
    JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE
    UNDERLAY_BOUND_JOURNALED_IPHELPER_WFP
    Set-RestrictedAcl
    Set-RestrictedRegistryAcl)

require_contains("${verifier_source}" "Windows Xray verifier"
    XrayExecutable
    XrayManifest
    DEVOUR_WINDOWS_XRAY_EXECUTABLE
    DEVOUR_WINDOWS_XRAY_MANIFEST
    engines/xray/xray.exe
    engines/xray/wintun.dll
    RXRY0004
    "'Xray-windows-64.zip',")

require_contains("${fetch_source}" "Xray compatibility entry point"
    RXRY0005
    build-windows-engines-from-source.ps1
    "-Engine xray"
    "-FlatOutput")
string(FIND "${fetch_source}" "build-xray-engine" fetch_uses_docker_builder)
if(NOT fetch_uses_docker_builder EQUAL -1)
    message(FATAL_ERROR
        "Windows Xray entry point must not use the Docker/upstream-archive builder")
endif()

# Windows RXRY0005: offline build from the vendored source tree. The upstream
# Xray-windows-64.zip (with its prebuilt xray.exe) is never downloaded.
read_required("scripts/build-windows-engines-from-source.ps1" build_source)
require_contains("${build_source}" "Xray vendored source build"
    RXRY0005
    third_party/xray-core
    0523e3ea3b074d1a1fc6ee1707d7643251fd1506b1fc5bc2f7f497c327a2d8fc
    "'google.golang.org/grpc' = 'v1.83.2'"
    "-gcflags=all=-l=4"
    "core.build=$commitShort"
    NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD
    VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD
    INHERITED_LENGTH_FRAMED_STDIN_PIPE
    JOB_OBJECT_MANAGED_STDIN_EOF_PNP_CLOSE
    UNDERLAY_BOUND_JOURNALED_IPHELPER_WFP
    ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED)
read_required("third_party/xray-core/main/run.go" xray_run_source)
read_required("third_party/xray-core/main/confloader/external/external.go" xray_loader_source)
require_contains("${xray_run_source}" "Xray managed lifetime"
    managed-stop-stdin managed-stdin: io.ReadFull managedStopped "server.Close()")
require_contains("${xray_loader_source}" "Xray managed config framing"
    readManagedStdinConfiguration binary.LittleEndian.Uint32 confloader.MaximumManagedConfigurationBytes io.ReadFull)
read_required("third_party/xray-core/main/managed_routing.go" xray_managed_routing_source)
require_contains("${xray_managed_routing_source}" "Shared Xray managed routing frame byte bound"
    confloader.MaximumManagedConfigurationBytes)
string(REGEX REPLACE "-LegacyNames @[(][^)]*[)]" "" build_source_without_legacy "${build_source}")
foreach(forbidden IN ITEMS "Xray-windows-64.zip" "Invoke-WebRequest" "docker")
    string(FIND "${build_source_without_legacy}" "${forbidden}" forbidden_position)
    if(NOT forbidden_position EQUAL -1)
        message(FATAL_ERROR
            "Windows Xray source build must not reference '${forbidden}'")
    endif()
endforeach()

require_contains("${pins_source}" "Xray engine pins"
    DEVOUR_XRAY_TAG
    DEVOUR_XRAY_COMMIT
    DEVOUR_XRAY_TREE
    DEVOUR_XRAY_GO_VERSION
    DEVOUR_XRAY_WINDOWS_X64_EXECUTABLE_SHA256
    DEVOUR_XRAY_WINDOWS_SOURCE_TREE_DIGEST)
string(FIND "${pins_source}" "DEVOUR_XRAY_WINDOWS_X64_ARCHIVE" windows_archive_pin)
if(NOT windows_archive_pin EQUAL -1)
    message(FATAL_ERROR
        "Windows Xray must not pin an upstream prebuilt release archive")
endif()

require_contains("${cmake_source}" "Xray build/package graph"
    WindowsXrayRealityRuntime.cpp
    WindowsXrayRealityRuntimeTests.cpp
    DEVOUR_WINDOWS_XRAY_CONFIGURED
    DEVOUR_WINDOWS_XRAY_EXECUTABLE
    engines/xray)

string(FIND "${service_source}"
    "supportedProtocols = {\"xray_client\"}" hardcoded_protocol)
if(NOT hardcoded_protocol EQUAL -1)
    message(FATAL_ERROR
        "Windows agent hardcodes Xray capability instead of deriving the live adapter registry")
endif()

message(STATUS
    "Windows Xray/Reality runtime/renderer/composition/package contract PASS")
