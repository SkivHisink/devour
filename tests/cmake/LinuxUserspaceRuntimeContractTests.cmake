if(NOT DEFINED DEVOUR_SOURCE_DIR)
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR is required")
endif()

function(read_required relative_path output_name)
    set(path "${DEVOUR_SOURCE_DIR}/${relative_path}")
    if(NOT EXISTS "${path}")
        message(FATAL_ERROR "missing Linux userspace runtime file: ${relative_path}")
    endif()
    file(READ "${path}" contents)
    set(${output_name} "${contents}" PARENT_SCOPE)
endfunction()

function(require_contains contents pattern label)
    string(FIND "${contents}" "${pattern}" position)
    if(position EQUAL -1)
        message(FATAL_ERROR "Linux userspace runtime contract missing ${label}")
    endif()
endfunction()

function(require_not_contains contents pattern label)
    string(FIND "${contents}" "${pattern}" position)
    if(NOT position EQUAL -1)
        message(FATAL_ERROR "Linux userspace runtime contract contains forbidden ${label}")
    endif()
endfunction()

read_required(
    "src/agent/linux/LinuxUserspaceProcessApi.cpp" process_source)
foreach(required IN ITEMS
        "SYS_memfd_create"
        "F_ADD_SEALS"
        "F_SEAL_WRITE"
        "O_NOFOLLOW"
        "status.st_uid != 0U"
        "S_IWGRP | S_IWOTH"
        "EVP_sha256()"
        "fexecve("
        "PR_SET_PDEATHSIG"
        "setpgid(0, 0)"
        "SYS_close_range"
        "SYS_pidfd_open"
        "kill(-state.process, SIGTERM)"
        "DEVOUR_AGENT_OWNS_ROUTING=1"
        "MaximumCapturedLogBytes"
        "makeConfigurationAlias"
        "mkdtemp"
        "symlink(\"/proc/self/fd/3\""
        "configurationFileExtension")
    require_contains("${process_source}" "${required}" "process token ${required}")
endforeach()
require_not_contains("${process_source}" "std::system" "shell execution")
require_not_contains("${process_source}" "popen(" "popen execution")

read_required(
    "src/agent/linux/LinuxUserspaceNftablesLeakGuardApi.cpp" nft_source)
foreach(required IN ITEMS
        "LinuxUserspaceEndpointTransport::Udp ? \"udp\" : \"tcp\""
        "devour-vpn:u1:endpoint"
        "devour-vpn:u1:fail-closed"
        "optionalJsonStringEquals"
        "validateRuleset"
        "replaceLinuxNftGuard"
        "retireLinuxNftWithKernel")
    require_contains("${nft_source}" "${required}" "nftables token ${required}")
endforeach()
require_not_contains("${nft_source}" "std::system" "nft shell execution")
require_not_contains("${nft_source}" "popen(" "nft popen execution")

read_required(
    "src/agent/linux/LinuxHysteria2Runtime.cpp" hysteria_source)
foreach(required IN ITEMS
        "/proc/self/fd/3"
        ".configurationFileExtension = \".yaml\""
        "connected to server"
        "Devour Linux TUN ready"
        "LinuxUserspaceEndpointTransport::Udp")
    require_contains("${hysteria_source}" "${required}" "Hysteria token ${required}")
endforeach()

read_required(
    "src/agent/linux/LinuxRouteNetlinkApi.cpp" route_source)
foreach(required IN ITEMS
        "makeLinuxHysteria2RouteNetworkApi"
        "HysteriaTable = 51804U"
        "DevourRoutingProtocol"
        "FIB_RULE_INVERT"
        "addHysteriaRule"
        "observeHysteriaReceipts"
        "removeRecordedRouting")
    require_contains("${route_source}" "${required}"
        "Hysteria policy-route token ${required}")
endforeach()
require_not_contains("${route_source}" "std::system"
    "Hysteria route shell execution")
require_not_contains("${route_source}" "popen("
    "Hysteria route popen execution")
string(REGEX MATCH [=[fprintf\([ \t\r\n]*stderr,[ \t\r\n]*"[^"]*%s]=]
    unstructured_route_diagnostics "${route_source}")
if(NOT unstructured_route_diagnostics STREQUAL "")
    message(FATAL_ERROR "Linux route diagnostics contain a free-text field")
endif()

read_required("src/agent/linux/QtLinuxNetworkRestoreHost.cpp" restore_host_source)
string(REGEX MATCH [=[qWarning\([ \t\r\n]*"[^"]*%s]=]
    unstructured_restore_diagnostics "${restore_host_source}")
if(NOT unstructured_restore_diagnostics STREQUAL "")
    message(FATAL_ERROR "Linux network restore logs a free-text field")
endif()

read_required(
    "src/agent/linux/LinuxSealedUserspaceRuntimeJournal.cpp" journal_source)
foreach(required IN ITEMS
        "'R', 'B', 'U', 'T', '0', '0', '0', '2'"
        "userspace-runtime-v2-"
        "sealLinuxJournalRecord"
        "openLinuxJournalRecord")
    require_contains("${journal_source}" "${required}" "journal token ${required}")
endforeach()

read_required(
    "linux/systemd/devour-vpn-agent.service.in" systemd_unit)
foreach(required IN ITEMS
        "KillMode=mixed"
        "SendSIGKILL=yes"
        "PrivateDevices=no"
        "DevicePolicy=closed"
        "DeviceAllow=/dev/net/tun rw"
        "CapabilityBoundingSet=CAP_NET_ADMIN"
        "NoNewPrivileges=yes")
    require_contains("${systemd_unit}" "${required}" "systemd token ${required}")
endforeach()

read_required("src/agent/linux/LinuxPrivilegedAgentMain.cpp" main_source)
foreach(required IN ITEMS
        "verifyLinuxUserspaceExecutableIdentity"
        "LinuxSealedUserspaceRuntimeJournal"
        "makeLinuxUserspaceNftablesLeakGuardApi"
        "makeLinuxHysteria2RouteNetworkApi"
        "ProtocolEngineKind::Hysteria2"
        "DEVOUR_HYSTERIA_LINUX_SHA256")
    require_contains("${main_source}" "${required}" "composition token ${required}")
endforeach()

read_required("cmake/ProtocolEnginePins.cmake" pins_source)
foreach(required IN ITEMS
        "DEVOUR_HYSTERIA_LINUX_AMD64_SHA256"
        "91c411e8ba1330570db36285eb72829dcab9270550f675f4d9838c02c56f9841"
        "DEVOUR_HYSTERIA_LINUX_ARM64_SHA256"
        "59d455307e061a891b3a7793ba5808a5d87f839b23ba23c76b63e7de12a848d6"
        "DEVOUR_HYSTERIA_LINUX_MANAGED_AMD64_SHA256"
        "DEVOUR_HYSTERIA_LINUX_MANAGED_ARM64_SHA256"
        "DEVOUR_HYSTERIA_DEPENDENCY_PATCH_SHA256"
        "DEVOUR_HYSTERIA_COMPRESS_VERSION")
    require_contains("${pins_source}" "${required}" "pin token ${required}")
endforeach()

read_required("CMakeLists.txt" cmake_source)
foreach(required IN ITEMS
        "RHY2L004"
        "Linux Hysteria requires an RHY2L004 bundle with agent-owned routing"
        "DEVOUR_LINUX_HYSTERIA_CONFIGURED"
        "DEVOUR_LINUX_HYSTERIA_SOURCE_ARCHIVE"
        "DEVOUR_LINUX_HYSTERIA_DEPENDENCY_PATCH"
        "PROGRAMS \"\${DEVOUR_LINUX_HYSTERIA_EXECUTABLE}\"")
    require_contains("${cmake_source}" "${required}" "CMake token ${required}")
endforeach()

include("${DEVOUR_SOURCE_DIR}/cmake/ProtocolEnginePins.cmake")
set(routing_patch "packaging/hysteria-linux-routing/linux-agent-owned-routing.patch")
read_required("${routing_patch}" routing_patch_source)
file(SHA256 "${DEVOUR_SOURCE_DIR}/${routing_patch}" routing_patch_sha256)
if(NOT routing_patch_sha256 STREQUAL DEVOUR_HYSTERIA_LINUX_MANAGED_PATCH_SHA256)
    message(FATAL_ERROR "Linux Hysteria routing patch differs from its reviewed input")
endif()
foreach(required IN ITEMS
        "runtime.GOOS == \"linux\""
        "DEVOUR_AGENT_OWNS_ROUTING"
        "Devour Linux TUN ready"
        "return common.Close(common.PtrOrNil(t.tunFile))")
    require_contains("${routing_patch_source}" "${required}" "engine routing overlay token ${required}")
endforeach()
read_required("cmake/LinuxEngineReceipts.cmake" receipt_source)
foreach(required IN ITEMS
        "AGENT_OWNED_ROUTES_RULES_AND_DNS"
        "goOpenPgpLinked"
        "SEALED_MEMFD_PROC_FD_3"
        "DEVOUR_HYSTERIA_LINUX_MANAGED_\${architecture_upper}"
        "DEVOUR_HYSTERIA_LINUX_MANAGED_AMD64_SOURCE_SHA256"
        "DEVOUR_HYSTERIA_LINUX_MANAGED_PATCH_SHA256"
        "DEVOUR_HYSTERIA_LINUX_MANAGED_SOURCE_SHA256"
        "securityDependenciesSha256"
        "dependencyDtlsVersion|github.com/pion/dtls/v3|v3.1.14"
        "dependencyNetVersion|golang.org/x/net|v0.64.0")
    require_contains("${receipt_source}" "${required}" "engine receipt token ${required}")
endforeach()

set(linux_dependencies "packaging/hysteria-v2.12.1-security/linux-go-1.26.12-dependencies.json")
read_required("${linux_dependencies}" linux_dependencies_json)
file(SHA256 "${DEVOUR_SOURCE_DIR}/${linux_dependencies}" linux_dependencies_sha)
file(SIZE "${DEVOUR_SOURCE_DIR}/${linux_dependencies}" linux_dependencies_bytes)
if(NOT linux_dependencies_sha STREQUAL DEVOUR_HYSTERIA_LINUX_SECURITY_DEPENDENCIES_SHA256
        OR NOT linux_dependencies_bytes EQUAL DEVOUR_HYSTERIA_LINUX_SECURITY_DEPENDENCIES_BYTES)
    message(FATAL_ERROR "Linux Hysteria dependency record differs from its pinned bytes")
endif()
string(JSON linux_dependencies_go GET "${linux_dependencies_json}" goVersion)
string(JSON linux_dependencies_snapshot GET "${linux_dependencies_json}" hysteria sourceSnapshot sha256)
if(NOT linux_dependencies_go STREQUAL DEVOUR_LINUX_GO_RELEASE_VERSION
        OR NOT linux_dependencies_snapshot STREQUAL DEVOUR_HYSTERIA_LINUX_RELEASE_SNAPSHOT_SHA256)
    message(FATAL_ERROR "Linux Hysteria dependency record differs from its pinned provenance")
endif()

message(STATUS "Linux userspace Hysteria2 runtime contract verified")
