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
        "reject comment"
        "optionalJsonStringEquals"
        "validateRuleset"
        "tableOwned")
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
        "TUN listening"
        "LinuxUserspaceEndpointTransport::Udp")
    require_contains("${hysteria_source}" "${required}" "Hysteria token ${required}")
endforeach()

read_required(
    "src/agent/linux/LinuxRouteNetlinkApi.cpp" route_source)
foreach(required IN ITEMS
        "makeLinuxHysteria2RouteNetworkApi"
        "HysteriaPolicyRuleKind"
        "FibRuleDestinationPortMaskAttribute = 29U"
        "RT_TABLE_COMPAT"
        "FIB_RULE_INVERT"
        "priority == 9000U"
        "priority == 9010U"
        "removeHysteriaPolicyRule"
        "remaining->empty()")
    require_contains("${route_source}" "${required}"
        "Hysteria policy-route token ${required}")
endforeach()
require_not_contains("${route_source}" "std::system"
    "Hysteria route shell execution")
require_not_contains("${route_source}" "popen("
    "Hysteria route popen execution")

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
        "KillMode=control-group"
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
        "DEVOUR_HYSTERIA_DEPENDENCY_PATCH_SHA256"
        "DEVOUR_HYSTERIA_COMPRESS_VERSION")
    require_contains("${pins_source}" "${required}" "pin token ${required}")
endforeach()

read_required("CMakeLists.txt" cmake_source)
foreach(required IN ITEMS
        "RHY2L002"
        "DEVOUR_LINUX_HYSTERIA_CONFIGURED"
        "DEVOUR_LINUX_HYSTERIA_SOURCE_ARCHIVE"
        "DEVOUR_LINUX_HYSTERIA_DEPENDENCY_PATCH"
        "goOpenPgpLinked"
        "SEALED_MEMFD_PROC_FD_3"
        "PROGRAMS \"\${DEVOUR_LINUX_HYSTERIA_EXECUTABLE}\"")
    require_contains("${cmake_source}" "${required}" "CMake token ${required}")
endforeach()

message(STATUS "Linux userspace Hysteria2 runtime contract verified")
