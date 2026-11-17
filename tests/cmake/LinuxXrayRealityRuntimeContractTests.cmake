if(NOT DEFINED DEVOUR_SOURCE_DIR)
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR is required")
endif()

function(read_required relative_path output_name)
    set(path "${DEVOUR_SOURCE_DIR}/${relative_path}")
    if(NOT EXISTS "${path}")
        message(FATAL_ERROR "missing Linux Xray runtime file: ${relative_path}")
    endif()
    file(READ "${path}" contents)
    set(${output_name} "${contents}" PARENT_SCOPE)
endfunction()

function(require_contains contents pattern label)
    string(FIND "${contents}" "${pattern}" position)
    if(position EQUAL -1)
        message(FATAL_ERROR "Linux Xray runtime contract missing ${label}")
    endif()
endfunction()

function(require_not_contains contents pattern label)
    string(FIND "${contents}" "${pattern}" position)
    if(NOT position EQUAL -1)
        message(FATAL_ERROR "Linux Xray runtime contract contains forbidden ${label}")
    endif()
endfunction()

read_required("src/agent/linux/LinuxXrayRealityRuntime.cpp" runtime_source)
foreach(required IN ITEMS
        "Xray 26.3.27 started"
        "-config=/proc/self/fd/3"
        "readyImpliesAuthenticated = false"
        "renderXrayRealityClientJsonForPlatform"
        "LinuxUserspaceEndpointTransport::Tcp")
    require_contains("${runtime_source}" "${required}" "runtime token ${required}")
endforeach()

read_required(
    "src/agent/linux/LinuxXrayEndpointUnderlayApi.cpp" underlay_source)
foreach(required IN ITEMS
        "RTM_GETROUTE"
        "RTA_MULTIPATH"
        "MSG_TRUNC"
        "sender.nl_pid != 0U"
        "SIOCGIFFLAGS"
        "SIOCGIFHWADDR"
        "ARPHRD_NONE"
        "isCanonicalLinuxManagedTunnelInterfaceName")
    require_contains("${underlay_source}" "${required}" "underlay token ${required}")
endforeach()
require_not_contains("${underlay_source}" "std::system" "route shell execution")
require_not_contains("${underlay_source}" "popen(" "route popen execution")
require_not_contains(
    "${underlay_source}"
    "responseHeader->nlmsg_pid == 0U"
    "kernel route reply header port-id rejection")

read_required(
    "src/agent/linux/QtLinuxResolvedHostnameApi.cpp" resolver_source)
foreach(required IN ITEMS
        "ResolveHostname"
        "QDBus::Block"
        "ResolvedCallTimeoutMilliseconds = 5000"
        "MaximumLinuxXrayEndpointAddresses"
        "isValidWireGuardEndpointAddress")
    require_contains("${resolver_source}" "${required}" "resolver token ${required}")
endforeach()

read_required("src/agent/linux/LinuxPrivilegedAgentMain.cpp" main_source)
foreach(required IN ITEMS
        "DEVOUR_XRAY_LINUX_SHA256"
        "LinuxXrayEndpointUnderlayApi"
        "LinuxUserspaceNetworkConfigurationApi"
        "makeQtLinuxResolvedHostnameApi"
        "makeLinuxXrayBestRouteApi"
        "ProtocolEngineKind::XrayReality")
    require_contains("${main_source}" "${required}" "composition token ${required}")
endforeach()

read_required("cmake/ProtocolEnginePins.cmake" pins_source)
foreach(required IN ITEMS
        "DEVOUR_XRAY_LINUX_AMD64_ARCHIVE_SHA256"
        "23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae"
        "DEVOUR_XRAY_LINUX_AMD64_EXECUTABLE_SHA256"
        "ae581578901ba4716a03947df7d438af22d20c7899b0ee45e9658c1133453304"
        "DEVOUR_XRAY_LINUX_ARM64_ARCHIVE_SHA256"
        "4d30283ae614e3057f730f67cd088a42be6fdf91f8639d82cb69e48cde80413c"
        "DEVOUR_XRAY_LINUX_ARM64_EXECUTABLE_SHA256"
        "e816f7893ca3ee657bb9b7109b8a9ba85e8340be08457eae5c18f2594810d9b5"
        "DEVOUR_XRAY_SOURCE_ARCHIVE_SHA256"
        "992a4997e6bb846d11469435d687f99ef812fcde1e0a009bb8e95189ea20331d"
        "DEVOUR_XRAY_OVERLAY_GO_SUM_SHA256"
        "9101c24f41da77f1390217c8a7e6a4583152549374f51ef0c582ddbc42016e04")
    require_contains("${pins_source}" "${required}" "pin token ${required}")
endforeach()

read_required("scripts/fetch-linux-xray-engine.ps1" fetch_source)
foreach(required IN ITEMS
        "RXRL0002"
        "build-xray-engine.ps1")
    require_contains("${fetch_source}" "${required}" "fetch token ${required}")
endforeach()

read_required("scripts/build-xray-engine.ps1" build_source)
foreach(required IN ITEMS
        "RXRL0002"
        "Xray candidate is not a little-endian ELF64 executable"
        "SHA2-256="
        "Invoke-DockerBuildWithRetry"
        "GOMODCACHE=/cache/mod"
        "Remove-TemporaryDirectory"
        "1..20"
        "SOURCE_OVERLAY_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD"
        "ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED")
    require_contains("${build_source}" "${required}" "build token ${required}")
endforeach()

read_required("CMakeLists.txt" cmake_source)
foreach(required IN ITEMS
        "DEVOUR_LINUX_XRAY_CONFIGURED"
        "RXRL0002"
        "MARKED_SOCKET_NETLINK_RESOLVED_NFTABLES"
        "xray_linux_elf_identity"
        "PROGRAMS \"\${DEVOUR_LINUX_XRAY_EXECUTABLE}\"")
    require_contains("${cmake_source}" "${required}" "CMake token ${required}")
endforeach()

message(STATUS "Linux Xray/Reality runtime contract verified")
