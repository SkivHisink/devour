if(NOT DEFINED DEVOUR_SOURCE_DIR)
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR is required")
endif()

function(read_required relative_path output_name)
    set(path "${DEVOUR_SOURCE_DIR}/${relative_path}")
    if(NOT EXISTS "${path}")
        message(FATAL_ERROR
            "missing Linux AmneziaWG runtime file: ${relative_path}")
    endif()
    file(READ "${path}" contents)
    set(${output_name} "${contents}" PARENT_SCOPE)
endfunction()

function(require_contains contents pattern label)
    string(FIND "${contents}" "${pattern}" position)
    if(position EQUAL -1)
        message(FATAL_ERROR
            "Linux AmneziaWG runtime contract missing ${label}")
    endif()
endfunction()

function(require_not_contains contents pattern label)
    string(FIND "${contents}" "${pattern}" position)
    if(NOT position EQUAL -1)
        message(FATAL_ERROR
            "Linux AmneziaWG runtime contract contains forbidden ${label}")
    endif()
endfunction()

read_required(
    "src/agent/linux/LinuxAmneziaWireGuardDeviceApi.cpp" device_source)
foreach(required IN ITEMS
        "UAPI listener started"
        "rootOwnedSocketIdentity"
        "SO_PEERCRED"
        "findLinuxOwnedTunnelLink"
        "removeLinuxOwnedTunnelLink"
        "S_ISSOCK"
        "state.st_uid != 0U"
        "peer.uid != 0U"
        "SO_SNDTIMEO"
        "SO_RCVTIMEO"
        "renderLinuxAmneziaWireGuardUapiSet"
        "renderLinuxAmneziaWireGuardUapiClear"
        "Never decode, copy, return, or journal secret device keys"
        "if_nametoindex")
    require_contains("${device_source}" "${required}"
        "device token ${required}")
endforeach()
require_not_contains("${device_source}" "std::system" "shell execution")
require_not_contains("${device_source}" "popen(" "popen execution")

read_required(
    "src/agent/linux/LinuxUserspaceProcessApi.cpp" process_source)
require_contains("${process_source}" "LOG_LEVEL=verbose"
    "verbose AmneziaWG readiness environment")

read_required(
    "src/agent/linux/LinuxAmneziaWireGuardUapi.cpp" uapi_source)
foreach(required IN ITEMS
        "set=1\\n"
        "private_key"
        "replace_peers=true"
        "replace_allowed_ips=true"
        "persistent_keepalive_interval"
        "AmneziaWireGuardConfigurationVersionV2")
    require_contains("${uapi_source}" "${required}"
        "UAPI token ${required}")
endforeach()
require_not_contains("${uapi_source}" "Address =" "quick-config address")
require_not_contains("${uapi_source}" "DNS =" "quick-config DNS")

read_required(
    "src/agent/linux/LinuxAmneziaWireGuardRuntime.cpp" runtime_source)
foreach(required IN ITEMS
        "LinuxWireGuardRuntimePhase::GuardInstalled"
        "LinuxWireGuardRuntimePhase::DeviceConfigured"
        "LinuxWireGuardRuntimePhase::NetworkConfigured"
        "LinuxWireGuardRuntimePhase::Verified"
        "device_->clearConfiguration"
        "device_->removeInterface")
    require_contains("${runtime_source}" "${required}"
        "runtime token ${required}")
endforeach()

read_required(
    "src/agent/linux/LinuxAmneziaWireGuardVpnAdapter.cpp" adapter_source)
foreach(required IN ITEMS
        "validateProtocolConfiguration"
        "endpointUnderlay_->resolve"
        "isCanonicalLinuxManagedTunnelInterfaceName"
        "EndpointResolutionFailure"
        "native.handshakeFresh")
    require_contains("${adapter_source}" "${required}"
        "adapter token ${required}")
endforeach()

read_required("src/agent/linux/LinuxPrivilegedAgentMain.cpp" main_source)
foreach(required IN ITEMS
        "DEVOUR_AMNEZIAWG_LINUX_SHA256"
        "LinuxSealedWireGuardRuntimeJournal"
        "amneziawg-runtime-v1"
        "makeLinuxAmneziaWireGuardDeviceApi"
        "LinuxAmneziaWireGuardVpnAdapter"
        "ProtocolEngineKind::AmneziaWireGuard")
    require_contains("${main_source}" "${required}"
        "composition token ${required}")
endforeach()

read_required("cmake/ProtocolEnginePins.cmake" pins_source)
foreach(required IN ITEMS
        "DEVOUR_AMNEZIAWG_GO_SOURCE_ARCHIVE_SHA256"
        "c3cff49b71955228017f0b939d8ec9aaa5a9b16ae95749a0f5f6b8cf27a19d47"
        "DEVOUR_AMNEZIAWG_GO_IMAGE_SHA256"
        "e401dae1bf814e29204a8cb7915682e1780951e609ca0dd8865ee1937f510c48"
        "5ef3d2f690c65c52e6717361cf3e5942238f477ac8901669a55259ccefd70080"
        "843f5b59990712607887eeaafe2238deb607d3f968a98913921109f8546b3eb8")
    require_contains("${pins_source}" "${required}"
        "pin token ${required}")
endforeach()

read_required("scripts/build-linux-amneziawg-engine.ps1" build_source)
foreach(required IN ITEMS
        "RAWGL001"
        "SOURCE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD"
        "-mod=readonly"
        "-trimpath"
        "-buildvcs=false"
        "-ldflags=-buildid="
        "goOpenPgpLinked"
        "golang.org/x/crypto/openpgp"
        "Invoke-DockerBuildWithRetry"
        "GOMODCACHE=/cache/mod"
        "Remove-TemporaryDirectory"
        "ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED")
    require_contains("${build_source}" "${required}"
        "build token ${required}")
endforeach()

read_required("CMakeLists.txt" cmake_source)
foreach(required IN ITEMS
        "DEVOUR_LINUX_AMNEZIAWG_CONFIGURED"
        "RAWGL001"
        "ROOT_OWNED_UNIX_UAPI_NO_SHELL"
        "awg_linux_elf_identity"
        "PROGRAMS \"\${DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE}\"")
    require_contains("${cmake_source}" "${required}"
        "CMake token ${required}")
endforeach()

read_required("linux/systemd/devour-vpn-agent.service.in" systemd_unit)
foreach(required IN ITEMS
        "RuntimeDirectory=amneziawg"
        "RuntimeDirectoryMode=0700"
        "DeviceAllow=/dev/net/tun rw"
        "CapabilityBoundingSet=CAP_NET_ADMIN")
    require_contains("${systemd_unit}" "${required}"
        "systemd token ${required}")
endforeach()

message(STATUS "Linux AmneziaWG runtime contract verified")
