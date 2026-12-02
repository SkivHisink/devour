if(NOT DEFINED DEVOUR_SOURCE_DIR)
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR is required")
endif()

function(read_required relative_path output_name)
    set(path "${DEVOUR_SOURCE_DIR}/${relative_path}")
    if(NOT EXISTS "${path}")
        message(FATAL_ERROR
            "missing Linux OpenVPN runtime file: ${relative_path}")
    endif()
    file(READ "${path}" contents)
    set(${output_name} "${contents}" PARENT_SCOPE)
endfunction()

function(require_contains contents pattern label)
    string(FIND "${contents}" "${pattern}" position)
    if(position EQUAL -1)
        message(FATAL_ERROR
            "Linux OpenVPN runtime contract missing ${label}")
    endif()
endfunction()

function(require_not_contains contents pattern label)
    string(FIND "${contents}" "${pattern}" position)
    if(NOT position EQUAL -1)
        message(FATAL_ERROR
            "Linux OpenVPN runtime contract contains forbidden ${label}")
    endif()
endfunction()

read_required("src/agent/OpenVpnClientConfig.cpp" renderer_source)
foreach(required IN ITEMS
        "OpenVpnClientPlatform::Linux"
        "dev rbov0\\n"
        "dev-type tun\\n"
        "mark 51803\\n"
        "disable-dco\\n"
        "machine-readable-output\\n"
        "route-nopull\\n"
        "script-security 0\\n")
    require_contains("${renderer_source}" "${required}"
        "renderer token ${required}")
endforeach()

read_required("src/agent/TypedProtocolConfigurations.cpp" typed_source)
foreach(required IN ITEMS
        "OpenVpnConfigurationVersion"
        "reader.readArrayLength(10U, 13U, fields)"
        "version == OpenVpnConfigurationVersionV1 && fields == 10U"
        "version == OpenVpnConfigurationVersion && fields == 13U")
    require_contains("${typed_source}" "${required}"
        "typed CBOR token ${required}")
endforeach()

read_required("src/agent/linux/LinuxOpenVpnRuntime.cpp" runtime_source)
foreach(required IN ITEMS
        "--config"
        "/proc/self/fd/3"
        "LinuxUserspaceReadyLogFormat::OpenVpnMachineReadable"
        "readyImpliesAuthenticated = true"
        "renderOpenVpnClientConfigurationForPlatform"
        "OpenVpnClientPlatform::Linux"
        "LinuxUserspaceEndpointTransport::Udp"
        "LinuxUserspaceEndpointTransport::Tcp"
        "isCanonicalLinuxManagedTunnelInterfaceName")
    require_contains("${runtime_source}" "${required}"
        "runtime token ${required}")
endforeach()
require_not_contains("${runtime_source}" "std::system" "shell execution")
require_not_contains("${runtime_source}" "popen(" "popen execution")

read_required("src/agent/linux/LinuxUserspaceProcessApi.cpp" process_source)
require_contains("${process_source}" "openVpnReadiness.consumeChunk(chunk)"
    "framed OpenVPN readiness in the native log reader")

read_required("src/agent/linux/LinuxPrivilegedAgentMain.cpp" main_source)
foreach(required IN ITEMS
        "DEVOUR_OPENVPN_LINUX_SHA256"
        "LinuxOpenVpnRuntime"
        "LinuxSealedUserspaceRuntimeJournal"
        "openVpnHostNetworkConfiguration"
        ".configureInterfaceAddresses = false"
        "LinuxOpenVpnFirewallMark"
        "makeQtLinuxResolvedHostnameApi"
        "makeLinuxXrayBestRouteApi"
        "ProtocolEngineKind::OpenVpn")
    require_contains("${main_source}" "${required}"
        "composition token ${required}")
endforeach()

read_required("cmake/ProtocolEnginePins.cmake" pins_source)
foreach(required IN ITEMS
        "DEVOUR_OPENVPN_LINUX_SOURCE_ARCHIVE_SHA256"
        "c6864b3c7d4e059c7d6ce22d1b5fa646c8b379a06af872eeb9792b6083a44ac4"
        "DEVOUR_OPENVPN_LINUX_SOURCE_SIGNATURE_SHA256"
        "22d0e5afe93d890d65c22d8da7390adca70515728781c13fa16cfd5b1dc1ec5f"
        "F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7"
        "3bb741091b1893ff65eac5c38ad6e014134bc274675247b809a4926217f786fb"
        "8eb9c169a612faecf14a825fd7ff3dc2b300b1e31baad9e4801aa5eb0a13cf30")
    require_contains("${pins_source}" "${required}"
        "pin token ${required}")
endforeach()

read_required("scripts/build-linux-openvpn-engine.ps1" build_source)
foreach(required IN ITEMS
        "ROVPL001"
        "gpg --batch --verify"
        "--disable-plugins"
        "--disable-dco"
        "LDFLAGS=-all-static"
        "STATIC_MUSL_OPENSSL"
        "SEALED_MEMFD_FD3"
        "ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED")
    require_contains("${build_source}" "${required}"
        "build token ${required}")
endforeach()

read_required("CMakeLists.txt" cmake_source)
foreach(required IN ITEMS
        "DEVOUR_LINUX_OPENVPN_CONFIGURED"
        "ROVPL001"
        "STATIC_MUSL_OPENSSL"
        "OPENVPN_MARK_NETLINK_RESOLVED_NFTABLES"
        "openvpn_linux_elf_identity"
        "PROGRAMS \"\${DEVOUR_LINUX_OPENVPN_EXECUTABLE}\"")
    require_contains("${cmake_source}" "${required}"
        "CMake token ${required}")
endforeach()

read_required("linux/systemd/devour-vpn-agent.service.in" systemd_unit)
foreach(required IN ITEMS
        "KillMode=mixed"
        "SendSIGKILL=yes"
        "DeviceAllow=/dev/net/tun rw"
        "CapabilityBoundingSet=CAP_NET_ADMIN"
        "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6")
    require_contains("${systemd_unit}" "${required}"
        "systemd token ${required}")
endforeach()

read_required("tests/live/LinuxOpenVpnServerFixture.cpp" fixture_source)
foreach(required IN ITEMS
        "MFD_ALLOW_SEALING"
        "F_SEAL_WRITE"
        "OPENSSL_cleanse"
        "devour-openvpn-client-bundle"
        "remote-cert-tls client"
        "openvpn.acceptance.invalid")
    require_contains("${fixture_source}" "${required}"
        "live fixture token ${required}")
endforeach()

read_required("tests/live/LinuxPrivilegedAgentAcceptanceProbe.cpp" probe_source)
foreach(required IN ITEMS
        "openvpn-connect"
        "readOpenVpnClientPki"
        "RBLA0018"
        "RBLA0019"
        "RBLA0020")
    require_contains("${probe_source}" "${required}"
        "live probe token ${required}")
endforeach()

read_required("cmake/LinuxTunnelBackendGates.cmake" gates_source)
require_contains("${gates_source}"
    "set(DEVOUR_LINUX_OPENVPN_USERSPACE_ACCEPTED TRUE)"
    "live OpenVPN acceptance gate")

message(STATUS "Linux OpenVPN runtime contract verified")
