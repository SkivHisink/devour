cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

set(presets_file "${DEVOUR_SOURCE_DIR}/CMakePresets.json")
file(READ "${presets_file}" presets_json)

function(devour_find_preset array_name preset_name output_index)
    string(JSON preset_count LENGTH "${presets_json}" "${array_name}")
    math(EXPR last_index "${preset_count} - 1")
    foreach(index RANGE 0 ${last_index})
        string(
            JSON current_name
            GET "${presets_json}" "${array_name}" ${index} name
        )
        if(current_name STREQUAL preset_name)
            set(${output_index} ${index} PARENT_SCOPE)
            return()
        endif()
    endforeach()
    message(FATAL_ERROR "Missing ${array_name} preset '${preset_name}'")
endfunction()

function(devour_expect_cache preset_name variable expected)
    devour_find_preset("configurePresets" "${preset_name}" preset_index)
    string(
        JSON actual
        GET "${presets_json}"
        configurePresets ${preset_index} cacheVariables "${variable}"
    )
    if(NOT actual STREQUAL expected)
        message(
            FATAL_ERROR
            "Preset ${preset_name} expected ${variable}=${expected}, got '${actual}'"
        )
    endif()
endfunction()

function(devour_expect_preset_value preset_name variable expected)
    devour_find_preset("configurePresets" "${preset_name}" preset_index)
    string(
        JSON actual
        GET "${presets_json}"
        configurePresets ${preset_index} "${variable}"
    )
    if(NOT actual STREQUAL expected)
        message(
            FATAL_ERROR
            "Preset ${preset_name} expected ${variable}=${expected}, got '${actual}'"
        )
    endif()
endfunction()

devour_expect_cache(
    "pinned-desktop-release" "DEVOUR_EXPECTED_QT_VERSION" "6.11.0")
devour_expect_cache(
    "desktop-windows-release" "DEVOUR_EXPECTED_TARGET_PLATFORM" "windows")
devour_expect_cache(
    "desktop-windows-release" "VCPKG_TARGET_TRIPLET" "x64-windows-static")
devour_expect_cache(
    "desktop-windows-release" "DEVOUR_WINDOWS_STATIC_QT" "ON")
devour_expect_cache(
    "desktop-windows-no-demo-contract" "DEVOUR_ENABLE_DEMO_MODE" "OFF")
devour_expect_cache(
    "desktop-windows-no-demo-contract" "DEVOUR_BUILD_TESTS" "OFF")
devour_expect_cache(
    "desktop-linux-x64-release" "DEVOUR_EXPECTED_TARGET_PLATFORM" "linux")
devour_expect_cache(
    "desktop-linux-x64-release" "CMAKE_INSTALL_LIBDIR" "lib")
devour_expect_cache(
    "desktop-linux-x64-release" "VCPKG_TARGET_TRIPLET" "x64-linux")
devour_expect_preset_value(
    "desktop-linux-x64-release" "installDir" "/usr")
devour_expect_cache(
    "desktop-linux-arm64-release" "DEVOUR_EXPECTED_TARGET_PLATFORM" "linux")
devour_expect_cache(
    "desktop-linux-arm64-release" "VCPKG_TARGET_TRIPLET" "arm64-linux")
devour_expect_preset_value(
    "desktop-linux-arm64-release" "installDir" "/usr")
devour_expect_cache(
    "desktop-macos-arm64-release" "DEVOUR_EXPECTED_TARGET_PLATFORM" "macos")
devour_expect_cache(
    "desktop-macos-arm64-release" "VCPKG_TARGET_TRIPLET" "arm64-osx")
devour_expect_cache(
    "desktop-macos-x64-release" "DEVOUR_EXPECTED_TARGET_PLATFORM" "macos")
devour_expect_cache(
    "desktop-macos-x64-release" "VCPKG_TARGET_TRIPLET" "x64-osx")

foreach(required_script IN ITEMS verify-unix-desktop.cmake)
    if(NOT EXISTS "${DEVOUR_SOURCE_DIR}/scripts/${required_script}")
        message(FATAL_ERROR "Missing desktop build script ${required_script}")
    endif()
endforeach()

if(NOT EXISTS
   "${DEVOUR_SOURCE_DIR}/scripts/verify-linux-privileged-runtime.sh")
    message(FATAL_ERROR
        "Missing privileged Linux runtime acceptance verifier")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/CMakeLists.txt" cmake_lists)
foreach(required_contract IN ITEMS
        CMP0219
        DEVOUR_EXPECTED_TARGET_PLATFORM
        DEVOUR_EXPECTED_QT_VERSION
        VCINSTALLDIR
        qt_generate_deploy_qml_app_script
        devour_linux_qt_runtime_plugins
        devour-vpn-agent
        devour_linux_privileged_acceptance_probe
        devour_linux_hysteria2_server_fixture
        devour_linux_openvpn_server_fixture
        provision-agent.ps1
        DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY
        "engines/wireguard"
        DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY
        "engines/amneziawg"
        DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE
        "engines/hysteria2"
        DEVOUR_WINDOWS_OPENVPN_INSTALLER
        "engines/openvpn"
        QT_DEPLOY_PATCHELF_EXECUTABLE
        LinuxQtRuntimePrune.cmake
        LinuxQtRuntimeRpath.cmake)
    if(NOT cmake_lists MATCHES "${required_contract}")
        message(FATAL_ERROR "CMake desktop contract lost ${required_contract}")
    endif()
endforeach()

file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-unix-desktop.cmake"
    verifier_script)
foreach(required_proof IN ITEMS
        "cmake --preset"
        "cmake --build"
        "ctest"
        "cpack"
        "Devour --help"
        "libQt6Core.so.6"
        "libqoffscreen.so"
        "ExecStart=/usr/libexec/devour-vpn-agent"
        "linux privileged-agent bootstrap build"
        "derived_linux_agent_sha256"
        "linux client identity-pin configure"
        "desktop-linux-x64-qmllint"
        "desktop-linux-arm64-qmllint"
        "desktop-macos-arm64-qmllint"
        "desktop-macos-x64-qmllint"
        qml_smoke_supervisor
        "kill -TERM"
        "kill -KILL"
        "trap cleanup EXIT"
        "QQmlApplicationEngine failed")
    if(NOT verifier_script MATCHES "${required_proof}")
        message(FATAL_ERROR "Desktop verifier lost proof stage '${required_proof}'")
    endif()
endforeach()

file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-linux-privileged-runtime.sh"
    privileged_linux_verifier)
foreach(required_live_proof IN ITEMS
        DEVOUR_LINUX_ACCEPTANCE_CONTAINER
        devour-vpn-agent.service
        app.devour.client.Agent1
        missing_libraries
        wireguard-connect
        "wg show rbwg0"
        "0.0.0.0/0 ::/0"
        "devour-vpn:v1:fail-closed"
        "resolvectl status rbwg0"
        "wireguard-runtime-v1"
        "disconnect left rbwg0"
        amneziawg-connect
        "devour-vpn-engine -f rbaw0"
        readlink
        "/proc/"
        "/var/run/amneziawg/rbaw0.sock"
        "h4=3318813352"
        "resolvectl status rbaw0"
        "amneziawg-runtime-v1"
        "disconnect left rbaw0"
        xray-connect
        devour-xray-peer
        rbxr0
        "/proc/self/fd/3"
        xray-clienthello
        "TLS handshake record"
        "userspace-runtime-v2-xray"
        "disconnect left rbxr0"
        RBLA0013
        hysteria2-connect
        devour-hy2-peer
        devour-hy2-app
        hysteria_server_fixture
        "devour-hy2-server-fixture.yaml"
        "configuration.yaml"
        "DevourHy2"
        "bidirectional tunneled TCP echo"
        RBLA0017
        openvpn-connect
        devour-ovpn-peer
        devour-ovpn-app
        openvpn_server_fixture
        "devour-openvpn-client-bundle"
        rbov0
        "server-negotiated IPv4 address"
        "userspace-runtime-v2-openvpn"
        RBLA0020
        RBLA0021
        "running agent SHA-256 mismatch after package restart"
        "systemctl restart devour-vpn-agent.service")
    if(NOT privileged_linux_verifier MATCHES "${required_live_proof}")
        message(FATAL_ERROR
            "Privileged Linux verifier lost '${required_live_proof}'")
    endif()
endforeach()

file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-windows-desktop.ps1"
    windows_verifier_script)
foreach(required_windows_gate IN ITEMS
        "dxcompiler.dll"
        "dxil.dll"
        "vc_redist.x64.exe"
        "qschannelbackend.dll"
        "NoDemoContract"
        "devour_fake_agent"
        "demo mode:"
        "can start:"
        Test-Python3Executable
        "py.exe"
        "A working Python 3 executable is required."
        "ZipFile"
        "Devour --help smoke")
    if(NOT windows_verifier_script MATCHES "${required_windows_gate}")
        message(
            FATAL_ERROR
            "Windows verifier lost package gate '${required_windows_gate}'"
        )
    endif()
endforeach()

foreach(required_windows_agent_gate IN ITEMS
        WireGuardNtLibrary
        WireGuardNtManifest
        AmneziaWireGuardTunnelLibrary
        AmneziaWireGuardTunnelManifest
        Hysteria2Executable
        Hysteria2Manifest
        XrayExecutable
        XrayManifest
        OpenVpnInstaller
        OpenVpnManifest
        "devour-vpn-agent.exe"
        "engines/wireguard/wireguard.dll"
        "engines/wireguard/wireguard-nt.manifest.json"
        "engines/amneziawg/tunnel.dll"
        "engines/hysteria2/hysteria.exe"
        "engines/hysteria2/hysteria.manifest.json"
        "engines/xray/xray.exe"
        "engines/xray/xray.manifest.json"
        "engines/openvpn/OpenVPN-2.7.5-I001-amd64.msi"
        "engines/openvpn/openvpn.manifest.json"
        "wintun.dll"
        provision-agent.ps1)
    if(NOT windows_verifier_script MATCHES
       "${required_windows_agent_gate}")
        message(
            FATAL_ERROR
            "Windows verifier lost privileged-agent package gate '${required_windows_agent_gate}'"
        )
    endif()
endforeach()

include("${DEVOUR_SOURCE_DIR}/tests/cmake/DependencyPolicyContractTests.cmake")
include("${DEVOUR_SOURCE_DIR}/tests/cmake/CiWorkflowContractTests.cmake")
include("${DEVOUR_SOURCE_DIR}/tests/cmake/SanitizerContractTests.cmake")
include("${DEVOUR_SOURCE_DIR}/tests/cmake/ReleaseSymbolContractTests.cmake")

message(STATUS "Desktop configure/build/test/package contract is internally consistent")
