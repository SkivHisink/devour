cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR
   NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()

set(verifier
    "${DEVOUR_SOURCE_DIR}/scripts/verify-android-emulator.ps1")
set(activity
    "${DEVOUR_SOURCE_DIR}/tests/android/emulator/DevourEmulatorAcceptanceActivity.java")
set(wireguard_fixture
    "${DEVOUR_SOURCE_DIR}/tests/android/emulator/DevourEmulatorWireGuardFixture.java")
set(amnezia_wireguard_fixture
    "${DEVOUR_SOURCE_DIR}/tests/android/emulator/DevourEmulatorAmneziaWireGuardFixture.java")
set(userspace_fixture
    "${DEVOUR_SOURCE_DIR}/tests/android/emulator/DevourEmulatorUserspaceFixture.java")
set(openvpn_fixture
    "${DEVOUR_SOURCE_DIR}/tests/android/emulator/DevourEmulatorOpenVpnFixture.java")
set(openvpn_bridge
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourOpenVpnNativeBridge.java")
set(openvpn_native_bridge
    "${DEVOUR_SOURCE_DIR}/mobile/openvpn3-fork/DevourOpenVpn3Bridge.cpp")
set(openvpn_packet_engine
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourOpenVpnPacketEngine.java")
set(sing_box_engine
    "${DEVOUR_SOURCE_DIR}/mobile/sing-box-fork/devourmobile/engine.go")
set(sing_box_platform_protect_patch
    "${DEVOUR_SOURCE_DIR}/mobile/sing-box-fork/patches/devour-android-platform-protect.patch")
set(production_manifest
    "${DEVOUR_SOURCE_DIR}/android/AndroidManifest.xml")

foreach(required_file IN ITEMS
        "${verifier}"
        "${activity}"
        "${wireguard_fixture}"
        "${amnezia_wireguard_fixture}"
        "${userspace_fixture}"
        "${openvpn_fixture}"
        "${openvpn_bridge}"
        "${openvpn_native_bridge}"
        "${openvpn_packet_engine}"
        "${sing_box_engine}"
        "${sing_box_platform_protect_patch}"
        "${production_manifest}")
    if(NOT EXISTS "${required_file}")
        message(FATAL_ERROR
            "Android emulator acceptance contract file is missing: ${required_file}")
    endif()
endforeach()

file(READ "${verifier}" verifier_text)
file(READ "${activity}" activity_text)
file(READ "${wireguard_fixture}" wireguard_fixture_text)
file(READ "${amnezia_wireguard_fixture}" amnezia_wireguard_fixture_text)
file(READ "${userspace_fixture}" userspace_fixture_text)
file(READ "${openvpn_fixture}" openvpn_fixture_text)
file(READ "${openvpn_bridge}" openvpn_bridge_text)
file(READ "${openvpn_native_bridge}" openvpn_native_bridge_text)
file(READ "${openvpn_packet_engine}" openvpn_packet_engine_text)
file(READ "${sing_box_engine}" sing_box_engine_text)
file(READ "${sing_box_platform_protect_patch}"
    sing_box_platform_protect_patch_text)
file(READ "${production_manifest}" production_manifest_text)

function(devour_require_literal text_variable literal description)
    string(FIND "${${text_variable}}" "${literal}" literal_index)
    if(literal_index LESS 0)
        message(FATAL_ERROR
            "Android emulator acceptance lost ${description}: '${literal}'")
    endif()
endfunction()

foreach(required_verifier_contract IN ITEMS
        "RBAT0001"
        "36"
        "x86_64"
        "37.1.11"
        "system-images;android-"
        "EMULATOR_WG_AWG_XRAY_HY2_OPENVPN_TUN_OUTBOUND_ONLY_NOT_PHYSICAL_DEVICE_OR_BIDIRECTIONAL_END_TO_END_ACCEPTED"
        "DevourEmulatorAcceptanceActivity.java"
        "DevourEmulatorWireGuardFixture.java"
        "DevourEmulatorAmneziaWireGuardFixture.java"
        "DevourEmulatorUserspaceFixture.java"
        "DevourEmulatorOpenVpnFixture.java"
        "libdevour-wg-go.so"
        "libdevour-awg-go.so"
        "libdevour-sing-box.so"
        "libdevour-openvpn3.so"
        "source APK is not proven unsigned"
        "production APK contains emulator-only test hooks"
        "production unsigned APK changed during emulator verification"
        "transient ADB failure"
        "cannot connect to daemon"
        "Remove-OwnedAvdHomeWithRetry"
        "com.android.vpndialogs"
        "android:id/alertTitle"
        "android:id/button1"
        "ACTIVATE_VPN"
        "CONSENT_PENDING"
        "SERVICE starting=true foreground=true failure=true running=false"
        "PASS phase=runtime tests=4"
        "RBAT0002 ACTIVE_WG"
        "PASS phase=wireguard-tun tests=4"
        "RBAT0003 ACTIVE_AWG"
        "PASS phase=amnezia-wireguard-tun tests=4"
        "RBAT0004 ACTIVE_XRAY"
        "RBAT0004 TUN_READY externalTrafficRequired=true"
        "DevourUserspace:I"
        "printf RBAT0004 | toybox timeout -s KILL 3 toybox nc"
        "PASS phase=xray-reality-tun tests=4"
        "RBAT0005 ACTIVE_HY2"
        "RBAT0005 TUN_READY externalTrafficRequired=true"
        "printf RBAT0005 | toybox timeout -s KILL 3 toybox nc -u"
        "PASS phase=hysteria2-tun tests=4"
        "RBAT0006 NATIVE_START starting=true foreground=true protect=true"
        "RBAT0006 OPENVPN_NATIVE starting=true foreground=true protect=true outbound=true connected=false tun=false vpn=false cleanup=true"
        "PASS phase=openvpn-native-start tests=4"
        "OpenVpnServerExecutable"
        "OpenVpnServerManifest"
        "ROVPN001"
        "OpenVPN 2[.]7[.]5"
        "OpenSSL 3[.]6[.]3"
        "Get-AuthenticodeSignature"
        "VERIFY_OPENVPN_CONNECTED_TUN"
        "RBAT0007 TUN_READY externalTrafficRequired=true connected=true"
        "RBAT0007 TRAFFIC_SUBMITTED tunneledTraffic=true"
        "RBAT0007 ACTIVE_OPENVPN starting=true foreground=true tun=true engine=true service=true vpn=true connected=true tunneledTraffic=true cleanup=true"
        "PASS phase=openvpn-connected-tun tests=4"
        "wireGuardHandshakeBytesExpected = 148"
        "host did not receive the WireGuard handshake initiation"
        "host did not receive the AmneziaWG handshake initiation"
        "configured AmneziaWG initiation header"
        "host did not accept the Xray/Reality underlay TCP connection"
        "Xray/Reality TLS ClientHello record"
        "inject external-UID TCP traffic through Xray/Reality TUN"
        "host did not receive a Hysteria2 QUIC Initial"
        "canonical Hysteria2 QUIC Initial"
        "inject external-UID UDP traffic through Hysteria2 TUN"
        "host did not receive an OpenVPN native underlay datagram"
        "OpenVPN native hard-reset datagram"
        "OpenVPN3 protected/bound the exact numeric underlay socket"
        "NON_SECRET_ONE_USE_IN_MEMORY_EMULATOR_TEST_ONLY"
        "NON_SECRET_ONE_USE_IN_MEMORY_AND_DELETED_AFTER_RUN"
        "CLIENT_LIST,vpn[.]example[.]net,"
        "pinned OpenVPN server status did not confirm the negotiated client"
        "pinned signed OpenVPN 2.7.5 dev-null test server readiness"
        "OpenVPN3 TLS/data-channel negotiation to native CONNECTED"
        "production underlay monitor and one-use route capability"
        "PASS phase=revocation tests=2"
        "rbat0001-evidence.json"
        "NON_SECRET_EPHEMERAL_EMULATOR_TEST_ONLY"
        "ownedEmulatorProcess.Id"
        "($ownedEmulator -and -not $KeepOwnedEmulator)"
        "refused unsafe AVD cleanup"
        "Qt activity cold launch/top-resumed/no-fatal-log"
        "VPN consent revocation to CONSENT_REQUIRED")
    devour_require_literal(
        verifier_text
        "${required_verifier_contract}"
        "verifier contract")
endforeach()

string(FIND "${verifier_text}"
    "if (-not $xrayAcceptTask.Wait(5000))"
    xray_underlay_index)
string(FIND "${verifier_text}"
    "$xrayLog = Wait-ForLogPattern"
    xray_terminal_index)
if(xray_underlay_index LESS 0 OR
   xray_terminal_index LESS 0 OR
   xray_underlay_index GREATER_EQUAL xray_terminal_index)
    message(FATAL_ERROR
        "Android emulator acceptance must prove active Xray underlay traffic before terminal PASS")
endif()

string(FIND "${verifier_text}"
    "$openVpnConnectedReadyLog = Wait-ForLogPattern"
    openvpn_connected_ready_index)
string(FIND "${verifier_text}"
    "$openVpnConnectedLog = Wait-ForLogPattern"
    openvpn_connected_terminal_index)
if(openvpn_connected_ready_index LESS 0 OR
   openvpn_connected_terminal_index LESS 0 OR
   openvpn_connected_ready_index GREATER_EQUAL
       openvpn_connected_terminal_index)
    message(FATAL_ERROR
        "Android emulator acceptance must prove OpenVPN CONNECTED/TUN before terminal PASS")
endif()

string(FIND "${verifier_text}"
    "if (-not $openVpnReceiveTask.Wait(5000))"
    openvpn_underlay_index)
string(FIND "${verifier_text}"
    "$openVpnLog = Wait-ForLogPattern"
    openvpn_terminal_index)
if(openvpn_underlay_index LESS 0 OR
   openvpn_terminal_index LESS 0 OR
   openvpn_underlay_index GREATER_EQUAL openvpn_terminal_index)
    message(FATAL_ERROR
        "Android emulator acceptance must prove OpenVPN native underlay traffic before terminal PASS")
endif()

string(FIND "${verifier_text}"
    "if (-not $hysteria2ReceiveTask.Wait(5000))"
    hysteria2_underlay_index)
string(FIND "${verifier_text}"
    "$hysteria2Log = Wait-ForLogPattern"
    hysteria2_terminal_index)
if(hysteria2_underlay_index LESS 0 OR
   hysteria2_terminal_index LESS 0 OR
   hysteria2_underlay_index GREATER_EQUAL hysteria2_terminal_index)
    message(FATAL_ERROR
        "Android emulator acceptance must prove active Hysteria2 underlay traffic before terminal PASS")
endif()

foreach(required_activity_contract IN ITEMS
        "Process.myUid() == packageUid"
        "Build.VERSION.SDK_INT == 36"
        "x86_64"
        "DevourWireGuardNativeBridge.isLoaded()"
        "DevourAmneziaWireGuardNativeBridge.isLoaded()"
        "DevourUserspaceNativeBridge.isLoaded()"
        "DevourOpenVpnNativeBridge.isLoaded()"
        "verifySharedProcessNativeLibrary()"
        "Go c-shared runtime"
        "DevourVpnServiceContract.transact"
        "DevourAndroidPlatformRuntime.prepareEndpoint"
        "DevourVpnServiceContract.requestPreparedStart"
        "startForegroundService(start)"
        "generationDelta >= 2L"
        "foreground notification channel was not created"
        "notifications.getActiveNotifications()"
        "connectivity.getAllNetworks()"
        "NetworkCapabilities.TRANSPORT_VPN"
        "capabilities.getOwnerUid() == Process.myUid()"
        "finishPass(\"runtime\")"
        "finishPass(\"wireguard-tun\")"
        "finishPass(\"amnezia-wireguard-tun\")"
        "finishPass(\"xray-reality-tun\")"
        "finishPass(\"hysteria2-tun\")"
        "finishPass(\"openvpn-native-start\")"
        "finishPass(\"openvpn-connected-tun\")"
        "finishPass(\"revocation\")"
        "CONSENT_REQUIRED")
    devour_require_literal(
        activity_text
        "${required_activity_contract}"
        "same-UID activity contract")
endforeach()

foreach(required_openvpn_fixture_contract IN ITEMS
        "one-use, explicitly non-secret credentials"
        "KeyPairGenerator.getInstance(\"RSA\")"
        "selfSignedCertificate(pair)"
        "certificate.verify(pair.getPublic())"
        "pem(\"PRIVATE KEY\", privateKeyDer)"
        "SERVER_AUTH"
        "Files.write(Paths.get(arguments[2]), pki.privateKeyPem)"
        "validEnvelope("
        "RBPH0001"
        "openvpn"
        "vpn.example.net"
        "Arrays.fill(value, (byte) 0)")
    devour_require_literal(
        openvpn_fixture_text
        "${required_openvpn_fixture_contract}"
        "one-use in-memory OpenVPN fixture contract")
endforeach()

foreach(required_openvpn_protect_contract IN ITEMS
        "SUCCESSFUL_SOCKET_PROTECTIONS"
        "socketRouter.protectAndBind"
        "SUCCESSFUL_SOCKET_PROTECTIONS.incrementAndGet()"
        "successfulSocketProtectionCount()")
    devour_require_literal(
        openvpn_bridge_text
        "${required_openvpn_protect_contract}"
        "OpenVPN protect-and-bind observation contract")
endforeach()

devour_require_literal(
    openvpn_native_bridge_text
    "openvpn::Layer(openvpn::Layer::OSI_LAYER_3).value()"
    "OpenVPN public TUN-layer value contract")
string(FIND "${openvpn_native_bridge_text}"
    "static_cast<int>(openvpn::Layer::OSI_LAYER_3)"
    openvpn_internal_layer_ordinal_index)
if(openvpn_internal_layer_ordinal_index GREATER_EQUAL 0)
    message(FATAL_ERROR
        "OpenVPN TunBuilder must not compare Layer::value() with the enum ordinal")
endif()

devour_require_literal(
    openvpn_packet_engine_text
    "boolean awaitConnected(long timeoutMilliseconds)"
    "cancellable OpenVPN connection wait contract")
string(FIND "${openvpn_packet_engine_text}"
    "synchronized boolean awaitConnected"
    synchronized_openvpn_wait_index)
if(synchronized_openvpn_wait_index GREATER_EQUAL 0)
    message(FATAL_ERROR
        "OpenVPN pending engine wait must not block close() cancellation")
endif()

string(FIND "${activity_text}"
    "private void verifySharedProcessNativeLibrary()"
    shared_process_native_start)
string(FIND "${activity_text}"
    "private void runFailClosedServiceTest()"
    shared_process_native_end)
if(shared_process_native_start LESS 0 OR
   shared_process_native_end LESS 0 OR
   shared_process_native_start GREATER_EQUAL shared_process_native_end)
    message(FATAL_ERROR
        "Android emulator acceptance lost the isolated shared-process native-library check")
endif()
math(EXPR shared_process_native_length
    "${shared_process_native_end} - ${shared_process_native_start}")
string(SUBSTRING "${activity_text}"
    ${shared_process_native_start}
    ${shared_process_native_length}
    shared_process_native_text)
foreach(forbidden_shared_process_runtime IN ITEMS
        "DevourWireGuardNativeBridge"
        "DevourAmneziaWireGuardNativeBridge"
        "DevourUserspaceNativeBridge")
    string(FIND "${shared_process_native_text}"
        "${forbidden_shared_process_runtime}"
        forbidden_shared_process_runtime_index)
    if(forbidden_shared_process_runtime_index GREATER_EQUAL 0)
        message(FATAL_ERROR
            "Android emulator acceptance must not co-load ${forbidden_shared_process_runtime} with another Go runtime")
    endif()
endforeach()
devour_require_literal(
    shared_process_native_text
    "DevourOpenVpnNativeBridge.isLoaded()"
    "shared-process OpenVPN3 native-library check")

foreach(required_sing_box_engine_contract IN ITEMS
        "Stack:       \"gvisor\""
        "staticDefaultInterfaceMonitor"
        "return &staticDefaultInterfaceMonitor{}"
        "m.callbacks.PushBack(callback)"
        "options.InterfaceMonitor.RegisterMyInterface(options.Name)"
        "UsePlatformDefaultInterfaceMonitor() bool { return true }")
    devour_require_literal(
        sing_box_engine_text
        "${required_sing_box_engine_contract}"
        "non-nil sing-box Android interface-monitor contract")
endforeach()

string(FIND "${sing_box_engine_text}"
    "AutoDetectInterface: true"
    sing_box_auto_detect_interface_index)
if(sing_box_auto_detect_interface_index GREATER_EQUAL 0)
    message(FATAL_ERROR
        "Android sing-box must protect sockets without enabling unavailable-interface selection")
endif()

foreach(required_platform_protect_patch_contract IN ITEMS
        "platformInterface.UsePlatformAutoDetectInterfaceControl()"
        "protectFunc := networkManager.ProtectFunc()"
        "dialer.Control = control.Append(dialer.Control, protectFunc)"
        "listener.Control = control.Append(listener.Control, protectFunc)")
    devour_require_literal(
        sing_box_platform_protect_patch_text
        "${required_platform_protect_patch_contract}"
        "independent Android VpnService socket-protection contract")
endforeach()

foreach(required_userspace_fixture_contract IN ITEMS
        "RBPH0001"
        "xray_client"
        "hysteria2"
        "hy2_adaptive"
        "hy2_adaptive_lan"
        "hy2_xray"
        "hy2_xray_lan"
        "non-secret-test-token"
        "Arrays.fill(payload, (byte) 0)")
    devour_require_literal(
        userspace_fixture_text
        "${required_userspace_fixture_contract}"
        "non-secret sing-box fixture contract")
endforeach()

foreach(required_amnezia_wireguard_fixture_contract IN ITEMS
        "RBPH0001"
        "RBMA0001"
        "RBMH0001"
        "amneziawg"
        "INITIATION_PADDING = 16"
        "INITIATION_HEADER = 0x11223344"
        "Arrays.fill(amnezia, (byte) 0)")
    devour_require_literal(
        amnezia_wireguard_fixture_text
        "${required_amnezia_wireguard_fixture_contract}"
        "non-secret AmneziaWG fixture contract")
endforeach()

foreach(required_wireguard_fixture_contract IN ITEMS
        "RBPH0001"
        "RBMH0001"
        "wg_adaptive"
        "endpointAddress"
        "endpointPort"
        "Arrays.fill(handoff, 26, 58, (byte) 0x11)"
        "Arrays.fill(handoff, (byte) 0)")
    devour_require_literal(
        wireguard_fixture_text
        "${required_wireguard_fixture_contract}"
        "non-secret WireGuard fixture contract")
endforeach()

string(FIND production_manifest_text
    "DevourEmulatorAcceptanceActivity" production_activity_index)
if(NOT production_activity_index LESS 0)
    message(FATAL_ERROR
        "Production Android manifest contains the emulator-only activity")
endif()
string(FIND production_manifest_text
    "app.devour.client.acceptance" production_action_index)
if(NOT production_action_index LESS 0)
    message(FATAL_ERROR
        "Production Android manifest contains emulator-only actions")
endif()

message(STATUS "Android emulator acceptance contract passed")
