cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED DEVOUR_SOURCE_DIR OR NOT IS_DIRECTORY "${DEVOUR_SOURCE_DIR}")
    message(FATAL_ERROR "DEVOUR_SOURCE_DIR must name the repository root")
endif()
if(NOT DEFINED DEVOUR_MAKE_PROGRAM OR
   NOT EXISTS "${DEVOUR_MAKE_PROGRAM}" OR
   IS_DIRECTORY "${DEVOUR_MAKE_PROGRAM}")
    message(FATAL_ERROR "DEVOUR_MAKE_PROGRAM must name the configured build tool")
endif()

file(READ "${DEVOUR_SOURCE_DIR}/CMakeLists.txt" cmake_lists)
file(READ "${DEVOUR_SOURCE_DIR}/qml/CMakeLists.txt" qml_cmake_lists)
string(APPEND cmake_lists "${qml_cmake_lists}")
file(READ "${DEVOUR_SOURCE_DIR}/cmake/ClientRuntimeTargets.cmake" client_runtime_cmake_lists)
string(APPEND cmake_lists "${client_runtime_cmake_lists}")
file(READ
    "${DEVOUR_SOURCE_DIR}/app/ClientBootstrapConfiguration.h.in"
    bootstrap_configuration_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-windows-desktop.ps1"
    windows_desktop_verifier_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/build-xray-engine.ps1"
    xray_engine_builder_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/build-hysteria-engine.ps1"
    hysteria_engine_builder_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/build-windows-engines-from-source.ps1"
    windows_engine_source_builder_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-unix-desktop.cmake"
    unix_desktop_verifier_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/mobile-build-common.cmake"
    mobile_build_common_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-android.cmake"
    android_verifier_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-ios.cmake"
    ios_verifier_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/app/ApplicationController.h"
    controller_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/app/ApplicationController.cpp"
    controller_source)
file(READ "${DEVOUR_SOURCE_DIR}/src/client_runtime/ClientOrchestrator.h" orchestrator_header)
string(APPEND controller_header "${orchestrator_header}")
file(READ "${DEVOUR_SOURCE_DIR}/src/client_runtime/ClientOrchestrator.cpp" orchestrator_source)
string(APPEND controller_source "${orchestrator_source}")
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/UnavailableVpnAgent.cpp"
    unavailable_agent_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/app/ClientLifecycleComposition.cpp"
    windows_composition_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/app/ClientLifecycleCompositionApple.cpp"
    apple_composition_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/app/ClientLifecycleCompositionLinux.cpp"
    linux_composition_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/app/ClientLifecycleCompositionAndroid.cpp"
    android_composition_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/app/ClientLifecycleCompositionUnavailable.cpp"
    unavailable_composition_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/app/ConfiguredClientLifecycleRuntime.cpp"
    configured_lifecycle_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/app/ConfiguredClientLifecycleRuntime.h"
    configured_lifecycle_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/app/ClientLifecyclePolicy.cpp"
    lifecycle_policy_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/AppleKeychainDeviceCredentialStore.cpp"
    apple_device_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/AppleKeychainDeviceCredentialStore.h"
    apple_device_store_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/AppleKeychainPendingEnrollmentStore.cpp"
    apple_pending_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/AppleKeychainPendingEnrollmentStore.h"
    apple_pending_store_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/AppleKeychainCatalogRefreshStateStore.cpp"
    apple_catalog_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/AppleKeychainCatalogRefreshStateStore.h"
    apple_catalog_store_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/profile/AppleKeychainManifestVersionStore.cpp"
    apple_manifest_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/profile/AppleKeychainManifestVersionStore.h"
    apple_manifest_store_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/profile/ManifestVersionAtomicStore.cpp"
    manifest_version_atomic_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/AppleKeychainClientControlOperationJournal.cpp"
    apple_control_journal_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/AppleKeychainClientControlOperationJournal.h"
    apple_control_journal_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/ClientControlOperationAtomicJournal.cpp"
    client_control_atomic_journal_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/failover/AppleKeychainFailoverStateStore.cpp"
    apple_failover_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/failover/AppleKeychainFailoverStateStore.h"
    apple_failover_store_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/failover/FailoverStateAtomicStore.cpp"
    failover_state_atomic_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/apple/AppleKeychainRecordStore.cpp"
    apple_keychain_backend_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/linux/LinuxSecretServiceRecordStore.cpp"
    linux_secret_service_backend_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/linux/LinuxSecretServiceRecordStore.h"
    linux_secret_service_backend_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/linux/LinuxSecretServiceLifecycleStores.cpp"
    linux_lifecycle_stores_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/linux/LinuxSecretServiceLifecycleStores.h"
    linux_lifecycle_stores_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxSystemBusAgentClient.h"
    linux_system_bus_agent_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxSystemBusAgentClient.cpp"
    linux_system_bus_agent_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxAgentIpcContract.h"
    linux_agent_ipc_contract_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/failover/linux/LinuxPlatformRuntime.cpp"
    linux_platform_runtime_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/failover/linux/LinuxPlatformRuntime.h"
    linux_platform_runtime_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxPrivilegedAgentService.h"
    linux_privileged_agent_service_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxPrivilegedAgentService.cpp"
    linux_privileged_agent_service_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxPolkitAuthorizer.h"
    linux_polkit_authorizer_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxPolkitAuthorizer.cpp"
    linux_polkit_authorizer_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/QtLinuxPolkitAuthorityTransport.cpp"
    linux_qt_polkit_transport_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxSealedRuntimeJournal.h"
    linux_sealed_runtime_journal_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxSealedRuntimeJournal.cpp"
    linux_sealed_runtime_journal_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxRootSealedRecordStore.h"
    linux_root_sealed_record_store_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxRootSealedRecordStore.cpp"
    linux_root_sealed_record_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/QtLinuxPrivilegedAgentHost.h"
    linux_qt_privileged_agent_host_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/QtLinuxPrivilegedAgentHost.cpp"
    linux_qt_privileged_agent_host_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxEncryptedJournal.h"
    linux_encrypted_journal_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxEncryptedJournal.cpp"
    linux_encrypted_journal_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxWireGuardRuntime.h"
    linux_wireguard_runtime_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxWireGuardRuntime.cpp"
    linux_wireguard_runtime_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxWireGuardAgentBackend.h"
    linux_wireguard_agent_backend_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxWireGuardAgentBackend.cpp"
    linux_wireguard_agent_backend_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxWireGuardNetlinkApi.h"
    linux_wireguard_netlink_api_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxWireGuardNetlinkApi.cpp"
    linux_wireguard_netlink_api_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxNftablesLeakGuardApi.h"
    linux_nftables_leak_guard_api_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxNftablesLeakGuardApi.cpp"
    linux_nftables_leak_guard_api_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxNetworkConfigurationApi.h"
    linux_network_configuration_api_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxNetworkConfigurationApi.cpp"
    linux_network_configuration_api_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxRouteNetlinkApi.h"
    linux_route_netlink_api_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxRouteNetlinkApi.cpp"
    linux_route_netlink_api_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/QtLinuxResolvedDnsApi.h"
    linux_qt_resolved_dns_api_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/QtLinuxResolvedDnsApi.cpp"
    linux_qt_resolved_dns_api_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/QtLinuxResolvedConnection.h"
    linux_qt_resolved_connection_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/QtLinuxTunnelRouteApi.cpp"
    linux_qt_tunnel_route_api_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/unit/LinuxNetworkConfigurationApiTests.cpp"
    linux_network_configuration_api_test_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxAgentEncryptionIdentityStore.h"
    linux_agent_identity_store_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxAgentEncryptionIdentityStore.cpp"
    linux_agent_identity_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/unit/LinuxAgentEncryptionIdentityStoreTests.cpp"
    linux_agent_identity_store_test_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxPrivilegedAgentMain.cpp"
    linux_privileged_agent_main_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/linux/systemd/devour-vpn-agent.service.in"
    linux_privileged_agent_systemd_service)
file(READ
    "${DEVOUR_SOURCE_DIR}/linux/dbus/app.devour.client.Agent1.service.in"
    linux_privileged_agent_dbus_service)
file(READ
    "${DEVOUR_SOURCE_DIR}/linux/systemd/devour-network-restore.service.in"
    linux_network_restore_systemd_service)
file(READ
    "${DEVOUR_SOURCE_DIR}/linux/dbus/app.devour.client.NetworkRestore1.service.in"
    linux_network_restore_dbus_service)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxRootJournalStore.h"
    linux_root_journal_store_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxRootJournalStore.cpp"
    linux_root_journal_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/QtLinuxSystemBusAgentTransport.cpp"
    linux_qt_system_bus_transport_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxAgentIdentity.h"
    linux_agent_identity_verifier_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxAgentIdentity.cpp"
    linux_agent_identity_verifier_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxAgentExecutableTrust.cpp"
    linux_agent_executable_trust_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/unit/LinuxAgentIdentityTests.cpp"
    linux_agent_identity_verifier_test_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/unit/LinuxAgentExecutableTrustTests.cpp"
    linux_agent_executable_trust_test_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/QtLinuxSystemBusAgentObject.h"
    linux_qt_system_bus_object_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/QtLinuxSystemBusAgentObject.cpp"
    linux_qt_system_bus_object_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/unit/LinuxSystemBusAgentClientTests.cpp"
    linux_system_bus_agent_test_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/unit/LinuxPrivilegedAgentServiceTests.cpp"
    linux_privileged_agent_service_test_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/unit/LinuxPolkitAuthorizerTests.cpp"
    linux_polkit_authorizer_test_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/unit/LinuxSealedRuntimeJournalTests.cpp"
    linux_sealed_runtime_journal_test_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/unit/LinuxEncryptedJournalTests.cpp"
    linux_encrypted_journal_test_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/unit/LinuxWireGuardRuntimeTests.cpp"
    linux_wireguard_runtime_test_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/unit/LinuxWireGuardAgentBackendTests.cpp"
    linux_wireguard_agent_backend_test_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/cmake/LinuxTunnelBackendGates.cmake"
    linux_tunnel_backend_gates)
file(READ
    "${DEVOUR_SOURCE_DIR}/linux/dbus/app.devour.client.Agent1.xml"
    linux_agent_dbus_introspection)
file(READ
    "${DEVOUR_SOURCE_DIR}/linux/dbus/app.devour.client.Agent1.conf"
    linux_agent_dbus_policy)
file(READ
    "${DEVOUR_SOURCE_DIR}/linux/polkit/app.devour.client.agent.policy"
    linux_agent_polkit_policy)
file(READ
    "${DEVOUR_SOURCE_DIR}/linux/polkit/50-app.devour.client.agent.rules"
    linux_agent_polkit_rules)
file(STRINGS
    "${DEVOUR_SOURCE_DIR}/linux/polkit/app.devour.client.agent.pkla"
    linux_agent_polkit_pkla_actions REGEX "^Action=")
file(READ
    "${DEVOUR_SOURCE_DIR}/contracts/linux-system-bus-agent-v1.md"
    linux_agent_contract)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/android/AndroidKeystoreRecordStore.cpp"
    android_keystore_backend_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/android/AndroidKeystoreRecordStore.h"
    android_keystore_backend_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/android/AndroidKeystoreLifecycleStores.cpp"
    android_lifecycle_stores_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/android/AndroidKeystoreLifecycleStores.h"
    android_lifecycle_stores_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/android/AndroidKeystoreJniProtocol.cpp"
    android_jni_protocol_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourSecureRecordStore.java"
    android_keystore_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/android/AndroidVpnServiceProtocol.cpp"
    android_vpn_protocol_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/android/AndroidVpnServiceProtocol.h"
    android_vpn_protocol_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/android/AndroidVpnServiceBridge.cpp"
    android_vpn_bridge_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/android/AndroidVpnServiceBridge.h"
    android_vpn_bridge_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/mobile/MobileWireGuardHandoff.cpp"
    mobile_wireguard_handoff_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/mobile/MobileWireGuardHandoff.h"
    mobile_wireguard_handoff_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/mobile/MobileStageProfileStore.cpp"
    mobile_stage_profile_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/mobile/MobileStageProfileStore.h"
    mobile_stage_profile_store_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/mobile/MobileInProcessAgentClient.cpp"
    mobile_in_process_agent_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/mobile/MobileInProcessAgentClient.h"
    mobile_in_process_agent_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/mobile/MobileVpnAgent.cpp"
    mobile_vpn_agent_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/mobile/MobileVpnAgent.h"
    mobile_vpn_agent_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/android/AndroidMobileVpnPlatformRuntime.cpp"
    android_mobile_vpn_platform_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/android/AndroidMobileVpnPlatformRuntime.h"
    android_mobile_vpn_platform_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/apple/AppleMobileVpnPlatformRuntime.mm"
    apple_mobile_vpn_platform_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/apple/AppleMobileVpnPlatformRuntime.h"
    apple_mobile_vpn_platform_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/failover/apple/ApplePlatformRuntime.mm"
    apple_platform_runtime_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/failover/apple/ApplePlatformRuntime.h"
    apple_platform_runtime_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/mobile/MobileStageProfileActivation.cpp"
    mobile_stage_profile_activation_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/mobile/MobileStageProfileActivation.h"
    mobile_stage_profile_activation_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/android/AndroidKeystoreMobileStageProfileBackend.cpp"
    android_mobile_stage_backend_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/android/AndroidKeystoreMobileStageProfileBackend.h"
    android_mobile_stage_backend_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/apple/AppleKeychainMobileStageProfileBackend.cpp"
    apple_mobile_stage_backend_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/apple/AppleKeychainMobileStageProfileBackend.h"
    apple_mobile_stage_backend_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/android/AndroidEndpointPreparationProtocol.cpp"
    android_endpoint_protocol_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/android/AndroidEndpointPreparationProtocol.h"
    android_endpoint_protocol_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/cmake/MobileTunnelBackendPins.cmake"
    mobile_tunnel_backend_pins)
file(READ
    "${DEVOUR_SOURCE_DIR}/cmake/AppleWireGuardExtension.cmake"
    apple_wireguard_extension_cmake)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-apple-wireguard-upstream.ps1"
    apple_wireguard_upstream_verifier)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/build-apple-wireguard-go.sh"
    apple_wireguard_go_builder)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-apple-wireguard-binary-bridge.ps1"
    apple_wireguard_binary_verifier)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/wireguard-go-fork/device/devour_binary_config.go"
    apple_wireguard_binary_device_overlay)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/wireguard-go-fork/device/devour_binary_config_test.go"
    apple_wireguard_binary_device_tests)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/wireguard-go-fork/libwg-go/api-apple-rbmh.go"
    apple_wireguard_binary_api)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/wireguard-go-fork/libwg-go/deferred_tun_events.go"
    apple_wireguard_deferred_tun_events)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/wireguard-go-fork/libwg-go/deferred_tun_events_test.go"
    apple_wireguard_deferred_tun_events_tests)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/DevourMobileWireGuardHandoff.swift"
    apple_mobile_handoff_swift)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/DevourBinaryWireGuardEngine.swift"
    apple_binary_wireguard_engine_swift)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/DevourMobileAmneziaWireGuardHandoff.swift"
    apple_mobile_amnezia_handoff_swift)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/DevourBinaryAmneziaWireGuardEngine.swift"
    apple_binary_amnezia_wireguard_engine_swift)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/DevourPacketTunnelEngine.swift"
    apple_packet_tunnel_engine_swift)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/DevourWireGuardGo.h"
    apple_binary_wireguard_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/DevourAmneziaWireGuardGo.h"
    apple_binary_amnezia_wireguard_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/DevourWireGuardBridgingHeader.h"
    apple_wireguard_bridging_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/DevourTunnelHandoffKeychain.swift"
    apple_tunnel_keychain_swift)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/DevourPacketTunnelProvider.swift"
    apple_packet_tunnel_provider_swift)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/amneziawg-go-fork/libawg-go/api-apple-rbma.go"
    apple_amnezia_binary_api)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/amneziawg-go-fork/libawg-go/deferred_tun_events.go"
    apple_amnezia_deferred_tun_events)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/amneziawg-go-fork/devourawg/rbma.go"
    apple_amnezia_rbma_parser)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/amneziawg-go-fork/devourawg/rbma_test.go"
    apple_amnezia_rbma_parser_tests)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/build-apple-packet-engines-go.sh"
    apple_combined_packet_engine_builder)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/Info.plist.in"
    apple_packet_tunnel_plist)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/Devour.entitlements.in"
    apple_app_entitlements)
file(READ
    "${DEVOUR_SOURCE_DIR}/apple/NetworkExtension/DevourPacketTunnel.entitlements.in"
    apple_packet_tunnel_entitlements)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/apple/ApplePacketTunnelHandoffStore.cpp"
    apple_packet_tunnel_handoff_store_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/apple/ApplePacketTunnelHandoffStore.h"
    apple_packet_tunnel_handoff_store_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/apple/ApplePacketTunnelController.mm"
    apple_packet_tunnel_controller_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/apple/ApplePacketTunnelController.h"
    apple_packet_tunnel_controller_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-android-wireguard-upstream.ps1"
    android_wireguard_upstream_verifier)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-android-wireguard-device-overlay.ps1"
    android_wireguard_device_overlay_verifier)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-android-wireguard-rbmh.ps1"
    android_wireguard_rbmh_verifier)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/build-android-wireguard-fork.ps1"
    android_wireguard_candidate_builder)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/wireguard-go-fork/device/devour_binary_config.go"
    android_wireguard_binary_device_overlay)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/wireguard-go-fork/device/devour_binary_config_test.go"
    android_wireguard_binary_device_overlay_tests)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/wireguard-go-fork/libwg-go/rbmh.go"
    android_wireguard_rbmh_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/wireguard-go-fork/libwg-go/rbmh_test.go"
    android_wireguard_rbmh_tests)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/wireguard-go-fork/libwg-go/api-android.go"
    android_wireguard_go_api_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/wireguard-go-fork/libwg-go/jni.c"
    android_wireguard_jni_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/wireguard-go-fork/libwg-go/Makefile"
    android_wireguard_makefile)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/wireguard-go-fork/libwg-go/go.mod"
    android_wireguard_go_mod)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/wireguard-go-fork/libwg-go/go.sum"
    android_wireguard_go_sum)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/verify-android-native-engine-java.ps1"
    android_native_engine_java_verifier)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/android/java/app/devour/client/DevourNativePacketEngineContractTests.java"
    android_native_engine_java_contract_tests)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourVpnServiceContract.java"
    android_vpn_contract_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourVpnService.java"
    android_vpn_service_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourActivity.java"
    android_vpn_activity_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourNativePacketEngine.java"
    android_vpn_engine_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourWireGuardNativeBridge.java"
    android_wireguard_native_bridge_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourAmneziaWireGuardNativeBridge.java"
    android_amnezia_wireguard_native_bridge_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourUserspaceNativeBridge.java"
    android_userspace_native_bridge_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourMobileWireGuardHandoff.java"
    android_mobile_handoff_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourMobileAmneziaWireGuardHandoff.java"
    android_mobile_amnezia_handoff_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourPreparedPacketSession.java"
    android_prepared_packet_session_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourPreparedWireGuardSession.java"
    android_prepared_session_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourPreparedAmneziaWireGuardSession.java"
    android_prepared_amnezia_session_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/amneziawg-go-fork/libawg-go/api-android.go"
    android_amnezia_wireguard_go_api_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/amneziawg-go-fork/libawg-go/rbma.go"
    android_amnezia_wireguard_rbma_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/amneziawg-go-fork/libawg-go/jni.c"
    android_amnezia_wireguard_jni_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/amneziawg-go-fork/device/devour_binary_config.go"
    android_amnezia_wireguard_device_overlay_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/build-android-amneziawg-fork.ps1"
    android_amnezia_wireguard_build_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/build-android-sing-box-engine.ps1"
    android_sing_box_build_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/scripts/build-android-openvpn3-fork.ps1"
    android_openvpn3_build_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourVpnPreparedStartRegistry.java"
    android_prepared_start_registry_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourVpnTunnelBuilder.java"
    android_tunnel_builder_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourAndroidSocketRouter.java"
    android_socket_router_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/android/java/app/devour/client/DevourVpnDataPlaneContractTests.java"
    android_data_plane_java_contract_tests)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/android/java/app/devour/client/DevourVpnServiceContractTests.java"
    android_vpn_service_java_contract_tests)
file(READ
    "${DEVOUR_SOURCE_DIR}/tests/android/java/app/devour/client/DevourHotReserveServiceContractTests.java"
    android_hot_reserve_service_java_contract_tests)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/failover/android/AndroidPlatformRuntimeProtocol.cpp"
    android_runtime_protocol_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/failover/android/AndroidPlatformRuntimeProtocol.h"
    android_runtime_protocol_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/failover/android/AndroidPlatformRuntime.cpp"
    android_runtime_bridge_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/failover/android/AndroidPlatformRuntime.h"
    android_runtime_bridge_header)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourAndroidPlatformRuntime.java"
    android_runtime_java_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/android/AndroidManifest.xml"
    android_manifest_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/SecretServiceRecordEnvelope.cpp"
    secret_service_envelope_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/client/SecretServiceSessionCrypto.cpp"
    secret_service_crypto_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/profile/StorageSupport.cpp"
    storage_support_source)
file(READ
    "${DEVOUR_SOURCE_DIR}/src/profile/ManifestCache.cpp"
    manifest_cache_source)
file(READ "${DEVOUR_SOURCE_DIR}/qml/pages/HomePage.qml" home_page)
file(READ "${DEVOUR_SOURCE_DIR}/CMakePresets.json" presets_json)

foreach(required_contract IN ITEMS
        DEVOUR_ENABLE_DEMO_MODE
        DEVOUR_REQUIRE_PRODUCTION_RUNTIME
        DEVOUR_PRODUCTION_RUNTIME_CONFIGURED
        BUILD_WITH_INSTALL_RPATH
        "No production lifecycle plus native VPN runtime"
        UnavailableVpnAgent
        "platform-runtime-unavailable")
    set(all_sources
        "${cmake_lists}${controller_header}${controller_source}${unavailable_agent_source}")
    if(NOT all_sources MATCHES "${required_contract}")
        message(
            FATAL_ERROR
            "Production runtime contract lost '${required_contract}'"
        )
    endif()
endforeach()

foreach(required_platform_source IN ITEMS
        ClientLifecyclePolicy.cpp
        ConfiguredClientLifecycleRuntime.cpp
        ClientLifecycleComposition.cpp
        ClientLifecycleCompositionApple.cpp
        ClientLifecycleCompositionLinux.cpp
        ClientLifecycleCompositionAndroid.cpp
        ClientLifecycleCompositionUnavailable.cpp)
    if(NOT cmake_lists MATCHES "${required_platform_source}")
        message(
            FATAL_ERROR
            "Application target lost platform source '${required_platform_source}'"
        )
    endif()
endforeach()
foreach(required_mobile_handoff_build_contract IN ITEMS
        MobileWireGuardHandoff.cpp
        MobileWireGuardHandoff.h
        MobileTunnelBackendPins.cmake)
    if(NOT cmake_lists MATCHES
       "${required_mobile_handoff_build_contract}")
        message(
            FATAL_ERROR
            "Mobile WireGuard handoff build contract lost '${required_mobile_handoff_build_contract}'"
        )
    endif()
endforeach()
set(mobile_wireguard_handoff
    "${mobile_wireguard_handoff_header}${mobile_wireguard_handoff_source}")
foreach(required_mobile_handoff_contract IN ITEMS
        RBMH0001
        SecretBytes
        MaximumMobileWireGuardHandoffBytes
        MobileWireGuardHandoffHeaderSize
        UnresolvedEndpoint
        wireGuardConfigurationHasDefaultRoute
        canonicalAddressStorage
        WipeVectorOnExit)
    if(NOT mobile_wireguard_handoff MATCHES
       "${required_mobile_handoff_contract}")
        message(
            FATAL_ERROR
            "Mobile WireGuard handoff lost '${required_mobile_handoff_contract}'"
        )
    endif()
endforeach()
if(mobile_wireguard_handoff_source MATCHES
   "toWgQuickString|toWgUserspaceString")
    message(
        FATAL_ERROR
        "Mobile WireGuard handoff must not materialize a textual tunnel configuration"
    )
endif()

foreach(required_android_amnezia_handoff_contract IN ITEMS
        RBMA0001
        parseOwned
        validObfuscation
        secretPayloadForNativeEngine
        wireGuardHandoff
        messageHeaders
        Arrays.fill)
    if(NOT android_mobile_amnezia_handoff_java_source MATCHES
       "${required_android_amnezia_handoff_contract}")
        message(
            FATAL_ERROR
            "Android RBMA0001 parser lost '${required_android_amnezia_handoff_contract}'"
        )
    endif()
endforeach()
if(android_mobile_amnezia_handoff_java_source MATCHES
   "Base64|System[.]out|System[.]err|Log[.]")
    message(
        FATAL_ERROR
        "Android RBMA0001 parser materializes textual secrets or logs state"
    )
endif()
foreach(required_mobile_backend_pin IN ITEMS
        "com[.]wireguard[.]android:tunnel:1[.]0[.]20260102"
        2b9c16db026496123e4db695d26d03d1958a201096c7c4c89b21077dc70f3119
        "https://git[.]zx2c4[.]com/wireguard-android"
        09b75c2bd37f749e2a8c85876394854113c74be7
        24002bc82418334f204991b08904a6f7f9b90e0e
        a1d2fd0322b713627aeddefcdf0e5568e511a8f2a94622abeca9b4e4728beab0
        0dcb6a520397a6fa804307ea300dac01a6ae280dcc1d003254e4716163676926
        ba98f8a460a178ec28548181c947d03e16159b75906fdb297f7711161012707c
        a81868e03e7bfe49b6d04b9e61e8a777832231da6125bbd056ece89684f13f81
        0a97a8290f56d09ba02baf49ae8a713d128fd5af88cfe8f6aa2fac9f6d633855
        01c6ea3eb2f592a662d468aa9e249d7a859c1ef74a94ab016f79aa6a3a825689
        1[.]25[.]13
        f333402bd9cbe0f3eeb02507bd14e23d7d639280
        RBWG0001
        "DEVOUR_ANDROID_WIREGUARD_BINARY_DEVICE_OVERLAY_PRESENT[ ]+TRUE"
        "https://git[.]zx2c4[.]com/wireguard-apple"
        2fec12a6e1f6e3460b6ee483aa00ad29cddadab1
        "DEVOUR_MOBILE_TUNNEL_BACKEND_INTEGRATED[^\n]*\n[^\n]*FALSE")
    if(NOT mobile_tunnel_backend_pins MATCHES
       "${required_mobile_backend_pin}")
        message(
            FATAL_ERROR
            "Mobile tunnel backend pin lost '${required_mobile_backend_pin}'"
        )
    endif()
endforeach()

foreach(required_apple_wireguard_pin IN ITEMS
        1[.]0[.]16-27
        2fec12a6e1f6e3460b6ee483aa00ad29cddadab1
        ebaa103174a51e5738124bbf7dd064c33f3ad313
        c4c139ab51974baf54621d2df36f137cda21ac1cd0e9f84f890ec93228f02127
        a1703bd7c6482b7c5a29ea9cb60a18f6a011cdbbb79568be75f41221331f19fb
        11e6736481fa0c6f1ae1235bb903219c853321bac18f5dc90288361bbb18b0c2
        85482d7a62676bc17a13c143cebab6eb1731955cfe28640372ee26d6597b875c
        5f6b21c5eac89b5561a512c4c9592b49bf840ba159f5956817b4322633781591
        f44db8f2dd431463f20041a5d4c35cf0fd07b3ad7ba0222a19243df3406620d8
        RBWA0001
        1[.]25[.]13
        1e2c3e5a3c1463cb8c7ec92d74aa739587b6642f
        96be843d6d801bb65454abcfd8143283b009ad20)
    if(NOT mobile_tunnel_backend_pins MATCHES
       "${required_apple_wireguard_pin}")
        message(FATAL_ERROR
            "Apple WireGuard backend pin lost '${required_apple_wireguard_pin}'")
    endif()
endforeach()
foreach(required_apple_wireguard_true_gate IN ITEMS
        DEVOUR_APPLE_PACKET_TUNNEL_SOURCE_PRESENT
        DEVOUR_APPLE_WIREGUARD_BINARY_KEYCHAIN_HANDOFF
        DEVOUR_APPLE_WIREGUARD_SECRET_LOGGING_REVIEWED
        DEVOUR_APPLE_WIREGUARD_NO_TEXT_SECRET_BRIDGE)
    if(NOT mobile_tunnel_backend_pins MATCHES
       "${required_apple_wireguard_true_gate}[ ]+TRUE")
        message(FATAL_ERROR
            "Apple WireGuard repository gate lost '${required_apple_wireguard_true_gate}'")
    endif()
endforeach()
foreach(required_apple_wireguard_false_gate IN ITEMS
        DEVOUR_APPLE_WIREGUARD_NATIVE_ARCHIVES_ACCEPTED
        DEVOUR_APPLE_WIREGUARD_SIGNED_EXTENSION_ACCEPTED)
    if(NOT mobile_tunnel_backend_pins MATCHES
       "${required_apple_wireguard_false_gate}[ ]+FALSE")
        message(FATAL_ERROR
            "Apple WireGuard external acceptance gate must remain false: '${required_apple_wireguard_false_gate}'")
    endif()
endforeach()

foreach(required_apple_upstream_verifier_contract IN ITEMS
        1[.]0[.]16-27
        2fec12a6e1f6e3460b6ee483aa00ad29cddadab1
        ebaa103174a51e5738124bbf7dd064c33f3ad313
        Get-FileHash
        setTunnelNetworkSettings
        wgTurnOn
        TEXT-UAPI-REQUIRES-REPLACEMENT
        FAIL-CLOSED-RBWA0001)
    if(NOT apple_wireguard_upstream_verifier MATCHES
       "${required_apple_upstream_verifier_contract}")
        message(FATAL_ERROR
            "Apple WireGuard upstream verifier lost '${required_apple_upstream_verifier_contract}'")
    endif()
endforeach()
foreach(required_apple_go_builder_contract IN ITEMS
        Darwin
        iphoneos
        macosx
        2fec12a6e1f6e3460b6ee483aa00ad29cddadab1
        ebaa103174a51e5738124bbf7dd064c33f3ad313
        1e2c3e5a3c1463cb8c7ec92d74aa739587b6642f
        96be843d6d801bb65454abcfd8143283b009ad20
        go1[.]25[.]13
        lipo
        libwg-go[.]a
        api-apple[.]go
        rbwgAppleTurnOn
        rbwgAppleTurnOff
        rbwgAppleBumpSockets
        BINARY_RBMH0001
        _wgTurnOn
        _wgSetConfig
        _wgGetConfig
        _wgSetLogger
        CANDIDATE_ONLY_NOT_SIGNED_ACCEPTED)
    if(NOT apple_wireguard_go_builder MATCHES
       "${required_apple_go_builder_contract}")
        message(FATAL_ERROR
            "Apple WireGuard Go builder lost '${required_apple_go_builder_contract}'")
    endif()
endforeach()

foreach(required_apple_handoff_parser_contract IN ITEMS
        RBMH0001
        parseOwned
        makeNetworkSettings
        NEPacketTunnelNetworkSettings
        NEIPv4Settings
        NEIPv6Settings
        NEDNSSettings
        startNative
        rbwgAppleTurnOn
        resetBytes
        wipeData
        maximumSize)
    if(NOT apple_mobile_handoff_swift MATCHES
       "${required_apple_handoff_parser_contract}")
        message(FATAL_ERROR
            "Apple RBMH parser lost '${required_apple_handoff_parser_contract}'")
    endif()
endforeach()
if(apple_mobile_handoff_swift MATCHES
   "WireGuardAdapter|TunnelConfiguration|PrivateKey|PublicKey|PreSharedKey|WgQuickConfig|base64Key|hexKey|PropertyListEncoder|JSONEncoder|print[(]|NSLog|os_log")
    message(FATAL_ERROR
        "Apple RBMH parser materializes a textual secret representation or logs state")
endif()

foreach(required_apple_keychain_handoff_contract IN ITEMS
        kSecClassGenericPassword
        kSecAttrAccessGroup
        kSecUseDataProtectionKeychain
        kSecReturnData
        SecItemCopyMatching
        SecItemDelete
        wipeData
        attemptIdentifierLength)
    if(NOT apple_tunnel_keychain_swift MATCHES
       "${required_apple_keychain_handoff_contract}")
        message(FATAL_ERROR
            "Apple extension Keychain handoff lost '${required_apple_keychain_handoff_contract}'")
    endif()
endforeach()
string(FIND "${apple_tunnel_keychain_swift}"
    "SecItemCopyMatching" apple_keychain_copy_index)
string(FIND "${apple_tunnel_keychain_swift}"
    "SecItemDelete" apple_keychain_delete_index)
if(apple_keychain_copy_index LESS 0 OR
   apple_keychain_delete_index LESS 0 OR
   NOT apple_keychain_copy_index LESS apple_keychain_delete_index)
    message(FATAL_ERROR
        "Apple extension must copy and delete the one-use Keychain handoff before parsing")
endif()

foreach(required_apple_packet_tunnel_contract IN ITEMS
        NEPacketTunnelProvider
        startTunnel
        stopTunnel
        activationAttemptId
        consumeOwned
        parseOwned
        DevourBinaryWireGuardEngine
        DevourBinaryAmneziaWireGuardEngine
        matchesAmneziaWireGuard
        DEVOUR_APPLE_AMNEZIAWG_AVAILABLE
        startOwned
        completionHandler
        handleAppMessage)
    if(NOT apple_packet_tunnel_provider_swift MATCHES
       "${required_apple_packet_tunnel_contract}")
        message(FATAL_ERROR
            "Apple packet-tunnel provider lost '${required_apple_packet_tunnel_contract}'")
    endif()
endforeach()
if(apple_packet_tunnel_provider_swift MATCHES
   "WireGuardAdapter|TunnelConfiguration|WgQuickConfig|getRuntimeConfiguration|base64Key|hexKey|wg_log|print[(]|NSLog|os_log")
    message(FATAL_ERROR
        "Apple packet-tunnel provider exports or logs secret-bearing state")
endif()

foreach(required_apple_amnezia_handoff_contract IN ITEMS
        RBMA0001
        DevourMobileAmneziaWireGuardHandoff
        validObfuscation
        wireGuardHandoff
        makeNetworkSettings
        rbawgAppleTurnOn
        "wipeData[(]&payload[)]")
    if(NOT apple_mobile_amnezia_handoff_swift MATCHES
       "${required_apple_amnezia_handoff_contract}")
        message(FATAL_ERROR
            "Apple RBMA0001 handoff lost '${required_apple_amnezia_handoff_contract}'")
    endif()
endforeach()
if(apple_mobile_amnezia_handoff_swift MATCHES
   "base64|hexKey|print[(]|NSLog|os_log")
    message(FATAL_ERROR
        "Apple RBMA0001 handoff materializes or logs secret-bearing state")
endif()

foreach(required_apple_binary_engine_contract IN ITEMS
        DevourBinaryWireGuardEngine
        setTunnelNetworkSettings
        startNative
        rbwgAppleTurnOff
        rbwgAppleBumpSockets
        NWPathMonitor
        tunnelFileDescriptor
        rbwg_ctl_info
        generation
        pendingStart)
    if(NOT apple_binary_wireguard_engine_swift MATCHES
       "${required_apple_binary_engine_contract}")
        message(FATAL_ERROR
            "Apple binary Swift engine lost '${required_apple_binary_engine_contract}'")
    endif()
endforeach()
foreach(required_apple_amnezia_engine_contract IN ITEMS
        DevourBinaryAmneziaWireGuardEngine
        DevourPacketTunnelEngine
        setTunnelNetworkSettings
        startNative
        rbawgAppleTurnOff
        rbawgAppleBumpSockets
        NWPathMonitor
        pending[.]handoff[.]wipe
        DEVOUR_APPLE_AMNEZIAWG_AVAILABLE)
    if(NOT apple_binary_amnezia_wireguard_engine_swift MATCHES
       "${required_apple_amnezia_engine_contract}")
        message(FATAL_ERROR
            "Apple AmneziaWG engine lost '${required_apple_amnezia_engine_contract}'")
    endif()
endforeach()
if(apple_binary_wireguard_engine_swift MATCHES
   "WireGuardAdapter|TunnelConfiguration|wgTurnOn|wgSetConfig|wgGetConfig|base64Key|hexKey|private_key|preshared_key|NSLog|os_log")
    message(FATAL_ERROR
        "Apple binary Swift engine exposes a legacy text-secret surface")
endif()
string(FIND "${apple_binary_wireguard_engine_swift}"
    "setTunnelNetworkSettings" apple_binary_network_settings_index)
string(FIND "${apple_binary_wireguard_engine_swift}"
    "startNative" apple_binary_native_start_index)
if(apple_binary_network_settings_index LESS 0 OR
   apple_binary_native_start_index LESS 0 OR
   NOT apple_binary_network_settings_index LESS apple_binary_native_start_index)
    message(FATAL_ERROR
        "Apple binary engine must install Network Extension settings before starting Go")
endif()

foreach(required_apple_binary_header_contract IN ITEMS
        rbwgAppleTurnOn
        rbwgAppleTurnOff
        rbwgAppleBumpSockets
        rbwg_ctl_info
        rbwg_sockaddr_ctl)
    if(NOT apple_binary_wireguard_header MATCHES
       "${required_apple_binary_header_contract}")
        message(FATAL_ERROR
            "Apple binary bridge header lost '${required_apple_binary_header_contract}'")
    endif()
endforeach()
foreach(required_apple_amnezia_binary_header_contract IN ITEMS
        rbawgAppleTurnOn
        rbawgAppleTurnOff
        rbawgAppleBumpSockets)
    if(NOT apple_binary_amnezia_wireguard_header MATCHES
       "${required_apple_amnezia_binary_header_contract}")
        message(FATAL_ERROR
            "Apple AWG binary bridge header lost '${required_apple_amnezia_binary_header_contract}'")
    endif()
endforeach()
if(apple_binary_wireguard_header MATCHES
   "wgTurnOn|wgSetConfig|wgGetConfig|wgSetLogger" OR
   apple_wireguard_bridging_header MATCHES "wireguard[.]h|WireGuardKit")
    message(FATAL_ERROR
        "Apple Swift bridging header exposes legacy WireGuard text APIs")
endif()

set(apple_amnezia_go_contract
    "${apple_amnezia_binary_api}${apple_amnezia_deferred_tun_events}${apple_amnezia_rbma_parser}")
foreach(required_apple_amnezia_go_contract IN ITEMS
        C[.]GoBytes
        C[.]memset
        devourawg[.]Parse
        DevourSetListenPortBeforeUp
        "awgDevice[.]Up[(][)]"
        DevourlyBinaryConfigOnce
        newDevourleAmneziaDeferredTunEvents
        activateEvents
        rbawgAppleTurnOff
        rbawgAppleBumpSockets
        JunkPacketMinimumSize
        CookiePadding
        DataPadding)
    if(NOT apple_amnezia_go_contract MATCHES
       "${required_apple_amnezia_go_contract}")
        message(FATAL_ERROR
            "Apple AmneziaWG Go bridge lost '${required_apple_amnezia_go_contract}'")
    endif()
endforeach()
if(apple_amnezia_go_contract MATCHES
   "C[.]GoString|IpcSet|fmt[.]|log[.]")
    message(FATAL_ERROR
        "Apple AmneziaWG Go bridge materializes textual configuration or logs")
endif()
foreach(required_apple_amnezia_parser_test IN ITEMS
        TestHandoffParsesEveryFieldAndWipes
        TestHandoffRejectsTampering
        "duplicate[ ]header"
        "nested[ ]endpoint")
    if(NOT apple_amnezia_rbma_parser_tests MATCHES
       "${required_apple_amnezia_parser_test}")
        message(FATAL_ERROR
            "Apple AmneziaWG parser tests lost '${required_apple_amnezia_parser_test}'")
    endif()
endforeach()

foreach(required_apple_binary_go_api_contract IN ITEMS
        C[.]GoBytes
        C[.]memset
        parseDevourHandoff
        DevourSetListenPortBeforeUp
        "wireGuardDevice[.]Up[(][)]"
        DevourlyBinaryConfigOnce
        newDevourleDeferredTunEvents
        activateEvents
        device[.]DiscardLogf
        devourleTunnelRegistry
        rbwgAppleTurnOff
        rbwgAppleBumpSockets)
    if(NOT apple_wireguard_binary_api MATCHES
       "${required_apple_binary_go_api_contract}")
        message(FATAL_ERROR
            "Apple binary Go API lost '${required_apple_binary_go_api_contract}'")
    endif()
endforeach()
if(apple_wireguard_binary_api MATCHES
   "C[.]GoString|IpcSet|tunnelHandles|fmt[.]|log[.]")
    message(FATAL_ERROR
        "Apple binary Go API materializes textual configuration or logs")
endif()

foreach(required_apple_deferred_tun_contract IN ITEMS
        devourleDeferredTunEvents
        activateEvents
        mergeDevourleTunEvent
        tun[.]EventUp
        tun[.]EventDown
        "defer close[(]deferred[.]events[)]")
    if(NOT apple_wireguard_deferred_tun_events MATCHES
       "${required_apple_deferred_tun_contract}")
        message(FATAL_ERROR
            "Apple deferred TUN-event gate lost '${required_apple_deferred_tun_contract}'")
    endif()
endforeach()
foreach(required_apple_deferred_tun_test IN ITEMS
        TestDevourleTunEventsWaitForActivation
        TestDevourleTunEventsCloseBeforeActivation
        "TUN event escaped before activation"
        "deferred event forwarder did not stop")
    if(NOT apple_wireguard_deferred_tun_events_tests MATCHES
       "${required_apple_deferred_tun_test}")
        message(FATAL_ERROR
            "Apple deferred TUN-event tests lost '${required_apple_deferred_tun_test}'")
    endif()
endforeach()
string(FIND "${apple_wireguard_binary_api}"
    "DevourSetListenPortBeforeUp" apple_binary_listen_index)
string(FIND "${apple_wireguard_binary_api}"
    "wireGuardDevice.Up()" apple_binary_up_index)
string(FIND "${apple_wireguard_binary_api}"
    "DevourlyBinaryConfigOnce" apple_binary_apply_index)
if(apple_binary_listen_index LESS 0 OR apple_binary_up_index LESS 0 OR
   apple_binary_apply_index LESS 0 OR
   NOT apple_binary_listen_index LESS apple_binary_up_index OR
   NOT apple_binary_up_index LESS apple_binary_apply_index)
    message(FATAL_ERROR
        "Apple Go bridge lost listen -> empty Up -> binary peer activation order")
endif()

foreach(required_apple_binary_device_contract IN ITEMS
        DevourBinaryConfig
        DevourSetListenPortBeforeUp
        DevourlyBinaryConfigOnce
        devourConfigurationEmpty
        normalizeDevourBinaryConfig
        "peer[.]Start[(][)]"
        "config[.]allowedPrefixes = nil")
    if(NOT apple_wireguard_binary_device_overlay MATCHES
       "${required_apple_binary_device_contract}")
        message(FATAL_ERROR
            "Apple binary device overlay lost '${required_apple_binary_device_contract}'")
    endif()
endforeach()
foreach(required_apple_binary_device_test IN ITEMS
        TestDevourleBinaryConfigAppliesOnlyAfterEmptyUp
        TestDevourleBinaryConfigValidation
        "<-tun[.]TUN[(][)][.]Events[(][)]"
        "binary configuration was accepted before device[.]Up"
        "a second binary configuration was accepted")
    if(NOT apple_wireguard_binary_device_tests MATCHES
       "${required_apple_binary_device_test}")
        message(FATAL_ERROR
            "Apple binary device tests lost '${required_apple_binary_device_test}'")
    endif()
endforeach()
foreach(required_apple_binary_verifier_contract IN ITEMS
        2fec12a6e1f6e3460b6ee483aa00ad29cddadab1
        1e2c3e5a3c1463cb8c7ec92d74aa739587b6642f
        96be843d6d801bb65454abcfd8143283b009ad20
        TestDevourle
        "TestDevour[(]Handoff"
        GoString
        "RBWA0001[ ]binary[ ]bridge[ ]PASS")
    if(NOT apple_wireguard_binary_verifier MATCHES
       "${required_apple_binary_verifier_contract}")
        message(FATAL_ERROR
            "Apple binary verifier lost '${required_apple_binary_verifier_contract}'")
    endif()
endforeach()

set(apple_packet_tunnel_handoff_store
    "${apple_packet_tunnel_handoff_store_header}${apple_packet_tunnel_handoff_store_source}")
foreach(required_apple_handoff_store_contract IN ITEMS
        ApplePacketTunnelHandoffStore
        profile::SecretBytes
        decodeMobileProtocolHandoff
        SecRandomCopyBytes
        addIfAbsent
        MaximumMobileProtocolHandoffBytes
        activationAttemptId
        AccessDenied
        Unavailable)
    if(NOT apple_packet_tunnel_handoff_store MATCHES
       "${required_apple_handoff_store_contract}")
        message(FATAL_ERROR
            "Apple main-app Keychain handoff store lost '${required_apple_handoff_store_contract}'")
    endif()
endforeach()
if(apple_packet_tunnel_handoff_store MATCHES
   "toWgQuickString|base64|hexKey|NSLog|os_log|std::cout|std::cerr")
    message(FATAL_ERROR
        "Apple main-app Keychain handoff store materializes or logs secret-bearing state")
endif()

set(apple_packet_tunnel_controller
    "${apple_packet_tunnel_controller_header}${apple_packet_tunnel_controller_source}")
foreach(required_apple_controller_contract IN ITEMS
        ApplePacketTunnelController
        NETunnelProviderManager
        NETunnelProviderProtocol
        loadAllFromPreferencesWithCompletionHandler
        saveToPreferencesWithCompletionHandler
        loadFromPreferencesWithCompletionHandler
        startTunnelWithOptions
        activationAttemptId
        stopVPNTunnel
        NEVPNStatusDidChangeNotification
        operationPending
        pendingAttempt_
        generation_
        handoffStore_[.]remove)
    if(NOT apple_packet_tunnel_controller MATCHES
       "${required_apple_controller_contract}")
        message(FATAL_ERROR
            "Apple main-app packet-tunnel controller lost '${required_apple_controller_contract}'")
    endif()
endforeach()
if(apple_packet_tunnel_controller MATCHES
   "WgQuickConfig|base64|hexKey|NSLog|os_log|std::cout|std::cerr")
    message(FATAL_ERROR
        "Apple main-app packet-tunnel controller materializes or logs secret-bearing state")
endif()

foreach(required_apple_extension_metadata_contract IN ITEMS
        com[.]apple[.]networkextension[.]packet-tunnel
        NSExtensionPrincipalClass
        DevourKeychainAccessGroup
        DevourTunnelHandoffService)
    if(NOT apple_packet_tunnel_plist MATCHES
       "${required_apple_extension_metadata_contract}")
        message(FATAL_ERROR
            "Apple packet-tunnel Info.plist lost '${required_apple_extension_metadata_contract}'")
    endif()
endforeach()
foreach(apple_entitlements_source IN ITEMS
        apple_app_entitlements
        apple_packet_tunnel_entitlements)
    foreach(required_apple_entitlement IN ITEMS
            com[.]apple[.]developer[.]networking[.]networkextension
            packet-tunnel-provider
            keychain-access-groups
            DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP)
        if(NOT "${${apple_entitlements_source}}" MATCHES
           "${required_apple_entitlement}")
            message(FATAL_ERROR
                "Apple entitlement template lost '${required_apple_entitlement}'")
        endif()
    endforeach()
endforeach()

set(apple_extension_build_contract
    "${cmake_lists}${apple_wireguard_extension_cmake}")
foreach(required_apple_extension_build_contract IN ITEMS
        AppleWireGuardExtension[.]cmake
        DEVOUR_APPLE_WIREGUARD_SOURCE_DIR
        DEVOUR_APPLE_WIREGUARD_GO_ARCHIVE
        DEVOUR_APPLE_WIREGUARD_GO_MANIFEST
        DEVOUR_APPLE_WIREGUARD_CANDIDATE_CONFIGURED
        DEVOUR_APPLE_AMNEZIAWG_SOURCE_DIR
        DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE
        DEVOUR_APPLE_PACKET_ENGINES_GO_MANIFEST
        DEVOUR_APPLE_PACKET_ENGINES_CANDIDATE_CONFIGURED
        RBAPG001
        DevourBinaryAmneziaWireGuardEngine[.]swift
        DevourPacketTunnelEngine[.]swift
        devour_apple_packet_engines_go
        DEVOUR_APPLE_AMNEZIAWG_AVAILABLE
        "enable_language[(]Swift[)]"
        Swift_MODULE_NAME
        DevourBinaryWireGuardEngine[.]swift
        devour_wireguard_apple_go
        DevourWireGuardBridgingHeader[.]h
        devour_packet_tunnel_extension
        com[.]apple[.]product-type[.]app-extension
        XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS
        XCODE_EMBED_APP_EXTENSIONS
        CANDIDATE_ONLY_NOT_SIGNED_ACCEPTED
        ApplePacketTunnelController[.]mm
        ApplePacketTunnelHandoffStore[.]cpp
        NetworkExtension
        "enable_language[(]OBJCXX[)]"
        fobjc-arc
        apple-packet-tunnel-handoff-host-contract)
    if(NOT apple_extension_build_contract MATCHES
       "${required_apple_extension_build_contract}")
        message(FATAL_ERROR
            "Apple packet-tunnel build contract lost '${required_apple_extension_build_contract}'")
    endif()
endforeach()
foreach(required_apple_combined_builder_contract IN ITEMS
        RBAPG001
        libdevour-mobile-go[.]a
        08d68cdae27762c3e07f36bbb12d2bad32f81926
        5e8fb58678fb72d3a7c3c3a6f4f99503dfb578bd
        go1[.]25[.]13
        github[.]com/go-chi/chi/v5@v5[.]3[.]0
        github[.]com/klauspost/compress@v1[.]18[.]7
        golang[.]org/x/crypto@v0[.]55[.]0
        golang[.]org/x/mod@v0[.]40[.]0
        golang[.]org/x/net@v0[.]58[.]0
        golang[.]org/x/sync@v0[.]22[.]0
        golang[.]org/x/sys@v0[.]47[.]0
        golang[.]org/x/text@v0[.]41[.]0
        rbwgAppleTurnOn
        rbawgAppleTurnOn
        BINARY_RBMH0001_RBMA0001
        CANDIDATE_ONLY_NOT_SIGNED_ACCEPTED)
    if(NOT apple_combined_packet_engine_builder MATCHES
       "${required_apple_combined_builder_contract}")
        message(FATAL_ERROR
            "Apple combined packet-engine builder lost '${required_apple_combined_builder_contract}'")
    endif()
endforeach()
foreach(required_apple_candidate_validation IN ITEMS
        DEVOUR_WIREGUARD_APPLE_PACKAGE_SHA256
        DEVOUR_WIREGUARD_APPLE_ADAPTER_SHA256
        DEVOUR_WIREGUARD_APPLE_SETTINGS_GENERATOR_SHA256
        DEVOUR_WIREGUARD_APPLE_GO_MAKEFILE_SHA256
        DEVOUR_WIREGUARD_APPLE_GO_API_SHA256
        DEVOUR_WIREGUARD_APPLE_GO_MOD_SHA256
        sourceRevision
        sourceTree
        wireguardGoRevision
        wireguardGoTree
        secretBridge
        BINARY_RBMH0001
        archiveBytes
        archiveSha256
        CMAKE_OSX_ARCHITECTURES
        "CMAKE_GENERATOR STREQUAL .Xcode.")
    if(NOT apple_wireguard_extension_cmake MATCHES
       "${required_apple_candidate_validation}")
        message(FATAL_ERROR
            "Apple candidate validation lost '${required_apple_candidate_validation}'")
    endif()
endforeach()
foreach(required_android_wireguard_device_overlay_contract IN ITEMS
        DevourBinaryConfig
        DevourSetListenPortBeforeUp
        DevourlyBinaryConfigOnce
        devourConfigurationEmpty
        normalizeDevourBinaryConfig
        devourMaximumAllowedPrefixes
        "peer[.]Start[(][)]"
        "peer[.]SendKeepalive[(][)]"
        "config[.]allowedPrefixes = nil")
    if(NOT android_wireguard_binary_device_overlay MATCHES
       "${required_android_wireguard_device_overlay_contract}")
        message(
            FATAL_ERROR
            "Android WireGuard binary device overlay lost '${required_android_wireguard_device_overlay_contract}'"
        )
    endif()
endforeach()
if(android_wireguard_binary_device_overlay MATCHES
   "IpcSet|Scanner|encoding/hex|toWgQuickString|toWgUserspaceString|AndroidLogger|fmt[.]|log[.]")
    message(
        FATAL_ERROR
        "Android WireGuard binary device overlay materializes textual configuration or logging"
    )
endif()
foreach(required_android_wireguard_device_overlay_test IN ITEMS
        TestDevourBinaryConfigAppliesOnlyAfterEmptyUp
        TestDevourBinaryConfigValidation
        DisableSomeRoamingForBrokenMobileSemantics
        "<-tun[.]TUN[(][)][.]Events[(][)]"
        "binary configuration was accepted before device[.]Up"
        "listen port changed after sockets opened"
        "a second binary configuration was accepted"
        "too many prefixes")
    if(NOT android_wireguard_binary_device_overlay_tests MATCHES
       "${required_android_wireguard_device_overlay_test}")
        message(
            FATAL_ERROR
            "Android WireGuard binary device overlay tests lost '${required_android_wireguard_device_overlay_test}'"
        )
    endif()
endforeach()
foreach(required_android_wireguard_device_verifier_contract IN ITEMS
        f333402bd9cbe0f3eeb02507bd14e23d7d639280
        "clone --quiet --no-hardlinks"
        "test ./device -run '[^']*TestDevour"
        GOTOOLCHAIN
        GOMODCACHE
        gofmt)
    if(NOT android_wireguard_device_overlay_verifier MATCHES
       "${required_android_wireguard_device_verifier_contract}")
        message(
            FATAL_ERROR
            "Android WireGuard device overlay verifier lost '${required_android_wireguard_device_verifier_contract}'"
        )
    endif()
endforeach()
foreach(required_android_wireguard_true_gate IN ITEMS
        DEVOUR_ANDROID_WIREGUARD_FORK_PRESENT
        DEVOUR_ANDROID_WIREGUARD_RBMH_MUTABLE_INPUT
        DEVOUR_ANDROID_WIREGUARD_SINGLE_VPN_OWNER
        DEVOUR_ANDROID_WIREGUARD_SOCKET_ROUTE_BEFORE_PEERS
        DEVOUR_ANDROID_WIREGUARD_SECRET_WIPE
        DEVOUR_ANDROID_WIREGUARD_LOGGING_REVIEWED)
    if(NOT mobile_tunnel_backend_pins MATCHES
       "${required_android_wireguard_true_gate}[ ]+TRUE")
        message(
            FATAL_ERROR
            "Android WireGuard accepted source gate lost '${required_android_wireguard_true_gate}'"
        )
    endif()
endforeach()
if(NOT mobile_tunnel_backend_pins MATCHES
   "DEVOUR_ANDROID_WIREGUARD_NATIVE_ABIS_ACCEPTED[ ]+FALSE")
    message(
        FATAL_ERROR
        "Android WireGuard native ABI gate must remain fail closed"
    )
endif()
foreach(required_android_wireguard_activation_guard IN ITEMS
        required_android_wireguard_gate
        "if[(]DEVOUR_MOBILE_TUNNEL_BACKEND_INTEGRATED[)]"
        "if[(]NOT [$][{]required_android_wireguard_gate[}][)]"
        "Android WireGuard backend cannot be integrated")
    if(NOT mobile_tunnel_backend_pins MATCHES
       "${required_android_wireguard_activation_guard}")
        message(
            FATAL_ERROR
            "Android WireGuard integration guard lost '${required_android_wireguard_activation_guard}'"
        )
    endif()
endforeach()
foreach(required_android_wireguard_verifier_contract IN ITEMS
        "09b75c2bd37f749e2a8c85876394854113c74be7"
        "24002bc82418334f204991b08904a6f7f9b90e0e"
        Get-FileHash
        GetStringUTFChars
        "err = device[.]IpcSet[(]settings[)]"
        "err = device[.]Up[(][)]"
        "service[.]protect[(]wgGetSocketV4"
        FAIL-CLOSED-RBWG0001)
    if(NOT android_wireguard_upstream_verifier MATCHES
       "${required_android_wireguard_verifier_contract}")
        message(
            FATAL_ERROR
            "Android WireGuard upstream verifier lost '${required_android_wireguard_verifier_contract}'"
        )
    endif()
endforeach()
foreach(required_android_wireguard_rbmh_contract IN ITEMS
        RBMH0001
        rbmhHeaderSize
        rbmhMaximumSize
        parseDevourHandoff
        readDevourAddress
        validDevourEndpointAddress
        validDevourAllowedPrefix
        ipv4Default
        ipv6Default
        "decoded[.]wipe[(][)]"
        "config[.]AllowedPrefixes = nil")
    if(NOT android_wireguard_rbmh_source MATCHES
       "${required_android_wireguard_rbmh_contract}")
        message(
            FATAL_ERROR
            "Android WireGuard RBMH parser lost '${required_android_wireguard_rbmh_contract}'"
        )
    endif()
endforeach()
if(android_wireguard_rbmh_source MATCHES
   "IpcSet|Scanner|encoding/hex|strings[.]|fmt[.]|log[.]|AndroidLogger")
    message(
        FATAL_ERROR
        "Android WireGuard RBMH parser materializes text or logging"
    )
endif()
foreach(required_android_wireguard_rbmh_test IN ITEMS
        TestDevourHandoffParsesAndWipes
        TestDevourHandoffRejectsMalformedInput
        "duplicate interface"
        "duplicate dns"
        "missing IPv6 default"
        trailing)
    if(NOT android_wireguard_rbmh_tests MATCHES
       "${required_android_wireguard_rbmh_test}")
        message(
            FATAL_ERROR
            "Android WireGuard RBMH tests lost '${required_android_wireguard_rbmh_test}'"
        )
    endif()
endforeach()
foreach(required_android_wireguard_rbmh_verifier_contract IN ITEMS
        f333402bd9cbe0f3eeb02507bd14e23d7d639280
        "clone --quiet --no-hardlinks"
        "test ./[.][.][.] -run '[^']*TestDevourHandoff"
        GOTOOLCHAIN
        GOMODCACHE
        api-android.go
        gofmt)
    if(NOT android_wireguard_rbmh_verifier MATCHES
       "${required_android_wireguard_rbmh_verifier_contract}")
        message(
            FATAL_ERROR
            "Android WireGuard RBMH verifier lost '${required_android_wireguard_rbmh_verifier_contract}'"
        )
    endif()
endforeach()
foreach(required_android_wireguard_go_api_contract IN ITEMS
        rbwgOpenEmpty
        CreateUnmonitoredTUNFromFD
        DevourSetListenPortBeforeUp
        "wireGuardDevice[.]Up[(][)]"
        rbwgSocketV4
        rbwgSocketV6
        PeekLookAtSocketFd
        rbwgApplyBinary
        parseDevourHandoff
        DevourlyBinaryConfigOnce
        rbwgHealthy
        rbwgClose
        wipeDevourBytes
        DiscardLogf)
    if(NOT android_wireguard_go_api_source MATCHES
       "${required_android_wireguard_go_api_contract}")
        message(
            FATAL_ERROR
            "Android WireGuard Go API lost '${required_android_wireguard_go_api_contract}'"
        )
    endif()
endforeach()
if(android_wireguard_go_api_source MATCHES
   "IpcSet|IpcGet|UAPIOpen|UAPIListen|AndroidLogger|__android_log|fmt[.]|log[.]|strings[.]")
    message(
        FATAL_ERROR
        "Android WireGuard Go API restored textual UAPI or logging"
    )
endif()
string(FIND "${android_wireguard_go_api_source}"
    "wireGuardDevice.Up()" android_wireguard_empty_up_index)
string(FIND "${android_wireguard_go_api_source}"
    "DevourlyBinaryConfigOnce" android_wireguard_peer_apply_index)
if(android_wireguard_empty_up_index LESS 0 OR
   android_wireguard_peer_apply_index LESS_EQUAL android_wireguard_empty_up_index)
    message(
        FATAL_ERROR
        "Android WireGuard Go API lost empty Up before peer configuration"
    )
endif()
foreach(required_android_wireguard_jni_contract IN ITEMS
        GetByteArrayRegion
        ExceptionCheck
        devour_secure_wipe
        malloc
        free
        rbwgApplyBinary
        Java_app_devour_client_DevourWireGuardNativeBridge_nativeOpenEmptyDevice
        Java_app_devour_client_DevourWireGuardNativeBridge_nativeApplyBinaryConfiguration)
    if(NOT android_wireguard_jni_source MATCHES
       "${required_android_wireguard_jni_contract}")
        message(
            FATAL_ERROR
            "Android WireGuard JNI boundary lost '${required_android_wireguard_jni_contract}'"
        )
    endif()
endforeach()
if(android_wireguard_jni_source MATCHES
   "GetStringUTF|NewStringUTF|android_log|printf|fprintf")
    message(
        FATAL_ERROR
        "Android WireGuard JNI boundary restored string configuration or logging"
    )
endif()
foreach(required_android_wireguard_build_contract IN ITEMS
        "GO_VERSION := 1[.]24[.]3"
        "libdevour-wg-go[.]so"
        "GOOS := android"
        "CGO_ENABLED := 1"
        "-buildmode c-shared"
        "golang[.]zx2c4[.]com/wireguard v0[.]0[.]0-20250521234502-f333402bd9cb"
        "replace golang[.]zx2c4[.]com/wireguard => ./wireguard-go")
    set(android_wireguard_build_sources
        "${android_wireguard_makefile}${android_wireguard_go_mod}${android_wireguard_go_sum}")
    if(NOT android_wireguard_build_sources MATCHES
       "${required_android_wireguard_build_contract}")
        message(
            FATAL_ERROR
            "Android WireGuard build contract lost '${required_android_wireguard_build_contract}'"
        )
    endif()
endforeach()
foreach(required_android_wireguard_candidate_builder_contract IN ITEMS
        f333402bd9cbe0f3eeb02507bd14e23d7d639280
        go1[.]25[.]13
        3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6
        0a97a8290f56d09ba02baf49ae8a713d128fd5af88cfe8f6aa2fac9f6d633855
        01c6ea3eb2f592a662d468aa9e249d7a859c1ef74a94ab016f79aa6a3a825689
        27[.]2[.]12479018
        "ValidateSet[(]'arm64-v8a', 'x86_64'[)]"
        "GOOS = 'android'"
        "CGO_ENABLED = '1'"
        "tool nm"
        golang[.]org/x/crypto/openpgp
        goOpenPgpLinked
        "-buildmode c-shared"
        llvm-readelf
        "SONAME.*libdevour-wg-go"
        Java_app_devour_client_DevourWireGuardNativeBridge_
        CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED)
    if(NOT android_wireguard_candidate_builder MATCHES
       "${required_android_wireguard_candidate_builder_contract}")
        message(
            FATAL_ERROR
            "Android WireGuard candidate builder lost '${required_android_wireguard_candidate_builder_contract}'"
        )
    endif()
endforeach()
foreach(required_android_handoff_java_contract IN ITEMS
        RBMH0001
        AutoCloseable
        parseOwned
        HEADER_SIZE
        MAXIMUM_SIZE
        secretPayloadForNativeEngine
        validEndpoint
        validAllowedNetwork
        ipv4Default
        ipv6Default
        allUnique
        Arrays.fill)
    if(NOT android_mobile_handoff_java_source MATCHES
       "${required_android_handoff_java_contract}")
        message(
            FATAL_ERROR
            "Android RBMH0001 parser lost '${required_android_handoff_java_contract}'"
        )
    endif()
endforeach()
if(android_mobile_handoff_java_source MATCHES
   "toWgQuickString|toWgUserspaceString|Base64|System[.]out|System[.]err|Log[.]")
    message(
        FATAL_ERROR
        "Android RBMH0001 parser creates textual secrets or logging"
    )
endif()

set(android_prepared_session_contract_source
    "${android_prepared_packet_session_java_source}${android_prepared_session_java_source}")
foreach(required_android_prepared_session_contract IN ITEMS
        DevourPreparedWireGuardSession
        AutoCloseable
        prepareOwned
        DevourMobileWireGuardHandoff.parseOwned
        DevourAndroidPlatformRuntime::consumePreparedNetwork
        ROUTE_TOKEN_SIZE
        Arrays.fill
        handoffForNativeEngine
        underlayNetwork)
    if(NOT android_prepared_session_contract_source MATCHES
       "${required_android_prepared_session_contract}")
        message(
            FATAL_ERROR
            "Android prepared session lost '${required_android_prepared_session_contract}'"
        )
    endif()
endforeach()
foreach(required_android_prepared_amnezia_session_contract IN ITEMS
        DevourPreparedPacketSession
        DevourPreparedAmneziaWireGuardSession
        prepareDecodedOwned
        DevourMobileAmneziaWireGuardHandoff.parseOwned
        matchesAmneziaWireGuard
        secretPayloadForNativeEngine
        Arrays.fill)
    if(NOT android_prepared_amnezia_session_java_source MATCHES
       "${required_android_prepared_amnezia_session_contract}")
        message(
            FATAL_ERROR
            "Android prepared AmneziaWG session lost '${required_android_prepared_amnezia_session_contract}'"
        )
    endif()
endforeach()
if(android_prepared_session_java_source MATCHES
   "getNetworkHandle|toWgQuickString|toWgUserspaceString|Base64|Log[.]|System[.]out|System[.]err")
    message(
        FATAL_ERROR
        "Android prepared session exposes raw routing identity, textual secrets, or logging"
    )
endif()
foreach(required_policy_symbol IN ITEMS
        connectionPolicyFromManifest
        publicCatalogProtocolsFromAgent)
    if(NOT lifecycle_policy_source MATCHES "${required_policy_symbol}")
        message(
            FATAL_ERROR
            "Shared lifecycle policy lost '${required_policy_symbol}'"
        )
    endif()
endforeach()
foreach(required_factory IN ITEMS
        makeClientLifecycleRuntimeFactory
        makeLocalAgentVpnAgentFactory
        makeFailoverPersistenceRuntimeFactory)
    if(NOT windows_composition_source MATCHES "${required_factory}" OR
       NOT apple_composition_source MATCHES "${required_factory}" OR
       NOT linux_composition_source MATCHES "${required_factory}" OR
       NOT android_composition_source MATCHES "${required_factory}" OR
       NOT unavailable_composition_source MATCHES "${required_factory}")
        message(
            FATAL_ERROR
            "Platform compositions lost '${required_factory}'"
        )
    endif()
endforeach()
if(unavailable_composition_source MATCHES
   "WindowsDpapi|WindowsNamedPipe|FakeVpnAgent")
    message(
        FATAL_ERROR
        "Unavailable platform composition must not inherit Windows or demo runtime"
    )
endif()
if(apple_composition_source MATCHES
   "WindowsDpapi|WindowsNamedPipe|FakeVpnAgent")
    message(
        FATAL_ERROR
        "Apple platform composition must not inherit Windows or demo runtime"
    )
endif()
if(linux_composition_source MATCHES
   "WindowsDpapi|WindowsNamedPipe|AppleKeychain|FakeVpnAgent")
    message(
        FATAL_ERROR
        "Linux platform composition inherited another platform or demo runtime"
    )
endif()
if(android_composition_source MATCHES
   "WindowsDpapi|WindowsNamedPipe|AppleKeychain|LinuxSecretService|FakeVpnAgent")
    message(
        FATAL_ERROR
        "Android platform composition inherited another platform or demo runtime"
    )
endif()
foreach(required_configured_lifecycle_contract IN ITEMS
        ConfiguredClientLifecycleDependencies
        makeConfiguredClientLifecycleRuntime
        IDeviceCredentialStore
        IPendingEnrollmentStore
        IPendingPairingStore
        IClientControlOperationJournal
        IManifestVersionStore
        IManifestVersionReset
        ICatalogRefreshStateStore)
    set(configured_lifecycle
        "${configured_lifecycle_header}${configured_lifecycle_source}")
    if(NOT configured_lifecycle MATCHES
       "${required_configured_lifecycle_contract}")
        message(
            FATAL_ERROR
            "Portable lifecycle composition lost '${required_configured_lifecycle_contract}'"
        )
    endif()
endforeach()
if(configured_lifecycle MATCHES
   "WindowsDpapi|WindowsNamedPipe|AppleKeychain|FakeVpnAgent")
    message(
        FATAL_ERROR
        "Portable lifecycle runtime inherited a platform or demo dependency"
    )
endif()
if(NOT windows_composition_source MATCHES "WindowsDpapiPendingPairingStore" OR
   NOT configured_lifecycle_source MATCHES "dependencies_[.]pendingPairingStore")
    message(FATAL_ERROR "Protected pairing storage must be injected by platform composition")
endif()
foreach(required_apple_composition_contract IN ITEMS
        AppleKeychainDeviceCredentialStore
        AppleKeychainPendingEnrollmentStore
        AppleKeychainClientControlOperationJournal
        AppleKeychainManifestVersionStore
        AppleKeychainCatalogRefreshStateStore
        AppleKeychainServiceNamespace
        AppleKeychainAccessGroup
        MobileInProcessAgentClient
        AppleKeychainMobileStageProfileBackend
        makeConfiguredClientLifecycleRuntime
        profile-versions
        catalog-versions
        profile-stage
        agent-identity
        "requireAgentEncryptionIdentity = true")
    if(NOT apple_composition_source MATCHES
       "${required_apple_composition_contract}")
        message(
            FATAL_ERROR
            "Apple lifecycle composition lost '${required_apple_composition_contract}'"
        )
    endif()
endforeach()

set(apple_mobile_stage_backend
    "${apple_mobile_stage_backend_header}${apple_mobile_stage_backend_source}")
foreach(required_apple_mobile_stage_backend_contract IN ITEMS
        AppleKeychainMobileStageProfileBackend
        AppleKeychainRecordStore
        mobile-stage-profile-v1
        MaximumMobileStageProfileRecordBytes
        addIfAbsent
        replaceIfBindingMatches
        UnprotectFailure
        ProtectFailure)
    if(NOT apple_mobile_stage_backend MATCHES
       "${required_apple_mobile_stage_backend_contract}")
        message(
            FATAL_ERROR
            "Apple mobile stage backend lost '${required_apple_mobile_stage_backend_contract}'"
        )
    endif()
endforeach()
if(NOT unavailable_composition_source MATCHES "__APPLE__")
    message(
        FATAL_ERROR
        "Unavailable composition no longer rejects accidental Apple selection"
    )
endif()
if(NOT unavailable_composition_source MATCHES "__linux__" OR
   NOT unavailable_composition_source MATCHES "__ANDROID__")
    message(
        FATAL_ERROR
        "Unavailable composition no longer rejects accidental Linux desktop selection"
    )
endif()
foreach(required_apple_vpn_runtime_contract IN ITEMS
        OwnedAppleMobileVpnAgent
        AppleMobileVpnPlatformRuntime
        AppleMobileEndpointPreparer
        MobileAllProtocolRuntimeConfigured
        AppleFailoverControllerLease
        AppleNetworkRuntime
        AppleNetworkScopeProvider
        AppleNetworkChangeMonitor
        AppleFailoverSessionTimeSource
        AppleKeychainFailoverStateStore
        "return \\{\\}")
    if(NOT apple_composition_source MATCHES
       "${required_apple_vpn_runtime_contract}")
        message(
            FATAL_ERROR
            "Apple composition lost mobile VPN runtime '${required_apple_vpn_runtime_contract}'"
        )
    endif()
endforeach()
foreach(required_apple_configuration_contract IN ITEMS
        DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP
        "Windows DPAPI, Apple Keychain, Linux Secret Service, or Android Keystore stores"
        "elseif\\(APPLE\\)"
        "if\\(WIN32 AND")
    if(NOT cmake_lists MATCHES
       "${required_apple_configuration_contract}")
        message(
            FATAL_ERROR
            "Apple lifecycle build contract lost '${required_apple_configuration_contract}'"
        )
    endif()
endforeach()

foreach(required_all_protocol_production_gate IN ITEMS
        DEVOUR_WINDOWS_ALL_PROTOCOL_RUNTIME_CONFIGURED
        DEVOUR_WINDOWS_WIREGUARDNT_CONFIGURED
        DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_CONFIGURED
        DEVOUR_WINDOWS_HYSTERIA_CONFIGURED
        DEVOUR_WINDOWS_XRAY_CONFIGURED
        DEVOUR_WINDOWS_OPENVPN_CONFIGURED
        DEVOUR_LINUX_ALL_PROTOCOL_RUNTIME_CONFIGURED
        DEVOUR_LINUX_AMNEZIAWG_CONFIGURED
        DEVOUR_LINUX_HYSTERIA_CONFIGURED
        DEVOUR_LINUX_XRAY_CONFIGURED
        DEVOUR_LINUX_OPENVPN_CONFIGURED
        DEVOUR_MOBILE_ALL_PROTOCOL_RUNTIME_CONFIGURED
        DEVOUR_ANDROID_WIREGUARD_CANDIDATE_CONFIGURED
        DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_CONFIGURED
        DEVOUR_ANDROID_SING_BOX_CANDIDATE_CONFIGURED
        DEVOUR_APPLE_PACKET_ENGINES_CANDIDATE_CONFIGURED
        DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR)
    if(NOT cmake_lists MATCHES
       "${required_all_protocol_production_gate}")
        message(
            FATAL_ERROR
            "Production all-protocol gate lost '${required_all_protocol_production_gate}'"
        )
    endif()
endforeach()
if(NOT bootstrap_configuration_source MATCHES
   "WindowsAllProtocolRuntimeConfigured" OR
   NOT bootstrap_configuration_source MATCHES
   "MobileAllProtocolRuntimeConfigured" OR
   NOT bootstrap_configuration_source MATCHES
   "LinuxAllProtocolRuntimeConfigured")
    message(FATAL_ERROR
        "Generated bootstrap configuration lost an all-protocol runtime gate")
endif()

foreach(required_common_mobile_production_contract IN ITEMS
        DEVOUR_ENABLE_CLIENT_LIFECYCLE=ON
        DEVOUR_REQUIRE_PRODUCTION_RUNTIME=ON
        DEVOUR_MANIFEST_SIGNING_KEY_ID
        DEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX)
    if(NOT mobile_build_common_source MATCHES
       "${required_common_mobile_production_contract}")
        message(FATAL_ERROR
            "Mobile production verifier lost '${required_common_mobile_production_contract}'")
    endif()
endforeach()
foreach(required_windows_production_contract IN ITEMS
        ProductionRuntime
        DEVOUR_REQUIRE_PRODUCTION_RUNTIME=ON
        DEVOUR_ENABLE_WINDOWS_AGENT_IPC=ON
        DEVOUR_WINDOWS_AGENT_EXPECTED_SHA256
        DEVOUR_WINDOWS_AGENT_ADAPTER_GUID
        DEVOUR_WINDOWS_WIREGUARDNT_LIBRARY
        DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_LIBRARY
        DEVOUR_WINDOWS_HYSTERIA_EXECUTABLE
        DEVOUR_WINDOWS_XRAY_EXECUTABLE
        DEVOUR_WINDOWS_OPENVPN_INSTALLER
        packagedAgentHash)
    if(NOT windows_desktop_verifier_source MATCHES
       "${required_windows_production_contract}")
        message(FATAL_ERROR
            "Windows production verifier lost '${required_windows_production_contract}'")
    endif()
endforeach()
foreach(required_xray_security_contract IN ITEMS
        auditNmArguments
        "'tool', 'nm'"
        "golang[.]org/x/crypto/openpgp"
        goOpenPgpLinked
        "refusing candidate")
    if(NOT xray_engine_builder_source MATCHES
       "${required_xray_security_contract}")
        message(FATAL_ERROR
            "Xray source-build security gate lost '${required_xray_security_contract}'")
    endif()
endforeach()
foreach(required_hysteria_security_contract IN ITEMS
        compress-v1[.]18[.]7[.]patch
        github[.]com/klauspost/compress@v1[.]18[.]7
        "golang[.]org/x/crypto/openpgp"
        goOpenPgpLinked
        firstName
        secondName
        RHY2L002)
    if(NOT hysteria_engine_builder_source MATCHES
       "${required_hysteria_security_contract}")
        message(FATAL_ERROR
            "Hysteria2 source-build security gate lost '${required_hysteria_security_contract}'")
    endif()
endforeach()
# Windows engines: offline build from authenticated staged inputs, with
# reproducibility and symbol audits required by the release receipts.
foreach(required_windows_engine_source_contract IN ITEMS
        RAWG0007
        RHY20005
        RXRY0005
        third_party/amneziawg-windows
        third_party/hysteria
        third_party/xray-core
        Get-SourceTreeDigest
        "-mod=vendor"
        "GOPROXY = 'off'"
        "GOTOOLCHAIN = 'local'"
        "'tool', 'nm'"
        "golang[.]org/x/crypto/openpgp"
        goOpenPgpLinked
        "refusing candidate"
        "rebuilds are not byte-for-byte reproducible"
        VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD)
    if(NOT windows_engine_source_builder_source MATCHES
       "${required_windows_engine_source_contract}")
        message(FATAL_ERROR
            "Windows vendored-source engine gate lost '${required_windows_engine_source_contract}'")
    endif()
endforeach()
string(REGEX REPLACE "-LegacyNames @[(][^)]*[)]" ""
    windows_engine_source_builder_without_legacy
    "${windows_engine_source_builder_source}")
if(windows_engine_source_builder_without_legacy MATCHES
   "docker|Invoke-WebRequest|Xray-windows-64[.]zip")
    message(FATAL_ERROR
        "Windows engine builds must not use Docker, downloads, or upstream prebuilt archives")
endif()
if(NOT windows_desktop_verifier_source MATCHES "goOpenPgpLinked")
    message(FATAL_ERROR
        "Windows package verifier lost the Xray openpgp reachability gate")
endif()
foreach(required_windows_amneziawg_security_contract IN ITEMS
        go1[.]26[.]6
        5abae0d3856b884d6db69855d3ec10d0016ea7b848e5945dfba735107db06103
        c294acd37b1266cc38f241b02d88f9eb89cf359fbbc93797aafc95e1d2b33185
        security[.]mod
        security[.]sum
        goOpenPgpLinked)
    if(NOT cmake_lists MATCHES
           "${required_windows_amneziawg_security_contract}" AND
       NOT windows_desktop_verifier_source MATCHES
           "${required_windows_amneziawg_security_contract}")
        message(FATAL_ERROR
            "Windows AmneziaWG security gate lost '${required_windows_amneziawg_security_contract}'")
    endif()
endforeach()
foreach(required_unix_production_contract IN ITEMS
        DEVOUR_PRODUCTION_RUNTIME
        DEVOUR_REQUIRE_PRODUCTION_RUNTIME=ON
        DEVOUR_LINUX_AGENT_EXPECTED_SHA256
        DEVOUR_LINUX_AMNEZIAWG_EXECUTABLE
        DEVOUR_LINUX_HYSTERIA_EXECUTABLE
        DEVOUR_LINUX_XRAY_EXECUTABLE
        DEVOUR_LINUX_OPENVPN_EXECUTABLE
        DEVOUR_APPLE_PACKET_ENGINES_GO_ARCHIVE
        DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR
        devour-vpn-agent
        packaged_agent_sha256
        DevourPacketTunnel)
    if(NOT unix_desktop_verifier_source MATCHES
       "${required_unix_production_contract}")
        message(FATAL_ERROR
            "Unix production verifier lost '${required_unix_production_contract}'")
    endif()
endforeach()
foreach(required_android_production_contract IN ITEMS
        DEVOUR_PRODUCTION_RUNTIME
        devour_append_production_client_configuration
        DEVOUR_ANDROID_WIREGUARD_CANDIDATE_LIBRARY
        DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_LIBRARY
        DEVOUR_ANDROID_SING_BOX_CANDIDATE_LIBRARY
        DEVOUR_MOBILE_OPENVPN3_SOURCE_DIR
        libdevour-wg-go.so
        libdevour-awg-go.so
        libdevour-sing-box.so
        libdevour-openvpn3.so
        DEVOUR_NINJA_EXECUTABLE
        CMAKE_MAKE_PROGRAM
        GRADLE_OPTS
        org[.]gradle[.]daemon=false
        apksigner
        release-unsigned[.]apk
        devour_assert_unsigned_apk
        devour_assert_unsigned_aab)
    if(NOT android_verifier_source MATCHES
       "${required_android_production_contract}")
        message(FATAL_ERROR
            "Android production verifier lost '${required_android_production_contract}'")
    endif()
endforeach()
foreach(required_android_openvpn3_build_contract IN ITEMS
        RBOVPN001
        18edfae7e7fd8051c93bd4746ec69be91eb02dbb
        e4bdc67f4492b6997c64f521be8a9853f02fc6f2
        40f3c709db80acf154ac4b17a1f83c564ebd022e
        27[.]2[.]12479018
        devour_mobile_openvpn3
        libdevour-openvpn3[.]so
        libc[+][+]_shared[.]so
        nativeStart
        nativeHealthy
        nativeConnected
        nativeClose
        CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED)
    if(NOT android_openvpn3_build_source MATCHES
       "${required_android_openvpn3_build_contract}")
        message(FATAL_ERROR
            "Android OpenVPN 3 production builder lost '${required_android_openvpn3_build_contract}'")
    endif()
endforeach()
foreach(required_ios_production_contract IN ITEMS
        DEVOUR_PRODUCTION_RUNTIME
        devour_append_production_client_configuration
        apple_combined_candidate_variables
        DEVOUR_APPLE_KEYCHAIN_ACCESS_GROUP
        DevourPacketTunnel)
    if(NOT ios_verifier_source MATCHES
       "${required_ios_production_contract}")
        message(FATAL_ERROR
            "iOS production verifier lost '${required_ios_production_contract}'")
    endif()
endforeach()

foreach(required_linux_composition_contract IN ITEMS
        LinuxSecretServiceDeviceCredentialStore
        LinuxSecretServicePendingEnrollmentStore
        LinuxSecretServiceClientControlOperationJournal
        LinuxSecretServiceManifestVersionStore
        LinuxSecretServiceCatalogRefreshStateStore
        LinuxSecretServiceNamespace
        LinuxSystemBusAgentClient
        OwnedLinuxLocalAgentVpnAgent
        LinuxAllProtocolRuntimeConfigured
        LinuxFailoverControllerLease
        LinuxNetworkRuntime
        LinuxNetworkScopeProvider
        LinuxNetworkChangeMonitor
        LinuxFailoverSessionTimeSource
        LinuxSecretServiceFailoverStateStore
        makeConfiguredClientLifecycleRuntime
        profile-versions
        catalog-versions)
    if(NOT linux_composition_source MATCHES
       "${required_linux_composition_contract}")
        message(
            FATAL_ERROR
            "Linux lifecycle composition lost '${required_linux_composition_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_platform_runtime_contract IN ITEMS
        LinuxFailoverControllerLease
        ensurePrivateDirectory
        O_NOFOLLOW
        flock
        LinuxNetworkRuntime
        /proc/net/route
        /proc/net/ipv6_route
        RTF_UP
        PROC_SUPER_MAGIC
        LinuxUnderlayNetworkScope
        LinuxNetworkScopeProvider
        LinuxNetworkChangeMonitor
        LinuxFailoverSessionTimeSource
        /proc/sys/kernel/random/boot_id
        CLOCK_BOOTTIME
        sha256Hex)
    set(linux_platform_runtime
        "${linux_platform_runtime_header}${linux_platform_runtime_source}")
    if(NOT linux_platform_runtime MATCHES
       "${required_linux_platform_runtime_contract}")
        message(
            FATAL_ERROR
            "Linux failover platform runtime lost '${required_linux_platform_runtime_contract}'"
        )
    endif()
endforeach()

foreach(required_android_composition_contract IN ITEMS
        AndroidKeystoreDeviceCredentialStore
        AndroidKeystorePendingEnrollmentStore
        AndroidKeystoreClientControlOperationJournal
        AndroidKeystoreManifestVersionStore
        AndroidKeystoreCatalogRefreshStateStore
        AndroidKeystoreFailoverStateStore
        AndroidFailoverControllerLease
        AndroidNetworkScopeProvider
        AndroidNetworkChangeMonitor
        AndroidFailoverSessionTimeSource
        AndroidKeystoreNamespace
        MobileInProcessAgentClient
        AndroidKeystoreMobileStageProfileBackend
        makeConfiguredClientLifecycleRuntime
        profile-versions
        catalog-versions
        profile-stage
        agent-identity
        "requireAgentEncryptionIdentity = true"
        failover-controller
        failover-state)
    if(NOT android_composition_source MATCHES
       "${required_android_composition_contract}")
        message(
            FATAL_ERROR
            "Android lifecycle composition lost '${required_android_composition_contract}'"
        )
    endif()
endforeach()

set(mobile_stage_profile_store
    "${mobile_stage_profile_store_header}${mobile_stage_profile_store_source}")
foreach(required_mobile_stage_store_contract IN ITEMS
        RBMS0001
        MaximumMobileStageProfilePayloadBytes
        MaximumMobileStageProfileRecordBytes
        MobileStageProfileCapabilityRequestBytes
        SecretBytes
        encodeStageProfilePayload
        decodeStageProfilePayload
        sha256
        addIfAbsent
        replaceIfBindingMatches
        Rollback
        maximumCasAttempts)
    if(NOT mobile_stage_profile_store MATCHES
       "${required_mobile_stage_store_contract}")
        message(
            FATAL_ERROR
            "Portable mobile stage store lost '${required_mobile_stage_store_contract}'"
        )
    endif()
endforeach()

set(mobile_in_process_agent
    "${mobile_in_process_agent_header}${mobile_in_process_agent_source}")
foreach(required_mobile_agent_contract IN ITEMS
        MobileInProcessAgentClient
        DeviceEncryptionKeyOwner::Client
        DeviceEncryptionKeyOwner::LocalAgent
        RBIK0001
        AuthenticatedProfileValidityClock
        sampleProfileValidityCapabilities
        generateAgentEncryptionIdentity
        openCredentialEnvelope
        validateProtocolConfiguration
        recoverStagedProfile
        activateStagedProfile
        sessionRuntimeAvailable_
        "sessionCommandsAvailable = sessionRuntimeAvailable_"
        "healthCommandAvailable = sessionRuntimeAvailable_"
        AuthenticationRequired
        CapabilityUnavailable)
    if(NOT mobile_in_process_agent MATCHES
       "${required_mobile_agent_contract}")
        message(
            FATAL_ERROR
            "Portable mobile in-process agent lost '${required_mobile_agent_contract}'"
        )
    endif()
endforeach()
if(mobile_in_process_agent MATCHES
   "toWgQuickString|toWgUserspaceString")
    message(
        FATAL_ERROR
        "Mobile stage client exposed textual secrets"
    )
endif()

set(mobile_vpn_agent
    "${mobile_vpn_agent_header}${mobile_vpn_agent_source}")
foreach(required_mobile_vpn_agent_contract IN ITEMS
        MobileVpnAgent
        IMobileVpnPlatformRuntime
        activateStagedProfile
        ConsentRequired
        trafficContained
        engineRunning
        isKillSwitchEnabled
        disconnect)
    if(NOT mobile_vpn_agent MATCHES
       "${required_mobile_vpn_agent_contract}")
        message(
            FATAL_ERROR
            "Portable mobile VPN agent lost '${required_mobile_vpn_agent_contract}'"
        )
    endif()
endforeach()

set(mobile_stage_profile_activation
    "${mobile_stage_profile_activation_header}${mobile_stage_profile_activation_source}")
foreach(required_mobile_activation_contract IN ITEMS
        activateMobileStageProfile
        LocalAgentSessionSelection
        DeviceEncryptionKeyOwner::Client
        openCredentialEnvelope
        validateProtocolConfiguration
        canonicalEndpointAddress
        MobileRouteTokenBytes
        IMobileWireGuardEndpointPreparer
        endpointHostname.reset
        encodeMobileWireGuardHandoff
        EndpointPreparationUnavailable
        SecretBytes)
    if(NOT mobile_stage_profile_activation MATCHES
       "${required_mobile_activation_contract}")
        message(
            FATAL_ERROR
            "Portable mobile activation boundary lost '${required_mobile_activation_contract}'"
        )
    endif()
endforeach()
if(mobile_stage_profile_activation MATCHES
   "toWgQuickString|toWgUserspaceString|Log[.]|System[.]out|System[.]err")
    message(
        FATAL_ERROR
        "Mobile activation boundary exposes textual secrets or logging"
    )
endif()

set(android_mobile_stage_backend
    "${android_mobile_stage_backend_header}${android_mobile_stage_backend_source}")
foreach(required_android_mobile_stage_backend_contract IN ITEMS
        AndroidKeystoreMobileStageProfileBackend
        AndroidKeystoreRecordStore
        mobile-stage-profile-v1
        MaximumMobileStageProfileRecordBytes
        addIfAbsent
        replaceIfBindingMatches
        UnprotectFailure
        ProtectFailure)
    if(NOT android_mobile_stage_backend MATCHES
       "${required_android_mobile_stage_backend_contract}")
        message(
            FATAL_ERROR
            "Android mobile stage backend lost '${required_android_mobile_stage_backend_contract}'"
        )
    endif()
endforeach()

set(android_runtime_protocol
    "${android_runtime_protocol_header}${android_runtime_protocol_source}")
foreach(required_android_runtime_protocol_contract IN ITEMS
        RBRT0001
        ResponseSize
        LeaseAcquire
        NetworkScope
        MonitorPoll
        SessionTime
        NetworkChangedFlag
        SuspendedFlag
        ResumedFlag
        isSemanticallyValid
        decodeResponse)
    if(NOT android_runtime_protocol MATCHES
       "${required_android_runtime_protocol_contract}")
        message(
            FATAL_ERROR
            "Android platform runtime protocol lost '${required_android_runtime_protocol_contract}'"
        )
    endif()
endforeach()

set(android_runtime_bridge
    "${android_runtime_bridge_header}${android_runtime_bridge_source}")
foreach(required_android_runtime_bridge_contract IN ITEMS
        AndroidPlatformRuntimeBridge
        DevourAndroidPlatformRuntime
        AndroidFailoverControllerLease
        AndroidNetworkRuntime
        AndroidNetworkScopeProvider
        AndroidNetworkChangeMonitor
        AndroidFailoverSessionTimeSource
        AndroidEndpointPreparationBridge
        IMobileWireGuardEndpointPreparer
        QAndroidApplication
        QJniEnvironment
        prepareEndpoint
        endpoint_protocol::decodeResponse
        clearedResponse
        DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT
        "generationAdvanced != reportsNetworkChange"
        decodeResponse)
    if(NOT android_runtime_bridge MATCHES
       "${required_android_runtime_bridge_contract}")
        message(
            FATAL_ERROR
            "Android platform runtime JNI boundary lost '${required_android_runtime_bridge_contract}'"
        )
    endif()
endforeach()

set(android_endpoint_protocol
    "${android_endpoint_protocol_header}${android_endpoint_protocol_source}")
foreach(required_android_endpoint_protocol_contract IN ITEMS
        RequestMagic
        ResponseMagic
        RequestHeaderSize
        MaximumRequestSize
        ResponseSize
        MobileRouteTokenBytes
        RequestMode::Numeric
        RequestMode::Hostname
        Status::Unavailable
        decodeRequest
        decodeResponse)
    if(NOT android_endpoint_protocol MATCHES
       "${required_android_endpoint_protocol_contract}")
        message(
            FATAL_ERROR
            "Android endpoint protocol lost '${required_android_endpoint_protocol_contract}'"
        )
    endif()
endforeach()

foreach(required_android_runtime_java_contract IN ITEMS
        RBRT0001
        getNoBackupFilesDir
        RandomAccessFile
        FileChannel
        tryLock
        OverlappingFileLockException
        registerNetworkCallback
        unregisterNetworkCallback
        NET_CAPABILITY_INTERNET
        NET_CAPABILITY_VALIDATED
        NET_CAPABILITY_NOT_VPN
        TRANSPORT_VPN
        getNetworkHandle
        Long::compareUnsigned
        SystemClock.elapsedRealtime
        Settings.Global.BOOT_COUNT
        Devour.AndroidUnderlayNetworkScope.v1
        DevourProfileValidityStore.bootIdentity
        MAXIMUM_OBSERVED_NETWORKS
        RBEP0001
        RBEQ0001
        prepareEndpoint
        getActiveNetwork
        getAllByName
        snapshotForEndpoint
        issueRouteToken
        consumePreparedNetwork
        PREPARED_NETWORK_TTL_MILLISECONDS
        MAXIMUM_PREPARED_NETWORKS
        ENDPOINT_MAXIMUM_ADDRESSES
        MessageDigest.isEqual
        removePreparedNetworksForMonitorLocked)
    if(NOT android_runtime_java_source MATCHES
       "${required_android_runtime_java_contract}")
        message(
            FATAL_ERROR
            "Android platform runtime lost '${required_android_runtime_java_contract}'"
        )
    endif()
endforeach()
if(android_runtime_java_source MATCHES
   "getAllNetworks|System[.]out|System[.]err|Log[.]|SSID|BSSID|getLinkProperties|getInterfaceName")
    message(
        FATAL_ERROR
        "Android platform runtime polls deprecated state, logs, or exposes raw network identity"
    )
endif()
file(READ
    "${DEVOUR_SOURCE_DIR}/android/src/app/devour/client/DevourProfileValidityStore.java"
    android_profile_validity_store_source)
foreach(required_android_boot_identity_contract IN ITEMS
        RBVB0001
        SecureRandom
        DevourSecureRecordStore.transact
        "bootCount < previousBoot"
        "previous == null ? 1 : 2"
        "digest(previous), digest(record)"
        cachedBootIdentity)
    string(FIND "${android_profile_validity_store_source}"
        "${required_android_boot_identity_contract}" android_boot_identity_index)
    if(android_boot_identity_index EQUAL -1)
        message(FATAL_ERROR
            "Android boot identity lost protected random/CAS contract '${required_android_boot_identity_contract}'")
    endif()
endforeach()
foreach(required_android_vpn_runtime_contract IN ITEMS
        OwnedAndroidMobileVpnAgent
        AndroidMobileVpnPlatformRuntime
        MobileAllProtocolRuntimeConfigured
        AndroidFailoverControllerLease
        AndroidNetworkRuntime
        AndroidNetworkScopeProvider
        AndroidNetworkChangeMonitor
        AndroidFailoverSessionTimeSource
        AndroidKeystoreFailoverStateStore
        "return \\{\\}")
    if(NOT android_composition_source MATCHES
       "${required_android_vpn_runtime_contract}")
        message(
            FATAL_ERROR
            "Android composition lost mobile VPN runtime '${required_android_vpn_runtime_contract}'"
        )
    endif()
endforeach()

set(android_mobile_vpn_platform
    "${android_mobile_vpn_platform_header}${android_mobile_vpn_platform_source}")
foreach(required_android_mobile_vpn_platform_contract IN ITEMS
        AndroidMobileVpnPlatformRuntime
        requestConsent
        startPreparedOwned
        requestPreparedStart
        query
        requestStop
        foregroundService
        tunOwned
        packetEngineRunning)
    if(NOT android_mobile_vpn_platform MATCHES
       "${required_android_mobile_vpn_platform_contract}")
        message(
            FATAL_ERROR
            "Android mobile VPN platform adapter lost '${required_android_mobile_vpn_platform_contract}'"
        )
    endif()
endforeach()

set(apple_mobile_vpn_platform
    "${apple_mobile_vpn_platform_header}${apple_mobile_vpn_platform_source}")
foreach(required_apple_mobile_vpn_platform_contract IN ITEMS
        AppleMobileEndpointPreparer
        AppleMobileVpnPlatformRuntime
        getaddrinfo
        RAND_bytes
        ApplePacketTunnelController
        startPreparedOwned
        trafficContained
        engineRunning)
    if(NOT apple_mobile_vpn_platform MATCHES
       "${required_apple_mobile_vpn_platform_contract}")
        message(
            FATAL_ERROR
            "Apple mobile VPN platform adapter lost '${required_apple_mobile_vpn_platform_contract}'"
        )
    endif()
endforeach()

set(apple_platform_runtime
    "${apple_platform_runtime_header}${apple_platform_runtime_source}")
foreach(required_apple_platform_runtime_contract IN ITEMS
        AppleFailoverControllerLease
        ensurePrivateDirectory
        flock
        AppleNetworkRuntime
        nw_path_monitor_create
        AppleNetworkScopeProvider
        AppleNetworkChangeMonitor
        AppleFailoverSessionTimeSource
        mach_continuous_time
        sha256Hex)
    if(NOT apple_platform_runtime MATCHES
       "${required_apple_platform_runtime_contract}")
        message(
            FATAL_ERROR
            "Apple failover platform runtime lost '${required_apple_platform_runtime_contract}'"
        )
    endif()
endforeach()

set(android_vpn_protocol
    "${android_vpn_protocol_header}${android_vpn_protocol_source}")
foreach(required_android_vpn_protocol_contract IN ITEMS
        RBVS0001
        ResponseEnvelopeSize
        ConsentRequired
        ConsentPending
        EngineUnavailable
        ServiceUnavailable
        foregroundService
        tunOwned
        packetEngineRunning
        isValidSnapshot
        decodeResponse)
    if(NOT android_vpn_protocol MATCHES
       "${required_android_vpn_protocol_contract}")
        message(
            FATAL_ERROR
            "Android VPN service protocol lost '${required_android_vpn_protocol_contract}'"
        )
    endif()
endforeach()

set(android_vpn_bridge
    "${android_vpn_bridge_header}${android_vpn_bridge_source}")
foreach(required_android_vpn_bridge_contract IN ITEMS
        AndroidVpnServiceBridge
        DevourVpnServiceContract
        requestConsent
        requestPreparedStart
        requestStart
        requestStop
        "Landroid/content/Context;[[]B[[]B"
        profile::SecretBytes
        NewByteArray
        SetByteArrayRegion
        wipeJavaArray
        ResponseEnvelopeSize
        decodeResponse
        ServiceUnavailable
        QJniEnvironment)
    if(NOT android_vpn_bridge MATCHES
       "${required_android_vpn_bridge_contract}")
        message(
            FATAL_ERROR
            "Android VPN JNI bridge lost '${required_android_vpn_bridge_contract}'"
        )
    endif()
endforeach()
if(android_vpn_bridge MATCHES
   "NewStringUTF|GetStringUTFChars|Base64|toWgQuickString|toWgUserspaceString")
    message(
        FATAL_ERROR
        "Android VPN JNI bridge materializes a secret-bearing text representation"
    )
endif()

foreach(required_android_vpn_consent_contract IN ITEMS
        VpnService.prepare
        startActivityForResult
        CONSENT_REQUEST_CODE
        CONSENT_TIMEOUT_MILLISECONDS
        RESULT_OK
        startForegroundService
        DevourNativePacketEngine.isAvailable
        requestPreparedStart
        DevourVpnPreparedStartRegistry.installOwned
        DevourVpnPreparedStartRegistry.pendingEngine
        DevourVpnPreparedStartRegistry.clear
        RBVS0001
        ByteOrder.LITTLE_ENDIAN)
    if(NOT android_vpn_contract_java_source MATCHES
       "${required_android_vpn_consent_contract}")
        message(
            FATAL_ERROR
            "Android VPN consent coordinator lost '${required_android_vpn_consent_contract}'"
        )
    endif()
endforeach()
foreach(required_android_vpn_activity_contract IN ITEMS
        QtActivity
        onActivityResult
        DevourVpnServiceContract.onConsentActivityResult)
    if(NOT android_vpn_activity_java_source MATCHES
       "${required_android_vpn_activity_contract}")
        message(
            FATAL_ERROR
            "Android VPN activity hook lost '${required_android_vpn_activity_contract}'"
        )
    endif()
endforeach()

foreach(required_android_vpn_service_contract IN ITEMS
        "extends VpnService"
        startForeground
        FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED
        NotificationChannel
        FLAG_IMMUTABLE
        START_NOT_STICKY
        onRevoke
        ParcelFileDescriptor
        closeTunnelLocked
        stopForeground
        terminalStatePublished
        devour_vpn_status
        STATUS_ENGINE_UNAVAILABLE
        DevourVpnPreparedStartRegistry.pendingEngine
        "Satisfy that OS contract before every consent/profile/engine gate"
        DevourVpnPreparedStartRegistry.take
        DevourVpnTunnelBuilder.establish
        DevourWireGuardNativeBridge.createIfLoaded
        DevourAmneziaWireGuardNativeBridge.createIfLoaded
        nativeBridgeFor
        DevourAndroidSocketRouter
        startPreparedOwnedTunnel
        markActiveTunnel)
    if(NOT android_vpn_service_java_source MATCHES
       "${required_android_vpn_service_contract}")
        message(
            FATAL_ERROR
            "Android foreground VpnService lost '${required_android_vpn_service_contract}'"
        )
    endif()
endforeach()
foreach(required_android_amnezia_native_bridge_contract IN ITEMS
        DevourAmneziaWireGuardNativeBridge
        "implements DevourNativePacketEngine[.]NativeBridge"
        "System[.]loadLibrary[(]\"devour-go-engines\"[)]"
        nativeOpenEmptyDevice
        nativeSocketV4
        nativeSocketV6
        nativeApplyBinaryConfiguration
        nativeHealthy
        nativeClose
        LinkageError
        SecurityException)
    if(NOT android_amnezia_wireguard_native_bridge_java_source MATCHES
       "${required_android_amnezia_native_bridge_contract}")
        message(
            FATAL_ERROR
            "Android AmneziaWG Java JNI bridge lost '${required_android_amnezia_native_bridge_contract}'"
        )
    endif()
endforeach()
if(android_amnezia_wireguard_native_bridge_java_source MATCHES
   "new String|Base64|System[.]out|System[.]err|Log[.]")
    message(
        FATAL_ERROR
        "Android AmneziaWG Java JNI bridge materializes secrets or logs state"
    )
endif()
foreach(required_android_amnezia_native_source_contract IN ITEMS
        rbawgOpenEmpty
        rbawgSocketV4
        rbawgSocketV6
        rbawgApplyBinary
        rbawgHealthy
        rbawgClose
        DevourlyBinaryConfigOnce
        RBAWG001
        08d68cdae27762c3e07f36bbb12d2bad32f81926
        5e8fb58678fb72d3a7c3c3a6f4f99503dfb578bd
        go1.25.13
        3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6
        3af3c9d4d2fafdb2363614b915d77814703c51aa58c651a35598b31d53390cb2
        fdbc9225a8a169844a37d996519eab29b4c2005a7779d75b1f02a8f12a26b67a
        golang.org/x/crypto@v0.53.0
        golang.org/x/net@v0.56.0
        golang.org/x/mod@v0.37.0
        golang.org/x/sync@v0.21.0
        golang.org/x/sys@v0.46.0
        golang.org/x/text@v0.39.0
        "tool nm"
        golang[.]org/x/crypto/openpgp
        goOpenPgpLinked
        27.2.12479018
        libdevour-awg-go.so)
    set(android_amnezia_native_sources
        "${android_amnezia_wireguard_go_api_source}"
        "${android_amnezia_wireguard_rbma_source}"
        "${android_amnezia_wireguard_jni_source}"
        "${android_amnezia_wireguard_device_overlay_source}"
        "${android_amnezia_wireguard_build_source}")
    if(NOT android_amnezia_native_sources MATCHES
       "${required_android_amnezia_native_source_contract}")
        message(
            FATAL_ERROR
            "Android AmneziaWG native source contract lost '${required_android_amnezia_native_source_contract}'"
        )
    endif()
endforeach()
foreach(required_android_sing_box_security_contract IN ITEMS
        go1.25.13
        3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6
        253b42343279108911c9df5dc4ecb58859bb1ee82bd4a7f581d02f9284623375
        10df81f47147b62da36a2b4e3953526f673bd6dfb35cc7a90896962dffd497d4
        github.com/go-chi/chi/v5@v5.3.0
        github.com/klauspost/compress@v1.18.7
        golang.org/x/crypto@v0.55.0
        golang.org/x/net@v0.58.0
        golang.org/x/mod@v0.40.0
        golang.org/x/sync@v0.22.0
        golang.org/x/sys@v0.47.0
        golang.org/x/text@v0.41.0
        "tool nm"
        golang[.]org/x/crypto/openpgp
        goOpenPgpLinked)
    if(NOT android_sing_box_build_source MATCHES
       "${required_android_sing_box_security_contract}")
        message(FATAL_ERROR
            "Android sing-box security closure lost '${required_android_sing_box_security_contract}'")
    endif()
endforeach()
foreach(required_android_packet_engine_stage_contract IN ITEMS
        NativeBridge
        SocketRouter
        openEmptyDevice
        socketV4
        socketV6
        protectAndBind
        applyBinaryConfiguration
        healthy
        preparedSession.close
        ParcelFileDescriptor.adoptFd
        startPreparedOwnedTunnel
        "isAvailable[(]int engine[)]"
        ENGINE_WIREGUARD
        ENGINE_AMNEZIA_WIREGUARD
        ENGINE_XRAY_REALITY
        ENGINE_HYSTERIA2
        ENGINE_OPENVPN
        claimedGoRuntimeFamily
        GO_RUNTIME_SHARED
        requestedGoRuntimeFamily
        "static synchronized boolean isAvailable"
        closeHandleLocked)
    if(NOT android_vpn_engine_java_source MATCHES
       "${required_android_packet_engine_stage_contract}")
        message(
            FATAL_ERROR
            "Android packet-engine staged contract lost '${required_android_packet_engine_stage_contract}'"
        )
    endif()
endforeach()
if(android_vpn_engine_java_source MATCHES "isAvailable[(][)]")
    message(FATAL_ERROR
        "Android packet engine may not initialize every native runtime")
endif()
# WG, AWG and userspace engines now share one Go runtime. Require all three
# bridges to load only that library and preserve the complete family mapping;
# the former per-engine constants would reject this reviewed implementation.
function(devour_android_shared_runtime_error engine wireguard amnezia userspace output)
    set(error "")
    foreach(bridge IN ITEMS wireguard amnezia userspace)
        string(REGEX MATCHALL "System[.]loadLibrary[(][^)]*[)]" loads "${${bridge}}")
        list(LENGTH loads load_count)
        if(NOT load_count EQUAL 1 OR NOT loads STREQUAL "System.loadLibrary(\"devour-go-engines\")")
            set(error "${bridge} bridge must load exactly the shared Go library")
        endif()
    endforeach()
    set(expected_mapping [=[    private static int goRuntimeFamily(int engine) {
        if (engine == DevourMobileProtocolHandoff.ENGINE_WIREGUARD) {
            return GO_RUNTIME_SHARED;
        }
        if (engine
                == DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD) {
            return GO_RUNTIME_SHARED;
        }
        if (engine == DevourMobileProtocolHandoff.ENGINE_XRAY_REALITY
                || engine == DevourMobileProtocolHandoff.ENGINE_HYSTERIA2) {
            return GO_RUNTIME_SHARED;
        }
        return GO_RUNTIME_NONE;
    }
]=])
    string(REPLACE "\r\n" "\n" normalized_engine "${engine}")
    string(FIND "${normalized_engine}" "${expected_mapping}" mapping_index)
    if(mapping_index LESS 0 OR engine MATCHES "GO_RUNTIME_WIREGUARD|GO_RUNTIME_AMNEZIA_WIREGUARD|GO_RUNTIME_USERSPACE")
        set(error "WG, AWG and userspace must map to the single shared Go runtime")
    endif()
    set(${output} "${error}" PARENT_SCOPE)
endfunction()
devour_android_shared_runtime_error("${android_vpn_engine_java_source}"
    "${android_wireguard_native_bridge_java_source}"
    "${android_amnezia_wireguard_native_bridge_java_source}"
    "${android_userspace_native_bridge_java_source}" shared_runtime_error)
if(shared_runtime_error)
    message(FATAL_ERROR "Android shared Go runtime contract lost: ${shared_runtime_error}")
endif()
foreach(case IN ITEMS wireguard amnezia userspace extra-library family-mapping)
    set(case_engine "${android_vpn_engine_java_source}")
    set(wireguard "${android_wireguard_native_bridge_java_source}")
    set(amnezia "${android_amnezia_wireguard_native_bridge_java_source}")
    set(userspace "${android_userspace_native_bridge_java_source}")
    if(case STREQUAL family-mapping)
        string(REPLACE "return GO_RUNTIME_SHARED;" "return GO_RUNTIME_NONE;" case_engine "${case_engine}")
    elseif(case STREQUAL extra-library)
        string(APPEND userspace "\nSystem.loadLibrary(\"devour-sing-box\");\n")
    else()
        string(REPLACE "\"devour-go-engines\"" "\"separate-go-runtime\"" ${case} "${${case}}")
    endif()
    devour_android_shared_runtime_error("${case_engine}" "${wireguard}" "${amnezia}" "${userspace}" shared_runtime_error)
    if(NOT shared_runtime_error)
        message(FATAL_ERROR "Android shared Go runtime gate accepted ${case}")
    endif()
    message(STATUS "PASS: Android shared Go runtime rejected ${case}")
endforeach()
foreach(required_android_native_bridge_contract IN ITEMS
        DevourWireGuardNativeBridge
        "implements DevourNativePacketEngine[.]NativeBridge"
        "System[.]loadLibrary[(]\"devour-go-engines\"[)]"
        nativeOpenEmptyDevice
        nativeSocketV4
        nativeSocketV6
        nativeApplyBinaryConfiguration
        nativeHealthy
        nativeClose
        LinkageError
        SecurityException)
    if(NOT android_wireguard_native_bridge_java_source MATCHES
       "${required_android_native_bridge_contract}")
        message(
            FATAL_ERROR
            "Android WireGuard Java JNI bridge lost '${required_android_native_bridge_contract}'"
        )
    endif()
endforeach()
if(android_wireguard_native_bridge_java_source MATCHES
   "new String|Base64|System[.]out|System[.]err|Log[.]")
    message(
        FATAL_ERROR
        "Android WireGuard Java JNI bridge materializes secrets or logs state"
    )
endif()
foreach(required_android_packet_engine_executable_contract IN ITEMS
        "--release 11"
        "-Xlint:all"
        "-Werror"
        "-h [$]headers"
        app_devour_client_DevourWireGuardNativeBridge.h
        app_devour_client_DevourAmneziaWireGuardNativeBridge.h
        nativeApplyBinaryConfiguration
        DevourNativePacketEngineContractTests
        DevourVpnDataPlaneContractTests
        "-cp [$]classes app[.]devour[.]client[.]DevourHotReserveServiceContractTests"
        DevourVpnServiceContractTests)
    if(NOT android_native_engine_java_verifier MATCHES
       "${required_android_packet_engine_executable_contract}")
        message(
            FATAL_ERROR
            "Android packet-engine Java verifier lost '${required_android_packet_engine_executable_contract}'"
        )
    endif()
endforeach()
foreach(required_android_underlay_recovery_case IN ITEMS
        singleWireGuardEntryResumesOnNewUnderlay
        sameEntryAmneziaCandidatesResumeOnNewUnderlay
        diverseEntryStillPreferredOnNewUnderlay
        failedRecoveryProbeKeepsTunBlocked)
    if(NOT android_hot_reserve_service_java_contract_tests MATCHES
       "${required_android_underlay_recovery_case}[(][)];")
        message(FATAL_ERROR
            "Android hot reserve executable contract lost '${required_android_underlay_recovery_case}'")
    endif()
endforeach()
if(CMAKE_HOST_WIN32)
    find_package(Java 11 QUIET COMPONENTS Development)
    if(Java_FOUND)
        find_program(android_java_contract_powershell NAMES powershell.exe REQUIRED)
        set(android_java_contract_output_args)
        if(NOT "$ENV{DEVOUR_ANDROID_JAVA_CONTRACT_OUTPUT}" STREQUAL "")
            list(APPEND android_java_contract_output_args
                -OutputDirectory "$ENV{DEVOUR_ANDROID_JAVA_CONTRACT_OUTPUT}")
        endif()
        execute_process(
            COMMAND "${android_java_contract_powershell}" -NoProfile -ExecutionPolicy Bypass -File
                "${DEVOUR_SOURCE_DIR}/scripts/verify-android-native-engine-java.ps1"
                -JavacExecutable "${Java_JAVAC_EXECUTABLE}"
                -JavaExecutable "${Java_JAVA_EXECUTABLE}"
                ${android_java_contract_output_args}
            RESULT_VARIABLE android_java_contract_result
            OUTPUT_VARIABLE android_java_contract_output
            ERROR_VARIABLE android_java_contract_error)
        message(STATUS "${android_java_contract_output}")
        if(NOT android_java_contract_result STREQUAL "0")
            message(FATAL_ERROR
                "Android host Java contracts failed (${android_java_contract_result})\n${android_java_contract_error}")
        endif()
    endif()
endif()
foreach(required_android_vpn_service_failure_case IN ITEMS
        missingConsentWipesPreparedOwnership
        invalidPreparedNetworkWipesWithoutStartingAService
        payloadlessStartRemainsFailClosed
        stopClearsUnconsumedPreparedOwnership
        unavailableNativeLibraryClosesTunAndSecrets
        serviceGateClearsPendingStartBeforeCreatingTun)
    if(NOT android_vpn_service_java_contract_tests MATCHES
       "${required_android_vpn_service_failure_case}")
        message(
            FATAL_ERROR
            "Android VpnService executable contract lost '${required_android_vpn_service_failure_case}'"
        )
    endif()
endforeach()
foreach(required_android_packet_engine_failure_case IN ITEMS
        successfulStartRoutesBeforeConfigurationAndWipesPayload
        amneziaStartUsesCompleteBinaryPayload
        routeFailurePreventsConfigurationAndCloses
        duplicateSocketFailsClosed
        configurationFailureClosesAndWipes
        healthFailureAndExceptionClose
        rejectedStartClosesDetachedTunOwnership
        nativeBridgeSurfaceIsNarrowAndActivationStaysSeparate
        conflictingGoRuntimeFamiliesFailClosedBeforeLoading)
    if(NOT android_native_engine_java_contract_tests MATCHES
       "${required_android_packet_engine_failure_case}")
        message(
            FATAL_ERROR
            "Android packet-engine executable contract lost '${required_android_packet_engine_failure_case}'"
        )
    endif()
endforeach()
foreach(required_android_data_plane_failure_case IN ITEMS
        preparedRegistryTransfersOnceAndWipesEveryRejectedOwner
        preparedRegistryDispatchesAmneziaWithoutEngineConfusion
        tunnelBuilderUsesOnlyValidatedHandoffMetadata
        socketRouterProtectsBeforeBindingAndClosesDuplicate
        protectFailurePreventsBinding)
    if(NOT android_data_plane_java_contract_tests MATCHES
       "${required_android_data_plane_failure_case}")
        message(
            FATAL_ERROR
            "Android data-plane executable contract lost '${required_android_data_plane_failure_case}'"
        )
    endif()
endforeach()
string(FIND
    "${android_vpn_engine_java_source}"
    "handle = bridge.openEmptyDevice"
    android_packet_engine_open_index)
string(FIND
    "${android_vpn_engine_java_source}"
    "socketRouter.protectAndBind"
    android_packet_engine_route_index)
string(FIND
    "${android_vpn_engine_java_source}"
    "bridge.applyBinaryConfiguration"
    android_packet_engine_configure_index)
if(android_packet_engine_open_index LESS 0 OR
   android_packet_engine_route_index LESS_EQUAL android_packet_engine_open_index OR
   android_packet_engine_configure_index LESS_EQUAL android_packet_engine_route_index)
    message(
        FATAL_ERROR
        "Android packet engine lost open -> route -> binary configure ordering"
    )
endif()
string(FIND
    "${android_socket_router_java_source}"
    "owner.protect"
    android_socket_protect_index)
string(FIND
    "${android_socket_router_java_source}"
    "network.bindSocket"
    android_socket_bind_index)
if(android_socket_protect_index LESS 0 OR
   android_socket_bind_index LESS_EQUAL android_socket_protect_index)
    message(
        FATAL_ERROR
        "Android socket router lost protect -> exact Network bind ordering"
    )
endif()
foreach(required_android_tunnel_builder_contract IN ITEMS
        "owner.new Builder"
        setSession
        setMtu
        setBlocking
        addAddress
        addDnsServer
        addRoute
        setUnderlyingNetworks
        builder.establish)
    if(NOT android_tunnel_builder_java_source MATCHES
       "${required_android_tunnel_builder_contract}")
        message(
            FATAL_ERROR
            "Android TUN builder lost '${required_android_tunnel_builder_contract}'"
        )
    endif()
endforeach()
foreach(required_android_prepared_registry_contract IN ITEMS
        "static synchronized boolean installOwned"
        "static synchronized DevourPreparedPacketSession take"
        DevourPreparedAmneziaWireGuardSession.prepareDecodedOwned
        "static synchronized void clear"
        "Arrays.fill")
    if(NOT android_prepared_start_registry_java_source MATCHES
       "${required_android_prepared_registry_contract}")
        message(
            FATAL_ERROR
            "Android prepared-start registry lost '${required_android_prepared_registry_contract}'"
        )
    endif()
endforeach()
if(android_vpn_service_java_source MATCHES
    "System[.]out|System[.]err|Log[.]" OR
    android_vpn_contract_java_source MATCHES
    "putExtra|Base64|System[.]out|System[.]err|Log[.]" OR
    android_prepared_start_registry_java_source MATCHES
    "putExtra|Base64|System[.]out|System[.]err|Log[.]" OR
    android_tunnel_builder_java_source MATCHES
    "Base64|System[.]out|System[.]err|Log[.]" OR
    android_socket_router_java_source MATCHES
    "Base64|System[.]out|System[.]err|Log[.]" OR
    android_vpn_engine_java_source MATCHES
    "new String|toWgQuickString|toWgUserspaceString|Base64|System[.]out|System[.]err|Log[.]")
    message(
        FATAL_ERROR
        "Android VPN shell logged state or exposed textual secrets"
    )
endif()
foreach(required_android_engine_availability_contract IN ITEMS
        DevourWireGuardNativeBridge.isLoaded
        DevourAmneziaWireGuardNativeBridge.isLoaded)
    if(NOT android_vpn_engine_java_source MATCHES
       "${required_android_engine_availability_contract}")
        message(
            FATAL_ERROR
            "Android packet-engine availability lost '${required_android_engine_availability_contract}'"
        )
    endif()
endforeach()

foreach(required_android_manifest_contract IN ITEMS
        android.permission.ACCESS_NETWORK_STATE
        android.permission.BIND_VPN_SERVICE
        android.net.VpnService
        android.permission.FOREGROUND_SERVICE
        android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED
        "android:foregroundServiceType=\"systemExempted\""
        android.net.VpnService.SUPPORTS_ALWAYS_ON
        "android:value=\"false\""
        app.devour.client.DevourActivity
        "android:allowBackup=\"false\""
        "android:usesCleartextTraffic=\"false\"")
    if(NOT android_manifest_source MATCHES
       "${required_android_manifest_contract}")
        message(
            FATAL_ERROR
            "Android manifest lost '${required_android_manifest_contract}'"
        )
    endif()
endforeach()

set(linux_secret_service_backend
    "${linux_secret_service_backend_header}${linux_secret_service_backend_source}")
foreach(required_linux_secret_service_contract IN ITEMS
        dh-ietf1024-sha256-aes128-cbc-pkcs7
        org.freedesktop.Secret.Service
        org.freedesktop.Secret.Collection
        org.freedesktop.Secret.Item
        org.freedesktop.Secret.Session
        /org/freedesktop/secrets/aliases/default
        OpenSession
        SearchItems
        CreateItem
        GetSecret
        SetSecret
        Delete
        Dismiss
        XDG_RUNTIME_DIR
        O_NOFOLLOW
        O_CLOEXEC
        O_DIRECTORY
        openat
        fstatfs
        flock
        LOCK_EX
        geteuid
        st_nlink
        CRYPTO_memcmp
        serializeRecordEnvelope
        parseRecordEnvelope
        AccessDenied)
    if(NOT linux_secret_service_backend MATCHES
       "${required_linux_secret_service_contract}")
        message(
            FATAL_ERROR
            "Linux Secret Service backend lost '${required_linux_secret_service_contract}'"
        )
    endif()
endforeach()
if(linux_secret_service_backend_source MATCHES
   "[\"']plain[\"']")
    message(
        FATAL_ERROR
        "Linux Secret Service backend added a plaintext session fallback"
    )
endif()

set(linux_lifecycle_stores
    "${linux_lifecycle_stores_header}${linux_lifecycle_stores_source}")
foreach(required_linux_typed_store IN ITEMS
        LinuxSecretServiceDeviceCredentialStore
        LinuxSecretServicePendingEnrollmentStore
        LinuxSecretServiceCatalogRefreshStateStore
        LinuxSecretServiceClientControlOperationJournal
        LinuxSecretServiceManifestVersionStore
        LinuxSecretServiceFailoverStateStore
        DeviceCredentialRecordCodec
        PendingEnrollmentRecordCodec
        CatalogRefreshStateRecordCodec
        ClientControlOperationAtomicJournal
        ManifestVersionAtomicStore
        FailoverStateAtomicStore
        addIfAbsent
        replaceIfBindingMatches
        removeIfBindingMatches)
    if(NOT linux_lifecycle_stores MATCHES
       "${required_linux_typed_store}")
        message(
            FATAL_ERROR
            "Linux typed storage contract lost '${required_linux_typed_store}'"
        )
    endif()
endforeach()

set(android_keystore_backend
    "${android_keystore_backend_header}${android_keystore_backend_source}${android_jni_protocol_source}")
foreach(required_android_jni_contract IN ITEMS
        QAndroidApplication
        QJniEnvironment
        DevourSecureRecordStore
        RBAR0001
        ResultEnvelopeHeaderSize
        decodeResult
        MaximumRecordSize
        MaximumBindingSize
        AccessDenied
        DecodeFailure
        InvalidRecord
        Conflict)
    if(NOT android_keystore_backend MATCHES
       "${required_android_jni_contract}")
        message(
            FATAL_ERROR
            "Android JNI storage boundary lost '${required_android_jni_contract}'"
        )
    endif()
endforeach()

foreach(required_android_java_contract IN ITEMS
        AndroidKeyStore
        "AES/GCM/NoPadding"
        KeyGenParameterSpec
        PURPOSE_ENCRYPT
        PURPOSE_DECRYPT
        BLOCK_MODE_GCM
        ENCRYPTION_PADDING_NONE
        setRandomizedEncryptionRequired
        AtomicFile
        startWrite
        finishWrite
        failWrite
        getNoBackupFilesDir
        FileChannel
        tryLock
        synchronized
        MessageDigest.isEqual
        RBAK0001
        RBAP0001
        RBAR0001)
    if(NOT android_keystore_java_source MATCHES
       "${required_android_java_contract}")
        message(
            FATAL_ERROR
            "Android Keystore/AtomicFile backend lost '${required_android_java_contract}'"
        )
    endif()
endforeach()
if(android_keystore_java_source MATCHES
   "Log\\.|System\\.out|System\\.err|setIsStrongBoxBacked|getBaseFile")
    message(
        FATAL_ERROR
        "Android secure storage logs state, requires StrongBox, or bypasses AtomicFile reads"
    )
endif()

set(android_lifecycle_stores
    "${android_lifecycle_stores_header}${android_lifecycle_stores_source}")
foreach(required_android_typed_store IN ITEMS
        AndroidKeystoreDeviceCredentialStore
        AndroidKeystorePendingEnrollmentStore
        AndroidKeystoreCatalogRefreshStateStore
        AndroidKeystoreClientControlOperationJournal
        AndroidKeystoreManifestVersionStore
        AndroidKeystoreFailoverStateStore
        DeviceCredentialRecordCodec
        PendingEnrollmentRecordCodec
        CatalogRefreshStateRecordCodec
        ClientControlOperationAtomicJournal
        ManifestVersionAtomicStore
        FailoverStateAtomicStore
        addIfAbsent
        replaceIfBindingMatches
        removeIfBindingMatches)
    if(NOT android_lifecycle_stores MATCHES
       "${required_android_typed_store}")
        message(
            FATAL_ERROR
            "Android typed storage contract lost '${required_android_typed_store}'"
        )
    endif()
endforeach()

foreach(required_android_build_contract IN ITEMS
        devour_android_secure_storage
        devour_android_platform_runtime
        devour_android_vpn_service_bridge
        DEVOUR_ANDROID_VPN_HOST_CONTRACT
        DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT
        AndroidKeystoreRecordStore.cpp
        AndroidKeystoreLifecycleStores.cpp
        AndroidKeystoreJniProtocol.cpp
        AndroidEndpointPreparationProtocol.cpp
        AndroidPlatformRuntimeProtocol.cpp
        AndroidPlatformRuntime.cpp
        AndroidVpnServiceProtocol.cpp
        AndroidVpnServiceBridge.cpp
        AndroidKeystoreMobileStageProfileBackend.cpp
        MobileStageProfileActivation.cpp
        MobileStageProfileStore.cpp
        MobileInProcessAgentClient.cpp
        MobileWireGuardHandoff.cpp
        ClientLifecycleCompositionAndroid.cpp
        QT_ANDROID_PACKAGE_SOURCE_DIR
        DEVOUR_ANDROID_STORAGE_HOST_CONTRACT)
    if(NOT cmake_lists MATCHES "${required_android_build_contract}")
        message(
            FATAL_ERROR
            "Android secure storage build contract lost '${required_android_build_contract}'"
        )
    endif()
endforeach()

foreach(required_secret_service_crypto_contract IN ITEMS
        RBSS0001
        OakleyGroup2PrimeHex
        EVP_PKEY_HKDF
        EVP_sha256
        EVP_aes_128_cbc
        RAND_bytes
        BN_priv_rand_range_ex)
    set(secret_service_portable_crypto
        "${secret_service_envelope_source}${secret_service_crypto_source}")
    if(NOT secret_service_portable_crypto MATCHES
       "${required_secret_service_crypto_contract}")
        message(
            FATAL_ERROR
            "Portable Secret Service crypto lost '${required_secret_service_crypto_contract}'"
        )
    endif()
endforeach()

foreach(required_linux_build_contract IN ITEMS
        devour_linux_secure_storage
        LinuxSecretServiceRecordStore.cpp
        LinuxSecretServiceLifecycleStores.cpp
        ClientLifecycleCompositionLinux.cpp
        DEVOUR_QT_COMPONENTS
        COMPONENTS
        "list\\(APPEND DEVOUR_QT_COMPONENTS DBus\\)"
        "Qt6::DBus"
        "CMAKE_SYSTEM_NAME STREQUAL .Linux.")
    if(NOT cmake_lists MATCHES "${required_linux_build_contract}")
        message(
            FATAL_ERROR
            "Linux Secret Service build contract lost '${required_linux_build_contract}'"
        )
    endif()
endforeach()

foreach(required_linux_agent_true_gate IN ITEMS
        DEVOUR_LINUX_SYSTEM_BUS_AGENT_CLIENT_PRESENT
        DEVOUR_LINUX_PRIVILEGED_SERVICE_SHELL_PRESENT
        DEVOUR_LINUX_ENCRYPTED_JOURNAL_CODEC_PRESENT
        DEVOUR_LINUX_WIREGUARD_RUNTIME_SHELL_PRESENT
        DEVOUR_LINUX_ROOT_DURABLE_STORE_SOURCE_PRESENT
        DEVOUR_LINUX_POLKIT_AUTHORIZER_PRESENT
        DEVOUR_LINUX_SEALED_RUNTIME_JOURNAL_PRESENT
        DEVOUR_LINUX_SYSTEM_BUS_HOST_PRESENT
        DEVOUR_LINUX_WIREGUARD_AGENT_BACKEND_PRESENT
        DEVOUR_LINUX_WIREGUARD_NETLINK_SOURCE_PRESENT
        DEVOUR_LINUX_NFTABLES_LEAK_GUARD_SOURCE_PRESENT
        DEVOUR_LINUX_ROUTE_NETLINK_SOURCE_PRESENT
        DEVOUR_LINUX_RESOLVED_DNS_SOURCE_PRESENT
        DEVOUR_LINUX_NETWORK_COMPOSITION_PRESENT
        DEVOUR_LINUX_AGENT_IDENTITY_STORE_PRESENT
        DEVOUR_LINUX_PRIVILEGED_DAEMON_SOURCE_PRESENT
        DEVOUR_LINUX_SYSTEM_BUS_ROOT_IDENTITY_PINNED
        DEVOUR_LINUX_SYSTEM_BUS_TWO_PHASE_WIRE_PROTOCOL
        DEVOUR_LINUX_POLKIT_CONTRACT_PRESENT)
    if(NOT linux_tunnel_backend_gates MATCHES
       "set[(]${required_linux_agent_true_gate}[ ]+TRUE[)]")
        message(
            FATAL_ERROR
            "Linux system-bus source gate lost '${required_linux_agent_true_gate}'"
        )
    endif()
endforeach()
foreach(required_linux_root_journal_contract IN ITEMS
        LinuxRootJournalStore
        /var/lib/devour-vpn
        journal-key-v1
        O_DIRECTORY
        O_NOFOLLOW
        O_CLOEXEC
        "status.st_uid == 0U"
        "status.st_nlink == 1"
        "0700U"
        "0600U"
        flock
        getrandom
        openat
        fstatat
        AT_SYMLINK_NOFOLLOW
        renameat
        unlinkat
        fsync
        RBLJ0001
        MaximumLinuxRootJournalRecordBytes)
    set(linux_root_journal_store
        "${linux_root_journal_store_header}${linux_root_journal_store_source}")
    if(NOT linux_root_journal_store MATCHES
       "${required_linux_root_journal_contract}")
        message(
            FATAL_ERROR
            "Linux root journal store lost '${required_linux_root_journal_contract}'"
        )
    endif()
endforeach()
if(linux_root_journal_store_source MATCHES
   "(^|[^A-Za-z0-9_])system[(]|popen[(]|QProcess|std::filesystem|[.]env|private_key|preshared_key")
    message(
        FATAL_ERROR
        "Linux root journal store added a path, command, or plaintext escape"
    )
endif()
foreach(required_linux_sealed_runtime_journal_contract IN ITEMS
        LinuxSealedWireGuardRuntimeJournal
        ILinuxSealedRecordStore
        PlaintextMagic
        wireguard-runtime-v1
        devour-linux-wireguard-runtime-v1
        sealLinuxJournalRecord
        openLinuxJournalRecord
        MaximumWireGuardTunnelLegs
        isValidLinuxWireGuardRuntimeJournalRecord
        "next != current"
        "next != current [+] 1U"
        "existing->plan != record.plan")
    set(linux_sealed_runtime_journal
        "${linux_sealed_runtime_journal_header}${linux_sealed_runtime_journal_source}")
    if(NOT linux_sealed_runtime_journal MATCHES
       "${required_linux_sealed_runtime_journal_contract}")
        message(
            FATAL_ERROR
            "Linux sealed runtime journal lost '${required_linux_sealed_runtime_journal_contract}'"
        )
    endif()
endforeach()
if(linux_sealed_runtime_journal_source MATCHES
   "system[(]|popen[(]|QProcess|private_key|preshared_key")
    message(
        FATAL_ERROR
        "Linux sealed runtime journal added a command or plaintext-key escape"
    )
endif()
foreach(required_linux_sealed_runtime_journal_test IN ITEMS
        "encrypted round trip reopens exact"
        "phase transition conflict exact"
        "tamper wrong key fail closed"
        "clear preserves records removes file"
        "storage failures unavailable")
    if(NOT linux_sealed_runtime_journal_test_source MATCHES
       "${required_linux_sealed_runtime_journal_test}")
        message(
            FATAL_ERROR
            "Linux sealed runtime journal tests lost '${required_linux_sealed_runtime_journal_test}'"
        )
    endif()
endforeach()
foreach(required_linux_root_sealed_store_contract IN ITEMS
        LinuxRootSealedRecordStore
        LinuxRootJournalStore
        ILinuxSealedRecordStore
        InvalidRecord
        StorageFailure)
    set(linux_root_sealed_record_store
        "${linux_root_sealed_record_store_header}${linux_root_sealed_record_store_source}")
    if(NOT linux_root_sealed_record_store MATCHES
       "${required_linux_root_sealed_store_contract}")
        message(
            FATAL_ERROR
            "Linux root sealed-store adapter lost '${required_linux_root_sealed_store_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_encrypted_journal_contract IN ITEMS
        RBLJ0001
        LinuxJournalKeyBytes
        MaximumLinuxJournalPlaintextBytes
        EVP_aes_256_gcm
        RAND_bytes
        EVP_CTRL_GCM_GET_TAG
        EVP_CTRL_GCM_SET_TAG
        AuthenticationFailure
        "makeAad[(]header, binding[)]"
        "profile::secureWipe")
    set(linux_encrypted_journal
        "${linux_encrypted_journal_header}${linux_encrypted_journal_source}")
    if(NOT linux_encrypted_journal MATCHES
       "${required_linux_encrypted_journal_contract}")
        message(
            FATAL_ERROR
            "Linux encrypted journal lost '${required_linux_encrypted_journal_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_encrypted_journal_test IN ITEMS
        "authenticated round trip"
        "nonce is fresh"
        "key and binding exact"
        "tamper malformed fail closed"
        "bounds configuration strict")
    if(NOT linux_encrypted_journal_test_source MATCHES
       "${required_linux_encrypted_journal_test}")
        message(
            FATAL_ERROR
            "Linux encrypted journal tests lost '${required_linux_encrypted_journal_test}'"
        )
    endif()
endforeach()
foreach(required_linux_wireguard_runtime_contract IN ITEMS
        LinuxWireGuardRuntime
        ILinuxWireGuardNetlinkApi
        ILinuxNftablesLeakGuardApi
        ILinuxNetworkConfigurationApi
        ILinuxWireGuardRuntimeJournal
        LinuxWireGuardRuntimePhase
        GuardInstalled
        DeviceConfigured
        NetworkConfigured
        evaluateLinuxWireGuardNativeHealth
        cleanupRequired
        maximumHandshakeAge
        "leakGuard_->install"
        "netlink_->applyConfiguration"
        "network_->apply"
        "journal_->clear")
    set(linux_wireguard_runtime
        "${linux_wireguard_runtime_header}${linux_wireguard_runtime_source}")
    if(NOT linux_wireguard_runtime MATCHES
       "${required_linux_wireguard_runtime_contract}")
        message(
            FATAL_ERROR
            "Linux WireGuard runtime shell lost '${required_linux_wireguard_runtime_contract}'"
        )
    endif()
endforeach()
if(linux_wireguard_runtime_source MATCHES
   "system[(]|popen[(]|QProcess|wg-quick|private_key|preshared_key")
    message(
        FATAL_ERROR
        "Linux WireGuard runtime added a command or plaintext configuration path"
    )
endif()
foreach(required_linux_wireguard_netlink_contract IN ITEMS
        makeLinuxWireGuardNetlinkApi
        NETLINK_ROUTE
        NETLINK_GENERIC
        RTM_NEWLINK
        publishLinuxWireGuardLinkAlias
        WGDEVICE_A_IFINDEX
        removeLinuxOwnedTunnelLink
        WG_CMD_SET_DEVICE
        WG_CMD_GET_DEVICE
        NLM_F_DUMP
        WGPEER_F_REMOVE_ME
        WGPEER_F_REPLACE_ALLOWEDIPS
        WGPEER_A_LAST_HANDSHAKE_TIME
        SO_RCVTIMEO
        "sender.nl_pid != 0U"
        MaximumNetlinkMessageBytes
        MaximumNetlinkDatagrams
        secureWipe)
    set(linux_wireguard_netlink_api
        "${linux_wireguard_netlink_api_header}${linux_wireguard_netlink_api_source}")
    if(NOT linux_wireguard_netlink_api MATCHES
       "${required_linux_wireguard_netlink_contract}")
        message(
            FATAL_ERROR
            "Linux WireGuard netlink adapter lost '${required_linux_wireguard_netlink_contract}'"
        )
    endif()
endforeach()
if(linux_wireguard_netlink_api_source MATCHES "WGDEVICE_F_REPLACE_PEERS")
    message(FATAL_ERROR "Linux WireGuard netlink must preserve independently configured peers")
endif()
string(REPLACE "EVP_PKEY_new_raw_private_key(" "EVP_PKEY_import("
    linux_wireguard_netlink_policy_source "${linux_wireguard_netlink_api_source}")
if(linux_wireguard_netlink_policy_source MATCHES
   "system[(]|popen[(]|QProcess|wg-quick|/usr/bin/wg|/usr/bin/ip|/usr/sbin/ip|private_key|preshared_key")
    message(
        FATAL_ERROR
        "Linux WireGuard netlink adapter added a command or plaintext-key path"
    )
endif()
string(FIND
    "${linux_wireguard_netlink_api_source}"
    "header->nlmsg_seq != sequence || header->nlmsg_pid"
    linux_wireguard_response_port_filter)
if(NOT linux_wireguard_response_port_filter EQUAL -1)
    message(
        FATAL_ERROR
        "Linux WireGuard netlink adapter must authenticate the kernel sender via sockaddr_nl, not the echoed response port id"
    )
endif()
file(READ
    "${DEVOUR_SOURCE_DIR}/src/agent/linux/LinuxNftablesGuardHandover.cpp"
    linux_nftables_guard_handover_source)
foreach(required_linux_nftables_contract IN ITEMS
        makeLinuxNftablesLeakGuardApi
        libnftables.so.1
        nft_ctx_new
        nft_ctx_output_set_flags
        nft_ctx_buffer_output
        nft_ctx_buffer_error
        nft_run_cmd_from_buffer
        NftJsonOutputFlag
        replaceLinuxNftGuard
        NFNL_BATCH_GENID
        NFT_MSG_NEWTABLE
        NFTA_HOOK_HOOKNUM
        NFT_REJECT_ICMPX_UNREACH
        "devour-vpn:v1:endpoint"
        "devour-vpn:v1:wireguard-mark"
        "devour-vpn:v1:fail-closed"
        optionalJsonStringEquals
        validateRuleset
        "delete table inet"
        retireLinuxNftWithKernel)
    set(linux_nftables_leak_guard_api
        "${linux_nftables_leak_guard_api_header}${linux_nftables_leak_guard_api_source}")
    string(APPEND linux_nftables_leak_guard_api
        "${linux_nftables_guard_handover_source}${linux_route_netlink_api_source}")
    if(NOT linux_nftables_leak_guard_api MATCHES
       "${required_linux_nftables_contract}")
        message(
            FATAL_ERROR
            "Linux nftables leak guard lost '${required_linux_nftables_contract}'"
        )
    endif()
endforeach()
if(linux_nftables_leak_guard_api_source MATCHES
   "system[(]|popen[(]|QProcess|[\"']nft[\"']|/usr/sbin/nft|/usr/bin/nft")
    message(
        FATAL_ERROR
        "Linux nftables leak guard added a command execution path"
    )
endif()
foreach(required_linux_route_netlink_contract IN ITEMS
        makeLinuxRouteNetlinkApi
        NETLINK_ROUTE
        RTM_NEWLINK
        RTM_NEWADDR
        RTM_NEWROUTE
        RTM_NEWRULE
        FRA_TABLE
        FRA_PRIORITY
        FRA_FWMARK
        FRA_FWMASK
        RT_TABLE_MAIN
        RulePriorityInterfaceStride
        nativeRouteScope
        RT_SCOPE_UNIVERSE
        observeLink
        observeAddresses
        observeRoutes
        observeRules
        MSG_TRUNC
        "sender.nl_pid != 0U"
        MaximumNetlinkMessageBytes
        MaximumNetlinkDatagrams)
    set(linux_route_netlink_api
        "${linux_route_netlink_api_header}${linux_route_netlink_api_source}")
    if(NOT linux_route_netlink_api MATCHES
       "${required_linux_route_netlink_contract}")
        message(
            FATAL_ERROR
            "Linux route netlink adapter lost '${required_linux_route_netlink_contract}'"
        )
    endif()
endforeach()
if(linux_route_netlink_api_source MATCHES
   "system[(]|popen[(]|QProcess|/usr/bin/ip|/usr/sbin/ip|[\"']ip[\"']")
    message(
        FATAL_ERROR
        "Linux route netlink adapter added a command execution path"
    )
endif()
string(FIND
    "${linux_route_netlink_api_source}"
    "header->nlmsg_seq != sequence || header->nlmsg_pid"
    linux_route_response_port_filter)
if(NOT linux_route_response_port_filter EQUAL -1)
    message(
        FATAL_ERROR
        "Linux route netlink adapter must authenticate the kernel sender via sockaddr_nl, not the echoed response port id"
    )
endif()
foreach(required_linux_network_composition_contract IN ITEMS
        LinuxNetworkConfigurationApi
        ILinuxRouteConfigurationApi
        ILinuxDnsConfigurationApi
        "routes_->apply"
        "dns_->apply"
        "dns_->remove"
        "routes_->remove")
    set(linux_network_configuration_api
        "${linux_network_configuration_api_header}${linux_network_configuration_api_source}")
    if(NOT linux_network_configuration_api MATCHES
       "${required_linux_network_composition_contract}")
        message(
            FATAL_ERROR
            "Linux network composition lost '${required_linux_network_composition_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_resolved_dns_contract IN ITEMS
        makeQtLinuxResolvedDnsApi
        org.freedesktop.resolve1
        QtLinuxResolvedConnection
        SetLinkDNS
        SetLinkDomains
        dns-applied
        GetLink
        GetAll
        revertLinuxRestoreLinkDns
        SetLinkDNSEx
        subtractDevourDns
        ResolvedCallTimeoutMilliseconds)
    set(linux_qt_resolved_dns_api
        "${linux_qt_resolved_dns_api_header}${linux_qt_resolved_dns_api_source}")
    if(NOT linux_qt_resolved_dns_api MATCHES
       "${required_linux_resolved_dns_contract}")
        message(
            FATAL_ERROR
            "Linux systemd-resolved D-Bus adapter lost '${required_linux_resolved_dns_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_resolved_connection_contract IN ITEMS
        "QDBusConnection::connectToBus"
        "QDBusConnection::SystemBus"
        "devour-resolved-operations"
        "std::recursive_timed_mutex"
        "try_lock_for"
        "std::chrono::seconds[(]1[)]")
    if(NOT linux_qt_resolved_connection_header MATCHES
       "${required_linux_resolved_connection_contract}")
        message(FATAL_ERROR
            "Linux isolated resolved connection lost '${required_linux_resolved_connection_contract}'")
    endif()
endforeach()
foreach(resolved_user_source IN ITEMS
        linux_qt_resolved_dns_api_source linux_qt_tunnel_route_api_source)
    foreach(required_resolved_guard_contract IN ITEMS
            "QtLinuxResolvedConnection access"
            "access.connected[(][)]"
            "access.connection[(][)]")
        if(NOT "${${resolved_user_source}}" MATCHES "${required_resolved_guard_contract}")
            message(FATAL_ERROR
                "${resolved_user_source} lost isolated resolved guard '${required_resolved_guard_contract}'")
        endif()
    endforeach()
    if("${${resolved_user_source}}" MATCHES "QDBusConnection::systemBus")
        message(FATAL_ERROR
            "${resolved_user_source} bypasses the isolated resolved connection")
    endif()
endforeach()
if(linux_qt_resolved_dns_api_source MATCHES
   "system[(]|popen[(]|QProcess|resolvectl|systemd-resolve")
    message(
        FATAL_ERROR
        "Linux DNS adapter added a command execution path"
    )
endif()
foreach(required_linux_network_composition_test IN ITEMS
        "missing dependency rejected"
        "apply verifies exact layers"
        "dns failure rolls back"
        "exception rolls back"
        "remove attempts both"
        "invalid plan stops early")
    if(NOT linux_network_configuration_api_test_source MATCHES
       "${required_linux_network_composition_test}")
        message(
            FATAL_ERROR
            "Linux network composition tests lost '${required_linux_network_composition_test}'"
        )
    endif()
endforeach()
foreach(required_linux_agent_identity_store_contract IN ITEMS
        LinuxAgentEncryptionIdentityStore
        agent-identity-v1
        devour-linux-agent-identity-v1
        RBAI0001
        sealLinuxJournalRecord
        openLinuxJournalRecord
        generateAgentEncryptionIdentity
        isValidAgentEncryptionIdentityMaterial)
    set(linux_agent_identity_store
        "${linux_agent_identity_store_header}${linux_agent_identity_store_source}")
    if(NOT linux_agent_identity_store MATCHES
       "${required_linux_agent_identity_store_contract}")
        message(
            FATAL_ERROR
            "Linux agent identity store lost '${required_linux_agent_identity_store_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_agent_identity_store_test IN ITEMS
        "generate persist reload exact"
        "tamper fails closed"
        "wrong key fails closed"
        "invalid plaintext rejected"
        "storage failure no identity")
    if(NOT linux_agent_identity_store_test_source MATCHES
       "${required_linux_agent_identity_store_test}")
        message(
            FATAL_ERROR
            "Linux agent identity store tests lost '${required_linux_agent_identity_store_test}'"
        )
    endif()
endforeach()
foreach(required_linux_privileged_daemon_contract IN ITEMS
        LinuxRootJournalStore
        LinuxRootSealedRecordStore
        LinuxAgentEncryptionIdentityStore
        LinuxSealedWireGuardRuntimeJournal
        makeLinuxWireGuardNetlinkApi
        makeLinuxNftablesLeakGuardApi
        makeLinuxRouteNetlinkApi
        makeQtLinuxResolvedDnsApi
        makeQtLinuxPolkitAuthorityTransport
        LinuxWireGuardRuntime
        LinuxVpnAgentBackend
        LinuxPrivilegedAgentService
        QtLinuxPrivilegedAgentHost
        QCoreApplication
        geteuid
        RLIMIT_CORE
        PR_SET_DUMPABLE
        O_CLOEXEC
        O_NONBLOCK
        SIGTERM
        "backend->shutdown")
    if(NOT linux_privileged_agent_main_source MATCHES
       "${required_linux_privileged_daemon_contract}")
        message(
            FATAL_ERROR
            "Linux privileged daemon composition lost '${required_linux_privileged_daemon_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_systemd_contract IN ITEMS
        Type=dbus
        BusName=app.devour.client.Agent1
        StateDirectory=devour-vpn
        StateDirectoryMode=0700
        RuntimeDirectory=devour-network-ownership
        RuntimeDirectoryMode=0700
        RuntimeDirectoryPreserve=yes
        KillMode=mixed
        SendSIGKILL=yes
        CapabilityBoundingSet=CAP_NET_ADMIN
        NoNewPrivileges=yes
        ProtectSystem=strict
        RestrictAddressFamilies=AF_UNIX)
    if(NOT linux_privileged_agent_systemd_service MATCHES
       "${required_linux_systemd_contract}")
        message(
            FATAL_ERROR
            "Linux privileged systemd hardening lost '${required_linux_systemd_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_dbus_activation_contract IN ITEMS
        "[[]D-BUS Service[]]"
        Name=app.devour.client.Agent1
        User=root
        SystemdService=devour-vpn-agent.service)
    if(NOT linux_privileged_agent_dbus_service MATCHES
       "${required_linux_dbus_activation_contract}")
        message(
            FATAL_ERROR
            "Linux D-Bus activation contract lost '${required_linux_dbus_activation_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_restore_unit IN ITEMS
        "Type=dbus"
        "BusName=app.devour.client.NetworkRestore1"
        "/devour-vpn-agent --restore-network-service"
        "CapabilityBoundingSet=CAP_NET_ADMIN"
        "NoNewPrivileges=yes"
        "RuntimeDirectory=devour-network-restore"
        "RuntimeDirectory=devour-network-ownership"
        "RuntimeDirectoryMode=0700"
        "RuntimeDirectoryPreserve=yes"
        "KillMode=control-group")
    string(FIND "${linux_network_restore_systemd_service}" "${required_linux_restore_unit}" position)
    if(position LESS 0)
        message(FATAL_ERROR "Linux network restore unit lost '${required_linux_restore_unit}'")
    endif()
endforeach()
if(linux_network_restore_systemd_service MATCHES "StateDirectory=|[\n\r]Restart=|[[]Install[]]")
    message(FATAL_ERROR "Linux network restore must activate independently of VPN startup and state")
endif()
string(FIND "${linux_privileged_agent_main_source}" "return runQtLinuxNetworkRestoreService(application)" restore_entry)
string(FIND "${linux_privileged_agent_main_source}" "LinuxRootJournalStore rootStore" vpn_root_store)
string(FIND "${linux_privileged_agent_main_source}" "if (!host.start())" vpn_bus_registration)
string(FIND "${linux_privileged_agent_main_source}" "instanceLock.reserveStartupRecoveryRestart()" vpn_reservation)
string(FIND "${linux_privileged_agent_main_source}" "if (!confirmLinuxStartupRecoveryRestart(reservation" vpn_escalation)
if(restore_entry LESS 0 OR vpn_root_store LESS restore_entry OR vpn_bus_registration LESS 0 OR
   vpn_reservation LESS vpn_bus_registration OR vpn_escalation LESS vpn_reservation)
    message(FATAL_ERROR "Linux restore isolation or post-registration restart reservation changed")
endif()
foreach(required_linux_restore_activation IN ITEMS
        "Name=app.devour.client.NetworkRestore1"
        "Exec=/bin/false"
        "User=root"
        "SystemdService=devour-network-restore.service")
    string(FIND "${linux_network_restore_dbus_service}" "${required_linux_restore_activation}" position)
    if(position LESS 0)
        message(FATAL_ERROR "Linux network restore activation lost '${required_linux_restore_activation}'")
    endif()
endforeach()
foreach(required_linux_wireguard_runtime_test IN ITEMS
        "plan bounded secret free"
        "prepare commit disconnect ordering"
        "activation failure rollback"
        "cleanup failure recoverable"
        "recovered journal gate"
        "native health exact fresh"
        "journal failure no publish")
    if(NOT linux_wireguard_runtime_test_source MATCHES
       "${required_linux_wireguard_runtime_test}")
        message(
            FATAL_ERROR
            "Linux WireGuard runtime tests lost '${required_linux_wireguard_runtime_test}'"
        )
    endif()
endforeach()
foreach(required_linux_wireguard_agent_backend_contract IN ITEMS
        LinuxWireGuardAgentBackend
        ILinuxPrivilegedAgentBackend
        ILinuxWireGuardRuntime
        openCredentialEnvelope
        validateProtocolConfiguration
        stageProfileIdempotencyKey
        runtime_->prepare
        runtime_->commit
        runtime_->abandon
        runtime_->disconnect
        runtime_->health
        recoverRuntime
        pendingInterfaces
        egressProbeHealthy
        linux_endpoint_resolution_unavailable)
    set(linux_wireguard_agent_backend
        "${linux_wireguard_agent_backend_header}${linux_wireguard_agent_backend_source}")
    if(NOT linux_wireguard_agent_backend MATCHES
       "${required_linux_wireguard_agent_backend_contract}")
        message(
            FATAL_ERROR
            "Linux WireGuard agent backend lost '${required_linux_wireguard_agent_backend_contract}'"
        )
    endif()
endforeach()
if(linux_wireguard_agent_backend_source MATCHES
   "system[(]|popen[(]|QProcess|wg-quick|private_key|preshared_key")
    message(
        FATAL_ERROR
        "Linux WireGuard agent backend added a command or plaintext-key escape"
    )
endif()
foreach(required_linux_wireguard_agent_backend_test IN ITEMS
        "stage connect commit health disconnect"
        "abandoned connect rollback"
        "invalid stage stops before runtime"
        "startup recovery cleanup gate"
        "ack mismatch remains recoverable")
    if(NOT linux_wireguard_agent_backend_test_source MATCHES
       "${required_linux_wireguard_agent_backend_test}")
        message(
            FATAL_ERROR
            "Linux WireGuard agent backend tests lost '${required_linux_wireguard_agent_backend_test}'"
        )
    endif()
endforeach()
foreach(required_linux_privileged_service_contract IN ITEMS
        LinuxPrivilegedAgentService
        ILinuxAgentAuthorizer
        ILinuxPrivilegedAgentBackend
        maximumDeadlineHorizon
        maximumPendingCallers
        isCanonicalLinuxUniqueSender
        frameDigest
        EVP_sha256
        CRYPTO_memcmp
        actionFor
        "authorize[(]uniqueSender, action, false[)]"
        encodeResponseAcknowledgementReceipt
        pruneExpired
        abandon
        AuthenticationRequired
        CapacityExceeded
        AcknowledgementRejected)
    set(linux_privileged_agent_service
        "${linux_privileged_agent_service_header}${linux_privileged_agent_service_source}")
    if(NOT linux_privileged_agent_service MATCHES
       "${required_linux_privileged_service_contract}")
        message(
            FATAL_ERROR
            "Linux privileged service shell lost '${required_linux_privileged_service_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_agent_ipc_contract IN ITEMS
        "LinuxAgentRequestTimeout[{]90000[}]"
        "LinuxAgentMaximumDeadlineHorizon[{]120000[}]"
        "LinuxAgentRequestTimeout < LinuxAgentMaximumDeadlineHorizon")
    if(NOT linux_agent_ipc_contract_header MATCHES
       "${required_linux_agent_ipc_contract}")
        message(
            FATAL_ERROR
            "Linux agent IPC timeout contract lost '${required_linux_agent_ipc_contract}'"
        )
    endif()
endforeach()
if(NOT linux_composition_source MATCHES
   "requestTimeout = agent::LinuxAgentRequestTimeout")
    message(
        FATAL_ERROR
        "Linux production client lost the bounded engine-startup timeout"
    )
endif()
if(linux_privileged_agent_service_source MATCHES
   "allowUserInteraction[^\n]*true|sessionBus|wg-quick|private_key|preshared_key")
    message(
        FATAL_ERROR
        "Linux privileged service shell added interaction, session bus, or plaintext tunnel configuration"
    )
endif()
foreach(required_linux_polkit_authorizer_contract IN ITEMS
        LinuxPolkitAuthorizer
        ILinuxPolkitAuthorityTransport
        LinuxPolkitAuthorityResult
        isCanonicalLinuxUniqueSender
        linuxAgentPolkitActionId
        checkAuthorization
        AuthenticationRequired
        Unavailable)
    set(linux_polkit_authorizer
        "${linux_polkit_authorizer_header}${linux_polkit_authorizer_source}")
    if(NOT linux_polkit_authorizer MATCHES
       "${required_linux_polkit_authorizer_contract}")
        message(
            FATAL_ERROR
            "Linux polkit authorizer lost '${required_linux_polkit_authorizer_contract}'"
        )
    endif()
endforeach()
if(linux_polkit_authorizer_source MATCHES
   "sessionBus|QProcess|pkcheck|system[(]|popen[(]")
    message(
        FATAL_ERROR
        "Linux polkit authorizer added a session-bus or command escape"
    )
endif()
foreach(required_linux_qt_polkit_transport_contract IN ITEMS
        "QDBusConnection::systemBus"
        org.freedesktop.PolicyKit1
        /org/freedesktop/PolicyKit1/Authority
        CheckAuthorization
        system-bus-name
        QVariantMap
        AllowUserInteractionFlag
        "setInteractiveAuthorizationAllowed[(]false[)]"
        "bus[.]call[(]request, QDBus::Block, timeout[)]"
        "org[.]freedesktop[.]login1"
        GetSessionByPID
        GetConnectionCredentials
        UnixUserID
        QDBusReply
        result.authorized
        result.challenge)
    if(NOT linux_qt_polkit_transport_source MATCHES
       "${required_linux_qt_polkit_transport_contract}")
        message(
            FATAL_ERROR
            "Qt Linux polkit transport lost '${required_linux_qt_polkit_transport_contract}'"
        )
    endif()
endforeach()
if(linux_qt_polkit_transport_source MATCHES
   "sessionBus|QDBusInterface|QProcess|pkcheck|system[(]|popen[(]")
    message(
        FATAL_ERROR
        "Qt Linux polkit transport added implicit introspection or a non-system-bus authority path"
    )
endif()
foreach(required_linux_qt_agent_host_contract IN ITEMS
        QtLinuxPrivilegedAgentHost
        "QDBusConnection::systemBus"
        geteuid
        "ExportScriptableSlots"
        watchSenderDepartures
        DontQueueService
        DontAllowReplacement
        ServiceRegistered
        registerObject
        registerService
        unregisterService
        unregisterObject)
    set(linux_qt_privileged_agent_host
        "${linux_qt_privileged_agent_host_header}${linux_qt_privileged_agent_host_source}")
    if(NOT linux_qt_privileged_agent_host MATCHES
       "${required_linux_qt_agent_host_contract}")
        message(
            FATAL_ERROR
            "Qt Linux privileged-agent host lost '${required_linux_qt_agent_host_contract}'"
        )
    endif()
endforeach()
if(linux_qt_privileged_agent_host_source MATCHES
   "sessionBus|QProcess|system[(]|popen[(]")
    message(
        FATAL_ERROR
        "Qt Linux privileged-agent host added a session-bus or command escape"
    )
endif()
foreach(required_linux_qt_service_object_contract IN ITEMS
        QDBusContext
        "Q_CLASSINFO"
        "app.devour.client.Agent1"
        calledFromDBus
        "message[(][)].service"
        sendErrorReply
        NameOwnerChanged
        markSenderDisconnected
        MaximumAgentRequestBytes
        Exchange
        Acknowledge
        OPENSSL_cleanse)
    set(linux_qt_system_bus_object
        "${linux_qt_system_bus_object_header}${linux_qt_system_bus_object_source}")
    if(NOT linux_qt_system_bus_object MATCHES
       "${required_linux_qt_service_object_contract}")
        message(
            FATAL_ERROR
            "Qt Linux privileged service object lost '${required_linux_qt_service_object_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_service_test_contract IN ITEMS
        "capabilities are stateless"
        "sender authorization before handle and commit"
        "authorization challenge"
        "invalid sender frame deadline"
        "stable replay and conflict"
        "revoked commit recovery"
        "capacity and acknowledgement mismatch"
        "departures retire pending work and free account slots"
        "foreign teardown requires administrative authorization")
    if(NOT linux_privileged_agent_service_test_source MATCHES
       "${required_linux_service_test_contract}")
        message(
            FATAL_ERROR
            "Linux privileged service tests lost '${required_linux_service_test_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_polkit_authorizer_test IN ITEMS
        "sender action interaction exact"
        "authority result mapping exact"
        "invalid sender stops before authority"
        "none action stops before authority"
        "authority exception fails closed")
    if(NOT linux_polkit_authorizer_test_source MATCHES
       "${required_linux_polkit_authorizer_test}")
        message(
            FATAL_ERROR
            "Linux polkit authorizer tests lost '${required_linux_polkit_authorizer_test}'"
        )
    endif()
endforeach()
foreach(required_linux_agent_accepted_gate IN ITEMS
        DEVOUR_LINUX_PRIVILEGED_AGENT_ACCEPTED
        DEVOUR_LINUX_WIREGUARD_NETLINK_ACCEPTED
        DEVOUR_LINUX_NFTABLES_LEAK_GUARD_ACCEPTED
        DEVOUR_LINUX_ENDPOINT_ROUTE_NETLINK_ACCEPTED
        DEVOUR_LINUX_AMNEZIAWG_USERSPACE_ACCEPTED
        DEVOUR_LINUX_XRAY_REALITY_USERSPACE_ACCEPTED
        DEVOUR_LINUX_HYSTERIA2_USERSPACE_ACCEPTED
        DEVOUR_LINUX_OPENVPN_USERSPACE_ACCEPTED
        DEVOUR_LINUX_TUNNEL_BACKEND_INTEGRATED)
    if(NOT linux_tunnel_backend_gates MATCHES
       "set[(]${required_linux_agent_accepted_gate}[ ]+TRUE[)]")
        message(
            FATAL_ERROR
            "Linux native acceptance gate lost its recorded live proof: '${required_linux_agent_accepted_gate}'"
        )
    endif()
endforeach()
foreach(required_linux_agent_client_contract IN ITEMS
        LinuxSystemBusAgentClient
        ILinuxSystemBusAgentTransport
        LinuxAgentExchangeMethod
        LinuxAgentAcknowledgeMethod
        MaximumAgentRequestBytes
        expectedServerExecutableSha256
        "peer->uid != 0U"
        peerStillAccepted
        OPENSSL_cleanse
        encodeResponseAcknowledgement
        decodeResponseAcknowledgementReceipt
        MismatchedResponse
        AcknowledgementFailure)
    set(linux_system_bus_agent_client
        "${linux_system_bus_agent_header}${linux_system_bus_agent_source}")
    if(NOT linux_system_bus_agent_client MATCHES
       "${required_linux_agent_client_contract}")
        message(
            FATAL_ERROR
            "Linux system-bus client lost '${required_linux_agent_client_contract}'"
        )
    endif()
endforeach()
if(linux_system_bus_agent_source MATCHES
   "sessionBus|BlockWithGui|setInteractiveAuthorizationAllowed[(]true[)]|wg-quick|private_key|preshared_key")
    message(
        FATAL_ERROR
        "Linux system-bus client introduced a session-bus, reentrant, or plaintext tunnel path"
    )
endif()
# The ordinary desktop user cannot read /proc/<root-pid>/exe. Trust must
# instead bind the root bus owner to PID 1's unit/main process/compiled path,
# then hash a descriptor-verified installed file without weakening its pin.
foreach(required_linux_qt_transport_contract IN ITEMS
        "QDBusConnection::systemBus"
        "org.freedesktop.DBus"
        "GetNameOwner"
        "GetConnectionUnixUser"
        "GetConnectionUnixProcessID"
        "peer.uniqueOwner"
        "bus.asyncCall(request"
        "pending.isFinished()"
        "linuxAgentCallCancelled()"
        "linuxOwnerReleaseDeadline"
        "setInteractiveAuthorizationAllowed(restore)"
        "/usr/bin/pkttyagent"
        MaximumAgentRequestBytes
        "verifyLinuxAgentIdentity(serviceName, expectedExecutablePath_, backend)"
        "org.freedesktop.systemd1"
        "org.freedesktop.systemd1.Manager"
        "org.freedesktop.systemd1.Unit"
        "org.freedesktop.systemd1.Service"
        "org.freedesktop.DBus.Properties"
        "QStringLiteral(\"GetUnitByPID\")"
        "QStringLiteral(\"Id\")"
        "QStringLiteral(\"MainPID\")"
        "QStringLiteral(\"ExecStart\")"
        "QStringLiteral(\"a(sasbttttuii)\")"
        "owner.startsWith(QLatin1Char(':'))"
        "identity_destination_not_unique"
        "request.setAutoStartService(false)"
        "response.type() != QDBusMessage::ReplyMessage"
        "response.signature() != QStringLiteral(\"v\")"
        "response.signature() != QStringLiteral(\"o\")"
        "uid.value() != 0U"
        "managerAfter.value() != managerOwner.value()"
        "managerUidAfter.value() != 0U"
        "QMetaType::fromType<QDBusVariant>()"
        "QMetaType::fromType<QDBusObjectPath>()"
        "trustedLinuxAgentExecutableSha256(installedPath)"
        "#if defined(__linux__) && !defined(__ANDROID__)"
        "LinuxAgentIdentityFailure::UnsupportedPlatform"
        "QString::fromLatin1(linuxAgentIdentityFailureCode(failure).data())")
    string(FIND "${linux_qt_system_bus_transport_source}"
        "${required_linux_qt_transport_contract}" linux_qt_transport_contract_position)
    if(linux_qt_transport_contract_position LESS 0)
        message(FATAL_ERROR
            "Qt Linux system-bus transport lost '${required_linux_qt_transport_contract}'")
    endif()
endforeach()

# Match guard expressions independently of wrapping/indentation, while still
# requiring the exact expected unit, PID, singleton ExecStart and owner recheck.
string(REGEX REPLACE "[ \t\r\n]" "" linux_agent_identity_verifier_compact
    "${linux_agent_identity_verifier_source}")
foreach(required_linux_identity_guard IN ITEMS
        "first.owner->uid!=0U"
        "first.owner->pid==0U"
        "serviceName==\"app.devour.client.Agent1\""
        "expectedUnit=\"devour-vpn-agent.service\""
        "serviceName==LinuxNetworkRestoreService"
        "expectedUnit=\"devour-network-restore.service\""
        "systemd.unit->id!=expectedUnit"
        "systemd.unit->mainPid!=first.owner->pid"
        "systemd.unit->execStartPaths.size()!=1U||systemd.unit->execStartPaths.front()!=installedPath"
        "backend.executableHash(installedPath)"
        "afterHash=backend.owner(serviceName)"
        "!afterHash.owner||*afterHash.owner!=*first.owner"
        "LinuxAgentIdentityFailure::OwnerChanged")
    string(FIND "${linux_agent_identity_verifier_compact}"
        "${required_linux_identity_guard}" linux_identity_guard_position)
    if(linux_identity_guard_position LESS 0)
        message(FATAL_ERROR "Linux agent identity verifier lost '${required_linux_identity_guard}'")
    endif()
endforeach()
string(FIND "${linux_agent_identity_verifier_compact}"
    "first.owner->uid!=0U" linux_identity_root_check_position)
string(FIND "${linux_agent_identity_verifier_compact}"
    "backend.unitByPid(first.owner->pid)" linux_identity_unit_query_position)
string(FIND "${linux_agent_identity_verifier_compact}"
    "backend.executableHash(installedPath)" linux_identity_hash_position)
string(FIND "${linux_agent_identity_verifier_compact}"
    "afterHash=backend.owner(serviceName)" linux_identity_owner_recheck_position)
if(linux_identity_unit_query_position LESS 0 OR
   NOT linux_identity_root_check_position LESS linux_identity_unit_query_position OR
   NOT linux_identity_unit_query_position LESS linux_identity_hash_position OR
   NOT linux_identity_hash_position LESS linux_identity_owner_recheck_position)
    message(FATAL_ERROR "Linux agent identity probes lost root/unit/hash/owner-recheck ordering")
endif()

string(REGEX REPLACE "[ \t\r\n]" "" linux_agent_executable_trust_compact
    "${linux_agent_executable_trust_source}")
foreach(required_linux_executable_guard IN ITEMS
        "#ifdefined(__linux__)&&!defined(__ANDROID__)"
        "open(\"/\",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)"
        "openat(directory.get(),component.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)"
        "openat(directory.get(),filename.c_str(),O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC)"
        "S_ISDIR(status.st_mode)&&status.st_uid==0U&&(status.st_mode&(S_IWGRP|S_IWOTH))==0"
        "!S_ISREG(before.st_mode)||before.st_uid!=0U||before.st_gid!=0U"
        "(before.st_mode&(S_IWGRP|S_IWOTH))!=0"
        "fstat(executable.get(),&after)!=0||!unchanged(before,after)"
        "before.st_dev==after.st_dev"
        "before.st_ino==after.st_ino"
        "before.st_mtim.tv_nsec==after.st_mtim.tv_nsec"
        "before.st_ctim.tv_nsec==after.st_ctim.tv_nsec"
        "AT_SYMLINK_NOFOLLOW"
        "EVP_DigestInit_ex(digest.get(),EVP_sha256(),nullptr)"
        "EVP_DigestUpdate(digest.get(),buffer.data(),static_cast<std::size_t>(count))"
        "EVP_DigestFinal_ex(digest.get(),result.data(),&size)"
        "LinuxAgentIdentityFailure::ExecutableChanged"
        "LinuxAgentIdentityFailure::UnsupportedPlatform")
    string(FIND "${linux_agent_executable_trust_compact}"
        "${required_linux_executable_guard}" linux_executable_guard_position)
    if(linux_executable_guard_position LESS 0)
        message(FATAL_ERROR "Linux agent executable trust lost '${required_linux_executable_guard}'")
    endif()
endforeach()

string(REGEX REPLACE "[ \t\r\n]" "" linux_system_bus_agent_compact
    "${linux_system_bus_agent_source}")
foreach(required_linux_identity_client_guard IN ITEMS
        "configuration_.expectedServerExecutableSha256==std::string(64U,'0')"
        "lastIdentityFailure_==LinuxAgentIdentityFailure::ServiceAbsent?LinuxSystemBusAgentClientError::ServiceUnavailable"
        ":LinuxSystemBusAgentClientError::ServerIdentityRejected"
        "equalDigest(peer->executableSha256,configuration_.expectedServerExecutableSha256)"
        "transport_->identityRejected(lastIdentityFailure_)")
    string(FIND "${linux_system_bus_agent_compact}"
        "${required_linux_identity_client_guard}" linux_identity_client_guard_position)
    if(linux_identity_client_guard_position LESS 0)
        message(FATAL_ERROR "Linux agent identity client lost '${required_linux_identity_client_guard}'")
    endif()
endforeach()
foreach(required_linux_identity_failure IN ITEMS
        ServiceAbsent SystemdUnavailable UnitPropertiesUnavailable WrongUnit MainPidMismatch
        ExecStartMismatch UnsafeParent UnsafeFile Symlink ExecutableReadFailed
        ExecutableChanged HashMismatch OwnerChanged UnsupportedPlatform)
    if(NOT linux_agent_identity_verifier_header MATCHES "${required_linux_identity_failure}")
        message(FATAL_ERROR "Linux agent identity failure contract lost '${required_linux_identity_failure}'")
    endif()
endforeach()
string(FIND "${bootstrap_configuration_source}" "@CMAKE_INSTALL_FULL_LIBEXECDIR@/devour-vpn-agent"
    linux_agent_compiled_path_position)
string(FIND "${linux_composition_source}" "std::string(bootstrap::LinuxAgentExpectedExecutablePath)"
    linux_agent_factory_path_position)
if(linux_agent_compiled_path_position LESS 0 OR linux_agent_factory_path_position LESS 0)
    message(FATAL_ERROR "Linux client stopped supplying its compiled installed agent path")
endif()
set(linux_agent_identity_implementation
    "${linux_qt_system_bus_transport_source}${linux_agent_identity_verifier_source}${linux_agent_executable_trust_source}")
if(linux_agent_identity_implementation MATCHES "/proc/[^\" \t\r\n]*[/]exe")
    message(FATAL_ERROR "Linux agent identity regressed to inaccessible /proc executable hashing")
endif()
foreach(required_linux_identity_test IN ITEMS
        "systemd and ExecStart refusals"
        "filesystem refusals"
        "owner changes during hashing"
        "only bus-owner absence means unavailable")
    string(FIND "${linux_agent_identity_verifier_test_source}"
        "${required_linux_identity_test}" linux_identity_test_position)
    if(linux_identity_test_position LESS 0)
        message(FATAL_ERROR "Linux agent identity tests lost '${required_linux_identity_test}'")
    endif()
endforeach()
foreach(required_linux_executable_test IN ITEMS
        "real safe descriptor traversal and exact digest"
        "writable file"
        "non-root file owner"
        "non-root file group"
        "file symlink"
        "parent symlink"
        "FIFO refused without blocking"
        "writable parent"
        "non-root parent owner")
    string(FIND "${linux_agent_executable_trust_test_source}"
        "${required_linux_executable_test}" linux_executable_test_position)
    if(linux_executable_test_position LESS 0)
        message(FATAL_ERROR "Linux agent descriptor tests lost '${required_linux_executable_test}'")
    endif()
endforeach()
foreach(required_linux_agent_test_contract IN ITEMS
        "pinned root peer"
        "bounded encrypted stage"
        "bus and identity fail closed"
        "owner replacement"
        "response and acknowledgement failures"
        "configuration validation")
    if(NOT linux_system_bus_agent_test_source MATCHES
       "${required_linux_agent_test_contract}")
        message(
            FATAL_ERROR
            "Linux system-bus host tests lost '${required_linux_agent_test_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_dbus_contract IN ITEMS
        "app.devour.client.Agent1"
        "method name=.Exchange."
        "method name=.Acknowledge."
        "type=.ay."
        "policy user=.root."
        "allow own=.app.devour.client.Agent1."
        "deny own=.app.devour.client.Agent1."
        "send_destination=.app.devour.client.Agent1."
        "allow own=.app.devour.client.NetworkRestore1."
        "deny own=.app.devour.client.NetworkRestore1."
        "send_destination=.app.devour.client.NetworkRestore1."
        "send_member=.RestoreNetwork.")
    set(linux_agent_dbus_contract
        "${linux_agent_dbus_introspection}${linux_agent_dbus_policy}")
    if(NOT linux_agent_dbus_contract MATCHES
       "${required_linux_dbus_contract}")
        message(
            FATAL_ERROR
            "Linux D-Bus policy contract lost '${required_linux_dbus_contract}'"
        )
    endif()
endforeach()
# Only the dedicated force-restore path may prompt. Its one-shot administrator
# action remains protected if PolicyKit marks another session of the same UID
# as active or if the primary action retains a previous authorization.
string(REGEX MATCHALL "<action[ \t\r\n][^>]*>"
    linux_agent_polkit_actions "${linux_agent_polkit_policy}")
list(LENGTH linux_agent_polkit_actions linux_agent_polkit_action_count)
if(NOT linux_agent_polkit_action_count EQUAL 6)
    message(FATAL_ERROR "Linux polkit policy must ship exactly six actions")
endif()
foreach(linux_polkit_action IN ITEMS stage-profile connect disconnect manage-other-owner restore-network restore-network-interactive)
    string(FIND "${linux_agent_polkit_policy}"
        "<action id=\"app.devour.client.agent.${linux_polkit_action}\">"
        linux_polkit_action_start)
    if(linux_polkit_action_start LESS 0)
        message(FATAL_ERROR "Linux polkit policy lost '${linux_polkit_action}'")
    endif()
    string(SUBSTRING "${linux_agent_polkit_policy}"
        ${linux_polkit_action_start} -1 linux_polkit_action_tail)
    string(FIND "${linux_polkit_action_tail}" "</action>"
        linux_polkit_action_end)
    if(linux_polkit_action_end LESS 0)
        message(FATAL_ERROR "Linux polkit action '${linux_polkit_action}' is unclosed")
    endif()
    string(SUBSTRING "${linux_polkit_action_tail}" 0
        ${linux_polkit_action_end} linux_polkit_action_block)
    string(REGEX REPLACE "[ \t\r\n]" ""
        linux_polkit_action_block "${linux_polkit_action_block}")
    string(REGEX MATCH "<defaults>.*</defaults>"
        linux_polkit_action_defaults "${linux_polkit_action_block}")
    set(linux_polkit_any "no")
    set(linux_polkit_inactive "no")
    set(linux_polkit_active "yes")
    if(linux_polkit_action STREQUAL "disconnect")
        set(linux_polkit_inactive "yes")
    elseif(linux_polkit_action STREQUAL "manage-other-owner")
        set(linux_polkit_active "no")
    elseif(linux_polkit_action STREQUAL "restore-network")
        set(linux_polkit_any "auth_admin")
        set(linux_polkit_inactive "auth_admin_keep")
    elseif(linux_polkit_action STREQUAL "restore-network-interactive")
        set(linux_polkit_any "auth_admin")
        set(linux_polkit_inactive "auth_admin")
        set(linux_polkit_active "auth_admin")
    endif()
    set(linux_polkit_expected_defaults
        "<defaults><allow_any>${linux_polkit_any}</allow_any><allow_inactive>${linux_polkit_inactive}</allow_inactive><allow_active>${linux_polkit_active}</allow_active></defaults>")
    if(NOT linux_polkit_action_defaults STREQUAL linux_polkit_expected_defaults)
        message(
            FATAL_ERROR
            "Linux polkit policy has incorrect session defaults for '${linux_polkit_action}'"
        )
    endif()
endforeach()
string(REGEX MATCHALL "action[.]id === \"app[.]devour[.]client[.]agent[.][^\"]+\""
    linux_polkit_js_actions "${linux_agent_polkit_rules}")
if(NOT linux_polkit_js_actions STREQUAL
       "action.id === \"app.devour.client.agent.stage-profile\";action.id === \"app.devour.client.agent.connect\";action.id === \"app.devour.client.agent.disconnect\";action.id === \"app.devour.client.agent.manage-other-owner\"" OR
   linux_agent_polkit_rules MATCHES "indexOf|startsWith|[.]agent[.][*]|restore-network")
    message(FATAL_ERROR "Linux polkit JS administrator grants must enumerate the approved tunnel actions")
endif()
if(NOT "${linux_agent_polkit_pkla_actions}" STREQUAL
       "Action=app.devour.client.agent.stage-profile\\;app.devour.client.agent.connect\\;app.devour.client.agent.disconnect\\;app.devour.client.agent.manage-other-owner")
    message(FATAL_ERROR "Linux polkit legacy administrator grants must enumerate the approved tunnel actions")
endif()
foreach(required_linux_agent_document_contract IN ITEMS
        "repository client, policy, privileged service, encrypted journal"
        "runnable daemon"
        "native WireGuard/route netlink"
        "system bus endpoint"
        "unique owner"
        "UID 0"
        "LocalAgentWire"
        "polkit"
        makeLocalAgentVpnAgentFactory
        "all four Linux acceptance flags"
        "production is `NO-GO`")
    if(NOT linux_agent_contract MATCHES
       "${required_linux_agent_document_contract}")
        message(
            FATAL_ERROR
            "Linux privileged-agent contract lost '${required_linux_agent_document_contract}'"
        )
    endif()
endforeach()
foreach(required_linux_agent_build_contract IN ITEMS
        LinuxTunnelBackendGates.cmake
        LinuxEncryptedJournal.cpp
        LinuxAgentEncryptionIdentityStore.cpp
        LinuxRootJournalStore.cpp
        LinuxRootSealedRecordStore.cpp
        LinuxSealedRuntimeJournal.cpp
        LinuxPrivilegedAgentService.cpp
        LinuxPrivilegedAgentMain.cpp
        LinuxPolkitAuthorizer.cpp
        LinuxSystemBusAgentClient.cpp
        LinuxWireGuardAgentBackend.cpp
        LinuxNetworkConfigurationApi.cpp
        LinuxNftablesLeakGuardApi.cpp
        LinuxRouteNetlinkApi.cpp
        LinuxWireGuardNetlinkApi.cpp
        LinuxWireGuardRuntime.cpp
        QtLinuxSystemBusAgentObject.cpp
        QtLinuxPolkitAuthorityTransport.cpp
        QtLinuxPrivilegedAgentHost.cpp
        QtLinuxResolvedDnsApi.cpp
        QtLinuxSystemBusAgentTransport.cpp
        devour_linux_system_bus_transport
        LinuxPrivilegedAgentServiceTests.cpp
        linux-privileged-agent-service
        LinuxPolkitAuthorizerTests.cpp
        linux-polkit-authorizer
        LinuxSealedRuntimeJournalTests.cpp
        linux-sealed-runtime-journal
        LinuxEncryptedJournalTests.cpp
        linux-encrypted-journal
        LinuxWireGuardRuntimeTests.cpp
        linux-wireguard-runtime
        LinuxNetworkConfigurationApiTests.cpp
        linux-network-configuration
        LinuxAgentEncryptionIdentityStoreTests.cpp
        linux-agent-encryption-identity-store
        LinuxWireGuardAgentBackendTests.cpp
        linux-wireguard-agent-backend
        LinuxSystemBusAgentClientTests.cpp
        linux-system-bus-agent-client)
    if(NOT cmake_lists MATCHES
       "${required_linux_agent_build_contract}")
        message(
            FATAL_ERROR
            "Linux system-bus build contract lost '${required_linux_agent_build_contract}'"
        )
    endif()
endforeach()
foreach(required_apple_contract IN ITEMS
        kSecClassGenericPassword
        kSecUseDataProtectionKeychain
        kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        kSecAttrAccessGroup
        kSecAttrGeneric
        errSecDuplicateItem
        addIfAbsent
        replaceIfBindingMatches)
    if(NOT apple_keychain_backend_source MATCHES "${required_apple_contract}")
        message(
            FATAL_ERROR
            "Apple Keychain backend lost '${required_apple_contract}'"
        )
    endif()
endforeach()
set(apple_device_store
    "${apple_device_store_header}${apple_device_store_source}")
foreach(required_apple_device_contract IN ITEMS
        DeviceCredentialRecordCodec
        AppleKeychainRecordStore
        removeIfBindingMatches)
    if(NOT apple_device_store MATCHES
       "${required_apple_device_contract}")
        message(
            FATAL_ERROR
            "Apple credential store lost '${required_apple_device_contract}'"
        )
    endif()
endforeach()
set(apple_pending_store
    "${apple_pending_store_header}${apple_pending_store_source}")
foreach(required_apple_pending_contract IN ITEMS
        PendingEnrollmentRecordCodec
        AppleKeychainRecordStore
        removeIfBindingMatches
        expectedIdempotencyKey
        expectedChallengeId)
    if(NOT apple_pending_store MATCHES
       "${required_apple_pending_contract}")
        message(
            FATAL_ERROR
            "Apple pending-enrollment store lost '${required_apple_pending_contract}'"
        )
    endif()
endforeach()
set(apple_catalog_store
    "${apple_catalog_store_header}${apple_catalog_store_source}")
foreach(required_apple_catalog_contract IN ITEMS
        CatalogRefreshStateRecordCodec
        AppleKeychainRecordStore
        catalog_refresh_record::parse
        stateId_)
    if(NOT apple_catalog_store MATCHES
       "${required_apple_catalog_contract}")
        message(
            FATAL_ERROR
            "Apple catalog-refresh store lost '${required_apple_catalog_contract}'"
        )
    endif()
endforeach()
set(apple_manifest_store
    "${apple_manifest_store_header}${apple_manifest_store_source}")
foreach(required_apple_manifest_contract IN ITEMS
        AppleKeychainRecordStore
        addIfAbsent
        replaceIfBindingMatches
        removeIfBindingMatches
        ManifestVersionAtomicStore)
    if(NOT apple_manifest_store MATCHES
       "${required_apple_manifest_contract}")
        message(
            FATAL_ERROR
            "Apple manifest-version store lost '${required_apple_manifest_contract}'"
        )
    endif()
endforeach()
foreach(required_manifest_atomic_contract IN ITEMS
        sha256
        maximumCasAttempts_
        addIfAbsent
        replaceIfBindingMatches
        removeIfBindingMatches
        ManifestVersionRecordCodec)
    if(NOT manifest_version_atomic_store_source MATCHES
       "${required_manifest_atomic_contract}")
        message(
            FATAL_ERROR
            "Portable manifest atomic store lost '${required_manifest_atomic_contract}'"
        )
    endif()
endforeach()
set(apple_control_journal
    "${apple_control_journal_header}${apple_control_journal_source}")
foreach(required_apple_control_contract IN ITEMS
        AppleKeychainRecordStore
        addIfAbsent
        replaceIfBindingMatches
        removeIfBindingMatches
        ClientControlOperationAtomicJournal)
    if(NOT apple_control_journal MATCHES
       "${required_apple_control_contract}")
        message(
            FATAL_ERROR
            "Apple control-operation journal lost '${required_apple_control_contract}'"
        )
    endif()
endforeach()
foreach(required_control_atomic_contract IN ITEMS
        sha256
        maximumCasAttempts_
        addIfAbsent
        replaceIfBindingMatches
        removeIfBindingMatches
        ClientControlOperationRecordCodec)
    if(NOT client_control_atomic_journal_source MATCHES
       "${required_control_atomic_contract}")
        message(
            FATAL_ERROR
            "Portable control-operation atomic journal lost '${required_control_atomic_contract}'"
        )
    endif()
endforeach()
set(apple_failover_store
    "${apple_failover_store_header}${apple_failover_store_source}")
foreach(required_apple_failover_contract IN ITEMS
        AppleKeychainRecordStore
        addIfAbsent
        replaceIfBindingMatches
        removeIfBindingMatches
        FailoverStateAtomicStore)
    if(NOT apple_failover_store MATCHES
       "${required_apple_failover_contract}")
        message(
            FATAL_ERROR
            "Apple failover-state store lost '${required_apple_failover_contract}'"
        )
    endif()
endforeach()
foreach(required_failover_atomic_contract IN ITEMS
        sha256
        maximumCasAttempts_
        addIfAbsent
        replaceIfBindingMatches
        removeIfBindingMatches
        FailoverStateRecordCodec)
    if(NOT failover_state_atomic_store_source MATCHES
       "${required_failover_atomic_contract}")
        message(
            FATAL_ERROR
            "Portable failover-state atomic store lost '${required_failover_atomic_contract}'"
        )
    endif()
endforeach()
set(apple_storage_sources
    "${apple_keychain_backend_source}${apple_device_store_source}${apple_pending_store_source}${apple_catalog_store_source}${apple_manifest_store_source}${apple_control_journal_source}${apple_failover_store_source}")
if(apple_storage_sources MATCHES "FakeVpnAgent|WindowsDpapi")
    message(
        FATAL_ERROR
        "Apple Keychain substrate inherited demo or Windows storage"
    )
endif()
foreach(required_apple_build_contract IN ITEMS
        AppleKeychainDeviceCredentialStore.cpp
        AppleKeychainPendingEnrollmentStore.cpp
        AppleKeychainCatalogRefreshStateStore.cpp
        AppleKeychainClientControlOperationJournal.cpp
        AppleKeychainFailoverStateStore.cpp
        AppleKeychainRecordStore.cpp
        AppleKeychainManifestVersionStore.cpp
        DEVOUR_COREFOUNDATION_FRAMEWORK
        DEVOUR_SECURITY_FRAMEWORK)
    if(NOT cmake_lists MATCHES "${required_apple_build_contract}")
        message(
            FATAL_ERROR
            "Apple Keychain build contract lost '${required_apple_build_contract}'"
        )
    endif()
endforeach()

foreach(required_posix_storage_contract IN ITEMS
        openat
        O_NOFOLLOW
        fstat
        geteuid
        st_nlink
        fchmod
        renameat
        unlinkat
        fsync)
    if(NOT storage_support_source MATCHES
       "${required_posix_storage_contract}")
        message(
            FATAL_ERROR
            "POSIX storage hardening lost '${required_posix_storage_contract}'"
        )
    endif()
endforeach()
foreach(required_portable_cache_contract IN ITEMS
        readFileBounded
        atomicWriteFile
        removeFile
        UnsafePath)
    set(portable_cache_sources
        "${manifest_cache_source}${configured_lifecycle_source}")
    if(NOT portable_cache_sources MATCHES
       "${required_portable_cache_contract}")
        message(
            FATAL_ERROR
            "Portable cache persistence lost '${required_portable_cache_contract}'"
        )
    endif()
endforeach()

if(home_page MATCHES
   "demoMode:[ \t\r\n]*!applicationController.clientLifecycleConfigured")
    message(
        FATAL_ERROR
        "QML still infers demo mode from lifecycle availability"
    )
endif()
foreach(required_ui_contract IN ITEMS
        "applicationController.demoMode"
        "applicationController.canStart"
        "VPN service unavailable"
        "service_unavailable")
    if(NOT home_page MATCHES "${required_ui_contract}")
        message(
            FATAL_ERROR
            "HomePage lost fail-closed UI contract '${required_ui_contract}'"
        )
    endif()
endforeach()

string(JSON configure_count LENGTH "${presets_json}" configurePresets)
math(EXPR last_configure_index "${configure_count} - 1")
set(mobile_base_found FALSE)
foreach(index RANGE 0 ${last_configure_index})
    string(
        JSON preset_name
        GET "${presets_json}" configurePresets ${index} name
    )
    if(preset_name STREQUAL "pinned-mobile-release")
        string(
            JSON mobile_demo_mode
            GET "${presets_json}"
            configurePresets ${index} cacheVariables DEVOUR_ENABLE_DEMO_MODE
        )
        if(NOT mobile_demo_mode STREQUAL "OFF")
            message(FATAL_ERROR "Pinned mobile shells must exclude demo mode")
        endif()
        set(mobile_base_found TRUE)
        break()
    endif()
endforeach()
if(NOT mobile_base_found)
    message(FATAL_ERROR "Missing pinned-mobile-release preset")
endif()

file(REAL_PATH "${DEVOUR_SOURCE_DIR}/out" expected_parent)
if(DEFINED DEVOUR_TEST_BINARY_DIR)
    get_filename_component(test_binary_root "${DEVOUR_TEST_BINARY_DIR}" ABSOLUTE)
    cmake_path(IS_PREFIX expected_parent "${test_binary_root}" NORMALIZE safe_test_binary_root)
    if(NOT safe_test_binary_root OR test_binary_root STREQUAL expected_parent)
        message(FATAL_ERROR "Production contract scratch must be below the repository out directory")
    endif()
    file(MAKE_DIRECTORY "${test_binary_root}")
    file(REAL_PATH "${test_binary_root}" expected_temp_parent)
    cmake_path(IS_PREFIX expected_parent "${expected_temp_parent}" NORMALIZE safe_real_test_binary_root)
    if(NOT safe_real_test_binary_root OR expected_temp_parent STREQUAL expected_parent)
        message(FATAL_ERROR "Production contract scratch resolves outside the repository out directory")
    endif()
else()
    file(MAKE_DIRECTORY "${expected_parent}/.codex-tmp")
    file(REAL_PATH "${expected_parent}/.codex-tmp" expected_temp_parent)
endif()
set(negative_root "${expected_temp_parent}/production-runtime-contract")
cmake_path(IS_PREFIX expected_temp_parent "${negative_root}" NORMALIZE safe_root)
if(NOT safe_root)
    message(FATAL_ERROR "Unsafe production contract scratch root")
endif()
file(REMOVE_RECURSE "${negative_root}")

function(devour_expect_configure_failure name expected_error)
    set(binary_dir "${negative_root}/${name}")
    execute_process(
        COMMAND
            "${CMAKE_COMMAND}"
            -S "${DEVOUR_SOURCE_DIR}"
            -B "${binary_dir}"
            -G Ninja
            "-DCMAKE_MAKE_PROGRAM=${DEVOUR_MAKE_PROGRAM}"
            -DCMAKE_BUILD_TYPE=Release
            "-DCMAKE_CXX_COMPILER=${CMAKE_COMMAND}"
            -DCMAKE_CXX_COMPILER_ID=ContractProbe
            -DCMAKE_CXX_COMPILER_FORCED=ON
            -DCMAKE_CXX_COMPILER_WORKS=ON
            -DDEVOUR_BUILD_GUI=ON
            -DDEVOUR_BUILD_TESTS=OFF
            -DDEVOUR_EXPECTED_QT_VERSION=6.11.0
            -DDEVOUR_REPRODUCIBLE_RELEASE=ON
            -DDEVOUR_ALLOW_UNPINNED_DEPENDENCIES_FOR_LOCAL_TESTS=OFF
            -DDEVOUR_REQUIRE_PRODUCTION_RUNTIME=ON
            ${ARGN}
        WORKING_DIRECTORY "${DEVOUR_SOURCE_DIR}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        ENCODING UTF-8
    )
    set(transcript "${output}\n${error}")
    file(WRITE "${binary_dir}.log" "${transcript}")
    if(result EQUAL 0)
        message(FATAL_ERROR "Negative configure '${name}' unexpectedly passed")
    endif()
    if(NOT transcript MATCHES "${expected_error}")
        message(
            FATAL_ERROR
            "Negative configure '${name}' missed '${expected_error}': ${transcript}"
        )
    endif()
endfunction()

devour_expect_configure_failure(
    demo-enabled
    "requires DEVOUR_ENABLE_DEMO_MODE=OFF"
    -DDEVOUR_ENABLE_DEMO_MODE=ON
)
devour_expect_configure_failure(
    runtime-missing
    "No production lifecycle plus native VPN runtime"
    -DDEVOUR_ENABLE_DEMO_MODE=OFF
)
if(WIN32)
    # Access-key discovery now requires explicit public TLS trust before the
    # runtime gate. Supply valid synthetic TCP/SPKI fixture configuration so
    # this negative case still reaches the missing all-protocol runtime gate.
    string(SHA256 contract_tcp_spki "Production runtime contract TCP public key fixture")
    devour_expect_configure_failure(
        windows-all-protocol-runtime-incomplete
        "No production lifecycle plus native VPN runtime"
        -DDEVOUR_ENABLE_DEMO_MODE=OFF
        -DDEVOUR_ENABLE_CLIENT_LIFECYCLE=ON
        -DDEVOUR_ENABLE_WINDOWS_AGENT_IPC=ON
        -DDEVOUR_CLIENT_API_TRANSPORT=https-tcp
        -DDEVOUR_CLIENT_API_TLS_TRUST_MODE=spki-sha256
        "-DDEVOUR_CLIENT_API_TLS_SPKI_SHA256=${contract_tcp_spki}"
        -DDEVOUR_MANIFEST_SIGNING_KEY_ID=contract-probe
        -DDEVOUR_MANIFEST_SIGNING_PUBLIC_KEY_HEX=0000000000000000000000000000000000000000000000000000000000000000
        -DDEVOUR_WINDOWS_AGENT_EXPECTED_SHA256=0000000000000000000000000000000000000000000000000000000000000000
        -DDEVOUR_WINDOWS_AGENT_ADAPTER_GUID=00000000-0000-4000-8000-000000000000
    )
endif()

message(STATUS "Production runtime fail-closed contract is internally consistent")

# Android uses the same Qt discovery as the desktop GUI and delegates the APK
# to the platform's URL handler. Host Java service tests above remain offline.
file(READ "${DEVOUR_SOURCE_DIR}/app/main.cpp" release_discovery_entry)
file(READ "${DEVOUR_SOURCE_DIR}/qml/components/UpdateNotice.qml" release_notice)
foreach(required IN ITEMS
        "#if defined(DEVOUR_DESKTOP_CLI) || defined(Q_OS_ANDROID)
    devour::app::ClientUpdateDiscoveryOptions"
        "updateOptions.assetKind = devour::app::GitHubAssetKind::AndroidApk"
        "updateOptions.openUrl = [](const QUrl& url) { return QDesktopServices::openUrl(url); }")
    string(FIND "${release_discovery_entry}" "${required}" evidence)
    if(evidence LESS 0)
        message(FATAL_ERROR "Android release discovery lost '${required}'")
    endif()
endforeach()
if(NOT release_notice MATCHES "visible: Qt.platform.os !== \"ios\"" OR
   NOT release_notice MATCHES "controller.openDirectDownload[(][)]")
    message(FATAL_ERROR "Android cannot open the direct release asset")
endif()
